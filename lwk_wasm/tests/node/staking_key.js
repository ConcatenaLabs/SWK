// The wasm half of lwk_wollet/tests/sequentia_staking_key.rs. That test runs a
// kit wallet with its staking key on a chain a sequentiad produces, and hands
// this script a fixture at three points. Here the browser wallets' calls run
// against the same chain:
//
//   new Wollet(network, signer.wpkhSlip77Descriptor(), signer.stakerPublicKey())
//   new EsploraClient(network, url, false, 4, false).fullScan(wollet)
//   wollet.balance(), wollet.stakingKeyCoins(), wollet.spendableUtxos()
//   TxBuilder ... .finish(wollet), signer.sign(pset), wollet.finalize(pset)
//
// Phases (`fx.phase`):
//   dropped-before  a record spending a coin at the key waits, with a send
//                   built on its change: the coin is spent, the balance is the
//                   native one, and the scan is kept (`fx.update_path`);
//   dropped-after   the network has dropped both: a wallet restored from the
//                   kept scan and scanned again no longer holds them, and the
//                   coin is spendable again (with the tip moved, or not);
//   history         the key's history runs over more than one page of the
//                   server's: every payment in `fx.paid` is counted, and a
//                   second scan deletes none;
//   payout          a split pool paid the key in two assets: the wallet counts
//                   what the native one counts, a wallet built without the
//                   key counts none of it, and a send built by the bindings
//                   spends the Sequence token payout (broadcast; the Rust half
//                   mines it). Its txid is the last line printed.
//
// Run by that test as `node staking_key.js <fixture.json>`.

const assert = require('assert');
const fs = require('fs');
const lwk = require('lwk_node');

async function main() {
    const fx = JSON.parse(fs.readFileSync(process.argv[2], 'utf8'));
    const network = lwk.Network.regtestWithGenesis(new lwk.AssetId(fx.policy_asset), fx.genesis_hash);
    const signer = new lwk.Signer(new lwk.Mnemonic(fx.mnemonic), network);
    assert.strictEqual(signer.stakerPublicKey(), fx.staker, 'the staking key is m/2/0');
    const descriptor = signer.wpkhSlip77Descriptor();

    const scan = async (wollet) => {
        const client = new lwk.EsploraClient(network, fx.esplora_url, false, 4, false);
        const update = await client.fullScan(wollet);
        if (update) wollet.applyUpdate(update);
        return update;
    };
    const balanceOf = (wollet, asset) => BigInt(wollet.balance().toJSON()[asset] || 0);
    const holds = (wollet, txid) => wollet.transactions().some(t => t.txid().toString() === txid);
    const spendable = (wollet, c) => wollet.spendableUtxos()
        .some(u => u.outpoint().txid().toString() === c.txid && u.outpoint().vout() === c.vout);

    if (fx.phase === 'dropped-before') {
        const wollet = new lwk.Wollet(network, descriptor, signer.stakerPublicKey());
        const update = await scan(wollet);
        assert.ok(holds(wollet, fx.record) && holds(wollet, fx.child), 'the waiting record and the send on it');
        assert.ok(!spendable(wollet, fx.coin), 'the coin is spent by the waiting record');
        assert.strictEqual(balanceOf(wollet, fx.policy_asset).toString(), fx.balance, 'the native balance');
        fs.writeFileSync(fx.update_path, Buffer.from(update.serialize()));
        console.log('staking_key: dropped-before: the record waits, its coin is spent');
        console.log('ok');
        return;
    }
    if (fx.phase === 'dropped-after') {
        const wollet = new lwk.Wollet(network, descriptor, signer.stakerPublicKey());
        wollet.applyUpdate(new lwk.Update(new Uint8Array(fs.readFileSync(fx.update_path))));
        fs.unlinkSync(fx.update_path);
        assert.ok(holds(wollet, fx.record), 'restored with the record still waiting');
        await scan(wollet);
        assert.ok(!holds(wollet, fx.record) && !holds(wollet, fx.child), 'both left the history');
        assert.ok(spendable(wollet, fx.coin), 'the coin is spendable again');
        assert.strictEqual(balanceOf(wollet, fx.policy_asset).toString(), fx.balance, 'the native balance');
        console.log('staking_key: dropped-after: the record and the send on it are gone, the coin is back');
        console.log('ok');
        return;
    }
    if (fx.phase === 'own-send') {
        // The wallet's own send, applied as the apps apply their broadcast,
        // seen waiting, then read confirmed after the block the Rust half
        // makes: the send and the coins it made, at that height.
        const wollet = new lwk.Wollet(network, descriptor, signer.stakerPublicKey());
        await scan(wollet);
        const pset = network.txBuilder()
            .addExplicitRecipient(new lwk.Address(fx.pay_to), 5000000n, new lwk.AssetId(fx.policy_asset))
            .feeRate(2000)
            .finish(wollet);
        const tx = wollet.finalize(signer.sign(pset)).extractTx();
        const client = new lwk.EsploraClient(network, fx.esplora_url, false, 1, false);
        const txid = (await client.broadcastTx(tx)).toString();
        wollet.applyTransaction(tx);
        const heightOf = () => wollet.transactions().find(t => t.txid().toString() === txid).height();
        assert.strictEqual(heightOf(), undefined, 'applied: height not known');
        await scan(wollet);
        assert.strictEqual(heightOf(), undefined, 'waiting');
        fs.writeFileSync(fx.sent_path, txid);
        const t0 = Date.now();
        while (!fs.existsSync(fx.mined_path)) {
            if (Date.now() - t0 > 120000) throw new Error('no block came');
            await new Promise(r => setTimeout(r, 200));
        }
        const height = Number(fs.readFileSync(fx.mined_path, 'utf8'));
        await scan(wollet);
        assert.strictEqual(heightOf(), height, 'confirmed at its block');
        const made = wollet.spendableUtxos().filter(u => u.outpoint().txid().toString() === txid);
        assert.ok(made.length > 0, 'the send made a coin of the wallet');
        assert.ok(made.every(u => u.height() === height), 'its coins are confirmed');
        console.log(`staking_key: own-send ${txid} read confirmed at ${height}`);
        console.log('ok');
        return;
    }
    if (fx.phase === 'history') {
        const wollet = new lwk.Wollet(network, descriptor, signer.stakerPublicKey());
        await scan(wollet);
        const txids = () => new Set(wollet.stakingKeyCoins().map(c => c.txid));
        for (const t of fx.paid) assert.ok(txids().has(t), `payment ${t} counted`);
        assert.strictEqual(txids().size, fx.coins, 'as many coins as the native wallet');
        await scan(wollet);
        assert.strictEqual(txids().size, fx.coins, 'the next scan deletes none');
        console.log(`staking_key: history: ${fx.coins} coins at the key, all counted`);
        console.log('ok');
        return;
    }
    assert.strictEqual(fx.phase, 'payout');

    // Built as the apps build it today: none of the key's coins.
    const plain = new lwk.Wollet(network, descriptor);
    await scan(plain);
    assert.strictEqual(balanceOf(plain, fx.gold), 0n, 'a wallet without the key does not count it');
    assert.strictEqual(plain.stakingKeyScript(), undefined);

    // Built with the key.
    const wollet = new lwk.Wollet(network, descriptor, signer.stakerPublicKey());
    await scan(wollet);
    assert.strictEqual(wollet.stakingKeyScript().toString(), fx.key_script);
    for (const [asset, atoms] of Object.entries(fx.balance)) {
        assert.strictEqual(balanceOf(wollet, asset).toString(), atoms, `the native wallet's balance of ${asset}`);
    }
    const coins = wollet.stakingKeyCoins();
    console.log('staking_key: stakingKeyCoins', JSON.stringify(coins));
    assert.strictEqual(coins.length, fx.key_coins.length);
    for (const want of fx.key_coins) {
        const got = coins.find(c => c.txid === want.txid && c.vout === want.vout);
        assert.ok(got, `coin ${want.txid}:${want.vout} listed`);
        assert.strictEqual(got.value, want.value);
        assert.strictEqual(got.asset, want.asset);
        assert.strictEqual(got.spendable, true);
    }
    // utxos() keeps to the descriptor's coins; spendableUtxos() has the key's.
    const isKey = (u) => u.isStakingKey();
    assert.ok(!wollet.utxos().some(isKey), 'utxos() lists no coin of the key');
    const keyCoins = wollet.spendableUtxos().filter(isKey);
    assert.strictEqual(keyCoins.length, fx.key_coins.length);
    assert.ok(keyCoins.every(u => u.wildcardIndex() === 2147483648));

    // A send of the Sequence token payout, built, signed and finalized by the
    // bindings as the browser wallets build every send.
    const seq = fx.key_coins.find(c => c.asset === fx.policy_asset);
    const pset = network.txBuilder()
        .setWalletUtxos([lwk.OutPoint.fromParts(new lwk.Txid(seq.txid), seq.vout)])
        .addExplicitRecipient(new lwk.Address(fx.pay_to), BigInt(seq.value) / 2n, new lwk.AssetId(fx.policy_asset))
        .feeRate(2000)
        .finish(wollet);
    const tx = wollet.finalize(signer.sign(pset)).extractTx();
    const client = new lwk.EsploraClient(network, fx.esplora_url, false, 1, false);
    const txid = await client.broadcastTx(tx);
    console.log('staking_key: the Sequence token payout sent by the bindings');
    console.log(txid.toString());
}

main().catch((e) => { console.error(e); process.exit(1); });
