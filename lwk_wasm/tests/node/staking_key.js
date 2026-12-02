// The wasm half of lwk_wollet/tests/sequentia_staking_key.rs. That test has a
// split pool pay a kit wallet at its staking key, then writes a fixture: the
// chain, the esplora answering from its node, what the native wallet counts,
// and the payout in the second asset. Here the browser wallets' calls run
// against the same chain:
//
//   new Wollet(network, signer.wpkhSlip77Descriptor(), signer.stakerPublicKey())
//   new EsploraClient(network, url, false, 4, false).fullScan(wollet)
//   wollet.balance(), wollet.stakingKeyCoins(), wollet.setJoinCoin(...)
//   TxBuilder ... .finish(wollet), signer.sign(pset), wollet.finalize(pset)
//
// The wallet must count what the native one counts, the join's coin must leave
// the balance while named, and a send built by the bindings must spend the
// Sequence token payout. The send is broadcast; the Rust half mines it. A
// wallet built without the key counts none of it, as before.
//
// Run by that test as `node staking_key.js <fixture.json>`; it prints the
// send's txid on its last line.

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
    };
    const balanceOf = (wollet, asset) => BigInt(wollet.balance().toJSON()[asset] || 0);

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
        assert.strictEqual(got.joinCoin, false);
    }
    // utxos() keeps to the descriptor's coins; spendableUtxos() has the key's.
    const isKey = (u) => u.isStakingKey();
    assert.ok(!wollet.utxos().some(isKey), 'utxos() lists no coin of the key');
    const spendable = wollet.spendableUtxos();
    assert.strictEqual(spendable.filter(isKey).length, fx.key_coins.length);
    assert.ok(spendable.filter(isKey).every(u => u.wildcardIndex() === 2147483648));

    // The join's coin: named, it leaves the balance and no send may use it;
    // released, it is back.
    const seq = fx.key_coins.find(c => c.asset === fx.policy_asset);
    const seqCoin = lwk.OutPoint.fromParts(new lwk.Txid(seq.txid), seq.vout);
    const sendOf = (outpoint) => network.txBuilder()
        .setWalletUtxos([outpoint])
        .addExplicitRecipient(new lwk.Address(fx.pay_to), BigInt(seq.value) / 2n, new lwk.AssetId(fx.policy_asset))
        .feeRate(2000)
        .finish(wollet);
    const before = balanceOf(wollet, fx.policy_asset);
    wollet.setJoinCoin(seqCoin);
    assert.strictEqual(balanceOf(wollet, fx.policy_asset), before - BigInt(seq.value));
    assert.strictEqual(wollet.stakingKeyCoins().find(c => c.txid === seq.txid && c.vout === seq.vout).joinCoin, true);
    assert.throws(() => sendOf(lwk.OutPoint.fromParts(new lwk.Txid(seq.txid), seq.vout)),
        /missing|Missing/, 'no send may use the join\'s coin');
    wollet.setJoinCoin(undefined);
    assert.strictEqual(balanceOf(wollet, fx.policy_asset), before);

    // A send of the Sequence token payout, built, signed and finalized by the
    // bindings as the browser wallets build every send.
    const pset = sendOf(lwk.OutPoint.fromParts(new lwk.Txid(seq.txid), seq.vout));
    const signed = signer.sign(pset);
    const tx = wollet.finalize(signed).extractTx();
    const client = new lwk.EsploraClient(network, fx.esplora_url, false, 1, false);
    const txid = await client.broadcastTx(tx);
    console.log(`staking_key: the Sequence token payout sent by the bindings`);
    console.log(txid.toString());
}

main().catch((e) => { console.error(e); process.exit(1); });
