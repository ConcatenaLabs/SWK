// The wasm half of lwk_wollet/tests/sequentia_stake_records.rs. That test
// builds each stake record transaction natively, has a sequentiad node confirm
// it in a block, and writes a fixture holding, for each, the recipe a wallet
// hands the bindings and the transaction the node confirmed. Here every recipe
// goes through the bindings and must give that transaction byte for byte, so
// what the node accepted is what the browser wallets build.
//
// Run by that test as `node stake_records.js <fixture.json>`.

const assert = require('assert');
const fs = require('fs');
const lwk = require('lwk_node');

const fx = JSON.parse(fs.readFileSync(process.argv[2], 'utf8'));
const network = lwk.Network.regtestWithGenesis(new lwk.AssetId(fx.policy_asset), fx.genesis_hash);

// The staking key the bindings derive is the one the native wallet used.
const signer = new lwk.Signer(new lwk.Mnemonic(fx.mnemonic), network);
assert.strictEqual(signer.stakerPublicKey(), fx.staker);
assert.strictEqual(lwk.sequentiaUnbondScript(fx.staker), fx.unbond_script);

// The signature follows the fork height: legacy below it, segwit-v0 from it.
for (const c of fx.signing) {
    assert.strictEqual(lwk.stakeRecordSigning(network, c.tip, c.v2_height), c.expect, JSON.stringify(c));
}
// The testnet's own height, with no override: a spend built on a tip of
// 162,998 enters block 162,999 and signs the legacy way; from a tip of
// 162,999 it enters block 163,000 and signs the second-generation way.
const testnet = lwk.Network.sequentiaTestnet();
assert.strictEqual(lwk.stakeRecordSigning(testnet, 162998), 'legacy');
assert.strictEqual(lwk.stakeRecordSigning(testnet, 162999), 'segwitV0');

const build = {
    buildDelegationCreateTx: lwk.buildDelegationCreateTx,
    buildDelegationSpendTx: lwk.buildDelegationSpendTx,
    buildUnbondTx: lwk.buildUnbondTx,
    buildUnbondClaimTx: lwk.buildUnbondClaimTx,
};

let n = 0;
for (const c of fx.cases) {
    const built = build[c.fn]({ mnemonic: fx.mnemonic, ...c.recipe }, network);
    assert.strictEqual(built.rawHex, c.raw_hex, `${c.what}: the bindings built another transaction`);
    assert.strictEqual(built.txid, c.txid, c.what);
    if (c.signing !== undefined) assert.strictEqual(built.signing, c.signing, c.what);
    // A join or a move carries the staking key's statement, valid for 144
    // blocks past the tip unless the recipe names another expiry.
    if (c.fn === 'buildDelegationCreateTx' || (c.fn === 'buildDelegationSpendTx' && c.recipe.rotateTo)) {
        assert.strictEqual(built.expiryHeight, c.recipe.expiryHeight ?? c.recipe.locktime + 144, c.what);
    } else {
        assert.strictEqual(built.expiryHeight, undefined, c.what);
    }
    console.log(`stake_records: ${c.fn} (${c.what}) gives ${built.txid}`);
    n++;
}

// What the bindings refuse rather than build.
assert.throws(() => lwk.buildDelegationSpendTx({
    mnemonic: fx.mnemonic, ...fx.cases.find(c => c.fn === 'buildDelegationSpendTx').recipe, locktime: 0,
}, network), /chain tip is needed/);
// A statement that has already expired could never be mined.
const join = fx.cases.find(c => c.fn === 'buildDelegationCreateTx');
const move = fx.cases.find(c => c.fn === 'buildDelegationSpendTx' && c.recipe.rotateTo);
let refusals = 0;
const refused = (fn, recipe, net, pattern, what) => {
    assert.throws(() => lwk[fn]({ mnemonic: fx.mnemonic, ...recipe }, net), pattern, what);
    console.log(`stake_records: ${fn} refuses ${what}`);
    refusals++;
};
for (const c of [join, move].filter(Boolean)) {
    const tip = c.recipe.locktime;
    refused(c.fn, { ...c.recipe, expiryHeight: tip }, network,
        /has passed: the next block is \d+; build the transaction again with the current tip/,
        'an expiry at the tip');
    // The ceiling: 10,080 blocks past the tip, as the node signs for at most.
    refused(c.fn, { ...c.recipe, expiryHeight: tip + 10081 }, network,
        /more than 10080 blocks past the tip/, 'an expiry 10,081 blocks past the tip');
    const atCeiling = lwk[c.fn]({ mnemonic: fx.mnemonic, ...c.recipe, expiryHeight: tip + 10080 }, network);
    assert.strictEqual(atCeiling.expiryHeight, tip + 10080, `${c.what}: the ceiling itself`);
    refused(c.fn, { ...c.recipe, expiryHeight: 2147483647 }, network,
        /more than 10080 blocks past the tip/, 'the largest expiry');
    // A time lock is not the chain's height.
    refused(c.fn, { ...c.recipe, locktime: 1700000000 }, network,
        /is a time, not the chain's height: the chain tip is needed/, 'a time locktime as the tip');
    refused(c.fn, { ...c.recipe, tipHeight: 500000000, locktime: 500000000 }, network,
        /is a time, not the chain's height: the chain tip is needed/, 'a tip of 500,000,000');
    // A network with Liquid's regtest genesis, which Network.regtest gives.
    refused(c.fn, c.recipe, lwk.Network.regtest(new lwk.AssetId(fx.policy_asset)),
        /is the genesis of liquid-regtest, not of a Sequentia chain/, 'Network.regtest');
}
// One tip: a tipHeight other than the locktime is refused by every builder,
// whichever of the two is the chain's height.
for (const c of fx.cases) {
    const tip = c.recipe.locktime;
    refused(c.fn, { ...c.recipe, tipHeight: tip + 1 }, network,
        /tipHeight \d+ and locktime \d+ differ: both must be the chain's height/,
        `${c.what}: a tipHeight one above the locktime`);
    refused(c.fn, { ...c.recipe, tipHeight: tip, locktime: 0 }, network,
        /tipHeight \d+ and locktime 0 differ: both must be the chain's height/,
        `${c.what}: a tipHeight with a locktime of 0`);
}
// The payment that funds a join is refused on that network too, before
// anything is signed, so it cannot go out without its record.
if (join) {
    const liquid = lwk.Network.regtest(new lwk.AssetId(fx.policy_asset));
    const wallet = new lwk.Wollet(liquid, signer.wpkhSlip77Descriptor());
    assert.throws(() => new lwk.TxBuilder(liquid).addRecordAuthorization(fx.staker, 102000n).finish(wallet),
        /is the genesis of liquid-regtest, not of a Sequentia chain/);
    console.log('stake_records: addRecordAuthorization refuses Network.regtest at finish');
    refusals++;
}
console.log(`stake_records: ${n} transactions built by the bindings, each the one the node confirmed; ${refusals} refusals`);

// Each transaction's size, as the node's decoderawtransaction gives it.
for (const s of fx.sizes) {
    const tx = new lwk.Transaction(s.raw_hex);
    assert.strictEqual(tx.vsize(), s.vsize, `${s.what}: vsize`);
    assert.strictEqual(tx.weight(), s.weight, `${s.what}: weight`);
    console.log(`stake_records: ${s.what} measures ${tx.vsize()} vB (${tx.weight()} WU), as the node says`);
}
assert(fx.sizes.length > 0, 'no sizes to check');
