// The payment lock's calls as a browser wallet makes them: a buyer and a seller agree
// terms, the buyer checks the lock and signs its claim before it pays, and what does not
// match the terms is refused. No chain is needed: lwk_paylock's regtest proof runs the
// same library against real nodes.

const assert = require('assert');
const crypto = require('crypto');
const lwk = require('lwk_node');

const GENESIS = '11'.repeat(32);
const ASSET = '5ac9f65c0efcc4775e0baec4ec03abdde22473cd3cf33c0419ca290e0751b225';
const TO = '51';

const le = (n, bytes) => {
    const b = Buffer.alloc(bytes);
    b.writeBigUInt64LE(BigInt(n));
    return b.toString('hex');
};
const be = (n) => {
    const b = Buffer.alloc(8);
    b.writeBigUInt64BE(BigInt(n));
    return b.toString('hex');
};
const script = (hex) => Buffer.from([hex.length / 2]).toString('hex') + hex;

// An Elements transaction of one input paying `atoms` of the asset to `spk`, in the clear.
const lockTx = (spk, atoms) => '02000000' + '00' + '01' + '22'.repeat(32) + '00000000' + '00' + 'feffffff' +
    '01' + '01' + Buffer.from(ASSET, 'hex').reverse().toString('hex') + '01' + be(atoms) + '00' + script(spk) +
    '00000000';

// A Bitcoin transaction of one input paying `sat` to `spk` with this nLockTime.
const payment = (spk, sat, lockTime) => {
    const lt = Buffer.alloc(4);
    lt.writeUInt32LE(lockTime);
    return '02000000' + '01' + '33'.repeat(32) + '00000000' + '00' + 'fdffffff' + '01' + le(sat, 8) + script(spk) +
        lt.toString('hex');
};

const network = lwk.Network.regtestDefault();
const signer = (m) => new lwk.Signer(new lwk.Mnemonic(m), network);
const buyer = signer('abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about');
const seller = signer('zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo wrong');

const b = buyer.payLockKeys(4);
const s = seller.payLockKeys(9);
assert.notStrictEqual(s.receiveKey, seller.payLockKeys(10).receiveKey, 'a fresh receiving key for every lock');
assert.deepStrictEqual(s, seller.payLockKeys(9), 'the keys come back from the seed');

const terms = {
    asset: ASSET, atoms: 1_000_000_000, price_sat: 1_230_000, buyer: b.buyer, seller: s.seller,
    receive_key: s.receiveKey, floor: 899_999, deadline: 900_006, refund_at: 900_006,
};
const T = JSON.stringify(terms);
const lock = lwk.payLockScripts(T, 'testnet');
assert.ok(lock.receiveAddress.startsWith('tb1q'));
assert.throws(() => lwk.payLockScripts(JSON.stringify({ ...terms, refund_at: 900_007 }), 'testnet'), /R = D/);

// The buyer's checks.
const tx = lockTx(lock.scriptPubkey, terms.atoms);
assert.deepStrictEqual(lwk.payLockCheck(T, tx, 0, 900_000, 900_001), []);
assert.match(lwk.payLockCheck(T, lockTx(lock.scriptPubkey, terms.atoms - 1), 0, 900_000, 900_001).join(), /amount/);
assert.match(lwk.payLockCheck(T, lockTx(TO, terms.atoms), 0, 900_000, 900_001).join(), /leaves/);
assert.match(lwk.payLockCheck(T, tx, 0, 900_000, 900_005).join(), /no time/);

// The claim, at two fees, checked as the counterparty and the service check it.
const lockId = new lwk.Transaction(tx).txid().toString();
const claim = (sgn, index, fee) => sgn.payLockSignClaim(index, T, tx, 0, TO, fee, false, GENESIS);
const going = claim(buyer, 4, 5_000n);
lwk.payLockVerifyClaim(T, lockId, 0, going, GENESIS);
const top = lwk.payLockTopFee(going, BigInt(terms.atoms));
assert.ok(top > 5_000n && top < BigInt(terms.atoms) / 100n, `top tier ${top}`);
lwk.payLockVerifyClaim(T, lockId, 0, claim(buyer, 4, top), GENESIS);
assert.throws(() => claim(buyer, 5, 5_000n), /buyer key/, 'another lock\'s key');
assert.throws(() => claim(seller, 4, 5_000n), /buyer key/);
assert.throws(() => lwk.payLockVerifyClaim(T, lockId, 0, going, '12'.repeat(32)), 'another chain');
assert.throws(() => lwk.payLockVerifyClaim(T, '44'.repeat(32), 0, going, GENESIS), 'another lock');

// The payment, and its cancel.
const pay = payment(lock.receiveScriptPubkey, terms.price_sat, terms.floor);
lwk.payLockCheckPayment(T, pay);
assert.throws(() => lwk.payLockCheckPayment(T, payment(lock.receiveScriptPubkey, terms.price_sat, 0)), /nLockTime/);
assert.throws(() => lwk.payLockCheckPayment(T, payment(lock.receiveScriptPubkey, terms.price_sat - 1, terms.floor)), /price/);
const spk = '0014' + '55'.repeat(20);
const cancel = lwk.payLockCancel(pay, new BigUint64Array([1_231_000n]), spk, 0n, terms.deadline);
assert.ok(cancel.startsWith('02000000' + '01' + '33'.repeat(32)));
assert.equal(Buffer.from(cancel.slice(-8), 'hex').readUInt32LE(), terms.deadline - 2);

// The refund: the seller's key alone.
assert.ok(seller.payLockSignRefund(9, T, tx, 0, TO, 5_000n, false, GENESIS).length > 0);
assert.throws(() => buyer.payLockSignRefund(4, T, tx, 0, TO, 5_000n, false, GENESIS), /seller key/);


// The seller moves the confirmed payment out of the receiving script.
const collected = seller.payLockCollect(9, T, '66'.repeat(32), 0, 1_230_000n, spk, 500n);
assert.ok(collected.includes('01000000' + '01' + le(1_229_500, 8) + script(spk)), 'sequence 1, one output');
assert.throws(() => seller.payLockCollect(8, T, '66'.repeat(32), 0, 1_230_000n, spk, 500n), /receiving key/);

// A claim completed from what an Esplora server gives: a block of the coinbase and the payment.
const dsha = (b) => crypto.createHash('sha256').update(crypto.createHash('sha256').update(b).digest()).digest();
const id = (hex) => dsha(Buffer.from(hex, 'hex'));
const coinbase = '01000000' + '01' + '00'.repeat(32) + 'ffffffff' + '03' + '510101' + 'ffffffff' + '01' + le(1, 8) +
    '0151' + '00000000';
const root = dsha(Buffer.concat([id(coinbase), id(pay)])).toString('hex');
const source = {
    height: 900_002, header: '00000020' + '77'.repeat(32) + root + '00'.repeat(12),
    txids: [coinbase, pay].map((h) => id(h).reverse().toString('hex')), coinbase, payment: pay, links: [],
    coinAnchor: 900_000,
};
const complete = (s) => lwk.payLockComplete(T, going, JSON.stringify(s));
const done = complete(source);
assert.strictEqual(new lwk.Transaction(done).txid().toString(), new lwk.Transaction(going).txid().toString());
assert.ok(done.length > going.length);
assert.throws(() => complete({ ...source, height: 900_007 }), /heights/);
assert.throws(() => complete({ ...source, header: '00'.repeat(80) }), /merkle root/);
assert.throws(() => complete({ ...source, payment: payment(TO, terms.price_sat, terms.floor) }), /price/);

// The buyer sets an output aside for this lock: a transaction that spends nothing real, and the
// signature that comes back is checked against the output's own script.
const maker = '02' + '44'.repeat(32);
const set = (over = {}) => lwk.payLockNotice(over.T || T, '33'.repeat(32), 1, spk, over.maker || maker);
const { message, tx: toSign } = set();
for (const part of ['33'.repeat(32) + ':1', String(terms.deadline), maker]) assert.ok(message.includes(part), part);
assert.ok(toSign.startsWith('00000000' + '01') && toSign.includes('01' + '00'.repeat(8) + '016a'), 'no value, one empty output');
assert.notStrictEqual(set({ maker: '03' + '44'.repeat(32) }).tx, toSign);
assert.throws(() => set({ maker: 'x' }), /33 bytes/);
assert.throws(() => lwk.payLockNoticeSignature(message, spk, toSign), /not signed/);

console.log('paylock: ok');
