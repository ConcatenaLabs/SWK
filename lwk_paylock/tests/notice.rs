//! When a seller locks for a buyer who has not paid yet, against fake nodes: one bitcoin
//! output holds one lock at a time, its owner alone sets it aside, and honest bitcoin that
//! moved lately is not refused for it.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use lwk_paylock::notice::{self, coins, judge, Coin, Notice, Rules};
use lwk_paylock::{BtcChain, Rpc, SeqChain};
use lwk_wollet::bitcoin::absolute::LockTime;
use lwk_wollet::bitcoin::hashes::Hash;
use lwk_wollet::bitcoin::secp256k1::{Message, Secp256k1, SecretKey};
use lwk_wollet::bitcoin::sighash::{EcdsaSighashType, SighashCache};
use lwk_wollet::bitcoin::{
    self, ecdsa, Amount, CompressedPublicKey, OutPoint, PublicKey, ScriptBuf, Sequence,
    Transaction, TxIn, TxOut, Txid, Witness,
};
use lwk_wollet::btc::notice as signing;
use lwk_wollet::btc::paylock::{self, hex_encode, PayLockTerms};
use lwk_wollet::elements::{self, secp256k1_zkp as zkp, AssetId};
use serde_json::{json, Value};

const PRICE: u64 = 50_000;
/// The seconds of a Bitcoin block, and when Bitcoin's first was mined.
const BLOCK: u64 = 600;

#[derive(Default)]
struct World {
    tip: u32,
    /// Each transaction and its height, or none in the mempool.
    txs: HashMap<Txid, (Transaction, Option<u32>)>,
    /// The locks, and whether each is mined, and unspent.
    locks: HashMap<String, (elements::Transaction, bool, bool)>,
    calls: usize,
}

impl World {
    fn spent(&self, o: &OutPoint, mempool: bool) -> bool {
        self.txs
            .values()
            .filter(|(_, h)| mempool || h.is_some())
            .any(|(t, _)| t.input.iter().any(|i| i.previous_output == *o))
    }
    fn answer(&self, seq: bool, m: &str, p: &Value) -> Result<Value, i32> {
        let id = || p[0].as_str().unwrap().to_string();
        let out = |o: &TxOut| json!({"value": o.value.to_btc(), "scriptPubKey": {"hex": hex_encode(o.script_pubkey.as_bytes())}});
        let height = |hash: &str| u32::from_str_radix(&hash[56..], 16).unwrap();
        Ok(match m {
            "getblockcount" => json!(self.tip),
            "getblockhash" => json!(format!("{:064x}", p[0].as_u64().unwrap())),
            "getblockheader" if seq => json!({"height": 1, "confirmations": 5}),
            "getblockheader" => json!({"time": u64::from(height(&id())) * BLOCK}),
            "getrawtransaction" if seq => {
                let (t, mined, _) = self.locks.get(&id()).ok_or(-5)?;
                let mut v = json!({"hex": hex_encode(&elements::encode::serialize(t))});
                if *mined {
                    v["blockhash"] = json!(format!("{:064x}", 1));
                }
                v
            }
            "gettxout" if seq => match self.locks.get(&id()) {
                Some((_, true, true)) => json!({"value": 1}),
                _ => Value::Null,
            },
            "gettxout" => {
                let o = OutPoint::new(id().parse().unwrap(), p[1].as_u64().unwrap() as u32);
                let mempool = p[2].as_bool().unwrap();
                match self.txs.get(&o.txid) {
                    Some((t, h)) if !self.spent(&o, mempool) && (mempool || h.is_some()) => {
                        let mut v = out(&t.output[o.vout as usize]);
                        v["confirmations"] = json!(h.map_or(0, |h| self.tip - h + 1));
                        v
                    }
                    _ => Value::Null,
                }
            }
            "getrawtransaction" => {
                let (t, h) = self.txs.get(&id().parse::<Txid>().unwrap()).ok_or(-5)?;
                // Without its block a node with no index finds only what is in the mempool.
                match (p.get(2).and_then(Value::as_str), h) {
                    (None, None) => {}
                    (Some(b), Some(h)) if height(b) == *h => {}
                    _ => return Err(-5),
                }
                if p[1].as_u64() != Some(2) {
                    return Ok(json!(hex_encode(&bitcoin::consensus::serialize(t))));
                }
                let vin: Vec<_> = t
                    .input
                    .iter()
                    .map(|i| match self.txs.get(&i.previous_output.txid) {
                        Some((f, Some(at))) if h.is_some() => {
                            let mut v = out(&f.output[i.previous_output.vout as usize]);
                            v["height"] = json!(at);
                            json!({"prevout": v})
                        }
                        _ => json!({}),
                    })
                    .collect();
                json!({"hex": hex_encode(&bitcoin::consensus::serialize(t)), "vin": vin})
            }
            "getblock" => {
                let mut txs = vec![json!({"txid": "cc"})];
                for (t, _) in self.txs.values().filter(|x| x.1 == Some(height(&id()))) {
                    txs.push(
                        json!({"txid": t.compute_txid().to_string(), "size": 200, "weight": 600,
                        "vout": t.output.iter().map(out).collect::<Vec<_>>()}),
                    );
                }
                json!({"tx": txs})
            }
            _ => panic!("unexpected call {m}"),
        })
    }
}

fn node(w: Arc<Mutex<World>>, seq: bool) -> Rpc {
    let server = tiny_http::Server::http("127.0.0.1:0").unwrap();
    let url = format!("http://{}", server.server_addr().to_ip().unwrap());
    std::thread::spawn(move || {
        for mut req in server.incoming_requests() {
            let mut body = String::new();
            let _ = req.as_reader().read_to_string(&mut body);
            let v: Value = serde_json::from_str(&body).unwrap();
            let mut w = w.lock().unwrap();
            w.calls += 1;
            let r = w.answer(seq, v["method"].as_str().unwrap(), &v["params"]);
            let out = match r {
                Ok(r) => json!({"result": r, "error": null, "id": v["id"]}),
                Err(c) => {
                    json!({"result": null, "error": {"code": c, "message": "No such mempool transaction"}, "id": v["id"]})
                }
            };
            let _ = req.respond(tiny_http::Response::from_string(out.to_string()));
        }
    });
    Rpc::new(&url, "", "").unwrap()
}

fn spk(owner: u8) -> ScriptBuf {
    let sk = SecretKey::from_slice(&[owner; 32]).unwrap();
    let pk = CompressedPublicKey(sk.public_key(&Secp256k1::new()));
    ScriptBuf::new_p2wpkh(&pk.wpubkey_hash())
}

fn sign(owner: u8, t: &PayLockTerms, coin: OutPoint, maker: &str) -> Coin {
    let (secp, spk) = (Secp256k1::new(), spk(owner));
    let sk = SecretKey::from_slice(&[owner; 32]).unwrap();
    let m = signing::message(t, &coin, maker).unwrap();
    let mut tx = signing::unsigned(&m, &spk);
    let h = SighashCache::new(&tx)
        .p2wpkh_signature_hash(0, &spk, Amount::ZERO, EcdsaSighashType::All)
        .unwrap();
    let sig = secp.sign_ecdsa(&Message::from_digest(h.to_byte_array()), &sk);
    tx.input[0].witness =
        Witness::p2wpkh(&ecdsa::Signature::sighash_all(sig), &sk.public_key(&secp));
    Coin {
        outpoint: coin,
        sig: signing::signature(&tx).unwrap(),
    }
}

/// Terms of their own for each `n`: a receiving key is used once.
fn terms(n: u8, floor: u32) -> PayLockTerms {
    let secp = zkp::Secp256k1::new();
    let x = |b: u8| {
        zkp::Keypair::from_secret_key(&secp, &zkp::SecretKey::from_slice(&[b; 32]).unwrap())
            .x_only_public_key()
            .0
    };
    let rk = SecretKey::from_slice(&[n; 32])
        .unwrap()
        .public_key(&Secp256k1::new());
    PayLockTerms::new(
        AssetId::from_slice(&[5; 32]).unwrap(),
        1_000_000,
        PRICE,
        x(1),
        x(2),
        PublicKey::new(rk),
        floor,
        floor + 7,
    )
    .unwrap()
}

fn maker(n: u8) -> String {
    format!("02{}", hex_encode(&[n; 32]))
}

struct Case {
    w: Arc<Mutex<World>>,
    btc: BtcChain,
    seq: SeqChain,
    book: Vec<Notice>,
    rules: Rules,
}

impl Case {
    fn new() -> Case {
        let w = Arc::new(Mutex::new(World {
            tip: 1_000,
            ..World::default()
        }));
        Case {
            btc: BtcChain {
                rpc: node(w.clone(), false),
            },
            seq: SeqChain::new(node(w.clone(), true)),
            w,
            book: vec![],
            rules: Rules::default(),
        }
    }
    fn set<T>(&self, f: impl FnOnce(&mut World) -> T) -> T {
        f(&mut self.w.lock().unwrap())
    }
    /// A transaction at `height` spending `from`, with outputs to these owners.
    fn tx(
        &self,
        from: &[OutPoint],
        to: &[(ScriptBuf, u64)],
        lock: u32,
        h: Option<u32>,
    ) -> OutPoint {
        self.set(|w| {
            let nobody = OutPoint::new(Txid::from_byte_array([w.txs.len() as u8 + 1; 32]), 9);
            let from = if from.is_empty() {
                vec![nobody]
            } else {
                from.to_vec()
            };
            let t = Transaction {
                version: bitcoin::transaction::Version::TWO,
                lock_time: LockTime::from_consensus(lock),
                input: from
                    .iter()
                    .map(|o| TxIn {
                        previous_output: *o,
                        sequence: Sequence(0xffff_fffd),
                        ..Default::default()
                    })
                    .collect(),
                output: to
                    .iter()
                    .map(|(s, v)| TxOut {
                        value: Amount::from_sat(*v),
                        script_pubkey: s.clone(),
                    })
                    .collect(),
            };
            let id = t.compute_txid();
            w.txs.insert(id, (t, h));
            OutPoint::new(id, 0)
        })
    }
    fn coin(&self, owner: u8, from: &[OutPoint], h: Option<u32>) -> OutPoint {
        self.tx(from, &[(spk(owner), 60_000)], 0, h)
    }
    /// Another maker's open lock, its floor at `floor`, paid for from `c`.
    fn lock(&mut self, n: u8, owner: u8, c: OutPoint, floor: u32) -> (PayLockTerms, String) {
        let t = terms(n, floor);
        let tx = elements::Transaction {
            version: 2,
            lock_time: elements::LockTime::ZERO,
            input: vec![],
            output: vec![paylock::lock_txout(&t).unwrap()],
        };
        let id = tx.txid().to_string();
        self.set(|w| w.locks.insert(id.clone(), (tx, true, true)));
        self.book.push(Notice {
            maker: maker(n),
            terms: t.clone(),
            lock: Some(format!("{id}:0").parse().unwrap()),
            coins: vec![sign(owner, &t, c, &maker(n))],
            received: 0,
        });
        (t, id)
    }
    fn end(&self, id: &str) {
        self.set(|w| w.locks.get_mut(id).unwrap().2 = false)
    }
    fn now(&self) -> u64 {
        self.set(|w| u64::from(w.tip) * BLOCK)
    }
    /// What this maker, 100, says of these outputs of `owner`.
    fn ask(&self, owner: u8, cs: &[OutPoint]) -> &'static str {
        let t = terms(100, self.set(|w| w.tip) - 1);
        let m = maker(100);
        let cs: Vec<Coin> = cs.iter().map(|c| sign(owner, &t, *c, &m)).collect();
        self.judge(&t, &cs, self.now()).map_or("ok", |r| r.code)
    }
    fn judge(&self, t: &PayLockTerms, cs: &[Coin], now: u64) -> Option<notice::Refusal> {
        judge(
            &self.btc,
            &self.seq,
            t,
            &maker(100),
            cs,
            &self.book,
            &self.rules,
            now,
        )
        .unwrap()
    }
}

#[test]
fn only_the_owner_sets_enough_unspent_bitcoin_aside() {
    let c = Case::new();
    let mine = c.coin(20, &[], Some(900));
    assert_eq!(c.ask(20, &[mine]), "ok");
    assert_eq!(c.ask(21, &[mine]), "bad_notice", "another's bitcoin");
    // A signature for another maker, or another lock, is not one for this.
    let t = terms(100, 999);
    for s in [
        sign(20, &t, mine, &maker(101)),
        sign(20, &terms(101, 999), mine, &maker(100)),
    ] {
        assert_eq!(c.judge(&t, &[s], c.now()).unwrap().code, "bad_notice");
    }
    let small = c.tx(&[], &[(spk(20), PRICE - 1)], 0, Some(900));
    assert_eq!(c.ask(20, &[small]), "utxo_value");
    assert_eq!(c.ask(20, &[small, mine]), "ok");
    let _spends = c.coin(20, &[mine], None);
    assert_eq!(c.ask(20, &[mine]), "utxo_spent");
    let one = json!({"txid": mine.txid.to_string(), "vout": 0, "sig": ""});
    assert!(coins(&json!([one, one])).is_err());
    assert!(coins(&json!([])).is_err());
}

#[test]
fn one_output_holds_one_lock_at_a_time() {
    let mut c = Case::new();
    let u = c.coin(20, &[], Some(900));
    let (t, lock) = c.lock(30, 20, u, 995);
    assert_eq!(c.ask(20, &[u]), "utxo_busy");
    let other = c.coin(20, &[], Some(900));
    assert_eq!(
        c.ask(20, &[other]),
        "ok",
        "the buyer's other bitcoin is free"
    );
    assert_eq!(c.ask(20, &[other, u]), "utxo_busy");
    // Nobody paid and the asset went home: refused for a day after the deadline.
    c.end(&lock);
    c.set(|w| w.tip = t.deadline + 6);
    let me = terms(100, t.deadline);
    let day = |now| c.judge(&me, &[sign(20, &me, u, &maker(100))], now);
    let r = day(c.now()).unwrap();
    assert_eq!(r.code, "utxo_unpaid");
    let until = u64::from(t.deadline) * BLOCK + 24 * 3600;
    assert_eq!(r.until, Some(until));
    assert!(day(until - 1).is_some() && day(until).is_none());
}

#[test]
fn a_paid_swap_frees_the_bitcoin_once_it_is_in_a_block() {
    let mut c = Case::new();
    let u = c.coin(20, &[], Some(900));
    let (t, lock) = c.lock(30, 20, u, 995);
    let outs = [(t.receive_script_pubkey(), PRICE), (spk(20), 70_000)];
    let pay = c.tx(&[u], &outs, 995, None);
    let change = OutPoint::new(pay.txid, 1);
    assert_eq!(c.ask(20, &[change]), "utxo_busy", "it can still vanish");
    c.set(|w| {
        w.tip = 1_001;
        w.txs.get_mut(&pay.txid).unwrap().1 = Some(1_001);
    });
    assert_eq!(c.ask(20, &[change]), "ok");
    c.end(&lock);
    assert_eq!(c.ask(20, &[change]), "ok");
}

#[test]
fn moved_bitcoin_is_followed_by_time_and_not_by_hops() {
    let mut c = Case::new();
    let u = c.coin(20, &[], Some(900));
    let (t, lock) = c.lock(30, 20, u, 995);
    // Six moves within one block, to addresses of its own.
    let moved = (0..6).fold(u, |from, _| c.coin(20, &[from], Some(1_000)));
    assert_eq!(c.ask(20, &[moved]), "utxo_busy");
    let pooled = c.coin(20, &[moved], None);
    assert_eq!(c.ask(20, &[pooled]), "utxo_busy");
    // Bitcoin that moved as much, and never was that output.
    let clean = c.coin(20, &[], Some(990));
    let clean = (0..6).fold(clean, |from, _| c.coin(20, &[from], Some(1_000)));
    assert_eq!(c.ask(20, &[clean]), "ok");
    // Longer than this maker follows: refused only while it is flooded.
    let far = c.coin(20, &[], Some(990));
    let long = (0..30).fold(far, |from, _| c.coin(20, &[from], Some(1_000)));
    assert_eq!(c.ask(20, &[long]), "ok");
    c.rules.surge = true;
    assert_eq!(c.ask(20, &[long]), "utxo_unknown");
    assert_eq!(c.ask(20, &[clean]), "ok");
    // Older than every open lock: nothing is read of its past.
    let old = c.coin(20, &[], Some(995));
    let before = c.set(|w| w.calls);
    assert_eq!(c.ask(20, &[old]), "ok");
    assert!(c.set(|w| w.calls) - before < 10);
    // The lock ended unpaid: only the output itself, spent by now, was refused.
    c.end(&lock);
    c.set(|w| w.tip = t.deadline + 6);
    assert_eq!(c.ask(20, &[pooled]), "ok");
}

#[test]
fn what_a_swaps_own_cancel_returned_waits_too() {
    let mut c = Case::new();
    let u = c.coin(20, &[], Some(900));
    let (t, lock) = c.lock(30, 20, u, 995);
    let back = c.tx(
        &[u],
        &[(spk(20), 59_000)],
        t.deadline - 2,
        Some(t.deadline - 1),
    );
    c.end(&lock);
    c.set(|w| w.tip = t.deadline + 6);
    assert_eq!(c.ask(20, &[back]), "utxo_unpaid");
    // Whoever the buyer pays with it is free, and so is what other spends gave.
    let paid_on = c.coin(21, &[back], Some(t.deadline + 5));
    assert_eq!(c.ask(21, &[paid_on]), "ok");
}

#[test]
fn a_notice_nobody_can_show_counts_for_nothing() {
    let mut c = Case::new();
    let u = c.coin(20, &[], Some(900));
    // Signed by somebody else: anybody could name any output.
    c.lock(30, 21, u, 995);
    assert_eq!(c.ask(20, &[u]), "ok");
    // Signed by the owner, with no such lock on the chain.
    c.lock(31, 20, u, 995);
    c.set(|w| w.locks.clear());
    assert_eq!(c.ask(20, &[u]), "ok");
    // Heard of a moment ago: the lock is on its way.
    let now = c.now();
    for lock in [true, false] {
        let n = c.book.last_mut().unwrap();
        n.received = now - 60;
        n.lock = n.lock.filter(|_| lock);
        assert_eq!(c.ask(20, &[u]), "utxo_busy");
        c.book.last_mut().unwrap().received = now - 120;
        assert_eq!(c.ask(20, &[u]), "ok");
    }
}
