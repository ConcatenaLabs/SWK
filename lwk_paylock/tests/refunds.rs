//! The service's refunds of unpaid sales against fake nodes: what it takes in, when it
//! sends, and that a payment or a restart changes neither for the worse.

use std::sync::{Arc, Mutex};

use lwk_paylock::refunds::{tick, Refunds, Sale, State};
use lwk_paylock::{BtcChain, Rpc, SeqChain};
use lwk_wollet::bitcoin;
use lwk_wollet::btc::paylock::{self, hex_encode, FeePlan, PayLockTerms};
use lwk_wollet::elements::encode::serialize;
use lwk_wollet::elements::hashes::Hash;
use lwk_wollet::elements::secp256k1_zkp::{Keypair, Secp256k1, SecretKey};
use lwk_wollet::elements::{AssetId, BlockHash, LockTime, OutPoint, Script, Transaction};
use serde_json::{json, Value};

/// The two chains as the fake nodes tell them.
#[derive(Default)]
struct World {
    btc_tip: u32,
    /// The Sequentia tip; blocks from `anchored` on are anchored at the deadline.
    seq_tip: u32,
    anchored: u32,
    lock_mined: bool,
    lock_unspent: bool,
    refund_mined: bool,
    paid_at: Option<u32>,
    refuse: usize,
    sent: Vec<String>,
}

const DEADLINE: u32 = 110;

/// One server is both nodes, told apart by the path they are asked at.
fn node(w: Arc<Mutex<World>>, lock_id: String, receive: String, path: &str) -> Rpc {
    let server = tiny_http::Server::http("127.0.0.1:0").unwrap();
    let url = format!("http://{}{path}", server.server_addr().to_ip().unwrap());
    std::thread::spawn(move || {
        for mut req in server.incoming_requests() {
            let mut body = String::new();
            let _ = req.as_reader().read_to_string(&mut body);
            let v: Value = serde_json::from_str(&body).unwrap();
            let (m, p) = (v["method"].as_str().unwrap(), &v["params"]);
            let mut w = w.lock().unwrap();
            let r: Result<Value, (i32, &str)> = match m {
                "getblockcount" if req.url() == "/btc" => Ok(json!(w.btc_tip)),
                "getblockcount" => Ok(json!(w.seq_tip)),
                "getblockhash" => Ok(json!(format!("{:064x}", p[0].as_u64().unwrap()))),
                "getblockheader" => {
                    let h = u32::from_str_radix(&p[0].as_str().unwrap()[56..], 16).unwrap();
                    let a = if h >= w.anchored {
                        DEADLINE
                    } else {
                        DEADLINE - 5
                    };
                    Ok(
                        json!({"height": h, "confirmations": 1, "anchorheight": a, "anchorhash": format!("{a:064x}")}),
                    )
                }
                "getblock" => {
                    let h = u32::from_str_radix(&p[0].as_str().unwrap()[56..], 16).unwrap();
                    let pay = json!({"txid": "aa".repeat(32), "size": 200, "weight": 600,
                        "vout": [{"value": 0.0005, "scriptPubKey": {"hex": receive}}]});
                    let coinbase = json!({"txid": "cc".repeat(32)});
                    Ok(
                        json!({"tx": if w.paid_at == Some(h) { json!([coinbase, pay]) } else { json!([coinbase]) }}),
                    )
                }
                "gettxout" => Ok(if w.lock_unspent {
                    json!({"value": 1})
                } else {
                    Value::Null
                }),
                "getrawtransaction" => {
                    let id = p[0].as_str().unwrap();
                    let known = if id == lock_id {
                        w.lock_mined
                    } else {
                        w.refund_mined
                    };
                    // Any transaction reads: only where it stands is asked.
                    let any = Transaction {
                        version: 2,
                        lock_time: LockTime::ZERO,
                        input: vec![],
                        output: vec![],
                    };
                    if known {
                        Ok(
                            json!({"hex": hex_encode(&serialize(&any)), "blockhash": format!("{:064x}", 1)}),
                        )
                    } else {
                        Err((-5, "No such mempool or blockchain transaction"))
                    }
                }
                "sendrawtransaction" => {
                    if w.refuse > 0 {
                        w.refuse -= 1;
                        Err((-26, "anchorlock-not-reached"))
                    } else {
                        w.sent.push(p[0].as_str().unwrap().to_string());
                        Ok(json!("00".repeat(32)))
                    }
                }
                other => panic!("unexpected call {other}"),
            };
            drop(w);
            let out = match r {
                Ok(r) => json!({"result": r, "error": null, "id": v["id"]}),
                Err((c, m)) => {
                    json!({"result": null, "error": {"code": c, "message": m}, "id": v["id"]})
                }
            };
            let _ = req.respond(tiny_http::Response::from_string(out.to_string()));
        }
    });
    Rpc::new(&url, "", "").unwrap()
}

fn key(b: u8) -> SecretKey {
    SecretKey::from_slice(&[b; 32]).unwrap()
}

fn terms() -> PayLockTerms {
    let secp = Secp256k1::new();
    let x = |b| {
        Keypair::from_secret_key(&secp, &key(b))
            .x_only_public_key()
            .0
    };
    let rk = bitcoin::PublicKey::new(bitcoin::secp256k1::PublicKey::from_secret_key(
        &bitcoin::secp256k1::Secp256k1::new(),
        &bitcoin::secp256k1::SecretKey::from_slice(&[3u8; 32]).unwrap(),
    ));
    PayLockTerms::new(
        AssetId::from_slice(&[5; 32]).unwrap(),
        1_000_000,
        50_000,
        x(1),
        x(2),
        rk,
        100,
        DEADLINE,
    )
    .unwrap()
}

fn genesis() -> BlockHash {
    BlockHash::from_byte_array([9; 32])
}

fn request(t: &PayLockTerms, seller: u8, note: &str) -> (Value, OutPoint) {
    let lock_tx = Transaction {
        version: 2,
        lock_time: LockTime::ZERO,
        input: vec![],
        output: vec![paylock::lock_txout(t).unwrap()],
    };
    let lock = OutPoint::new(lock_tx.txid(), 0);
    let mut signed = t.clone();
    signed.seller = Keypair::from_secret_key(&Secp256k1::new(), &key(seller))
        .x_only_public_key()
        .0;
    let refunds: Vec<String> = [500, 5000]
        .iter()
        .map(|fee| {
            let to = Script::from(vec![0u8, 20].into_iter().chain([7; 20]).collect::<Vec<_>>());
            let r = paylock::sign_refund_with(
                &signed,
                lock,
                to,
                &FeePlan::locked(*fee),
                genesis(),
                &key(seller),
                None,
            );
            hex_encode(&serialize(&r.unwrap()))
        })
        .collect();
    (
        json!({"terms": t.to_json(), "lock": format!("{}:0", lock.txid),
            "lock_tx": hex_encode(&serialize(&lock_tx)), "refunds": refunds, "note": note}),
        lock,
    )
}

#[test]
fn only_the_sellers_own_refund_of_this_very_lock_is_kept() {
    let t = terms();
    let (ok, _) = request(&t, 2, "abcd");
    assert!(Sale::from_request(&ok, genesis()).is_ok());
    let refused = |v: &Value, why: &str| {
        let e = Sale::from_request(v, genesis()).unwrap_err().0;
        assert!(e.contains(why), "{e}");
    };
    refused(&request(&t, 4, "").0, "refund leaf");
    let mut other = t.clone();
    other.price_sat += 1;
    let mut v = ok.clone();
    v["terms"] = other.to_json();
    refused(&v, "does not hold the lock");
    let mut v = ok.clone();
    v["refunds"] = json!([]);
    refused(&v, "1 to 4");
    let mut v = ok.clone();
    v["note"] = json!("zz");
    refused(&v, "in hex");
    let e = Sale::from_request(&ok, BlockHash::from_byte_array([8; 32]))
        .unwrap_err()
        .0;
    assert!(e.contains("not signed by the terms' seller"), "{e}");
}

/// Everything a case needs: the store, the chains, and a way to look again at once.
struct Case {
    dir: std::path::PathBuf,
    store: Mutex<Refunds>,
    world: Arc<Mutex<World>>,
    seq: SeqChain,
    btc: BtcChain,
    id: String,
}

impl Case {
    fn new(name: &str) -> Case {
        let dir =
            std::env::temp_dir().join(format!("paylock-refunds-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let t = terms();
        let (v, lock) = request(&t, 2, "abcd");
        let sale = Sale::from_request(&v, genesis()).unwrap();
        let id = sale.id.clone();
        let mut r = Refunds::open(&dir).unwrap();
        assert!(r.add(sale.clone(), "c", 10, 10).unwrap());
        assert!(!r.add(sale, "c", 10, 10).unwrap(), "the same sale twice");
        let world = Arc::new(Mutex::new(World {
            btc_tip: 105,
            seq_tip: 1000,
            anchored: 1001,
            ..World::default()
        }));
        let rpc = |path| {
            node(
                world.clone(),
                lock.txid.to_string(),
                hex_encode(t.receive_script_pubkey().as_bytes()),
                path,
            )
        };
        let (seq, btc) = (SeqChain::new(rpc("/seq")), BtcChain { rpc: rpc("/btc") });
        Case {
            dir,
            store: Mutex::new(r),
            world,
            seq,
            btc,
            id,
        }
    }
    /// The state after one look, made from the files as after a restart.
    fn look(&mut self) -> Option<State> {
        self.store = Mutex::new(Refunds::open(&self.dir).unwrap());
        tick(&self.store, &self.seq, &self.btc, 30);
        self.store
            .lock()
            .unwrap()
            .sales
            .get(&self.id)
            .map(|s| s.state)
    }
    fn set(&self, f: impl Fn(&mut World)) {
        f(&mut self.world.lock().unwrap())
    }
    fn sent(&self) -> usize {
        self.world.lock().unwrap().sent.len()
    }
}

#[test]
fn an_unpaid_sale_goes_home_once_it_is_due() {
    let mut c = Case::new("unpaid");
    assert_eq!(c.look(), Some(State::Waiting), "not on the chain yet");
    c.set(|w| (w.lock_mined, w.lock_unspent) = (true, true));
    assert_eq!(c.look(), Some(State::Waiting));
    // Sequentia is far past where the refund opens, and Bitcoin has not reached the deadline.
    c.set(|w| (w.btc_tip, w.seq_tip, w.anchored) = (DEADLINE - 1, 1100, 1000));
    assert_eq!(c.look(), Some(State::Waiting));
    assert_eq!(c.sent(), 0);
    // The deadline passes, and the 60 blocks after it do not.
    c.set(|w| (w.btc_tip, w.seq_tip, w.anchored) = (DEADLINE, 1050, 1000));
    assert_eq!(c.look(), Some(State::Waiting));
    assert_eq!(c.sent(), 0);
    c.set(|w| w.seq_tip = 1060);
    c.set(|w| w.refuse = 1); // the cheaper one is refused
    assert_eq!(c.look(), Some(State::Sent));
    assert_eq!(c.sent(), 1);
    c.set(|w| (w.lock_unspent, w.refund_mined) = (false, true));
    assert_eq!(c.look(), Some(State::Refunded));
    let v = c.store.lock().unwrap().sales[&c.id].public_json();
    assert_eq!(v["note"], "abcd");
    assert!(v.get("terms").is_none());
}

#[test]
fn a_paid_sale_is_never_refunded() {
    let mut c = Case::new("paid");
    c.set(|w| {
        (w.lock_mined, w.lock_unspent, w.paid_at) = (true, true, Some(DEADLINE));
        (w.btc_tip, w.seq_tip, w.anchored) = (DEADLINE + 20, 1200, 1000);
    });
    assert_eq!(c.look(), Some(State::Paid));
    assert_eq!(c.look(), Some(State::Paid));
    assert_eq!(c.sent(), 0);
    c.set(|w| w.lock_unspent = false);
    assert_eq!(c.look(), Some(State::Spent));
    // Bitcoin drops the payment, and the claim with it: the asset goes home after all.
    c.set(|w| (w.lock_unspent, w.paid_at) = (true, None));
    assert_eq!(c.look(), Some(State::Sent));
    assert_eq!(c.sent(), 1);
}
