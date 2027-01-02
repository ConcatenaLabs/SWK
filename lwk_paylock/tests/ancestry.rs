//! What a buyer refuses in a lock's recent past, against a fake node.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use lwk_paylock::{BtcChain, Rpc, SeqChain, LOCK_ANCESTRY_BUDGET};
use lwk_wollet::btc::paylock::hex_encode;
use lwk_wollet::elements::confidential::{Asset, Value as Amount};
use lwk_wollet::elements::encode::serialize;
use lwk_wollet::elements::{
    AssetId, LockTime, OutPoint, Script, Transaction, TxIn, TxOut, TxOutWitness, Txid,
};
use serde_json::{json, Value};

const TIP: u32 = 1_000;

fn asset(b: u8) -> AssetId {
    AssetId::from_slice(&[b; 32]).unwrap()
}

/// The transactions, each in a block of its own anchored `deep` below Bitcoin's tip.
#[derive(Default)]
struct Chain {
    txs: HashMap<Txid, (Transaction, u32)>,
    reads: Arc<Mutex<usize>>,
}

impl Chain {
    fn add(&mut self, from: &[Txid], outs: &[(u8, &[u8])], deep: u32) -> Txid {
        let n = self.txs.len() as u32;
        let t = Transaction {
            version: 2,
            lock_time: LockTime::from_consensus(n),
            input: from
                .iter()
                .map(|t| TxIn {
                    previous_output: OutPoint::new(*t, 0),
                    ..Default::default()
                })
                .collect(),
            output: outs
                .iter()
                .map(|(a, s)| TxOut {
                    asset: Asset::Explicit(asset(*a)),
                    value: Amount::Explicit(1_000),
                    nonce: lwk_wollet::elements::confidential::Nonce::Null,
                    script_pubkey: Script::from(s.to_vec()),
                    witness: TxOutWitness::default(),
                })
                .collect(),
        };
        let id = t.txid();
        self.txs.insert(id, (t, TIP - deep));
        id
    }

    /// The nodes that hold it; the asset 9 is one its issuer can freeze.
    fn nodes(self) -> (SeqChain, BtcChain) {
        let server = tiny_http::Server::http("127.0.0.1:0").unwrap();
        let url = format!("http://{}", server.server_addr().to_ip().unwrap());
        std::thread::spawn(move || {
            for mut req in server.incoming_requests() {
                let mut body = String::new();
                let _ = req.as_reader().read_to_string(&mut body);
                let v: Value = serde_json::from_str(&body).unwrap();
                let p = &v["params"];
                let r = match v["method"].as_str().unwrap() {
                    "getblockcount" => json!(TIP),
                    "getsupervisedassets" => json!([{"asset": asset(9).to_string()}]),
                    "getrawtransaction" => {
                        *self.reads.lock().unwrap() += 1;
                        let (t, _) = &self.txs[&p[0].as_str().unwrap().parse::<Txid>().unwrap()];
                        json!({"hex": hex_encode(&serialize(t)), "blockhash": t.txid().to_string()})
                    }
                    "getblockheader" => {
                        let (_, a) = &self.txs[&p[0].as_str().unwrap().parse::<Txid>().unwrap()];
                        json!({"confirmations": 1, "anchorheight": a})
                    }
                    m => panic!("unexpected call {m}"),
                };
                let out = json!({"result": r, "error": null, "id": v["id"]});
                let _ = req.respond(tiny_http::Response::from_string(out.to_string()));
            }
        });
        let rpc = || Rpc::new(&url, "", "").unwrap();
        (SeqChain::new(rpc()), BtcChain { rpc: rpc() })
    }
}

#[test]
fn coins_another_issuer_can_freeze_are_refused_while_recent() {
    let mut c = Chain::default();
    let root = c.add(&[], &[(1, &[0x51])], 50);
    // The trick: one atom of a token of the seller's own beside the coins it locks.
    let trick = c.add(&[root], &[(1, &[0x51]), (9, &[0x51])], 1);
    let child = c.add(&[trick], &[(1, &[0x51])], 0);
    let old = c.add(&[root], &[(9, &[0x51])], 7);
    let after_old = c.add(&[old], &[(1, &[0x51])], 1);
    let (seq, btc) = c.nodes();
    let ask = |a: u8| {
        let ids = [trick, child, after_old, root];
        seq.funding_reasons(&btc, &ids, Some(&asset(a))).unwrap()
    };
    let r = ask(1);
    assert_eq!(r.len(), 2, "{r:?}");
    for t in [trick, child] {
        assert!(r[&t.to_string()].contains("can freeze"), "{r:?}");
    }
    // A buyer of that very asset accepted its issuer.
    assert!(ask(9).is_empty());
    assert_eq!(seq.funding_reasons(&btc, &[trick], None).unwrap().len(), 1);
}

#[test]
fn a_record_spent_lately_is_refused_however_old_it_is() {
    let mut c = Chain::default();
    let pot = c.add(&[], &[(1, b"\x06SEQPOT\x75\x51")], 500);
    let claim = c.add(&[pot], &[(1, &[0x51])], 2);
    let old_claim = c.add(&[pot], &[(1, &[0x51])], 7);
    let (seq, btc) = c.nodes();
    let r = seq
        .funding_reasons(&btc, &[claim, old_claim], Some(&asset(1)))
        .unwrap();
    assert_eq!(r.len(), 1, "{r:?}");
    assert!(r[&claim.to_string()].contains("record spent"), "{r:?}");
}

#[test]
fn coins_that_pass_apart_pass_together() {
    // Each coin alone is within what a buyer examines, and any two are not.
    let mut c = Chain::default();
    let root = c.add(&[], &[(1, &[0x51])], 50);
    let mut line = |n: usize| (0..n).fold(root, |t, _| c.add(&[t], &[(1, &[0x51])], 1));
    let half = LOCK_ANCESTRY_BUDGET * 3 / 5;
    let (a, b, small) = (line(half), line(half), line(10));
    let reads = c.reads.clone();
    let (seq, btc) = c.nodes();
    let one = seq.funding_reasons(&btc, &[b], Some(&asset(1))).unwrap();
    assert!(one.is_empty());
    *reads.lock().unwrap() = 0;
    let r = seq
        .funding_reasons(&btc, &[a, b, small, a], Some(&asset(1)))
        .unwrap();
    assert_eq!(r.keys().collect::<Vec<_>>(), [&b.to_string()], "{r:?}");
    assert!(r[&b.to_string()].contains("larger"));
    // What they share, and what was read for a refused one, is read once.
    assert!(*reads.lock().unwrap() <= LOCK_ANCESTRY_BUDGET);
}
