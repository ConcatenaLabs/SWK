//! The refunds of sales nobody paid, kept for sellers who may not come back.
//!
//! A lock's refund needs the terms, and the terms hold a key only the buyer knew: a seller
//! that loses its records cannot rebuild it from its recovery phrase. So a wallet signs its
//! refund before it sends the lock and hands it to the service, which sends it once it is
//! due and no payment was made. The asset then goes home to an address the phrase finds.
//!
//! With it the wallet can leave a note, sealed to a key of its own, which the service
//! returns to whoever names the lock: a wallet restored from its phrase finds its locks in
//! its own history and reads from the notes what each sale was, to follow it to its end.
//!
//! The service holds no key and chooses nothing: a refund pays whom the seller signed it
//! to, the node decides when it is valid, and one is never sent against a payment.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use lwk_wollet::btc::paylock::{self, hex_decode, hex_encode, PayLockTerms};
use lwk_wollet::elements::encode::{deserialize, serialize};
use lwk_wollet::elements::{BlockHash, OutPoint, Transaction};
use serde_json::{json, Value};

use crate::service::{job_id, now_secs};
use crate::{BtcChain, Error, SeqChain, TxStatus};

/// Signed refunds one sale carries: the same refund at rising fees.
pub const MAX_REFUNDS: usize = 4;
/// A sealed note, in bytes.
pub const MAX_NOTE: usize = 1024;
/// Sequentia blocks between the first block anchored at the deadline and the refund.
pub const REFUND_AFTER: u32 = 60;
/// How long a sale is kept whose lock never appeared on the chain.
const UNSEEN_SECS: u64 = 3 * 3600;
/// How often one sale is looked at, and how long one pass may take.
const EVERY: u64 = 20;
const PASS: Duration = Duration::from_secs(5);

/// Where a sale stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    /// The lock is not on the chain yet, or its refund is not due.
    Waiting,
    /// A payment was made in the lock's heights: the refund is held back for the claim.
    Paid,
    /// The refund was sent.
    Sent,
    /// The refund is in a block.
    Refunded,
    /// The lock was spent by something else: the buyer's claim, or the seller's own refund.
    Spent,
}

impl State {
    fn name(self) -> &'static str {
        match self {
            State::Waiting => "waiting",
            State::Paid => "paid",
            State::Sent => "sent",
            State::Refunded => "refunded",
            State::Spent => "spent",
        }
    }
    fn parse(s: &str) -> State {
        match s {
            "paid" => State::Paid,
            "sent" => State::Sent,
            "refunded" => State::Refunded,
            "spent" => State::Spent,
            _ => State::Waiting,
        }
    }
    fn ended(self) -> bool {
        matches!(self, State::Refunded | State::Spent)
    }
}

/// One sale: its lock and what takes it home.
#[derive(Debug, Clone)]
pub struct Sale {
    /// Its name: the lock's ([`job_id`]).
    pub id: String,
    /// The terms the lock was made from.
    pub terms: PayLockTerms,
    /// The lock.
    pub lock: OutPoint,
    /// The signed refunds, cheapest first.
    pub refunds: Vec<Transaction>,
    /// The wallet's sealed note, as it was handed over.
    pub note: String,
    /// Where it stands.
    pub state: State,
    /// Whether the lock was ever seen in a block.
    seen: bool,
    received: u64,
    ended: u64,
    looked: u64,
    client: String,
}

fn tx(hex: &str) -> Result<Transaction, Error> {
    deserialize(&hex_decode(hex)?).map_err(|e| Error(format!("not a transaction: {e}")))
}

impl Sale {
    /// Reads `{terms, lock, lock_tx, refunds, note}` as a wallet posts it. The lock's
    /// transaction shows that these terms make this lock: nothing is on the chain yet.
    pub fn from_request(v: &Value, genesis: BlockHash) -> Result<Sale, Error> {
        let terms = PayLockTerms::from_json(&v["terms"])?;
        let lock = crate::outpoint(v["lock"].as_str().unwrap_or_default())?;
        let lock_tx = tx(v["lock_tx"].as_str().unwrap_or_default())?;
        if lock_tx.txid() != lock.txid
            || lock_tx.output.get(lock.vout as usize) != Some(&paylock::lock_txout(&terms)?)
        {
            return Err(Error(
                "the lock's transaction does not hold the lock these terms make".into(),
            ));
        }
        let sale = Sale::parse(v, terms, lock)?;
        for r in &sale.refunds {
            paylock::verify_refund(&sale.terms, lock, r, genesis)?;
        }
        Ok(sale)
    }

    fn parse(v: &Value, terms: PayLockTerms, lock: OutPoint) -> Result<Sale, Error> {
        let refunds = v["refunds"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|r| tx(r.as_str().unwrap_or_default()))
            .collect::<Result<Vec<_>, _>>()?;
        if refunds.is_empty() || refunds.len() > MAX_REFUNDS {
            return Err(Error(format!(
                "a sale carries 1 to {MAX_REFUNDS} signed refunds"
            )));
        }
        let note = v["note"].as_str().unwrap_or_default().to_string();
        if note.len() > 2 * MAX_NOTE || hex_decode(&note).is_err() {
            return Err(Error(format!(
                "the note is at most {MAX_NOTE} bytes, in hex"
            )));
        }
        Ok(Sale {
            id: job_id(&lock),
            terms,
            lock,
            refunds,
            note,
            state: State::Waiting,
            seen: false,
            received: now_secs(),
            ended: 0,
            looked: 0,
            client: String::new(),
        })
    }

    fn to_stored(&self) -> Value {
        json!({"terms": self.terms.to_json(), "lock": format!("{}:{}", self.lock.txid, self.lock.vout),
            "refunds": self.refunds.iter().map(|r| hex_encode(&serialize(r))).collect::<Vec<_>>(),
            "note": self.note, "state": self.state.name(), "seen": self.seen,
            "received": self.received, "ended": self.ended, "client": self.client})
    }

    fn from_stored(v: &Value) -> Result<Sale, Error> {
        let terms = PayLockTerms::from_json(&v["terms"])?;
        let lock = crate::outpoint(v["lock"].as_str().unwrap_or_default())?;
        let mut s = Sale::parse(v, terms, lock)?;
        s.state = State::parse(v["state"].as_str().unwrap_or_default());
        s.seen = v["seen"].as_bool().unwrap_or(false);
        s.received = v["received"].as_u64().unwrap_or(0);
        s.ended = v["ended"].as_u64().unwrap_or(0);
        s.client = v["client"].as_str().unwrap_or_default().to_string();
        Ok(s)
    }

    /// What a read returns: where the sale stands, the refund's ids and the sealed note,
    /// and none of the terms.
    pub fn public_json(&self) -> Value {
        json!({"id": self.id, "state": self.state.name(), "note": self.note,
            "refund_txids": self.refunds.iter().map(|r| r.txid().to_string()).collect::<Vec<_>>()})
    }

    /// Reads where the lock stands and sends the refund when it is due. `Ok(false)` when
    /// the sale is over and may be forgotten.
    fn tick(&mut self, seq: &SeqChain, btc: &BtcChain, btc_tip: u32) -> Result<bool, Error> {
        if !seq.unspent_in_chain(&self.lock)? {
            let mined = |t: &Transaction| -> Result<bool, Error> {
                Ok(matches!(seq.status(&t.txid())?, TxStatus::Mined(_)))
            };
            let state = if !matches!(seq.status(&self.lock.txid)?, TxStatus::Mined(_)) {
                // Not mined yet, or dropped by a reorganization: the wallet sends it again.
                if !self.seen && now_secs().saturating_sub(self.received) > UNSEEN_SECS {
                    return Ok(false);
                }
                State::Waiting
            } else if self
                .refunds
                .iter()
                .map(mined)
                .collect::<Result<Vec<_>, _>>()?
                .contains(&true)
            {
                State::Refunded
            } else {
                State::Spent
            };
            if state.ended() && !self.state.ended() {
                self.ended = now_secs();
            }
            self.state = state;
            return Ok(true);
        }
        self.seen = true;
        if self.state.ended() {
            self.state = State::Waiting; // a reorganization brought the lock back
        }
        if btc_tip < self.terms.deadline {
            return Ok(true);
        }
        match seq.first_anchored_at(self.terms.refund_at)? {
            // One block early costs a refusal; the node decides.
            Some(b) if seq.height()? + 1 >= b.height + REFUND_AFTER => {}
            _ => return Ok(true),
        }
        if self.state != State::Sent {
            let paid = btc.paid_to(
                self.terms.receive_script_pubkey().as_bytes(),
                self.terms.price_sat,
                self.terms.floor + 1,
                self.terms.deadline,
            )?;
            if paid.is_some() {
                self.state = State::Paid;
                return Ok(true);
            }
        }
        for r in &self.refunds {
            if matches!(seq.status(&r.txid())?, TxStatus::Pooled) {
                self.state = State::Sent;
                return Ok(true);
            }
        }
        let mut refused = None;
        for r in &self.refunds {
            match seq.send(r) {
                Ok(_) => {
                    self.state = State::Sent;
                    return Ok(true);
                }
                Err(e) => refused = Some(e),
            }
        }
        match refused {
            Some(e) => Err(e),
            None => Ok(true),
        }
    }
}

/// The sales the service keeps, one file each.
pub struct Refunds {
    dir: PathBuf,
    /// By id.
    pub sales: BTreeMap<String, Sale>,
}

impl Refunds {
    /// Opens (or creates) the store under the service's data directory.
    pub fn open(data: &Path) -> Result<Refunds, Error> {
        let dir = data.join("refunds");
        let io = |e: std::io::Error| Error(format!("{}: {e}", dir.display()));
        std::fs::create_dir_all(&dir).map_err(io)?;
        let mut sales = BTreeMap::new();
        for e in std::fs::read_dir(&dir).map_err(io)? {
            let p = e.map_err(io)?.path();
            if p.extension().and_then(|x| x.to_str()) != Some("json") {
                continue;
            }
            // One unreadable file does not hold back the others' refunds.
            let read = std::fs::read(&p)
                .map_err(|e| Error(e.to_string()))
                .and_then(|b| serde_json::from_slice::<Value>(&b).map_err(|e| Error(e.to_string())))
                .and_then(|v| Sale::from_stored(&v));
            match read {
                Ok(s) => {
                    sales.insert(s.id.clone(), s);
                }
                Err(e) => eprintln!("paylock: {}: {e}: skipped", p.display()),
            }
        }
        Ok(Refunds { dir, sales })
    }

    fn save(&self, s: &Sale) -> Result<(), Error> {
        use std::io::Write;
        let io = |e: std::io::Error| Error(e.to_string());
        let to = self.dir.join(format!("{}.json", s.id));
        let tmp = self.dir.join(format!("{}.tmp", s.id));
        let mut f = std::fs::File::create(&tmp).map_err(io)?;
        f.write_all(s.to_stored().to_string().as_bytes())
            .map_err(io)?;
        // The wallet sends its lock on this answer: the refund must outlive a power cut.
        f.sync_all().map_err(io)?;
        std::fs::rename(&tmp, &to).map_err(io)?;
        std::fs::File::open(&self.dir)
            .and_then(|d| d.sync_all())
            .map_err(io)
    }

    /// Keeps a sale checked by [`Sale::from_request`]. One already kept stays as it is.
    pub fn add(
        &mut self,
        mut sale: Sale,
        client: &str,
        max: usize,
        per_client: usize,
    ) -> Result<bool, Error> {
        if self.sales.contains_key(&sale.id) {
            return Ok(false);
        }
        let open = |s: &&Sale| !s.state.ended();
        let all = self.sales.values().filter(open).count();
        let own = self
            .sales
            .values()
            .filter(open)
            .filter(|s| s.client == client)
            .count();
        if all >= max || (per_client > 0 && own >= per_client) {
            return Err(Error("the service keeps no more refunds now".into()));
        }
        sale.client = client.to_string();
        self.save(&sale)?;
        self.sales.insert(sale.id.clone(), sale);
        Ok(true)
    }

    fn forget(&mut self, id: &str) {
        self.sales.remove(id);
        let _ = std::fs::remove_file(self.dir.join(format!("{id}.json")));
    }
}

/// One pass over the sales due a look, the longest waiting first. The store is held only to
/// copy a sale out and put it back. An ended one is looked at every ten minutes, in case a
/// reorganization brings its lock back, and forgotten after `keep_days`.
pub fn tick(
    store: &std::sync::Mutex<Refunds>,
    seq: &SeqChain,
    btc: &BtcChain,
    keep_days: u64,
) -> usize {
    let lock = || store.lock().unwrap_or_else(|e| e.into_inner());
    let (start, now) = (Instant::now(), now_secs());
    let mut due: Vec<(u64, String)> = lock()
        .sales
        .values()
        .filter(|s| now >= s.looked + if s.state.ended() { 600 } else { EVERY })
        .map(|s| (s.looked, s.id.clone()))
        .collect();
    if due.is_empty() {
        return 0;
    }
    let Ok(btc_tip) = btc.tip() else { return 0 };
    due.sort();
    let mut worked = 0;
    for (_, id) in due {
        if start.elapsed() > PASS {
            break;
        }
        let Some(mut s) = lock().sales.get(&id).cloned() else {
            continue;
        };
        let before = s.to_stored();
        let keep = if s.state.ended() && now.saturating_sub(s.ended) > keep_days * 86400 {
            false
        } else {
            // A failed look is made again at the next turn.
            s.tick(seq, btc, btc_tip).unwrap_or(true)
        };
        s.looked = now;
        worked += 1;
        let mut st = lock();
        if !keep {
            st.forget(&id);
            continue;
        }
        if s.to_stored() != before {
            let _ = st.save(&s);
        }
        st.sales.insert(id, s);
    }
    worked
}
