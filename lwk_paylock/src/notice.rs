//! What a seller asks before it locks for a buyer who has not paid yet: is the bitcoin the
//! buyer will pay with its own, there, enough, and not set aside for another lock?
//!
//! A buyer who never pays holds a seller's asset for hours at no cost. With the notice
//! ([`lwk_wollet::btc::notice`]) one bitcoin output holds one lock at a time, whoever sells:
//! sellers show each other the notices they took, and each checks for itself, against its own
//! two nodes, those that name an output it is offered.
//!
//! The rules, for each output the buyer names:
//!
//! - set aside for a lock that is open: refused, and so is bitcoin that came from it since.
//!   Only what is younger than the open locks can have, so what confirmed before the oldest
//!   of them is settled without a look; the rest is followed back to that height, through
//!   [`Rules::trace`] transactions at most. Bitcoin that cannot be followed is refused only
//!   when the seller says that it is being flooded ([`Rules::surge`]);
//! - set aside for a lock that ended unpaid: refused for [`Rules::cooldown`], and so is what
//!   that swap's own cancel returned. Nothing further is followed;
//! - set aside for a lock that was paid: free, once the payment is in a block. Until then its
//!   change can still vanish.

use std::collections::{HashMap, HashSet, VecDeque};

use lwk_wollet::bitcoin::{Amount, OutPoint, ScriptBuf, Transaction, TxOut, Txid};
use lwk_wollet::btc::notice;
use lwk_wollet::btc::paylock::{self, hex_decode, PayLockTerms};
use lwk_wollet::elements::OutPoint as SeqOutPoint;
use serde_json::{json, Value};

use crate::{err, BtcChain, Error, SeqChain, TxStatus};

/// The most outputs a notice names: a payment of more inputs is too heavy for a proof.
pub const MAX_COINS: usize = 7;
/// The widest lock a notice counts for, in Bitcoin blocks from its floor to its deadline.
const MAX_SPAN: u32 = 144;
/// How far back an output's own transaction is looked at for the cancel of an ended swap.
const CANCEL_BLOCKS: u32 = 288;

/// One output a buyer sets aside, with its owner's signature.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Coin {
    /// The output.
    pub outpoint: OutPoint,
    /// [`notice::signature`], hex.
    pub sig: String,
}

/// A notice a seller took, as sellers show it to each other. Nothing in it is trusted.
#[derive(Debug, Clone)]
pub struct Notice {
    /// The key the maker signs its offers with, hex.
    pub maker: String,
    /// The lock's terms.
    pub terms: PayLockTerms,
    /// The lock, once it is sent.
    pub lock: Option<SeqOutPoint>,
    /// What the buyer set aside.
    pub coins: Vec<Coin>,
    /// When this seller first heard of it, in unix seconds.
    pub received: u64,
}

/// How strict a seller is. Every number is the seller's to set.
#[derive(Debug, Clone)]
pub struct Rules {
    /// The most transactions followed back, over all the outputs (25).
    pub trace: usize,
    /// How far back they are followed at most, in Bitcoin blocks (24).
    pub window: u32,
    /// Seconds an output stays refused after the deadline of a lock nobody paid (24 hours).
    pub cooldown: u64,
    /// Seconds a notice counts before its lock shows (two minutes).
    pub unlocked: u64,
    /// The seller has too many unpaid locks: refuse what cannot be followed.
    pub surge: bool,
}

impl Default for Rules {
    fn default() -> Self {
        Rules {
            trace: 25,
            window: 24,
            cooldown: 24 * 3600,
            unlocked: 120,
            surge: false,
        }
    }
}

/// Why a seller does not lock.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refusal {
    /// A word for the wallet: `bad_notice`, `utxo_spent`, `utxo_value`, `utxo_busy`,
    /// `utxo_unpaid`, `utxo_unknown`.
    pub code: &'static str,
    /// The output it is about.
    pub coin: Option<OutPoint>,
    /// When it may be tried again, in unix seconds, if that is known.
    pub until: Option<u64>,
    /// The same in words.
    pub why: String,
}

impl Refusal {
    fn new(code: &'static str, coin: Option<OutPoint>, why: impl Into<String>) -> Refusal {
        Refusal {
            code,
            coin,
            until: None,
            why: why.into(),
        }
    }

    /// As the `paylock` command answers it.
    pub fn to_json(&self) -> Value {
        json!({"code": self.code, "coin": self.coin.map(|c| c.to_string()), "until": self.until, "why": self.why})
    }
}

fn btc_outpoint(v: &Value) -> Result<OutPoint, Error> {
    let vout = v["vout"].as_u64().and_then(|n| u32::try_from(n).ok());
    let txid = v["txid"].as_str().and_then(|t| t.parse().ok());
    match (txid, vout) {
        (Some(t), Some(n)) => Ok(OutPoint::new(t, n)),
        _ => Err(Error("a bitcoin output is {txid, vout}".into())),
    }
}

/// Reads the outputs a buyer names: `[{txid, vout, sig}]`, each once.
pub fn coins(v: &Value) -> Result<Vec<Coin>, Error> {
    let list = v.as_array().map(Vec::as_slice).unwrap_or_default();
    if list.is_empty() || list.len() > MAX_COINS {
        return Err(Error(format!(
            "a notice names 1 to {MAX_COINS} bitcoin outputs"
        )));
    }
    let mut seen = HashSet::new();
    list.iter()
        .map(|c| {
            let outpoint = btc_outpoint(c)?;
            if !seen.insert(outpoint) {
                return Err(Error("the notice names an output twice".into()));
            }
            Ok(Coin {
                outpoint,
                sig: c["sig"].as_str().unwrap_or_default().to_string(),
            })
        })
        .collect()
}

impl Notice {
    /// Reads `{maker, terms, lock, coins, received}`.
    pub fn from_json(v: &Value) -> Result<Notice, Error> {
        let terms = PayLockTerms::from_json(&v["terms"])?;
        if terms.deadline - terms.floor > MAX_SPAN {
            return Err(Error(format!(
                "a lock of more than {MAX_SPAN} Bitcoin blocks"
            )));
        }
        Ok(Notice {
            maker: v["maker"].as_str().unwrap_or_default().to_string(),
            terms,
            lock: match v["lock"].as_str() {
                Some(l) if !l.is_empty() => Some(crate::outpoint(l)?),
                _ => None,
            },
            coins: coins(&v["coins"])?,
            received: v["received"].as_u64().unwrap_or(0),
        })
    }
}

/// Where the lock of a notice stands.
enum Lock {
    /// Its asset is held, or about to be.
    Open,
    /// Its asset went home, or to a buyer.
    Ended,
    /// It was never made, or is not the lock of these terms.
    None,
}

struct Judge<'a> {
    btc: &'a BtcChain,
    seq: &'a SeqChain,
    book: HashMap<OutPoint, Vec<&'a Notice>>,
    rules: &'a Rules,
    now: u64,
    tip: u32,
}

/// Says why a seller should not lock for a buyer who sets `coins` aside, if it should not.
/// `book` holds the notices it knows, its own open ones included. An error is a chain that
/// did not answer.
#[allow(clippy::too_many_arguments)]
pub fn judge(
    btc: &BtcChain,
    seq: &SeqChain,
    terms: &PayLockTerms,
    maker: &str,
    coins: &[Coin],
    book: &[Notice],
    rules: &Rules,
    now: u64,
) -> Result<Option<Refusal>, Error> {
    let tip = btc.tip()?;
    let mut by_coin: HashMap<OutPoint, Vec<&Notice>> = HashMap::new();
    for n in book {
        for c in &n.coins {
            by_coin.entry(c.outpoint).or_default().push(n);
        }
    }
    // What confirmed at or below this height is older than every open lock. Nobody's notice
    // pushes it further back than the seller's own window.
    let oldest = book
        .iter()
        .filter(|n| n.terms.deadline.saturating_add(rules.window) >= tip)
        .map(|n| n.terms.floor)
        .min()
        .unwrap_or(tip)
        .clamp(tip.saturating_sub(rules.window), tip);
    let j = Judge {
        btc,
        seq,
        book: by_coin,
        rules,
        now,
        tip,
    };
    let mut total = 0u64;
    let mut found = vec![];
    for c in coins {
        let op = c.outpoint;
        let Some((out, confs)) = btc.unspent(&op)? else {
            return Ok(Some(Refusal::new(
                "utxo_spent",
                Some(op),
                format!("the bitcoin output {op} is spent, or this maker's node does not know it"),
            )));
        };
        let m = notice::message(terms, &op, maker)?;
        if let Err(e) = notice::verify(&m, &out.script_pubkey, &c.sig) {
            return Ok(Some(Refusal::new("bad_notice", Some(op), e.to_string())));
        }
        total = total.saturating_add(out.value.to_sat());
        found.push((op, out, confs));
    }
    if total < terms.price_sat {
        return Ok(Some(Refusal::new(
            "utxo_value",
            None,
            format!(
                "the bitcoin set aside ({total} sat) is less than the price ({} sat)",
                terms.price_sat
            ),
        )));
    }
    let mut left = rules.trace;
    for (op, out, confs) in found {
        for n in j.book.get(&op).into_iter().flatten() {
            if let Some(r) = j.standing(n, &op, &out.script_pubkey, None)? {
                return Ok(Some(Refusal {
                    coin: Some(op),
                    ..r
                }));
            }
        }
        let height = (confs > 0).then(|| tip.saturating_sub(confs - 1));
        if let Some(r) = j.history(&op, height, oldest, &mut left)? {
            return Ok(Some(r));
        }
    }
    Ok(None)
}

impl Judge<'_> {
    /// Follows `op` back to the height below which nothing can come from an open lock.
    fn history(
        &self,
        op: &OutPoint,
        height: Option<u32>,
        oldest: u32,
        left: &mut usize,
    ) -> Result<Option<Refusal>, Error> {
        if self.book.is_empty() {
            return Ok(None);
        }
        let young = |h: Option<u32>| h.is_none_or(|h| h > oldest);
        if !young(height) && height.is_some_and(|h| self.tip - h > CANCEL_BLOCKS) {
            return Ok(None);
        }
        let unknown = |why: &str| {
            Ok(self.rules.surge.then(|| {
                Refusal::new(
                    "utxo_unknown",
                    Some(*op),
                    format!("this maker has many unpaid swaps now, and {why}"),
                )
            }))
        };
        let mut todo = VecDeque::from([(op.txid, height)]);
        let mut seen = HashSet::from([op.txid]);
        let mut first = true;
        while let Some((id, h)) = todo.pop_front() {
            let own = std::mem::take(&mut first);
            if !young(h) && !own {
                continue;
            }
            if *left == 0 {
                if !young(h) {
                    continue;
                }
                return unknown("the bitcoin moved too many times lately to be followed");
            }
            *left -= 1;
            let Some((tx, spent)) = self.btc.with_spent(&id, h)? else {
                if young(h) {
                    return unknown("where the bitcoin comes from cannot be read");
                }
                continue;
            };
            if tx.is_coinbase() {
                continue;
            }
            for (i, s) in tx.input.iter().zip(spent) {
                let from = i.previous_output;
                for n in self.book.get(&from).into_iter().flatten() {
                    let Some((out, _)) = &s else {
                        return unknown("where the bitcoin comes from cannot be read");
                    };
                    if let Some(r) =
                        self.standing(n, &from, &out.script_pubkey, Some((&tx, own)))?
                    {
                        return Ok(Some(Refusal {
                            coin: Some(*op),
                            ..r
                        }));
                    }
                }
                let ph = s.and_then(|x| x.1);
                // What an old transaction spends is older still.
                if young(h) && young(ph) && seen.insert(from.txid) {
                    todo.push_back((from.txid, ph));
                }
            }
        }
        Ok(None)
    }

    /// Whether notice `n` stands against `coin`, an output of its own (at `script`), or
    /// against what the transaction `by` made of it: `true` with it when the buyer names one
    /// of that transaction's own outputs.
    fn standing(
        &self,
        n: &Notice,
        coin: &OutPoint,
        script: &ScriptBuf,
        by: Option<(&Transaction, bool)>,
    ) -> Result<Option<Refusal>, Error> {
        // The owner's own word, for this very lock and maker.
        let signed = n.coins.iter().filter(|c| c.outpoint == *coin).any(|c| {
            notice::message(&n.terms, coin, &n.maker)
                .and_then(|m| notice::verify(&m, script, &c.sig))
                .is_ok()
        });
        if !signed {
            return Ok(None);
        }
        let lock = self.lock(n)?;
        if matches!(lock, Lock::None) {
            return Ok(None);
        }
        let (t, spk) = (&n.terms, n.terms.receive_script_pubkey());
        let to = t.deadline.min(self.tip);
        if to > t.floor
            && self
                .btc
                .paid_to(spk.as_bytes(), t.price_sat, t.floor + 1, to)?
                .is_some()
        {
            return Ok(None);
        }
        if matches!(lock, Lock::Open) {
            return Ok(Some(Refusal::new(
                "utxo_busy",
                None,
                "the bitcoin is set aside for a swap that is still open",
            )));
        }
        let own_cancel = |tx: &Transaction| {
            paylock::cancel_lock_time(t.deadline).is_ok_and(|l| l == tx.lock_time)
        };
        if by.is_some_and(|(tx, direct)| !direct || !own_cancel(tx)) {
            return Ok(None);
        }
        let until = self.btc.block_time(t.deadline)? + self.rules.cooldown;
        Ok((self.now < until).then(|| Refusal {
            until: Some(until),
            ..Refusal::new(
                "utxo_unpaid",
                None,
                "a swap this bitcoin was set aside for was never paid",
            )
        }))
    }

    fn lock(&self, n: &Notice) -> Result<Lock, Error> {
        let fresh = self.now < n.received.saturating_add(self.rules.unlocked);
        let waiting = if fresh { Lock::Open } else { Lock::None };
        let Some(lock) = n.lock else {
            return Ok(waiting);
        };
        let Some((tx, status)) = self.seq.tx(&lock.txid)? else {
            return Ok(waiting);
        };
        if tx.output.get(lock.vout as usize) != Some(&paylock::lock_txout(&n.terms)?) {
            return Ok(Lock::None);
        }
        Ok(match status {
            TxStatus::Mined(_) if !self.seq.unspent_in_chain(&lock)? => Lock::Ended,
            TxStatus::Mined(_) | TxStatus::Pooled => Lock::Open,
            _ => waiting,
        })
    }
}

/// An output a transaction spends, and the height it was mined at when that is known.
type Spent = Option<(TxOut, Option<u32>)>;

fn txout(v: &Value) -> Result<TxOut, Error> {
    let value = v.get("value").and_then(Value::as_f64);
    let spk = v.pointer("/scriptPubKey/hex").and_then(Value::as_str);
    let (Some(value), Some(spk)) = (value, spk) else {
        return Err(err("an output without its value or script"));
    };
    Ok(TxOut {
        value: Amount::from_btc(value).map_err(err)?,
        script_pubkey: ScriptBuf::from(hex_decode(spk)?),
    })
}

impl BtcChain {
    /// An output nobody spent, in the mempool either, and its confirmations.
    pub fn unspent(&self, o: &OutPoint) -> Result<Option<(TxOut, u32)>, Error> {
        self.gettxout(o, true)
    }

    fn gettxout(&self, o: &OutPoint, mempool: bool) -> Result<Option<(TxOut, u32)>, Error> {
        let v = self
            .rpc
            .call("gettxout", json!([o.txid.to_string(), o.vout, mempool]))?;
        if v.is_null() {
            return Ok(None);
        }
        let confs = v["confirmations"].as_u64().unwrap_or(0) as u32;
        Ok(Some((txout(&v)?, confs)))
    }

    /// The time of the best chain's block at `height`, in unix seconds.
    pub fn block_time(&self, height: u32) -> Result<u64, Error> {
        let h = self
            .rpc
            .call("getblockheader", json!([self.block_hash(height)?, true]))?;
        h["time"].as_u64().ok_or_else(|| err("time"))
    }

    /// A transaction and the outputs it spends. One in a block is read at its `height`, with
    /// what the block's undo data says of them, so the daemon needs no transaction index; one
    /// without a height is looked for in the mempool. `None` when it cannot be read.
    fn with_spent(
        &self,
        id: &Txid,
        height: Option<u32>,
    ) -> Result<Option<(Transaction, Vec<Spent>)>, Error> {
        let at = match height {
            Some(h) => json!(self.block_hash(h)?),
            None => Value::Null,
        };
        let v = match self
            .rpc
            .call("getrawtransaction", json!([id.to_string(), 2, at]))
        {
            Ok(v) => v,
            Err(crate::RpcError::Rpc { code: -5, .. }) => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        let hex = v["hex"].as_str().ok_or_else(|| err("hex"))?;
        let tx: Transaction =
            lwk_wollet::bitcoin::consensus::encode::deserialize(&hex_decode(hex)?).map_err(err)?;
        let tip = self.tip()?;
        let mut spent = vec![];
        for (n, i) in tx.input.iter().enumerate() {
            let p = &v["vin"][n]["prevout"];
            spent.push(if p.is_object() {
                Some((txout(p)?, p["height"].as_u64().map(|h| h as u32)))
            } else if tx.is_coinbase() {
                None
            } else {
                // Not in a block: what it spends is still unspent on the chain, or in the
                // mempool itself.
                match self.gettxout(&i.previous_output, false)? {
                    Some((o, confs)) => Some((o, Some(tip.saturating_sub(confs.max(1) - 1)))),
                    None => self.pooled_output(&i.previous_output)?.map(|o| (o, None)),
                }
            });
        }
        Ok(Some((tx, spent)))
    }

    fn pooled_output(&self, o: &OutPoint) -> Result<Option<TxOut>, Error> {
        let Some(hex) = self.mempool_tx(&o.txid.to_string())? else {
            return Ok(None);
        };
        let t: Transaction =
            lwk_wollet::bitcoin::consensus::encode::deserialize(&hex_decode(&hex)?).map_err(err)?;
        Ok(t.output.get(o.vout as usize).cloned())
    }
}
