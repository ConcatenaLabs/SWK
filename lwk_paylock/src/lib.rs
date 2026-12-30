//! The swap of a Sequentia asset for an ordinary on-chain bitcoin payment, over
//! the chains: what [`lwk_wollet::btc::paylock`] cannot do without I/O.
//!
//! - [`Rpc`]: a JSON-RPC client for a Sequentia node and a Bitcoin daemon.
//! - [`SeqChain`] and [`BtcChain`]: the reads a swap needs from each chain.
//! - [`complete_claim`]: a signed claim completed with a proof of the buyer's
//!   payment, linked to the lowest anchor the Sequentia chain recorded at or
//!   above the payment.
//! - [`refused_for_weight`]: which of the node's refusals of a completed claim depend
//!   on the payment it proves, and which wait on the chain.
//! - [`activation`]: whether the node's next block is under the rule the lock needs.
//! - [`service`]: the completion service, which holds a buyer's signed claims and
//!   cancel and carries the swap to its end with nobody online.
//!
//! A node used here must watch Bitcoin (`-validateanchor=1`) and keep a
//! transaction index (`-txindex=1`): a node that takes anchors on trust can be
//! shown a claim on a payment that is in no Bitcoin block, and must not be used
//! to decide that a swap is complete.

pub mod http;
pub mod notice;
pub mod refunds;
pub mod service;

use std::time::Duration;

use std::time::Instant;

use lwk_wollet::bitcoin;
use lwk_wollet::btc::paylock::{
    self, attach_proof, check_lock, fee_pot_vout, hex_decode, hex_encode, payment_state, FeeSource,
    LockFacts, PayLockTerms, PaymentProof, PaymentState, ProofSource,
};
use lwk_wollet::elements::encode::{deserialize, serialize};
use lwk_wollet::elements::{confidential, AssetId, OutPoint, Transaction, TxOut, Txid};
use serde_json::{json, Value};

/// An error of this crate: a message a product can show or log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Error(pub String);

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Error {}

impl From<lwk_wollet::Error> for Error {
    fn from(e: lwk_wollet::Error) -> Self {
        Error(e.to_string())
    }
}

fn err(m: impl std::fmt::Display) -> Error {
    Error(m.to_string())
}

/// What a JSON-RPC call returned when it failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RpcError {
    /// The server answered with an error.
    Rpc {
        /// Its code.
        code: i32,
        /// Its message.
        message: String,
    },
    /// The server could not be reached or answered something unreadable.
    Transport(String),
}

impl std::fmt::Display for RpcError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RpcError::Rpc { code, message } => write!(f, "{message} (code {code})"),
            RpcError::Transport(m) => write!(f, "{m}"),
        }
    }
}

impl From<RpcError> for Error {
    fn from(e: RpcError) -> Self {
        Error(e.to_string())
    }
}

/// A JSON-RPC client.
pub struct Rpc {
    client: jsonrpc::Client,
}

impl Rpc {
    /// A client of `url` (`http://host:port`, optionally with a `/wallet/<name>` path).
    pub fn new(url: &str, user: &str, pass: &str) -> Result<Self, Error> {
        Self::with_timeout(url, user, pass, Duration::from_secs(60))
    }

    /// A client whose every call gives up after `timeout`.
    pub fn with_timeout(
        url: &str,
        user: &str,
        pass: &str,
        timeout: Duration,
    ) -> Result<Self, Error> {
        let t = jsonrpc::simple_http::SimpleHttpTransport::builder()
            .url(url)
            .map_err(|e| err(format!("RPC url: {e}")))?
            .auth(user, Some(pass))
            .timeout(timeout)
            .build();
        Ok(Rpc {
            client: jsonrpc::Client::with_transport(t),
        })
    }

    /// Calls `method` with positional `params`.
    pub fn call(&self, method: &str, params: Value) -> Result<Value, RpcError> {
        let raw = serde_json::value::to_raw_value(&params)
            .map_err(|e| RpcError::Transport(e.to_string()))?;
        match self.client.call::<Value>(method, Some(&raw)) {
            Ok(v) => Ok(v),
            Err(jsonrpc::Error::Rpc(e)) => Err(RpcError::Rpc {
                code: e.code,
                message: e.message,
            }),
            Err(e) => Err(RpcError::Transport(e.to_string())),
        }
    }
}

fn rev32(h: &str) -> Result<[u8; 32], Error> {
    let mut b: [u8; 32] = hex_decode(h)?
        .try_into()
        .map_err(|_| err("a 32-byte hash was expected"))?;
    b.reverse();
    Ok(b)
}

fn header80(h: &str) -> Result<[u8; 80], Error> {
    hex_decode(h)?
        .try_into()
        .map_err(|_| err("an 80-byte header was expected"))
}

fn u32_of(v: &Value, k: &str) -> Result<u32, Error> {
    v.get(k)
        .and_then(Value::as_u64)
        .and_then(|n| u32::try_from(n).ok())
        .ok_or_else(|| err(format!("the node's answer has no {k}")))
}

// ----------------------------------------------------------------- Sequentia

/// A Sequentia block's height and anchor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Anchored {
    /// The Sequentia height.
    pub height: u32,
    /// Its Bitcoin anchor height.
    pub anchor_height: u32,
    /// Its Bitcoin anchor hash, in internal byte order.
    pub anchor_hash: [u8; 32],
}

/// Where a Sequentia transaction stands on a node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TxStatus {
    /// Unknown to the node, neither pooled nor in the active chain.
    Unknown,
    /// In the mempool.
    Pooled,
    /// In a block of the active chain, at this height.
    Mined(u32),
}

/// The reads a swap needs from a Sequentia node.
pub struct SeqChain {
    /// The node's RPC.
    pub rpc: Rpc,
    /// Whether an answer without `posfinal` is read by the finalized height alone. Off
    /// ([`SeqChain::new`]), such an answer shows nothing final: an older node, or a proxy
    /// that drops the field, would otherwise skip every check that comes with it. On, for a
    /// chain below the height its finality proofs start at, whose node has none to report.
    /// It never loosens the reading of an answer that has the field.
    pub allow_unreported_finality: bool,
}

fn chain_allows_finality(v: &Value) -> bool {
    v["anchorstatus"].as_str() == Some("standing")
        && v["unresolvedconflict"].as_bool() == Some(false)
        && v["chain_operational"].as_bool() == Some(true)
}

/// What a block's header says of its finality.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Finality {
    /// Proved final, on a chain in order.
    Proved,
    /// Reported, and not final.
    NotProved,
    /// Not reported: the answer has no `posfinal`.
    Unreported,
}

fn finalized_height_from(v: &Value, allow_unreported: bool) -> u32 {
    let readable = match &v["posfinal"] {
        Value::Null => allow_unreported,
        // An unproved tip can still report a finalized ancestor.
        Value::Bool(_) => chain_allows_finality(v),
        _ => false,
    };
    if !readable {
        return 0;
    }
    v.get("finalized_height")
        .and_then(Value::as_i64)
        .unwrap_or(-1)
        .max(0) as u32
}

// The proof must belong to the block containing the claim.
fn block_finality(h: &Value) -> Finality {
    let proved = h["posfinal"].as_bool() == Some(true)
        && chain_allows_finality(h)
        && h["anchordepth"].as_i64().is_some_and(|d| d >= 1);
    match &h["posfinal"] {
        Value::Null => Finality::Unreported,
        _ if proved => Finality::Proved,
        _ => Finality::NotProved,
    }
}

impl SeqChain {
    /// The reads over `rpc`, taking nothing as final that the node does not report as
    /// proved ([`SeqChain::allow_unreported_finality`] off).
    pub fn new(rpc: Rpc) -> Self {
        SeqChain {
            rpc,
            allow_unreported_finality: false,
        }
    }

    /// The active chain's height.
    pub fn height(&self) -> Result<u32, Error> {
        let v = self.rpc.call("getblockcount", json!([]))?;
        v.as_u64()
            .map(|n| n as u32)
            .ok_or_else(|| err("getblockcount"))
    }

    /// The block at `height` of the active chain, with its anchor.
    pub fn at(&self, height: u32) -> Result<Anchored, Error> {
        let hash = self.rpc.call("getblockhash", json!([height]))?;
        let h = self.rpc.call("getblockheader", json!([hash, true]))?;
        Ok(Anchored {
            height,
            anchor_height: u32_of(&h, "anchorheight")?,
            anchor_hash: rev32(
                h.get("anchorhash")
                    .and_then(Value::as_str)
                    .ok_or_else(|| err("anchorhash"))?,
            )?,
        })
    }

    /// The tip's anchor height, from which the floor `F` of a lock built now is taken
    /// ([`paylock::floor_for`]).
    pub fn tip_anchor(&self) -> Result<u32, Error> {
        Ok(self.at(self.height()?)?.anchor_height)
    }

    /// The first block of the active chain anchored at Bitcoin height `h` or above:
    /// the block that records the lowest anchor a proof of a payment at `h` links to.
    /// Anchor heights never fall along a chain, so a binary search finds it.
    pub fn first_anchored_at(&self, h: u32) -> Result<Option<Anchored>, Error> {
        let tip = self.height()?;
        if self.at(tip)?.anchor_height < h {
            return Ok(None);
        }
        let (mut lo, mut hi) = (0u32, tip);
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            if self.at(mid)?.anchor_height >= h {
                hi = mid;
            } else {
                lo = mid + 1;
            }
        }
        Ok(Some(self.at(lo)?))
    }

    /// The chain's genesis hash, which every signature commits to.
    pub fn genesis(&self) -> Result<lwk_wollet::elements::BlockHash, Error> {
        let v = self.rpc.call("getblockhash", json!([0]))?;
        v.as_str()
            .ok_or_else(|| err("getblockhash"))?
            .parse()
            .map_err(err)
    }

    /// A transaction as the node knows it, and where it stands.
    pub fn tx(&self, txid: &Txid) -> Result<Option<(Transaction, TxStatus)>, Error> {
        Ok(self
            .tx_with_finality(txid)?
            .map(|(tx, status, _)| (tx, status)))
    }

    fn tx_with_finality(
        &self,
        txid: &Txid,
    ) -> Result<Option<(Transaction, TxStatus, Finality)>, Error> {
        match self
            .rpc
            .call("getrawtransaction", json!([txid.to_string(), true]))
        {
            Ok(v) => {
                let hex = v
                    .get("hex")
                    .and_then(Value::as_str)
                    .ok_or_else(|| err("hex"))?;
                let tx: Transaction = deserialize(&hex_decode(hex)?).map_err(err)?;
                let (status, finality) = match v.get("blockhash").and_then(Value::as_str) {
                    None => (TxStatus::Pooled, Finality::NotProved),
                    Some(bh) => {
                        let h = self.rpc.call("getblockheader", json!([bh, true]))?;
                        let conf = h.get("confirmations").and_then(Value::as_i64).unwrap_or(-1);
                        if conf < 1 {
                            (TxStatus::Unknown, Finality::NotProved)
                        } else {
                            (TxStatus::Mined(u32_of(&h, "height")?), block_finality(&h))
                        }
                    }
                };
                Ok(Some((tx, status, finality)))
            }
            Err(RpcError::Rpc { code: -5, .. }) => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    /// Where a transaction stands.
    pub fn status(&self, txid: &Txid) -> Result<TxStatus, Error> {
        Ok(self.tx(txid)?.map(|(_, s)| s).unwrap_or(TxStatus::Unknown))
    }

    /// `C`: the anchor height of the block that created a coin; `None` while unconfirmed.
    pub fn coin_anchor(&self, txid: &Txid) -> Result<Option<u32>, Error> {
        match self.status(txid)? {
            TxStatus::Mined(h) => Ok(Some(self.at(h)?.anchor_height)),
            _ => Ok(None),
        }
    }

    /// Whether an output is unspent on the active chain or by the mempool.
    pub fn unspent(&self, op: &OutPoint) -> Result<bool, Error> {
        let v = self
            .rpc
            .call("gettxout", json!([op.txid.to_string(), op.vout, true]))?;
        Ok(!v.is_null())
    }

    /// Whether an output is unspent in the active chain, whatever the mempool holds.
    pub fn unspent_in_chain(&self, op: &OutPoint) -> Result<bool, Error> {
        let v = self
            .rpc
            .call("gettxout", json!([op.txid.to_string(), op.vout, false]))?;
        Ok(!v.is_null())
    }

    /// An output exactly as its transaction carries it, while it is unspent (in the
    /// active chain and by the mempool).
    pub fn txout(&self, op: &OutPoint) -> Result<Option<TxOut>, Error> {
        if !self.unspent(op)? {
            return Ok(None);
        }
        Ok(self
            .tx(&op.txid)?
            .and_then(|(tx, _)| tx.output.get(op.vout as usize).cloned()))
    }

    /// Whether this node values a fee paid in `asset` (`getfeeassetinfo`'s `accepted`:
    /// listed and priced above zero). A node mirrors the price server block producers
    /// follow, so this is the buyer's best reading of what producers accept. Anything the
    /// node does not answer counts as not accepted.
    pub fn fee_asset_accepted(&self, asset: &AssetId) -> Result<bool, Error> {
        let hex = asset.to_string();
        let v = self.rpc.call("getfeeassetinfo", json!([hex]))?;
        Ok(v.get(&hex)
            .and_then(|e| e.get("accepted"))
            .and_then(Value::as_bool)
            .unwrap_or(false))
    }

    /// The rate a node values `asset` at (`getfeeassetinfo`'s `rate`), when it accepts it.
    pub fn fee_asset_rate(&self, asset: &AssetId) -> Result<Option<u64>, Error> {
        let hex = asset.to_string();
        let v = self.rpc.call("getfeeassetinfo", json!([hex]))?;
        let e = v.get(&hex);
        if !e
            .and_then(|e| e.get("accepted"))
            .and_then(Value::as_bool)
            .unwrap_or(false)
        {
            return Ok(None);
        }
        Ok(e.and_then(|e| e.get("rate")).and_then(Value::as_u64))
    }

    /// The node's fee floors ([`Floors`]): its mempool's floor (`getmempoolinfo`) and the
    /// rate of every fee asset it accepts (`getfeeassetinfo`). Two calls, whatever the
    /// number of jobs.
    pub fn floors(&self) -> Result<Floors, Error> {
        let m = self.rpc.call("getmempoolinfo", json!([]))?;
        let per_k = |k: &str| {
            m.get(k)
                .and_then(Value::as_f64)
                .map(|b| (b * 1e8).round() as u64)
                .unwrap_or(0)
        };
        let rate = per_k("mempoolminfee").max(per_k("minrelaytxfee"));
        let v = self.rpc.call("getfeeassetinfo", json!([]))?;
        let mut rates = std::collections::HashMap::new();
        for (k, e) in v.as_object().into_iter().flatten() {
            if e.get("accepted").and_then(Value::as_bool) != Some(true) {
                continue;
            }
            if let (Ok(a), Some(r)) = (k.parse::<AssetId>(), e.get("rate").and_then(Value::as_u64))
            {
                rates.insert(a, r);
            }
        }
        Ok(Floors {
            known: true,
            rate,
            rates,
        })
    }

    /// The highest height the node holds final (`getposfinality`); 0 when the answer does
    /// not report `posfinal`, unless [`SeqChain::allow_unreported_finality`].
    pub fn finalized_height(&self) -> Result<u32, Error> {
        let v = self.rpc.call("getposfinality", json!([]))?;
        Ok(finalized_height_from(&v, self.allow_unreported_finality))
    }

    /// Submits a transaction. A transaction the node already pools under the same id
    /// counts as submitted. It is sent with no fee ceiling (`maxfeerate` 0): what the
    /// service sends carries a fee its signer fixed, which nothing here can lower, so the
    /// RPC's default ceiling (0.1 per 1,000 vbytes) could only refuse a claim the node
    /// takes, the top tier of any swap worth more than a few dozen reference units.
    pub fn send(&self, tx: &Transaction) -> Result<Txid, Error> {
        match self
            .rpc
            .call("sendrawtransaction", json!([hex_encode(&serialize(tx)), 0]))
        {
            Ok(v) => v
                .as_str()
                .ok_or_else(|| err("sendrawtransaction"))?
                .parse()
                .map_err(err),
            Err(RpcError::Rpc { message, .. })
                if message.contains("txn-already-in-mempool")
                    || message.contains("txn-same-nonwitness-data-in-mempool")
                    || message.contains("txn-already-known") =>
            {
                Ok(tx.txid())
            }
            Err(e) => Err(e.into()),
        }
    }

    /// Whether the node takes its chain for live and up to date (`getposfinality`).
    pub fn live(&self) -> Result<bool, Error> {
        let v = self.rpc.call("getposfinality", json!([]))?;
        Ok(v["anchorstatus"].as_str() == Some("standing")
            && v["chain_operational"].as_bool() == Some(true))
    }

    /// A block's header as the node reports it, finality fields included.
    fn header(&self, hash: &str) -> Result<Value, Error> {
        Ok(self.rpc.call("getblockheader", json!([hash, true]))?)
    }

    /// Why the chains do not let a buyer pay against this mined lock (section 8.2, step 3),
    /// in words a wallet can show; empty when they do. It reads the lock's block, its child
    /// and the tip from this node, the lock's anchor from the buyer's own Bitcoin daemon,
    /// and the lock's unburied ancestry. What cannot be read counts against the lock.
    pub fn lock_reasons(
        &self,
        btc: &BtcChain,
        lock: &Txid,
        asset: &AssetId,
    ) -> Result<Vec<String>, Error> {
        let v = self
            .rpc
            .call("getrawtransaction", json!([lock.to_string(), true]))?;
        let Some(hash) = v.get("blockhash").and_then(Value::as_str) else {
            return Ok(vec![
                "the lock is not in a block of the active chain: wait until it is mined".into(),
            ]);
        };
        let block = self.header(hash)?;
        let child = match block.get("nextblockhash").and_then(Value::as_str) {
            Some(next) => Some(self.header(next)?),
            None => None,
        };
        let tip = self.rpc.call("getposfinality", json!([]))?;
        let anchor = u32_of(&block, "anchorheight")?;
        let btc_tip = btc.tip()?;
        let btc_hash = if anchor <= btc_tip {
            btc.rpc
                .call("getblockhash", json!([anchor]))?
                .as_str()
                .map(String::from)
        } else {
            None
        };
        let mut why = lock_block_reasons(&block, child.as_ref(), &tip, btc_hash.as_deref());
        why.extend(self.ancestry_reason(
            &mut Ancestry::default(),
            lock,
            btc_tip,
            Some(asset),
            LOCK_ANCESTRY_BUDGET,
        )?);
        Ok(why)
    }

    /// Which of these mined transactions a buyer would refuse a lock funded from, and why: the
    /// ancestry check of [`SeqChain::lock_reasons`]. A seller of `asset` runs it on the
    /// transactions its coins come from before it locks. The ones that pass, pass together:
    /// a buyer examines the ancestry of all the lock's coins as one.
    pub fn funding_reasons(
        &self,
        btc: &BtcChain,
        txids: &[Txid],
        asset: Option<&AssetId>,
    ) -> Result<std::collections::BTreeMap<String, String>, Error> {
        let btc_tip = btc.tip()?;
        let mut seen = Ancestry::default();
        let mut refused = std::collections::BTreeMap::new();
        for t in txids {
            let room = LOCK_ANCESTRY_BUDGET - LOCK_ANCESTRY_SPARE;
            if let Some(why) = self.ancestry_reason(&mut seen, t, btc_tip, asset, room)? {
                refused.insert(t.to_string(), why);
            }
        }
        Ok(refused)
    }

    /// The assets whose issuer can freeze them (`getsupervisedassets`).
    pub fn supervised_assets(&self) -> Result<std::collections::HashSet<AssetId>, Error> {
        let v = self.rpc.call("getsupervisedassets", json!([]))?;
        v.as_array()
            .ok_or_else(|| err("getsupervisedassets"))?
            .iter()
            .map(|e| {
                e["asset"]
                    .as_str()
                    .and_then(|a| a.parse().ok())
                    .ok_or_else(|| err("getsupervisedassets"))
            })
            .collect()
    }

    /// Reads a mined transaction, and whether its block is buried; the reason when it is not
    /// in a block of the active chain.
    fn ancestor(
        &self,
        a: &mut Ancestry,
        txid: &Txid,
        btc_tip: u32,
    ) -> Result<Option<String>, Error> {
        let v = self
            .rpc
            .call("getrawtransaction", json!([txid.to_string(), true]))?;
        let gone = || format!("the lock's ancestor {txid} is not in a block of the active chain");
        let Some(hash) = v.get("blockhash").and_then(Value::as_str) else {
            return Ok(Some(gone()));
        };
        let anchor = match a.anchors.get(hash) {
            Some(h) => *h,
            None => {
                let h = self.header(hash)?;
                if h.get("confirmations").and_then(Value::as_i64).unwrap_or(-1) < 1 {
                    return Ok(Some(gone()));
                }
                let at = u32_of(&h, "anchorheight")?;
                a.anchors.insert(hash.to_string(), at);
                at
            }
        };
        let hex = v
            .get("hex")
            .and_then(Value::as_str)
            .ok_or_else(|| err("hex"))?;
        let tx: Transaction = deserialize(&hex_decode(hex)?).map_err(err)?;
        let buried = btc_tip.saturating_sub(anchor) >= LOCK_ANCESTRY_DEPTH;
        a.txs.insert(*txid, (tx, buried));
        Ok(None)
    }

    /// Why the unburied ancestry of `root` (it and every ancestor in a block anchored
    /// fewer than [`LOCK_ANCESTRY_DEPTH`] Bitcoin blocks below Bitcoin's tip) makes a lock of
    /// `asset` not payable: it holds a transaction a Bitcoin reorganization can make fail for
    /// good, or that the issuer of another asset can stop after one; or it could not be
    /// examined whole, with what `a` passed already, in `budget` transactions.
    fn ancestry_reason(
        &self,
        a: &mut Ancestry,
        root: &Txid,
        btc_tip: u32,
        asset: Option<&AssetId>,
        budget: usize,
    ) -> Result<Option<String>, Error> {
        let mut todo = vec![*root];
        let mut seen = std::collections::HashSet::new();
        let mut spends = vec![];
        let fails = |class: &str, txid: &Txid| {
            Ok(Some(format!(
                "the lock is funded from a transaction that a Bitcoin reorganization can make \
                 fail for good ({class} {txid}), and with it the lock"
            )))
        };
        while let Some(txid) = todo.pop() {
            if a.passed.contains(&txid) || !seen.insert(txid) {
                continue;
            }
            if a.passed.len() + seen.len() > budget || a.txs.len() > 2 * LOCK_ANCESTRY_BUDGET {
                return Ok(Some(format!(
                    "the lock's recent ancestry is larger than this check examines \
                     ({budget} transactions): a lock funded from older coins passes"
                )));
            }
            if !a.txs.contains_key(&txid) {
                if let Some(why) = self.ancestor(a, &txid, btc_tip)? {
                    return Ok(Some(why));
                }
            }
            let (tx, buried) = &a.txs[&txid];
            if *buried {
                continue;
            }
            if let Some(class) = reorg_fragile(tx) {
                return fails(class, &txid);
            }
            if a.supervised.is_none() {
                a.supervised = Some(self.supervised_assets()?);
            }
            if let Some(other) = freezable(tx, a.supervised.as_ref().expect("read"), asset) {
                return Ok(Some(format!(
                    "the lock is funded from a recent transaction ({txid}) that moves the asset \
                     {other}, whose issuer can freeze it, and with it the lock"
                )));
            }
            spends.extend(tx.input.iter().map(|i| i.previous_output));
            todo.extend(tx.input.iter().map(|i| i.previous_output.txid));
        }
        // A spend of a record answers to rules the record sets: heights, rounds, keys that
        // rotate. One that was valid may not be again.
        for o in spends {
            let spent = a.txs.get(&o.txid);
            if spent
                .and_then(|(t, _)| t.output.get(o.vout as usize))
                .is_some_and(|out| is_record(out.script_pubkey.as_bytes()))
            {
                return fails("stake or issuer record spent, of", &o.txid);
            }
        }
        a.passed.extend(seen);
        Ok(None)
    }
}

/// What ancestry checks have read, so that coins with common ancestors are read once.
#[derive(Default)]
struct Ancestry {
    /// The transactions read, and whether each is buried.
    txs: std::collections::HashMap<Txid, (Transaction, bool)>,
    /// The anchor height of each block read.
    anchors: std::collections::HashMap<String, u32>,
    /// The transactions examined for coins that passed.
    passed: std::collections::HashSet<Txid>,
    supervised: Option<std::collections::HashSet<AssetId>>,
}

/// An asset other than `sold` that this transaction moves and whose issuer can freeze it.
/// What it spends, it pays out or burns, so its outputs name them all; a freezable asset is
/// never blinded. The asset sold is the buyer's own choice of issuer.
pub fn freezable(
    tx: &Transaction,
    supervised: &std::collections::HashSet<AssetId>,
    sold: Option<&AssetId>,
) -> Option<AssetId> {
    tx.output
        .iter()
        .filter_map(|o| o.asset.explicit())
        .find(|a| Some(a) != sold && supervised.contains(a))
}

/// How many Bitcoin blocks below Bitcoin's tip an ancestor's anchor must be for a buyer to
/// take the ancestor as settled: beyond a reorganization of six blocks.
pub const LOCK_ANCESTRY_DEPTH: u32 = 7;
/// The most transactions of a lock's ancestry a buyer examines; a larger one is not payable.
pub const LOCK_ANCESTRY_BUDGET: usize = 1_000;
/// What a seller leaves of it for the lock itself and coins its wallet adds.
const LOCK_ANCESTRY_SPARE: usize = 50;

/// Whether a script is a record of the chain's own: a push of a marker that begins with
/// `SEQ` (`SEQDEL`, `SEQPAY`, `SEQPOT`, `SEQRND`, `SEQUNBOND`, `SEQSUP`, `SEQFRZ`) and
/// `OP_DROP`. The opening alone decides, so one this crate does not know counts too.
fn is_record(s: &[u8]) -> bool {
    let n = s.first().map_or(0, |n| usize::from(*n));
    (4..=16).contains(&n) && s.get(1..4) == Some(b"SEQ") && s.get(1 + n) == Some(&0x75)
}

/// A staking key's statement beside the output it authorizes (`OP_RETURN "SEQBLS"` or
/// `"SEQREC"`), good up to a height of its own.
fn is_expiring_statement(s: &[u8]) -> bool {
    s.starts_with(b"\x6a\x06SEQBLS") || s.starts_with(b"\x6a\x06SEQREC")
}

/// What makes a transaction one that a Bitcoin reorganization can make fail for good, so
/// that nothing funded from it comes back either: a block's own reward, which exists only in
/// that block; a peg-in or a payment-proof claim, which stand on a Bitcoin transaction; and
/// a stake or issuer record, whose authorization expires or falls with a key. The spend of
/// a record is caught where the walk reads what it spends.
fn reorg_fragile(tx: &Transaction) -> Option<&'static str> {
    if tx.is_coinbase() {
        return Some("block reward");
    }
    for i in &tx.input {
        if i.is_pegin {
            return Some("peg-in");
        }
        if !i.witness.pegin_witness.is_empty() {
            return Some("payment-proof claim");
        }
    }
    tx.output
        .iter()
        .map(|o| o.script_pubkey.as_bytes())
        .any(|s| is_record(s) || is_expiring_statement(s))
        .then_some("stake record")
}

/// Why the lock's block does not let a buyer pay yet, from the node's own reports (section
/// 8.2, step 3). `block` and `child` are `getblockheader`'s answers for the lock's block and
/// the block after it, `tip` is `getposfinality`'s, and `btc_hash` is the hash the buyer's
/// Bitcoin daemon has on its best chain at the lock's anchor height.
///
/// The certified child tells the lock's block apart from a sibling another set of signers
/// certified, which Bitcoin depth cannot. It is read from `posstatus`: `poscertified` is
/// always false once explicit finality is active. A field the node does not report counts
/// against the lock.
pub fn lock_block_reasons(
    block: &Value,
    child: Option<&Value>,
    tip: &Value,
    btc_hash: Option<&str>,
) -> Vec<String> {
    let mut why = vec![];
    let on_chain = |h: &Value| h["confirmations"].as_i64().is_some_and(|c| c >= 1);
    if !on_chain(block) {
        why.push("the lock is not in a block of the active chain: wait until it is mined".into());
        return why;
    }
    let certified = child.is_some_and(|c| {
        on_chain(c)
            && c["previousblockhash"].is_string()
            && c["previousblockhash"] == block["hash"]
            && matches!(c["posstatus"].as_str(), Some("certified" | "final"))
    });
    if !certified {
        why.push(
            "the block after the lock's is not certified yet: wait for the committee to certify it"
                .into(),
        );
    }
    if tip["unresolvedconflict"].as_bool() != Some(false) {
        why.push(
            "the node reports a finality conflict, or does not report whether there is one".into(),
        );
    }
    if tip["anchorstatus"].as_str() != Some("standing")
        || tip["chain_operational"].as_bool() != Some(true)
    {
        // An operator's fault, and the one a new node shows: name it.
        why.push(if tip["peers_synced"].as_bool() == Some(false) {
            "the Sequentia node is still syncing or has too few outgoing connections to vouch for its view (a public network needs 4)"
                .into()
        } else {
            "the Sequentia chain is not live in this node's view (stalled, out of sync, or its anchor not standing)"
                .into()
        });
    }
    match (block["anchorhash"].as_str(), btc_hash) {
        (Some(a), Some(b)) if a == b => {}
        _ => why.push(
            "the lock's anchor is not on Bitcoin's best chain in your Bitcoin node's view".into(),
        ),
    }
    why
}

// ------------------------------------------------------------------- Bitcoin

/// The reads a swap needs from a Bitcoin daemon. They follow the daemon's best chain.
pub struct BtcChain {
    /// The daemon's RPC.
    pub rpc: Rpc,
}

/// A transaction found in a block of Bitcoin's best chain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Found {
    /// The block's height.
    pub height: u32,
    /// The block's hash, in display order.
    pub block: String,
    /// The transaction's id.
    pub txid: String,
}

/// How far a search for a payment has read Bitcoin's best chain, kept between ticks.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct PaymentScan {
    /// The last block read: its height and hash.
    pub scanned: Option<(u32, String)>,
    /// The payment's block, once found: the transaction the buyer named, or any
    /// transaction that spends the payment's coins and pays the receiving script at
    /// least the price (a fee bump of the payment, whatever its id).
    pub found: Option<Found>,
    /// The first confirmed spend of the payment's coins that does not pay the receiving
    /// script the price (the buyer's cancel, or any other): the payment can no longer be
    /// mined.
    pub cancel: Option<Found>,
    /// For [`BtcChain::scan_lock`]: the first transaction paying the receiving script at
    /// least the price mined after `D`, which opens nothing.
    pub late: Option<Found>,
    /// For [`BtcChain::scan_lock`]: the first transaction mined in the lock's heights that
    /// pays the receiving script at least the price but that no proof can carry (see
    /// [`provable`]). It opens nothing, so it is passed over: shown, never a candidate.
    pub unprovable: Option<Found>,
    /// For [`BtcChain::scan_lock`]: every transaction mined in the lock's heights that pays
    /// the receiving script at least the price in a form a proof can carry. Each may be the
    /// swap's payment; none is until the node accepts a claim proving it (`found`).
    pub candidates: Vec<Candidate>,
    /// Candidates whose completed claim the node refused at every tier for the claim's
    /// own weight, keyed by transaction and block. A reorganization clears them, and each
    /// is tried again once what refused it can have changed (see [`Passed`]).
    pub passed: Vec<Passed>,
}

/// A transaction that pays the receiving script at least the price, mined in the lock's
/// heights, in a form a proof can carry: a candidate for the swap's payment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Candidate {
    /// Where it is.
    pub at: Found,
    /// Whether it spends the coins of a payment the service holds: one handed over.
    pub held: bool,
    /// The lightest proof of it, in bytes: its block's merkle depth and no linking header.
    pub min_proof: usize,
}

/// A candidate passed over: the node refused the claim proving it, at every tier the
/// buyer signed, for the claim's weight (its fee rate below the node's floor, or its size
/// above the standard limit), or no tier pays its fee in an asset the node accepts. A claim
/// proving a payment that needs as heavy a proof or heavier is refused alike, so every
/// candidate whose lightest proof is at least `proof` bytes is passed over with it.
///
/// It is tried again only once what refused it can have changed ([`Passed::retry_due`]):
/// for a tier refused for its fee rate, the node's floors read differently in any way from
/// the reading it was refused at; for a tier refused because the node's mempool was full,
/// that too, or a Sequentia block mined since, which frees room ([`Refusal::due`]); or an
/// asset no tier could pay in became accepted. No arithmetic on the refusal's figures
/// decides it. A block arriving changes no floor, so it never brings back a candidate
/// refused for its fee rate alone; a reorganization of either chain clears every one, and
/// so does one of Sequentia that the service did not see (it was stopped): `seq`, the
/// Sequentia block the candidate was passed over at, is checked against the node's best
/// chain when the service starts.
#[derive(Debug, Clone, PartialEq)]
pub struct Passed {
    /// The candidate.
    pub at: Found,
    /// The size of the proof the node refused, in bytes.
    pub proof: usize,
    /// The node's refusal.
    pub why: String,
    /// Bitcoin's tip when it was passed over.
    pub tip: u32,
    /// Sequentia's tip when it was passed over, by its block's hash; `None` when it could
    /// not be read. A candidate whose block is no longer on the node's best chain when the
    /// service starts, or that has none, is tried again.
    pub seq: Option<String>,
    /// What brings it back.
    pub retry: Retry,
}

/// What brings a candidate passed over back ([`Passed`]).
#[derive(Debug, Clone, PartialEq)]
pub enum Retry {
    /// Refused for the claim's fee rate, or for want of room in the node's mempool, at the
    /// tiers of `refused`, and not tried in the assets of `untried` (the node did not accept
    /// them): tried again once one of the first is due ([`Refusal::due`]), or one of the
    /// second is accepted.
    Floor {
        /// The refusal of each tier refused for its fee rate or for want of room.
        refused: Vec<Refusal>,
        /// The claims' fee assets the node did not accept.
        untried: Vec<AssetId>,
    },
    /// Nothing but a reorganization changes it: the claim is above the standard size at
    /// every tier, or no proof can carry the payment.
    Never,
    /// Recorded without saying what refused it: tried again at the next round.
    Unknown,
}

/// The node's refusal of one tier's claim for its weight, with the node's floors read
/// around it: `before`, read just before that tier's claim was sent, and `after`, read once
/// it was refused ([`Floors::reading`]). When the two agree, that is the reading the node
/// refused the claim at, and the claim is tried again at any reading that differs from it
/// in any way: the relay floor, the mempool's minimum, the rate of any asset, an asset
/// accepted or dropped. When they differ, or either could not be read, the reading that
/// refused it is not known, and the claim is tried again at the next reading; that try's
/// own refusal then records a reading of its own.
///
/// A refusal for want of room (`mempool full`, [`refused_for_capacity`]) depends on what
/// else the mempool holds, not on the floors, so `capacity` also brings it back once a
/// Sequentia block is mined, which takes transactions out of the mempool: at the first
/// block after the refusal, then after a backoff of 2 and then
/// [`CAPACITY_BACKOFF_MAX`] blocks while the mempool stays full. What that costs is bounded
/// by what fills a mempool: transactions paying at least the floor, which the node mines
/// and their senders pay for, so it is never free to keep a node full.
///
/// The claim's signed fee (`atoms` of `asset`), the node's figures (`paid`, what it said
/// the fee was worth, rounded down; `need`, what it asked) and the floors (`relay`,
/// `rate`) only order the claims that are tried again ([`Refusal::margin`]): they never
/// decide whether one is.
#[derive(Debug, Clone, PartialEq)]
pub struct Refusal {
    /// The fee asset.
    pub asset: AssetId,
    /// The claim's signed fee, in atoms of `asset`.
    pub atoms: u64,
    /// What the node said the fee was worth (0 when the refusal gave no figures).
    pub paid: u64,
    /// What the node asked (0 when the refusal gave no figures).
    pub need: u64,
    /// The node's fee rate floor around the refusal, in reference atoms per 1,000 vbytes
    /// ([`Floors::rate`]): the higher of the two reads; 0 when neither was read.
    pub relay: u64,
    /// The asset's rate around the refusal ([`Floors::rates`]): the later read's; 0 when
    /// neither read it.
    pub rate: u64,
    /// The floors read just before the claim was sent ([`Floors::reading`]); empty when
    /// they could not be read.
    pub before: String,
    /// The floors read once the node refused the claim; empty when they could not be read.
    pub after: String,
    /// For a refusal for want of room, when it is tried again by the blocks mined; `None`
    /// for a refusal for the claim's fee rate.
    pub capacity: Option<Capacity>,
}

/// When a claim refused for want of room in the node's mempool is tried again by the
/// Sequentia blocks mined since ([`Refusal`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Capacity {
    /// Sequentia's height when the node refused it (0 when not known: tried again at the
    /// first floors read).
    pub at: u32,
    /// How many times in a row this tier was refused for want of room, this one included.
    pub tries: u32,
}

/// The most Sequentia blocks a claim refused for want of room waits before it is tried
/// again ([`Capacity::wait`]).
pub const CAPACITY_BACKOFF_MAX: u32 = 4;

impl Capacity {
    /// How many Sequentia blocks after `at` the claim is tried again: 1 after its first
    /// such refusal, then 2, then [`CAPACITY_BACKOFF_MAX`].
    pub fn wait(&self) -> u32 {
        (1u32 << self.tries.saturating_sub(1).min(2)).min(CAPACITY_BACKOFF_MAX)
    }
}

/// Whether the node refused a claim for want of room in its mempool (`mempool full`): the
/// claim was taken, then evicted as the lowest paying while the mempool was over its size.
/// It depends on what else the mempool holds, which a block mined changes, more than on
/// the floors.
pub fn refused_for_capacity(message: &str) -> bool {
    message.contains("mempool full")
}

/// What `atoms` of an asset are worth to a node at `rate`: `atoms × rate / 10^8`, rounded
/// down, as the node values a fee.
pub fn fee_worth(atoms: u64, rate: u64) -> u64 {
    ((atoms as u128 * rate as u128) / 100_000_000).min(u64::MAX as u128) as u64
}

impl Refusal {
    /// The refusal of a claim paying `atoms` of `asset`, refused with `message`, the node's
    /// floors read before the claim was sent (`before`) and after it was refused (`after`).
    pub fn new(
        asset: AssetId,
        atoms: u64,
        message: &str,
        before: &Floors,
        after: Option<&Floors>,
    ) -> Refusal {
        let (paid, need) = refusal_figures(message).unwrap_or((0, 0));
        let reads: Vec<&Floors> = std::iter::once(before)
            .chain(after)
            .filter(|f| f.known)
            .collect();
        let relay = reads.iter().map(|f| f.rate).max().unwrap_or(0);
        let rate = reads
            .iter()
            .filter_map(|f| f.rates.get(&asset).copied())
            .last()
            .unwrap_or(0);
        Refusal {
            asset,
            atoms,
            paid,
            need,
            relay,
            rate,
            before: before.reading().unwrap_or_default(),
            after: after.and_then(Floors::reading).unwrap_or_default(),
            capacity: refused_for_capacity(message).then_some(Capacity { at: 0, tries: 1 }),
        }
    }

    /// The same refusal, made at Sequentia height `at`, the `tries`th in a row for want of
    /// room when it was one ([`Capacity`]); a refusal for the fee rate is left as it is.
    pub fn made_at(mut self, at: u32, tries: u32) -> Refusal {
        if let Some(c) = self.capacity.as_mut() {
            c.at = at;
            c.tries = tries.max(1);
        }
        self
    }

    /// The reading of the floors the node refused the claim at: the one both reads agree
    /// on. `None` when they differ or either is missing.
    pub fn refused_at(&self) -> Option<&str> {
        (!self.before.is_empty() && self.before == self.after).then_some(self.before.as_str())
    }

    /// Whether the claim this refusal was for is tried again at `floors`, with Sequentia's
    /// tip at height `seq_tip`: they were read, the node accepts the asset, and they read
    /// differently in any way from the reading the claim was refused at, or that reading is
    /// not known ([`Refusal::refused_at`]); or, refused for want of room, enough Sequentia
    /// blocks were mined since ([`Capacity::wait`]), whatever the floors. A refusal for the
    /// fee rate is never tried at the very reading that refused it, so it is sent at most
    /// once for each change of the floors; one for want of room, at most once more for each
    /// block, fewer while the mempool stays full. Never in a loop.
    pub fn due(&self, floors: &Floors, seq_tip: u32) -> bool {
        let Some(now) = floors.reading() else {
            return false;
        };
        if !floors.accepts(&self.asset) {
            return false;
        }
        if let Some(c) = &self.capacity {
            if seq_tip >= c.at.saturating_add(c.wait()) {
                return true;
            }
        }
        self.refused_at() != Some(now.as_str())
    }

    /// The smallest size, in vbytes, a claim the node asked `need` for at `relay` can
    /// have: `relay × vsize / 1000` rounded up is `need`. `None` without figures.
    fn least_vsize(&self) -> Option<f64> {
        (self.need > 0 && self.relay > 0)
            .then(|| (self.need - 1) as f64 * 1000.0 / self.relay as f64)
    }

    /// What the node would ask for the claim at `relay`, at the least size the figures
    /// allow, and what its fee is worth at `rate`. `None` without figures.
    fn at(&self, relay: u64, rate: u64) -> Option<(u64, u64)> {
        let v = self.least_vsize()?;
        let ask = (relay as f64 * v / 1000.0).ceil() as u64;
        let ask = if relay > 0 { ask.max(1) } else { ask };
        Some((fee_worth(self.atoms, rate), ask))
    }

    /// How far the claim's fee clears the node's ask at `floors`, by the refusal's figures:
    /// its worth over the ask (above 1 when it lands). 0 when the figures do not tell or the
    /// asset is not accepted. It only orders the claims tried again, those that clear by
    /// most first (to go first a claim must pay for it, then land and leave); it never
    /// decides whether a claim is tried, so figures that mislead cost order, never a retry.
    pub fn margin(&self, floors: &Floors) -> f64 {
        let Some(&rate) = floors.rates.get(&self.asset).filter(|r| **r > 0) else {
            return 0.0;
        };
        match self.at(floors.rate, rate) {
            Some((worth, ask)) if ask > 0 => worth as f64 / ask as f64,
            Some((worth, _)) => worth as f64,
            None => 0.0,
        }
    }
}

impl Passed {
    /// Whether it is tried again at `floors`, with Sequentia's tip at height `seq_tip`:
    /// what refused it can have changed.
    pub fn retry_due(&self, floors: &Floors, seq_tip: u32) -> bool {
        match &self.retry {
            Retry::Never => false,
            Retry::Unknown => true,
            Retry::Floor { refused, untried } => {
                refused.iter().any(|r| r.due(floors, seq_tip))
                    || untried.iter().any(|a| floors.accepts(a))
            }
        }
    }

    /// How far its best refusal tried again at `floors` clears the node's ask there
    /// ([`Refusal::margin`]); 0 when none tells.
    pub fn margin(&self, floors: &Floors, seq_tip: u32) -> f64 {
        match &self.retry {
            Retry::Floor { refused, .. } => refused
                .iter()
                .filter(|r| r.due(floors, seq_tip))
                .map(|r| r.margin(floors))
                .fold(0.0, f64::max),
            _ => 0.0,
        }
    }
}

/// The node's fee floors as one read of its mempool and fee whitelist gives them: the
/// rate a claim's fee must reach, in the reference unit, and the rate each accepted fee
/// asset is valued at. Read once per round of work and shared by every job, so whether a
/// claim passed over may now land costs a lookup, not a call to the node.
#[derive(Debug, Clone, Default)]
pub struct Floors {
    /// Whether the node answered.
    pub known: bool,
    /// The fee rate the node's mempool takes, in reference atoms per 1,000 vbytes: the
    /// higher of its relay floor and its mempool's minimum.
    pub rate: u64,
    /// The rate of each fee asset the node accepts (`getfeeassetinfo`'s `rate`).
    pub rates: std::collections::HashMap<AssetId, u64>,
}

impl Floors {
    /// The node's floor in `asset`: its fee rate floor over the asset's rate, which grows
    /// with the atoms of `asset` a claim must pay per vbyte. `None` when the node does not
    /// accept the asset or was not read.
    pub fn floor(&self, asset: &AssetId) -> Option<f64> {
        if !self.known {
            return None;
        }
        let r = *self.rates.get(asset)?;
        (r > 0).then(|| self.rate as f64 / r as f64)
    }

    /// Whether the node accepts fees in `asset`.
    pub fn accepts(&self, asset: &AssetId) -> bool {
        self.rates.get(asset).map(|r| *r > 0).unwrap_or(false)
    }

    /// Everything this read says, as one digest: the fee rate floor and every accepted
    /// asset with its rate. Two reads with the same digest read the same floors; any change
    /// at all (one asset's rate, an asset accepted or dropped, the floor up or down) gives
    /// another. `None` when the node was not read.
    pub fn reading(&self) -> Option<String> {
        use lwk_wollet::elements::hashes::{sha256, Hash, HashEngine};
        if !self.known {
            return None;
        }
        let mut rates: Vec<(&AssetId, &u64)> = self.rates.iter().collect();
        rates.sort();
        let mut e = sha256::Hash::engine();
        e.input(format!("floor {};", self.rate).as_bytes());
        for (a, r) in rates {
            e.input(format!("{a} {r};").as_bytes());
        }
        Some(sha256::Hash::from_engine(e).to_string()[..32].to_string())
    }
}

/// Non-held candidates a scan keeps, the lightest by the proof they make linking no
/// header. A proof also carries the headers from its payment's block to the anchor, 80
/// bytes each, which a candidate in a later block needs fewer of: so one dropped can make
/// a lighter real proof than one kept by as many headers as the later block is higher,
/// a block or two on a live chain. Held candidates are never dropped.
pub const MAX_CANDIDATES: usize = 32;

impl PaymentScan {
    /// Whether a candidate is passed over: itself, or by a lighter proof the node refused.
    pub fn is_passed(&self, c: &Candidate) -> Option<&Passed> {
        self.passed.iter().find(|p| {
            (p.at.txid == c.at.txid && p.at.block == c.at.block) || c.min_proof >= p.proof
        })
    }

    /// Whether a candidate is not passed over: a claim on it may land.
    pub fn live(&self) -> bool {
        self.candidates.iter().any(|c| self.is_passed(c).is_none())
    }

    /// The candidates in the order they are tried: the payment a claim already proves;
    /// then those the service holds (handed over), then the rest, each by the lightest
    /// proof they make, then by height.
    pub fn ordered(&self) -> Vec<Candidate> {
        let mut v = self.candidates.clone();
        let proven = |c: &Candidate| {
            self.found
                .as_ref()
                .map(|f| f.txid == c.at.txid && f.block == c.at.block)
        };
        v.sort_by_key(|c| (proven(c) != Some(true), !c.held, c.min_proof, c.at.height));
        v
    }

    /// Takes a candidate in, keeping every held one and the [`MAX_CANDIDATES`] lightest
    /// others.
    fn add_candidate(&mut self, c: Candidate) {
        if self
            .candidates
            .iter()
            .any(|k| k.at.txid == c.at.txid && k.at.block == c.at.block)
        {
            return;
        }
        self.candidates.push(c);
        let others = self.candidates.iter().filter(|c| !c.held).count();
        if others > MAX_CANDIDATES {
            if let Some(i) = self
                .candidates
                .iter()
                .enumerate()
                .filter(|(_, c)| !c.held)
                .max_by_key(|(_, c)| (c.min_proof, c.at.height))
                .map(|(i, _)| i)
            {
                self.candidates.remove(i);
            }
        }
    }
}

/// How a payment the completion service holds was settled on Bitcoin: the first confirmed
/// spend of its coins, and whether that spend pays the terms (the payment itself, or a
/// replacement of it) or not (its cancel, or any other spend).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Settled {
    /// Where the spend is.
    pub at: Found,
    /// Whether it pays the receiving script at least the price.
    pub paid: bool,
}

/// How many blocks above `D` a search reads, to tell a late payment from none.
pub const LATE_SCAN: u32 = 6;

/// How many Bitcoin blocks past `D` a search goes on reading for a spend of the payment's
/// coins while none is found (and a cancel is still sent): a day. Past it, a payment still
/// unmined is taken to be gone.
pub const CANCEL_KEEP_BLOCKS: u32 = 144;

/// Whether a proof can carry `tx` as a payment (specification section 4.1, check 4, and
/// the record's limit in section 3): it is not a coinbase, and without its witness it is
/// neither 64 bytes long nor above [`paylock::MAX_PAYMENT_BYTES`]. Only such a transaction
/// opens a lock, so only such a transaction is ever taken as a swap's payment: a miner can
/// mine one that is not, and it must neither stand in for the buyer's payment nor withhold
/// the buyer's cancel.
pub fn provable(tx: &bitcoin::Transaction) -> bool {
    let n = tx.base_size();
    !tx.is_coinbase() && n != 64 && n <= paylock::MAX_PAYMENT_BYTES
}

/// Whether `tx` pays `spk` at least `price_sat` in a form a proof can carry: what a claim
/// accepts.
fn pays_provably(tx: &bitcoin::Transaction, spk: &bitcoin::ScriptBuf, price_sat: u64) -> bool {
    tx.output
        .iter()
        .any(|o| o.script_pubkey == *spk && o.value.to_sat() >= price_sat)
        && provable(tx)
}

/// What a transaction is to a swap whose payment is `payment` and spends `coins`.
fn classify(
    tx: &bitcoin::Transaction,
    txid: &str,
    payment: &str,
    coins: &[bitcoin::OutPoint],
    terms: &PayLockTerms,
    spk: &bitcoin::ScriptBuf,
) -> Option<bool> {
    let named = txid == payment;
    let spends = tx.input.iter().any(|i| coins.contains(&i.previous_output));
    if !named && !spends {
        return None;
    }
    let pays = pays_provably(tx, spk, terms.price_sat);
    // The named payment is the payment, whatever it pays: a claim on it is then refused
    // for paying too little (or for no proof carrying it), never mistaken for a cancel.
    Some(named || pays)
}

/// A key for a receiving script in a [`BlockCache`].
pub fn script_key(spk: &[u8]) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut h = std::collections::hash_map::DefaultHasher::new();
    spk.hash(&mut h);
    h.finish()
}

/// A key for a coin in a [`BlockCache`].
pub fn coin_key(c: &bitcoin::OutPoint) -> u64 {
    use bitcoin::hashes::Hash as _;
    use std::hash::{Hash, Hasher};
    let mut h = std::collections::hash_map::DefaultHasher::new();
    c.txid.to_byte_array().hash(&mut h);
    c.vout.hash(&mut h);
    h.finish()
}

/// What a [`BlockCache`] keeps of a block: its hash, its number of transactions, and keys
/// of every script its transactions pay (each with the size without witness of the
/// smallest transaction paying it) and every coin they spend (the coinbase's left out).
#[derive(Debug, Clone)]
struct Summary {
    hash: String,
    txs: usize,
    pays: std::collections::HashMap<u64, usize>,
    spends: std::collections::HashSet<u64>,
}

/// Bitcoin's best chain as the completion service reads it: each block is read from the
/// daemon once and kept as keys of the scripts it pays and the coins it spends, so the
/// work of looking for a lock's payment is a lookup per block, whatever the number of
/// locks looked for. A block is read whole again only when it holds a key a lock looks
/// for, and the few last read whole are kept, indexed ([`Indexed`]): each lock a block
/// concerns reads only the transactions that touch it. [`BlockCache::sync`] drops what a
/// reorganization replaced.
#[derive(Debug, Default)]
pub struct BlockCache {
    blocks: std::collections::BTreeMap<u32, Summary>,
    whole: std::collections::VecDeque<(String, std::sync::Arc<Indexed>)>,
    /// Blocks fetched from the daemon, in all.
    pub fetched: u64,
}

/// A block read whole, with its transactions' ids and, by key, the transactions that pay
/// each script and spend each coin: a lock that a block concerns reads only the
/// transactions that touch it, so many locks hit by one block cost a lookup each, not a
/// pass over the block each.
#[derive(Debug)]
pub struct Indexed {
    /// The block.
    pub block: bitcoin::Block,
    /// Each transaction's id, in display order, by its place in the block.
    pub txids: Vec<String>,
    by_script: std::collections::HashMap<u64, Vec<usize>>,
    by_coin: std::collections::HashMap<u64, Vec<usize>>,
}

impl Indexed {
    /// Indexes `block`.
    pub fn new(block: bitcoin::Block) -> Indexed {
        let mut by_script: std::collections::HashMap<u64, Vec<usize>> = Default::default();
        let mut by_coin: std::collections::HashMap<u64, Vec<usize>> = Default::default();
        for (i, tx) in block.txdata.iter().enumerate().skip(1) {
            for o in &tx.output {
                let v = by_script
                    .entry(script_key(o.script_pubkey.as_bytes()))
                    .or_default();
                if v.last() != Some(&i) {
                    v.push(i);
                }
            }
            for inp in &tx.input {
                let v = by_coin.entry(coin_key(&inp.previous_output)).or_default();
                if v.last() != Some(&i) {
                    v.push(i);
                }
            }
        }
        let txids = block
            .txdata
            .iter()
            .map(|t| t.compute_txid().to_string())
            .collect();
        Indexed {
            block,
            txids,
            by_script,
            by_coin,
        }
    }

    /// The places of the transactions (never the coinbase) that pay `script` or spend a
    /// coin of `coins` (keys, [`script_key`] and [`coin_key`]), in block order.
    pub fn touching(&self, script: u64, coins: &[u64]) -> Vec<usize> {
        let mut v: Vec<usize> = self
            .by_script
            .get(&script)
            .into_iter()
            .flatten()
            .chain(coins.iter().filter_map(|c| self.by_coin.get(c)).flatten())
            .copied()
            .collect();
        v.sort_unstable();
        v.dedup();
        v
    }
}

/// A block proofs are built from: the block, its transactions' ids in internal byte order,
/// and where each id is.
#[derive(Debug)]
struct ProofBlock {
    block: bitcoin::Block,
    txids: Vec<[u8; 32]>,
    at: std::collections::HashMap<[u8; 32], usize>,
}

/// Blocks [`BtcChain`] keeps for building proofs, by hash, the last read first out.
pub const PROOF_BLOCKS: usize = 8;

type ProofBlocks =
    std::sync::Mutex<std::collections::VecDeque<(String, std::sync::Arc<ProofBlock>)>>;

static PROOF_CACHE: std::sync::OnceLock<ProofBlocks> = std::sync::OnceLock::new();

/// Bitcoin blocks below the tip a [`BlockCache`] keeps: two weeks, more than a lock's
/// heights and the watch after them span.
pub const CACHE_BLOCKS: u32 = 2 * paylock::MAX_DEADLINE_AHEAD + CANCEL_KEEP_BLOCKS;

/// Where [`BlockCache::advance`] stopped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Advance {
    /// As far as the scan reads: nothing in the blocks passed concerns the lock.
    Done,
    /// At a block that pays the lock's script or spends one of its coins, or a block the
    /// scan read is no longer the one the cache holds: the job has work.
    Hit,
    /// At a block the cache has not read.
    Unread,
}

impl BlockCache {
    /// Brings the cache in line with the daemon's best chain: what is above its tip, or
    /// replaced by a reorganization, is dropped, and so is what is too deep to matter.
    /// Then reads every block above what it holds, up to the tip. Returns the tip.
    pub fn sync(&mut self, btc: &BtcChain, until: Instant) -> Result<u32, Error> {
        let tip = btc.tip()?;
        self.blocks
            .retain(|h, _| *h <= tip && *h + CACHE_BLOCKS >= tip);
        while let Some((&h, s)) = self.blocks.iter().next_back() {
            if btc.block_hash(h)? == s.hash {
                break;
            }
            self.blocks.remove(&h);
        }
        if let Some(&top) = self.blocks.keys().next_back() {
            for h in top + 1..=tip {
                if Instant::now() >= until {
                    break;
                }
                self.summary(btc, h)?;
            }
        }
        Ok(tip)
    }

    // The entry API would hold the map while the block is read and kept whole.
    #[allow(clippy::map_entry)]
    fn summary(&mut self, btc: &BtcChain, h: u32) -> Result<&Summary, Error> {
        if !self.blocks.contains_key(&h) {
            let hash = btc.block_hash(h)?;
            let block = btc.block(&hash)?;
            self.fetched += 1;
            let mut pays = std::collections::HashMap::new();
            let mut spends = std::collections::HashSet::new();
            for tx in block.txdata.iter().skip(1) {
                let n = tx.base_size();
                for o in &tx.output {
                    let m = pays
                        .entry(script_key(o.script_pubkey.as_bytes()))
                        .or_insert(n);
                    *m = (*m).min(n);
                }
                for i in &tx.input {
                    spends.insert(coin_key(&i.previous_output));
                }
            }
            let txs = block.txdata.len();
            self.keep_whole(hash.clone(), std::sync::Arc::new(Indexed::new(block)));
            self.blocks.insert(
                h,
                Summary {
                    hash,
                    txs,
                    pays,
                    spends,
                },
            );
        }
        Ok(self.blocks.get(&h).expect("inserted"))
    }

    fn keep_whole(&mut self, hash: String, b: std::sync::Arc<Indexed>) {
        self.whole.retain(|(k, _)| *k != hash);
        self.whole.push_back((hash, b));
        while self.whole.len() > 8 {
            self.whole.pop_front();
        }
    }

    /// The lightest proof a payment to `script` in the block at `h` would make, in bytes,
    /// as far as the cache can tell without reading the block: its smallest transaction
    /// paying the script (any amount), at the block's merkle depth, with no linking header.
    /// `None` when the cache does not hold the block or nothing in it pays the script.
    pub fn lightest_proof(&self, script: u64, h: u32) -> Option<usize> {
        let s = self.blocks.get(&h)?;
        let n = *s.pays.get(&script)?;
        Some(paylock::proof_bytes(n, paylock::merkle_depth(s.txs), 0))
    }

    /// The hash of the best chain's block at `h`, as the cache holds it.
    pub fn hash(&mut self, btc: &BtcChain, h: u32) -> Result<String, Error> {
        match self.blocks.get(&h) {
            Some(s) => Ok(s.hash.clone()),
            None => btc.block_hash(h),
        }
    }

    /// The block at `h`, its hash, and whether it pays `script` or spends any of `coins`.
    fn hits(
        &mut self,
        btc: &BtcChain,
        h: u32,
        script: u64,
        coins: &[u64],
    ) -> Result<(String, bool), Error> {
        let s = self.summary(btc, h)?;
        let hit = s.pays.contains_key(&script) || coins.iter().any(|c| s.spends.contains(c));
        Ok((s.hash.clone(), hit))
    }

    fn block(&mut self, btc: &BtcChain, hash: &str) -> Result<std::sync::Arc<Indexed>, Error> {
        if let Some((_, b)) = self.whole.iter().find(|(k, _)| k == hash) {
            return Ok(b.clone());
        }
        let b = std::sync::Arc::new(Indexed::new(btc.block(hash)?));
        self.fetched += 1;
        self.keep_whole(hash.to_string(), b.clone());
        Ok(b)
    }

    /// Moves a scan on through the blocks the cache holds, reading nothing from the
    /// daemon, while none concerns the lock: none pays `terms`' receiving script and none
    /// spends a coin of `coins`. What [`BtcChain::scan_lock`] would do over those blocks is
    /// only to move on, so a lock nothing happens to costs a lookup per block. It stops
    /// where the scan has work to do.
    pub fn advance<C: AsRef<[bitcoin::OutPoint]>>(
        &self,
        terms: &PayLockTerms,
        coins: &[C],
        open: bool,
        scan: &mut PaymentScan,
        tip: u32,
    ) -> Advance {
        if let Some((h, hash)) = &scan.scanned {
            match self.blocks.get(h) {
                Some(s) if s.hash == *hash => {}
                Some(_) => return Advance::Hit,
                None if *h > tip => return Advance::Hit,
                None => return Advance::Unread,
            }
        }
        let script = script_key(terms.receive_script_pubkey().as_bytes());
        let keys: Vec<u64> = coins
            .iter()
            .flat_map(|c| c.as_ref().iter())
            .map(coin_key)
            .collect();
        let last = scan_last(terms, open, tip);
        let mut h = scan
            .scanned
            .as_ref()
            .map(|(h, _)| h + 1)
            .unwrap_or(terms.floor.max(1));
        while h <= last {
            let Some(s) = self.blocks.get(&h) else {
                return Advance::Unread;
            };
            if s.pays.contains_key(&script) || keys.iter().any(|c| s.spends.contains(c)) {
                return Advance::Hit;
            }
            scan.scanned = Some((h, s.hash.clone()));
            h += 1;
        }
        Advance::Done
    }
}

/// The last block a lock's scan reads: [`LATE_SCAN`] past `D`, or [`CANCEL_KEEP_BLOCKS`]
/// while `open`, and not above the tip.
fn scan_last(terms: &PayLockTerms, open: bool, tip: u32) -> u32 {
    tip.min(
        terms
            .deadline
            .saturating_add(if open { CANCEL_KEEP_BLOCKS } else { LATE_SCAN }),
    )
}

impl BtcChain {
    /// Bitcoin's tip height.
    pub fn tip(&self) -> Result<u32, Error> {
        let v = self.rpc.call("getblockcount", json!([]))?;
        v.as_u64()
            .map(|n| n as u32)
            .ok_or_else(|| err("getblockcount"))
    }

    fn block_hash(&self, h: u32) -> Result<String, Error> {
        let v = self.rpc.call("getblockhash", json!([h]))?;
        Ok(v.as_str().ok_or_else(|| err("getblockhash"))?.to_string())
    }

    /// A block of the best chain, whole.
    fn block(&self, hash: &str) -> Result<bitcoin::Block, Error> {
        let v = self.rpc.call("getblock", json!([hash, 0]))?;
        bitcoin::consensus::encode::deserialize(&hex_decode(
            v.as_str().ok_or_else(|| err("getblock"))?,
        )?)
        .map_err(|e| err(format!("Bitcoin block {hash} does not parse: {e}")))
    }

    /// Moves `scan` on through the best chain's blocks the payment `txid` can be in, at
    /// most `max_blocks` blocks and until `until`, looking for that transaction alone
    /// (see [`BtcChain::scan_for`]).
    pub fn scan_payment(
        &self,
        txid: &str,
        terms: &PayLockTerms,
        scan: &mut PaymentScan,
        max_blocks: u32,
        until: Instant,
    ) -> Result<bool, Error> {
        self.scan_for(txid, &[], terms, scan, max_blocks, until)
    }

    /// Moves `scan` on through Bitcoin's best chain, at most `max_blocks` blocks and until
    /// `until`, and says whether it reached as far as it reads. The payment is the
    /// transaction named `payment`, or any that spends one of `coins` (the payment's
    /// inputs) and pays the receiving script at least the price: a fee bump of the
    /// payment counts, whatever its id. A spend of `coins` that does not pay so is the
    /// cancel. Nothing is inferred from a coin that is merely missing.
    ///
    /// It reads from `F` to a few blocks past `D`; while `coins` are known and neither
    /// is found, on to Bitcoin's tip, up to [`CANCEL_KEEP_BLOCKS`] past `D`, since only a
    /// confirmed spend settles that the payment can no longer be mined. A scan keeps its
    /// place, so each block is read once; a reorganization below its place (the block it
    /// stopped at, or a found block, is no longer in the best chain) starts it again from
    /// the floor.
    pub fn scan_for(
        &self,
        payment: &str,
        coins: &[bitcoin::OutPoint],
        terms: &PayLockTerms,
        scan: &mut PaymentScan,
        max_blocks: u32,
        until: Instant,
    ) -> Result<bool, Error> {
        let tip = self.tip()?;
        if let Some(f) = &scan.found {
            if f.height <= tip && self.block_hash(f.height)? == f.block {
                return Ok(true);
            }
            scan.found = None;
            scan.scanned = None;
        }
        if let Some(c) = &scan.cancel {
            if c.height > tip || self.block_hash(c.height)? != c.block {
                scan.cancel = None;
                scan.scanned = None;
            }
        }
        if let Some((h, hash)) = &scan.scanned {
            if *h > tip || self.block_hash(*h)? != *hash {
                scan.scanned = None;
                scan.cancel = None;
            }
        }
        let first = terms.floor.max(1);
        let mut last = tip.min(terms.deadline.saturating_add(LATE_SCAN));
        if !coins.is_empty() && scan.cancel.is_none() {
            last = tip.min(terms.deadline.saturating_add(CANCEL_KEEP_BLOCKS));
        }
        let spk = terms.receive_script_pubkey();
        let mut h = scan.scanned.as_ref().map(|(h, _)| h + 1).unwrap_or(first);
        let mut read = 0;
        while h <= last {
            if read >= max_blocks || Instant::now() >= until {
                return Ok(false);
            }
            let hash = self.block_hash(h)?;
            let block = self.block(&hash)?;
            read += 1;
            scan.scanned = Some((h, hash.clone()));
            for tx in block.txdata.iter().skip(1) {
                let txid = tx.compute_txid().to_string();
                match classify(tx, &txid, payment, coins, terms, &spk) {
                    Some(true) => {
                        scan.found = Some(Found {
                            height: h,
                            block: hash,
                            txid,
                        });
                        return Ok(true);
                    }
                    Some(false) if scan.cancel.is_none() => {
                        scan.cancel = Some(Found {
                            height: h,
                            block: hash.clone(),
                            txid,
                        });
                    }
                    _ => {}
                }
            }
            h += 1;
        }
        Ok(true)
    }

    /// Moves `scan` on through Bitcoin's best chain for a lock, at most `max_blocks`
    /// blocks and until `until`, and says whether it reached as far as it reads.
    ///
    /// The payment is known by Bitcoin alone: any transaction mined above `F` and at or
    /// below `D` that pays the terms' receiving script at least the price in a form a
    /// proof can carry, whoever made it and whatever coins it spends, since that is what
    /// the claim accepts. The scan gathers every one as a candidate (`scan.candidates`,
    /// noting those that spend coins of `coins`, the payments held); it takes none. Which
    /// one is the payment is the one whose completed claim the node accepts
    /// (`scan.found`, which the completion service sets). A paying transaction no proof
    /// can carry ([`provable`]) opens nothing and is no candidate (`scan.unprovable` shows
    /// the first). A provable paying transaction mined after `D` is noted (`scan.late`).
    /// For each entry of `coins` (the coins of a payment held, to which its cancels
    /// belong), `settled` records the first confirmed spend of any of them, and whether it
    /// pays so. Nothing is inferred from a coin that is merely missing.
    ///
    /// It reads from `F` to [`LATE_SCAN`] blocks past `D`, and on, up to
    /// [`CANCEL_KEEP_BLOCKS`] past `D`, while `open` (a payment held with cancels is not
    /// settled yet). A scan keeps its place, so each block is read once; a reorganization
    /// below its place, or of a block it found something in, starts it again from the
    /// floor and drops every candidate and everything passed over.
    #[allow(clippy::too_many_arguments)]
    pub fn scan_lock(
        &self,
        blocks: &mut BlockCache,
        terms: &PayLockTerms,
        coins: &[impl AsRef<[bitcoin::OutPoint]>],
        settled: &mut [Option<Settled>],
        open: bool,
        scan: &mut PaymentScan,
        max_blocks: u32,
        until: Instant,
    ) -> Result<bool, Error> {
        let tip = self.tip()?;
        let mut gone = false;
        let mut kept = |f: &Option<Found>| -> Result<bool, Error> {
            Ok(match f {
                Some(f) => f.height <= tip && blocks.hash(self, f.height)? == f.block,
                None => true,
            })
        };
        if !kept(&scan.found)? {
            scan.found = None;
            gone = true;
        }
        if !kept(&scan.late)? {
            scan.late = None;
            gone = true;
        }
        if !kept(&scan.unprovable)? {
            scan.unprovable = None;
            gone = true;
        }
        for s in settled.iter_mut() {
            if !kept(&s.as_ref().map(|s| s.at.clone()))? {
                *s = None;
                gone = true;
            }
        }
        if let Some((h, hash)) = &scan.scanned {
            if *h > tip || blocks.hash(self, *h)? != *hash {
                gone = true;
            }
        }
        if gone {
            // Read again from the floor: what was found below the change is found again,
            // and nothing passed over on the old branch stays passed over.
            scan.scanned = None;
            scan.found = None;
            scan.late = None;
            scan.unprovable = None;
            scan.candidates.clear();
            scan.passed.clear();
            settled.iter_mut().for_each(|s| *s = None);
        }
        let first = terms.floor.max(1);
        let last = scan_last(terms, open, tip);
        let spk = terms.receive_script_pubkey();
        let script = script_key(spk.as_bytes());
        let keys: Vec<u64> = coins
            .iter()
            .flat_map(|c| c.as_ref().iter())
            .map(coin_key)
            .collect();
        let mut h = scan.scanned.as_ref().map(|(h, _)| h + 1).unwrap_or(first);
        let mut read = 0;
        while h <= last {
            if Instant::now() >= until {
                return Ok(false);
            }
            // Each block is read once for every lock (the cache); one that neither pays
            // this lock's script nor spends its coins holds nothing for it.
            let (hash, hit) = blocks.hits(self, h, script, &keys)?;
            if !hit {
                scan.scanned = Some((h, hash));
                h += 1;
                continue;
            }
            if read >= max_blocks {
                return Ok(false);
            }
            let indexed = blocks.block(self, &hash)?;
            read += 1;
            scan.scanned = Some((h, hash.clone()));
            let block = &indexed.block;
            let depth = paylock::merkle_depth(block.txdata.len());
            // Only the transactions that pay the script or spend a coin held: the block's
            // index names them, so a block that hits many locks is not read whole by each.
            for i in indexed.touching(script, &keys) {
                let tx = &block.txdata[i];
                let pays_price = tx
                    .output
                    .iter()
                    .any(|o| o.script_pubkey == spk && o.value.to_sat() >= terms.price_sat);
                let txid = indexed.txids[i].clone();
                let usable = pays_price && provable(tx);
                let here = || Found {
                    height: h,
                    block: hash.clone(),
                    txid: txid.clone(),
                };
                let mut held = false;
                for (c, s) in coins.iter().zip(settled.iter_mut()) {
                    if tx
                        .input
                        .iter()
                        .any(|i| c.as_ref().contains(&i.previous_output))
                    {
                        held = true;
                        if s.is_none() {
                            *s = Some(Settled {
                                at: here(),
                                paid: usable,
                            });
                        }
                    }
                }
                if !pays_price || h <= terms.floor {
                    continue;
                }
                if !usable {
                    if h <= terms.deadline && scan.unprovable.is_none() {
                        scan.unprovable = Some(here());
                    }
                    continue;
                }
                if h > terms.deadline {
                    if scan.late.is_none() {
                        scan.late = Some(here());
                    }
                } else {
                    scan.add_candidate(Candidate {
                        at: here(),
                        held,
                        min_proof: paylock::proof_bytes(tx.base_size(), depth, 0),
                    });
                }
            }
            h += 1;
        }
        Ok(true)
    }

    /// Whether the best chain holds block `block` (display order) at `height`.
    pub fn holds(&self, height: u32, block: &str) -> Result<bool, Error> {
        Ok(height <= self.tip()? && self.block_hash(height)? == block)
    }

    /// The first transaction of the best chain's blocks from `lo` to `hi` with an output
    /// paying `script_pubkey` at least `min_sat`, in a form a proof can carry (not a
    /// coinbase, and without its witness neither 64 bytes nor above
    /// [`paylock::MAX_PAYMENT_BYTES`]; see [`provable`]): what a seller looks for before it
    /// refunds, since such a payment in the lock's heights belongs to a buyer whose claim
    /// may still come. One no proof can carry opens nothing, so it is passed over.
    pub fn paid_to(
        &self,
        script_pubkey: &[u8],
        min_sat: u64,
        lo: u32,
        hi: u32,
    ) -> Result<Option<(String, u32)>, Error> {
        for h in lo.max(1)..=hi {
            if let Some(id) = self.paid_in(&self.block_hash(h)?, script_pubkey, min_sat)? {
                return Ok(Some((id, h)));
            }
        }
        Ok(None)
    }

    /// [`BtcChain::paid_to`] in one block.
    pub fn paid_in(
        &self,
        block: &str,
        script_pubkey: &[u8],
        min_sat: u64,
    ) -> Result<Option<String>, Error> {
        let want = hex_encode(script_pubkey);
        let b = self.rpc.call("getblock", json!([block, 2]))?;
        for tx in b
            .get("tx")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .skip(1)
        {
            // Without its witness: weight = 3 × that size + the whole size.
            let n = |k: &str| tx.get(k).and_then(Value::as_u64).unwrap_or(0);
            let base = n("weight").saturating_sub(n("size")) / 3;
            if base == 64 || base as usize > paylock::MAX_PAYMENT_BYTES {
                continue;
            }
            let pays = tx
                .get("vout")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .any(|o| {
                    o.pointer("/scriptPubKey/hex").and_then(Value::as_str) == Some(want.as_str())
                        && o.get("value")
                            .and_then(Value::as_f64)
                            .map(|v| (v * 1e8).round() as u64 >= min_sat)
                            .unwrap_or(false)
                });
            if pays {
                let id = tx.get("txid").and_then(Value::as_str).unwrap_or_default();
                return Ok(Some(id.to_string()));
            }
        }
        Ok(None)
    }

    /// The transaction in the daemon's mempool that spends `coin`, if any
    /// (`gettxspendingprevout`). A daemon without the call answers none.
    pub fn mempool_spender(&self, coin: &bitcoin::OutPoint) -> Result<Option<String>, Error> {
        match self.rpc.call(
            "gettxspendingprevout",
            json!([[{"txid": coin.txid.to_string(), "vout": coin.vout}]]),
        ) {
            Ok(v) => Ok(v
                .get(0)
                .and_then(|e| e.get("spendingtxid"))
                .and_then(Value::as_str)
                .map(String::from)),
            Err(RpcError::Rpc { code: -32601, .. }) => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    /// Whether the daemon's mempool holds the transaction (unconfirmed).
    pub fn pooled(&self, txid: &str) -> Result<bool, Error> {
        match self.rpc.call("getmempoolentry", json!([txid])) {
            Ok(_) => Ok(true),
            Err(RpcError::Rpc { code: -5, .. }) => Ok(false),
            Err(e) => Err(e.into()),
        }
    }

    /// A raw transaction of the block `block`.
    pub fn raw_tx(&self, txid: &str, block: &str) -> Result<Vec<u8>, Error> {
        let v = self
            .rpc
            .call("getrawtransaction", json!([txid, false, block]))?;
        hex_decode(v.as_str().ok_or_else(|| err("getrawtransaction"))?).map_err(Into::into)
    }

    /// Everything a proof of `txid` in `found` is built from, with the headers that
    /// link its block to the recorded anchor `to`. Refuses when the daemon's best
    /// chain does not reach that anchor: the proof would not link.
    pub fn proof_source(
        &self,
        txid: &str,
        found: &Found,
        to: &Anchored,
    ) -> Result<ProofSource, Error> {
        if to.anchor_height < found.height {
            return Err(err(
                "the anchor Sequentia recorded is below the payment's block; waiting for the two chains to agree",
            ));
        }
        let links = (to.anchor_height - found.height) as usize;
        if links > paylock::MAX_LINKS {
            return Err(err(format!(
                "the lowest anchor Sequentia recorded at or above the payment is {links} Bitcoin blocks above it, more than a proof links ({}): no proof of it links on this chain unless Bitcoin reorganizes",
                paylock::MAX_LINKS
            )));
        }
        // The payment's block, read once for every claim proving a payment in it.
        let b = self.proof_block(&found.block)?;
        let at = *b.at.get(&rev32(txid)?).ok_or_else(|| {
            err(format!(
                "the transaction {txid} is not in block {}",
                found.block
            ))
        })?;
        let hdr = |hash: &str| -> Result<[u8; 80], Error> {
            let v = self.rpc.call("getblockheader", json!([hash, false]))?;
            header80(v.as_str().ok_or_else(|| err("getblockheader"))?)
        };
        let header: [u8; 80] = bitcoin::consensus::encode::serialize(&b.block.header)
            .try_into()
            .map_err(|_| err("a block header that is not 80 bytes"))?;
        let mut links = vec![];
        for x in found.height + 1..=to.anchor_height {
            links.push(hdr(&self.block_hash(x)?)?);
        }
        let end = links
            .last()
            .map(paylock::header_hash)
            .unwrap_or_else(|| paylock::header_hash(&header));
        if to.anchor_height < found.height || end != to.anchor_hash {
            return Err(err(
                "the Bitcoin daemon's best chain does not lead to the anchor Sequentia recorded; waiting for the two to agree",
            ));
        }
        let tx = |i: usize| bitcoin::consensus::encode::serialize(&b.block.txdata[i]);
        Ok(ProofSource {
            height: found.height,
            header,
            txids: b.txids.clone(),
            coinbase: tx(0),
            payment: tx(at),
            links,
        })
    }

    /// The block `hash` as proofs are built from it, read from the daemon once and kept
    /// (the last [`PROOF_BLOCKS`]): so K claims proving payments in one block cost one
    /// read of it, not K. A block's hash fixes what proofs read of it, so what is kept
    /// never goes stale; a reorganization only leaves it unused.
    fn proof_block(&self, hash: &str) -> Result<std::sync::Arc<ProofBlock>, Error> {
        use bitcoin::hashes::Hash as _;
        let kept = PROOF_CACHE.get_or_init(Default::default);
        if let Some((_, b)) = kept
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .find(|(k, _)| k == hash)
        {
            return Ok(b.clone());
        }
        let block = self.block(hash)?;
        if block.block_hash().to_string() != hash {
            return Err(err(format!("the daemon answered another block for {hash}")));
        }
        let txids: Vec<[u8; 32]> = block
            .txdata
            .iter()
            .map(|t| t.compute_txid().to_byte_array())
            .collect();
        if txids.is_empty() {
            return Err(err("an empty block"));
        }
        let at = txids.iter().enumerate().map(|(i, t)| (*t, i)).collect();
        let b = std::sync::Arc::new(ProofBlock { block, txids, at });
        let mut k = kept.lock().unwrap_or_else(|e| e.into_inner());
        k.retain(|(h, _)| h != hash);
        k.push_back((hash.to_string(), b.clone()));
        while k.len() > PROOF_BLOCKS {
            k.pop_front();
        }
        Ok(b)
    }

    /// Submits a raw transaction, with no fee ceiling (`maxfeerate` 0): the payments and
    /// cancels the service sends carry the fee their signer chose, which it cannot change.
    pub fn send_raw(&self, hex: &str) -> Result<String, RpcError> {
        self.rpc
            .call("sendrawtransaction", json!([hex, 0]))
            .map(|v| v.as_str().unwrap_or_default().to_string())
    }

    /// A transaction of the daemon's mempool, raw; `None` when the mempool does not hold it.
    pub fn mempool_tx(&self, txid: &str) -> Result<Option<String>, Error> {
        match self.rpc.call("getrawtransaction", json!([txid, false])) {
            Ok(v) => Ok(v.as_str().map(String::from)),
            Err(RpcError::Rpc { code: -5, .. }) => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    /// The fee in satoshis of a transaction the daemon's mempool holds; `None` when it
    /// does not hold it.
    pub fn mempool_fee(&self, txid: &str) -> Result<Option<u64>, Error> {
        match self.rpc.call("getmempoolentry", json!([txid])) {
            Ok(v) => Ok(v
                .pointer("/fees/base")
                .and_then(Value::as_f64)
                .map(|b| (b * 1e8).round() as u64)),
            Err(RpcError::Rpc { code: -5, .. }) => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    /// The outputs a transaction spends, in order, from the chain or the mempool; `None` when
    /// the daemon does not have one of them unspent in a block, nor its parent in the mempool.
    pub fn prevouts(
        &self,
        tx: &bitcoin::Transaction,
    ) -> Result<Option<Vec<bitcoin::TxOut>>, Error> {
        let mut outs = vec![];
        for i in &tx.input {
            let (id, vout) = (i.previous_output.txid.to_string(), i.previous_output.vout);
            // Without the mempool: the payment itself, once there, spends them.
            let v = self.rpc.call("gettxout", json!([id, vout, false]))?;
            let coin = v
                .get("value")
                .and_then(Value::as_f64)
                .zip(v.pointer("/scriptPubKey/hex").and_then(Value::as_str));
            outs.push(match coin {
                Some((value, spk)) => bitcoin::TxOut {
                    value: bitcoin::Amount::from_btc(value).map_err(err)?,
                    script_pubkey: bitcoin::ScriptBuf::from(hex_decode(spk)?),
                },
                None => {
                    let Some(hex) = self.mempool_tx(&id)? else {
                        return Ok(None);
                    };
                    let parent: bitcoin::Transaction =
                        bitcoin::consensus::encode::deserialize(&hex_decode(&hex)?)
                            .map_err(|e| Error(format!("a mempool transaction: {e}")))?;
                    let Some(o) = parent.output.get(vout as usize) else {
                        return Ok(None);
                    };
                    o.clone()
                }
            });
        }
        Ok(Some(outs))
    }

    /// What the daemon would do with a transaction now, without relaying it
    /// (`testmempoolaccept`): it checks every signature and, against a transaction it
    /// pools that spends the same coins, the replacement rules. With no fee ceiling
    /// (`maxfeerate` 0), as [`BtcChain::send_raw`] sends: a fee the signer chose is never a
    /// reason to refuse what the daemon would take.
    pub fn test_accept(&self, hex: &str) -> Result<Accept, Error> {
        let v = self.rpc.call("testmempoolaccept", json!([[hex], 0]))?;
        let r = v.get(0).ok_or_else(|| err("testmempoolaccept"))?;
        if r.get("allowed").and_then(Value::as_bool) == Some(true) {
            let fee = r
                .pointer("/fees/base")
                .and_then(Value::as_f64)
                .map(|b| (b * 1e8).round() as u64)
                .unwrap_or(0);
            return Ok(Accept::Allowed { fee });
        }
        let reason = r
            .get("reject-reason")
            .and_then(Value::as_str)
            .unwrap_or("refused")
            .to_string();
        Ok(Accept::Refused(reason))
    }
}

/// [`BtcChain::test_accept`]'s answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Accept {
    /// The daemon would take it, at this fee in satoshis.
    Allowed {
        /// The fee.
        fee: u64,
    },
    /// The daemon would refuse it, for this reason.
    Refused(String),
}

impl Accept {
    /// Whether a refusal says only that the transaction's lock time is ahead of the chain.
    /// The daemon says so before it looks at anything else.
    pub fn not_final(reason: &str) -> bool {
        reason.contains("non-final")
    }

    /// Whether a refusal is the transaction's own signatures or scripts failing: no later
    /// state of the chain makes it valid.
    pub fn scripts_fail(reason: &str) -> bool {
        reason.contains("script-verify-flag")
            || reason.contains("bad-witness")
            || reason.contains("scriptsig")
            || reason.contains("witness-program")
    }

    /// Whether a refusal says the daemon does not have the coins it spends: never seen
    /// (a parent not broadcast yet), or already spent. Which of the two it cannot say, so
    /// it never settles anything.
    pub fn coins_missing(reason: &str) -> bool {
        reason.contains("missing-inputs") || reason.contains("missingorspent")
    }
}

// ------------------------------------------------------ completing a claim

/// What [`complete_claim`] found.
#[derive(Debug, Clone)]
pub enum Completion {
    /// The claim with a proof linked to a recorded anchor, ready to submit.
    Ready {
        /// The completed claim (same transaction id as the signed one).
        tx: Transaction,
        /// The payment's Bitcoin height.
        height: u32,
        /// The payment's output that pays the seller.
        vout: u32,
        /// The proof's size in bytes.
        proof_bytes: usize,
    },
    /// Nothing to submit yet, and why.
    Waiting(String),
    /// The payment can never open this lock: no proof can carry it (another payment still
    /// may).
    Never(String),
}

/// Where a payment stands for a claim, from a scan of Bitcoin's best chain.
pub fn payment_position(
    terms: &PayLockTerms,
    scan: &PaymentScan,
    complete: bool,
    btc_tip: u32,
) -> Position {
    match payment_state(terms, scan.found.as_ref().map(|f| f.height)) {
        PaymentState::NotMined if complete && btc_tip > terms.deadline => Position::Never(format!(
            "no payment was mined by the deadline (Bitcoin block {})",
            terms.deadline
        )),
        PaymentState::NotMined => {
            Position::Waiting("the payment is not mined on Bitcoin yet".into())
        }
        PaymentState::BelowFloor(h) => Position::Never(format!(
            "the payment is mined at {h}, not above the lock's floor {}",
            terms.floor
        )),
        PaymentState::Late(h) => Position::Never(format!(
            "the payment is mined at Bitcoin block {h}, after the deadline {}",
            terms.deadline
        )),
        PaymentState::InWindow(_) => Position::InWindow,
    }
}

/// [`payment_position`]'s answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Position {
    /// Mined at a height the claim accepts.
    InWindow,
    /// Not mined yet, or not read that far yet.
    Waiting(String),
    /// It can never open the lock.
    Never(String),
}

/// Completes a signed claim with a proof of the payment `payment_txid`, when it is
/// mined in Bitcoin's best chain within the lock's heights and a Sequentia block
/// has anchored at its height or above. Asks no key. It reads every block the payment
/// can be in, from the floor to a few blocks past the deadline; the completion service
/// keeps its place instead ([`BtcChain::scan_payment`]).
pub fn complete_claim(
    seq: &SeqChain,
    btc: &BtcChain,
    terms: &PayLockTerms,
    lock: &OutPoint,
    claim: &Transaction,
    payment_txid: &str,
) -> Result<Completion, Error> {
    let mut scan = PaymentScan::default();
    let window = terms.deadline - terms.floor + LATE_SCAN + 1;
    let far = Instant::now() + Duration::from_secs(3600);
    let complete = btc.scan_payment(payment_txid, terms, &mut scan, window, far)?;
    match payment_position(terms, &scan, complete, btc.tip()?) {
        Position::Waiting(w) => Ok(Completion::Waiting(w)),
        Position::Never(w) => Ok(Completion::Never(w)),
        Position::InWindow => prove_claim(
            seq,
            btc,
            terms,
            lock,
            claim,
            scan.found.as_ref().expect("in window"),
        ),
    }
}

/// Completes a signed claim with a proof of the payment found in `found` (the transaction
/// it names), linked to the lowest anchor the Sequentia chain recorded at or above it.
pub fn prove_claim(
    seq: &SeqChain,
    btc: &BtcChain,
    terms: &PayLockTerms,
    lock: &OutPoint,
    claim: &Transaction,
    found: &Found,
) -> Result<Completion, Error> {
    let payment_txid = found.txid.as_str();
    let Some(anchor) = seq.first_anchored_at(found.height)? else {
        return Ok(Completion::Waiting(format!(
            "no Sequentia block has anchored at Bitcoin block {} yet",
            found.height
        )));
    };
    let Some(coin_anchor) = seq.coin_anchor(&lock.txid)? else {
        return Ok(Completion::Waiting(
            "the lock is not in the active chain".into(),
        ));
    };
    let src = match btc.proof_source(payment_txid, found, &anchor) {
        Ok(s) => s,
        Err(e) => return Ok(Completion::Waiting(e.0)),
    };
    let vout = *paylock::paying_outputs(terms, &src.payment)?
        .first()
        .ok_or_else(|| err("the payment pays the seller's receiving script less than the price"))?;
    let payment: bitcoin::Transaction = bitcoin::consensus::encode::deserialize(&src.payment)
        .map_err(|e| err(format!("the payment does not parse: {e}")))?;
    let proof = match PaymentProof::build(&src, coin_anchor) {
        Ok(p) => p,
        // Only what the payment is decides that no proof carries it (`provable`). Any
        // other failure is the chain's: the headers read did not hold together (the
        // daemon switched branches while they were read, say), which the next read may
        // mend. It never passes the payment over.
        Err(e) if !provable(&payment) => {
            return Ok(Completion::Never(format!(
                "no proof can carry the payment {payment_txid}: {e}"
            )))
        }
        Err(e) => {
            return Ok(Completion::Waiting(format!(
                "the proof of the payment {payment_txid} did not hold together ({e}): the Bitcoin daemon's chain moved while it was read; reading it again"
            )))
        }
    };
    let proof_bytes = proof.encode().len();
    Ok(Completion::Ready {
        tx: attach_proof(claim, &proof, vout)?,
        height: found.height,
        vout,
        proof_bytes,
    })
}

/// Whether the node's refusal of a completed claim is for the claim's weight, the one
/// thing about the claim that depends on which payment it proves (everything else is
/// signed). A claim whose proof is heavier pays a lower fee rate for the same fee, and may
/// pass the standard size: `min relay fee not met`, `mempool min fee not met` and
/// `mempool full` (its rate below what the node keeps), and `tx-size` (its weight above the
/// standard limit). A lighter proof (another payment) or a higher tier may still be
/// accepted, so the payment is passed over, not the swap.
///
/// Every other refusal does not depend on the payment, and a claim proving any other
/// payment meets it too, so it is waited on, never passed over: the lock spent or not
/// confirmed yet (`bad-txns-inputs-missingorspent`, `bad-btcpay-coin-missing`,
/// `btcpay-coin-unconfirmed`, `txn-lost-conflict`), the proof's anchor not on the node's
/// branch (`btcpay-not-in-anchor-chain`) or its coin anchor moved (`bad-btcpay-coin-anchor`)
/// by a reorganization, the mempool holding a conflicting spend or tier
/// (`txn-mempool-conflict`, `insufficient fee`, `bip125-replacement-disallowed`,
/// `btcpay-replacement-conflicts`, `btcpay-floor-replaces-proof`, `too many potential
/// replacements`, `replacement-adds-unconfirmed`, `too-long-mempool-chain`), a lock time
/// (`non-final`, `non-BIP68-final`), the fee's asset (`bad-txns-no-fee`,
/// `fee-value-out-of-range`), and what the claim's signed parts carry (scripts,
/// outputs, sigops, a record no opcode reads). The proof's own checks (`bad-btcpay-encoding`,
/// `-tx-64-bytes`, `-tx-coinbase`, `-index`, `-merkle`, `-links`, `-tx-encoding`,
/// `-duplicate`) cannot fail for a candidate: [`provable`] and the proof's own check
/// before sending rule them out.
pub fn refused_for_weight(message: &str) -> bool {
    [
        "min relay fee not met",
        "mempool min fee not met",
        "mempool full",
        "tx-size",
    ]
    .iter()
    .any(|m| message.contains(m))
        && !message.contains("tx-size-small")
}

/// The figures of a refusal for the claim's fee rate: what the fee was worth and what the
/// node asked (`min relay fee not met, 5000 < 8356`), and whether it was the mempool's
/// floor (`mempool min fee not met`) rather than the relay floor. `None` for any other
/// refusal, `mempool full` included (it gives no figures).
pub fn refusal_figures(message: &str) -> Option<(u64, u64)> {
    let i = ["min relay fee not met", "mempool min fee not met"]
        .iter()
        .find_map(|m| message.find(m).map(|i| i + m.len()))?;
    let rest = message[i..].trim_start_matches([',', ' ', ':']);
    let mut it = rest.split(" < ");
    let paid = it.next()?.trim().parse().ok()?;
    let need = it
        .next()?
        .split(|c: char| !c.is_ascii_digit())
        .next()?
        .parse()
        .ok()?;
    Some((paid, need))
}

/// The payment a completed claim proves, from the record on its first input: its Bitcoin
/// height, its block's hash and its transaction id (both in display order). `None` for a
/// claim without a payment proof.
pub fn proven_payment(claim: &Transaction) -> Option<Found> {
    let r = claim.input.first()?.witness.pegin_witness.first()?;
    if r.len() < 128 || r[0] != paylock::RECORD_PAYMENT {
        return None;
    }
    let height = u32::from_le_bytes(r[1..5].try_into().ok()?);
    let header: [u8; 80] = r[9..89].try_into().ok()?;
    let depth = r[121] as usize;
    let at = 126 + 64 * depth;
    let links = u16::from_le_bytes(r.get(at..at + 2)?.try_into().ok()?) as usize;
    let payment = r.get(at + 2 + 80 * links..)?;
    let display = |mut h: [u8; 32]| {
        h.reverse();
        hex_encode(&h)
    };
    use bitcoin::hashes::{sha256d, Hash};
    let txid = sha256d::Hash::hash(payment).to_byte_array();
    Some(Found {
        height,
        block: display(paylock::header_hash(&header)),
        txid: display(txid),
    })
}

// ---------------------------------------------------------------- the claim's fee

/// One way a claim (or a refund) can pay its fee, and whether the node accepts its asset.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FeeRoute {
    /// Where the fee would come from.
    pub source: FeeSource,
    /// The fee's asset, when the source is there to read.
    pub asset: Option<AssetId>,
    /// Usable: the source is there and the node accepts its asset.
    pub usable: bool,
    /// Why not, in words, when it is not.
    pub why_not: Option<String>,
}

impl FeeRoute {
    /// The route as JSON.
    pub fn to_json(&self) -> Value {
        let source = match &self.source {
            FeeSource::Locked => "locked asset".to_string(),
            FeeSource::Pot(v) => format!("fee pot (output {v})"),
            FeeSource::Coin { outpoint, .. } => {
                format!("coin {}:{}", outpoint.txid, outpoint.vout)
            }
        };
        json!({
            "source": source,
            "asset": self.asset.map(|a| a.to_string()),
            "usable": self.usable,
            "why_not": self.why_not,
        })
    }
}

/// Everything a buyer checks before it pays against a lock (section 8.2, step 3), as
/// `{payable, reasons, fee_routes}` and, once the lock is mined, `lock_tx`, `lock_anchor`,
/// `anchor_hash` and `btc_tip`: what a wallet without nodes needs to repeat for itself the
/// checks that take no node. `coins` are the buyer's own, for the claim's fee.
pub fn lock_report(
    seq: &SeqChain,
    btc: &BtcChain,
    terms: &PayLockTerms,
    lock: &OutPoint,
    coins: &[OutPoint],
) -> Result<Value, Error> {
    let mut reasons = vec![];
    if !activation(seq)? {
        reasons.push(
            "this node does not put its next block under the payment lock's rule".to_string(),
        );
    }
    let Some((tx, TxStatus::Mined(h))) = seq.tx(&lock.txid)? else {
        reasons
            .push("the lock is not in a block of the active chain: wait until it is mined".into());
        return Ok(json!({"payable": false, "reasons": reasons, "fee_routes": []}));
    };
    let (block, btc_tip) = (seq.at(h)?, btc.tip()?);
    reasons.extend(check_lock(
        terms,
        &LockFacts {
            lock_tx: &tx,
            vout: lock.vout,
            lock_anchor: block.anchor_height,
            btc_tip,
        },
    ));
    reasons.extend(seq.lock_reasons(btc, &lock.txid, &terms.asset)?);
    // The claim must be able to pay its fee in an asset producers accept, or it is never
    // mined and the seller refunds (section 8.1).
    let routes = fee_routes(seq, terms, &tx, lock.vout, coins);
    if !routes.iter().any(|r| r.usable) {
        reasons.push(format!(
            "the claim cannot pay its fee in an asset block producers accept ({}); \
             it would never be mined and the seller would refund. Pay only with a fee \
             pot in the lock or a coin of your own in an accepted asset (--fee-coin)",
            routes
                .iter()
                .filter_map(|r| r.why_not.clone())
                .collect::<Vec<_>>()
                .join("; ")
        ));
    }
    Ok(json!({
        "payable": reasons.is_empty(),
        "reasons": reasons,
        "fee_routes": routes.iter().map(FeeRoute::to_json).collect::<Vec<_>>(),
        "lock_tx": hex_encode(&serialize(&tx)),
        "lock_anchor": block.anchor_height,
        "anchor_hash": hex_encode(&block.anchor_hash.iter().rev().copied().collect::<Vec<_>>()),
        "btc_tip": btc_tip,
    }))
}

/// Every way the claim on `lock_tx`'s output `lock_vout` can pay its fee: the locked
/// asset, the terms' fee pot, and each coin in `coins` (the buyer's own). A route is
/// usable only when its source is there, unspent and in the clear, and the node accepts
/// its asset; anything it cannot read counts against the route. A buyer pays only when
/// one route is usable (section 8.2).
pub fn fee_routes(
    seq: &SeqChain,
    terms: &PayLockTerms,
    lock_tx: &Transaction,
    lock_vout: u32,
    coins: &[OutPoint],
) -> Vec<FeeRoute> {
    let mut out = vec![];
    let accepted = |a: &AssetId| -> (bool, Option<String>) {
        match seq.fee_asset_accepted(a) {
            Ok(true) => (true, None),
            Ok(false) => (
                false,
                Some(format!("block producers do not accept a fee in asset {a}")),
            ),
            Err(e) => (
                false,
                Some(format!(
                    "the node did not say whether it accepts a fee in asset {a}: {e}"
                )),
            ),
        }
    };
    let (ok, why) = accepted(&terms.asset);
    out.push(FeeRoute {
        source: FeeSource::Locked,
        asset: Some(terms.asset),
        usable: ok,
        why_not: why,
    });
    if let Some(pot) = terms.fee_pot {
        match fee_pot_vout(terms, lock_tx, lock_vout) {
            Some(v) => {
                let (ok, why) = accepted(&pot.asset);
                out.push(FeeRoute {
                    source: FeeSource::Pot(v),
                    asset: Some(pot.asset),
                    usable: ok,
                    why_not: why,
                });
            }
            None => out.push(FeeRoute {
                source: FeeSource::Pot(u32::MAX),
                asset: Some(pot.asset),
                usable: false,
                why_not: Some("the lock transaction carries no fee pot".into()),
            }),
        }
    }
    for op in coins {
        let txout = match seq.txout(op) {
            Ok(Some(o)) => o,
            Ok(None) => {
                out.push(FeeRoute {
                    source: FeeSource::Coin {
                        outpoint: *op,
                        txout: TxOut::default(),
                    },
                    asset: None,
                    usable: false,
                    why_not: Some(format!(
                        "the fee coin {}:{} is spent or unknown",
                        op.txid, op.vout
                    )),
                });
                continue;
            }
            Err(e) => {
                out.push(FeeRoute {
                    source: FeeSource::Coin {
                        outpoint: *op,
                        txout: TxOut::default(),
                    },
                    asset: None,
                    usable: false,
                    why_not: Some(format!("the fee coin could not be read: {e}")),
                });
                continue;
            }
        };
        let route = match (txout.asset, txout.value) {
            (confidential::Asset::Explicit(a), confidential::Value::Explicit(_)) => {
                let (ok, why) = accepted(&a);
                FeeRoute {
                    source: FeeSource::Coin {
                        outpoint: *op,
                        txout,
                    },
                    asset: Some(a),
                    usable: ok,
                    why_not: why,
                }
            }
            _ => FeeRoute {
                source: FeeSource::Coin {
                    outpoint: *op,
                    txout,
                },
                asset: None,
                usable: false,
                why_not: Some(
                    "the fee coin is confidential; a fee coin must be in the clear".into(),
                ),
            },
        };
        out.push(route);
    }
    out
}

// -------------------------------------------------------------- activation

/// Whether the node puts its next block under the rule the payment lock needs, read from
/// `getdeploymentinfo`'s `btc_payment`: the payment-proof opcodes and records. Before it is
/// active the opcodes are `OP_SUCCESS` and a lock would be anyone's, so a product keeps the
/// swap it had. An entry the node does not report is not active: a node that predates the
/// report, or a chain that has no height for the rule. Nothing is guessed.
pub fn activation(seq: &SeqChain) -> Result<bool, Error> {
    let v = seq.rpc.call("getdeploymentinfo", json!([]))?;
    Ok(activation_from(&v))
}

/// [`activation`] over a `getdeploymentinfo` answer.
pub fn activation_from(v: &Value) -> bool {
    v["deployments"]["btc_payment"]["active"].as_bool() == Some(true)
}

/// Parses `txid:vout`.
pub fn outpoint(s: &str) -> Result<OutPoint, Error> {
    let (t, v) = s
        .split_once(':')
        .ok_or_else(|| err("an outpoint is txid:vout"))?;
    Ok(OutPoint::new(
        t.parse().map_err(err)?,
        v.parse().map_err(err)?,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finalized_height_without_posfinal_is_read_only_when_allowed() {
        // Absent, or null, whatever else the answer says.
        for v in [
            json!({"finalized_height": 42}),
            json!({"finalized_height": 42, "posfinal": null}),
            json!({"finalized_height": 42, "poscertified": true, "anchorstatus": "standing",
                "unresolvedconflict": false, "chain_operational": true}),
        ] {
            assert_eq!(finalized_height_from(&v, false), 0, "{v}");
            assert_eq!(finalized_height_from(&v, true), 42, "{v}");
        }
        // The setting loosens nothing once the field is there.
        for v in [
            json!({"finalized_height": 42, "posfinal": true}),
            json!({"finalized_height": 42, "posfinal": "true", "anchorstatus": "standing",
                "unresolvedconflict": false, "chain_operational": true}),
            json!({"finalized_height": 42, "posfinal": true, "anchorstatus": "standing",
                "unresolvedconflict": true, "chain_operational": true}),
        ] {
            assert_eq!(finalized_height_from(&v, false), 0, "{v}");
            assert_eq!(finalized_height_from(&v, true), 0, "{v}");
        }
    }

    #[test]
    fn finalized_height_requires_a_standing_operational_chain() {
        let finalized_height_from = |v: &Value| finalized_height_from(v, false);
        let mut tip = json!({
            "finalized_height": 500, "posfinal": false, "anchorstatus": "standing",
            "unresolvedconflict": false, "chain_operational": true
        });
        // The tip can lack a proof while an earlier block is final.
        assert_eq!(finalized_height_from(&tip), 500);
        tip["posfinal"] = json!(true);
        assert_eq!(finalized_height_from(&tip), 500);
        for (field, bad) in [
            ("chain_operational", json!(false)),
            ("unresolvedconflict", json!(true)),
            ("anchorstatus", json!("undecided")),
            ("anchorstatus", json!("replaced")),
        ] {
            let mut response = tip.clone();
            response[field] = bad;
            assert_eq!(finalized_height_from(&response), 0, "{response}");
            response[field] = json!(1);
            assert_eq!(finalized_height_from(&response), 0, "{response}");
            response.as_object_mut().unwrap().remove(field);
            assert_eq!(finalized_height_from(&response), 0, "{response}");
        }
        tip["finalized_height"] = json!(-1);
        assert_eq!(finalized_height_from(&tip), 0);
    }

    #[test]
    fn block_finality_checks_the_claim_header() {
        use Finality::{NotProved, Proved, Unreported};
        for h in [
            json!({"poscertified": true}),
            json!({"posfinal": null, "anchordepth": 1}),
        ] {
            assert_eq!(block_finality(&h), Unreported, "{h}");
        }
        let mut h = json!({
            "poscertified": false, "posfinal": true, "anchorstatus": "standing",
            "unresolvedconflict": false, "chain_operational": true
        });
        assert_eq!(block_finality(&h), NotProved);
        for depth in [json!(-1), json!(0), json!("x")] {
            h["anchordepth"] = depth;
            assert_eq!(block_finality(&h), NotProved);
        }
        h["anchordepth"] = json!(1);
        assert_eq!(block_finality(&h), Proved);
        h["poscertified"] = json!(true);
        h["posfinal"] = json!(false);
        assert_eq!(block_finality(&h), NotProved);
        h["posfinal"] = json!(true);
        h["unresolvedconflict"] = Value::Null;
        assert_eq!(block_finality(&h), NotProved);
    }

    #[test]
    fn activation_reads_the_report_and_guesses_nothing() {
        assert!(activation_from(&json!({"deployments": {
            "btc_payment": {"type": "buried", "active": true, "height": 0}}})));
        for v in [
            json!({"deployments": {"btc_payment": {"active": false, "height": 9}}}),
            json!({"deployments": {"btc_payment": {"type": "buried"}}}),
            json!({"deployments": {"btc_payment": {"active": "true"}}}),
            json!({"deployments": {"taproot": {"active": true}}}),
            json!({}),
        ] {
            assert!(!activation_from(&v), "{v}");
        }
    }

    #[test]
    fn a_lock_is_payable_only_on_a_certified_live_anchored_chain() {
        let block =
            json!({"hash": "aa", "confirmations": 2, "anchorhash": "bb", "posstatus": "certified"});
        let child = json!({"hash": "cc", "confirmations": 1, "previousblockhash": "aa",
            "poscertified": false, "posstatus": "certified"});
        let tip = json!({"unresolvedconflict": false, "anchorstatus": "standing",
            "chain_operational": true});
        let with = |v: &Value, k: &str, x: Value| {
            let mut v = v.clone();
            v[k] = x;
            v
        };
        let n = |b: &Value, c: Option<&Value>, t: &Value, h: Option<&str>| {
            lock_block_reasons(b, c, t, h).len()
        };
        assert_eq!(n(&block, Some(&child), &tip, Some("bb")), 0);
        let fin = with(&child, "posstatus", json!("final"));
        assert_eq!(n(&block, Some(&fin), &tip, Some("bb")), 0);
        // No child, a child of another block, or one not certified.
        assert_eq!(n(&block, None, &tip, Some("bb")), 1);
        for (k, x) in [
            ("posstatus", json!("unverified")),
            ("posstatus", json!("conflict")),
            ("posstatus", Value::Null),
            ("confirmations", json!(-1)),
            ("previousblockhash", json!("dd")),
            ("previousblockhash", Value::Null),
        ] {
            assert_eq!(n(&block, Some(&with(&child, k, x)), &tip, Some("bb")), 1);
        }
        // The tip: a conflict, a chain not live, or a field not reported.
        for (k, x) in [
            ("unresolvedconflict", json!(true)),
            ("unresolvedconflict", Value::Null),
            ("anchorstatus", json!("replaced")),
            ("chain_operational", json!(false)),
            ("chain_operational", Value::Null),
        ] {
            assert_eq!(n(&block, Some(&child), &with(&tip, k, x), Some("bb")), 1);
        }
        // A node with too few connections is named as the cause.
        let lonely = json!({"unresolvedconflict": false, "anchorstatus": "standing",
            "chain_operational": false, "peers_synced": false});
        let why = lock_block_reasons(&block, Some(&child), &lonely, Some("bb"));
        assert!(why.len() == 1 && why[0].contains("connections"), "{why:?}");
        // The anchor is not on the buyer's Bitcoin chain, or above its tip.
        assert_eq!(n(&block, Some(&child), &tip, Some("ee")), 1);
        assert_eq!(n(&block, Some(&child), &tip, None), 1);
        // A lock whose block left the chain.
        let gone = with(&block, "confirmations", json!(-1));
        assert_eq!(n(&gone, Some(&child), &tip, Some("bb")), 1);
    }

    #[test]
    fn what_a_bitcoin_reorganization_can_make_fail_is_recognized() {
        use lwk_wollet::elements::{LockTime, Script, TxIn};
        let tx = |input: TxIn, script: Vec<u8>| Transaction {
            version: 2,
            lock_time: LockTime::ZERO,
            input: vec![input],
            output: vec![TxOut {
                script_pubkey: Script::from(script),
                ..Default::default()
            }],
        };
        let spend = TxIn {
            previous_output: OutPoint::new("11".repeat(32).parse().unwrap(), 0),
            ..Default::default()
        };
        assert_eq!(reorg_fragile(&tx(spend.clone(), vec![0x51])), None);
        let pegin = TxIn {
            is_pegin: true,
            ..spend.clone()
        };
        assert_eq!(reorg_fragile(&tx(pegin, vec![0x51])), Some("peg-in"));
        let mut claim = spend.clone();
        claim.witness.pegin_witness = vec![vec![1]];
        assert_eq!(
            reorg_fragile(&tx(claim, vec![0x51])),
            Some("payment-proof claim")
        );
        let coinbase = TxIn {
            previous_output: OutPoint::null(),
            ..Default::default()
        };
        assert_eq!(
            reorg_fragile(&tx(coinbase, vec![0x51])),
            Some("block reward")
        );
        let delegation = lwk_wollet::sequentia_delegation_script(&[2; 33], &[3; 33]).into_bytes();
        let rec = |b: &[u8]| b.to_vec();
        for record in [
            delegation,
            rec(b"\x06SEQPAY\x75\x51"),
            rec(b"\x06SEQPOT\x75\x51"),
            rec(b"\x06SEQRND\x75\x51"),
            rec(b"\x09SEQUNBOND\x75\x51"),
            rec(b"\x06SEQSUP\x75\x51"),
            rec(b"\x06SEQFRZ\x75\x51"),
            rec(b"\x6a\x06SEQBLS\x01\x00"),
            rec(b"\x6a\x06SEQREC\x01\x00"),
        ] {
            assert_eq!(
                reorg_fragile(&tx(spend.clone(), record)),
                Some("stake record")
            );
        }
        // Anybody's note, and a script cut short.
        for plain in [
            rec(b"\x6a\x06SEQDEX"),
            rec(b"\x06SEQPAY"),
            rec(b"\x06SE"),
            vec![],
        ] {
            assert_eq!(reorg_fragile(&tx(spend.clone(), plain)), None);
        }
    }

    #[test]
    fn outpoints_parse() {
        assert!(outpoint("00").is_err());
        let o = outpoint(&format!("{}:3", "11".repeat(32))).unwrap();
        assert_eq!(o.vout, 3);
    }
}
