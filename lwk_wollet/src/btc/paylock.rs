//! The payment lock: a Sequentia asset sold for an ordinary on-chain bitcoin
//! payment, with no hash lock and no Bitcoin script.
//!
//! The seller locks the asset in a taproot output with an unspendable internal
//! key and two leaves (the node's `doc/sequentia/bitcoin-payment-proof.md`,
//! section 8.1):
//!
//! ```text
//! claim:   <buyer> OP_CHECKSIGVERIFY            # witness: <i> <signature>
//!          OP_INSPECTBTCPAYMENT OP_DROP         # i h
//!          OP_DUP <F> OP_GREATERTHAN OP_VERIFY
//!          <D> OP_LESSTHANOREQUAL OP_VERIFY     # i
//!          OP_0 OP_INSPECTBTCTX                 # value program version
//!          <version> OP_EQUALVERIFY <program> OP_EQUALVERIFY
//!          <price, 8 bytes LE> OP_GREATERTHANOREQUAL64
//! refund:  <R> OP_CHECKANCHORHEIGHTVERIFY OP_DROP <seller> OP_CHECKSIG
//! ```
//!
//! The buyer pays the seller's receiving script `wsh(and_v(v:pk(K),older(1)))`
//! at least the price, mined at a Bitcoin height above `F` and at most `D`. The
//! claim, signed by the buyer before it pays, is completed by anyone once a
//! Sequentia block anchors at or above the payment: the proof of the payment
//! goes in the input's peg-in witness slot, which no signature covers, so
//! completing a claim, or proving it again after a Bitcoin reorganization,
//! never changes its transaction id and needs no key.
//!
//! This module holds no I/O: the scripts, the checks a buyer runs on a lock,
//! the claim, the refund, the proof record and the buyer's cancel of its own
//! payment. The `lwk_paylock` crate reads the chains and runs the completion
//! service over it.

use crate::bitcoin;
use crate::bitcoin::consensus::encode::{
    deserialize as btc_deserialize, serialize as btc_serialize,
};
use crate::bitcoin::hashes::{sha256d, Hash as _};
use crate::elements::hashes::sha256;
use crate::elements::opcodes::all::*;
use crate::elements::opcodes::All as Op;
use crate::elements::script::Builder;
use crate::elements::secp256k1_zkp::{Keypair, Message, Secp256k1, SecretKey, XOnlyPublicKey};
use crate::elements::sighash::{Prevouts, SchnorrSighashType, ScriptPath, SighashCache};
use crate::elements::taproot::{LeafVersion, TaprootBuilder};
use crate::elements::{
    confidential, AssetId, BlockHash, LockTime, OutPoint, Script, Sequence, Transaction, TxIn,
    TxInWitness, TxOut, TxOutWitness,
};
use crate::error::Error;

/// `OP_INSPECTBTCPAYMENT`: pushes the proven payment's Bitcoin height, then the coin anchor.
pub const OP_INSPECTBTCPAYMENT: u8 = 0xe5;
/// `OP_INSPECTBTCTX`: reads a field of the proven payment.
pub const OP_INSPECTBTCTX: u8 = 0xe6;
/// `OP_CHECKANCHORHEIGHTVERIFY`: fails unless the input carries this anchor floor.
pub const OP_CHECKANCHORHEIGHTVERIFY: u8 = 0xe7;
/// `OP_INSPECTBTCTX` selector for an output of the payment.
pub const FIELD_OUTPUT: i64 = 0;
/// The depth at which an anchor floor is judged: the block this many below the spending block.
pub const FLOOR_DEPTH: u32 = 60;
/// The most linking headers a proof may carry.
pub const MAX_LINKS: usize = 2016;
/// The deepest merkle branch a proof may carry.
pub const MAX_DEPTH: usize = 24;
/// The largest payment a proof may carry (Bitcoin's standardness ceiling).
pub const MAX_PAYMENT_BYTES: usize = 100_000;
/// Record type of a payment proof.
pub const RECORD_PAYMENT: u8 = 0x01;
/// Record type of an anchor floor.
pub const RECORD_FLOOR: u8 = 0x02;
/// A claim signals replacement, so a higher fee tier of the same claim replaces a lower one.
pub const CLAIM_SEQUENCE: u32 = 0xffff_fffd;
/// Bitcoin blocks the default deadline leaves for the payment to confirm.
pub const DEFAULT_DEADLINE_MARGIN: u32 = 6;
/// The buyer cancels a still-unconfirmed payment once Bitcoin's tip is this many blocks below `D`.
pub const CANCEL_BEFORE_DEADLINE: u32 = 2;
/// The highest height a script number holds: a height in the leaves above it is a
/// five-byte number, which the comparison opcodes refuse, so no claim or refund opens.
pub const MAX_HEIGHT: u32 = 0x7fff_ffff;
/// How far above Bitcoin's tip a deadline may be, and how many Bitcoin blocks a lock may
/// span from its floor to its deadline: a week. A buyer calls nothing payable beyond it,
/// and a completion service carries nothing beyond it.
pub const MAX_DEADLINE_AHEAD: u32 = 1008;
/// The fee rate a replacement pays for its own size above the fee it replaces (Bitcoin
/// Core's incremental relay fee, BIP125 rule 4), in satoshis per virtual byte.
pub const INCREMENTAL_RELAY_SAT_VB: u64 = 1;
/// The chain's block limit in virtual bytes, which the top fee tier is sized against.
pub const BLOCK_VSIZE: u64 = 89_999;
/// Sequentia blocks the top tier must hold the claim for (section 8.5: the 59 after the
/// first block anchored at the payment, less the one the going rate is tried in).
pub const TOP_TIER_BLOCKS: u64 = 58;
/// The largest payment, without its witness, a wallet makes for a swap: seven P2WPKH
/// inputs and two outputs fit. The fee tiers are priced for a proof that carries it
/// ([`PRICED_PROOF_BYTES`]); a heavier payment makes a heavier claim, whose fee rate is
/// lower than the tiers were priced for, so [`cancel_template`] refuses it.
pub const MAX_OWN_PAYMENT_BYTES: usize = 400;
/// The merkle depth the fee tiers allow a proof: a Bitcoin block of up to 16,384
/// transactions.
pub const PRICED_DEPTH: usize = 14;
/// The linking headers the fee tiers allow a proof: the lowest anchor recorded at or
/// above the payment is at most two blocks above it.
pub const PRICED_LINKS: usize = 2;
/// The proof the fee tiers are priced for: a payment of [`MAX_OWN_PAYMENT_BYTES`] at
/// [`PRICED_DEPTH`] with [`PRICED_LINKS`] headers, 1,584 bytes.
pub const PRICED_PROOF_BYTES: usize =
    proof_bytes(MAX_OWN_PAYMENT_BYTES, PRICED_DEPTH, PRICED_LINKS);

/// A proof's size in bytes ([`PaymentProof::encode`]) for a payment of `payment` bytes
/// without its witness, a merkle branch `depth` levels deep and `links` linking headers.
pub const fn proof_bytes(payment: usize, depth: usize, links: usize) -> usize {
    128 + 64 * depth + 80 * links + payment
}

/// The depth of the merkle branch of a transaction in a block of `txs` transactions.
pub fn merkle_depth(txs: usize) -> usize {
    let mut d = 0;
    while (1usize << d) < txs {
        d += 1;
    }
    d.max(1)
}

/// The unspendable internal key of the lock (the BIP341 "H" point).
pub const NUMS_HEX: &str = "50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0";

fn gen(m: impl std::fmt::Display) -> Error {
    Error::Generic(m.to_string())
}

fn nums() -> Result<XOnlyPublicKey, Error> {
    let b = hex_decode(NUMS_HEX)?;
    XOnlyPublicKey::from_slice(&b).map_err(gen)
}

/// Lower-case hex of bytes.
pub fn hex_encode(b: &[u8]) -> String {
    let mut s = String::with_capacity(b.len() * 2);
    for x in b {
        s.push_str(&format!("{x:02x}"));
    }
    s
}

/// Bytes of a hex string.
pub fn hex_decode(s: &str) -> Result<Vec<u8>, Error> {
    let s = s.trim();
    if s.len() % 2 != 0 {
        return Err(gen("odd-length hex"));
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).map_err(|_| gen("invalid hex")))
        .collect()
}

/// The minimal script-number encoding of `n`, as a witness item.
pub fn script_num(n: i64) -> Vec<u8> {
    if n == 0 {
        return vec![];
    }
    let neg = n < 0;
    let mut abs = n.unsigned_abs();
    let mut out = vec![];
    while abs > 0 {
        out.push((abs & 0xff) as u8);
        abs >>= 8;
    }
    if out.last().map(|b| b & 0x80 != 0).unwrap_or(false) {
        out.push(if neg { 0x80 } else { 0 });
    } else if neg {
        *out.last_mut().expect("non-empty") |= 0x80;
    }
    out
}

// ------------------------------------------------------------------ terms

/// Everything both sides agree before the seller locks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PayLockTerms {
    /// The asset sold.
    pub asset: AssetId,
    /// Its atoms in the lock.
    pub atoms: u64,
    /// The price, in satoshis, that the payment must pay at least.
    pub price_sat: u64,
    /// The buyer's key, which signs the claim.
    pub buyer: XOnlyPublicKey,
    /// The seller's key, which signs the refund.
    pub seller: XOnlyPublicKey,
    /// The seller's Bitcoin receiving key (compressed), fresh for every lock.
    pub receive_key: bitcoin::PublicKey,
    /// `F`: one below the anchor height of the Sequentia tip when the lock is built
    /// ([`floor_for`]). The payment is above it.
    pub floor: u32,
    /// `D`: the last Bitcoin height at which the payment may be mined.
    pub deadline: u32,
    /// `R`: the anchor floor of the refund; the swap sets `R = D`.
    pub refund_at: u32,
    /// A fee pot: a second output of the lock transaction, under the same two leaves,
    /// holding an asset block producers accept, from which the claim (or the refund)
    /// pays its fee when producers do not accept the locked asset (section 8.1).
    pub fee_pot: Option<FeePot>,
}

/// A fee pot: `atoms` of `asset` in an output of the lock transaction that pays the
/// lock's own script. The seller prices it into the offer; the claim spends it beside
/// the lock, with the same proof, and the buyer keeps what its fee leaves.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FeePot {
    /// The pot's asset, one producers accept as a fee.
    pub asset: AssetId,
    /// Its atoms.
    pub atoms: u64,
}

impl PayLockTerms {
    /// Terms with `R = D`, after checking the heights and amounts make a swap.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        asset: AssetId,
        atoms: u64,
        price_sat: u64,
        buyer: XOnlyPublicKey,
        seller: XOnlyPublicKey,
        receive_key: bitcoin::PublicKey,
        floor: u32,
        deadline: u32,
    ) -> Result<Self, Error> {
        let t = PayLockTerms {
            asset,
            atoms,
            price_sat,
            buyer,
            seller,
            receive_key,
            floor,
            deadline,
            refund_at: deadline,
            fee_pot: None,
        };
        t.sane()?;
        Ok(t)
    }

    /// The same terms with a fee pot in another asset (section 8.1).
    pub fn with_fee_pot(mut self, pot: FeePot) -> Result<Self, Error> {
        self.fee_pot = Some(pot);
        self.sane()?;
        Ok(self)
    }

    /// The checks every party runs on terms, whoever wrote them.
    pub fn sane(&self) -> Result<(), Error> {
        if self.atoms == 0 {
            return Err(gen("a lock of zero atoms"));
        }
        if self.price_sat == 0 || self.price_sat > 21_000_000 * 100_000_000 {
            return Err(gen(
                "the price must be between 1 satoshi and 21 million bitcoin",
            ));
        }
        for (name, h) in [
            ("floor F", self.floor),
            ("deadline D", self.deadline),
            ("refund height R", self.refund_at),
        ] {
            if h > MAX_HEIGHT {
                return Err(gen(format!(
                    "the {name} ({h}) is above {MAX_HEIGHT}, the highest height a script compares"
                )));
            }
        }
        if self.deadline <= self.floor {
            return Err(gen("the deadline D must be above the floor F"));
        }
        if self.refund_at != self.deadline {
            return Err(gen("the refund must open at the deadline (R = D)"));
        }
        if !self.receive_key.compressed {
            return Err(gen("the receiving key must be compressed"));
        }
        if let Some(pot) = &self.fee_pot {
            if pot.atoms == 0 {
                return Err(gen("a fee pot of zero atoms"));
            }
            if pot.asset == self.asset {
                return Err(gen(
                    "a fee pot in the locked asset adds nothing: the claim pays from the lock itself",
                ));
            }
        }
        Ok(())
    }

    /// The terms as JSON: what two parties exchange and what a completion service is given.
    pub fn to_json(&self) -> serde_json::Value {
        let mut v = serde_json::json!({
            "asset": self.asset.to_string(),
            "atoms": self.atoms,
            "price_sat": self.price_sat,
            "buyer": hex_encode(&self.buyer.serialize()),
            "seller": hex_encode(&self.seller.serialize()),
            "receive_key": hex_encode(&self.receive_key.to_bytes()),
            "floor": self.floor,
            "deadline": self.deadline,
            "refund_at": self.refund_at,
        });
        if let Some(pot) = &self.fee_pot {
            v["fee_pot"] = serde_json::json!({"asset": pot.asset.to_string(), "atoms": pot.atoms});
        }
        v
    }

    /// Terms read from [`PayLockTerms::to_json`]'s form, checked with [`PayLockTerms::sane`].
    pub fn from_json(v: &serde_json::Value) -> Result<Self, Error> {
        let s = |k: &str| {
            v.get(k)
                .and_then(|x| x.as_str())
                .ok_or_else(|| gen(format!("terms: missing {k}")))
        };
        let n = |k: &str| {
            v.get(k)
                .and_then(|x| x.as_u64())
                .ok_or_else(|| gen(format!("terms: missing {k}")))
        };
        let h32 = |k: &str| -> Result<u32, Error> {
            u32::try_from(n(k)?).map_err(|_| gen(format!("terms: {k} is not a height")))
        };
        let x = |k: &str| -> Result<XOnlyPublicKey, Error> {
            XOnlyPublicKey::from_slice(&hex_decode(s(k)?)?).map_err(gen)
        };
        let t = PayLockTerms {
            asset: s("asset")?.parse().map_err(gen)?,
            atoms: n("atoms")?,
            price_sat: n("price_sat")?,
            buyer: x("buyer")?,
            seller: x("seller")?,
            receive_key: bitcoin::PublicKey::from_slice(&hex_decode(s("receive_key")?)?)
                .map_err(gen)?,
            floor: h32("floor")?,
            deadline: h32("deadline")?,
            refund_at: h32("refund_at")?,
            fee_pot: match v.get("fee_pot") {
                None | Some(serde_json::Value::Null) => None,
                Some(p) => Some(FeePot {
                    asset: p
                        .get("asset")
                        .and_then(|x| x.as_str())
                        .ok_or_else(|| gen("terms: the fee pot has no asset"))?
                        .parse()
                        .map_err(gen)?,
                    atoms: p
                        .get("atoms")
                        .and_then(|x| x.as_u64())
                        .ok_or_else(|| gen("terms: the fee pot has no atoms"))?,
                }),
            },
        };
        t.sane()?;
        Ok(t)
    }

    /// The seller's receiving witness script, `<K> OP_CHECKSIGVERIFY OP_1 OP_CHECKSEQUENCEVERIFY`:
    /// the seller cannot spend the payment before it confirms, so it cannot pin it (section 8.3).
    pub fn receive_witness_script(&self) -> bitcoin::ScriptBuf {
        use crate::bitcoin::opcodes::all as b;
        bitcoin::script::Builder::new()
            .push_key(&self.receive_key)
            .push_opcode(b::OP_CHECKSIGVERIFY)
            .push_int(1)
            .push_opcode(b::OP_CSV)
            .into_script()
    }

    /// The receiving script's scriptPubKey (P2WSH).
    pub fn receive_script_pubkey(&self) -> bitcoin::ScriptBuf {
        bitcoin::ScriptBuf::new_p2wsh(&self.receive_witness_script().wscript_hash())
    }

    /// The receiving address on the given Bitcoin network.
    pub fn receive_address(&self, network: bitcoin::Network) -> bitcoin::Address {
        bitcoin::Address::p2wsh(&self.receive_witness_script(), network)
    }

    /// The claim leaf.
    pub fn claim_leaf(&self) -> Script {
        let program = self.receive_witness_script().wscript_hash().to_byte_array();
        Builder::new()
            .push_slice(&self.buyer.serialize())
            .push_opcode(OP_CHECKSIGVERIFY)
            .push_opcode(Op::from(OP_INSPECTBTCPAYMENT))
            .push_opcode(OP_DROP)
            .push_opcode(OP_DUP)
            .push_int(i64::from(self.floor))
            .push_opcode(OP_GREATERTHAN)
            .push_opcode(OP_VERIFY)
            .push_int(i64::from(self.deadline))
            .push_opcode(OP_LESSTHANOREQUAL)
            .push_opcode(OP_VERIFY)
            .push_int(FIELD_OUTPUT)
            .push_opcode(Op::from(OP_INSPECTBTCTX))
            .push_int(0) // witness version of the receiving script
            .push_opcode(OP_EQUALVERIFY)
            .push_slice(&program)
            .push_opcode(OP_EQUALVERIFY)
            .push_slice(&self.price_sat.to_le_bytes())
            .push_opcode(OP_GREATERTHANOREQUAL64)
            .into_script()
    }

    /// The refund leaf.
    pub fn refund_leaf(&self) -> Script {
        Builder::new()
            .push_int(i64::from(self.refund_at))
            .push_opcode(Op::from(OP_CHECKANCHORHEIGHTVERIFY))
            .push_opcode(OP_DROP)
            .push_slice(&self.seller.serialize())
            .push_opcode(OP_CHECKSIG)
            .into_script()
    }

    /// The lock's scriptPubKey and each leaf's control block.
    pub fn tree(&self) -> Result<LockTree, Error> {
        let claim = self.claim_leaf();
        let refund = self.refund_leaf();
        let secp = Secp256k1::verification_only();
        let info = TaprootBuilder::new()
            .add_leaf(1, claim.clone())
            .map_err(|e| gen(format!("taproot builder: {e:?}")))?
            .add_leaf(1, refund.clone())
            .map_err(|e| gen(format!("taproot builder: {e:?}")))?
            .finalize(&secp, nums()?)
            .map_err(|e| gen(format!("taproot finalize: {e:?}")))?;
        let cb = |s: &Script| {
            info.control_block(&(s.clone(), LeafVersion::default()))
                .map(|c| c.serialize())
                .ok_or_else(|| gen("no control block"))
        };
        Ok(LockTree {
            script_pubkey: Script::new_v1_p2tr_tweaked(info.output_key()),
            claim_control: cb(&claim)?,
            refund_control: cb(&refund)?,
            claim,
            refund,
        })
    }
}

/// The lock's output script and its two leaves.
#[derive(Debug, Clone)]
pub struct LockTree {
    /// The P2TR scriptPubKey the seller pays the asset to.
    pub script_pubkey: Script,
    /// The claim leaf.
    pub claim: Script,
    /// Its control block.
    pub claim_control: Vec<u8>,
    /// The refund leaf.
    pub refund: Script,
    /// Its control block.
    pub refund_control: Vec<u8>,
}

/// `F` for terms written now, from the anchor height `A` of the Sequentia tip: `A - 1`.
/// It is one below `A` because a Bitcoin reorganization replacing block `A` takes the lock
/// with it, and a payment mined again in the rival of `A` sits at `A`: with `F = A` it could
/// never open the lock (section 8.1).
pub fn floor_for(tip_anchor: u32) -> u32 {
    tip_anchor.saturating_sub(1)
}

/// `D` for terms written now: the Bitcoin tip plus a margin to confirm a payment.
/// There is no wait before paying, so nothing else is added.
pub fn deadline_for(btc_tip: u32, margin: u32) -> u32 {
    btc_tip.saturating_add(margin)
}

// ----------------------------------------------------- the buyer's checks

/// What a buyer's wallet checks a lock against before it pays, besides what only the
/// chains can tell: the certified child of the lock's block, the live tip, the anchor on
/// Bitcoin's best chain and the lock's ancestry (`lwk_paylock`'s `lock_block_reasons`).
#[derive(Debug, Clone)]
pub struct LockFacts<'a> {
    /// The lock transaction as mined.
    pub lock_tx: &'a Transaction,
    /// The lock's output index.
    pub vout: u32,
    /// `L`: the anchor height of the block the lock is mined in.
    pub lock_anchor: u32,
    /// Bitcoin's tip in the buyer's view.
    pub btc_tip: u32,
}

/// The buyer's own checks on a mined lock, leaf for leaf against the terms it
/// agreed. Returns every reason the lock is not payable, in words a wallet can
/// show; an empty list means these checks pass.
pub fn check_lock(terms: &PayLockTerms, facts: &LockFacts<'_>) -> Vec<String> {
    let mut why = vec![];
    if let Err(e) = terms.sane() {
        why.push(format!("the terms do not make a swap: {e}"));
        return why;
    }
    let tree = match terms.tree() {
        Ok(t) => t,
        Err(e) => {
            why.push(format!(
                "the lock's script cannot be built from the terms: {e}"
            ));
            return why;
        }
    };
    match facts.lock_tx.output.get(facts.vout as usize) {
        None => why.push("the lock transaction has no such output".into()),
        Some(o) => {
            if o.script_pubkey != tree.script_pubkey {
                why.push("the lock does not pay the agreed claim and refund leaves".into());
            }
            if o.asset != confidential::Asset::Explicit(terms.asset) {
                why.push("the lock does not hold the agreed asset in the clear".into());
            }
            if o.value != confidential::Value::Explicit(terms.atoms) {
                why.push("the lock does not hold the agreed amount in the clear".into());
            }
        }
    }
    if terms.fee_pot.is_some() && fee_pot_vout(terms, facts.lock_tx, facts.vout).is_none() {
        why.push(
            "the lock transaction carries no fee pot of the agreed asset and amount under the lock's leaves"
                .into(),
        );
    }
    if facts
        .lock_tx
        .input
        .iter()
        .any(|i| i.sequence.0 < 0xffff_fffe)
    {
        why.push("the lock signals replacement, so its seller could replace it".into());
    }
    if terms.floor > facts.lock_anchor {
        why.push(format!(
            "the lock's floor F ({}) is above the anchor of its own block ({})",
            terms.floor, facts.lock_anchor
        ));
    }
    if terms.floor >= facts.btc_tip {
        why.push(format!(
            "the lock's floor F ({}) is not below Bitcoin's tip {}",
            terms.floor, facts.btc_tip
        ));
    }
    if terms.deadline > facts.btc_tip.saturating_add(MAX_DEADLINE_AHEAD) {
        why.push(format!(
            "the deadline (Bitcoin block {}) is more than {MAX_DEADLINE_AHEAD} blocks above Bitcoin's tip {}",
            terms.deadline, facts.btc_tip
        ));
    }
    if terms.deadline - terms.floor > MAX_DEADLINE_AHEAD {
        why.push(format!(
            "the lock spans {} Bitcoin blocks from its floor to its deadline, more than {MAX_DEADLINE_AHEAD}",
            terms.deadline - terms.floor
        ));
    }
    if facts.btc_tip.saturating_add(CANCEL_BEFORE_DEADLINE) >= terms.deadline {
        why.push(format!(
            "the deadline (Bitcoin block {}) leaves no time to confirm a payment from tip {}",
            terms.deadline, facts.btc_tip
        ));
    }
    why
}

/// The output of the lock transaction that holds the terms' fee pot: it pays the lock's
/// own script, in the clear, exactly the pot's asset and atoms, at an index other than the
/// lock's. `None` when the terms have no pot or the transaction does not carry it.
pub fn fee_pot_vout(terms: &PayLockTerms, lock_tx: &Transaction, lock_vout: u32) -> Option<u32> {
    let pot = terms.fee_pot?;
    let spk = terms.tree().ok()?.script_pubkey;
    lock_tx
        .output
        .iter()
        .enumerate()
        .find(|(i, o)| {
            *i as u32 != lock_vout
                && o.script_pubkey == spk
                && o.asset == confidential::Asset::Explicit(pot.asset)
                && o.value == confidential::Value::Explicit(pot.atoms)
        })
        .map(|(i, _)| i as u32)
}

// --------------------------------------------------------- the proof record

/// A payment proof (record type `0x01`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PaymentProof {
    /// The payment's Bitcoin height `h`.
    pub height: u32,
    /// The coin anchor `C`: the anchor height of the block that created the lock.
    pub coin_anchor: u32,
    /// The payment block's 80-byte header.
    pub header: [u8; 80],
    /// `SHA256(coinbase)`, single.
    pub coinbase_sha: [u8; 32],
    /// The payment's position in its block.
    pub index: u32,
    /// The payment's merkle branch.
    pub payment_branch: Vec<[u8; 32]>,
    /// The coinbase's merkle branch, of the same length.
    pub coinbase_branch: Vec<[u8; 32]>,
    /// Headers from the payment's block's child up to a recorded anchor.
    pub links: Vec<[u8; 80]>,
    /// The payment without its witness.
    pub payment: Vec<u8>,
}

fn dsha(b: &[u8]) -> [u8; 32] {
    sha256d::Hash::hash(b).to_byte_array()
}

fn merkle_branch(leaves: &[[u8; 32]], mut index: usize) -> Vec<[u8; 32]> {
    let mut branch = vec![];
    let mut level = leaves.to_vec();
    while level.len() > 1 {
        if level.len() % 2 == 1 {
            level.push(*level.last().expect("non-empty"));
        }
        branch.push(level[index ^ 1]);
        level = level
            .chunks(2)
            .map(|p| {
                let mut c = [0u8; 64];
                c[..32].copy_from_slice(&p[0]);
                c[32..].copy_from_slice(&p[1]);
                dsha(&c)
            })
            .collect();
        index >>= 1;
    }
    branch
}

fn fold_branch(leaf: [u8; 32], branch: &[[u8; 32]], mut index: u32) -> [u8; 32] {
    let mut h = leaf;
    for s in branch {
        let mut c = [0u8; 64];
        if index & 1 == 1 {
            c[..32].copy_from_slice(s);
            c[32..].copy_from_slice(&h);
        } else {
            c[..32].copy_from_slice(&h);
            c[32..].copy_from_slice(s);
        }
        h = dsha(&c);
        index >>= 1;
    }
    h
}

/// A Bitcoin transaction's bytes without its witness: what its transaction id hashes.
pub fn strip_witness(raw: &[u8]) -> Result<Vec<u8>, Error> {
    let mut tx: bitcoin::Transaction = btc_deserialize(raw).map_err(gen)?;
    for i in tx.input.iter_mut() {
        i.witness = bitcoin::Witness::new();
    }
    Ok(btc_serialize(&tx))
}

/// A Bitcoin block header's hash, in internal byte order.
pub fn header_hash(h: &[u8; 80]) -> [u8; 32] {
    dsha(h)
}

/// Everything a proof is built from, as a Bitcoin daemon or an Esplora server gives it.
#[derive(Debug, Clone)]
pub struct ProofSource {
    /// The payment block's height.
    pub height: u32,
    /// Its 80-byte header.
    pub header: [u8; 80],
    /// Every transaction id of the block, in order, in internal byte order.
    pub txids: Vec<[u8; 32]>,
    /// The raw coinbase (with or without witness).
    pub coinbase: Vec<u8>,
    /// The raw payment (with or without witness).
    pub payment: Vec<u8>,
    /// Headers from `height + 1` up to the recorded anchor the proof links to.
    pub links: Vec<[u8; 80]>,
}

impl PaymentProof {
    /// Builds a proof from what a Bitcoin source returned, and checks it as the node will.
    pub fn build(src: &ProofSource, coin_anchor: u32) -> Result<Self, Error> {
        let payment = strip_witness(&src.payment)?;
        let coinbase = strip_witness(&src.coinbase)?;
        let txid = dsha(&payment);
        let index = src
            .txids
            .iter()
            .position(|t| *t == txid)
            .ok_or_else(|| gen("the payment is not in the block given"))?;
        if src.txids.first() != Some(&dsha(&coinbase)) {
            return Err(gen(
                "the coinbase given is not the block's first transaction",
            ));
        }
        let p = PaymentProof {
            height: src.height,
            coin_anchor,
            header: src.header,
            coinbase_sha: sha256::Hash::hash(&coinbase).to_byte_array(),
            index: index as u32,
            payment_branch: merkle_branch(&src.txids, index),
            coinbase_branch: merkle_branch(&src.txids, 0),
            links: src.links.clone(),
            payment,
        };
        p.check()?;
        Ok(p)
    }

    /// Checks 1 to 5 of the specification (section 4.1, and the links of 4.2), which
    /// depend only on the record: a proof that fails them would only be refused.
    pub fn check(&self) -> Result<(), Error> {
        let d = self.payment_branch.len();
        if d == 0 || d > MAX_DEPTH || self.coinbase_branch.len() != d {
            return Err(gen(
                "the merkle branches must have the same length, 1 to 24",
            ));
        }
        if self.index == 0 || u64::from(self.index) >= (1u64 << d) {
            return Err(gen("the payment's index must be above 0 and below 2^depth"));
        }
        if self.links.len() > MAX_LINKS {
            return Err(gen("a proof links at most 2,016 headers"));
        }
        if self.payment.len() > MAX_PAYMENT_BYTES || self.payment.len() == 64 {
            return Err(gen(
                "the payment's size is refused (64 bytes, or above 100,000)",
            ));
        }
        let tx: bitcoin::Transaction = btc_deserialize(&self.payment).map_err(gen)?;
        if tx.is_coinbase() {
            return Err(gen("the payment is a coinbase"));
        }
        let root = &self.header[36..68];
        if fold_branch(dsha(&self.payment), &self.payment_branch, self.index) != root {
            return Err(gen(
                "the payment's branch does not reach the header's merkle root",
            ));
        }
        let cb_leaf = dsha_single(&self.coinbase_sha);
        if fold_branch(cb_leaf, &self.coinbase_branch, 0) != root {
            return Err(gen(
                "the coinbase's branch does not reach the header's merkle root",
            ));
        }
        // One encoding of the index: where a node's sibling is itself, the bit is 0.
        let mut h = dsha(&self.payment);
        let mut idx = self.index;
        for s in &self.payment_branch {
            if *s == h && idx & 1 == 1 {
                return Err(gen("the payment's index is not canonical"));
            }
            let mut c = [0u8; 64];
            if idx & 1 == 1 {
                c[..32].copy_from_slice(s);
                c[32..].copy_from_slice(&h);
            } else {
                c[..32].copy_from_slice(&h);
                c[32..].copy_from_slice(s);
            }
            h = dsha(&c);
            idx >>= 1;
        }
        let mut prev = header_hash(&self.header);
        for l in &self.links {
            if l[4..36] != prev {
                return Err(gen("a linking header does not follow the one before it"));
            }
            prev = header_hash(l);
        }
        Ok(())
    }

    /// The anchor the proof links to: the last linking header's hash, or the block's own.
    pub fn linked_anchor(&self) -> (u32, [u8; 32]) {
        let h = self.height + self.links.len() as u32;
        let hash = self
            .links
            .last()
            .map(header_hash)
            .unwrap_or_else(|| header_hash(&self.header));
        (h, hash)
    }

    /// The payment's transaction id, in internal byte order.
    pub fn payment_txid(&self) -> [u8; 32] {
        dsha(&self.payment)
    }

    /// The record's one valid encoding.
    pub fn encode(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(
            128 + 64 * self.payment_branch.len() + 80 * self.links.len() + self.payment.len(),
        );
        v.push(RECORD_PAYMENT);
        v.extend(self.height.to_le_bytes());
        v.extend(self.coin_anchor.to_le_bytes());
        v.extend(self.header);
        v.extend(self.coinbase_sha);
        v.push(self.payment_branch.len() as u8);
        v.extend(self.index.to_le_bytes());
        for b in &self.payment_branch {
            v.extend(b);
        }
        for b in &self.coinbase_branch {
            v.extend(b);
        }
        v.extend((self.links.len() as u16).to_le_bytes());
        for l in &self.links {
            v.extend(l);
        }
        v.extend(&self.payment);
        v
    }
}

fn dsha_single(sha: &[u8; 32]) -> [u8; 32] {
    sha256::Hash::hash(sha).to_byte_array()
}

/// An anchor floor record (type `0x02`).
pub fn floor_record(height: u32) -> Vec<u8> {
    let mut v = vec![RECORD_FLOOR];
    v.extend(height.to_le_bytes());
    v
}

/// The outputs of a Bitcoin payment that pay the receiving script at least the price.
pub fn paying_outputs(terms: &PayLockTerms, payment_raw: &[u8]) -> Result<Vec<u32>, Error> {
    let tx: bitcoin::Transaction = btc_deserialize(payment_raw).map_err(gen)?;
    let spk = terms.receive_script_pubkey();
    Ok(tx
        .output
        .iter()
        .enumerate()
        .filter(|(_, o)| o.script_pubkey == spk && o.value.to_sat() >= terms.price_sat)
        .map(|(i, _)| i as u32)
        .collect())
}

// --------------------------------------------------- the claim and the refund

fn explicit_out(asset: AssetId, value: u64, script_pubkey: Script) -> TxOut {
    TxOut {
        asset: confidential::Asset::Explicit(asset),
        value: confidential::Value::Explicit(value),
        nonce: confidential::Nonce::Null,
        script_pubkey,
        witness: TxOutWitness::default(),
    }
}

/// The lock's output, as the claim and the refund spend it.
pub fn lock_txout(terms: &PayLockTerms) -> Result<TxOut, Error> {
    Ok(explicit_out(
        terms.asset,
        terms.atoms,
        terms.tree()?.script_pubkey,
    ))
}

/// Where a claim's or a refund's fee comes from (section 8.1). No asset is a fallback: a
/// wallet picks a source whose asset block producers accept, and declines the trade when
/// it has none.
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(clippy::large_enum_variant)] // one per claim; boxing buys nothing
pub enum FeeSource {
    /// The locked asset itself: the default, when producers accept it.
    Locked,
    /// The terms' fee pot, at this output of the lock transaction, spent beside the lock
    /// through the same leaf.
    Pot(u32),
    /// A coin of the signer's own, in an asset producers accept. Its wallet signs that
    /// input. The claim's (or the refund's) signature commits to the coin's outpoint and
    /// output, so it authorises nothing but this one transaction.
    Coin {
        /// The coin.
        outpoint: OutPoint,
        /// Its output, in the clear.
        txout: TxOut,
    },
}

/// A fee: its source, its atoms, and where what the source leaves goes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FeePlan {
    /// Where the fee comes from.
    pub source: FeeSource,
    /// The fee, in atoms of the source's asset.
    pub fee: u64,
    /// Where what a pot or a coin leaves after the fee goes; `None` sends it with the asset.
    pub change: Option<Script>,
}

impl FeePlan {
    /// A fee of `fee` atoms of the locked asset.
    pub fn locked(fee: u64) -> Self {
        FeePlan {
            source: FeeSource::Locked,
            fee,
            change: None,
        }
    }

    /// The asset the fee is paid in.
    pub fn asset(&self, terms: &PayLockTerms) -> Result<AssetId, Error> {
        match &self.source {
            FeeSource::Locked => Ok(terms.asset),
            FeeSource::Pot(_) => terms
                .fee_pot
                .map(|p| p.asset)
                .ok_or_else(|| gen("the terms have no fee pot")),
            FeeSource::Coin { txout, .. } => match txout.asset {
                confidential::Asset::Explicit(a) => Ok(a),
                _ => Err(gen("a fee coin must hold its asset in the clear")),
            },
        }
    }
}

/// A spend of the lock (a claim or a refund), before its signatures, with the outputs its
/// inputs spend.
#[derive(Debug, Clone)]
pub struct LockSpend {
    /// The transaction.
    pub tx: Transaction,
    /// The output each input spends, in input order.
    pub prevouts: Vec<TxOut>,
    /// The inputs that spend the lock's script: the lock, and the fee pot when it pays.
    pub lock_inputs: Vec<usize>,
}

fn txin(previous_output: OutPoint, sequence: u32) -> TxIn {
    TxIn {
        previous_output,
        sequence: Sequence(sequence),
        ..Default::default()
    }
}

/// The lock spent to `to`, its fee paid as `plan` says. Input 0 is the lock; a pot or a
/// coin is input 1. Output 0 pays the asset to `to` (less the fee when the locked asset
/// pays it), then what the pot or coin leaves, then the fee.
pub fn lock_spend(
    terms: &PayLockTerms,
    lock: OutPoint,
    to: Script,
    plan: &FeePlan,
    sequence: u32,
) -> Result<LockSpend, Error> {
    let fee = plan.fee;
    let mut input = vec![txin(lock, sequence)];
    let mut prevouts = vec![lock_txout(terms)?];
    let mut lock_inputs = vec![0];
    let (fee_asset, left, left_to) = match &plan.source {
        FeeSource::Locked => {
            if fee == 0 || fee >= terms.atoms {
                return Err(gen(format!(
                    "the fee must be between 1 and {} atoms of the locked asset",
                    terms.atoms.saturating_sub(1)
                )));
            }
            let tx = Transaction {
                version: 2,
                lock_time: LockTime::ZERO,
                input,
                output: vec![
                    explicit_out(terms.asset, terms.atoms - fee, to),
                    explicit_out(terms.asset, fee, Script::new()),
                ],
            };
            return Ok(LockSpend {
                tx,
                prevouts,
                lock_inputs,
            });
        }
        FeeSource::Pot(vout) => {
            let pot = terms
                .fee_pot
                .ok_or_else(|| gen("the terms have no fee pot"))?;
            if *vout == lock.vout {
                return Err(gen("the fee pot is the lock's own output"));
            }
            if fee == 0 || fee > pot.atoms {
                return Err(gen(format!(
                    "the fee must be between 1 and {} atoms of the fee pot",
                    pot.atoms
                )));
            }
            input.push(txin(OutPoint::new(lock.txid, *vout), sequence));
            prevouts.push(explicit_out(
                pot.asset,
                pot.atoms,
                terms.tree()?.script_pubkey,
            ));
            lock_inputs.push(1);
            (pot.asset, pot.atoms - fee, plan.change.clone())
        }
        FeeSource::Coin { outpoint, txout } => {
            let (asset, value) = match (txout.asset, txout.value) {
                (confidential::Asset::Explicit(a), confidential::Value::Explicit(v)) => (a, v),
                _ => {
                    return Err(gen(
                        "a fee coin must hold its asset and amount in the clear",
                    ))
                }
            };
            if outpoint.txid == lock.txid {
                return Err(gen(
                    "a fee coin cannot be an output of the lock transaction",
                ));
            }
            if fee == 0 || fee > value {
                return Err(gen(format!(
                    "the fee must be between 1 and {value} atoms of the fee coin"
                )));
            }
            input.push(txin(*outpoint, sequence));
            prevouts.push(txout.clone());
            (asset, value - fee, plan.change.clone())
        }
    };
    let mut output = vec![explicit_out(terms.asset, terms.atoms, to.clone())];
    if left > 0 {
        output.push(explicit_out(fee_asset, left, left_to.unwrap_or(to)));
    }
    output.push(explicit_out(fee_asset, fee, Script::new()));
    Ok(LockSpend {
        tx: Transaction {
            version: 2,
            lock_time: LockTime::ZERO,
            input,
            output,
        },
        prevouts,
        lock_inputs,
    })
}

fn sign_leaf(
    spend: &LockSpend,
    input: usize,
    leaf: &Script,
    genesis: BlockHash,
    sk: &SecretKey,
) -> Result<Vec<u8>, Error> {
    let sighash = SighashCache::new(&spend.tx)
        .taproot_script_spend_signature_hash(
            input,
            &Prevouts::All(&spend.prevouts),
            ScriptPath::with_defaults(leaf),
            SchnorrSighashType::Default,
            genesis,
        )
        .map_err(gen)?;
    let secp = Secp256k1::new();
    let kp = Keypair::from_secret_key(&secp, sk);
    let sig = secp.sign_schnorr_no_aux_rand(&Message::from_digest(sighash.to_byte_array()), &kp);
    Ok(sig.serialize().to_vec())
}

/// Takes the witnesses of the inputs this key does not sign (a fee coin) from a copy of
/// the same transaction its wallet signed. The two must be the same transaction.
fn take_wallet_witnesses(
    spend: &mut LockSpend,
    wallet_signed: Option<&Transaction>,
) -> Result<(), Error> {
    let Some(w) = wallet_signed else {
        return Ok(());
    };
    if w.txid() != spend.tx.txid() {
        return Err(gen(
            "the wallet-signed transaction is not this claim or refund: it spends or pays something else",
        ));
    }
    for i in 0..spend.tx.input.len() {
        if !spend.lock_inputs.contains(&i) {
            spend.tx.input[i].witness = w.input[i].witness.clone();
        }
    }
    Ok(())
}

fn check_key(sk: &SecretKey, want: &XOnlyPublicKey, who: &str) -> Result<(), Error> {
    let secp = Secp256k1::new();
    if Keypair::from_secret_key(&secp, sk).x_only_public_key().0 != *want {
        return Err(gen(format!("the key given is not the terms' {who} key")));
    }
    Ok(())
}

/// The buyer's claim, signed and ready for a proof: input 0 spends the lock through
/// the claim leaf, output 0 pays the asset less the fee to `to`, output 1 is the fee,
/// paid in the asset being moved. Its witness waits for the payment's output index
/// and its proof ([`attach_proof`]), neither of which the signature covers.
pub fn sign_claim(
    terms: &PayLockTerms,
    lock: OutPoint,
    to: Script,
    fee: u64,
    genesis: BlockHash,
    buyer_sk: &SecretKey,
) -> Result<Transaction, Error> {
    sign_claim_with(
        terms,
        lock,
        to,
        &FeePlan::locked(fee),
        genesis,
        buyer_sk,
        None,
    )
}

/// The buyer's claim with its fee paid as `plan` says. Every input that spends the lock's
/// script (the lock, and the fee pot) is signed through the claim leaf. A fee coin's input
/// is the buyer's wallet's to sign: pass the copy the wallet signed as `wallet_signed`, a
/// copy of [`lock_spend`]'s transaction (the template); without it that input is left
/// unsigned.
pub fn sign_claim_with(
    terms: &PayLockTerms,
    lock: OutPoint,
    to: Script,
    plan: &FeePlan,
    genesis: BlockHash,
    buyer_sk: &SecretKey,
    wallet_signed: Option<&Transaction>,
) -> Result<Transaction, Error> {
    check_key(buyer_sk, &terms.buyer, "buyer")?;
    let tree = terms.tree()?;
    let mut spend = lock_spend(terms, lock, to, plan, CLAIM_SEQUENCE)?;
    take_wallet_witnesses(&mut spend, wallet_signed)?;
    for &i in &spend.lock_inputs.clone() {
        let sig = sign_leaf(&spend, i, &tree.claim, genesis, buyer_sk)?;
        spend.tx.input[i].witness = TxInWitness {
            script_witness: vec![
                script_num(0),
                sig,
                tree.claim.to_bytes(),
                tree.claim_control.clone(),
            ],
            ..Default::default()
        };
    }
    Ok(spend.tx)
}

/// Completes a signed claim with a proof and the index of the payment's output that
/// pays the seller. Every input that spends the claim leaf (the lock, and a fee pot)
/// carries the proof. The transaction id is unchanged; only its witness id moves.
pub fn attach_proof(
    claim: &Transaction,
    proof: &PaymentProof,
    payment_vout: u32,
) -> Result<Transaction, Error> {
    let mut tx = claim.clone();
    let leaf = match tx.input.first().map(|i| &i.witness.script_witness) {
        Some(w) if w.len() == 4 => w[2].clone(),
        Some(_) => return Err(gen("the claim's witness is not <i> <sig> <leaf> <control>")),
        None => return Err(gen("a claim with no input")),
    };
    let record = proof.encode();
    for i in tx.input.iter_mut() {
        let w = &mut i.witness;
        if w.script_witness.len() == 4 && w.script_witness[2] == leaf {
            w.script_witness[0] = script_num(i64::from(payment_vout));
            w.pegin_witness = vec![record.clone()];
        }
    }
    Ok(tx)
}

/// Checks a signed claim the way a node will, short of its proof: input 0 spends `lock`;
/// every input that spends the lock transaction does so through the terms' claim leaf
/// and control block, with the buyer's signature over this very transaction (the
/// default sighash, which commits to every input, every output, every spent output and
/// the chain's `genesis`); and any other input (a fee coin) is a signed P2WPKH spend.
/// `coin` returns the output a fee coin spends. A claim that passes can be completed by
/// anyone; one that fails is nobody's to hold, whoever hands it over.
pub fn verify_claim(
    terms: &PayLockTerms,
    lock: OutPoint,
    claim: &Transaction,
    genesis: BlockHash,
    coin: &mut dyn FnMut(&OutPoint) -> Result<Option<TxOut>, Error>,
) -> Result<(), Error> {
    use crate::elements::hashes::hash160;
    use crate::elements::secp256k1_zkp::{ecdsa, schnorr, PublicKey};
    use crate::elements::{EcdsaSighashType, PubkeyHash};

    if claim.input.first().map(|i| i.previous_output) != Some(lock) {
        return Err(gen("the claim does not spend the lock as its first input"));
    }
    let tree = terms.tree()?;
    let leaf = tree.claim.to_bytes();
    let mut prevouts = Vec::with_capacity(claim.input.len());
    for i in &claim.input {
        let op = i.previous_output;
        let out = if op == lock {
            lock_txout(terms)?
        } else if op.txid == lock.txid {
            let pot = terms.fee_pot.ok_or_else(|| {
                gen("the claim spends another output of the lock transaction, and the terms have no fee pot")
            })?;
            explicit_out(pot.asset, pot.atoms, tree.script_pubkey.clone())
        } else {
            coin(&op)?.ok_or_else(|| {
                gen(format!(
                    "the claim's fee coin {}:{} is not known to the node",
                    op.txid, op.vout
                ))
            })?
        };
        prevouts.push(out);
    }
    let secp = Secp256k1::verification_only();
    let mut cache = SighashCache::new(claim);
    for (n, input) in claim.input.iter().enumerate() {
        let w = &input.witness.script_witness;
        if input.previous_output.txid == lock.txid {
            if w.len() != 4 || w[2] != leaf {
                return Err(gen(format!(
                    "the claim's input {n} spends the lock transaction but not through the terms' claim leaf"
                )));
            }
            if w[3] != tree.claim_control {
                return Err(gen(format!(
                    "the claim's input {n} carries a control block that is not the lock's"
                )));
            }
            let sig = schnorr::Signature::from_slice(&w[1]).map_err(|_| {
                gen(format!(
                    "the claim's input {n} carries no 64-byte signature of the default sighash"
                ))
            })?;
            let sighash = cache
                .taproot_script_spend_signature_hash(
                    n,
                    &Prevouts::All(&prevouts),
                    ScriptPath::with_defaults(&tree.claim),
                    SchnorrSighashType::Default,
                    genesis,
                )
                .map_err(gen)?;
            secp.verify_schnorr(
                &sig,
                &Message::from_digest(sighash.to_byte_array()),
                &terms.buyer,
            )
            .map_err(|_| {
                gen(format!(
                    "the claim's input {n} is not signed by the terms' buyer for this transaction"
                ))
            })?;
        } else {
            let spk = &prevouts[n].script_pubkey;
            if !spk.is_v0_p2wpkh() {
                return Err(gen(format!(
                    "the claim's fee coin (input {n}) is not a P2WPKH output: its signature cannot be checked"
                )));
            }
            if w.len() != 2 || w[1].len() != 33 {
                return Err(gen(format!(
                    "the claim's fee coin (input {n}) is not signed"
                )));
            }
            let pkh = hash160::Hash::hash(&w[1]);
            if pkh.as_byte_array()[..] != spk.as_bytes()[2..22] {
                return Err(gen(format!(
                    "the claim's fee coin (input {n}) is signed by a key that is not the coin's"
                )));
            }
            let (ty, der) = w[0]
                .split_last()
                .ok_or_else(|| gen(format!("the claim's fee coin (input {n}) is not signed")))?;
            let ty = EcdsaSighashType::from_standard(u32::from(*ty)).map_err(|_| {
                gen(format!(
                    "the claim's fee coin (input {n}) has a non-standard sighash type"
                ))
            })?;
            let code = Script::new_p2pkh(&PubkeyHash::from_raw_hash(pkh));
            let sighash = cache.segwitv0_sighash(n, &code, prevouts[n].value, ty);
            let sig = ecdsa::Signature::from_der(der).map_err(|_| {
                gen(format!(
                    "the claim's fee coin (input {n}) carries no DER signature"
                ))
            })?;
            let pk = PublicKey::from_slice(&w[1]).map_err(gen)?;
            secp.verify_ecdsa(&Message::from_digest(sighash.to_byte_array()), &sig, &pk)
                .map_err(|_| {
                    gen(format!(
                        "the claim's fee coin (input {n}) is not signed by its key for this transaction"
                    ))
                })?;
        }
    }
    Ok(())
}

/// The seller's refund: valid once the block 60 below it is anchored at `R` or above.
pub fn sign_refund(
    terms: &PayLockTerms,
    lock: OutPoint,
    to: Script,
    fee: u64,
    genesis: BlockHash,
    seller_sk: &SecretKey,
) -> Result<Transaction, Error> {
    sign_refund_with(
        terms,
        lock,
        to,
        &FeePlan::locked(fee),
        genesis,
        seller_sk,
        None,
    )
}

/// The seller's refund with its fee paid as `plan` says: from the fee pot, which it takes
/// back with the lock, or from a coin of the seller's own (`wallet_signed` as for
/// [`sign_claim_with`]). Each input that spends the lock's script carries the refund's
/// anchor floor record.
pub fn sign_refund_with(
    terms: &PayLockTerms,
    lock: OutPoint,
    to: Script,
    plan: &FeePlan,
    genesis: BlockHash,
    seller_sk: &SecretKey,
    wallet_signed: Option<&Transaction>,
) -> Result<Transaction, Error> {
    check_key(seller_sk, &terms.seller, "seller")?;
    let tree = terms.tree()?;
    let mut spend = lock_spend(terms, lock, to, plan, CLAIM_SEQUENCE)?;
    take_wallet_witnesses(&mut spend, wallet_signed)?;
    for &i in &spend.lock_inputs.clone() {
        let sig = sign_leaf(&spend, i, &tree.refund, genesis, seller_sk)?;
        spend.tx.input[i].witness = TxInWitness {
            script_witness: vec![sig, tree.refund.to_bytes(), tree.refund_control.clone()],
            pegin_witness: vec![floor_record(terms.refund_at)],
            ..Default::default()
        };
    }
    Ok(spend.tx)
}

/// Checks a signed refund the way a node will, short of its heights: its one input spends
/// `lock` through the terms' refund leaf and control block, with the anchor floor's record
/// and the seller's signature over this very transaction. A refund that passes can be sent
/// by anyone, and pays only whom the seller named. One paying its fee from a pot or a coin
/// is refused: it has a second input.
pub fn verify_refund(
    terms: &PayLockTerms,
    lock: OutPoint,
    refund: &Transaction,
    genesis: BlockHash,
) -> Result<(), Error> {
    use crate::elements::secp256k1_zkp::schnorr;

    let [input] = refund.input.as_slice() else {
        return Err(gen("the refund spends more than the lock"));
    };
    if input.previous_output != lock {
        return Err(gen("the refund does not spend the lock"));
    }
    if refund.lock_time != LockTime::ZERO {
        return Err(gen("the refund is time-locked"));
    }
    let tree = terms.tree()?;
    let w = &input.witness.script_witness;
    if w.len() != 3 || w[1] != tree.refund.to_bytes() || w[2] != tree.refund_control {
        return Err(gen(
            "the refund does not spend through the terms' refund leaf",
        ));
    }
    if input.witness.pegin_witness != [floor_record(terms.refund_at)] {
        return Err(gen("the refund does not carry its anchor floor"));
    }
    let sig = schnorr::Signature::from_slice(&w[0])
        .map_err(|_| gen("the refund carries no 64-byte signature of the default sighash"))?;
    let sighash = SighashCache::new(refund)
        .taproot_script_spend_signature_hash(
            0,
            &Prevouts::All(&[lock_txout(terms)?]),
            ScriptPath::with_defaults(&tree.refund),
            SchnorrSighashType::Default,
            genesis,
        )
        .map_err(gen)?;
    Secp256k1::verification_only()
        .verify_schnorr(
            &sig,
            &Message::from_digest(sighash.to_byte_array()),
            &terms.seller,
        )
        .map_err(|_| gen("the refund is not signed by the terms' seller for this transaction"))
}

/// The fee a claim or a refund pays: the asset and atoms of its fee output.
pub fn fee_of(tx: &Transaction) -> Option<(AssetId, u64)> {
    tx.output
        .iter()
        .find(|o| o.script_pubkey.is_empty())
        .and_then(|o| match (o.asset, o.value) {
            (confidential::Asset::Explicit(a), confidential::Value::Explicit(v)) => Some((a, v)),
            _ => None,
        })
}

/// The witness bytes a fee coin's wallet adds to an input it has not signed yet: a P2WPKH
/// spend, the usual wallet coin. Pricing only.
const UNSIGNED_INPUT_WITNESS: u64 = 108;

/// A claim's virtual size with a proof of `proof_bytes` on every input that spends the
/// claim leaf, for pricing its fee tiers.
pub fn claim_vsize(claim: &Transaction, proof_bytes: usize) -> u64 {
    let base = crate::elements::encode::serialize(&Transaction {
        input: claim
            .input
            .iter()
            .map(|i| TxIn {
                witness: TxInWitness::default(),
                ..i.clone()
            })
            .collect(),
        ..claim.clone()
    })
    .len() as u64;
    let proofs = claim
        .input
        .iter()
        .filter(|i| i.witness.script_witness.len() == 4)
        .count() as u64;
    let unsigned = claim
        .input
        .iter()
        .filter(|i| i.witness.script_witness.is_empty())
        .count() as u64;
    let total = crate::elements::encode::serialize(claim).len() as u64
        + proofs * (proof_bytes as u64 + 3)
        + unsigned * UNSIGNED_INPUT_WITNESS;
    let weight = base * 3 + total;
    weight.div_ceil(4)
}

/// The top fee tier (section 8.5): what a seller must outbid on every block the claim
/// can be mined in before the refund is valid, so that keeping the claim out costs more
/// than the asset is worth. `atoms` is `V`, the value locked, expressed in atoms of the
/// asset the tier pays its fee in (the locked asset's own atoms when it pays). `stale_ratio`
/// is `m`, the most a fee asset's published rate may exceed its market price; the seller's
/// share of the blocks is taken as one half.
pub fn top_tier_fee(
    atoms: u64,
    claim_vsize: u64,
    block_vsize: u64,
    blocks: u64,
    stale_ratio: u64,
) -> u64 {
    // V * v * m * 4 / (B * N * (1 - s) * 3), with s = 1/2.
    let num = u128::from(atoms) * u128::from(claim_vsize) * u128::from(stale_ratio.max(1)) * 8;
    let den = u128::from(block_vsize.max(1)) * u128::from(blocks.max(1)) * 3;
    num.div_ceil(den).min(u128::from(atoms.saturating_sub(1))) as u64
}

// ---------------------------------------------------------------- the cancel

/// The buyer's cancel of its own payment, unsigned: it spends every input of the
/// payment back to the buyer, so it replaces the payment if the payment has not
/// confirmed. `prevout_values` are the amounts the payment's inputs spend, in order.
/// The buyer's Bitcoin wallet signs it before the payment is broadcast and hands it
/// to the completion service, which broadcasts it two blocks before `deadline` (`D`).
/// Its lock time is that height ([`cancel_lock_time`]): no block below `D - 1` takes it,
/// so whoever holds the signed cancel cannot use it to undo a payment that has time left.
pub fn cancel_template(
    payment_raw: &[u8],
    prevout_values: &[u64],
    to: bitcoin::ScriptBuf,
    fee_sat: u64,
    deadline: u32,
) -> Result<bitcoin::Transaction, Error> {
    let pay: bitcoin::Transaction = btc_deserialize(payment_raw).map_err(gen)?;
    check_own_payment(&pay)?;
    let pay_fee = payment_fee(&pay, prevout_values)?;
    let floor = cancel_fee_floor(payment_raw, prevout_values, to.clone())?;
    if fee_sat < floor {
        return Err(gen(format!(
            "the cancel must pay at least {floor} sat: the payment's own fee ({pay_fee} sat) and \
             {INCREMENTAL_RELAY_SAT_VB} sat per virtual byte of its own size, or Bitcoin nodes do not let it replace the payment"
        )));
    }
    let total: u64 = prevout_values.iter().sum();
    let value = total
        .checked_sub(fee_sat)
        .filter(|v| *v > 330 && *v >= to.minimal_non_dust().to_sat())
        .ok_or_else(|| gen("the cancel's fee leaves nothing to return"))?;
    let mut cancel = cancel_tx(&pay, value, to);
    cancel.lock_time = cancel_lock_time(deadline)?;
    Ok(cancel)
}

/// The lock time of a cancel: two blocks below `deadline`, the tip at which it is due
/// ([`cancel_due`]). Bitcoin takes a transaction locked at height `h` in block `h + 1`
/// at the earliest, and its mempool from tip `h`.
pub fn cancel_lock_time(deadline: u32) -> Result<bitcoin::absolute::LockTime, Error> {
    let due = deadline
        .checked_sub(CANCEL_BEFORE_DEADLINE)
        .filter(|h| *h > 0)
        .ok_or_else(|| gen("the deadline is too low for a cancel before it"))?;
    bitcoin::absolute::LockTime::from_height(due)
        .map_err(|e| gen(format!("the deadline is not a block height: {e}")))
}

/// Checks a cancel no Bitcoin node judges yet, its lock time being ahead of the chain: the
/// signature of every input against the output it spends (`prevouts`, in order), that it is
/// final by the time it is due, with no wait of its own on its inputs, and that it pays
/// enough to replace `payment`, whose coins it spends. A signature must cover the whole
/// transaction, or whoever sees the cancel could send its bitcoin elsewhere. Returns its
/// fee, or `None` when an input is neither P2WPKH nor a P2TR key spend: only a node can say.
pub fn check_early_cancel(
    cancel: &bitcoin::Transaction,
    prevouts: &[bitcoin::TxOut],
    payment: &bitcoin::Transaction,
    deadline: u32,
) -> Result<Option<u64>, Error> {
    if prevouts.len() != cancel.input.len() {
        return Err(gen("one output per input of the cancel is needed"));
    }
    if !cancel.lock_time.is_block_height()
        || cancel.lock_time.to_consensus_u32() > cancel_lock_time(deadline)?.to_consensus_u32()
    {
        return Err(gen(format!(
            "the cancel's lock time {} is past two blocks before the deadline",
            cancel.lock_time
        )));
    }
    let coins = |t: &bitcoin::Transaction| {
        let mut c: Vec<_> = t.input.iter().map(|i| i.previous_output).collect();
        c.sort();
        c
    };
    let spent = coins(cancel);
    if spent.windows(2).any(|p| p[0] == p[1]) || spent != coins(payment) {
        return Err(gen("the cancel does not spend exactly the payment's coins"));
    }
    // Bitcoin looks at the lock time first: a wait of an input's own would show only then.
    if !cancel.is_lock_time_enabled()
        || (cancel.version.0 >= 2 && cancel.input.iter().any(|i| i.sequence.is_relative_lock_time()))
    {
        return Err(gen(
            "the cancel's inputs must let its lock time count and hold no wait of their own (sequence 0xfffffffd)",
        ));
    }
    for i in 0..cancel.input.len() {
        if !verify_key_spend(cancel, prevouts, i)? {
            return Ok(None);
        }
    }
    // The payment spends the same coins, in an order of its own.
    let sum = |outs: &[bitcoin::TxOut]| {
        outs.iter()
            .try_fold(0u64, |s, o| s.checked_add(o.value.to_sat()))
            .filter(|s| *s <= bitcoin::Amount::MAX_MONEY.to_sat())
    };
    let total = sum(prevouts).ok_or_else(|| gen("the coins are worth more than exist"))?;
    let fee_of = |t: &bitcoin::Transaction| total.checked_sub(sum(&t.output)?);
    let fee = fee_of(cancel).ok_or_else(|| gen("the cancel spends less than it pays"))?;
    let pay_fee = fee_of(payment).ok_or_else(|| gen("the payment spends less than it pays"))?;
    let (size, pay_size) = (cancel.vsize() as u64, payment.vsize() as u64);
    if fee < pay_fee + INCREMENTAL_RELAY_SAT_VB * size || u128::from(fee) * u128::from(pay_size) <= u128::from(pay_fee) * u128::from(size)
    {
        return Err(gen(format!(
            "the cancel pays {fee} sat, not enough to replace the payment, which pays {pay_fee}"
        )));
    }
    Ok(Some(fee))
}

/// Checks the signature of input `i` of `tx`, over the outputs it spends (`prevouts`, in
/// order). It must cover the whole transaction. `false` when the output is neither P2WPKH
/// nor spent through a P2TR key: only a node can say.
pub(crate) fn verify_key_spend(
    tx: &bitcoin::Transaction,
    prevouts: &[bitcoin::TxOut],
    i: usize,
) -> Result<bool, Error> {
    use bitcoin::hashes::hash160;
    use bitcoin::secp256k1::{Message, Secp256k1, XOnlyPublicKey};
    use bitcoin::sighash::{Prevouts, SighashCache};
    let secp = Secp256k1::verification_only();
    let mut cache = SighashCache::new(tx);
    let bad = || gen(format!("the cancel's signature of input {i} does not verify"));
    let partial = || {
        gen(format!(
            "the cancel's signature of input {i} does not cover the whole transaction"
        ))
    };
    let (input, out) = (&tx.input[i], &prevouts[i]);
    let (spk, w) = (&out.script_pubkey, &input.witness);
    if !input.script_sig.is_empty() {
        return if spk.is_witness_program() {
            Err(bad())
        } else {
            Ok(false)
        };
    }
    if spk.is_p2wpkh() {
        let (Some(sig), Some(key), 2) = (w.nth(0), w.nth(1), w.len()) else {
            return Err(bad());
        };
        if key.len() != 33 || hash160::Hash::hash(key).as_byte_array()[..] != spk.as_bytes()[2..] {
            return Err(bad());
        }
        let sig = bitcoin::ecdsa::Signature::from_slice(sig).map_err(|_| bad())?;
        let mut low = sig.signature;
        low.normalize_s();
        if low != sig.signature {
            return Err(bad()); // nodes do not relay it
        }
        if sig.sighash_type != bitcoin::EcdsaSighashType::All {
            return Err(partial());
        }
        let hash = cache
            .p2wpkh_signature_hash(i, spk, out.value, sig.sighash_type)
            .map_err(gen)?;
        let key = bitcoin::secp256k1::PublicKey::from_slice(key).map_err(|_| bad())?;
        secp.verify_ecdsa(&Message::from_digest(hash.to_byte_array()), &low, &key)
            .map_err(|_| bad())?;
    } else if spk.is_p2tr() && w.is_empty() {
        return Err(bad());
    } else if spk.is_p2tr() && w.len() == 1 {
        // BIP341: the default sighash is never written out, though the library reads it.
        if w[0].len() == 65 && w[0][64] == 0 {
            return Err(bad());
        }
        let sig = bitcoin::taproot::Signature::from_slice(&w[0]).map_err(|_| bad())?;
        if !matches!(
            sig.sighash_type,
            bitcoin::TapSighashType::Default | bitcoin::TapSighashType::All
        ) {
            return Err(partial());
        }
        let hash = cache
            .taproot_key_spend_signature_hash(i, &Prevouts::All(prevouts), sig.sighash_type)
            .map_err(|_| bad())?;
        let key = XOnlyPublicKey::from_slice(&spk.as_bytes()[2..]).map_err(|_| bad())?;
        secp.verify_schnorr(
            &sig.signature,
            &Message::from_digest(hash.to_byte_array()),
            &key,
        )
        .map_err(|_| bad())?;
    } else {
        return Ok(false);
    }
    Ok(true)
}

/// Refuses a swap's payment heavier than the fee tiers are priced for: above
/// [`MAX_OWN_PAYMENT_BYTES`] without its witness. A wallet checks its payment so before
/// it signs the claims and the cancel (the cancel's template checks it too): a claim
/// proving a heavier payment pays a lower fee rate than its tiers were priced for, so it
/// may not relay at the going tier, and the top tier no longer costs a seller more than
/// the swap is worth to keep out. Pay from fewer inputs instead.
pub fn check_own_payment(pay: &bitcoin::Transaction) -> Result<(), Error> {
    let n = pay.base_size();
    if n > MAX_OWN_PAYMENT_BYTES {
        return Err(gen(format!(
            "the payment is {n} bytes without its witness, above the {MAX_OWN_PAYMENT_BYTES} \
             the claim's fee tiers are priced for: pay from fewer inputs"
        )));
    }
    Ok(())
}

/// Refuses a payment that does not meet the swap's terms, before the buyer broadcasts it:
/// it must pass [`check_own_payment`], have a size a proof can carry, pay the receiving
/// script the price, and carry an enforced `nLockTime` of at least `F`, so that no Bitcoin
/// reorganization, however deep, can mine it at or below the floor, where it would pay the
/// seller and open nothing (section 8.2, step 5).
pub fn check_swap_payment(terms: &PayLockTerms, payment_raw: &[u8]) -> Result<(), Error> {
    let pay: bitcoin::Transaction = btc_deserialize(payment_raw).map_err(gen)?;
    check_own_payment(&pay)?;
    if pay.base_size() == 64 {
        return Err(gen(
            "the payment is 64 bytes without its witness, a size no proof can carry",
        ));
    }
    if paying_outputs(terms, payment_raw)?.is_empty() {
        return Err(gen(
            "the payment does not pay the receiving address the price",
        ));
    }
    let held = match pay.lock_time {
        bitcoin::absolute::LockTime::Blocks(h) => {
            (terms.floor..terms.deadline).contains(&h.to_consensus_u32())
                && pay.is_lock_time_enabled()
        }
        bitcoin::absolute::LockTime::Seconds(_) => false,
    };
    if !held {
        return Err(gen(format!(
            "the payment needs an nLockTime of at least the floor F ({}) and below the deadline D ({}), and an input that enforces it",
            terms.floor, terms.deadline
        )));
    }
    Ok(())
}

fn payment_fee(pay: &bitcoin::Transaction, prevout_values: &[u64]) -> Result<u64, Error> {
    if prevout_values.len() != pay.input.len() {
        return Err(gen("one amount per payment input is needed"));
    }
    let total: u64 = prevout_values.iter().sum();
    let pay_out: u64 = pay.output.iter().map(|o| o.value.to_sat()).sum();
    total
        .checked_sub(pay_out)
        .ok_or_else(|| gen("the payment spends less than it pays"))
}

fn cancel_tx(
    pay: &bitcoin::Transaction,
    value: u64,
    to: bitcoin::ScriptBuf,
) -> bitcoin::Transaction {
    bitcoin::Transaction {
        version: bitcoin::transaction::Version::TWO,
        lock_time: bitcoin::absolute::LockTime::ZERO,
        input: pay
            .input
            .iter()
            .map(|i| bitcoin::TxIn {
                previous_output: i.previous_output,
                script_sig: bitcoin::ScriptBuf::new(),
                sequence: bitcoin::Sequence(0xffff_fffd),
                witness: bitcoin::Witness::new(),
            })
            .collect(),
        output: vec![bitcoin::TxOut {
            value: bitcoin::Amount::from_sat(value),
            script_pubkey: to,
        }],
    }
}

/// The least fee a cancel of this payment pays and still replaces it under BIP125: the
/// payment's own fee, and the incremental relay fee for the cancel's own virtual size.
/// The cancel spends the payment's own coins, so its signatures are sized from the
/// payment's (an unsigned input is taken as a P2WPKH spend), with a byte to spare per
/// input for a signature's varying length.
pub fn cancel_fee_floor(
    payment_raw: &[u8],
    prevout_values: &[u64],
    to: bitcoin::ScriptBuf,
) -> Result<u64, Error> {
    let pay: bitcoin::Transaction = btc_deserialize(payment_raw).map_err(gen)?;
    let pay_fee = payment_fee(&pay, prevout_values)?;
    let mut sized = cancel_tx(&pay, 0, to);
    for (c, p) in sized.input.iter_mut().zip(&pay.input) {
        c.script_sig = p.script_sig.clone();
        c.witness = if p.witness.is_empty() && p.script_sig.is_empty() {
            bitcoin::Witness::from_slice(&[vec![0u8; 72], vec![0u8; 33]])
        } else {
            p.witness.clone()
        };
    }
    let vsize = sized.vsize() as u64 + sized.input.len() as u64;
    let mut floor = pay_fee + INCREMENTAL_RELAY_SAT_VB * vsize;
    // And a higher rate than the payment's, should the cancel be the larger of the two.
    let pay_vsize = pay.vsize() as u64;
    if pay_vsize > 0 && floor * pay_vsize <= pay_fee * vsize {
        floor = (pay_fee * vsize).div_ceil(pay_vsize) + 1;
    }
    Ok(floor)
}

// ------------------------------------------------------------ the timeline

/// Where a swap stands, from the chains alone. Every product shows these states in
/// its own words; none of them names a protocol.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PaymentState {
    /// No payment to the receiving script is mined on Bitcoin's best chain.
    NotMined,
    /// The payment is mined at a height the claim accepts (`F < h <= D`).
    InWindow(u32),
    /// The payment is mined at or below `F`: it predates the lock and opens nothing.
    BelowFloor(u32),
    /// The payment is mined above `D`: it came too late, and the seller refunds.
    Late(u32),
}

/// The seller's spend of a payment to its receiving script, signed: `sat` less `fee` to
/// `to`. The script takes only a confirmed payment, through a relative time lock of one
/// block (section 8.3), so a wallet's ordinary sends cannot spend it: a seller moves it to
/// an ordinary address with this.
pub fn sign_collect(
    terms: &PayLockTerms,
    payment: bitcoin::OutPoint,
    sat: u64,
    to: bitcoin::ScriptBuf,
    fee: u64,
    receive_key: &bitcoin::secp256k1::SecretKey,
) -> Result<bitcoin::Transaction, Error> {
    use bitcoin::sighash::{EcdsaSighashType, SighashCache};
    let secp = bitcoin::secp256k1::Secp256k1::new();
    let key = bitcoin::PublicKey::new(receive_key.public_key(&secp));
    if key != terms.receive_key {
        return Err(Error::Generic(
            "the key is not the terms' receiving key".into(),
        ));
    }
    let left = sat
        .checked_sub(fee)
        .filter(|v| *v >= to.minimal_non_dust().to_sat())
        .ok_or_else(|| Error::Generic("the payment does not cover the fee".into()))?;
    let mut tx = bitcoin::Transaction {
        version: bitcoin::transaction::Version::TWO,
        lock_time: bitcoin::absolute::LockTime::ZERO,
        input: vec![bitcoin::TxIn {
            previous_output: payment,
            sequence: bitcoin::Sequence(1),
            ..Default::default()
        }],
        output: vec![bitcoin::TxOut {
            value: bitcoin::Amount::from_sat(left),
            script_pubkey: to,
        }],
    };
    let script = terms.receive_witness_script();
    let hash = SighashCache::new(&tx)
        .p2wsh_signature_hash(
            0,
            &script,
            bitcoin::Amount::from_sat(sat),
            EcdsaSighashType::All,
        )
        .map_err(|e| Error::Generic(e.to_string()))?;
    let msg = bitcoin::secp256k1::Message::from(hash);
    let sig = bitcoin::ecdsa::Signature::sighash_all(secp.sign_ecdsa(&msg, receive_key));
    tx.input[0].witness.push(sig.to_vec());
    tx.input[0].witness.push(script.as_bytes());
    Ok(tx)
}

/// Classifies a mined payment's height against the terms.
pub fn payment_state(terms: &PayLockTerms, mined_at: Option<u32>) -> PaymentState {
    match mined_at {
        None => PaymentState::NotMined,
        Some(h) if h <= terms.floor => PaymentState::BelowFloor(h),
        Some(h) if h > terms.deadline => PaymentState::Late(h),
        Some(h) => PaymentState::InWindow(h),
    }
}

/// Whether the buyer's cancel is due: the payment is still unconfirmed and Bitcoin's
/// tip has reached two blocks before `D`.
pub fn cancel_due(terms: &PayLockTerms, btc_tip: u32, payment_mined: bool) -> bool {
    !payment_mined && btc_tip.saturating_add(CANCEL_BEFORE_DEADLINE) >= terms.deadline
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::elements::Txid;
    use std::str::FromStr;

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
            AssetId::from_str("5ac9f65c0efcc4775e0baec4ec03abdde22473cd3cf33c0419ca290e0751b225")
                .unwrap(),
            1_000_000_000,
            1_230_000,
            x(1),
            x(2),
            rk,
            900_000,
            900_006,
        )
        .unwrap()
    }

    #[test]
    fn script_numbers_are_minimal() {
        assert_eq!(script_num(0), Vec::<u8>::new());
        assert_eq!(script_num(1), vec![1]);
        assert_eq!(script_num(127), vec![0x7f]);
        assert_eq!(script_num(128), vec![0x80, 0]);
        assert_eq!(script_num(900_006), vec![0xa6, 0xbb, 0x0d]);
        assert_eq!(script_num(-1), vec![0x81]);
    }

    #[test]
    fn terms_refuse_what_is_not_a_swap() {
        let t = terms();
        let mut bad = t.clone();
        bad.refund_at = t.deadline + 1;
        assert!(bad.sane().is_err());
        let mut bad = t.clone();
        bad.deadline = t.floor;
        assert!(bad.sane().is_err());
        let mut bad = t.clone();
        bad.atoms = 0;
        assert!(bad.sane().is_err());
        assert_eq!(PayLockTerms::from_json(&t.to_json()).unwrap(), t);
        let mut j = t.to_json();
        j["refund_at"] = serde_json::json!(t.deadline + 1);
        assert!(PayLockTerms::from_json(&j).is_err());
    }

    #[test]
    fn leaves_have_the_specified_shape() {
        let t = terms();
        let c = t.claim_leaf().to_bytes();
        assert_eq!(c[0], 32);
        assert_eq!(c[33], 0xad); // OP_CHECKSIGVERIFY
        assert_eq!(c[34], OP_INSPECTBTCPAYMENT);
        assert_eq!(*c.last().unwrap(), 0xdf); // OP_GREATERTHANOREQUAL64
        let r = t.refund_leaf().to_bytes();
        assert_eq!(r[4], OP_CHECKANCHORHEIGHTVERIFY);
        assert_eq!(*r.last().unwrap(), 0xac);
        let tree = t.tree().unwrap();
        assert!(tree.script_pubkey.is_v1_p2tr());
        assert_eq!(tree.claim_control.len(), 65);
    }

    #[test]
    fn a_claim_keeps_its_txid_whatever_proof_completes_it() {
        let t = terms();
        let lock = OutPoint::default();
        let genesis = BlockHash::all_zeros();
        let c = sign_claim(&t, lock, Script::new(), 1000, genesis, &key(1)).unwrap();
        assert!(sign_claim(&t, lock, Script::new(), 1000, genesis, &key(2)).is_err());
        let p = PaymentProof {
            height: 900_001,
            coin_anchor: 900_000,
            header: [0; 80],
            coinbase_sha: [0; 32],
            index: 1,
            payment_branch: vec![[1; 32]],
            coinbase_branch: vec![[2; 32]],
            links: vec![],
            payment: vec![9; 100],
        };
        let a = attach_proof(&c, &p, 1).unwrap();
        assert_eq!(a.txid(), c.txid());
        assert_ne!(a.wtxid(), c.wtxid());
        assert_eq!(a.input[0].witness.script_witness[0], vec![1]);
        assert_eq!(a.input[0].witness.pegin_witness[0][0], RECORD_PAYMENT);
        let r = sign_refund(&t, lock, Script::new(), 1000, genesis, &key(2)).unwrap();
        assert_eq!(r.input[0].witness.pegin_witness[0], floor_record(900_006));
    }

    fn other_asset() -> AssetId {
        AssetId::from_str("b2e15d0d7a0c94e4e2ce0fe6e8691b9e451377f6e46e8045a86f7c4b5d4f0f23")
            .unwrap()
    }

    fn proof() -> PaymentProof {
        PaymentProof {
            height: 900_001,
            coin_anchor: 900_000,
            header: [0; 80],
            coinbase_sha: [0; 32],
            index: 1,
            payment_branch: vec![[1; 32]],
            coinbase_branch: vec![[2; 32]],
            links: vec![],
            payment: vec![9; 100],
        }
    }

    #[test]
    fn a_fee_pot_is_part_of_the_terms() {
        let pot = FeePot {
            asset: other_asset(),
            atoms: 20_000,
        };
        let t = terms().with_fee_pot(pot).unwrap();
        assert_eq!(PayLockTerms::from_json(&t.to_json()).unwrap(), t);
        // Terms without a pot read and write as before.
        assert!(terms().to_json().get("fee_pot").is_none());
        assert!(terms()
            .with_fee_pot(FeePot {
                asset: terms().asset,
                atoms: 1
            })
            .is_err());
        assert!(terms()
            .with_fee_pot(FeePot {
                asset: other_asset(),
                atoms: 0
            })
            .is_err());

        // check_lock finds the pot only at the lock's script, in the clear, exact.
        let spk = t.tree().unwrap().script_pubkey;
        let lock_tx = |pot_value: u64| Transaction {
            version: 2,
            lock_time: LockTime::ZERO,
            input: vec![],
            output: vec![
                explicit_out(t.asset, t.atoms, spk.clone()),
                explicit_out(other_asset(), pot_value, spk.clone()),
            ],
        };
        let good = lock_tx(20_000);
        assert_eq!(fee_pot_vout(&t, &good, 0), Some(1));
        let facts = LockFacts {
            lock_tx: &good,
            vout: 0,
            lock_anchor: 900_000,
            btc_tip: 900_001,
        };
        assert!(
            check_lock(&t, &facts).is_empty(),
            "{:?}",
            check_lock(&t, &facts)
        );
        let short = lock_tx(19_999);
        assert_eq!(fee_pot_vout(&t, &short, 0), None);
        let facts = LockFacts {
            lock_tx: &short,
            ..facts
        };
        assert!(check_lock(&t, &facts)
            .iter()
            .any(|r| r.contains("no fee pot")));
    }

    #[test]
    fn a_claim_pays_its_fee_from_the_pot_with_a_proof_on_both_inputs() {
        let t = terms()
            .with_fee_pot(FeePot {
                asset: other_asset(),
                atoms: 20_000,
            })
            .unwrap();
        let lock = OutPoint::new(Txid::from_byte_array([7; 32]), 0);
        let plan = FeePlan {
            source: FeeSource::Pot(1),
            fee: 5_000,
            change: None,
        };
        let to = Script::from(vec![0x51]);
        let c = sign_claim_with(
            &t,
            lock,
            to.clone(),
            &plan,
            BlockHash::all_zeros(),
            &key(1),
            None,
        )
        .unwrap();
        assert_eq!(c.input.len(), 2);
        assert_eq!(c.input[1].previous_output, OutPoint::new(lock.txid, 1));
        // The whole locked amount reaches the buyer; the pot pays the fee and the rest.
        assert_eq!(c.output[0].value, confidential::Value::Explicit(t.atoms));
        assert_eq!(c.output[1].value, confidential::Value::Explicit(15_000));
        assert_eq!(c.output[1].script_pubkey, to);
        assert_eq!(fee_of(&c), Some((other_asset(), 5_000)));
        // Two signatures, each for its own input.
        let w0 = &c.input[0].witness.script_witness;
        let w1 = &c.input[1].witness.script_witness;
        assert_eq!(w0.len(), 4);
        assert_eq!(w1.len(), 4);
        assert_eq!(w0[2], w1[2]);
        assert_ne!(w0[1], w1[1]);
        let a = attach_proof(&c, &proof(), 2).unwrap();
        assert_eq!(a.txid(), c.txid());
        for i in &a.input {
            assert_eq!(i.witness.script_witness[0], vec![2]);
            assert_eq!(i.witness.pegin_witness[0][0], RECORD_PAYMENT);
        }
        assert!(
            claim_vsize(&c, 400)
                > claim_vsize(
                    &sign_claim(&t, lock, to.clone(), 5000, BlockHash::all_zeros(), &key(1))
                        .unwrap(),
                    400
                ) + 100
        );
        // A pot the terms do not have, or the lock's own output, is refused.
        assert!(lock_spend(&terms(), lock, to.clone(), &plan, CLAIM_SEQUENCE).is_err());
        let own = FeePlan {
            source: FeeSource::Pot(0),
            ..plan.clone()
        };
        assert!(lock_spend(&t, lock, to.clone(), &own, CLAIM_SEQUENCE).is_err());
        // The refund takes the pot back too, each input with its floor record.
        let r =
            sign_refund_with(&t, lock, to, &plan, BlockHash::all_zeros(), &key(2), None).unwrap();
        assert_eq!(r.input.len(), 2);
        for i in &r.input {
            assert_eq!(i.witness.pegin_witness[0], floor_record(900_006));
        }
    }

    #[test]
    fn a_claim_is_checked_like_a_node_checks_it() {
        use crate::elements::hashes::hash160;
        use crate::elements::secp256k1_zkp::PublicKey;
        use crate::elements::{EcdsaSighashType, PubkeyHash, WPubkeyHash};
        let t = terms();
        let g = BlockHash::all_zeros();
        let lock = OutPoint::new(Txid::from_byte_array([7; 32]), 0);
        let to = Script::from(vec![0x51]);
        let mut no_coin = |_: &OutPoint| -> Result<Option<TxOut>, Error> { Ok(None) };
        // The locked asset pays the fee.
        let c = sign_claim(&t, lock, to.clone(), 1_000, g, &key(1)).unwrap();
        verify_claim(&t, lock, &c, g, &mut no_coin).unwrap();
        // Another chain's genesis, another lock, another signer, a changed output, a forged
        // signature or control block: refused.
        let other_g = BlockHash::from_byte_array([1; 32]);
        assert!(verify_claim(&t, lock, &c, other_g, &mut no_coin).is_err());
        let lock2 = OutPoint::new(Txid::from_byte_array([7; 32]), 1);
        assert!(verify_claim(&t, lock2, &c, g, &mut no_coin).is_err());
        let mut x = c.clone();
        x.output[0].script_pubkey = Script::from(vec![0x52]);
        assert!(verify_claim(&t, lock, &x, g, &mut no_coin)
            .unwrap_err()
            .to_string()
            .contains("not signed by the terms' buyer"));
        let mut x = c.clone();
        x.input[0].witness.script_witness[1] = vec![0x11; 64];
        assert!(verify_claim(&t, lock, &x, g, &mut no_coin).is_err());
        let mut x = c.clone();
        x.input[0].witness.script_witness[3] = t.tree().unwrap().refund_control;
        assert!(verify_claim(&t, lock, &x, g, &mut no_coin)
            .unwrap_err()
            .to_string()
            .contains("control block"));
        let mut buyer2 = t.clone();
        buyer2.buyer = t.seller;
        assert!(verify_claim(&buyer2, lock, &c, g, &mut no_coin).is_err());
        // The fee pot pays it: both lock inputs are checked.
        let pt = t
            .clone()
            .with_fee_pot(FeePot {
                asset: other_asset(),
                atoms: 50_000,
            })
            .unwrap();
        let pot = FeePlan {
            source: FeeSource::Pot(1),
            fee: 1_000,
            change: None,
        };
        let c = sign_claim_with(&pt, lock, to.clone(), &pot, g, &key(1), None).unwrap();
        verify_claim(&pt, lock, &c, g, &mut no_coin).unwrap();
        assert!(verify_claim(&t, lock, &c, g, &mut no_coin).is_err());
        // A fee coin of the buyer's wallet, a P2WPKH spend signed for this transaction.
        let secp = Secp256k1::new();
        let wsk = key(9);
        let wpk = PublicKey::from_secret_key(&secp, &wsk);
        let h = hash160::Hash::hash(&wpk.serialize());
        let coin = OutPoint::new(Txid::from_byte_array([8; 32]), 3);
        let coin_out = explicit_out(
            other_asset(),
            9_000,
            Script::new_v0_wpkh(&WPubkeyHash::from_raw_hash(h)),
        );
        let plan = FeePlan {
            source: FeeSource::Coin {
                outpoint: coin,
                txout: coin_out.clone(),
            },
            fee: 1_000,
            change: None,
        };
        let template = lock_spend(&t, lock, to.clone(), &plan, CLAIM_SEQUENCE).unwrap();
        let mut wallet = template.tx.clone();
        let sighash = SighashCache::new(&template.tx).segwitv0_sighash(
            1,
            &Script::new_p2pkh(&PubkeyHash::from_raw_hash(h)),
            coin_out.value,
            EcdsaSighashType::All,
        );
        let mut sig = secp
            .sign_ecdsa(&Message::from_digest(sighash.to_byte_array()), &wsk)
            .serialize_der()
            .to_vec();
        sig.push(EcdsaSighashType::All as u8);
        wallet.input[1].witness.script_witness = vec![sig, wpk.serialize().to_vec()];
        let c = sign_claim_with(&t, lock, to.clone(), &plan, g, &key(1), Some(&wallet)).unwrap();
        let mut the_coin = |op: &OutPoint| -> Result<Option<TxOut>, Error> {
            Ok((*op == coin).then(|| coin_out.clone()))
        };
        verify_claim(&t, lock, &c, g, &mut the_coin).unwrap();
        // The coin unknown, its witness forged or missing, or its amount not the one signed.
        assert!(verify_claim(&t, lock, &c, g, &mut no_coin).is_err());
        let mut x = c.clone();
        x.input[1].witness.script_witness[0][10] ^= 1;
        assert!(verify_claim(&t, lock, &x, g, &mut the_coin).is_err());
        let mut x = c.clone();
        x.input[1].witness.script_witness.clear();
        assert!(verify_claim(&t, lock, &x, g, &mut the_coin)
            .unwrap_err()
            .to_string()
            .contains("not signed"));
        let mut more = |op: &OutPoint| -> Result<Option<TxOut>, Error> {
            Ok((*op == coin).then(|| TxOut {
                value: confidential::Value::Explicit(9_001),
                ..coin_out.clone()
            }))
        };
        assert!(verify_claim(&t, lock, &c, g, &mut more).is_err());
    }

    #[test]
    fn a_claim_pays_its_fee_from_a_coin_the_wallet_signs() {
        let t = terms();
        let lock = OutPoint::new(Txid::from_byte_array([7; 32]), 0);
        let coin = OutPoint::new(Txid::from_byte_array([8; 32]), 3);
        let coin_out = explicit_out(other_asset(), 9_000, Script::from(vec![0x00, 0x14]));
        let change = Script::from(vec![0x52]);
        let plan = FeePlan {
            source: FeeSource::Coin {
                outpoint: coin,
                txout: coin_out.clone(),
            },
            fee: 1_000,
            change: Some(change.clone()),
        };
        let to = Script::from(vec![0x51]);
        let template = lock_spend(&t, lock, to.clone(), &plan, CLAIM_SEQUENCE).unwrap();
        assert_eq!(template.lock_inputs, vec![0]);
        assert_eq!(template.prevouts[1], coin_out);
        // The wallet signs input 1 of the template; the buyer's key signs input 0 after.
        let mut wallet = template.tx.clone();
        wallet.input[1].witness.script_witness = vec![vec![0xaa; 71], vec![0x02; 33]];
        let c = sign_claim_with(
            &t,
            lock,
            to.clone(),
            &plan,
            BlockHash::all_zeros(),
            &key(1),
            Some(&wallet),
        )
        .unwrap();
        assert_eq!(
            c.input[1].witness.script_witness,
            wallet.input[1].witness.script_witness
        );
        assert_eq!(c.input[0].witness.script_witness.len(), 4);
        assert_eq!(c.output[0].value, confidential::Value::Explicit(t.atoms));
        assert_eq!(c.output[1].script_pubkey, change);
        assert_eq!(fee_of(&c), Some((other_asset(), 1_000)));
        // The proof goes on the lock's input only.
        let a = attach_proof(&c, &proof(), 0).unwrap();
        assert!(a.input[1].witness.pegin_witness.is_empty());
        // A wallet copy of some other transaction is refused.
        let mut other = wallet.clone();
        other.output[0].script_pubkey = Script::from(vec![0x53]);
        assert!(sign_claim_with(
            &t,
            lock,
            to.clone(),
            &plan,
            BlockHash::all_zeros(),
            &key(1),
            Some(&other)
        )
        .is_err());
        // A fee as large as the coin is allowed (no change); a larger one is not.
        let all = FeePlan {
            fee: 9_000,
            ..plan.clone()
        };
        assert_eq!(
            lock_spend(&t, lock, to.clone(), &all, CLAIM_SEQUENCE)
                .unwrap()
                .tx
                .output
                .len(),
            2
        );
        let over = FeePlan { fee: 9_001, ..plan };
        assert!(lock_spend(&t, lock, to, &over, CLAIM_SEQUENCE).is_err());
    }

    /// The seller's coin moves with the sequence and the signature its script asks for.
    #[test]
    fn a_seller_collects_its_payment() {
        use bitcoin::sighash::{EcdsaSighashType, SighashCache};
        let t = terms();
        let sk = |b| bitcoin::secp256k1::SecretKey::from_slice(&[b; 32]).unwrap();
        let to = bitcoin::ScriptBuf::from(hex_decode(&format!("0014{}", "55".repeat(20))).unwrap());
        let coin = bitcoin::OutPoint::null();
        let tx = sign_collect(&t, coin, 1_230_000, to.clone(), 500, &sk(3)).unwrap();
        assert_eq!(tx.input[0].sequence, bitcoin::Sequence(1));
        assert_eq!(tx.version, bitcoin::transaction::Version::TWO);
        assert_eq!(tx.output[0].value.to_sat(), 1_229_500);
        let w = &tx.input[0].witness;
        let script = bitcoin::ScriptBuf::from(w.nth(1).unwrap().to_vec());
        assert_eq!(script.to_p2wsh(), t.receive_script_pubkey());
        let hash = SighashCache::new(&tx)
            .p2wsh_signature_hash(
                0,
                &script,
                bitcoin::Amount::from_sat(1_230_000),
                EcdsaSighashType::All,
            )
            .unwrap();
        let sig = bitcoin::ecdsa::Signature::from_slice(w.nth(0).unwrap()).unwrap();
        let secp = bitcoin::secp256k1::Secp256k1::new();
        secp.verify_ecdsa(&hash.into(), &sig.signature, &t.receive_key.inner)
            .unwrap();
        assert!(sign_collect(&t, coin, 1_230_000, to.clone(), 500, &sk(4)).is_err());
        assert!(
            sign_collect(&t, coin, 700, to, 500, &sk(3)).is_err(),
            "dust"
        );
    }

    #[test]
    fn heights_a_script_cannot_compare_are_refused() {
        let t = terms();
        for k in ["floor", "deadline", "refund_at"] {
            let mut j = t.to_json();
            j[k] = serde_json::json!(u64::from(MAX_HEIGHT) + 1);
            if k != "floor" {
                j["deadline"] = serde_json::json!(u64::from(MAX_HEIGHT) + 1);
                j["refund_at"] = serde_json::json!(u64::from(MAX_HEIGHT) + 1);
            }
            let e = PayLockTerms::from_json(&j).unwrap_err().to_string();
            assert!(e.contains("highest height"), "{k}: {e}");
        }
        // The review's terms: D = 2^31.
        let mut bad = t.clone();
        bad.deadline = 1 << 31;
        bad.refund_at = 1 << 31;
        assert!(bad.sane().is_err());
        // The highest height that compares is allowed.
        let mut top = t.clone();
        top.deadline = MAX_HEIGHT;
        top.refund_at = MAX_HEIGHT;
        top.floor = MAX_HEIGHT - 6;
        assert!(top.sane().is_ok());
    }

    #[test]
    fn a_lock_whose_deadline_is_too_far_is_not_payable() {
        let t = terms();
        let spk = t.tree().unwrap().script_pubkey;
        let lock_tx = Transaction {
            version: 2,
            lock_time: LockTime::ZERO,
            input: vec![],
            output: vec![explicit_out(t.asset, t.atoms, spk)],
        };
        let facts = |tip| LockFacts {
            lock_tx: &lock_tx,
            vout: 0,
            lock_anchor: 900_000,
            btc_tip: tip,
        };
        assert!(check_lock(&t, &facts(900_001)).is_empty());
        // A floor that is not below Bitcoin's tip.
        assert!(check_lock(&t, &facts(900_000))
            .iter()
            .any(|w| w.contains("not below Bitcoin's tip")));
        // D more than a week above Bitcoin's tip, or a lock spanning more than a week.
        let mut far = t.clone();
        far.deadline = 900_001 + MAX_DEADLINE_AHEAD + 1;
        far.refund_at = far.deadline;
        let far_tx = Transaction {
            output: vec![explicit_out(
                far.asset,
                far.atoms,
                far.tree().unwrap().script_pubkey,
            )],
            ..lock_tx.clone()
        };
        let why = check_lock(
            &far,
            &LockFacts {
                lock_tx: &far_tx,
                ..facts(900_001)
            },
        );
        assert!(
            why.iter().any(|w| w.contains("above Bitcoin's tip")),
            "{why:?}"
        );
        assert!(why.iter().any(|w| w.contains("spans")), "{why:?}");
    }

    #[test]
    fn a_floor_is_one_below_the_anchor() {
        assert_eq!(floor_for(900_000), 899_999);
        assert_eq!(floor_for(0), 0);
    }

    #[test]
    fn a_payment_is_held_above_the_floor_and_pays_the_price() {
        use crate::bitcoin::absolute::LockTime as BtcLockTime;
        let t = terms();
        let pay = |lock_time, sequence, sat, inputs: usize| bitcoin::Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time,
            input: vec![
                bitcoin::TxIn {
                    sequence: bitcoin::Sequence(sequence),
                    ..Default::default()
                };
                inputs
            ],
            output: vec![bitcoin::TxOut {
                value: bitcoin::Amount::from_sat(sat),
                script_pubkey: t.receive_script_pubkey(),
            }],
        };
        let at = |h| BtcLockTime::from_height(h).unwrap();
        let check = |tx: bitcoin::Transaction| check_swap_payment(&t, &btc_serialize(&tx));
        let rbf = 0xffff_fffd;
        assert!(check(pay(at(t.floor), rbf, t.price_sat, 1)).is_ok());
        assert!(check(pay(at(t.floor + 1), 0xffff_fffe, t.price_sat + 1, 7)).is_ok());
        // Below the floor, none, a time, or one no input enforces.
        for (lock, seq) in [
            (at(t.floor - 1), rbf),
            (BtcLockTime::ZERO, rbf),
            (BtcLockTime::from_time(1_700_000_000).unwrap(), rbf),
            (at(t.floor), 0xffff_ffff),
            (at(t.deadline), rbf), // mined after the deadline at the earliest
        ] {
            let e = check(pay(lock, seq, t.price_sat, 1)).unwrap_err();
            assert!(e.to_string().contains("nLockTime"), "{e}");
        }
        // One satoshi short, and heavier than the fee tiers are priced for.
        assert!(check(pay(at(t.floor), rbf, t.price_sat - 1, 1)).is_err());
        assert!(check(pay(at(t.floor), rbf, t.price_sat, 10)).is_err());
    }

    #[test]
    fn a_cancel_is_checked_before_bitcoin_can_judge_it() {
        use bitcoin::key::TapTweak;
        use bitcoin::secp256k1::{Keypair, Message, Secp256k1, SecretKey};
        use bitcoin::sighash::{EcdsaSighashType, Prevouts, SighashCache, TapSighashType};
        const D: u32 = 900_006;
        let secp = Secp256k1::new();
        let sk = SecretKey::from_slice(&[7; 32]).unwrap();
        let pk = bitcoin::CompressedPublicKey(sk.public_key(&secp));
        let pair = Keypair::from_secret_key(&secp, &sk);
        let wpkh = bitcoin::ScriptBuf::new_p2wpkh(&pk.wpubkey_hash());
        let tr = bitcoin::ScriptBuf::new_p2tr(&secp, pair.x_only_public_key().0, None);
        let out = |v: u64, s: &bitcoin::ScriptBuf| bitcoin::TxOut {
            value: bitcoin::Amount::from_sat(v),
            script_pubkey: s.clone(),
        };
        let prev = [out(60_000, &wpkh), out(40_000, &tr)];
        let sign = |t: &mut bitcoin::Transaction| {
            let mut c = SighashCache::new(t.clone());
            let h = c
                .p2wpkh_signature_hash(0, &wpkh, prev[0].value, EcdsaSighashType::All)
                .unwrap();
            let sig = secp.sign_ecdsa(&Message::from_digest(h.to_byte_array()), &sk);
            t.input[0].witness =
                bitcoin::Witness::p2wpkh(&bitcoin::ecdsa::Signature::sighash_all(sig), &pk.0);
            let h = c
                .taproot_key_spend_signature_hash(1, &Prevouts::All(&prev), TapSighashType::Default)
                .unwrap();
            let sig = secp.sign_schnorr_no_aux_rand(
                &Message::from_digest(h.to_byte_array()),
                &pair.tap_tweak(&secp, None).to_inner(),
            );
            t.input[1].witness = bitcoin::Witness::from_slice(&[sig.as_ref().to_vec()]);
        };
        let mut pay = bitcoin::Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: (0..2)
                .map(|vout| bitcoin::TxIn {
                    previous_output: bitcoin::OutPoint {
                        txid: bitcoin::Txid::from_byte_array([4; 32]),
                        vout,
                    },
                    sequence: bitcoin::Sequence(0xffff_fffd),
                    ..Default::default()
                })
                .collect(),
            output: vec![out(99_000, &bitcoin::ScriptBuf::from(vec![0; 34]))],
        };
        sign(&mut pay);
        let raw = btc_serialize(&pay);
        let mut good = cancel_template(&raw, &[60_000, 40_000], wpkh.clone(), 3_000, D).unwrap();
        sign(&mut good);
        let check = |t: &bitcoin::Transaction| check_early_cancel(t, &prev, &pay, D);
        assert_eq!(check(&good).unwrap(), Some(3_000));
        // Final earlier is the signer's own choice; final too late is of no use.
        for (h, ok) in [
            (0, true),
            (D - 3, true),
            (D - 1, false),
            (1_700_000_000, false),
        ] {
            let mut t = good.clone();
            t.lock_time = bitcoin::absolute::LockTime::from_consensus(h);
            sign(&mut t);
            assert_eq!(check(&t).is_ok(), ok, "{h}");
        }
        // Anything changed after signing, each signature alone, and none.
        let mut t = good.clone();
        t.lock_time = bitcoin::absolute::LockTime::ZERO;
        assert!(check(&t)
            .unwrap_err()
            .to_string()
            .contains("does not verify"));
        for i in 0..2 {
            let mut t = good.clone();
            t.input[i].witness = pay.input[i].witness.clone();
            assert!(check(&t)
                .unwrap_err()
                .to_string()
                .contains(&format!("input {i}")));
            t.input[i].witness = bitcoin::Witness::new();
            assert!(check(&t).is_err(), "{i}");
        }
        // A wait of an input's own, or inputs that switch the lock time off: Bitcoin says
        // "non-final" and nothing of either until the cancel is due.
        for seq in [[10, 0xffff_fffd], [0xffff_ffff, 0xffff_ffff]] {
            let mut t = good.clone();
            for (i, s) in t.input.iter_mut().zip(seq) {
                i.sequence = bitcoin::Sequence(s);
            }
            sign(&mut t);
            let e = check(&t).unwrap_err().to_string();
            assert!(e.contains("no wait of their own"), "{e}");
        }
        // The default sighash written out: the library reads it, Bitcoin refuses it, and the
        // transaction id is the good cancel's.
        let mut t = good.clone();
        let mut long = t.input[1].witness.nth(0).unwrap().to_vec();
        long.push(0);
        t.input[1].witness = bitcoin::Witness::from_slice(&[long]);
        assert_eq!(t.compute_txid(), good.compute_txid());
        assert!(check(&t).unwrap_err().to_string().contains("input 1"));
        // A signature that leaves the outputs open to whoever sees it.
        let mut t = good.clone();
        let h = SighashCache::new(&t)
            .p2wpkh_signature_hash(0, &wpkh, prev[0].value, EcdsaSighashType::None)
            .unwrap();
        t.input[0].witness = bitcoin::Witness::p2wpkh(
            &bitcoin::ecdsa::Signature {
                signature: secp.sign_ecdsa(&Message::from_digest(h.to_byte_array()), &sk),
                sighash_type: EcdsaSighashType::None,
            },
            &pk.0,
        );
        let e = check(&t).unwrap_err().to_string();
        assert!(e.contains("does not cover"), "{e}");
        // Other coins than the payment's.
        let mut t = good.clone();
        t.input[1].previous_output.vout = 7;
        sign(&mut t);
        assert!(check(&t).unwrap_err().to_string().contains("exactly"));
        assert!(cancel_lock_time(1).is_err() && cancel_lock_time(2).is_err());
        // Another's key, over the right transaction.
        let mut t = good.clone();
        let other = bitcoin::ScriptBuf::from([&[0x00, 0x14][..], &[9; 20]].concat());
        t.input[1].witness = good.input[1].witness.clone();
        assert!(check_early_cancel(&t, &[out(60_000, &other), prev[1].clone()], &pay, D).is_err());
        // Too cheap to replace the payment.
        t.output[0].value = bitcoin::Amount::from_sat(98_990);
        sign(&mut t);
        assert!(check(&t)
            .unwrap_err()
            .to_string()
            .contains("not enough to replace"));
        // A script only a node can run.
        let p2wsh = bitcoin::ScriptBuf::from([&[0x00, 0x20][..], &[9; 32]].concat());
        assert_eq!(
            check_early_cancel(&good, &[out(60_000, &p2wsh), prev[1].clone()], &pay, D).unwrap(),
            None
        );
    }

    #[test]
    fn a_cancel_pays_what_replacing_the_payment_costs() {
        // A payment of one P2WPKH-signed input, to the seller and back to the buyer.
        let pay = bitcoin::Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: vec![bitcoin::TxIn {
                previous_output: bitcoin::OutPoint {
                    txid: bitcoin::Txid::from_byte_array([4; 32]),
                    vout: 1,
                },
                sequence: bitcoin::Sequence(0xffff_fffd),
                witness: bitcoin::Witness::from_slice(&[vec![0x30; 72], vec![0x02; 33]]),
                ..Default::default()
            }],
            output: vec![
                bitcoin::TxOut {
                    value: bitcoin::Amount::from_sat(50_000_000),
                    script_pubkey: bitcoin::ScriptBuf::from(vec![0x00; 34]),
                },
                bitcoin::TxOut {
                    value: bitcoin::Amount::from_sat(49_990_000),
                    script_pubkey: bitcoin::ScriptBuf::from(vec![0x00; 22]),
                },
            ],
        };
        let raw = btc_serialize(&pay);
        let values = [100_000_000u64];
        let pay_fee = 10_000;
        let to = bitcoin::ScriptBuf::from(vec![0x00; 22]);
        let floor = cancel_fee_floor(&raw, &values, to.clone()).unwrap();
        let cancel = cancel_template(&raw, &values, to.clone(), floor, 900_006).unwrap();
        // Locked at two blocks below the deadline, and its input lets the lock count.
        assert_eq!(cancel.lock_time.to_consensus_u32(), 900_004);
        assert!(cancel.is_lock_time_enabled());
        // The floor: the payment's fee and 1 sat for each virtual byte of the signed cancel.
        let mut signed = cancel.clone();
        signed.input[0].witness = pay.input[0].witness.clone();
        assert!(floor >= pay_fee + signed.vsize() as u64, "{floor}");
        assert!(floor <= pay_fee + signed.vsize() as u64 + 2, "{floor}");
        // The review's cancel, at the payment's fee and one satoshi: refused.
        let e = cancel_template(&raw, &values, to.clone(), pay_fee + 1, 900_006).unwrap_err();
        assert!(e.to_string().contains("at least"), "{e}");
        assert!(cancel_template(&raw, &values, to.clone(), floor - 1, 900_006).is_err());

        // A payment heavier than the tiers are priced for is refused: with these two
        // outputs, 84 + 41 bytes per input, so seven inputs fit (371) and eight do not (412).
        let with_inputs = |n: usize| {
            let mut p = pay.clone();
            p.input = (0..n)
                .map(|i| bitcoin::TxIn {
                    previous_output: bitcoin::OutPoint {
                        txid: bitcoin::Txid::from_byte_array([i as u8; 32]),
                        vout: 1,
                    },
                    ..pay.input[0].clone()
                })
                .collect();
            p
        };
        assert_eq!(with_inputs(1).base_size(), 125);
        assert!(check_own_payment(&with_inputs(1)).is_ok());
        assert_eq!(with_inputs(7).base_size(), 371);
        assert!(check_own_payment(&with_inputs(7)).is_ok());
        let heavy = with_inputs(8);
        assert_eq!(heavy.base_size(), 412);
        assert!(heavy.base_size() > MAX_OWN_PAYMENT_BYTES);
        let e = check_own_payment(&heavy).unwrap_err();
        assert!(e.to_string().contains("fewer inputs"), "{e}");
        let values = vec![100_000_000u64; 8];
        assert!(cancel_template(&btc_serialize(&heavy), &values, to, 1_000_000, 900_006).is_err());
    }

    #[test]
    fn the_tiers_are_priced_for_our_own_payments() {
        assert_eq!(PRICED_PROOF_BYTES, 1_584);
        assert_eq!(merkle_depth(2), 1);
        assert_eq!(merkle_depth(3), 2);
        assert_eq!(merkle_depth(16_384), PRICED_DEPTH);
        assert_eq!(merkle_depth(16_385), PRICED_DEPTH + 1);
        // The largest payment a priced proof carries, by the block it is in.
        let room = |depth, links| PRICED_PROOF_BYTES - proof_bytes(0, depth, links);
        assert_eq!(room(PRICED_DEPTH, PRICED_LINKS), MAX_OWN_PAYMENT_BYTES);
        assert_eq!(room(13, 0), 624);
    }

    #[test]
    fn a_proof_is_checked_as_the_node_checks_it() {
        // Three transactions; the payment is the last, a duplicated node on its level.
        let mk = |n: u8| {
            let tx = bitcoin::Transaction {
                version: bitcoin::transaction::Version::TWO,
                lock_time: bitcoin::absolute::LockTime::ZERO,
                input: vec![bitcoin::TxIn {
                    previous_output: bitcoin::OutPoint {
                        txid: bitcoin::Txid::from_byte_array([n; 32]),
                        vout: 0,
                    },
                    ..Default::default()
                }],
                output: vec![bitcoin::TxOut {
                    value: bitcoin::Amount::from_sat(1000 + u64::from(n)),
                    script_pubkey: bitcoin::ScriptBuf::new(),
                }],
            };
            btc_serialize(&tx)
        };
        let coinbase = {
            let tx = bitcoin::Transaction {
                version: bitcoin::transaction::Version::TWO,
                lock_time: bitcoin::absolute::LockTime::ZERO,
                input: vec![bitcoin::TxIn {
                    previous_output: bitcoin::OutPoint::null(),
                    script_sig: bitcoin::ScriptBuf::from(vec![1, 2, 3]),
                    ..Default::default()
                }],
                output: vec![bitcoin::TxOut {
                    value: bitcoin::Amount::from_sat(5_000_000_000),
                    script_pubkey: bitcoin::ScriptBuf::new(),
                }],
            };
            btc_serialize(&tx)
        };
        let txs = [coinbase.clone(), mk(1), mk(2)];
        let txids: Vec<[u8; 32]> = txs.iter().map(|t| dsha(t)).collect();
        let mut level = txids.clone();
        while level.len() > 1 {
            if level.len() % 2 == 1 {
                level.push(*level.last().unwrap());
            }
            level = level
                .chunks(2)
                .map(|p| dsha(&[p[0], p[1]].concat()))
                .collect();
        }
        let mut header = [0u8; 80];
        header[36..68].copy_from_slice(&level[0]);
        let mut link = [0u8; 80];
        link[4..36].copy_from_slice(&header_hash(&header));
        let src = ProofSource {
            height: 100,
            header,
            txids,
            coinbase,
            payment: txs[2].clone(),
            links: vec![link],
        };
        let p = PaymentProof::build(&src, 99).unwrap();
        assert_eq!(p.index, 2);
        assert_eq!(p.linked_anchor(), (101, header_hash(&link)));
        let e = p.encode();
        assert_eq!(
            e.len(),
            1 + 4 + 4 + 80 + 32 + 1 + 4 + 64 * 2 + 2 + 80 + p.payment.len()
        );
        assert_eq!(
            e.len(),
            proof_bytes(p.payment.len(), merkle_depth(txs.len()), 1)
        );
        let mut bad = p.clone();
        bad.index = 3;
        assert!(bad.check().is_err());
        let mut bad = p.clone();
        bad.links[0][4] ^= 1;
        assert!(bad.check().is_err());
        let mut src2 = src.clone();
        src2.payment = mk(7);
        assert!(PaymentProof::build(&src2, 99).is_err());
    }

    #[test]
    fn the_top_tier_follows_the_specification() {
        // V / 3,262 for a 300-vbyte claim with m = 2 (section 8.5).
        let f = top_tier_fee(3_262_000_000, 300, BLOCK_VSIZE, TOP_TIER_BLOCKS, 2);
        assert!((999_000..=1_001_000).contains(&f), "{f}");
    }

    #[test]
    fn the_timeline() {
        let t = terms();
        assert_eq!(
            payment_state(&t, Some(900_000)),
            PaymentState::BelowFloor(900_000)
        );
        assert_eq!(
            payment_state(&t, Some(900_006)),
            PaymentState::InWindow(900_006)
        );
        assert_eq!(
            payment_state(&t, Some(900_007)),
            PaymentState::Late(900_007)
        );
        assert!(!cancel_due(&t, 900_003, false));
        assert!(cancel_due(&t, 900_004, false));
        assert!(!cancel_due(&t, 900_004, true));
        assert_eq!(deadline_for(900_000, DEFAULT_DEADLINE_MARGIN), 900_006);
    }
}
