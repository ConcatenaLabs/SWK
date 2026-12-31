//! Swap HTLCs: the Sequentia side of a restricted (OpenAMP) asset traded for
//! on-chain BTC.
//!
//! The BTC payer (the buyer) holds a secret `s` with `H = SHA256(s)` and locks
//! its bitcoin first. The seller then locks the asset in an HTLC for that
//! buyer, and a small fee pot of an accepted fee asset beside it. The buyer
//! claims both together with `s`. If the pot's asset is delisted, the buyer
//! adds a fee coin of its own. The pot's witness carries `s` in plain
//! tapscript, and the seller reads it there to take the bitcoin. After `T_seq`
//! anyone can send each coin home with no key at all, so no refusal and no
//! absence can keep a coin from its owner.
//!
//! The scripts are openampd's (`openampd/internal/elements/htlc.go` in the
//! `openamp` repository), checked byte for byte against the same golden
//! vectors, which the node's test framework produced.
//!
//! HTLC, `P2TR(NUMS, [claim, [refund, claw]])` (no `claw` without clawback):
//!
//! ```text
//! claim : OP_SIZE 32 OP_EQUALVERIFY OP_SHA256 <H> OP_EQUALVERIFY
//!         <K_buyer> OP_CHECKSIGVERIFY <K_policy> OP_CHECKSIG
//! refund: <T_seq> OP_CHECKLOCKTIMEVERIFY OP_DROP <home: the seller's enclave>
//! claw  : <K_issuer> OP_CHECKSIGVERIFY <K_policy> OP_CHECKSIG
//! ```
//!
//! Fee pot, `P2TR(NUMS, [claim, refund])`:
//!
//! ```text
//! claim : OP_SIZE 32 OP_EQUALVERIFY OP_SHA256 <H> OP_EQUALVERIFY <K_buyer> OP_CHECKSIG
//! refund: <T_seq> OP_CHECKLOCKTIMEVERIFY OP_DROP <home: the seller's address>
//! ```
//!
//! A way home requires the coin to be spent as input 0, and output 0 to carry
//! exactly the given witness program, explicit asset and explicit value:
//!
//! ```text
//! OP_PUSHCURRENTINPUTINDEX OP_0 OP_EQUALVERIFY
//! OP_PUSHCURRENTINPUTINDEX OP_INSPECTINPUTISSUANCE OP_0 OP_EQUALVERIFY
//! OP_PUSHCURRENTINPUTINDEX OP_DUP OP_DUP
//! OP_INSPECTOUTPUTSCRIPTPUBKEY <version> OP_EQUALVERIFY <program> OP_EQUALVERIFY
//! OP_INSPECTOUTPUTASSET OP_1 OP_EQUALVERIFY <asset> OP_EQUALVERIFY
//! OP_INSPECTOUTPUTVALUE OP_1 OP_EQUALVERIFY <value, 8 bytes LE> OP_EQUAL
//! ```
//!
//! Input 0 and output 0, because a keyless path must never accept an output
//! that another covenant in the same transaction also counts as its own: a
//! refund to "the output at my own input index" would share output `2k` with a
//! SeqDEX order at input `k`, which pays its maker there. With the refund at
//! input 0 only one refund fits in a transaction, and every covenant that pays
//! relative to its own index pays outputs 2 and above from any later input.
//! Each refund is a transaction of its own.

use crate::elements::encode::serialize;
use crate::elements::hashes::{hash160, sha256, Hash};
use crate::elements::hex::FromHex;
use crate::elements::opcodes::all::*;
use crate::elements::script::Builder;
use crate::elements::secp256k1_zkp::{
    ecdsa, schnorr, Message, PublicKey, Secp256k1, XOnlyPublicKey,
};
use crate::elements::sighash::SighashCache;
use crate::elements::taproot::{LeafVersion, TaprootBuilder, TaprootSpendInfo};
use crate::elements::{
    confidential, AssetId, BlockHash, EcdsaSighashType, LockTime, OutPoint, PubkeyHash, Script,
    Sequence, Transaction, TxIn, TxOut, TxOutWitness, WPubkeyHash,
};
use crate::error::Error;
use crate::openamp::ENCLAVE_NUMS_HEX;

/// The smallest lock time read as a Unix time. Every swap lock is a time: a
/// Sequentia height can stall while Bitcoin's clock runs.
pub const MIN_TIME_LOCK: u32 = 500_000_000;

/// The claim cut-off before `T_seq`, in seconds: a buyer's wallet never
/// broadcasts a claim (and so never reveals the secret) later than this, and
/// openampd co-signs none. The refund is keyless, so a claim revealed at the
/// last moment could be beaten by it.
pub const CLAIM_CUTOFF_SECS: u32 = 3600;

/// Everything a swap HTLC's scripts commit to.
#[derive(Debug, Clone)]
pub struct SwapHtlcTerms {
    /// `H = SHA256(s)`.
    pub hash: [u8; 32],
    /// The buyer's enclave key.
    pub buyer: XOnlyPublicKey,
    /// The asset's policy key.
    pub policy: XOnlyPublicKey,
    /// The clawback key, only where the asset elected clawback.
    pub issuer: Option<XOnlyPublicKey>,
    /// The refund opens at this median time past (at least [`MIN_TIME_LOCK`]).
    pub t_seq: u32,
    /// The seller's enclave: its v1 witness program.
    pub seller_program: [u8; 32],
    /// The restricted asset.
    pub asset: AssetId,
    /// The locked atoms, all of which go home on a refund.
    pub value: u64,
}

/// Everything a fee pot's scripts commit to.
#[derive(Debug, Clone)]
pub struct FeePotTerms {
    /// `H = SHA256(s)`, the HTLC's.
    pub hash: [u8; 32],
    /// The buyer's key.
    pub buyer: XOnlyPublicKey,
    /// The HTLC's `T_seq`.
    pub t_seq: u32,
    /// The seller's payout address: witness version 1 ...
    pub seller_version: u8,
    /// ... and its 32-byte program.
    pub seller_program: Vec<u8>,
    /// The fee asset the pot holds.
    pub fee_asset: AssetId,
    /// The pot's atoms.
    pub value: u64,
}

/// A built HTLC or pot: its scriptPubKey and each leaf with its control block.
#[derive(Debug, Clone)]
pub struct SwapTree {
    /// The P2TR scriptPubKey.
    pub script_pubkey: Script,
    /// `(name, leaf script, control block)` for every leaf.
    pub leaves: Vec<(String, Script, Vec<u8>)>,
}

impl SwapTree {
    /// The leaf script and control block of the named leaf.
    pub fn leaf(&self, name: &str) -> Result<(&Script, &[u8]), Error> {
        self.leaves
            .iter()
            .find(|(n, _, _)| n == name)
            .map(|(_, s, c)| (s, c.as_slice()))
            .ok_or_else(|| Error::Generic(format!("no leaf {name}")))
    }
}

pub(crate) fn nums() -> Result<XOnlyPublicKey, Error> {
    let b = Vec::<u8>::from_hex(ENCLAVE_NUMS_HEX)
        .map_err(|e| Error::Generic(format!("NUMS hex: {e}")))?;
    XOnlyPublicKey::from_slice(&b).map_err(|e| Error::Generic(format!("NUMS point: {e}")))
}

pub(crate) fn asset_bytes(asset: &AssetId) -> Vec<u8> {
    serialize(asset)
}

fn hash_lock(b: Builder, hash: &[u8; 32]) -> Builder {
    b.push_opcode(OP_SIZE)
        .push_int(32)
        .push_opcode(OP_EQUALVERIFY)
        .push_opcode(OP_SHA256)
        .push_slice(hash)
        .push_opcode(OP_EQUALVERIFY)
}

fn home(
    b: Builder,
    version: u8,
    program: &[u8],
    asset: &AssetId,
    value: u64,
    guard_issuance: bool,
) -> Builder {
    let mut b = b
        .push_opcode(OP_PUSHCURRENTINPUTINDEX)
        .push_int(0)
        .push_opcode(OP_EQUALVERIFY);
    if guard_issuance {
        b = b
            .push_opcode(OP_PUSHCURRENTINPUTINDEX)
            .push_opcode(OP_INSPECTINPUTISSUANCE)
            .push_int(0)
            .push_opcode(OP_EQUALVERIFY);
    }
    b.push_opcode(OP_PUSHCURRENTINPUTINDEX)
        .push_opcode(OP_DUP)
        .push_opcode(OP_DUP)
        .push_opcode(OP_INSPECTOUTPUTSCRIPTPUBKEY)
        .push_int(i64::from(version))
        .push_opcode(OP_EQUALVERIFY)
        .push_slice(program)
        .push_opcode(OP_EQUALVERIFY)
        .push_opcode(OP_INSPECTOUTPUTASSET)
        .push_int(1)
        .push_opcode(OP_EQUALVERIFY)
        .push_slice(&asset_bytes(asset))
        .push_opcode(OP_EQUALVERIFY)
        .push_opcode(OP_INSPECTOUTPUTVALUE)
        .push_int(1)
        .push_opcode(OP_EQUALVERIFY)
        .push_slice(&value.to_le_bytes())
        .push_opcode(OP_EQUAL)
}

pub(crate) fn time_lock(b: Builder, t: u32) -> Builder {
    b.push_int(i64::from(t))
        .push_opcode(OP_CLTV)
        .push_opcode(OP_DROP)
}

pub(crate) fn check_sig_pair(a: &XOnlyPublicKey, b: &XOnlyPublicKey) -> Builder {
    Builder::new()
        .push_slice(&a.serialize())
        .push_opcode(OP_CHECKSIGVERIFY)
        .push_slice(&b.serialize())
        .push_opcode(OP_CHECKSIG)
}

fn concat(a: Builder, b: Builder) -> Script {
    let mut v = a.into_script().into_bytes();
    v.extend(b.into_script().into_bytes());
    Script::from(v)
}

/// Builds a tree of named leaves in the shape of the test framework's
/// `taproot_construct` over a flat list: one or two leaves at depth 1, three as
/// `[a, [b, c]]`.
pub(crate) fn build(leaves: Vec<(&str, Script)>) -> Result<SwapTree, Error> {
    let depths: &[usize] = match leaves.len() {
        2 => &[1, 1],
        3 => &[1, 2, 2],
        n => {
            return Err(Error::Generic(format!(
                "a swap tree has 2 or 3 leaves, not {n}"
            )))
        }
    };
    let secp = Secp256k1::verification_only();
    let mut builder = TaprootBuilder::new();
    for ((_, script), depth) in leaves.iter().zip(depths) {
        builder = builder
            .add_leaf(*depth, script.clone())
            .map_err(|e| Error::Generic(format!("taproot builder: {e:?}")))?;
    }
    let info: TaprootSpendInfo = builder
        .finalize(&secp, nums()?)
        .map_err(|e| Error::Generic(format!("taproot finalize: {e:?}")))?;
    let script_pubkey = Script::new_v1_p2tr_tweaked(info.output_key());
    let mut out = Vec::with_capacity(leaves.len());
    for (name, script) in leaves {
        let cb = info
            .control_block(&(script.clone(), LeafVersion::default()))
            .ok_or_else(|| Error::Generic(format!("no control block for {name}")))?;
        out.push((name.to_string(), script, cb.serialize()));
    }
    Ok(SwapTree {
        script_pubkey,
        leaves: out,
    })
}

/// The swap HTLC: leaves `claim`, `refund` and, with clawback, `claw`.
pub fn swap_htlc_tree(t: &SwapHtlcTerms) -> Result<SwapTree, Error> {
    swap_htlc_tree_inner(t, true)
}

/// The pre-upgrade swap HTLC without the refund leaf's input-issuance guard,
/// for claiming or refunding pre-upgrade in-flight coins.
pub fn swap_htlc_tree_legacy(t: &SwapHtlcTerms) -> Result<SwapTree, Error> {
    swap_htlc_tree_inner(t, false)
}

fn swap_htlc_tree_inner(t: &SwapHtlcTerms, guard_issuance: bool) -> Result<SwapTree, Error> {
    if t.t_seq < MIN_TIME_LOCK {
        return Err(Error::Generic(format!(
            "T_seq {} is a height: every swap lock is a time (>= {MIN_TIME_LOCK})",
            t.t_seq
        )));
    }
    if t.value == 0 {
        return Err(Error::Generic("an HTLC of zero atoms".into()));
    }
    let claim = concat(
        hash_lock(Builder::new(), &t.hash),
        check_sig_pair(&t.buyer, &t.policy),
    );
    let refund = home(
        time_lock(Builder::new(), t.t_seq),
        1,
        &t.seller_program,
        &t.asset,
        t.value,
        guard_issuance,
    )
    .into_script();
    let mut leaves = vec![("claim", claim), ("refund", refund)];
    if let Some(issuer) = &t.issuer {
        leaves.push(("claw", check_sig_pair(issuer, &t.policy).into_script()));
    }
    build(leaves)
}

/// The fee pot: leaves `claim` and `refund`.
pub fn fee_pot_tree(t: &FeePotTerms) -> Result<SwapTree, Error> {
    fee_pot_tree_inner(t, true)
}

/// The pre-upgrade fee pot without the refund leaf's input-issuance guard,
/// for claiming or refunding pre-upgrade in-flight coins.
pub fn fee_pot_tree_legacy(t: &FeePotTerms) -> Result<SwapTree, Error> {
    fee_pot_tree_inner(t, false)
}

fn fee_pot_tree_inner(t: &FeePotTerms, guard_issuance: bool) -> Result<SwapTree, Error> {
    if t.t_seq < MIN_TIME_LOCK {
        return Err(Error::Generic(format!(
            "T_seq {} is a height: every swap lock is a time (>= {MIN_TIME_LOCK})",
            t.t_seq
        )));
    }
    // A v1 program only, as the HTLC refund and every SeqDEX credit: a v0
    // payout can be a staking controller's P2WPKH, which a split pool's claim
    // counts as its own payment, so a stranger could take a delegator's share
    // with the pot's refund (proof review PV5, P1).
    if t.seller_version != 1 || t.seller_program.len() != 32 {
        return Err(Error::Generic(
            "the pot's payout must be a v1 (32-byte) witness program".into(),
        ));
    }
    if t.value == 0 {
        return Err(Error::Generic("a fee pot of zero atoms".into()));
    }
    let claim = hash_lock(Builder::new(), &t.hash)
        .push_slice(&t.buyer.serialize())
        .push_opcode(OP_CHECKSIG)
        .into_script();
    let refund = home(
        time_lock(Builder::new(), t.t_seq),
        t.seller_version,
        &t.seller_program,
        &t.fee_asset,
        t.value,
        guard_issuance,
    )
    .into_script();
    build(vec![("claim", claim), ("refund", refund)])
}

/// `H = SHA256(s)` for a 32-byte secret.
pub fn secret_hash(secret: &[u8; 32]) -> [u8; 32] {
    sha256::Hash::hash(secret).to_byte_array()
}

fn explicit_out(asset: AssetId, value: u64, script_pubkey: Script) -> TxOut {
    TxOut {
        asset: confidential::Asset::Explicit(asset),
        value: confidential::Value::Explicit(value),
        nonce: confidential::Nonce::Null,
        script_pubkey,
        witness: TxOutWitness::default(),
    }
}

fn unsigned_claim(inputs: &[OutPoint], output: Vec<TxOut>) -> Transaction {
    Transaction {
        version: 2,
        lock_time: LockTime::ZERO,
        input: inputs
            .iter()
            .map(|&previous_output| TxIn {
                previous_output,
                sequence: Sequence::MAX,
                ..Default::default()
            })
            .collect(),
        output,
    }
}

/// The buyer's claim, unsigned: the HTLC at input 0 and its pot at input 1;
/// output 0 pays the HTLC's whole amount to the buyer's enclave, output 1 the
/// pot less the fee to the buyer's own address, output 2 the fee in the pot's
/// asset. Every input is final, so the claim is valid at once.
/// Use [`claim_tx_with_buyer_fee`] if the pot's asset is no longer accepted.
#[allow(clippy::too_many_arguments)]
pub fn claim_tx(
    htlc: OutPoint,
    htlc_terms: &SwapHtlcTerms,
    buyer_enclave: Script,
    pot: OutPoint,
    pot_terms: &FeePotTerms,
    buyer_change: Script,
    fee: u64,
) -> Result<Transaction, Error> {
    if fee == 0 || fee >= pot_terms.value {
        return Err(Error::Generic(format!(
            "the fee must be between 1 and {} atoms, the pot less one",
            pot_terms.value.saturating_sub(1)
        )));
    }
    Ok(unsigned_claim(
        &[htlc, pot],
        vec![
            explicit_out(htlc_terms.asset, htlc_terms.value, buyer_enclave),
            explicit_out(pot_terms.fee_asset, pot_terms.value - fee, buyer_change),
            explicit_out(pot_terms.fee_asset, fee, Script::new()),
        ],
    ))
}

/// The buyer's choice of a fee coin and payment. Obtain the accepted asset
/// and its current rate from the node independently of the proposed claim.
#[derive(Debug, Clone)]
pub struct BuyerFee {
    /// The buyer's P2WPKH coin at input 2.
    pub outpoint: OutPoint,
    /// The accepted fee asset the coin must hold.
    pub asset: AssetId,
    /// The node's exchange rate scaled by 1e8. Zero means delisted.
    pub rate: u64,
    /// The exact fee in atoms of this asset.
    pub fee: u64,
    /// The buyer's address for the whole pot and any fee coin change.
    pub buyer_change: Script,
}

/// Build an unsigned claim with the buyer's explicit `coin` at input 2.
/// Output 0 pays the enclave, output 1 returns the entire pot, and the last
/// output pays the fee from the coin alone. Any excess goes immediately
/// before the fee. For dust, choose another coin or explicitly pay its full
/// value as the fee. Sign input 2 with SIGHASH_ALL before [`finish_claim_with_fee`].
pub fn claim_tx_with_buyer_fee(
    htlc: OutPoint,
    t: &SwapHtlcTerms,
    buyer_enclave: Script,
    pot: OutPoint,
    p: &FeePotTerms,
    plan: &BuyerFee,
    coin: &TxOut,
) -> Result<Transaction, Error> {
    let inputs = [htlc, pot, plan.outpoint];
    // The top two vout bits encode peg-ins and issuances on the wire.
    if inputs.iter().any(|op| op.vout >= 1 << 30)
        || htlc == pot
        || plan.outpoint == htlc
        || plan.outpoint == pot
    {
        return Err(Error::Generic("invalid or duplicate claim outpoint".into()));
    }
    if plan.rate == 0 || plan.asset == t.asset || p.fee_asset == t.asset {
        return Err(Error::Generic("unaccepted or restricted fee asset".into()));
    }
    if !coin.script_pubkey.is_v0_p2wpkh()
        || !coin.nonce.is_null()
        || !coin.witness.is_empty()
        || coin.asset.explicit() != Some(plan.asset)
    {
        return Err(Error::Generic(
            "expected a plain P2WPKH coin of the accepted fee asset".into(),
        ));
    }
    let value = coin
        .value
        .explicit()
        .ok_or_else(|| Error::Generic("the buyer's fee coin must have an explicit value".into()))?;
    if !(1..=TxOut::MAX_MONEY).contains(&t.value)
        || !(1..=TxOut::MAX_MONEY).contains(&p.value)
        || value > TxOut::MAX_MONEY
        || (p.fee_asset == plan.asset && value > TxOut::MAX_MONEY - p.value)
    {
        return Err(Error::Generic("claim amount out of range".into()));
    }
    if plan.fee == 0 || plan.fee > value {
        return Err(Error::Generic(
            "the buyer's coin must cover a positive fee".into(),
        ));
    }
    if buyer_enclave.is_provably_unspendable() || plan.buyer_change.is_provably_unspendable() {
        return Err(Error::Generic(
            "missing or unspendable claim destination".into(),
        ));
    }
    let change = value - plan.fee;
    let dust = crate::tx_builder::dust_threshold(&plan.buyer_change, Some(plan.rate));
    if (change > 0 && change < dust) || (p.fee_asset == plan.asset && p.value < dust) {
        return Err(Error::Generic("claim change would be dust".into()));
    }
    let mut output = vec![
        explicit_out(t.asset, t.value, buyer_enclave),
        explicit_out(p.fee_asset, p.value, plan.buyer_change.clone()),
    ];
    if change > 0 {
        output.push(explicit_out(plan.asset, change, plan.buyer_change.clone()));
    }
    output.push(TxOut::new_fee(plan.fee, plan.asset));
    Ok(unsigned_claim(&inputs, output))
}

/// Everything [`finish_claim`] checks a claim against before it places the
/// secret: the terms both sides agreed, the coins as they are on the chain,
/// and where the asset must go.
#[derive(Debug, Clone)]
pub struct ClaimCheck<'a> {
    /// The HTLC's terms.
    pub htlc: &'a SwapHtlcTerms,
    /// Its fee pot's terms.
    pub pot: &'a FeePotTerms,
    /// Outputs read from the chain in input order. Supply `[HTLC, pot]` or
    /// `[HTLC, pot, buyer coin]` when the buyer pays from a separate coin.
    pub spent: &'a [TxOut],
    /// The buyer's enclave, where output 0 must pay the HTLC's whole amount.
    pub buyer_enclave: &'a Script,
    /// The chain's genesis hash, committed to by both Taproot sighashes.
    pub genesis_hash: BlockHash,
    /// Now, as the later of the wallet's clock and the chain's median time
    /// past (Unix seconds). No claim is finished at or after the cut-off.
    pub now: u32,
}

fn verify_fee_witness(tx: &Transaction, coin: &TxOut, witness: &[Vec<u8>]) -> Result<(), Error> {
    let [sig, key] = witness else {
        return Err(Error::Generic(
            "missing or malformed fee coin witness".into(),
        ));
    };
    let pkh = hash160::Hash::hash(key);
    if key.len() != 33
        || !matches!(key[0], 0x02 | 0x03)
        || Script::new_v0_wpkh(&WPubkeyHash::from_raw_hash(pkh)) != coin.script_pubkey
    {
        return Err(Error::Generic("wrong fee coin public key".into()));
    }
    let pk = PublicKey::from_slice(key)
        .map_err(|_| Error::Generic("invalid fee coin public key".into()))?;
    let ty = EcdsaSighashType::All;
    let der = sig
        .strip_suffix(&[ty.as_u32() as u8])
        .ok_or_else(|| Error::Generic("the fee coin requires SIGHASH_ALL".into()))?;
    let signature = ecdsa::Signature::from_der(der)
        .ok()
        .filter(|sig| sig.serialize_der().as_ref() == der)
        .ok_or_else(|| Error::Generic("invalid fee coin signature".into()))?;
    // The original witness must be valid before we reveal the secret.
    let mut normalized = signature;
    normalized.normalize_s();
    if normalized != signature {
        return Err(Error::Generic("high-S fee coin signature".into()));
    }
    let code = Script::new_p2pkh(&PubkeyHash::from_raw_hash(pkh));
    let digest = SighashCache::new(tx).segwitv0_sighash(2, &code, coin.value, ty);
    Secp256k1::verification_only()
        .verify_ecdsa(
            &Message::from_digest(digest.to_byte_array()),
            &signature,
            &pk,
        )
        .map_err(|_| {
            Error::Generic("the fee coin signature does not verify over this claim".into())
        })
}

/// Completes a claim built by [`claim_tx`]: the HTLC input's witness is
/// `<policy sig> <buyer sig> <s> <claim leaf> <control>`, the pot's
/// `<buyer sig> <s> <claim leaf> <control>`.
///
/// The secret is placed only into a claim that will be valid, because once a
/// claim is broadcast anyone can read the secret, and the secret unlocks the
/// buyer's bitcoin for the seller. So, before placing it, this refuses:
/// - a claim at or after the cut-off, `T_seq` less [`CLAIM_CUTOFF_SECS`]: the
///   keyless refund could then beat it;
/// - a claim that is not final now: a lock time, or an input whose sequence is
///   not final, or one with an issuance or a peg-in;
/// - a secret that does not hash to the HTLC's `H`, or a pot of other terms;
/// - spent coins that are not the HTLC and the pot those terms build, with
///   exactly their explicit asset and amount;
/// - a transaction that does not pay the HTLC's whole amount to the buyer's
///   enclave at output 0, or that moves the asset anywhere else;
/// - any of the three signatures that does not verify over the claim's own
///   sighash: the policy key's and the buyer's on the HTLC, the buyer's on the pot.
pub fn finish_claim(
    tx: Transaction,
    check: &ClaimCheck<'_>,
    secret: &[u8; 32],
    policy_sig: &[u8],
    buyer_sig_htlc: &[u8],
    buyer_sig_pot: &[u8],
) -> Result<Transaction, Error> {
    finish_claim_with_fee(
        tx,
        check,
        None,
        secret,
        policy_sig,
        buyer_sig_htlc,
        buyer_sig_pot,
    )
}

/// As [`finish_claim`], optionally paying from the buyer's own coin.
/// With `Some(plan)`, supply all three spent outputs to [`ClaimCheck`] and
/// to both enclave sighashes. Only input 2 may already be signed. Its
/// P2WPKH witness and the exact payment plan are checked before revealing
/// the secret. Pass the wallet's original plan independently of `tx`.
pub fn finish_claim_with_fee(
    mut tx: Transaction,
    check: &ClaimCheck<'_>,
    buyer_fee: Option<&BuyerFee>,
    secret: &[u8; 32],
    policy_sig: &[u8],
    buyer_sig_htlc: &[u8],
    buyer_sig_pot: &[u8],
) -> Result<Transaction, Error> {
    let (t, p) = (check.htlc, check.pot);
    let refuse = |m: String| Err(Error::Generic(m));
    let cutoff = t.t_seq.saturating_sub(CLAIM_CUTOFF_SECS);
    if check.now >= cutoff {
        return refuse(format!(
            "the claim cut-off has passed ({cutoff}): the secret stays unrevealed, and the HTLC goes home to its seller at {}",
            t.t_seq
        ));
    }
    if secret_hash(secret) != t.hash {
        return refuse("the secret does not hash to the HTLC's H".into());
    }
    // A claim must be valid now. With a lock time (say T_seq) it could be
    // mined only when the keyless refund is valid too, and could lose to it
    // with the secret already out (proof review PV5, S16).
    if tx.lock_time != LockTime::ZERO {
        return refuse("the claim carries a lock time: it must be final now".into());
    }
    if tx
        .input
        .iter()
        .any(|i| i.sequence != Sequence::MAX || i.is_pegin || !i.asset_issuance.is_null())
    {
        return refuse(
            "every input of a claim must be final, with no issuance and no peg-in".into(),
        );
    }
    if p.hash != t.hash || p.buyer != t.buyer || p.t_seq != t.t_seq {
        return refuse("the pot's terms are not the HTLC's (hash, buyer, T_seq)".into());
    }
    let count = if buyer_fee.is_some() { 3 } else { 2 };
    if tx.input.len() != count || check.spent.len() != count {
        return refuse(if buyer_fee.is_some() {
            "expected 3 inputs and their spent outputs (HTLC, pot, buyer coin)".into()
        } else {
            "a claim has the HTLC and its pot as inputs, and nothing else".into()
        });
    }
    // Every output plain: a proof or a nonce on an explicit output makes the
    // node refuse the claim (bad-txns-in-ne-out), with the secret already out
    // (proof review PV5, S17).
    if let Some(i) = tx
        .output
        .iter()
        .position(|o| !o.witness.is_empty() || !o.nonce.is_null())
    {
        return refuse(format!(
            "output {i} of the claim carries a proof or a nonce: every output of a claim is plain"
        ));
    }
    let explicit = |o: &TxOut| match (o.asset, o.value) {
        (confidential::Asset::Explicit(a), confidential::Value::Explicit(v)) => Some((a, v)),
        _ => None,
    };
    let htlc_cur = swap_htlc_tree(t)?;
    let htlc = if check.spent[0].script_pubkey == htlc_cur.script_pubkey {
        htlc_cur
    } else {
        let htlc_leg = swap_htlc_tree_legacy(t)?;
        if check.spent[0].script_pubkey == htlc_leg.script_pubkey {
            htlc_leg
        } else {
            return refuse(
                "input 0 is not the HTLC these terms build, with exactly its asset and amount"
                    .into(),
            );
        }
    };
    if explicit(&check.spent[0]) != Some((t.asset, t.value)) {
        return refuse(
            "input 0 is not the HTLC these terms build, with exactly its asset and amount".into(),
        );
    }
    let pot_cur = fee_pot_tree(p)?;
    let pot = if check.spent[1].script_pubkey == pot_cur.script_pubkey {
        pot_cur
    } else {
        let pot_leg = fee_pot_tree_legacy(p)?;
        if check.spent[1].script_pubkey == pot_leg.script_pubkey {
            pot_leg
        } else {
            return refuse(
                "input 1 is not the pot these terms build, with exactly its asset and amount"
                    .into(),
            );
        }
    };
    if explicit(&check.spent[1]) != Some((p.fee_asset, p.value)) {
        return refuse(
            "input 1 is not the pot these terms build, with exactly its asset and amount".into(),
        );
    }
    match tx.output.first() {
        Some(o)
            if &o.script_pubkey == check.buyer_enclave
                && explicit(o) == Some((t.asset, t.value)) => {}
        _ => {
            return refuse(
                "output 0 must pay the HTLC's whole amount to the buyer's enclave".into(),
            )
        }
    }
    if tx.output.iter().skip(1).any(|o| match o.asset {
        confidential::Asset::Explicit(a) => a == t.asset,
        _ => true,
    }) {
        return refuse(
            "the claim moves the asset somewhere other than output 0, or hides an asset".into(),
        );
    }
    if let Some(plan) = buyer_fee {
        // Rebuild from trusted terms, coin and fee plan. Only the fee coin's
        // script witness may differ from the unsigned transaction.
        let coin = &check.spent[2];
        let expected = claim_tx_with_buyer_fee(
            tx.input[0].previous_output,
            t,
            check.buyer_enclave.clone(),
            tx.input[1].previous_output,
            p,
            plan,
            coin,
        )?;
        let witness = std::mem::take(&mut tx.input[2].witness.script_witness);
        if tx != expected {
            return refuse("claim does not match the buyer's fee plan".into());
        }
        verify_fee_witness(&tx, coin, &witness)?;
        tx.input[2].witness.script_witness = witness;
    }
    let (claim, cb) = htlc.leaf("claim")?;
    let (pclaim, pcb) = pot.leaf("claim")?;
    let sh_htlc =
        crate::openamp::enclave_sighash(&tx, 0, check.spent, claim, cb, check.genesis_hash)?;
    let sh_pot =
        crate::openamp::enclave_sighash(&tx, 1, check.spent, pclaim, pcb, check.genesis_hash)?;
    let secp = Secp256k1::verification_only();
    let verify = |sig: &[u8], digest: &[u8; 32], key: &XOnlyPublicKey, what: &str| {
        let sig = schnorr::Signature::from_slice(sig)
            .map_err(|_| Error::Generic(format!("{what} is not a 64-byte signature")))?;
        let msg = Message::from_digest_slice(digest)
            .map_err(|e| Error::Generic(format!("sighash: {e}")))?;
        secp.verify_schnorr(&sig, &msg, key)
            .map_err(|_| Error::Generic(format!("{what} does not verify over this claim")))
    };
    verify(policy_sig, &sh_htlc, &t.policy, "the policy signature")?;
    verify(
        buyer_sig_htlc,
        &sh_htlc,
        &t.buyer,
        "the buyer's signature on the HTLC",
    )?;
    verify(
        buyer_sig_pot,
        &sh_pot,
        &t.buyer,
        "the buyer's signature on the pot",
    )?;
    tx.input[0].witness.script_witness = vec![
        policy_sig.to_vec(),
        buyer_sig_htlc.to_vec(),
        secret.to_vec(),
        claim.to_bytes(),
        cb.to_vec(),
    ];
    tx.input[1].witness.script_witness = vec![
        buyer_sig_pot.to_vec(),
        secret.to_vec(),
        pclaim.to_bytes(),
        pcb.to_vec(),
    ];
    Ok(tx)
}

/// Reads the secret out of a claim of `hash`: any input whose witness carries
/// a 32-byte item hashing to it (the HTLC's and the pot's claims both do).
pub fn extract_secret(tx: &Transaction, hash: &[u8; 32]) -> Option<[u8; 32]> {
    tx.input.iter().find_map(|i| {
        i.witness.script_witness.iter().find_map(|item| {
            let s: [u8; 32] = item.as_slice().try_into().ok()?;
            (&secret_hash(&s) == hash).then_some(s)
        })
    })
}

/// The keyless refund's witness for a coin of `tree`: `<refund leaf> <control>`.
/// The coin must be input 0 and output 0 must pay it home; the transaction
/// carries `T_seq` (or later) as its lock time and a non-final sequence on
/// every input. One refund per transaction; anyone adds fee inputs after it.
pub fn refund_witness(tree: &SwapTree) -> Result<Vec<Vec<u8>>, Error> {
    let (refund, cb) = tree.leaf("refund")?;
    Ok(vec![refund.to_bytes(), cb.to_vec()])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::elements::hex::ToHex;
    use serde::Deserialize;
    use std::collections::BTreeMap;
    use std::str::FromStr;

    // Pinned from the openamp repository (openampd/internal/elements/testdata/
    // htlc_vectors.json), produced by its tools/gen_htlc_vectors.py with the
    // node's functional test framework. Copy it again when the scripts change.
    const VECTORS: &str = include_str!("../tests/data/htlc_vectors.json");

    #[derive(Deserialize)]
    // One map holds the HTLC, pot and gated-order vectors; each test reads
    // the fields its own kind has.
    struct Vector {
        #[serde(default)]
        hash: String,
        #[serde(default)]
        buyer_x: String,
        #[serde(default)]
        policy_x: String,
        #[serde(default)]
        issuer_x: String,
        #[serde(default)]
        t_seq: u32,
        #[serde(default)]
        seller_version: u8,
        #[serde(default)]
        seller_program: String,
        #[serde(default)]
        asset: String,
        #[serde(default)]
        fee_asset: String,
        #[serde(default)]
        value: u64,
        spk: String,
        #[serde(default)]
        claim_script: String,
        #[serde(default)]
        claim_control: String,
        refund_script: String,
        refund_control: String,
        #[serde(default)]
        claw_script: String,
        #[serde(default)]
        claw_control: String,
    }

    fn h32(s: &str) -> [u8; 32] {
        Vec::<u8>::from_hex(s).unwrap().try_into().unwrap()
    }
    fn x(s: &str) -> XOnlyPublicKey {
        XOnlyPublicKey::from_slice(&h32(s)).unwrap()
    }
    // The vectors carry asset ids in internal byte order.
    fn asset(s: &str) -> AssetId {
        AssetId::from_slice(&h32(s)).unwrap()
    }

    fn check(name: &str, tree: &SwapTree, v: &Vector) {
        assert_eq!(tree.script_pubkey.to_hex(), v.spk, "{name} spk");
        let mut want = vec![
            ("claim", &v.claim_script, &v.claim_control),
            ("refund", &v.refund_script, &v.refund_control),
        ];
        if !v.claw_script.is_empty() {
            want.push(("claw", &v.claw_script, &v.claw_control));
        }
        assert_eq!(tree.leaves.len(), want.len(), "{name} leaves");
        for (leaf, script, control) in want {
            let (s, c) = tree.leaf(leaf).unwrap();
            assert_eq!(&s.to_hex(), script, "{name} {leaf} script");
            assert_eq!(&c.to_hex(), control, "{name} {leaf} control");
        }
    }

    #[test]
    fn htlc_and_pot_match_the_test_framework() {
        let vs: BTreeMap<String, Vector> = serde_json::from_str(VECTORS).unwrap();
        for name in ["htlc_claw", "htlc_noclaw"] {
            let v = &vs[name];
            let t = SwapHtlcTerms {
                hash: h32(&v.hash),
                buyer: x(&v.buyer_x),
                policy: x(&v.policy_x),
                issuer: (!v.issuer_x.is_empty()).then(|| x(&v.issuer_x)),
                t_seq: v.t_seq,
                seller_program: h32(&v.seller_program),
                asset: asset(&v.asset),
                value: v.value,
            };
            check(name, &swap_htlc_tree(&t).unwrap(), v);
        }
        for name in ["pot_v1", "pot_v1_b"] {
            let v = &vs[name];
            let t = FeePotTerms {
                hash: h32(&v.hash),
                buyer: x(&v.buyer_x),
                t_seq: v.t_seq,
                seller_version: v.seller_version,
                seller_program: Vec::<u8>::from_hex(&v.seller_program).unwrap(),
                fee_asset: asset(&v.fee_asset),
                value: v.value,
            };
            check(name, &fee_pot_tree(&t).unwrap(), v);
        }
    }

    fn terms() -> SwapHtlcTerms {
        let vs: BTreeMap<String, Vector> = serde_json::from_str(VECTORS).unwrap();
        let v = &vs["htlc_noclaw"];
        SwapHtlcTerms {
            hash: secret_hash(&[9u8; 32]),
            buyer: x(&v.buyer_x),
            policy: x(&v.policy_x),
            issuer: None,
            t_seq: v.t_seq,
            seller_program: h32(&v.seller_program),
            asset: asset(&v.asset),
            value: 300,
        }
    }

    fn pot_terms() -> FeePotTerms {
        let t = terms();
        FeePotTerms {
            hash: t.hash,
            buyer: t.buyer,
            t_seq: t.t_seq,
            seller_version: 1,
            seller_program: vec![6u8; 32],
            fee_asset: AssetId::from_slice(&[0x22; 32]).unwrap(),
            value: 20_000,
        }
    }

    #[test]
    fn every_lock_is_a_time_and_nothing_is_empty() {
        let mut t = terms();
        t.t_seq = MIN_TIME_LOCK - 1;
        assert!(swap_htlc_tree(&t).is_err());
        let mut t = terms();
        t.value = 0;
        assert!(swap_htlc_tree(&t).is_err());
        let mut p = pot_terms();
        p.seller_version = 1;
        p.seller_program = vec![0; 20];
        assert!(fee_pot_tree(&p).is_err());
        let mut p = pot_terms();
        p.t_seq = 1;
        assert!(fee_pot_tree(&p).is_err());
        // Never a v0 payout, of either length (P1).
        for len in [20, 32] {
            let mut p = pot_terms();
            p.seller_version = 0;
            p.seller_program = vec![6u8; len];
            assert!(fee_pot_tree(&p).is_err(), "a v0 payout of {len} bytes");
        }
    }

    // The vectors' buyer and policy keys are the x-only keys of these secrets
    // (tools/gen_htlc_vectors.py: det(4) and det(2)).
    fn keypair(b: u8) -> crate::elements::secp256k1_zkp::Keypair {
        crate::elements::secp256k1_zkp::Keypair::from_seckey_slice(&Secp256k1::new(), &[b; 32])
            .unwrap()
    }

    struct Claim {
        t: SwapHtlcTerms,
        p: FeePotTerms,
        tx: Transaction,
        spent: Vec<TxOut>,
        enclave: Script,
        genesis: BlockHash,
    }

    fn claim() -> Claim {
        let t = terms();
        let p = pot_terms();
        let op = |n| {
            OutPoint::new(
                crate::elements::Txid::from_str(&"11".repeat(32)).unwrap(),
                n,
            )
        };
        let enclave = Script::from(vec![0x51, 0x20, 7, 7]);
        let tx = claim_tx(op(0), &t, enclave.clone(), op(1), &p, Script::new(), 5000).unwrap();
        let spent = vec![
            explicit_out(t.asset, t.value, swap_htlc_tree(&t).unwrap().script_pubkey),
            explicit_out(
                p.fee_asset,
                p.value,
                fee_pot_tree(&p).unwrap().script_pubkey,
            ),
        ];
        let genesis = BlockHash::from_str(&"ab".repeat(32)).unwrap();
        Claim {
            t,
            p,
            tx,
            spent,
            enclave,
            genesis,
        }
    }

    impl Claim {
        fn check(&self, now: u32) -> ClaimCheck<'_> {
            ClaimCheck {
                htlc: &self.t,
                pot: &self.p,
                spent: &self.spent,
                buyer_enclave: &self.enclave,
                genesis_hash: self.genesis,
                now,
            }
        }
        // (policy sig, buyer sig on the HTLC, buyer sig on the pot), each over
        // this claim's own sighash.
        fn sigs(&self, tx: &Transaction) -> [Vec<u8>; 3] {
            let secp = Secp256k1::new();
            let h = swap_htlc_tree(&self.t).unwrap();
            let p = fee_pot_tree(&self.p).unwrap();
            let (l, c) = h.leaf("claim").unwrap();
            let (pl, pc) = p.leaf("claim").unwrap();
            let sh =
                crate::openamp::enclave_sighash(tx, 0, &self.spent, l, c, self.genesis).unwrap();
            let psh =
                crate::openamp::enclave_sighash(tx, 1, &self.spent, pl, pc, self.genesis).unwrap();
            let sign = |d: [u8; 32], k: u8| {
                secp.sign_schnorr_no_aux_rand(&Message::from_digest(d), &keypair(k))
                    .as_ref()
                    .to_vec()
            };
            [sign(sh, 2), sign(sh, 4), sign(psh, 4)]
        }
        fn early(&self) -> u32 {
            self.t.t_seq - CLAIM_CUTOFF_SECS - 1
        }

        fn build_with_fee(&self, plan: &BuyerFee, coin: &TxOut) -> Result<Transaction, Error> {
            claim_tx_with_buyer_fee(
                self.tx.input[0].previous_output,
                &self.t,
                self.enclave.clone(),
                self.tx.input[1].previous_output,
                &self.p,
                plan,
                coin,
            )
        }

        fn finish_with_fee(&self, plan: &BuyerFee, tx: &Transaction) -> Result<Transaction, Error> {
            let [ps, bs, bps] = self.sigs(tx);
            finish_claim_with_fee(
                tx.clone(),
                &self.check(self.early()),
                Some(plan),
                &[9; 32],
                &ps,
                &bs,
                &bps,
            )
        }
    }

    fn buyer_claim(value: u64, same_asset: bool) -> (Claim, BuyerFee) {
        let mut c = claim();
        let asset = if same_asset {
            c.p.fee_asset
        } else {
            AssetId::from_slice(&[0x33; 32]).unwrap()
        };
        let key = keypair(7);
        let pk = key.public_key().serialize();
        let coin = explicit_out(asset, value, Script::new_v0_wpkh(&WPubkeyHash::hash(&pk)));
        let plan = BuyerFee {
            outpoint: OutPoint::new(crate::elements::Txid::from_byte_array([0x44; 32]), 1),
            asset,
            rate: 100_000_000,
            fee: 5_000,
            buyer_change: Script::new_v0_wpkh(&WPubkeyHash::hash(
                &keypair(8).public_key().serialize(),
            )),
        };
        c.tx = c.build_with_fee(&plan, &coin).unwrap();
        assert!(c.tx.input.iter().all(|i| i.witness.is_empty()));
        let digest = SighashCache::new(&c.tx).segwitv0_sighash(
            2,
            &Script::new_p2pkh(&PubkeyHash::hash(&pk)),
            coin.value,
            EcdsaSighashType::All,
        );
        let sig = Secp256k1::new().sign_ecdsa(
            &Message::from_digest(digest.to_byte_array()),
            &key.secret_key(),
        );
        let mut der = sig.serialize_der().to_vec();
        der.push(1);
        c.tx.input[2].witness.script_witness = vec![der, pk.to_vec()];
        c.spent.push(coin);
        (c, plan)
    }

    #[test]
    fn buyer_coin_pays_the_fee_and_returns_the_whole_pot() {
        for (value, same_asset) in [(7_000, false), (5_000, false), (5_014, true)] {
            let (c, plan) = buyer_claim(value, same_asset);
            let done = c.finish_with_fee(&plan, &c.tx).unwrap();
            assert_eq!(done.lock_time, LockTime::ZERO);
            assert!(done.input.iter().all(|i| i.sequence == Sequence::MAX));
            assert_eq!(done.input.len(), 3);
            assert_eq!(done.input[2].previous_output, plan.outpoint);
            assert_eq!(done.input[2].witness, c.tx.input[2].witness);
            assert_eq!(done.input[0].witness.script_witness[2], [9; 32]);
            assert_eq!(done.input[1].witness.script_witness[1], [9; 32]);
            assert_eq!(extract_secret(&done, &c.t.hash), Some([9; 32]));
            let mut expected = vec![
                explicit_out(c.t.asset, c.t.value, c.enclave.clone()),
                explicit_out(c.p.fee_asset, c.p.value, plan.buyer_change.clone()),
            ];
            if value > plan.fee {
                expected.push(explicit_out(
                    plan.asset,
                    value - plan.fee,
                    plan.buyer_change,
                ));
            }
            expected.push(TxOut::new_fee(plan.fee, plan.asset));
            assert_eq!(done.output, expected);
            assert_eq!(done.fee_in(plan.asset), plan.fee);
            if !same_asset {
                assert_eq!(done.fee_in(c.p.fee_asset), 0);
            }
            done.verify_tx_amt_proofs(&Secp256k1::new(), &c.spent)
                .unwrap();
        }
    }

    #[test]
    fn buyer_fee_requires_an_accepted_explicit_coin_and_spendable_change() {
        let (c, plan) = buyer_claim(7_000, false);
        let coin = &c.spent[2];
        let reject = |bad: &BuyerFee| {
            assert!(c.build_with_fee(bad, coin).is_err(), "{bad:?}");
            assert!(c.finish_with_fee(bad, &c.tx).is_err(), "{bad:?}");
        };
        // At this rate 13 atoms of change is dust, 14 is spendable.
        for fee in [0, 7_001, u64::MAX, 6_987] {
            reject(&BuyerFee {
                fee,
                ..plan.clone()
            });
        }
        for outpoint in [
            c.tx.input[0].previous_output,
            c.tx.input[1].previous_output,
            OutPoint::null(),
        ] {
            reject(&BuyerFee {
                outpoint,
                ..plan.clone()
            });
        }
        reject(&BuyerFee {
            rate: 0,
            ..plan.clone()
        });
        reject(&BuyerFee {
            asset: c.p.fee_asset,
            ..plan.clone()
        });
        reject(&BuyerFee {
            buyer_change: Script::new(),
            ..plan.clone()
        });
        let mut bad = coin.clone();
        bad.asset = confidential::Asset::Explicit(c.t.asset);
        let restricted = BuyerFee {
            asset: c.t.asset,
            ..plan.clone()
        };
        assert!(c.build_with_fee(&restricted, &bad).is_err());
        let abf = confidential::AssetBlindingFactor::zero();
        bad.asset = confidential::Asset::new_confidential(&crate::util::EC, plan.asset, abf);
        assert!(c.build_with_fee(&plan, &bad).is_err());
        let mut bad = coin.clone();
        for value in [
            confidential::Value::Null,
            confidential::Value::Explicit(0),
            confidential::Value::Explicit(u64::MAX),
            confidential::Value::new_confidential_from_assetid(
                &crate::util::EC,
                7_000,
                plan.asset,
                confidential::ValueBlindingFactor::zero(),
                abf,
            ),
        ] {
            bad.value = value;
            assert!(c.build_with_fee(&plan, &bad).is_err());
        }
        let mut bad = coin.clone();
        bad.nonce = confidential::Nonce::Explicit([1; 32]);
        assert!(c.build_with_fee(&plan, &bad).is_err());
        let mut bad = coin.clone();
        bad.script_pubkey = c.enclave.clone();
        assert!(c.build_with_fee(&plan, &bad).is_err());
        let (c, plan) = buyer_claim(7_000, true);
        let mut too_large = c.spent[2].clone();
        too_large.value = confidential::Value::Explicit(TxOut::MAX_MONEY);
        assert!(c.build_with_fee(&plan, &too_large).is_err());
    }

    #[test]
    fn buyer_fee_refuses_unbalanced_or_redirected_claims_before_signatures() {
        let (c, plan) = buyer_claim(7_000, false);
        // Sign the swap inputs over each mutation. The plan itself must reject it.
        let mutations: &[fn(&mut Transaction)] = &[
            |tx| tx.input[2].previous_output.vout += 1,
            |tx| tx.input[2].script_sig = Script::from(vec![0x51]),
            |tx| tx.input[2].witness.pegin_witness.push(vec![1]),
            |tx| tx.output[1].value = confidential::Value::Explicit(19_999),
            |tx| tx.output[1].script_pubkey = Script::new(),
            |tx| tx.output[2].value = confidential::Value::Explicit(2_001),
            |tx| tx.output[2].value = confidential::Value::Explicit(u64::MAX),
            |tx| tx.output[2].value = confidential::Value::Null,
            |tx| tx.output[2].script_pubkey = tx.output[0].script_pubkey.clone(),
            |tx| tx.output[2].asset = tx.output[1].asset,
            |tx| tx.output[3].asset = tx.output[1].asset,
            |tx| tx.output[3].script_pubkey = tx.output[1].script_pubkey.clone(),
            |tx| {
                tx.output[2].value = confidential::Value::Explicit(1_000);
                tx.output[3].value = confidential::Value::Explicit(6_000);
            },
            |tx| {
                tx.output.remove(2);
            },
            |tx| {
                tx.output.push(tx.output[3].clone());
            },
        ];
        for mutate in mutations {
            let mut tx = c.tx.clone();
            mutate(&mut tx);
            let err = c.finish_with_fee(&plan, &tx).unwrap_err().to_string();
            assert!(err.contains("does not match the buyer's fee plan"), "{err}");
        }
    }

    #[test]
    fn buyer_fee_accepts_strict_der_low_s_before_revealing_the_secret() {
        let (c, plan) = buyer_claim(7_000, false);
        let sig = &c.tx.input[2].witness.script_witness[0];
        let der = sig.strip_suffix(&[1]).unwrap();
        let mut normalized = ecdsa::Signature::from_der(der).unwrap();
        normalized.normalize_s();
        assert_eq!(normalized.serialize_der().as_ref(), der);

        assert_eq!(extract_secret(&c.tx, &c.t.hash), None);
        let done = c.finish_with_fee(&plan, &c.tx).unwrap();
        assert_eq!(done.input[2].witness, c.tx.input[2].witness);
        assert_eq!(extract_secret(&done, &c.t.hash), Some([9; 32]));
    }

    #[test]
    fn buyer_fee_rejects_high_s_before_revealing_the_secret() {
        use crate::elements::secp256k1_zkp::SecretKey;

        let (mut c, plan) = buyer_claim(7_000, false);
        let sig = &mut c.tx.input[2].witness.script_witness[0];
        let original = ecdsa::Signature::from_der(sig.strip_suffix(&[1]).unwrap()).unwrap();
        // Negate just the S scalar of the valid signature, keeping R unchanged.
        let mut compact = original.serialize_compact();
        let s = SecretKey::from_slice(&compact[32..]).unwrap();
        compact[32..].copy_from_slice(&s.negate().secret_bytes());
        let twin = ecdsa::Signature::from_compact(&compact).unwrap();
        *sig = twin.serialize_der().to_vec();
        sig.push(1);

        let err = c.finish_with_fee(&plan, &c.tx).unwrap_err().to_string();
        assert!(err.contains("high-S fee coin signature"), "{err}");
    }

    #[test]
    fn buyer_fee_rejects_padded_der_before_revealing_the_secret() {
        let (mut c, plan) = buyer_claim(7_000, false);
        let sig = &mut c.tx.input[2].witness.script_witness[0];
        // Add a redundant leading zero to R and update both DER lengths.
        sig.insert(4, 0);
        sig[3] += 1;
        sig[1] += 1;

        let err = c.finish_with_fee(&plan, &c.tx).unwrap_err().to_string();
        assert!(err.contains("invalid fee coin signature"), "{err}");
    }

    #[test]
    fn buyer_fee_requires_a_compressed_public_key() {
        let (mut c, plan) = buyer_claim(7_000, false);
        let pk = keypair(7).public_key();
        let mut bad_prefix = pk.serialize();
        bad_prefix[0] = 0x04;
        for key in [bad_prefix.to_vec(), pk.serialize_uncompressed().to_vec()] {
            // Match the prevout hash so the encoding itself must be rejected.
            c.spent[2].script_pubkey = Script::new_v0_wpkh(&WPubkeyHash::hash(&key));
            c.tx.input[2].witness.script_witness[1] = key;
            let err = c.finish_with_fee(&plan, &c.tx).unwrap_err().to_string();
            assert!(err.contains("wrong fee coin public key"), "{err}");
        }
    }

    #[test]
    fn buyer_fee_checks_the_coin_witness_and_all_three_prevouts() {
        let (c, plan) = buyer_claim(7_000, false);
        let refused = |tx: &Transaction, want: &str| {
            let err = c.finish_with_fee(&plan, tx).unwrap_err().to_string();
            assert!(err.contains(want), "wanted {want}, got {err}");
        };
        let mut tx = c.tx.clone();
        tx.input[2].witness.script_witness.clear();
        refused(&tx, "fee coin witness");
        let mut tx = c.tx.clone();
        tx.input[2].witness.script_witness[1] = keypair(8).public_key().serialize().to_vec();
        refused(&tx, "wrong fee coin public key");
        let mut tx = c.tx.clone();
        *tx.input[2].witness.script_witness[0].last_mut().unwrap() = 0x81;
        refused(&tx, "SIGHASH_ALL");
        let (other, _) = buyer_claim(8_000, false);
        let mut tx = c.tx.clone();
        tx.input[2].witness = other.tx.input[2].witness.clone();
        refused(&tx, "fee coin signature does not verify");

        let mut tx = c.tx.clone();
        tx.input[2].sequence = Sequence::ENABLE_LOCKTIME_NO_RBF;
        refused(&tx, "must be final");
        let mut tx = c.tx.clone();
        tx.input[2].is_pegin = true;
        refused(&tx, "no peg-in");
        let mut tx = c.tx.clone();
        tx.input[2].asset_issuance.amount = confidential::Value::Explicit(1);
        refused(&tx, "no issuance");

        let [ps, bs, bps] = c.sigs(&c.tx);
        let check = c.check(c.early());
        let finish = |check: &ClaimCheck<'_>, plan, sig: &[u8]| {
            finish_claim_with_fee(c.tx.clone(), check, plan, &[9; 32], sig, &bs, &bps)
                .unwrap_err()
                .to_string()
        };
        assert!(finish(&check, None, &ps).contains("and nothing else"));
        let short = ClaimCheck {
            spent: &c.spent[..2],
            ..check.clone()
        };
        assert!(finish(&short, Some(&plan), &ps).contains("3 inputs"));
        let late = c.check(c.early() + 1);
        assert!(finish(&late, Some(&plan), &ps).contains("cut-off"));
        // An otherwise valid policy signature that committed to another fee coin.
        let wrong = other.sigs(&c.tx);
        assert!(finish(&check, Some(&plan), &wrong[0]).contains("policy signature does not verify"));
    }

    #[test]
    fn a_claim_carries_the_secret_once_everything_verifies() {
        let c = claim();
        assert_eq!(c.tx.output[0].value, confidential::Value::Explicit(300));
        assert_eq!(c.tx.output[1].value, confidential::Value::Explicit(15_000));
        assert!(c.tx.output[2].script_pubkey.is_empty(), "the fee output");
        let [ps, bs, bps] = c.sigs(&c.tx);
        let done = finish_claim(
            c.tx.clone(),
            &c.check(c.early()),
            &[9u8; 32],
            &ps,
            &bs,
            &bps,
        )
        .unwrap();
        assert_eq!(done.input[0].witness.script_witness.len(), 5);
        assert_eq!(
            done.input[1].witness.script_witness[1],
            vec![9u8; 32],
            "s in the pot's witness"
        );
        assert_eq!(extract_secret(&done, &c.t.hash), Some([9u8; 32]));
        assert_eq!(extract_secret(&done, &[0u8; 32]), None);
    }

    // Proof review PV4 S1 and S2: the secret is never placed into a claim
    // that would fail, nor after the cut-off.
    #[test]
    fn the_secret_goes_into_no_claim_that_would_fail() {
        let c = claim();
        let [ps, bs, bps] = c.sigs(&c.tx);
        let s = [9u8; 32];
        // Each case must be refused for its own reason, not another one.
        let refused = |tx: Transaction,
                       chk: &ClaimCheck<'_>,
                       sigs: [&[u8]; 3],
                       secret: &[u8; 32],
                       want: &str| {
            let err = finish_claim(tx, chk, secret, sigs[0], sigs[1], sigs[2])
                .expect_err(want)
                .to_string();
            assert!(err.contains(want), "want {want:?}, got {err:?}");
        };
        let good = [ps.as_slice(), bs.as_slice(), bps.as_slice()];
        // The signatures the old kit accepted: arbitrary bytes.
        refused(
            c.tx.clone(),
            &c.check(c.early()),
            [&[1], &[2], &[3]],
            &s,
            "not a 64-byte signature",
        );
        // Each signature swapped for a valid one by the wrong key or over the wrong input.
        refused(
            c.tx.clone(),
            &c.check(c.early()),
            [&bs, &bs, &bps],
            &s,
            "the policy signature does not verify",
        );
        refused(
            c.tx.clone(),
            &c.check(c.early()),
            [&ps, &ps, &bps],
            &s,
            "the buyer's signature on the HTLC does not verify",
        );
        refused(
            c.tx.clone(),
            &c.check(c.early()),
            [&ps, &bs, &bs],
            &s,
            "the buyer's signature on the pot does not verify",
        );
        // Signatures over another transaction (a different fee).
        let mut other = c.tx.clone();
        other.output[1].value = confidential::Value::Explicit(14_000);
        other.output[2].value = confidential::Value::Explicit(6_000);
        let [ops, obs, obps] = c.sigs(&other);
        refused(
            c.tx.clone(),
            &c.check(c.early()),
            [&ops, &obs, &obps],
            &s,
            "the policy signature does not verify",
        );
        // PV5 S17: a well-formed range and surjection proof, and a nonce,
        // copied from a confidential output onto an explicit output of the
        // claim, signed for real: the node refuses such a claim.
        let conf = {
            let k = crate::elements::secp256k1_zkp::SecretKey::from_slice(&[3u8; 32]).unwrap();
            let pk = crate::elements::bitcoin::PublicKey::new(k.public_key(&crate::util::EC));
            let addr = crate::elements::Address::p2wpkh(
                &pk,
                Some(k.public_key(&crate::util::EC)),
                &crate::elements::AddressParams::ELEMENTS,
            );
            let spent = [crate::elements::TxOutSecrets::new(
                c.p.fee_asset,
                crate::elements::confidential::AssetBlindingFactor::zero(),
                20_000,
                crate::elements::confidential::ValueBlindingFactor::zero(),
            )];
            TxOut::new_not_last_confidential(
                &mut rand::thread_rng(),
                &crate::util::EC,
                15_000,
                addr,
                c.p.fee_asset,
                &spent,
            )
            .unwrap()
            .0
        };
        for (what, mutate) in [
            (
                "a range proof",
                Box::new(|o: &mut TxOut| o.witness.rangeproof = conf.witness.rangeproof.clone())
                    as Box<dyn Fn(&mut TxOut)>,
            ),
            (
                "a surjection proof",
                Box::new(|o: &mut TxOut| {
                    o.witness.surjection_proof = conf.witness.surjection_proof.clone()
                }),
            ),
            ("a nonce", Box::new(|o: &mut TxOut| o.nonce = conf.nonce)),
        ] {
            let mut tx = c.tx.clone();
            mutate(&mut tx.output[1]);
            let [ps2, bs2, bps2] = c.sigs(&tx);
            let err = finish_claim(tx, &c.check(c.early()), &s, &ps2, &bs2, &bps2)
                .expect_err(what)
                .to_string();
            assert!(err.contains("carries a proof or a nonce"), "{what}: {err}");
        }
        // A wrong secret.
        refused(
            c.tx.clone(),
            &c.check(c.early()),
            good,
            &[8u8; 32],
            "does not hash to the HTLC's H",
        );
        // The cut-off: one second before passes, at it is refused.
        assert!(finish_claim(
            c.tx.clone(),
            &c.check(c.t.t_seq - CLAIM_CUTOFF_SECS - 1),
            &s,
            &ps,
            &bs,
            &bps
        )
        .is_ok());
        refused(
            c.tx.clone(),
            &c.check(c.t.t_seq - CLAIM_CUTOFF_SECS),
            good,
            &s,
            "cut-off has passed",
        );
        refused(
            c.tx.clone(),
            &c.check(c.t.t_seq + 1),
            good,
            &s,
            "cut-off has passed",
        );
        // Spent coins that are not the HTLC and pot the terms build.
        let mut c2 = claim();
        c2.spent[0].script_pubkey = Script::from(vec![0x51, 0x20, 1]);
        refused(
            c2.tx.clone(),
            &c2.check(c2.early()),
            good,
            &s,
            "input 0 is not the HTLC",
        );
        let mut c2 = claim();
        c2.spent[0].value = confidential::Value::Explicit(299);
        refused(
            c2.tx.clone(),
            &c2.check(c2.early()),
            good,
            &s,
            "input 0 is not the HTLC",
        );
        let mut c2 = claim();
        c2.spent[1].script_pubkey = Script::from(vec![0x51, 0x20, 1]);
        refused(
            c2.tx.clone(),
            &c2.check(c2.early()),
            good,
            &s,
            "input 1 is not the pot",
        );
        // A destination other than the buyer's enclave, or the asset elsewhere.
        let c3 = claim();
        let other_enclave = Script::from(vec![0x51, 0x20, 8, 8]);
        let chk = ClaimCheck {
            buyer_enclave: &other_enclave,
            ..c3.check(c3.early())
        };
        refused(c3.tx.clone(), &chk, good, &s, "output 0 must pay");
        let mut tx = c3.tx.clone();
        tx.output.push(explicit_out(c3.t.asset, 1, Script::new()));
        refused(
            tx,
            &c3.check(c3.early()),
            good,
            &s,
            "somewhere other than output 0",
        );
        // A pot of other terms, and a third input.
        let mut c4 = claim();
        c4.p.hash = [0u8; 32];
        refused(
            c4.tx.clone(),
            &c4.check(c4.early()),
            good,
            &s,
            "the pot's terms are not the HTLC's",
        );
        let mut tx = c.tx.clone();
        tx.input.push(tx.input[0].clone());
        refused(
            tx,
            &c.check(c.early()),
            good,
            &s,
            "the HTLC and its pot as inputs",
        );
        // PV5 S16: a claim that is not final now, each with valid signatures
        // over itself, so only the finality rule can refuse it.
        let mut tx = c.tx.clone();
        tx.lock_time = LockTime::from_consensus(c.t.t_seq);
        let [lps, lbs, lbps] = c.sigs(&tx);
        refused(
            tx,
            &c.check(c.early()),
            [&lps, &lbs, &lbps],
            &s,
            "carries a lock time",
        );
        let mut tx = c.tx.clone();
        tx.input[1].sequence = Sequence::ENABLE_LOCKTIME_NO_RBF;
        let [qps, qbs, qbps] = c.sigs(&tx);
        refused(
            tx,
            &c.check(c.early()),
            [&qps, &qbs, &qbps],
            &s,
            "must be final",
        );
    }

    #[test]
    fn swap_htlc_and_pot_refund_forbid_input_issuance_and_keep_legacy_claim() {
        let guard = [
            OP_PUSHCURRENTINPUTINDEX.into_u8(),
            OP_INSPECTINPUTISSUANCE.into_u8(),
            OP_PUSHBYTES_0.into_u8(),
            OP_EQUALVERIFY.into_u8(),
        ];
        let anchor = [
            OP_PUSHCURRENTINPUTINDEX.into_u8(),
            OP_PUSHBYTES_0.into_u8(),
            OP_EQUALVERIFY.into_u8(),
        ];
        let vs: BTreeMap<String, Vector> = serde_json::from_str(VECTORS).unwrap();
        let frozen_htlc = [
            (
                "htlc_claw",
                "5120edfc96e38a3525dd3295847bc7e4532220dd4f9a7b39b369a55291ef059b1659",
                "04e9b9f46ab175cd0088cd7676d151882062c0a046dacce86ddd0343c6d3c7c79c2208ba0d9c9cf24a6d046d21d21f90f788ce518820000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f88cf51880840420f000000000087",
                "c450929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac07c6f03515d27cc7b1d13740c343648ce451ed4de790b9b677b7e1691fb44348db71940abf3c55e78963d0f4964fcbd059f15778144617f5609357b75c64cd093",
            ),
            (
                "htlc_noclaw",
                "51204729f29a7aae335f6a243b1995b9c02b7cd30eb20087ca2aa1b8f169b073763f",
                "0400943577b175cd0088cd7676d151882062c0a046dacce86ddd0343c6d3c7c79c2208ba0d9c9cf24a6d046d21d21f90f788ce518820000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f88cf518808800000000000000087",
                "c450929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0b71940abf3c55e78963d0f4964fcbd059f15778144617f5609357b75c64cd093",
            ),
        ];
        for (name, want_spk, want_refund, want_control) in frozen_htlc {
            let v = &vs[name];
            let t = SwapHtlcTerms {
                hash: h32(&v.hash),
                buyer: x(&v.buyer_x),
                policy: x(&v.policy_x),
                issuer: (!v.issuer_x.is_empty()).then(|| x(&v.issuer_x)),
                t_seq: v.t_seq,
                seller_program: h32(&v.seller_program),
                asset: asset(&v.asset),
                value: v.value,
            };
            let leg = swap_htlc_tree_legacy(&t).unwrap();
            assert_eq!(leg.script_pubkey.to_hex(), want_spk, "{name} legacy spk");
            assert_eq!(leg.leaf("refund").unwrap().0.to_hex(), want_refund);
            assert_eq!(leg.leaf("refund").unwrap().1.to_hex(), want_control);
        }
        let frozen_pot = [
            (
                "pot_v1",
                "51209247baca133266543462f63cc58b6bca5a6fa0077089386d422cd102acae50ac",
                "04e9b9f46ab175cd0088cd7676d1518820070707070707070707070707070707070707070707070707070707070707070788ce518820202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f88cf518808881300000000000087",
                "c550929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0c5066a76be1e8dc3cc083491f1eac60dd5fa415ac2991b445e9d83a105340558",
            ),
            (
                "pot_v1_b",
                "51206787a77a3d011dfc2d4b1513a37b294402ded43a53fb746fd36336156ff9dc24",
                "04e9b9f46ab175cd0088cd7676d1518820060606060606060606060606060606060606060606060606060606060606060688ce518820202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f88cf518808881300000000000087",
                "c450929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0c5066a76be1e8dc3cc083491f1eac60dd5fa415ac2991b445e9d83a105340558",
            ),
        ];
        for (name, want_spk, want_refund, want_control) in frozen_pot {
            let v = &vs[name];
            let p = FeePotTerms {
                hash: h32(&v.hash),
                buyer: x(&v.buyer_x),
                t_seq: v.t_seq,
                seller_version: v.seller_version,
                seller_program: Vec::<u8>::from_hex(&v.seller_program).unwrap(),
                fee_asset: asset(&v.fee_asset),
                value: v.value,
            };
            let leg = fee_pot_tree_legacy(&p).unwrap();
            assert_eq!(leg.script_pubkey.to_hex(), want_spk, "{name} legacy spk");
            assert_eq!(leg.leaf("refund").unwrap().0.to_hex(), want_refund);
            assert_eq!(leg.leaf("refund").unwrap().1.to_hex(), want_control);
        }

        let mut c = claim();
        let h_cur = swap_htlc_tree(&c.t).unwrap();
        let h_leg = swap_htlc_tree_legacy(&c.t).unwrap();
        let p_cur = fee_pot_tree(&c.p).unwrap();
        let p_leg = fee_pot_tree_legacy(&c.p).unwrap();

        for (cur, leg) in [(&h_cur, &h_leg), (&p_cur, &p_leg)] {
            let cur_refund = cur.leaf("refund").unwrap().0.as_bytes();
            let leg_refund = leg.leaf("refund").unwrap().0.as_bytes();
            let split = leg_refund
                .windows(anchor.len())
                .position(|w| w == anchor)
                .unwrap()
                + anchor.len();
            let mut want_cur = Vec::with_capacity(leg_refund.len() + guard.len());
            want_cur.extend_from_slice(&leg_refund[..split]);
            want_cur.extend_from_slice(&guard);
            want_cur.extend_from_slice(&leg_refund[split..]);
            assert_eq!(cur_refund, want_cur.as_slice());
            assert_ne!(cur.script_pubkey, leg.script_pubkey);
            assert_eq!(cur.leaf("claim").unwrap().0, leg.leaf("claim").unwrap().0);
        }

        // Pre-upgrade and mixed-generation HTLC/pot pairs still complete finish_claim cleanly.
        let secp = Secp256k1::new();
        let sign = |sk: &[u8; 32], d: &[u8; 32]| {
            let kp = elements::secp256k1_zkp::Keypair::from_seckey_slice(&secp, sk).unwrap();
            let msg = Message::from_digest_slice(d).unwrap();
            secp.sign_schnorr_no_aux_rand(&msg, &kp).as_ref().to_vec()
        };
        for (htlc_tree, pot_tree) in [(&h_leg, &p_leg), (&h_leg, &p_cur), (&h_cur, &p_leg)] {
            c.spent[0].script_pubkey = htlc_tree.script_pubkey.clone();
            c.spent[1].script_pubkey = pot_tree.script_pubkey.clone();
            let (hc, hcb) = htlc_tree.leaf("claim").unwrap();
            let (pc, pcb) = pot_tree.leaf("claim").unwrap();
            let sh0 =
                crate::openamp::enclave_sighash(&c.tx, 0, &c.spent, hc, hcb, c.genesis).unwrap();
            let sh1 =
                crate::openamp::enclave_sighash(&c.tx, 1, &c.spent, pc, pcb, c.genesis).unwrap();
            let ps = sign(&[2u8; 32], &sh0);
            let bs = sign(&[4u8; 32], &sh0);
            let bps = sign(&[4u8; 32], &sh1);
            let finished = finish_claim(
                c.tx.clone(),
                &c.check(c.early()),
                &[9u8; 32],
                &ps,
                &bs,
                &bps,
            )
            .unwrap();
            assert_eq!(finished.input[0].witness.script_witness[4], hcb);
            assert_eq!(finished.input[1].witness.script_witness[3], pcb);
        }
    }
}
