//! Confidential book for SeqDEX: fee credit burn proofs, same-chain blinded
//! swaps and the policy of confidential and passive Bitcoin payment locks.
//!
//! All 32-byte identifiers use wire order. Points are compressed SEC1, as in the
//! proof transcript, and are converted from the Elements encodings by
//! [`Commitment::from_elements`]. Scalars are big-endian. The caller
//! authenticates offers, chain constants, previous outputs and chain finality.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use elements::{
    confidential::{Asset, Nonce, Value},
    secp256k1_zkp::{Generator, PedersenCommitment, Tag, Tweak},
    taproot::{LeafVersion, TaprootBuilder, TaprootSpendInfo},
    AssetId, OutPoint, Script, TxOut,
};
use rand::thread_rng;

use crate::bitcoin;
use crate::hashes::{hmac::HmacEngine, sha256, Hash, HashEngine, Hmac};
use crate::perp::NUMS;
use crate::secp256k1::{schnorr::Signature, Message, PublicKey, Scalar, SecretKey, XOnlyPublicKey};
use crate::util::EC;

/// Errors returned by the confidential book builders and verifiers.
#[derive(Debug, Clone, Copy, thiserror::Error, PartialEq, Eq)]
pub enum ConfbookError {
    /// A point is not on the curve, or a generator differs from its asset.
    #[error("invalid compressed point or asset generator")]
    Point,
    /// A scalar is not below the group order.
    #[error("scalar outside secp256k1 order")]
    Scalar,
    /// Wrong length, a misplaced identity or a failed Schnorr equation.
    #[error("invalid burn proof")]
    Proof,
    /// A disclosed opening does not reproduce its commitments.
    #[error("commitments do not match opening")]
    Opening,
    /// The output plan differs from the agreed trade.
    #[error("fee notional or receipt differs from quote")]
    Quote,
    /// An input is missing, repeated, substituted or not allowed.
    #[error("invalid or undisclosed swap input")]
    Inputs,
    /// Amounts or commitments do not balance.
    #[error("asset balance mismatch or overflow")]
    Balance,
    /// An output differs from the plan or has the wrong shape.
    #[error("unexpected swap outputs")]
    Outputs,
    /// A maker blinding factor is zero or used twice.
    #[error("zero or repeated blinder")]
    Blinder,
    /// The accepted transaction is not an unsigned PSETv2.
    #[error("expected unsigned PSETv2")]
    Unsigned,
    /// Supervised assets cannot be traded confidentially.
    #[error("supervised asset in confidential market")]
    Supervised,
    /// The lock terms are outside the confidential policy.
    #[error("invalid confidential lock terms")]
    Terms,
    /// A ladder is empty or holds an entry of another leaf.
    #[error("missing or misplaced ladder entry")]
    Ladder,
    /// A ladder entry lacks a valid default-type leaf signature.
    #[error("expected valid default leaf signature")]
    Signature,
    /// The receipt is not the locked amount under a fresh generator.
    #[error("expected fresh confidential asset generator")]
    Reblind,
    /// The prepaid credit is missing, short or sent elsewhere.
    #[error("invalid credit escrow settlement")]
    Credit,
    /// The zero-value carrier of the blinding remainder is malformed.
    #[error("invalid blinding carrier")]
    Carrier,
    /// The explicit fee input, output or change is malformed.
    #[error("invalid explicit fee funding or change")]
    Fee,
    /// A later ladder entry does not pay more.
    #[error("fee and feerate must increase")]
    FeeOrder,
    /// The leaf program is not the pinned template.
    #[error("unexpected program commitment root")]
    Cmr,
    /// The data leaf is not the canonical encoding.
    #[error("invalid covenant data leaf")]
    TapData,
    /// The coin's script does not commit to the program and its data.
    #[error("script does not commit to the covenant terms")]
    Script,
    /// A covenant coin does not hold what its terms state.
    #[error("covenant coin differs from its terms")]
    Holding,
    /// A term differs from the local chain constants.
    #[error("covenant terms differ from the local policy on {0}")]
    Policy(&'static str),
    /// A bound of the covenant is violated or inverted.
    #[error("invalid {0}")]
    Bounds(&'static str),
    /// The price is not the exact ceiling.
    #[error("price is not the exact ceiling")]
    Price,
    /// The fill leaves more than the terminal slack and less than a lot.
    #[error("fill leaves an unfillable remainder")]
    Slack,
    /// Too little time is left to pay before the cancellation deadline.
    #[error("payment window has expired")]
    Expired,
}

type Result<T> = std::result::Result<T, ConfbookError>;
use ConfbookError as E;

// Group arithmetic with an explicit identity. secp256k1 reports a zero scalar
// or the point at infinity as its only failure for these valid operands.
type Group = Option<PublicKey>;
type Field = Option<SecretKey>;

fn add(a: Group, b: Group) -> Group {
    match (a, b) {
        (Some(a), Some(b)) => a.combine(&b).ok(),
        (p, None) | (None, p) => p,
    }
}

fn subtract(a: Group, b: Group) -> Group {
    add(a, b.map(|p| p.negate(&EC)))
}

fn multiply(p: Group, k: Field) -> Group {
    p?.mul_tweak(&EC, &k?.into()).ok()
}

fn base(k: Field) -> Group {
    k.map(|k| PublicKey::from_secret_key(&EC, &k))
}

fn sum(a: Field, b: Field) -> Field {
    match (a, b) {
        (Some(a), Some(b)) => a.add_tweak(&b.into()).ok(),
        (k, None) | (None, k) => k,
    }
}

fn product(a: Field, b: Field) -> Field {
    a?.mul_tweak(&Scalar::from(b?)).ok()
}

fn scalar(bytes: &[u8; 32]) -> Result<Field> {
    if *bytes == [0; 32] {
        return Ok(None);
    }
    SecretKey::from_slice(bytes)
        .map(Some)
        .map_err(|_| E::Scalar)
}

fn scalar_bytes(k: Field) -> [u8; 32] {
    k.map_or([0; 32], |k| k.secret_bytes())
}

// Anything that fits in 128 bits is below the group order.
fn small(v: u128) -> Field {
    let mut bytes = [0; 32];
    bytes[16..].copy_from_slice(&v.to_be_bytes());
    SecretKey::from_slice(&bytes).ok()
}

/// Reduce a digest modulo the group order, as high * 2^128 + low.
fn reduce(digest: [u8; 32]) -> Field {
    let half = |at: usize| {
        let mut bytes = [0; 16];
        bytes.copy_from_slice(&digest[at..at + 16]);
        small(u128::from_be_bytes(bytes))
    };
    let shift = product(small(1 << 64), small(1 << 64));
    sum(product(half(0), shift), half(16))
}

fn sha(parts: &[&[u8]]) -> [u8; 32] {
    let mut engine = sha256::Hash::engine();
    for part in parts {
        engine.input(part);
    }
    sha256::Hash::from_engine(engine).to_byte_array()
}

fn tagged(tag: &str, parts: &[&[u8]]) -> [u8; 32] {
    let tag = sha(&[tag.as_bytes()]);
    sha(&[&[&tag[..], &tag], parts].concat())
}

// Commitments

/// Compressed SEC1 point.
pub type Point = [u8; 33];

const IDENTITY: Point = [0; 33];

fn parse(p: &Point) -> Result<Group> {
    PublicKey::from_slice(p).map(Some).map_err(|_| E::Point)
}

fn compress(p: Group) -> Point {
    p.map_or(IDENTITY, |p| p.serialize())
}

/// The first byte of an Elements generator tells whether y is a square, and not
/// whether it is odd. Of P and -P, only the right one gives the x coordinate
/// that the library finds for generator + k*G.
fn sec1(generator: Generator) -> Result<Point> {
    let mut point = generator.serialize();
    point[0] = 2;
    let p = parse(&point)?;
    // k = 2 avoids the identity when the generator is -G.
    let k = if point[1..] == compress(base(small(1)))[1..] {
        2
    } else {
        1
    };
    let tweak = Tweak::from_inner(scalar_bytes(small(k))).map_err(|_| E::Scalar)?;
    let shifted = PedersenCommitment::new(&EC, 1, tweak, generator).serialize();
    if compress(add(p, base(small(k))))[1..] != shifted[1..] {
        point[0] = 3;
    }
    Ok(point)
}

/// Generator H_0 of an asset with no blinding, in compressed SEC1 form.
pub fn asset_generator(asset: [u8; 32]) -> Result<Point> {
    sec1(Generator::new_unblinded(&EC, Tag::from(asset)))
}

/// Blinded asset generator and value commitment of one output.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Commitment {
    /// H = H_0 + s*G.
    pub asset: Point,
    /// C = v*H + r*G.
    pub value: Point,
}

impl Commitment {
    /// Convert both points from their Elements encodings.
    pub fn from_elements(asset: &Generator, value: &PedersenCommitment) -> Result<Self> {
        // Prefixes 8 and 9 mean for a commitment what 10 and 11 do for a generator.
        let mut bytes = value.serialize();
        bytes[0] += 2;
        let value = Generator::from_slice(&bytes).map_err(|_| E::Point)?;
        Ok(Self {
            asset: sec1(*asset)?,
            value: sec1(value)?,
        })
    }

    fn check(&self) -> Result<()> {
        parse(&self.asset)?;
        parse(&self.value)?;
        Ok(())
    }

    /// Residual points s*G and r*G for a claimed asset and value.
    fn residuals(&self, generator: &Point, value: u64) -> Result<[Group; 2]> {
        let asset = parse(&self.asset)?;
        let commitment = parse(&self.value)?;
        Ok([
            subtract(asset, parse(generator)?),
            subtract(commitment, multiply(asset, small(value.into()))),
        ])
    }
}

/// Unblinded amount and the wallet's policy for its asset.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Amount {
    /// Asset ID.
    pub asset: [u8; 32],
    /// Value in atoms.
    pub value: u64,
    /// Whether the issuer supervises transfers of the asset.
    pub supervised: bool,
}

/// Blinding factors. Never send the opening of a maker receipt or a burn.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Opening {
    /// Asset blinding factor.
    pub s: [u8; 32],
    /// Value blinding factor.
    pub r: [u8; 32],
}

impl fmt::Debug for Opening {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Opening(..)")
    }
}

impl Opening {
    /// v*s + r modulo the group order.
    fn contribution(&self, value: u64) -> Result<Field> {
        Ok(sum(
            product(scalar(&self.s)?, small(value.into())),
            scalar(&self.r)?,
        ))
    }
}

/// A disclosed amount, with its commitments when the coin is confidential.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Coin {
    /// Disclosed asset and value.
    pub amount: Amount,
    /// Commitments, or none when asset and value are explicit.
    pub commitment: Option<Commitment>,
}

impl Coin {
    /// Blind an amount with the given opening.
    pub fn commit(amount: Amount, opening: &Opening) -> Result<Self> {
        let (s, r) = (scalar(&opening.s)?, scalar(&opening.r)?);
        let h = add(parse(&asset_generator(amount.asset)?)?, base(s));
        let c = add(multiply(h, small(amount.value.into())), base(r));
        if h.is_none() || c.is_none() {
            return Err(E::Point);
        }
        Ok(Self {
            amount,
            commitment: Some(Commitment {
                asset: compress(h),
                value: compress(c),
            }),
        })
    }

    /// Read the asset and value fields of a transaction output. Explicit fields
    /// must equal the disclosed amount. Half-blinded outputs are refused.
    pub fn from_tx_out(amount: Amount, out: &TxOut) -> Result<Self> {
        let commitment = match (out.asset, out.value) {
            (Asset::Explicit(asset), Value::Explicit(value)) => {
                if asset.into_inner().to_byte_array() != amount.asset || value != amount.value {
                    return Err(E::Opening);
                }
                None
            }
            (Asset::Confidential(asset), Value::Confidential(value)) => {
                Some(Commitment::from_elements(&asset, &value)?)
            }
            _ => return Err(E::Point),
        };
        Ok(Self { amount, commitment })
    }

    fn explicit(asset: [u8; 32], value: u64) -> Self {
        Self {
            amount: Amount {
                asset,
                value,
                supervised: false,
            },
            commitment: None,
        }
    }

    fn verify(&self, opening: &Opening) -> Result<()> {
        if Self::commit(self.amount, opening) == Ok(*self) {
            Ok(())
        } else {
            Err(E::Opening)
        }
    }

    /// Asset generator, which is H_0 when the coin is explicit.
    fn generator(&self) -> Result<Point> {
        match &self.commitment {
            Some(c) => Ok(c.asset),
            None => asset_generator(self.amount.asset),
        }
    }

    /// Value commitment, or v*H_0 when the coin is explicit.
    fn value_point(&self) -> Result<Group> {
        match &self.commitment {
            Some(c) => {
                c.check()?;
                parse(&c.value)
            }
            None => Ok(multiply(
                parse(&asset_generator(self.amount.asset)?)?,
                small(self.amount.value.into()),
            )),
        }
    }
}

// Burn proofs

/// Length of a serialized burn proof.
pub const BURN_PROOF_SIZE: usize = 130;

/// One proof of knowledge of a discrete logarithm. All bytes are zero exactly
/// when the target is the identity.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SchnorrProof {
    /// Nonce commitment.
    pub r: Point,
    /// Response.
    pub z: [u8; 32],
}

impl SchnorrProof {
    const ZERO: Self = Self {
        r: IDENTITY,
        z: [0; 32],
    };

    /// Wire rules that do not depend on the statement.
    fn decode(&self) -> Result<(Group, Field)> {
        if *self == Self::ZERO {
            return Ok((None, None));
        }
        let z = scalar(&self.z)?;
        Ok((parse(&self.r)?, z))
    }
}

/// Pi_asset and Pi_val. The first shows that the burned asset is the fee credit,
/// and the second that the burned value is V.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BurnProof {
    /// Knowledge of s in H - H_0 = s*G.
    pub asset: SchnorrProof,
    /// Knowledge of r in C - V*H = r*G.
    pub value: SchnorrProof,
}

impl BurnProof {
    /// Canonical encoding, R || z for the asset and then for the value.
    pub fn to_bytes(&self) -> Result<[u8; BURN_PROOF_SIZE]> {
        let mut out = [0; BURN_PROOF_SIZE];
        for (chunk, part) in out.chunks_exact_mut(65).zip([self.asset, self.value]) {
            part.decode()?;
            chunk[..33].copy_from_slice(&part.r);
            chunk[33..].copy_from_slice(&part.z);
        }
        Ok(out)
    }

    /// Parse exactly 130 bytes. [`BurnStatement::verify`] also checks that each
    /// identity encoding is the one its statement requires.
    pub fn from_slice(data: &[u8]) -> Result<Self> {
        if data.len() != BURN_PROOF_SIZE {
            return Err(E::Proof);
        }
        let mut parts = [SchnorrProof::ZERO; 2];
        for (part, chunk) in parts.iter_mut().zip(data.chunks_exact(65)) {
            part.r.copy_from_slice(&chunk[..33]);
            part.z.copy_from_slice(&chunk[33..]);
            part.decode()?;
        }
        let [asset, value] = parts;
        Ok(Self { asset, value })
    }
}

/// Public statement of a fee credit burn.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BurnStatement {
    /// Genesis block hash of the chain.
    pub genesis: [u8; 32],
    /// Index of the burn output.
    pub burn_vout: u32,
    /// Burned value, equal to the quote notional of the trade.
    pub v: u64,
    /// Fee credit asset from the chain configuration.
    pub fee_credit: [u8; 32],
    /// Unblinded generator, which must be that of `fee_credit`.
    pub h0: Point,
    /// Commitments of the burn output.
    pub burn: Commitment,
}

const BURN_TAGS: [&str; 2] = ["SeqDEX/ecdh-fc-asset", "SeqDEX/ecdh-fc-val"];

impl BurnStatement {
    /// State that `out` burns `v` of the fee credit. The output must be
    /// confidential, with a null nonce and a script of OP_RETURN alone.
    pub fn from_tx_out(
        genesis: [u8; 32],
        burn_vout: u32,
        v: u64,
        fee_credit: [u8; 32],
        out: &TxOut,
    ) -> Result<Self> {
        if !is_data_free_burn(&out.script_pubkey, &out.nonce) {
            return Err(E::Outputs);
        }
        let amount = Amount {
            asset: fee_credit,
            value: v,
            supervised: false,
        };
        Self::new(
            genesis,
            burn_vout,
            Coin::from_tx_out(amount, out)?.commitment,
            amount,
        )
    }

    fn new(
        genesis: [u8; 32],
        burn_vout: u32,
        burn: Option<Commitment>,
        amount: Amount,
    ) -> Result<Self> {
        Ok(Self {
            genesis,
            burn_vout,
            v: amount.value,
            fee_credit: amount.asset,
            h0: asset_generator(amount.asset)?,
            burn: burn.ok_or(E::Point)?,
        })
    }

    fn targets(&self) -> Result<[Group; 2]> {
        if self.h0 != asset_generator(self.fee_credit)? {
            return Err(E::Point);
        }
        self.burn.residuals(&self.h0, self.v)
    }

    fn challenge(&self, role: usize, target: &Point, r: &Point) -> Field {
        let vout = self.burn_vout.to_be_bytes();
        let value = self.v.to_be_bytes();
        reduce(tagged(
            BURN_TAGS[role],
            &[
                &self.genesis,
                &vout,
                // Only the value proof commits to V directly.
                &value[..role * 8],
                &self.burn.asset,
                &self.burn.value,
                target,
                r,
            ],
        ))
    }

    /// Check both Schnorr equations.
    pub fn verify(&self, proof: &BurnProof) -> Result<()> {
        let targets = self.targets()?;
        for (role, (target, part)) in targets
            .into_iter()
            .zip([proof.asset, proof.value])
            .enumerate()
        {
            if target.is_none() != (part == SchnorrProof::ZERO) {
                return Err(E::Proof);
            }
            if target.is_none() {
                continue;
            }
            let (r, z) = part.decode()?;
            let e = self.challenge(role, &compress(target), &part.r);
            if base(z) != add(r, multiply(target, e)) {
                return Err(E::Proof);
            }
        }
        Ok(())
    }

    /// Prove the burn with independent random nonces.
    pub fn prove(&self, opening: &Opening) -> Result<BurnProof> {
        self.prove_with(opening, |_, _, _| Ok(SecretKey::new(&mut thread_rng())))
    }

    /// Prove the burn with RFC 6979 nonces. The transcript with an all-zero R
    /// separates the two proofs, even when both witnesses are equal.
    pub fn prove_deterministic(&self, opening: &Opening) -> Result<BurnProof> {
        self.prove_with(opening, |role, secret, target| {
            let message = scalar_bytes(self.challenge(role, target, &IDENTITY));
            Ok(rfc6979(
                &secret.secret_bytes(),
                &message,
                &sha(&[b"SeqDEX/ecdh-fc-nonce"]),
            ))
        })
    }

    fn prove_with(
        &self,
        opening: &Opening,
        mut nonce: impl FnMut(usize, &SecretKey, &Point) -> Result<SecretKey>,
    ) -> Result<BurnProof> {
        let targets = self.targets()?;
        let mut parts = [SchnorrProof::ZERO; 2];
        for (role, (target, witness)) in targets.into_iter().zip([opening.s, opening.r]).enumerate()
        {
            let x = scalar(&witness)?;
            if base(x) != target {
                return Err(E::Opening);
            }
            let Some(secret) = x else { continue };
            let target = compress(target);
            let k = Some(nonce(role, &secret, &target)?);
            let r = compress(base(k));
            let e = self.challenge(role, &target, &r);
            parts[role] = SchnorrProof {
                r,
                z: scalar_bytes(sum(k, product(e, x))),
            };
        }
        let [asset, value] = parts;
        Ok(BurnProof { asset, value })
    }
}

/// RFC 6979 nonce over HMAC-SHA256, with `extra` appended to the seed.
fn rfc6979(secret: &[u8; 32], message: &[u8; 32], extra: &[u8; 32]) -> SecretKey {
    let mac = |key: &[u8; 32], parts: &[&[u8]]| {
        let mut engine = HmacEngine::<sha256::Hash>::new(key);
        for part in parts {
            engine.input(part);
        }
        Hmac::from_engine(engine).to_byte_array()
    };
    let (mut k, mut v) = ([0; 32], [1; 32]);
    for round in [0, 1] {
        k = mac(&k, &[&v, &[round], secret, message, extra]);
        v = mac(&k, &[&v]);
    }
    loop {
        v = mac(&k, &[&v]);
        if let Ok(nonce) = SecretKey::from_slice(&v) {
            return nonce;
        }
        k = mac(&k, &[&v, &[0]]);
        v = mac(&k, &[&v]);
    }
}

// Same-chain swaps

const OP_RETURN: u8 = 0x6a;

fn burn_script(script: &Script) -> bool {
    script.as_bytes() == [OP_RETURN]
}

fn spendable(script: &Script) -> bool {
    !matches!(script.as_bytes(), [] | [OP_RETURN, ..])
}

/// Whether an output is OP_RETURN alone with a null nonce.
pub fn is_data_free_burn(script: &Script, nonce: &Nonce) -> bool {
    burn_script(script) && nonce.is_null()
}

/// A coin and the output it is in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Input {
    /// Previous output.
    pub previous: OutPoint,
    /// Wallet-resolved contents.
    pub coin: Coin,
}

/// A decoded transaction output and its disclosed amount.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Output {
    /// Contents.
    pub coin: Coin,
    /// Output script, empty for a fee.
    pub script: Script,
    /// Nonce field.
    pub nonce: Nonce,
}

impl Output {
    /// Read a transaction output that is said to hold `amount`.
    pub fn from_tx_out(amount: Amount, out: &TxOut) -> Result<Self> {
        Ok(Self {
            coin: Coin::from_tx_out(amount, out)?,
            script: out.script_pubkey.clone(),
            nonce: out.nonce,
        })
    }
}

/// An agreed output before blinding. An empty script is an explicit network fee.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Payment {
    /// Asset and value.
    pub amount: Amount,
    /// Output script.
    pub script: Script,
    /// Whether the taker must be able to unblind it.
    pub taker: bool,
}

/// Agreed trade from the authenticated offer and the chain configuration.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Quote {
    /// Genesis block hash of the chain.
    pub genesis: [u8; 32],
    /// Fee credit burned by the maker.
    pub fee_credit: [u8; 32],
    /// Asset that measures the notional, on either side of the trade.
    pub quote_asset: [u8; 32],
    /// What the maker receives.
    pub maker: Payment,
    /// What the taker receives.
    pub taker: Payment,
}

/// A wallet-resolved input. Confidential taker inputs need an opening. The taker
/// leaves out those of the maker, which only [`blind_last`] needs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SwapInput {
    /// Previous output and contents.
    pub input: Input,
    /// Whether the taker signs it.
    pub taker: bool,
    /// Blinding factors.
    pub opening: Option<Opening>,
}

/// The negotiated transaction before blinding.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SwapRequest {
    /// All inputs in order.
    pub inputs: Vec<SwapInput>,
    /// All outputs in order.
    pub outputs: Vec<Payment>,
    /// Index of the maker receipt.
    pub maker_receive: u32,
    /// Index of the taker receipt.
    pub taker_receive: u32,
    /// Index of the fee credit burn.
    pub burn_vout: u32,
    /// Notional, and the value of the burn.
    pub v: u64,
}

/// The maker's blinded transaction, decoded from the PSET the taker will sign.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SwapAccept {
    /// PSET version.
    pub version: u32,
    /// Every input with a partial signature or a final witness.
    pub signed_inputs: Vec<u32>,
    /// Previous outputs in order.
    pub inputs: Vec<OutPoint>,
    /// Outputs in order.
    pub outputs: Vec<Output>,
    /// Burn proof.
    pub proof: Vec<u8>,
}

impl SwapRequest {
    fn role(&self, index: u32) -> Result<&Payment> {
        self.outputs.get(index as usize).ok_or(E::Outputs)
    }

    fn check_quote(&self, q: &Quote) -> Result<()> {
        let maker = self.role(self.maker_receive)?;
        let taker = self.role(self.taker_receive)?;
        let burn = self.role(self.burn_vout)?;
        let matches = |p: &Payment, want: &Payment| {
            p.amount == want.amount && p.script == want.script && spendable(&p.script)
        };
        let notional = |p: &Payment| p.amount.asset == q.quote_asset && p.amount.value == self.v;
        if maker.taker
            || !taker.taker
            || burn.taker
            || !matches(maker, &q.maker)
            || !matches(taker, &q.taker)
            || maker.amount.asset == taker.amount.asset
            || maker.amount.asset == q.fee_credit
            || taker.amount.asset == q.fee_credit
            || self.v == 0
            || burn.amount.asset != q.fee_credit
            || burn.amount.value != self.v
            || !burn_script(&burn.script)
            || !(notional(maker) || notional(taker))
        {
            return Err(E::Quote);
        }
        Ok(())
    }

    /// Check the plan against the quote, the disclosed inputs and the balance of
    /// each asset. Returns the sum of the input value commitments.
    fn check(&self, q: &Quote) -> Result<Group> {
        self.check_quote(q)?;
        let mut balances = BTreeMap::<[u8; 32], u64>::new();
        let mut seen = BTreeSet::new();
        let mut total = None;
        for input in &self.inputs {
            let coin = &input.input.coin;
            let amount = &coin.amount;
            let credit = amount.asset == q.fee_credit;
            if amount.supervised {
                return Err(E::Supervised);
            }
            if !seen.insert(input.input.previous) || amount.value == 0 || input.taker && credit {
                return Err(E::Inputs);
            }
            match &input.opening {
                Some(opening) => coin.verify(opening)?,
                None if input.taker && coin.commitment.is_some()
                    || credit && coin.commitment.is_none() =>
                {
                    return Err(E::Opening)
                }
                None => {}
            }
            total = add(total, coin.value_point()?);
            let balance = balances.entry(amount.asset).or_default();
            *balance = balance.checked_add(amount.value).ok_or(E::Balance)?;
        }
        if !self.inputs.iter().any(|i| i.taker) {
            return Err(E::Inputs);
        }
        for (i, p) in self.outputs.iter().enumerate() {
            let credit = p.amount.asset == q.fee_credit;
            if p.amount.supervised {
                return Err(E::Supervised);
            }
            let invalid = if p.script.is_empty() {
                p.taker || credit || p.amount.value == 0
            } else if spendable(&p.script) {
                p.amount.value == 0 || p.taker && credit
            } else {
                // Besides the fee credit, OP_RETURN only carries blinding.
                !burn_script(&p.script) || i != self.burn_vout as usize && p.amount.value != 0
            };
            if invalid {
                return Err(E::Outputs);
            }
            // Even an empty output needs an input of its asset for a surjection proof.
            let balance = balances.get_mut(&p.amount.asset).ok_or(E::Balance)?;
            *balance = balance.checked_sub(p.amount.value).ok_or(E::Balance)?;
        }
        if balances.values().any(|v| *v != 0) {
            return Err(E::Balance);
        }
        Ok(total)
    }
}

/// Choose the blinding factors of every output, as the maker and last blinder.
///
/// The taker receipt absorbs the residual value blinder, so the maker receipt
/// and the burn are sampled independently. Network fees stay explicit and have
/// zero factors. Send commitments and proofs to the taker, and only the openings
/// of outputs marked as the taker's.
pub fn blind_last(q: &Quote, request: &SwapRequest) -> Result<Vec<Opening>> {
    blind_with(q, request, || SecretKey::new(&mut thread_rng()))
}

fn blind_with(
    q: &Quote,
    request: &SwapRequest,
    mut sample: impl FnMut() -> SecretKey,
) -> Result<Vec<Opening>> {
    request.check(q)?;
    let mut balance = None;
    for input in &request.inputs {
        match &input.opening {
            Some(o) => balance = sum(balance, o.contribution(input.input.coin.amount.value)?),
            None if input.input.coin.commitment.is_some() => return Err(E::Opening),
            None => {}
        }
    }
    let mut openings = Vec::with_capacity(request.outputs.len());
    for (i, plan) in request.outputs.iter().enumerate() {
        let mut opening = Opening {
            s: [0; 32],
            r: [0; 32],
        };
        if !plan.script.is_empty() {
            opening.s = sample().secret_bytes();
            if i != request.taker_receive as usize {
                opening.r = sample().secret_bytes();
            }
            let used = opening.contribution(plan.amount.value)?;
            balance = sum(balance, used.map(|k| k.negate()));
        }
        openings.push(opening);
    }
    openings[request.taker_receive as usize].r = scalar_bytes(balance);
    Ok(openings)
}

/// Refuse zero and repeated blinders of the maker's two outputs by their public
/// residual points, without asking for an opening.
fn independent(coins: [&Coin; 2]) -> Result<()> {
    let mut seen = BTreeSet::from([IDENTITY]);
    for coin in coins {
        let commitment = coin.commitment.ok_or(E::Point)?;
        let generator = asset_generator(coin.amount.asset)?;
        for point in commitment.residuals(&generator, coin.amount.value)? {
            if !seen.insert(compress(point)) {
                return Err(E::Blinder);
            }
        }
    }
    Ok(())
}

/// Verify a blinded swap as the taker, before signing it.
///
/// `openings` are the wallet's own unblindings by output index, and must cover
/// every output marked as the taker's. Returns the input indices to sign, which
/// are exactly the taker's.
///
/// `accept` must be decoded from the very PSET that is signed afterwards, with
/// commitments read from its outputs and a signature over all of them.
pub fn verify_blind_last_swap(
    q: &Quote,
    request: &SwapRequest,
    accept: &SwapAccept,
    openings: &BTreeMap<u32, Opening>,
) -> Result<Vec<u32>> {
    let mut total = request.check(q)?;
    if accept.version != 2 || !accept.signed_inputs.is_empty() {
        return Err(E::Unsigned);
    }
    if !(request.inputs.iter().map(|i| &i.input.previous)).eq(&accept.inputs) {
        return Err(E::Inputs);
    }
    if accept.outputs.len() != request.outputs.len() {
        return Err(E::Outputs);
    }
    let proof = BurnProof::from_slice(&accept.proof)?;
    let generators = request.inputs.iter().map(|i| i.input.coin.generator());
    let generators = generators.collect::<Result<BTreeSet<_>>>()?;
    for (out, plan) in accept.outputs.iter().zip(&request.outputs) {
        if out.coin.amount != plan.amount || out.script != plan.script {
            return Err(E::Outputs);
        }
        let fee = out.script.is_empty();
        if fee != out.coin.commitment.is_none() {
            return Err(if fee { E::Outputs } else { E::Point });
        }
        let nonce = if spendable(&out.script) {
            out.nonce.is_confidential()
        } else {
            out.nonce.is_null()
        };
        if !nonce {
            return Err(E::Outputs);
        }
        total = subtract(total, out.coin.value_point()?);
    }
    let receipt = &accept.outputs[request.maker_receive as usize].coin;
    let burn = &accept.outputs[request.burn_vout as usize].coin;
    independent([receipt, burn])?;
    // A surjection proof needs a generator other than those of the inputs.
    let mut blinded = accept.outputs.iter().filter_map(|o| o.coin.commitment);
    if blinded.any(|c| generators.contains(&c.asset)) {
        return Err(E::Blinder);
    }
    if total.is_some() {
        return Err(E::Balance);
    }
    for (i, (out, plan)) in (0u32..).zip(accept.outputs.iter().zip(&request.outputs)) {
        if plan.taker {
            out.coin.verify(openings.get(&i).ok_or(E::Opening)?)?;
        }
    }
    BurnStatement::new(q.genesis, request.burn_vout, burn.commitment, burn.amount)?
        .verify(&proof)?;
    let taker = (0u32..).zip(&request.inputs).filter(|(_, i)| i.taker);
    Ok(taker.map(|(i, _)| i).collect())
}

// Confidential payment locks

/// How a payment lock pays the staker fee.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FeeMode {
    /// Burn of fee credit bought in advance.
    PrepaidCredit,
    /// Payment in the sold asset to its fee drip.
    SeqDrip,
}

/// Spending path of a payment lock.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PayLockLeaf {
    /// The buyer, once the payment is proven.
    Claim,
    /// The seller, once another spend is proven.
    Refund,
    /// The seller, after the longstop.
    EmergencyRefund,
}

/// One presigned spend of a confidential lock.
///
/// The wallet supplies the actual virtual size, and computes `digest` itself as
/// the Elements TapSighash of input 0 and this leaf, from the whole transaction
/// and its previous outputs. Never accept a digest from the counterparty.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LadderEntry {
    /// Leaf this entry spends.
    pub leaf: PayLockLeaf,
    /// The lock, its credit escrow and the fee funding.
    pub inputs: Vec<Input>,
    /// Receipt, credit, carrier, optional change and fee.
    pub outputs: Vec<Output>,
    /// Virtual size.
    pub vsize: u64,
    /// Signature hash type, which must be SIGHASH_DEFAULT.
    pub sighash: u8,
    /// Locally computed signature hash.
    pub digest: [u8; 32],
    /// BIP340 signature, 64 bytes.
    pub signature: Vec<u8>,
    /// Opening of output 0.
    pub receipt_opening: Opening,
    /// Opening of output 2.
    pub carrier_opening: Opening,
}

/// Terms of a lock whose asset leg is confidential, with all three ladders.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConfidentialPayLockTerms {
    /// Must be [`FeeMode::PrepaidCredit`]: a drip would reveal the amount.
    pub fee_mode: FeeMode,
    /// Transaction whose outputs 0 and 1 are the lock and the credit escrow.
    pub lock_txid: elements::Txid,
    /// The confidential lock.
    pub lock: Coin,
    /// Its opening, disclosed to both parties.
    pub lock_opening: Opening,
    /// Fee credit of the Bitcoin market.
    pub btc_fee_credit: [u8; 32],
    /// Price, and the amount of credit in escrow.
    pub p_sat: u64,
    /// X-only key of the claim leaf.
    pub buyer_key: [u8; 32],
    /// X-only key of both refund leaves.
    pub seller_key: [u8; 32],
    /// Where a claim pays the buyer.
    pub buyer_spk: Script,
    /// Where a refund pays the seller.
    pub maker_refund_spk: Script,
    /// Claims by increasing fee.
    pub claim: Vec<LadderEntry>,
    /// Refunds by increasing fee.
    pub refund: Vec<LadderEntry>,
    /// Emergency refunds by increasing fee.
    pub emergency_refund: Vec<LadderEntry>,
}

impl ConfidentialPayLockTerms {
    /// Check the confidential PREPAID_CREDIT policy on the lock and every entry.
    pub fn verify(&self) -> Result<()> {
        let lock = &self.lock;
        if self.fee_mode != FeeMode::PrepaidCredit
            || self.p_sat == 0
            || lock.amount.value == 0
            || lock.amount.supervised
            || lock.amount.asset == self.btc_fee_credit
            || lock.commitment.is_none_or(|c| c.check().is_err())
            || !spendable(&self.buyer_spk)
            || !spendable(&self.maker_refund_spk)
        {
            return Err(E::Terms);
        }
        lock.verify(&self.lock_opening)?;
        let burn = Script::from(vec![OP_RETURN]);
        let (buyer, seller) = (&self.buyer_spk, &self.maker_refund_spk);
        use PayLockLeaf::*;
        for (leaf, ladder, key, recipient, credit) in [
            (Claim, &self.claim, self.buyer_key, buyer, &burn),
            (Refund, &self.refund, self.seller_key, seller, seller),
            (
                EmergencyRefund,
                &self.emergency_refund,
                self.seller_key,
                seller,
                seller,
            ),
        ] {
            if ladder.is_empty() {
                return Err(E::Ladder);
            }
            let key = XOnlyPublicKey::from_slice(&key).map_err(|_| E::Terms)?;
            let mut previous: Option<(Amount, u64)> = None;
            for entry in ladder {
                if entry.leaf != leaf {
                    return Err(E::Ladder);
                }
                let fee = self.check_entry(entry, recipient, credit)?;
                if let Some((last, vsize)) = previous {
                    // Exact comparison of fees per virtual byte.
                    let rate = u128::from(fee.value) * u128::from(vsize);
                    let last_rate = u128::from(last.value) * u128::from(entry.vsize);
                    if fee.asset != last.asset || fee.value <= last.value || rate <= last_rate {
                        return Err(E::FeeOrder);
                    }
                }
                let signature =
                    Signature::from_slice(&entry.signature).map_err(|_| E::Signature)?;
                let digest = Message::from_digest(entry.digest);
                if entry.sighash != 0 || EC.verify_schnorr(&signature, &digest, &key).is_err() {
                    return Err(E::Signature);
                }
                previous = Some((fee, entry.vsize));
            }
        }
        Ok(())
    }

    /// Check one transaction and return its fee.
    fn check_entry(&self, e: &LadderEntry, recipient: &Script, escrow: &Script) -> Result<Amount> {
        let lock = &self.lock;
        let credit = Coin::explicit(self.btc_fee_credit, self.p_sat);
        let [lock_in, credit_in, funding] = e.inputs.as_slice() else {
            return Err(E::Inputs);
        };
        if lock_in.previous != OutPoint::new(self.lock_txid, 0)
            || lock_in.coin != *lock
            || credit_in.previous != OutPoint::new(self.lock_txid, 1)
            || credit_in.coin != credit
            || [lock_in.previous, credit_in.previous].contains(&funding.previous)
        {
            return Err(E::Inputs);
        }
        let (receipt, credit_out, carrier, change, fee) = match e.outputs.as_slice() {
            [receipt, credit, carrier, fee] => (receipt, credit, carrier, None, fee),
            [receipt, credit, carrier, change, fee] => {
                (receipt, credit, carrier, Some(change), fee)
            }
            _ => return Err(E::Outputs),
        };
        // A surjection proof needs a generator other than those of the inputs.
        let generators = [
            lock.commitment.ok_or(E::Terms)?.asset,
            asset_generator(credit.amount.asset)?,
            asset_generator(funding.coin.amount.asset)?,
        ];
        let fresh = |coin: &Coin| {
            coin.commitment
                .is_some_and(|c| c.check().is_ok() && !generators.contains(&c.asset))
        };
        if receipt.coin.amount != lock.amount
            || !fresh(&receipt.coin)
            || !receipt.nonce.is_confidential()
            || receipt.script != *recipient
        {
            return Err(E::Reblind);
        }
        if credit_out.coin != credit || !credit_out.nonce.is_null() || credit_out.script != *escrow
        {
            return Err(E::Credit);
        }
        // A surjection proof also needs an input of the carrier's asset.
        let assets = [lock, &credit, &funding.coin].map(|c| c.amount.asset);
        if carrier.coin.amount.supervised
            || carrier.coin.amount.value != 0
            || !assets.contains(&carrier.coin.amount.asset)
            || !fresh(&carrier.coin)
            || !is_data_free_burn(&carrier.script, &carrier.nonce)
        {
            return Err(E::Carrier);
        }
        receipt.coin.verify(&e.receipt_opening)?;
        carrier.coin.verify(&e.carrier_opening)?;
        // Credit and fees are explicit, so these three commitments must balance.
        let paid = add(receipt.coin.value_point()?, carrier.coin.value_point()?);
        if lock.value_point()? != paid {
            return Err(E::Balance);
        }

        let (funds, paid) = (&funding.coin.amount, &fee.coin.amount);
        if e.vsize == 0
            || funds.supervised
            || funding.coin.commitment.is_some()
            || fee.coin != Coin::explicit(funds.asset, paid.value)
            || !fee.nonce.is_null()
            || !fee.script.is_empty()
            || paid.value == 0
        {
            return Err(E::Fee);
        }
        let left = funds.value.checked_sub(paid.value).ok_or(E::Fee)?;
        let settled = match change {
            Some(c) => {
                left != 0
                    && spendable(&c.script)
                    && c.nonce.is_null()
                    && c.coin == Coin::explicit(funds.asset, left)
            }
            None => left == 0,
        };
        if settled {
            Ok(*paid)
        } else {
            Err(E::Fee)
        }
    }
}

// Passive Bitcoin orders

/// Commitment root of `seqdex/paylock-covenant` version 1.
pub const PAYLOCK_COVENANT_CMR: [u8; 32] = [
    0x1a, 0xbd, 0x6f, 0xa3, 0x50, 0x96, 0x8a, 0x4e, 0xc7, 0xe8, 0x53, 0x96, 0x43, 0x30, 0x72, 0xf1,
    0x67, 0x61, 0x1d, 0xf5, 0xaf, 0x53, 0x85, 0x04, 0x74, 0x57, 0xcd, 0x1a, 0x43, 0x5a, 0xc7, 0x0b,
];

/// Commitment root of `seqdex/paylock-credit-vault` version 1.
pub const PAYLOCK_CREDIT_VAULT_CMR: [u8; 32] = [
    0xb6, 0x75, 0xaa, 0xbb, 0x85, 0xaf, 0x97, 0x3c, 0x48, 0x25, 0x83, 0x8c, 0xf5, 0xe6, 0xf2, 0x36,
    0x59, 0x5c, 0x4c, 0x2d, 0xa3, 0x10, 0x2c, 0x9c, 0x33, 0x74, 0x91, 0x6a, 0x0f, 0x10, 0xa4, 0xfc,
];

/// Least price of a fill in satoshis.
pub const MIN_PAYMENT_SAT: u64 = 546;

const SIMPLICITY_LEAF: u8 = 0xbe;
const MAX_PAYMENT_SAT: u64 = 2_100_000_000_000_000;
const LOCKTIME_THRESHOLD: u32 = 500_000_000;
/// Bitcoin blocks from the reservation height to the emergency refund.
const LONGSTOP_BLOCKS: u32 = 300;
/// Bitcoin blocks from the reservation height to the cancellation deadline,
/// which is 288 blocks before the emergency refund.
const DEADLINE_BLOCKS: u32 = LONGSTOP_BLOCKS - 288;
/// Blocks before the deadline at which cancellations can be mined.
const CANCEL_LEAD_BLOCKS: u32 = 2;
/// Blocks before the chain's first anchor at which a buyer's coin may be made.
const GENESIS_LOOKBACK: u32 = 2_016;

/// Taproot tree of a covenant, whose leaves are the program and its data hash.
fn covenant_info(cmr: [u8; 32], data: &[u8]) -> Result<TaprootSpendInfo> {
    let version = LeafVersion::from_u8(SIMPLICITY_LEAF).map_err(|_| E::Script)?;
    let key = XOnlyPublicKey::from_slice(&NUMS).map_err(|_| E::Script)?;
    let data = sha256::Hash::from_byte_array(tagged("TapData", &[data]));
    TaprootBuilder::new()
        .add_leaf_with_ver(1, Script::from(cmr.to_vec()), version)
        .and_then(|b| b.add_hidden(1, data))
        .map_err(|_| E::Script)?
        .finalize(&EC, key)
        .map_err(|_| E::Script)
}

fn p2tr(info: &TaprootSpendInfo) -> Script {
    Script::new_v1_p2tr_tweaked(info.output_key())
}

fn take<const N: usize>(data: &mut &[u8]) -> Result<[u8; N]> {
    let (head, rest) = data.split_first_chunk().ok_or(E::TapData)?;
    *data = rest;
    Ok(*head)
}

/// A covenant coin as its owner discloses it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CovenantCoin {
    /// Commitment root of the program leaf.
    pub cmr: [u8; 32],
    /// Preimage of the data leaf.
    pub tap_data: Vec<u8>,
    /// The output, from a finalized transaction.
    pub out: TxOut,
}

impl CovenantCoin {
    fn check_cmr(&self, cmr: [u8; 32]) -> Result<()> {
        if self.cmr == cmr {
            Ok(())
        } else {
            Err(E::Cmr)
        }
    }

    /// The explicit amount of `asset` the coin holds at `script`.
    fn held(&self, asset: [u8; 32], script: &Script) -> Result<u64> {
        if self.out.script_pubkey != *script {
            return Err(E::Script);
        }
        match (self.out.asset, self.out.value) {
            (Asset::Explicit(id), Value::Explicit(value)) if id == asset_id(asset) => Ok(value),
            _ => Err(E::Holding),
        }
    }
}

fn asset_id(asset: [u8; 32]) -> AssetId {
    AssetId::from_inner(sha256::Midstate::from_byte_array(asset))
}

/// Data leaf of `seqdex/paylock-credit-vault`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PayLockCreditVault {
    /// X-only key that withdraws.
    pub maker_key: [u8; 32],
    /// SHA256 of the maker's payout script.
    pub maker_spk_hash: [u8; 32],
    /// SHA256 of the order's terms, pair salt and amount.
    pub terms_state_hash: [u8; 32],
    /// Commitment root of the order's program.
    pub covenant_cmr: [u8; 32],
}

impl PayLockCreditVault {
    /// The 128-byte data leaf.
    pub fn encode(&self) -> Vec<u8> {
        [
            self.maker_key,
            self.maker_spk_hash,
            self.terms_state_hash,
            self.covenant_cmr,
        ]
        .concat()
    }

    /// Parse the data leaf exactly.
    pub fn decode(mut data: &[u8]) -> Result<Self> {
        let vault = Self {
            maker_key: take(&mut data)?,
            maker_spk_hash: take(&mut data)?,
            terms_state_hash: take(&mut data)?,
            covenant_cmr: take(&mut data)?,
        };
        if !data.is_empty() {
            return Err(E::TapData);
        }
        Ok(vault)
    }

    /// Taproot tree, including the control block of the program.
    pub fn spend_info(&self) -> Result<TaprootSpendInfo> {
        covenant_info(PAYLOCK_CREDIT_VAULT_CMR, &self.encode())
    }

    /// Output script of the vault.
    pub fn script_pubkey(&self) -> Result<Script> {
        Ok(p2tr(&self.spend_info()?))
    }
}

/// Chain constants that the buyer's own configuration supplies.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PayLockPolicy {
    /// Fee credit of the Bitcoin market, read under PREPAID_CREDIT.
    pub btc_fee_credit: [u8; 32],
    /// SHA256 of the fee drip script of the sold asset, read under SEQ_DRIP.
    pub fee_script_hash: [u8; 32],
    /// Commission in basis points, read under SEQ_DRIP.
    pub b_min: u32,
    /// Bitcoin height that anchors the chain's genesis block.
    pub btc_genesis_height: u32,
}

/// Data leaf of `seqdex/paylock-covenant`, a passive order for bitcoin.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PayLockCovenantTerms {
    /// Asset sold.
    pub asset_a: [u8; 32],
    /// Price numerator in satoshis.
    pub price_sat_num: u64,
    /// Price denominator in atoms of the sold asset.
    pub price_sat_den: u64,
    /// Least amount a reservation takes or leaves.
    pub min_lot: u64,
    /// Asset of the buyer's bond.
    pub bond_asset: [u8; 32],
    /// Least bond.
    pub b_min_res: u64,
    /// SHA256 of the maker's payout script.
    pub maker_spk_hash: [u8; 32],
    /// First byte of the maker's compressed Bitcoin key.
    pub p_seller_parity: u8,
    /// Remaining bytes of that key, equal to `maker_key`.
    pub p_seller_x: [u8; 32],
    /// X-only key that withdraws.
    pub maker_key: [u8; 32],
    /// How the staker fee is paid.
    pub fee_mode: FeeMode,
    /// Commission in basis points.
    pub b_min: u32,
    /// SHA256 of the fee drip script.
    pub fee_script_hash: [u8; 32],
    /// Fee credit burned under PREPAID_CREDIT.
    pub credit_asset: [u8; 32],
    /// Bitcoin height that anchors the chain's genesis block.
    pub btc_genesis_height: u32,
    /// Ties the order to its vault, zero under SEQ_DRIP.
    pub pair_salt: [u8; 32],
    /// Exact amount the coin holds.
    pub expected_n_total: u64,
    /// SHA256 of the vault's script, zero under SEQ_DRIP.
    pub credit_cov_hash: [u8; 32],
}

/// Bytes of the data leaf before the vault's script hash.
const TERMS_STATE_SIZE: usize = 306;

impl PayLockCovenantTerms {
    /// The 338-byte data leaf, integers big-endian.
    pub fn encode(&self) -> Vec<u8> {
        [
            &self.asset_a[..],
            &self.price_sat_num.to_be_bytes(),
            &self.price_sat_den.to_be_bytes(),
            &self.min_lot.to_be_bytes(),
            &self.bond_asset,
            &self.b_min_res.to_be_bytes(),
            &self.maker_spk_hash,
            &[self.p_seller_parity],
            &self.p_seller_x,
            &self.maker_key,
            &[match self.fee_mode {
                FeeMode::PrepaidCredit => 0,
                FeeMode::SeqDrip => 1,
            }],
            &self.b_min.to_be_bytes(),
            &self.fee_script_hash,
            &self.credit_asset,
            &self.btc_genesis_height.to_be_bytes(),
            &self.pair_salt,
            &self.expected_n_total.to_be_bytes(),
            &self.credit_cov_hash,
        ]
        .concat()
    }

    /// Parse the data leaf exactly. [`PayLockOrder::verify`] checks the terms.
    pub fn decode(mut data: &[u8]) -> Result<Self> {
        let data = &mut data;
        let terms = Self {
            asset_a: take(data)?,
            price_sat_num: u64::from_be_bytes(take(data)?),
            price_sat_den: u64::from_be_bytes(take(data)?),
            min_lot: u64::from_be_bytes(take(data)?),
            bond_asset: take(data)?,
            b_min_res: u64::from_be_bytes(take(data)?),
            maker_spk_hash: take(data)?,
            p_seller_parity: u8::from_be_bytes(take(data)?),
            p_seller_x: take(data)?,
            maker_key: take(data)?,
            fee_mode: match take(data)? {
                [0] => FeeMode::PrepaidCredit,
                [1] => FeeMode::SeqDrip,
                _ => return Err(E::TapData),
            },
            b_min: u32::from_be_bytes(take(data)?),
            fee_script_hash: take(data)?,
            credit_asset: take(data)?,
            btc_genesis_height: u32::from_be_bytes(take(data)?),
            pair_salt: take(data)?,
            expected_n_total: u64::from_be_bytes(take(data)?),
            credit_cov_hash: take(data)?,
        };
        if !data.is_empty() {
            return Err(E::TapData);
        }
        Ok(terms)
    }

    /// SHA256 of the terms, pair salt and amount, without the vault's hash.
    pub fn terms_state_hash(&self) -> [u8; 32] {
        sha(&[&self.encode()[..TERMS_STATE_SIZE]])
    }

    /// The credit vault of this order under PREPAID_CREDIT.
    pub fn vault(&self) -> PayLockCreditVault {
        PayLockCreditVault {
            maker_key: self.maker_key,
            maker_spk_hash: self.maker_spk_hash,
            terms_state_hash: self.terms_state_hash(),
            covenant_cmr: PAYLOCK_COVENANT_CMR,
        }
    }

    /// Taproot tree, including the control block of the program.
    pub fn spend_info(&self) -> Result<TaprootSpendInfo> {
        covenant_info(PAYLOCK_COVENANT_CMR, &self.encode())
    }

    /// Output script of the order.
    pub fn script_pubkey(&self) -> Result<Script> {
        Ok(p2tr(&self.spend_info()?))
    }

    /// The same order at rest with another amount.
    fn resting(&self, salt: [u8; 32], total: u64) -> Result<Self> {
        let mut next = Self {
            expected_n_total: total,
            ..*self
        };
        if self.fee_mode == FeeMode::PrepaidCredit {
            next.pair_salt = salt;
            next.credit_cov_hash = sha(&[next.vault().script_pubkey()?.as_bytes()]);
        }
        Ok(next)
    }

    /// Exact price of an amount, rounded up. The denominator must not be zero.
    fn price(&self, atoms: u64) -> u128 {
        (u128::from(atoms) * u128::from(self.price_sat_num))
            .div_ceil(u128::from(self.price_sat_den))
    }

    /// Amount plus its commission, which the program computes in 64 bits.
    fn gross(&self, atoms: u64) -> Result<u64> {
        let fee = u128::from(atoms) * u128::from(self.b_min) / 10_000;
        (u128::from(atoms) + fee)
            .try_into()
            .map_err(|_| E::Bounds("amount with commission"))
    }

    /// Check that the program accepts these terms and that some fill is possible.
    pub fn validate(&self) -> Result<()> {
        let bound = |ok: bool, what| if ok { Ok(()) } else { Err(E::Bounds(what)) };
        bound(
            matches!(self.p_seller_parity, 2 | 3)
                && self.p_seller_x == self.maker_key
                && XOnlyPublicKey::from_slice(&self.maker_key).is_ok(),
            "seller key",
        )?;
        bound(self.min_lot >= 2, "minimum lot")?;
        bound(self.b_min_res >= 1, "minimum bond")?;
        bound(self.b_min < 10_000, "commission")?;
        bound(
            self.price_sat_den != 0
                && (u128::from(MIN_PAYMENT_SAT)..=u128::from(MAX_PAYMENT_SAT))
                    .contains(&self.price(self.min_lot)),
            "price of the minimum lot",
        )?;
        let least = match self.fee_mode {
            FeeMode::PrepaidCredit => {
                if self.credit_cov_hash != sha(&[self.vault().script_pubkey()?.as_bytes()]) {
                    return Err(E::Script);
                }
                self.min_lot
            }
            FeeMode::SeqDrip => {
                bound(
                    self.pair_salt == [0; 32] && self.credit_cov_hash == [0; 32],
                    "credit vault under SEQ_DRIP",
                )?;
                let gross = self.gross(self.min_lot)?;
                bound(
                    self.b_min == 0 || gross > self.min_lot,
                    "commission of the minimum lot",
                )?;
                gross
            }
        };
        bound(
            self.expected_n_total >= least,
            "order below its minimum lot",
        )?;
        if self.expected_n_total - least >= least {
            // The minimum lot is a legal fill, and its price was checked.
            return Ok(());
        }
        // Nothing can rest, so the only legal fill is the greatest that fits.
        let fill = match self.fee_mode {
            FeeMode::PrepaidCredit => self.expected_n_total,
            FeeMode::SeqDrip => {
                // The greatest x with x * (10_000 + b_min) / 10_000 < total + 1.
                let scaled = (u128::from(self.expected_n_total) + 1) * 10_000 - 1;
                (scaled / (10_000 + u128::from(self.b_min)))
                    .try_into()
                    .map_err(|_| E::Bounds("fill"))?
            }
        };
        self.split(fill)?;
        bound(
            self.price(fill) <= u128::from(MAX_PAYMENT_SAT),
            "price of the maximal fill",
        )
    }

    /// What a fill locks, how much of that is the fee, and what rests.
    ///
    /// Under SEQ_DRIP a fill that leaves less than a lot must be the greatest
    /// that fits. The slack is then at most one atom, and joins the fee.
    fn split(&self, fill: u64) -> Result<(u64, u64, u64)> {
        let total = self.expected_n_total;
        if fill < self.min_lot || fill > total {
            return Err(E::Bounds("fill"));
        }
        if self.fee_mode == FeeMode::PrepaidCredit {
            let rest = total - fill;
            return if rest == 0 || rest >= self.min_lot {
                Ok((fill, 0, rest))
            } else {
                Err(E::Slack)
            };
        }
        let gross = self.gross(fill)?;
        let left = total.checked_sub(gross).ok_or(E::Bounds("fill"))?;
        if left >= self.gross(self.min_lot)? {
            return Ok((gross, gross - fill, left));
        }
        let next = fill.checked_add(1).ok_or(E::Bounds("fill"))?;
        if total >= self.gross(next)? {
            return Err(E::Slack);
        }
        Ok((total, total - fill, 0))
    }
}

/// A resting order whose program, data, coins and constants have been checked.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PayLockOrder {
    terms: PayLockCovenantTerms,
    credits: u64,
}

impl PayLockOrder {
    /// Check the order's coin and, under PREPAID_CREDIT, its credit vault.
    ///
    /// The vault must hold credit for the whole order. The caller checks that
    /// both coins are unspent in a finalized block.
    pub fn verify(
        policy: &PayLockPolicy,
        order: &CovenantCoin,
        vault: Option<&CovenantCoin>,
    ) -> Result<Self> {
        order.check_cmr(PAYLOCK_COVENANT_CMR)?;
        let terms = PayLockCovenantTerms::decode(&order.tap_data)?;
        terms.validate()?;
        if terms.btc_genesis_height != policy.btc_genesis_height {
            return Err(E::Policy("Bitcoin genesis height"));
        }
        if order.held(terms.asset_a, &terms.script_pubkey()?)? != terms.expected_n_total {
            return Err(E::Holding);
        }
        let credits = match (terms.fee_mode, vault) {
            (FeeMode::PrepaidCredit, Some(coin)) => {
                if terms.credit_asset != policy.btc_fee_credit {
                    return Err(E::Policy("fee credit"));
                }
                coin.check_cmr(PAYLOCK_CREDIT_VAULT_CMR)?;
                let vault = PayLockCreditVault::decode(&coin.tap_data)?;
                if vault.covenant_cmr != PAYLOCK_COVENANT_CMR {
                    return Err(E::Cmr);
                }
                if vault != terms.vault() {
                    return Err(E::TapData);
                }
                let credits = coin.held(terms.credit_asset, &vault.script_pubkey()?)?;
                let total = terms.expected_n_total;
                let mut price = terms.price(total);
                if price > u128::from(MAX_PAYMENT_SAT) {
                    // Every legal fill leaves a remainder, and both prices may round up.
                    let rest = total
                        .checked_sub(terms.min_lot)
                        .ok_or(E::Bounds("order below its minimum lot"))?;
                    price = terms.price(terms.min_lot) + terms.price(rest);
                }
                if u128::from(credits) < price {
                    return Err(E::Credit);
                }
                credits
            }
            (FeeMode::SeqDrip, None) => {
                if terms.fee_script_hash != policy.fee_script_hash {
                    return Err(E::Policy("fee script"));
                }
                if terms.b_min != policy.b_min {
                    return Err(E::Policy("commission"));
                }
                0
            }
            _ => return Err(E::Credit),
        };
        Ok(Self { terms, credits })
    }

    /// The order's terms.
    pub fn terms(&self) -> &PayLockCovenantTerms {
        &self.terms
    }

    /// Credit in the vault, zero under SEQ_DRIP.
    pub fn credits(&self) -> u64 {
        self.credits
    }

    /// Check a reservation as the order's program does, and derive its lock.
    pub fn reserve(&self, r: &PayLockReservation) -> Result<ReservedLock> {
        let t = &self.terms;
        let (locked, drip, rest) = t.split(r.fill)?;
        if u128::from(r.p_sat) != t.price(r.fill) {
            return Err(E::Price);
        }
        if !(MIN_PAYMENT_SAT..=MAX_PAYMENT_SAT).contains(&r.p_sat) {
            return Err(E::Bounds("payment"));
        }
        let credits_left = match t.fee_mode {
            FeeMode::PrepaidCredit => self.credits.checked_sub(r.p_sat).ok_or(E::Credit)?,
            FeeMode::SeqDrip => 0,
        };
        let r_long = r
            .f_res
            .checked_add(LONGSTOP_BLOCKS)
            .filter(|h| *h < LOCKTIME_THRESHOLD)
            .ok_or(E::Bounds("reservation height"))?;
        // The coin verifier accepts a coin made from this height up to F_RES.
        if r.f_res < t.btc_genesis_height.saturating_sub(GENESIS_LOOKBACK) {
            return Err(E::Bounds("reservation height"));
        }

        let lock_id = lock_id(&r.u_btc, &r.order_outpoint);
        let seller = [&[t.p_seller_parity], &t.p_seller_x[..]].concat();
        let seller = PublicKey::from_slice(&seller).map_err(|_| E::Point)?;
        let tweak = reduce(tagged("SeqDEX/paylock-tweak", &[&lock_id]));
        let key = add(Some(seller), base(tweak)).ok_or(E::Point)?.serialize();

        let refund = t.resting(sha(&[b"SeqDEX/child", &lock_id]), locked)?;
        let remainder = if rest == 0 {
            None
        } else {
            if t.fee_mode == FeeMode::PrepaidCredit && u128::from(credits_left) < t.price(rest) {
                return Err(E::Credit);
            }
            Some(t.resting(sha(&[b"SeqDEX/rem", &lock_id]), rest)?)
        };
        Ok(ReservedLock {
            lock_id,
            p_seller_lock: key,
            // <key> OP_CHECKSIGVERIFY OP_1 OP_CHECKSEQUENCEVERIFY
            w_seller_lock: sha(&[&[0x21], &key, &[0xad, 0x51, 0xb2]]),
            locked,
            drip,
            credits_left,
            f_res: r.f_res,
            deadline: r.f_res + DEADLINE_BLOCKS,
            r_long,
            refund,
            remainder,
        })
    }
}

/// The identifier of a lock: SHA256 of a tag, the buyer's Bitcoin coin and the
/// outpoint of the order itself, as `jet::current_prev_outpoint` reads it.
pub fn lock_id(u_btc: &bitcoin::OutPoint, order: &OutPoint) -> [u8; 32] {
    sha(&[
        b"SeqDEX/paylock",
        &bitcoin::consensus::serialize(u_btc),
        &elements::encode::serialize(order),
    ])
}

/// What a buyer chooses when reserving.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PayLockReservation {
    /// The buyer's Bitcoin coin.
    pub u_btc: bitcoin::OutPoint,
    /// The order's own coin, which is input 0.
    pub order_outpoint: OutPoint,
    /// Amount bought.
    pub fill: u64,
    /// Price in satoshis.
    pub p_sat: u64,
    /// Bitcoin height by which the buyer's coin exists.
    pub f_res: u32,
}

/// What a checked reservation commits to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReservedLock {
    /// Identifier of the lock.
    pub lock_id: [u8; 32],
    /// The maker's tweaked Bitcoin key for this lock.
    pub p_seller_lock: Point,
    /// Witness program that the Bitcoin payment pays.
    pub w_seller_lock: [u8; 32],
    /// Amount in the lock.
    pub locked: u64,
    /// The part of it that is the staker fee, with any terminal slack.
    pub drip: u64,
    /// Credit that does not enter the escrow.
    pub credits_left: u64,
    /// Reservation height.
    pub f_res: u32,
    /// Height by which a payment is confirmed or cancelled.
    pub deadline: u32,
    /// Height at which anyone may return the lock to rest.
    pub r_long: u32,
    /// The order that a refund puts back.
    pub refund: PayLockCovenantTerms,
    /// The order for what was not reserved.
    pub remainder: Option<PayLockCovenantTerms>,
}

impl ReservedLock {
    /// Check that `btc_tip` has reached the reservation height, and that a payment
    /// confirming within `conf_target` blocks leaves room for cancellation. The
    /// target must be at least one block.
    pub fn check_window(&self, btc_tip: u32, conf_target: u32) -> Result<()> {
        if conf_target == 0 {
            return Err(E::Bounds("confirmation target"));
        }
        if self.f_res > btc_tip {
            return Err(E::Bounds("reservation height above the Bitcoin tip"));
        }
        let confirmed = u64::from(btc_tip) + u64::from(conf_target);
        if confirmed + u64::from(CANCEL_LEAD_BLOCKS) > self.deadline.into() {
            return Err(E::Expired);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;
