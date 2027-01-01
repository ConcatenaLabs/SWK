//! SeqDEX perpetuals. Structured arguments and results are JSON text with
//! the field names of `lwk_wollet::perp`. All 64-bit and 128-bit integers
//! are decimal strings. Smaller integers are JSON numbers. Scalar hex and
//! decimal arguments are plain strings. Verification failures throw LwkError.
//! All bytes, including txids and asset IDs, are lowercase hex in wire order.
//! Callers authenticate chain finality, issuance, receipts, catalog, committee,
//! beacon spends, clock, fills and epoch parameters before relying on results.

use std::{fmt::Display, str::FromStr};

use serde::{de::DeserializeOwned, Deserialize, Deserializer, Serialize, Serializer};
use serde_json::{json, Value};
use wasm_bindgen::prelude::*;

use lwk_wollet::{
    bitcoin::{
        self,
        hashes::Hash,
        hex::{DisplayHex, FromHex},
        secp256k1::{schnorr::Signature, Secp256k1, XOnlyPublicKey},
        taproot::{LeafVersion, TaprootSpendInfo},
        Amount, ScriptBuf, TxOut,
    },
    elements, perp as p,
};

use crate::Error;

impl From<p::PerpError> for Error {
    fn from(e: p::PerpError) -> Self {
        Error::Generic(e.to_string())
    }
}

pub(crate) fn parse<T: DeserializeOwned>(input: &str) -> Result<T, Error> {
    Ok(serde_json::from_str(input)?)
}

pub(crate) fn json<T: Serialize>(value: &T) -> Result<String, Error> {
    Ok(serde_json::to_string(value)?)
}

fn decimal<T: FromStr + Display>(s: &str) -> Result<T, Error> {
    let invalid = || {
        Error::Generic(format!(
            "expected a canonical decimal {} string",
            std::any::type_name::<T>()
        ))
    };
    let parsed: T = s.parse().map_err(|_| invalid())?;
    if parsed.to_string() != s {
        return Err(invalid());
    }
    Ok(parsed)
}

fn strict_bool(s: &str) -> Result<bool, Error> {
    match s {
        "true" => Ok(true),
        "false" => Ok(false),
        _ => Err(Error::Generic("expected \"true\" or \"false\"".into())),
    }
}

fn hex<T: FromHex>(s: &str) -> Result<T, Error> {
    if s.bytes().any(|b| b.is_ascii_uppercase()) {
        return Err(Error::Generic("expected lowercase hex".into()));
    }
    T::from_hex(s).map_err(|e| Error::Generic(format!("invalid hex: {e}")))
}

pub(crate) fn encoded(bytes: impl AsRef<[u8]>) -> String {
    bytes.as_ref().to_lower_hex_string()
}

// Keep the JSON representation explicit even inside arrays and optional fields.
pub(crate) struct Decimal<T>(pub(crate) T);

impl<T: Display> Serialize for Decimal<T> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(&self.0)
    }
}

impl<'de, T: FromStr + Display> Deserialize<'de> for Decimal<T> {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        decimal(&String::deserialize(d)?)
            .map(Self)
            .map_err(serde::de::Error::custom)
    }
}

pub(crate) struct Hex<T>(pub(crate) T);

impl<T: AsRef<[u8]>> Serialize for Hex<T> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&encoded(&self.0))
    }
}

impl<'de, T: FromHex> Deserialize<'de> for Hex<T> {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        hex(&String::deserialize(d)?)
            .map(Self)
            .map_err(serde::de::Error::custom)
    }
}

pub(crate) type Bytes32 = Hex<[u8; 32]>;

// The same field mapping in both directions keeps decoded values usable as
// inputs. Collections convert their elements, preserving protocol order.
pub(crate) fn list<A: Into<B>, B>(items: Vec<A>) -> Vec<B> {
    items.into_iter().map(Into::into).collect()
}

fn array<A: Into<B>, B, const N: usize>(items: [A; N]) -> [B; N] {
    items.map(Into::into)
}

fn optional<A: Into<B>, B>(item: Option<A>) -> Option<B> {
    item.map(Into::into)
}

macro_rules! scalar {
    ($wrapper:ident, $ty:ty) => {
        impl From<$ty> for $wrapper<$ty> {
            fn from(v: $ty) -> Self {
                Self(v)
            }
        }
        impl From<$wrapper<$ty>> for $ty {
            fn from(v: $wrapper<$ty>) -> Self {
                v.0
            }
        }
    };
}

scalar!(Decimal, u64);
scalar!(Decimal, i64);
scalar!(Decimal, i128);
scalar!(Decimal, u128);
scalar!(Hex, [u8; 32]);

// Mirror structs without requiring serde on the underlying protocol types.
// Plain fields use From in both directions. The optional conversion after
// each type maps a collection (list, array or optional) element by element.
macro_rules! wire {
    ($name:ident { $($field:ident: $ty:ty $(=> $convert:ident)?),* $(,)? }) => {
        #[derive(Serialize, Deserialize)]
        #[serde(deny_unknown_fields)]
        struct $name { $($field: $ty,)* }

        impl From<$name> for p::$name {
            fn from(value: $name) -> Self {
                Self { $($field: wire!(@field value.$field $($convert)?),)* }
            }
        }
        impl From<p::$name> for $name {
            fn from(value: p::$name) -> Self {
                Self { $($field: wire!(@field value.$field $($convert)?),)* }
            }
        }
    };
    (@field $v:ident.$f:ident $convert:ident) => { $convert($v.$f) };
    (@field $v:ident.$f:ident) => { $v.$f.into() };
}
pub(crate) use wire;

// Bitcoin collateral

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct OutPoint {
    txid: Bytes32,
    vout: u32,
}

impl From<OutPoint> for elements::OutPoint {
    fn from(o: OutPoint) -> Self {
        Self::new(elements::Txid::from_byte_array(o.txid.0), o.vout)
    }
}

impl From<elements::OutPoint> for OutPoint {
    fn from(o: elements::OutPoint) -> Self {
        Self {
            txid: Hex(o.txid.to_byte_array()),
            vout: o.vout,
        }
    }
}

impl From<OutPoint> for bitcoin::OutPoint {
    fn from(o: OutPoint) -> Self {
        Self::new(bitcoin::Txid::from_byte_array(o.txid.0), o.vout)
    }
}

impl From<bitcoin::OutPoint> for OutPoint {
    fn from(o: bitcoin::OutPoint) -> Self {
        Self {
            txid: Hex(o.txid.to_byte_array()),
            vout: o.vout,
        }
    }
}

impl From<Hex<Vec<u8>>> for ScriptBuf {
    fn from(s: Hex<Vec<u8>>) -> Self {
        Self::from_bytes(s.0)
    }
}

impl From<ScriptBuf> for Hex<Vec<u8>> {
    fn from(s: ScriptBuf) -> Self {
        Self(s.into_bytes())
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Output {
    value: Decimal<u64>,
    script_pubkey: Hex<Vec<u8>>,
}

impl From<Output> for TxOut {
    fn from(o: Output) -> Self {
        Self {
            value: Amount::from_sat(o.value.0),
            script_pubkey: o.script_pubkey.into(),
        }
    }
}

impl From<TxOut> for Output {
    fn from(o: TxOut) -> Self {
        Self {
            value: Decimal(o.value.to_sat()),
            script_pubkey: o.script_pubkey.into(),
        }
    }
}

wire!(L1BtcMarginVault {
    vault_id: Bytes32,
    reg_outpoint: OutPoint,
    trader: Bytes32,
    clearing: Bytes32,
    oracles: [Bytes32; 7] => array,
    h_rel: Bytes32,
    h_btc_longstop: u32,
});

wire!(PledgeStatic {
    vault: L1BtcMarginVault,
    token_asset: Bytes32,
    v_btc_sat: Decimal<u64>,
    btc_outpoint: OutPoint,
    clearing_btc_spk: Hex<Vec<u8>>,
    h_fund: u32,
    b_rel_min_atoms: Decimal<u64>,
    q_vault_btc: Bytes32,
});

wire!(Receipt {
    pledge_static_hash: Bytes32,
    status: u8,
    expected_sha_outputs: Bytes32,
});

wire!(TapSighashFields {
    hash_type: u8,
    version: i32,
    lock_time: u32,
    sha_prevouts: Bytes32,
    sha_amounts: Bytes32,
    sha_scriptpubkeys: Bytes32,
    sha_sequences: Bytes32,
    spend_type: u8,
    input_index: u32,
    sha_outputs_or_single: Bytes32,
});

/// Internal key and minimum seizure or surplus in sats as JSON.
#[wasm_bindgen(js_name = perpVaultConstants)]
pub fn perp_vault_constants() -> Result<String, Error> {
    json(&json!({"nums": encoded(p::NUMS), "p2tr_dust": p::P2TR_DUST.to_string()}))
}

/// Receipt asset ID in wire order for JSON `{txid, vout}` with a wire-order txid.
#[wasm_bindgen(js_name = perpPledgeTokenAsset)]
pub fn perp_pledge_token_asset(outpoint_json: &str) -> Result<String, Error> {
    Ok(encoded(p::pledge_token_asset(
        parse::<OutPoint>(outpoint_json)?.into(),
    )))
}

fn leaf(info: &TaprootSpendInfo, script: ScriptBuf) -> Result<Value, Error> {
    let path = (script, LeafVersion::TapScript);
    let control = info
        .control_block(&path)
        .ok_or_else(|| Error::Generic("missing taproot path".into()))?;
    Ok(json!({"script": path.0.to_hex_string(), "control_block": encoded(control.serialize())}))
}

/// Delayed surplus JSON with output_key, script_pubkey and the CSV leaf and control block.
#[wasm_bindgen(js_name = perpP2trCsv144)]
pub fn perp_p2tr_csv144(trader: &str) -> Result<String, Error> {
    let info = p::p2tr_csv144(hex(trader)?)?;
    let (script, _) = info
        .script_map()
        .keys()
        .next()
        .ok_or_else(|| Error::Generic("missing CSV leaf".into()))?;
    json(&json!({
        "output_key": encoded(info.output_key().serialize()),
        "script_pubkey": ScriptBuf::new_p2tr_tweaked(info.output_key()).to_hex_string(),
        "leaf": leaf(&info, script.clone())?,
    }))
}

/// Minimum release bond in settlement atoms. All three inputs are decimal strings.
#[wasm_bindgen(js_name = perpMinimumReleaseBond)]
pub fn perp_minimum_release_bond(
    sats: &str,
    initial_price: &str,
    scale: &str,
) -> Result<String, Error> {
    Ok(
        p::minimum_release_bond(decimal(sats)?, decimal(initial_price)?, decimal(scale)?)?
            .to_string(),
    )
}

/// Build the funding output, cutoff and three named script paths including control blocks.
/// Vault JSON contains vault_id, reg_outpoint, trader, clearing, oracles (seven
/// x-only keys), h_rel and h_btc_longstop. All identifiers use wire order.
#[wasm_bindgen(js_name = perpVaultSpendInfo)]
pub fn perp_vault_spend_info(vault_json: &str) -> Result<String, Error> {
    let v: p::L1BtcMarginVault = parse::<L1BtcMarginVault>(vault_json)?.into();
    let info = v.spend_info()?;
    json(&json!({
        "q_vault_btc": encoded(info.output_key().serialize()),
        "script_pubkey": ScriptBuf::new_p2tr_tweaked(info.output_key()).to_hex_string(),
        "seizure_cutoff": v.seizure_cutoff()?,
        "l_reclaim": leaf(&info, v.l_reclaim())?,
        "l_longstop": leaf(&info, v.l_longstop())?,
        "l_liquidate": leaf(&info, v.l_liquidate())?,
    }))
}

/// Check funding and build pledge JSON. Registration JSON contains vault,
/// btc_outpoint, coin ({value in sats, script_pubkey}), clearing_btc_spk,
/// h_fund, initial_price and settle_scale. All txids and asset IDs are
/// lowercase hex in wire order (the reverse of display order). Callers must
/// authenticate chain finality, issuance, receipts and committee state.
#[wasm_bindgen(js_name = perpRegisterPledge)]
pub fn perp_register_pledge(registration_json: &str) -> Result<String, Error> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Registration {
        vault: L1BtcMarginVault,
        btc_outpoint: OutPoint,
        coin: Output,
        clearing_btc_spk: Hex<Vec<u8>>,
        h_fund: u32,
        initial_price: Decimal<u64>,
        settle_scale: Decimal<u64>,
    }
    let r: Registration = parse(registration_json)?;
    let pledge = p::L1BtcMarginVault::from(r.vault).register(
        r.btc_outpoint.into(),
        &r.coin.into(),
        r.clearing_btc_spk.into(),
        r.h_fund,
        r.initial_price.0,
        r.settle_scale.0,
    )?;
    json(&PledgeStatic::from(pledge))
}

fn pledge(input: &str) -> Result<p::PledgeStatic, Error> {
    Ok(parse::<PledgeStatic>(input)?.into())
}

/// Validate the pledge and return its encoding, hash and SQP1 script as hex in JSON.
/// Check the minimum bond against the initial median separately.
#[wasm_bindgen(js_name = perpValidatePledge)]
pub fn perp_validate_pledge(pledge_json: &str) -> Result<String, Error> {
    let p = pledge(pledge_json)?;
    // sqp1 validates all pledge commitments before constructing the script.
    let sqp1 = p.sqp1()?;
    json(&json!({
        "encoding": encoded(p.encode()?),
        "hash": encoded(p.hash()?),
        "sqp1": sqp1.to_hex_string(),
    }))
}

/// Decode and validate the full registered pledge, including its committee suffix.
#[wasm_bindgen(js_name = perpDecodePledge)]
pub fn perp_decode_pledge(pledge_hex: &str) -> Result<String, Error> {
    let p = p::PledgeStatic::decode(&hex::<Vec<u8>>(pledge_hex)?)?;
    p.validate()?;
    json(&PledgeStatic::from(p))
}

/// Ordered Bitcoin outputs as JSON, or an empty array for release.
/// `seize_expired` must be `"true"` or `"false"`.
#[wasm_bindgen(js_name = perpLiquidationOutputs)]
pub fn perp_liquidation_outputs(
    pledge_json: &str,
    raw_sat: &str,
    seize_expired: &str,
) -> Result<String, Error> {
    let outputs =
        pledge(pledge_json)?.liquidation_outputs(decimal(raw_sat)?, strict_bool(seize_expired)?)?;
    json(&list::<_, Output>(outputs))
}

/// Hash JSON outputs `[{value, script_pubkey}]` in consensus order, without a count.
#[wasm_bindgen(js_name = perpShaOutputs)]
pub fn perp_sha_outputs(outputs_json: &str) -> Result<String, Error> {
    let outputs = list::<_, TxOut>(parse::<Vec<Output>>(outputs_json)?);
    Ok(encoded(p::sha_outputs(&outputs)))
}

/// Verify the unsigned Bitcoin parent in consensus hex and return its sighash fields as JSON.
#[wasm_bindgen(js_name = perpTapSighashFields)]
pub fn perp_tap_sighash_fields(pledge_json: &str, tx_hex: &str) -> Result<String, Error> {
    let tx = bitcoin::consensus::deserialize(&hex::<Vec<u8>>(tx_hex)?)
        .map_err(|e| Error::Generic(format!("invalid Bitcoin transaction: {e}")))?;
    let fields = p::TapSighashFields::from_transaction(&pledge(pledge_json)?, &tx)?;
    json(&TapSighashFields::from(fields))
}

/// Verify all fields against a finalized receipt ({pledge_static_hash, status,
/// expected_sha_outputs}) and return the BIP341 signing digest in hex.
#[wasm_bindgen(js_name = perpTapSighashDigest)]
pub fn perp_tap_sighash_digest(
    pledge_json: &str,
    fields_json: &str,
    receipt_json: &str,
) -> Result<String, Error> {
    let fields: p::TapSighashFields = parse::<TapSighashFields>(fields_json)?.into();
    let receipt: p::Receipt = parse::<Receipt>(receipt_json)?.into();
    Ok(encoded(
        fields
            .digest(&pledge(pledge_json)?, &receipt)?
            .to_byte_array(),
    ))
}

// Cross pairs and portfolio state

/// Nearest integer with ties away from zero. Both arguments are signed decimal strings.
#[wasm_bindgen(js_name = perpRoundHalfAway)]
pub fn perp_round_half_away(n: &str, d: &str) -> Result<String, Error> {
    Ok(p::round_half_away(decimal(n)?, decimal(d)?)?.to_string())
}

/// Signed entry hedge in sats for a signed base quantity and two USD prices.
/// `decimals` is a canonical decimal string.
#[wasm_bindgen(js_name = perpBtcHedge)]
pub fn perp_btc_hedge(q: &str, base: &str, btc: &str, decimals: &str) -> Result<String, Error> {
    Ok(p::btc_hedge(decimal(q)?, decimal(base)?, decimal(btc)?, decimal(decimals)?)?.to_string())
}

/// Check the exact hedge and half-satoshi quantization bound.
/// `decimals` is a canonical decimal string.
#[wasm_bindgen(js_name = perpVerifyBtcPnl)]
pub fn perp_verify_btc_pnl(
    q: &str,
    hedge: &str,
    base: &str,
    btc: &str,
    decimals: &str,
) -> Result<(), Error> {
    Ok(p::verify_btc_pnl(
        decimal(q)?,
        decimal(hedge)?,
        decimal(base)?,
        decimal(btc)?,
        decimal(decimals)?,
    )?)
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Role {
    Maker,
    Taker,
}

impl From<Role> for p::Role {
    fn from(role: Role) -> Self {
        match role {
            Role::Maker => Self::Maker,
            Role::Taker => Self::Taker,
        }
    }
}

impl From<p::Role> for Role {
    fn from(role: p::Role) -> Self {
        match role {
            p::Role::Maker => Self::Maker,
            p::Role::Taker => Self::Taker,
        }
    }
}

wire!(Fill {
    market_id: u8,
    decimals: u8,
    delta: Decimal<i64>,
    price: Decimal<u64>,
    role: Role,
    funding: Decimal<i128>,
});

/// Rounded taker notional in USD atoms for JSON {market_id, decimals,
/// delta, price, role ("maker" or "taker"), funding}.
#[wasm_bindgen(js_name = perpTakerNotional)]
pub fn perp_taker_notional(fill_json: &str) -> Result<String, Error> {
    Ok(p::Fill::from(parse::<Fill>(fill_json)?)
        .taker_notional()?
        .to_string())
}

/// Pair a base fill with the BTC execution and return both fills in JSON.
#[wasm_bindgen(js_name = perpCrossEntry)]
pub fn perp_cross_entry(
    fill_json: &str,
    btc_price: &str,
    btc_role: &str,
    btc_funding: &str,
) -> Result<String, Error> {
    let role = match btc_role {
        "maker" => p::Role::Maker,
        "taker" => p::Role::Taker,
        _ => return Err(Error::Generic("expected maker or taker".into())),
    };
    let pair = p::Fill::from(parse::<Fill>(fill_json)?).cross_entry(
        decimal(btc_price)?,
        role,
        decimal(btc_funding)?,
    )?;
    json(&pair.map(Fill::from))
}

/// Minimum fee in settlement atoms for a JSON array with one fill per market.
/// An opposite-sign pair with BTC pays 2 bps once on the larger taker notional.
#[wasm_bindgen(js_name = perpMinimumFee)]
pub fn perp_minimum_fee(fills_json: &str, settle_scale: &str) -> Result<String, Error> {
    let fills = list::<_, p::Fill>(parse::<Vec<Fill>>(fills_json)?);
    Ok(p::minimum_fee(&fills, decimal(settle_scale)?)?.to_string())
}

wire!(Level { price: Decimal<u64>, quantity: Decimal<u64> });

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Book {
    bids: Vec<Level>,
    asks: Vec<Level>,
}

fn book(input: &str) -> Result<p::Book<p::Level>, Error> {
    let b: Book = parse(input)?;
    Ok(p::Book {
        bids: list(b.bids),
        asks: list(b.asks),
    })
}

/// Match two best-first USD books with bids and asks of {price, quantity}.
/// Each quote has sats and exact `[numerator, denominator]` pairs for ratio and depth_usd.
/// `decimals` is a canonical decimal string.
#[wasm_bindgen(js_name = perpImpliedBook)]
pub fn perp_implied_book(base_json: &str, btc_json: &str, decimals: &str) -> Result<String, Error> {
    let quotes = p::implied_book(&book(base_json)?, &book(btc_json)?, decimal(decimals)?)?;
    fn side(quotes: Vec<p::Quote>) -> Vec<Value> {
        quotes
            .into_iter()
            .map(|q| {
                json!({
                    "ratio": [q.ratio.0.to_string(), q.ratio.1.to_string()],
                    "sats": q.sats.to_string(),
                    "depth_usd": [q.depth_usd.0.to_string(), q.depth_usd.1.to_string()],
                })
            })
            .collect()
    }
    json(&json!({"bids": side(quotes.bids), "asks": side(quotes.asks)}))
}

wire!(Position {
    market_id: u8,
    quantity: Decimal<i64>,
    entry_price: Decimal<u64>,
    entry_funding: Decimal<i128>,
});

wire!(Auxiliary { balance: Decimal<u64>, price: Decimal<u64> });

wire!(Portfolio {
    state_seq: Decimal<u64>,
    state_time_s: u32,
    min_seq_height: u32,
    trader: Decimal<u64>,
    reserve: Decimal<u64>,
    fees: Decimal<u64>,
    release_bond: Decimal<u64>,
    realized_pnl_usd: Decimal<i128>,
    aux: Vec<Auxiliary> => list,
    pledge: Option<PledgeStatic> => optional,
    positions: Vec<Position> => list,
});

fn portfolio(input: &str) -> Result<p::Portfolio, Error> {
    Ok(parse::<Portfolio>(input)?.into())
}

/// Floored USD PnL for JSON {market_id, quantity, entry_price, entry_funding}.
/// `decimals` is a canonical decimal string.
#[wasm_bindgen(js_name = perpPositionPnl)]
pub fn perp_position_pnl(
    position_json: &str,
    mark: &str,
    funding: &str,
    decimals: &str,
) -> Result<String, Error> {
    let pos: p::Position = parse::<Position>(position_json)?.into();
    Ok(pos
        .pnl(decimal(mark)?, decimal(funding)?, decimal(decimals)?)?
        .to_string())
}

/// Validate state_seq, state_time_s, min_seq_height, the trader, reserve,
/// fees and release_bond partition, realized_pnl_usd, aux, pledge and positions.
#[wasm_bindgen(js_name = perpValidatePortfolio)]
pub fn perp_validate_portfolio(
    state_json: &str,
    total: &str,
    fee_floor: &str,
) -> Result<(), Error> {
    Ok(portfolio(state_json)?.validate(decimal(total)?, decimal(fee_floor)?)?)
}

/// Canonical validated portfolio bytes in hex.
#[wasm_bindgen(js_name = perpEncodePortfolio)]
pub fn perp_encode_portfolio(state_json: &str) -> Result<String, Error> {
    Ok(encoded(portfolio(state_json)?.encode()?))
}

/// Tagged state digest for a genesis hash, vault ID and decimal epoch.
#[wasm_bindgen(js_name = perpPortfolioDigest)]
pub fn perp_portfolio_digest(
    state_json: &str,
    genesis: &str,
    vault_id: &str,
    epoch: &str,
) -> Result<String, Error> {
    Ok(encoded(portfolio(state_json)?.digest(
        hex(genesis)?,
        hex(vault_id)?,
        decimal(epoch)?,
    )?))
}

fn read_signature<'de, D: Deserializer<'de>>(d: D) -> Result<Signature, D::Error> {
    let bytes = Hex::<[u8; 64]>::deserialize(d)?;
    Signature::from_slice(&bytes.0).map_err(serde::de::Error::custom)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Authorization {
    key: Key,
    #[serde(deserialize_with = "read_signature")]
    signature: Signature,
}

fn authorization(input: &str) -> Result<(XOnlyPublicKey, Signature), Error> {
    let auth: Authorization = parse(input)?;
    Ok((auth.key.0, auth.signature))
}

/// Check both epoch signatures. Each authorization is JSON {key, signature}.
#[wasm_bindgen(js_name = perpVerifyPortfolioSignatures)]
pub fn perp_verify_portfolio_signatures(
    state_json: &str,
    genesis: &str,
    vault_id: &str,
    epoch: &str,
    trader_json: &str,
    clearing_json: &str,
) -> Result<(), Error> {
    Ok(portfolio(state_json)?.verify_signatures(
        hex(genesis)?,
        hex(vault_id)?,
        decimal(epoch)?,
        authorization(trader_json)?,
        authorization(clearing_json)?,
    )?)
}

// Own the backing storage for the slices borrowed by Step and RiskContext.
fn read_list<'de, A: Deserialize<'de> + Into<B>, B, D: Deserializer<'de>>(
    d: D,
) -> Result<Vec<B>, D::Error> {
    Ok(list(Vec::<A>::deserialize(d)?))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Step {
    time: u32,
    height: u32,
    #[serde(deserialize_with = "read_list::<Fill, _, _>")]
    fills: Vec<p::Fill>,
    #[serde(deserialize_with = "read_list::<Decimal<u64>, _, _>")]
    aux_prices: Vec<u64>,
    fee: Decimal<u64>,
}

impl Step {
    fn borrow(&self) -> p::Step<'_> {
        p::Step {
            time: self.time,
            height: self.height,
            fills: &self.fills,
            aux_prices: &self.aux_prices,
            fee: self.fee.0,
        }
    }
}

fn opening(input: &str) -> Result<Option<[p::Fill; 2]>, Error> {
    Ok(parse::<Option<[Fill; 2]>>(input)?.map(array))
}

/// Verify exactly two cross legs. Pass JSON null for entry or the authenticated
/// original pair as a JSON array for a close, including after price drift.
#[wasm_bindgen(js_name = perpVerifyCross)]
pub fn perp_verify_cross(step_json: &str, opening_json: &str) -> Result<(), Error> {
    Ok(parse::<Step>(step_json)?
        .borrow()
        .verify_cross(opening(opening_json)?.as_ref())?)
}

/// Apply JSON {time, height, fills, aux_prices, fee} and return the new portfolio.
/// Check synthetic pairing and risk admission separately.
#[wasm_bindgen(js_name = perpApplyStep)]
pub fn perp_apply_step(
    state_json: &str,
    step_json: &str,
    settle_scale: &str,
) -> Result<String, Error> {
    let next =
        portfolio(state_json)?.apply(parse::<Step>(step_json)?.borrow(), decimal(settle_scale)?)?;
    json(&Portfolio::from(next))
}

/// Verify every field of a proposed ordinary transition. Use
/// perpVerifyCrossTransition for synthetic orders.
#[wasm_bindgen(js_name = perpVerifyTransition)]
pub fn perp_verify_transition(
    state_json: &str,
    proposed_json: &str,
    step_json: &str,
    settle_scale: &str,
) -> Result<(), Error> {
    Ok(portfolio(state_json)?.verify_transition(
        &portfolio(proposed_json)?,
        parse::<Step>(step_json)?.borrow(),
        decimal(settle_scale)?,
    )?)
}

/// Verify the complete state and exclusive cross legs together. Pass JSON
/// null for entry or the original two fills for a close.
#[wasm_bindgen(js_name = perpVerifyCrossTransition)]
pub fn perp_verify_cross_transition(
    state_json: &str,
    proposed_json: &str,
    step_json: &str,
    settle_scale: &str,
    opening_json: &str,
) -> Result<(), Error> {
    Ok(portfolio(state_json)?.verify_cross_transition(
        &portfolio(proposed_json)?,
        parse::<Step>(step_json)?.borrow(),
        decimal(settle_scale)?,
        opening(opening_json)?.as_ref(),
    )?)
}

// Format 3 oracle

#[derive(Clone, Serialize, Deserialize)]
#[serde(try_from = "Bytes32", into = "Bytes32")]
struct Key(XOnlyPublicKey);

impl TryFrom<Bytes32> for Key {
    type Error = Error;
    fn try_from(bytes: Bytes32) -> Result<Self, Error> {
        Ok(Self(XOnlyPublicKey::from_slice(&bytes.0)?))
    }
}

impl From<Key> for Bytes32 {
    fn from(key: Key) -> Self {
        Hex(key.0.serialize())
    }
}

impl From<Key> for XOnlyPublicKey {
    fn from(key: Key) -> Self {
        key.0
    }
}

impl From<XOnlyPublicKey> for Key {
    fn from(key: XOnlyPublicKey) -> Self {
        Self(key)
    }
}

wire!(Format3Message {
    key: Key,
    time: u32,
    markets_root: Bytes32,
    seq_no: Decimal<u64>,
    beacon: Bytes32,
});

wire!(MarketId {
    market_id: u8,
    base: Bytes32,
    quote: Bytes32,
    decimals: u8,
});

wire!(MarketLeaf {
    market: MarketId,
    mark: Decimal<u64>,
    twap60: Decimal<u64>,
    funding: Decimal<i128>,
    flags: u8,
});

wire!(MarketProof {
    leaf: MarketLeaf,
    siblings: [Bytes32; 8] => array,
});

/// Validate JSON {key, time, markets_root, seq_no, beacon} and encode the
/// exact 110-byte Format 3 signing preimage as hex.
#[wasm_bindgen(js_name = perpEncodeFormat3)]
pub fn perp_encode_format3(message_json: &str) -> Result<String, Error> {
    Ok(encoded(
        p::Format3Message::from(parse::<Format3Message>(message_json)?).encode()?,
    ))
}

/// Parse and validate a Format 3 preimage in hex and return message JSON.
#[wasm_bindgen(js_name = perpDecodeFormat3)]
pub fn perp_decode_format3(message_hex: &str) -> Result<String, Error> {
    let bytes: [u8; 110] = hex(message_hex)?;
    json(&Format3Message::from(p::Format3Message::decode(&bytes)?))
}

/// Tagged signing digest of a validated Format 3 JSON message.
#[wasm_bindgen(js_name = perpFormat3Digest)]
pub fn perp_format3_digest(message_json: &str) -> Result<String, Error> {
    Ok(encoded(
        p::Format3Message::from(parse::<Format3Message>(message_json)?).digest()?,
    ))
}

/// Check one signature under the embedded key. Committee membership requires perpVerifyQuorum.
#[wasm_bindgen(js_name = perpVerifyFormat3)]
pub fn perp_verify_format3(message_json: &str, signature: &str) -> Result<(), Error> {
    let msg = p::Format3Message::from(parse::<Format3Message>(message_json)?);
    let sig = Signature::from_slice(&hex::<[u8; 64]>(signature)?)?;
    Ok(msg.verify(&Secp256k1::verification_only(), &sig)?)
}

/// Encode JSON {market, mark, twap60, funding, flags} with a nested
/// {market_id, base, quote, decimals} catalog identity.
#[wasm_bindgen(js_name = perpEncodeMarketLeaf)]
pub fn perp_encode_market_leaf(leaf_json: &str) -> Result<String, Error> {
    Ok(encoded(
        p::MarketLeaf::from(parse::<MarketLeaf>(leaf_json)?).encode()?,
    ))
}

/// Decode and validate one 101-byte market preimage in hex.
#[wasm_bindgen(js_name = perpDecodeMarketLeaf)]
pub fn perp_decode_market_leaf(leaf_hex: &str) -> Result<String, Error> {
    let bytes: [u8; 101] = hex(leaf_hex)?;
    json(&MarketLeaf::from(p::MarketLeaf::decode(&bytes)?))
}

/// Read the session_open and feed_halted booleans from a validated market leaf.
#[wasm_bindgen(js_name = perpMarketFlags)]
pub fn perp_market_flags(leaf_json: &str) -> Result<String, Error> {
    let leaf = p::MarketLeaf::from(parse::<MarketLeaf>(leaf_json)?);
    leaf.encode()?;
    json(&json!({"session_open": leaf.session_open(), "feed_halted": leaf.feed_halted()}))
}

/// Reconstruct the root from JSON {leaf, siblings} with eight siblings in leaf-to-root order.
#[wasm_bindgen(js_name = perpMarketRoot)]
pub fn perp_market_root(proof_json: &str) -> Result<String, Error> {
    Ok(encoded(
        p::MarketProof::from(parse::<MarketProof>(proof_json)?).root()?,
    ))
}

/// Check a single proof against a catalog identity and a signed root in hex.
#[wasm_bindgen(js_name = perpVerifyMarketProof)]
pub fn perp_verify_market_proof(
    proof_json: &str,
    expected_json: &str,
    root: &str,
) -> Result<(), Error> {
    let proof = p::MarketProof::from(parse::<MarketProof>(proof_json)?);
    Ok(proof.verify(&parse::<MarketId>(expected_json)?.into(), &hex(root)?)?)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Attestation {
    signer: u8,
    message: Format3Message,
    #[serde(deserialize_with = "read_signature")]
    signature: Signature,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Quorum {
    committee: [Bytes32; 7],
    attestations: [Attestation; 5],
    time_floor: u32,
}

fn quorum(input: &str) -> Result<(p::VerifiedRoots, [[u8; 32]; 5]), Error> {
    let q: Quorum = parse(input)?;
    let attestations = q.attestations.map(|a| p::Attestation {
        signer: a.signer,
        message: a.message.into(),
        signature: a.signature,
    });
    let verified = p::verify_quorum(&array(q.committee), &attestations, q.time_floor)?;
    // VerifiedRoots is opaque. Only expose the exact messages accepted above.
    Ok((verified, attestations.map(|a| a.message.markets_root)))
}

/// Verify JSON {committee, attestations, time_floor} and return five hex roots
/// in signer order as JSON. Supply seven keys and five {signer, message, signature}
/// entries with strictly increasing zero-based signer indices.
#[wasm_bindgen(js_name = perpVerifyQuorum)]
pub fn perp_verify_quorum(quorum_json: &str) -> Result<String, Error> {
    json(&quorum(quorum_json)?.1.map(Hex))
}

/// Verify the quorum and five proofs in signer order against a catalog identity.
/// Returns the component-wise median leaf, including majority flags, as JSON.
#[wasm_bindgen(js_name = perpVerifyMarket)]
pub fn perp_verify_market(
    quorum_json: &str,
    expected_json: &str,
    proofs_json: &str,
) -> Result<String, Error> {
    let expected = parse::<MarketId>(expected_json)?.into();
    let proofs = array(parse::<[MarketProof; 5]>(proofs_json)?);
    let median = quorum(quorum_json)?.0.verify_market(&expected, &proofs)?;
    json(&MarketLeaf::from(median))
}

// Margin and settlement

wire!(MarketRisk {
    median: MarketLeaf,
    imr_bps: u16,
    mmr_bps: u16,
    liq_pen_bps: u16,
});

wire!(AuxRisk {
    market_id: u8,
    decimals: u8,
    init_weight_bps: u16,
    maint_weight_bps: u16,
});

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RiskContext {
    settle_scale: Decimal<u64>,
    settle_total: Decimal<u64>,
    fee_floor: Decimal<u64>,
    liq_bond_atoms: Decimal<u64>,
    #[serde(deserialize_with = "read_list::<AuxRisk, _, _>")]
    aux: Vec<p::AuxRisk>,
    #[serde(deserialize_with = "read_list::<MarketRisk, _, _>")]
    markets: Vec<p::MarketRisk>,
    btc_credit_active: bool,
}

impl RiskContext {
    fn borrow(&self) -> p::RiskContext<'_> {
        p::RiskContext {
            settle_scale: self.settle_scale.0,
            settle_total: self.settle_total.0,
            fee_floor: self.fee_floor.0,
            liq_bond_atoms: self.liq_bond_atoms.0,
            aux: &self.aux,
            markets: &self.markets,
            btc_credit_active: self.btc_credit_active,
        }
    }
}

wire!(Valuation {
    pnl: Decimal<i128>,
    raw_collateral: Decimal<u128>,
    raw_equity: Decimal<i128>,
    initial_equity: Decimal<i128>,
    maintenance_equity: Decimal<i128>,
    im: Decimal<u128>,
    mm: Decimal<u128>,
    penalty: Decimal<u128>,
});

wire!(Sweep {
    senior: Decimal<u64>,
    slack_usd: Decimal<u128>,
    junior: Decimal<u64>,
    trader: Decimal<u64>,
    clearing: Decimal<u64>,
    drip: Decimal<u64>,
});

wire!(Waterfall {
    t_out: Decimal<u64>,
    l_out: Decimal<u64>,
    f_drip_out: Decimal<u64>,
    e_rel_out: Decimal<u64>,
    settle: Sweep,
    aux: Vec<Sweep> => list,
    receipt: Option<Receipt> => optional,
    btc_outputs: Vec<Output> => list,
});

/// Evaluate "mark" or "twap60" and return PnL, collateral, equity, IM, MM
/// and penalty as USD atom strings. Risk JSON contains settle_scale, settle_total,
/// fee_floor, liq_bond_atoms, aux, markets and btc_credit_active. Supply verified
/// medians and catalog rates in ascending market order.
#[wasm_bindgen(js_name = perpEvaluate)]
pub fn perp_evaluate(risk_json: &str, state_json: &str, kind: &str) -> Result<String, Error> {
    let kind = match kind {
        "mark" => p::PriceKind::Mark,
        "twap60" => p::PriceKind::Twap60,
        _ => return Err(Error::Generic("expected mark or twap60".into())),
    };
    let v = parse::<RiskContext>(risk_json)?
        .borrow()
        .evaluate(&portfolio(state_json)?, kind)?;
    json(&Valuation::from(v))
}

/// Apply an authorized step and check the resulting exposure and margin limits.
/// Callers must check synthetic cross-pair rules separately via `perpVerifyCross`.
#[wasm_bindgen(js_name = perpAdmit)]
pub fn perp_admit(risk_json: &str, state_json: &str, step_json: &str) -> Result<String, Error> {
    let next = parse::<RiskContext>(risk_json)?
        .borrow()
        .admit(&portfolio(state_json)?, parse::<Step>(step_json)?.borrow())?;
    json(&Portfolio::from(next))
}

/// True only for a maintenance breach on both mark and TWAP.
#[wasm_bindgen(js_name = perpIsLiquidatable)]
pub fn perp_is_liquidatable(risk_json: &str, state_json: &str) -> Result<bool, Error> {
    Ok(parse::<RiskContext>(risk_json)?
        .borrow()
        .is_liquidatable(&portfolio(state_json)?)?)
}

/// Compute "finalize", "liquidation" or "oracle_halt_recover" payouts, sweeps,
/// receipt and Bitcoin outputs as JSON. Supply expiry from the current receipt
/// as `"true"` or `"false"`.
#[wasm_bindgen(js_name = perpWaterfall)]
pub fn perp_waterfall(
    risk_json: &str,
    state_json: &str,
    path: &str,
    seize_expired: &str,
) -> Result<String, Error> {
    let path = match path {
        "finalize" => p::ExitPath::Finalize,
        "liquidation" => p::ExitPath::Liquidation,
        "oracle_halt_recover" => p::ExitPath::OracleHaltRecover,
        _ => return Err(Error::Generic("invalid exit path".into())),
    };
    let w = parse::<RiskContext>(risk_json)?.borrow().waterfall(
        &portfolio(state_json)?,
        path,
        strict_bool(seize_expired)?,
    )?;
    json(&Waterfall::from(w))
}

#[cfg(test)]
mod tests {
    use super::*;
    use bitcoin::{
        absolute::LockTime,
        consensus::encode::serialize_hex,
        secp256k1::{Keypair, Message, SecretKey},
        transaction::Version,
        Sequence, Transaction, TxIn,
    };

    const TIME: u32 = 1_798_000_000;
    const WIDE: &str = "9007199254740993";

    fn value(result: Result<String, Error>) -> Value {
        parse(&result.unwrap()).unwrap()
    }

    fn keypair(n: u8) -> Keypair {
        Keypair::from_secret_key(&Secp256k1::new(), &SecretKey::from_slice(&[n; 32]).unwrap())
    }

    fn key(n: u8) -> String {
        keypair(n).x_only_public_key().0.to_string()
    }

    fn sign(n: u8, digest: &str) -> String {
        Secp256k1::new()
            .sign_schnorr_no_aux_rand(&Message::from_digest(hex(digest).unwrap()), &keypair(n))
            .to_string()
    }

    fn committee() -> Vec<String> {
        (1..=7).map(key).collect()
    }

    fn vault() -> Value {
        json!({
            "vault_id": "11".repeat(32),
            "reg_outpoint": {
                "txid": "f4280bb36de0a21b204d40f2eb8b1965b06224f3fc4ee9de48a8828ec947a005",
                "vout": 0
            },
            "trader": key(8), "clearing": key(9), "oracles": committee(),
            "h_rel": "55".repeat(32), "h_btc_longstop": 954400
        })
    }

    fn registration() -> Value {
        let v = vault();
        let info = value(perp_vault_spend_info(&v.to_string()));
        json!({
            "vault": v,
            "btc_outpoint": {"txid": "12".repeat(31) + "34", "vout": 3},
            "coin": {"value":"250000", "script_pubkey":info["script_pubkey"]},
            "clearing_btc_spk":"51","h_fund":950000,
            "initial_price":"100000000","settle_scale":"1"
        })
    }

    #[test]
    fn wire_order_and_taproot_paths() {
        let constants = value(perp_vault_constants());
        assert_eq!(constants["nums"], encoded(p::NUMS));
        assert_eq!(constants["p2tr_dust"], "330");
        let mut v = vault();
        let outpoint = v["reg_outpoint"].to_string();
        assert_eq!(
            perp_pledge_token_asset(&outpoint).unwrap(),
            "3385cd0bdab47ddf8ac10686cc8b01f5da6fbac32b0bc426c0b563d81808d6dc"
        );
        assert!(perp_pledge_token_asset(&outpoint.replace("f428", "F428")).is_err());
        let info = value(perp_vault_spend_info(&v.to_string()));
        assert_eq!(info["seizure_cutoff"], 954112);
        assert_eq!(
            info["script_pubkey"],
            format!("5120{}", info["q_vault_btc"].as_str().unwrap())
        );
        assert_eq!(info["l_liquidate"]["script"].as_str().unwrap().len(), 828);
        for (name, len) in [("l_reclaim", 65), ("l_longstop", 97), ("l_liquidate", 97)] {
            assert_eq!(info[name]["control_block"].as_str().unwrap().len(), 2 * len);
        }
        let csv = value(perp_p2tr_csv144(&key(8)));
        assert_eq!(
            csv["script_pubkey"],
            format!("5120{}", csv["output_key"].as_str().unwrap())
        );
        assert_eq!(csv["leaf"]["control_block"].as_str().unwrap().len(), 66);
        for bad in [
            "00".repeat(32),
            "a".repeat(63),
            "gg".repeat(32),
            key(8).to_uppercase(),
        ] {
            assert!(perp_p2tr_csv144(&bad).is_err());
        }
        v["oracles"][2] = v["oracles"][1].clone();
        assert!(perp_vault_spend_info(&v.to_string()).is_err());
    }

    #[test]
    fn registration_commitments_and_dust() {
        assert_eq!(
            perp_minimum_release_bond("250000", "100000000", "1").unwrap(),
            "10000000000"
        );
        assert!(perp_minimum_release_bond("1", "1", "10").is_err());
        let mut reg = registration();
        let pledge = perp_register_pledge(&reg.to_string()).unwrap();
        reg["coin"]["script_pubkey"] = json!("51");
        assert!(perp_register_pledge(&reg.to_string()).is_err());
        let info = value(perp_validate_pledge(&pledge));
        assert_eq!(
            info["sqp1"],
            format!("6a2453515031{}", info["hash"].as_str().unwrap())
        );
        let bytes = info["encoding"].as_str().unwrap();
        assert_eq!(perp_decode_pledge(bytes).unwrap(), pledge);
        assert!(perp_decode_pledge(&format!("{bytes}00")).is_err());
        assert!(perp_decode_pledge("01").is_err());
        assert!(perp_validate_pledge(&pledge.replace("250000", "49999")).is_err());
        assert!(perp_liquidation_outputs(&pledge, "250001", "false").is_err());
        assert!(perp_liquidation_outputs(&pledge, "330", "1").is_err());
        assert_eq!(
            perp_liquidation_outputs(&pledge, "329", "false").unwrap(),
            "[]"
        );
        assert_eq!(
            perp_liquidation_outputs(&pledge, "330", "true").unwrap(),
            "[]"
        );
        let dust = value(perp_liquidation_outputs(&pledge, "249671", "false"));
        assert_eq!(dust, json!([{"value":"250000","script_pubkey":"51"}]));
    }

    #[test]
    fn certified_parent_and_receipt() {
        let pledge = perp_register_pledge(&registration().to_string()).unwrap();
        let p = super::pledge(&pledge).unwrap();
        let mut tx = Transaction {
            version: Version(3),
            lock_time: LockTime::from_consensus(954112),
            input: vec![TxIn {
                previous_output: p.btc_outpoint,
                sequence: Sequence(0xffff_fffd),
                ..Default::default()
            }],
            output: p.liquidation_outputs(200000, false).unwrap(),
        };
        let outputs = perp_liquidation_outputs(&pledge, "200000", "false").unwrap();
        let hash = perp_sha_outputs(&outputs).unwrap();
        assert_eq!(hash, encoded(p::sha_outputs(&tx.output)));
        assert!(perp_sha_outputs(r#"[{"value":100,"script_pubkey":"51"}]"#).is_err());
        let fields = perp_tap_sighash_fields(&pledge, &serialize_hex(&tx)).unwrap();
        let mut receipt = json!({"status":2, "pledge_static_hash":encoded(p.hash().unwrap()), "expected_sha_outputs":hash});
        let digest = perp_tap_sighash_digest(&pledge, &fields, &receipt.to_string()).unwrap();
        let expected = p::TapSighashFields::from_transaction(&p, &tx)
            .unwrap()
            .digest(&p, &parse::<Receipt>(&receipt.to_string()).unwrap().into())
            .unwrap();
        assert_eq!(digest, encoded(expected.to_byte_array()));
        let mut bad: Value = parse(&fields).unwrap();
        bad["input_index"] = json!(1);
        assert!(perp_tap_sighash_digest(&pledge, &bad.to_string(), &receipt.to_string()).is_err());
        receipt["status"] = json!(1);
        assert!(perp_tap_sighash_digest(&pledge, &fields, &receipt.to_string()).is_err());
        tx.output.reverse();
        assert!(perp_tap_sighash_fields(&pledge, &serialize_hex(&tx)).is_err());
        assert!(perp_tap_sighash_fields(&pledge, "0102").is_err());
    }

    fn fill(id: u8, delta: &str, price: &str) -> Value {
        json!({"market_id":id, "decimals":8, "delta":delta, "price":price, "role":"taker", "funding":"0"})
    }

    #[test]
    fn strict_integer_boundaries() {
        for bad in [
            "",
            "+1",
            " 1",
            "1 ",
            "1.0",
            "1e2",
            "0x1",
            "--1",
            "1\n",
            "170141183460469231731687303715884105728",
        ] {
            assert!(perp_round_half_away(bad, "1").is_err());
            assert!(perp_taker_notional(&fill(1, bad, "1").to_string()).is_err());
        }
        assert_eq!(
            perp_round_half_away(&i128::MIN.to_string(), "1").unwrap(),
            i128::MIN.to_string()
        );
        assert_eq!(
            perp_round_half_away(&i128::MAX.to_string(), "1").unwrap(),
            i128::MAX.to_string()
        );
        assert!(perp_round_half_away("1", "0").is_err());
        assert!(perp_btc_hedge("9223372036854775808", "1", "1", "8").is_err());
        assert!(perp_btc_hedge("1", "1", "1", "264").is_err());
        assert!(perp_btc_hedge("1", "1", "1", "08").is_err());
        assert!(perp_btc_hedge("1", "1", "1", "8.9").is_err());
        assert!(perp_btc_hedge("-0", "1", "1", "8").is_err());
        for bad in ["-1", "+1", "18446744073709551616"] {
            assert!(perp_minimum_release_bond(bad, "1", "1").is_err());
        }
        for field in ["price", "delta", "funding"] {
            let mut f = fill(1, "1", "1");
            f[field] = json!(1);
            assert!(perp_taker_notional(&f.to_string()).is_err());
        }
        assert_eq!(
            perp_taker_notional(&fill(1, "100000000", WIDE).to_string()).unwrap(),
            WIDE
        );
    }

    #[test]
    fn half_sat_hedges_and_single_fee() {
        for (q, h) in [("1", "-1"), ("-1", "1")] {
            assert_eq!(perp_btc_hedge(q, "1", "2", "8").unwrap(), h);
            perp_verify_btc_pnl(q, h, "1", "2", "8").unwrap();
            assert!(perp_verify_btc_pnl(q, "0", "1", "2", "8").is_err());
            assert!(perp_verify_btc_pnl(q, h, "1", "2", "264").is_err());
        }
        assert_eq!(perp_btc_hedge("1", "1", "3", "8").unwrap(), "0");
        assert!(perp_cross_entry(&fill(1, "1", "1").to_string(), "3", "maker", "0").is_err());
        let a = fill(1, "100000000", "100000000");
        let b = fill(0, "-50000000", "200000000");
        let fills = perp_cross_entry(&a.to_string(), "200000000", "taker", "0").unwrap();
        assert_eq!(parse::<Value>(&fills).unwrap(), json!([a, b]));
        assert_eq!(perp_minimum_fee(&fills, "1").unwrap(), "20000");
        assert_eq!(perp_minimum_fee(&fills, "100").unwrap(), "200");
        assert!(perp_minimum_fee(&json!([a, a]).to_string(), "1").is_err());
        let same = json!([a, fill(0, "50000000", "200000000")]);
        assert_eq!(perp_minimum_fee(&same.to_string(), "1").unwrap(), "40000");
        let drifted = json!([fill(1, "-100000000", "9999"), fill(0, "50000000", "20000")]);
        assert_eq!(perp_minimum_fee(&drifted.to_string(), "1").unwrap(), "2");
    }

    #[test]
    fn implied_depth_and_directional_rounding() {
        let book = |b, a| {
            json!({"bids":[{"price":b,"quantity":"2"}],"asks":[{"price":a,"quantity":"3"}]})
                .to_string()
        };
        let btc = book("3", "6");
        let result = value(perp_implied_book(&book("1", "2"), &btc, "8"));
        assert_eq!(
            result["bids"][0],
            json!({"ratio":["1","6"],"sats":"16666666","depth_usd":["2","100000000"]})
        );
        assert_eq!(result["asks"][0]["sats"], "66666667");
        assert!(perp_implied_book(&book("3", "2"), &btc, "8").is_err());
        assert!(perp_implied_book("{}", &btc, "8").is_err());
    }

    fn state() -> Value {
        json!({
            "state_seq":WIDE, "state_time_s":TIME, "min_seq_height":1,
            "trader":"100", "reserve":"900", "fees":"0", "release_bond":"0",
            "realized_pnl_usd":"0","aux":[], "pledge":null,"positions":[]
        })
    }

    fn step(fills: Value, fee: &str) -> Value {
        json!({"time":TIME,"height":2,"fills":fills,"aux_prices":[],"fee":fee})
    }

    #[test]
    fn state_authorization_binds_epoch_and_both_keys() {
        let s = state().to_string();
        perp_validate_portfolio(&s, "1000", "0").unwrap();
        assert!(perp_validate_portfolio(&s, "1000", "1").is_err());
        assert!(perp_encode_portfolio(&s.replace(WIDE, "18446744073709551616")).is_err());
        assert!(perp_encode_portfolio(&s)
            .unwrap()
            .starts_with("0100000000002000"));
        let (g, v) = ("01".repeat(32), "02".repeat(32));
        let digest = perp_portfolio_digest(&s, &g, &v, WIDE).unwrap();
        assert!(perp_portfolio_digest(&s, &g, "00", WIDE).is_err());
        let auth = |n| json!({"key":key(n),"signature":sign(n,&digest)}).to_string();
        let (t, c) = (auth(8), auth(9));
        perp_verify_portfolio_signatures(&s, &g, &v, WIDE, &t, &c).unwrap();
        assert!(perp_verify_portfolio_signatures(&s, &g, &v, "1", &t, &c).is_err());
        let bad = c.replace(&key(9), &key(7));
        assert!(perp_verify_portfolio_signatures(&s, &g, &v, WIDE, &t, &bad).is_err());
    }

    #[test]
    fn exclusive_entry_and_drifted_close() {
        let s = state().to_string();
        let fills = json!([
            fill(1, "100000000", "100000"),
            fill(0, "-50000000", "200000")
        ]);
        let open = step(fills.clone(), "20").to_string();
        perp_verify_cross(&open, "null").unwrap();
        let next = perp_apply_step(&s, &open, "1").unwrap();
        perp_verify_transition(&s, &next, &open, "1").unwrap();
        perp_verify_cross_transition(&s, &next, &open, "1", "null").unwrap();
        let mut proposed: Value = parse(&next).unwrap();
        assert_eq!(proposed["state_seq"], "9007199254740994");
        assert_eq!(proposed["trader"], "80");
        assert_eq!(proposed["positions"][0]["quantity"], "-50000000");
        proposed["fees"] = json!("21");
        assert!(perp_verify_transition(&s, &proposed.to_string(), &open, "1").is_err());
        assert!(perp_apply_step(&s, &step(fills.clone(), "19").to_string(), "1").is_err());

        let close = step(
            json!([
                fill(0, "50000000", "240000"),
                fill(1, "-100000000", "110000")
            ]),
            "24",
        )
        .to_string();
        let closed = perp_apply_step(&next, &close, "1").unwrap();
        perp_verify_cross_transition(&next, &closed, &close, "1", &fills.to_string()).unwrap();
        assert!(perp_verify_cross_transition(&next, &closed, &close, "1", "null").is_err());
        let closed: Value = parse(&closed).unwrap();
        assert_eq!(closed["positions"], json!([]));
        assert_eq!(closed["realized_pnl_usd"], "-10000");
        for bad in [
            json!([fills[0]]),
            json!([fills[0], fills[1], fill(3, "1", "1")]),
            json!([fills[0], fill(0, "50000000", "200000")]),
            json!([fills[0], fill(3, "-50000000", "200000")]),
        ] {
            let step = step(bad, "50").to_string();
            assert!(perp_verify_cross(&step, "null").is_err());
            let proposed = perp_apply_step(&s, &step, "1").unwrap();
            assert!(perp_verify_cross_transition(&s, &proposed, &step, "1", "null").is_err());
        }
    }

    fn leaf(id: u8, decimals: u8, mark: &str) -> Value {
        json!({
            "market":{"market_id":id, "base":"11".repeat(32),"quote":"22".repeat(32),"decimals":decimals},
            "mark":mark,"twap60":mark,"funding":"0","flags":1
        })
    }

    fn proof() -> Value {
        let mut l = leaf(8, 6, "10000000000");
        l["funding"] = json!("-123456789");
        let siblings: Vec<_> = (0..8).map(|i| encoded([i; 32])).collect();
        json!({"leaf":l,"siblings":siblings})
    }

    #[test]
    fn format3_and_market_reference_vectors() {
        let mut msg = json!({"key":"aa".repeat(32),"time":TIME,"markets_root":"bb".repeat(32),
            "seq_no":"42","beacon":"cc".repeat(32)});
        let preimage = perp_encode_format3(&msg.to_string()).unwrap();
        assert_eq!(preimage.len(), 220);
        assert_eq!(value(perp_decode_format3(&preimage)), msg);
        assert_eq!(
            perp_format3_digest(&msg.to_string()).unwrap(),
            "71bfd7db4d39d58e96acedc7353b34a22c9693b9be5afb77d9de8d47eab2e0ff"
        );
        assert!(perp_decode_format3(&format!("{preimage}00")).is_err());
        msg["seq_no"] = json!(42);
        assert!(perp_encode_format3(&msg.to_string()).is_err());
        msg["seq_no"] = json!(WIDE);
        msg["beacon"] = json!("00".repeat(32));
        assert!(perp_format3_digest(&msg.to_string()).is_err());

        let mut p = proof();
        let leaf = p["leaf"].to_string();
        let preimage = perp_encode_market_leaf(&leaf).unwrap();
        assert_eq!(preimage.len(), 202);
        assert_eq!(value(perp_decode_market_leaf(&preimage)), p["leaf"]);
        assert!(perp_decode_market_leaf(&preimage[2..]).is_err());
        assert_eq!(
            value(perp_market_flags(&leaf)),
            json!({"session_open":true,"feed_halted":false})
        );
        let root = perp_market_root(&p.to_string()).unwrap();
        assert_eq!(
            root,
            "a040bc78c1bdb80b288627e93b3a36a6f60350d72d6099440021e8107f6f8cf8"
        );
        let expected = p["leaf"]["market"].to_string();
        perp_verify_market_proof(&p.to_string(), &expected, &root).unwrap();
        assert!(perp_verify_market_proof(&p.to_string(), &expected, &"00".repeat(32)).is_err());
        p["siblings"][0] = json!("FF".repeat(32));
        assert!(perp_market_root(&p.to_string()).is_err());
        p["leaf"]["flags"] = json!(4);
        assert!(perp_encode_market_leaf(&p["leaf"].to_string()).is_err());
        assert!(perp_market_flags(&p["leaf"].to_string()).is_err());
    }

    #[test]
    fn signed_quorum_and_market_medians() {
        let mut proofs = Vec::new();
        let mut attestations = Vec::new();
        let mut roots = Vec::new();
        for (i, signer) in [0u8, 1, 3, 4, 6].into_iter().enumerate() {
            let mut proof = proof();
            proof["leaf"]["mark"] = json!((100 + i).to_string());
            proof["leaf"]["funding"] = json!([-2, 0, -3, 9, -1][i].to_string());
            proof["leaf"]["flags"] = json!([1, 3, 0, 2, 2][i]);
            let root = perp_market_root(&proof.to_string()).unwrap();
            let msg = json!({"key":key(signer+1),"time":TIME+30*i as u32,"markets_root":root,
                "seq_no":u64::MAX.to_string(),"beacon":"cc".repeat(32)});
            let digest = perp_format3_digest(&msg.to_string()).unwrap();
            let signature = sign(signer + 1, &digest);
            perp_verify_format3(&msg.to_string(), &signature).unwrap();
            assert!(perp_verify_format3(&msg.to_string(), &signature[..126]).is_err());
            proofs.push(proof);
            roots.push(root);
            attestations.push(json!({"signer":signer,"message":msg,"signature":signature}));
        }
        let q = json!({"committee":committee(),"attestations":attestations,"time_floor":TIME});
        assert_eq!(value(perp_verify_quorum(&q.to_string())), json!(roots));
        let expected = proofs[0]["leaf"]["market"].to_string();
        let median = value(perp_verify_market(
            &q.to_string(),
            &expected,
            &json(&proofs).unwrap(),
        ));
        assert_eq!(median["mark"], "102");
        assert_eq!(median["funding"], "-1");
        assert_eq!(median["flags"], 2);
        let mut bad = q.clone();
        bad["attestations"][2]["message"]["seq_no"] = json!("2");
        assert!(perp_verify_quorum(&bad.to_string()).is_err());
        assert!(perp_verify_market(&bad.to_string(), &expected, &json(&proofs).unwrap()).is_err());
        proofs.swap(0, 1);
        assert!(perp_verify_market(&q.to_string(), &expected, &json(&proofs).unwrap()).is_err());
        let mut bad = q.clone();
        bad["attestations"][1] = bad["attestations"][0].clone();
        assert!(perp_verify_quorum(&bad.to_string()).is_err());
        let mut bad = q.clone();
        bad["time_floor"] = json!(TIME + 1);
        assert!(perp_verify_quorum(&bad.to_string()).is_err());
        let mut bad = q;
        bad["attestations"].as_array_mut().unwrap().pop();
        assert!(perp_verify_quorum(&bad.to_string()).is_err());
    }

    fn risk(median: Value) -> Value {
        json!({
            "settle_scale":"1", "settle_total":"1000", "fee_floor":"0", "liq_bond_atoms":"1000",
            "aux":[], "btc_credit_active":false,
            "markets":[{"median":median,"imr_bps":1000,"mmr_bps":500,"liq_pen_bps":100}]
        })
    }

    fn assert_conserved(w: &Value, total: u64) {
        let amount = |v: &Value| v.as_str().unwrap().parse::<u64>().unwrap();
        let sum: u64 = ["t_out", "l_out", "f_drip_out", "e_rel_out"]
            .iter()
            .map(|k| amount(&w[k]))
            .sum();
        assert_eq!(sum, total);
        for sweep in std::iter::once(&w["settle"]).chain(w["aux"].as_array().unwrap()) {
            assert_eq!(
                amount(&sweep["senior"]) + amount(&sweep["junior"]),
                amount(&sweep["clearing"]) + amount(&sweep["drip"])
            );
            assert!(sweep["slack_usd"].is_string());
        }
    }

    #[test]
    fn valuation_preserves_wide_signed_and_unsigned_amounts() {
        let mut s = state();
        s["positions"] = json!([{
            "market_id":25, "quantity":"-10000000000000000",
            "entry_price":"1", "entry_funding":"0"
        }]);
        let price = "10000000000000000";
        let r = risk(leaf(25, 0, price)).to_string();
        let mark = value(perp_evaluate(&r, &s.to_string(), "mark"));
        assert_eq!(mark["pnl"], "-99999999999999990000000000000000");
        assert_eq!(mark["im"], "10000000000000000000000000000000");
        s["positions"][0]["entry_funding"] = json!(0);
        assert!(perp_evaluate(&r, &s.to_string(), "mark").is_err());
        assert!(perp_validate_portfolio("{", "1000", "0").is_err());
    }

    #[test]
    fn admission_and_margin_breach_on_both_series() {
        let mut r = risk(leaf(25, 0, "1000"));
        let mut f = fill(25, "1", "1000");
        f["decimals"] = json!(0);
        let step = step(json!([f]), "0").to_string();
        let next = perp_admit(&r.to_string(), &state().to_string(), &step).unwrap();
        let mut s: Value = parse(&next).unwrap();
        let pos = s["positions"][0].to_string();
        assert_eq!(perp_position_pnl(&pos, "1000", "1", "0").unwrap(), "-1");
        assert!(perp_position_pnl(&pos, "0", "0", "0").is_err());
        r["markets"][0]["median"]["flags"] = json!(3);
        assert!(perp_admit(&r.to_string(), &state().to_string(), &step).is_err());
        let mark = value(perp_evaluate(&r.to_string(), &next, "mark"));
        assert_eq!(
            mark,
            json!({"pnl":"0","raw_collateral":"100","raw_equity":"100",
            "initial_equity":"100","maintenance_equity":"100","im":"100","mm":"50","penalty":"10"})
        );
        assert!(perp_evaluate(&r.to_string(), &next, "spot").is_err());
        s["trader"] = json!("49");
        s["reserve"] = json!("951");
        let s = s.to_string();
        let breach = r.to_string();
        assert!(perp_is_liquidatable(&breach, &s).unwrap());
        r["markets"][0]["median"]["twap60"] = json!("1100");
        assert_eq!(
            value(perp_evaluate(&r.to_string(), &s, "twap60"))["pnl"],
            "100"
        );
        assert!(!perp_is_liquidatable(&r.to_string(), &s).unwrap());
        assert!(perp_waterfall(&r.to_string(), &s, "liquidation", "false").is_err());
        let w = value(perp_waterfall(&breach, &s, "liquidation", "false"));
        assert_conserved(&w, 2000);
        assert_eq!(w["t_out"], "39");
        assert_eq!(w["l_out"], "1959");
        assert_eq!(w["f_drip_out"], "2");
        assert_eq!(w["settle"]["junior"], "10");
        r["settle_total"] = json!(1000);
        assert!(perp_is_liquidatable(&r.to_string(), &s).is_err());
    }

    #[test]
    fn settlement_auxiliary_and_bitcoin_conservation() {
        let mut r = risk(leaf(0, 8, "100000000"));
        r["settle_total"] = json!("10000001000");
        r["aux"] =
            json!([{"market_id":0,"decimals":8,"init_weight_bps":8000,"maint_weight_bps":9000}]);
        let mut s = state();
        s["aux"] = json!([{"balance":"50","price":"100000000"}]);
        s["pledge"] = value(perp_register_pledge(&registration().to_string()));
        s["release_bond"] = json!("10000000000");
        s["realized_pnl_usd"] = json!("-1150");
        let s = s.to_string();
        let w = value(perp_waterfall(&r.to_string(), &s, "finalize", "false"));
        assert_conserved(&w, 10_000_001_000);
        assert_eq!(w["aux"][0]["senior"], "50");
        assert_eq!(w["aux"][0]["trader"], "0");
        assert_eq!(w["receipt"]["status"], 2);
        assert_eq!(
            w["receipt"]["expected_sha_outputs"],
            perp_sha_outputs(&w["btc_outputs"].to_string()).unwrap()
        );
        assert_eq!(w["btc_outputs"][0]["value"], "1000");
        assert_eq!(w["btc_outputs"][1]["value"], "249000");
        assert_eq!(w["e_rel_out"], "0");
        for (path, expired) in [("oracle_halt_recover", "false"), ("finalize", "true")] {
            let release = value(perp_waterfall(&r.to_string(), &s, path, expired));
            assert_conserved(&release, 10_000_001_000);
            assert_eq!(release["receipt"]["status"], 1);
            assert_eq!(release["e_rel_out"], "10000000000");
            assert_eq!(release["btc_outputs"], json!([]));
        }
        assert!(perp_waterfall(&r.to_string(), &s, "other", "true").is_err());
        assert!(perp_waterfall(&r.to_string(), &s, "finalize", "").is_err());
    }
}
