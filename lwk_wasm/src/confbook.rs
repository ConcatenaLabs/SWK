//! SeqDEX confidential book and passive Bitcoin orders. Structured arguments and
//! results are JSON text with the field names of `lwk_wollet::confbook`. All
//! 64-bit integers are decimal strings. Smaller integers are JSON numbers.
//! Verification failures throw LwkError. All bytes, including txids and asset
//! IDs, are lowercase hex in wire order, and scalars are big-endian.
//! Commitments and output fields keep their transaction encodings.
//! Callers authenticate offers, chain constants, previous outputs and finality.

use std::collections::BTreeMap;

use serde::{de::Error as _, Deserialize, Deserializer, Serialize};
use serde_json::{json, Value};
use wasm_bindgen::prelude::*;

use lwk_wollet::{
    bitcoin::hex::DisplayHex,
    confbook as p,
    elements::{
        confidential::{self, Asset, Nonce},
        encode::{deserialize, Decodable},
        secp256k1_zkp::{Generator, PedersenCommitment},
        Script, TxOut, TxOutWitness,
    },
};

use crate::perp::{encoded, json, list, parse, wire, Bytes32, Decimal, Hex, OutPoint};
use crate::Error;

impl From<p::ConfbookError> for Error {
    fn from(e: p::ConfbookError) -> Self {
        Error::Generic(e.to_string())
    }
}

impl From<Hex<Vec<u8>>> for Script {
    fn from(s: Hex<Vec<u8>>) -> Self {
        Self::from(s.0)
    }
}

impl From<Script> for Hex<Vec<u8>> {
    fn from(s: Script) -> Self {
        Self(s.into_bytes())
    }
}

/// A transaction field in its consensus encoding.
struct Consensus<T>(T);

impl<'de, T: Decodable> Deserialize<'de> for Consensus<T> {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let bytes = Hex::<Vec<u8>>::deserialize(d)?;
        deserialize(&bytes.0).map(Self).map_err(D::Error::custom)
    }
}

/// The asset, value and nonce fields and the script of an output.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TxOutput {
    asset: Consensus<Asset>,
    value: Consensus<confidential::Value>,
    nonce: Consensus<Nonce>,
    script_pubkey: Hex<Vec<u8>>,
}

impl From<TxOutput> for TxOut {
    fn from(o: TxOutput) -> Self {
        Self {
            asset: o.asset.0,
            value: o.value.0,
            nonce: o.nonce.0,
            script_pubkey: o.script_pubkey.into(),
            witness: TxOutWitness::default(),
        }
    }
}

// Burn proofs

/// Verify the 130-byte proof that an output burns exactly `v` of the fee credit.
///
/// Statement JSON is {genesis, burn_vout, v, fee_credit, output}. The output is
/// {asset, value, nonce, script_pubkey}, with the first three fields in their
/// consensus encoding: a 33-byte asset and value commitment and a null nonce.
/// The script must be OP_RETURN alone. Take genesis and fee_credit from the local
/// chain configuration, and v from the quote.
#[wasm_bindgen(js_name = verifyFeeCreditBurnProof)]
pub fn verify_fee_credit_burn_proof(statement_json: &str, proof: &[u8]) -> Result<(), Error> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Statement {
        genesis: Bytes32,
        burn_vout: u32,
        v: Decimal<u64>,
        fee_credit: Bytes32,
        output: TxOutput,
    }
    let s: Statement = parse(statement_json)?;
    let statement = p::BurnStatement::from_tx_out(
        s.genesis.0,
        s.burn_vout,
        s.v.0,
        s.fee_credit.0,
        &s.output.into(),
    )?;
    Ok(statement.verify(&p::BurnProof::from_slice(proof)?)?)
}

// Same-chain swaps

wire!(Amount {
    asset: Bytes32,
    value: Decimal<u64>,
    supervised: bool,
});

wire!(Opening {
    s: Bytes32,
    r: Bytes32,
});

wire!(Payment {
    amount: Amount,
    script: Hex<Vec<u8>>,
    taker: bool,
});

wire!(Quote {
    genesis: Bytes32,
    fee_credit: Bytes32,
    quote_asset: Bytes32,
    maker: Payment,
    taker: Payment,
});

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ElementsCommitment {
    asset: Consensus<Generator>,
    value: Consensus<PedersenCommitment>,
}

#[derive(Deserialize)]
#[serde(try_from = "ElementsCommitment")]
struct Commitment(p::Commitment);

impl TryFrom<ElementsCommitment> for Commitment {
    type Error = p::ConfbookError;

    fn try_from(c: ElementsCommitment) -> Result<Self, p::ConfbookError> {
        p::Commitment::from_elements(&c.asset.0, &c.value.0).map(Self)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Coin {
    amount: Amount,
    commitment: Option<Commitment>,
}

impl From<Coin> for p::Coin {
    fn from(c: Coin) -> Self {
        Self {
            amount: c.amount.into(),
            commitment: c.commitment.map(|c| c.0),
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SwapInput {
    previous: OutPoint,
    coin: Coin,
    taker: bool,
    opening: Option<Opening>,
}

impl From<SwapInput> for p::SwapInput {
    fn from(i: SwapInput) -> Self {
        Self {
            input: p::Input {
                previous: i.previous.into(),
                coin: i.coin.into(),
            },
            taker: i.taker,
            opening: i.opening.map(Into::into),
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SwapRequest {
    inputs: Vec<SwapInput>,
    outputs: Vec<Payment>,
    maker_receive: u32,
    taker_receive: u32,
    burn_vout: u32,
    v: Decimal<u64>,
}

impl From<SwapRequest> for p::SwapRequest {
    fn from(r: SwapRequest) -> Self {
        Self {
            inputs: list(r.inputs),
            outputs: list(r.outputs),
            maker_receive: r.maker_receive,
            taker_receive: r.taker_receive,
            burn_vout: r.burn_vout,
            v: r.v.0,
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Output {
    coin: Coin,
    script: Hex<Vec<u8>>,
    nonce: Consensus<Nonce>,
}

impl From<Output> for p::Output {
    fn from(o: Output) -> Self {
        Self {
            coin: o.coin.into(),
            script: o.script.into(),
            nonce: o.nonce.0,
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SwapAccept {
    version: u32,
    signed_inputs: Vec<u32>,
    inputs: Vec<OutPoint>,
    outputs: Vec<Output>,
    proof: Hex<Vec<u8>>,
}

impl From<SwapAccept> for p::SwapAccept {
    fn from(a: SwapAccept) -> Self {
        Self {
            version: a.version,
            signed_inputs: a.signed_inputs,
            inputs: list(a.inputs),
            outputs: list(a.outputs),
            proof: a.proof.0,
        }
    }
}

/// Verify a blinded same-chain swap as the taker, and return the JSON array of
/// input indices to sign.
///
/// An amount is {asset, value, supervised}. A coin is {amount, commitment}, where
/// commitment is null for an explicit coin or {asset, value} in the 33-byte
/// transaction encodings. A payment is {amount, script, taker}, and an opening is
/// {s, r}, the asset and value blinding factors.
///
/// Quote JSON is {genesis, fee_credit, quote_asset, maker, taker} with a payment
/// for each side. Request JSON is {inputs, outputs, maker_receive, taker_receive,
/// burn_vout, v}, with inputs {previous, coin, taker, opening} and payments as
/// outputs. Accept JSON is {version, signed_inputs, inputs, outputs, proof}, with
/// outputs {coin, script, nonce}. Openings JSON maps the index of each output
/// marked as the taker's to the opening that the wallet unblinded.
///
/// Decode accept from the very PSET that is signed next, and sign all of its
/// outputs with exactly the returned inputs.
#[wasm_bindgen(js_name = verifyBlindLastSwap)]
pub fn verify_blind_last_swap(
    quote_json: &str,
    request_json: &str,
    accept_json: &str,
    openings_json: &str,
) -> Result<String, Error> {
    let openings = parse::<BTreeMap<u32, Opening>>(openings_json)?
        .into_iter()
        .map(|(i, o)| (i, o.into()))
        .collect();
    json(&p::verify_blind_last_swap(
        &parse::<Quote>(quote_json)?.into(),
        &parse::<SwapRequest>(request_json)?.into(),
        &parse::<SwapAccept>(accept_json)?.into(),
        &openings,
    )?)
}

// Passive Bitcoin orders

#[derive(Clone, Copy, Serialize, Deserialize)]
enum FeeMode {
    #[serde(rename = "PREPAID_CREDIT")]
    PrepaidCredit,
    #[serde(rename = "SEQ_DRIP")]
    SeqDrip,
}

impl From<FeeMode> for p::FeeMode {
    fn from(m: FeeMode) -> Self {
        match m {
            FeeMode::PrepaidCredit => Self::PrepaidCredit,
            FeeMode::SeqDrip => Self::SeqDrip,
        }
    }
}

impl From<p::FeeMode> for FeeMode {
    fn from(m: p::FeeMode) -> Self {
        match m {
            p::FeeMode::PrepaidCredit => Self::PrepaidCredit,
            p::FeeMode::SeqDrip => Self::SeqDrip,
        }
    }
}

wire!(PayLockCovenantTerms {
    asset_a: Bytes32,
    price_sat_num: Decimal<u64>,
    price_sat_den: Decimal<u64>,
    min_lot: Decimal<u64>,
    bond_asset: Bytes32,
    b_min_res: Decimal<u64>,
    maker_spk_hash: Bytes32,
    p_seller_parity: u8,
    p_seller_x: Bytes32,
    maker_key: Bytes32,
    fee_mode: FeeMode,
    b_min: u32,
    fee_script_hash: Bytes32,
    credit_asset: Bytes32,
    btc_genesis_height: u32,
    pair_salt: Bytes32,
    expected_n_total: Decimal<u64>,
    credit_cov_hash: Bytes32,
});

wire!(PayLockPolicy {
    btc_fee_credit: Bytes32,
    fee_script_hash: Bytes32,
    b_min: u32,
    btc_genesis_height: u32,
});

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CovenantCoin {
    cmr: Bytes32,
    tap_data: Hex<Vec<u8>>,
    out: TxOutput,
}

impl From<CovenantCoin> for p::CovenantCoin {
    fn from(c: CovenantCoin) -> Self {
        Self {
            cmr: c.cmr.0,
            tap_data: c.tap_data.0,
            out: c.out.into(),
        }
    }
}

fn script_hex(script: Script) -> String {
    script.as_bytes().to_lower_hex_string()
}

/// Terms of an order and the scripts of its coins.
fn order(terms: p::PayLockCovenantTerms) -> Result<Value, Error> {
    let vault = match terms.fee_mode {
        p::FeeMode::PrepaidCredit => Some(script_hex(terms.vault().script_pubkey()?)),
        p::FeeMode::SeqDrip => None,
    };
    Ok(json!({
        "script_pubkey": script_hex(terms.script_pubkey()?),
        "vault_script_pubkey": vault,
        "terms_state_hash": encoded(terms.terms_state_hash()),
        "terms": PayLockCovenantTerms::from(terms),
    }))
}

/// Verify a resting passive Bitcoin order and, optionally, a reservation of it.
///
/// Policy JSON is {btc_fee_credit, fee_script_hash, b_min, btc_genesis_height} from
/// the local chain configuration. Order JSON is {cmr, tap_data, out}, with out as
/// in verifyFeeCreditBurnProof. Vault JSON has the same form, and must be null
/// exactly under SEQ_DRIP.
///
/// Reservation JSON is null, or {u_btc, order_outpoint, fill, p_sat, f_res,
/// btc_tip, conf_target}. Outpoints are {txid, vout}. btc_tip is the verified
/// Bitcoin height, and conf_target the blocks a payment may take to confirm.
///
/// Returns {order, credits, reservation}. The order has terms, terms_state_hash,
/// script_pubkey and vault_script_pubkey. The reservation is null, or has lock_id,
/// p_seller_lock, w_seller_lock, locked, drip, credits_left, f_res, deadline,
/// r_long, and the refund and remainder as orders, the last null if nothing rests.
/// The caller checks that both coins are unspent in a finalized block.
#[wasm_bindgen(js_name = verifyPayLockCovenantTerms)]
pub fn verify_paylock_covenant_terms(
    policy_json: &str,
    order_json: &str,
    vault_json: &str,
    reservation_json: &str,
) -> Result<String, Error> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Reservation {
        u_btc: OutPoint,
        order_outpoint: OutPoint,
        fill: Decimal<u64>,
        p_sat: Decimal<u64>,
        f_res: u32,
        btc_tip: u32,
        conf_target: u32,
    }
    let vault = parse::<Option<CovenantCoin>>(vault_json)?.map(Into::into);
    let verified = p::PayLockOrder::verify(
        &parse::<PayLockPolicy>(policy_json)?.into(),
        &parse::<CovenantCoin>(order_json)?.into(),
        vault.as_ref(),
    )?;
    let reservation = match parse::<Option<Reservation>>(reservation_json)? {
        Some(r) => {
            let lock = verified.reserve(&p::PayLockReservation {
                u_btc: r.u_btc.into(),
                order_outpoint: r.order_outpoint.into(),
                fill: r.fill.0,
                p_sat: r.p_sat.0,
                f_res: r.f_res,
            })?;
            lock.check_window(r.btc_tip, r.conf_target)?;
            Some(json!({
                "lock_id": encoded(lock.lock_id),
                "p_seller_lock": encoded(lock.p_seller_lock),
                "w_seller_lock": encoded(lock.w_seller_lock),
                "locked": lock.locked.to_string(),
                "drip": lock.drip.to_string(),
                "credits_left": lock.credits_left.to_string(),
                "f_res": lock.f_res,
                "deadline": lock.deadline,
                "r_long": lock.r_long,
                "refund": order(lock.refund)?,
                "remainder": lock.remainder.map(order).transpose()?,
            }))
        }
        None => None,
    };
    json(&json!({
        "order": order(*verified.terms())?,
        "credits": verified.credits().to_string(),
        "reservation": reservation,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use lwk_wollet::elements::{
        confidential::{AssetBlindingFactor, ValueBlindingFactor},
        encode::serialize_hex,
        hashes::{sha256, Hash},
        secp256k1_zkp::{PublicKey, SecretKey},
        AssetId,
    };
    use lwk_wollet::EC;

    fn n(x: u8) -> [u8; 32] {
        let mut b = [0; 32];
        b[31] = x;
        b
    }

    fn id(asset: u8) -> AssetId {
        AssetId::from_inner(sha256::Midstate::from_byte_array(n(asset)))
    }

    fn sha(label: &str) -> String {
        encoded(sha256::Hash::hash(label.as_bytes()))
    }

    /// Commitments of an output as a wallet makes them, by asset and value.
    fn blind(asset: u8, value: u64, o: [u8; 2]) -> (Asset, confidential::Value) {
        let s = AssetBlindingFactor::from_slice(&n(o[0])).unwrap();
        let r = ValueBlindingFactor::from_slice(&n(o[1])).unwrap();
        let asset = Asset::new_confidential(&EC, id(asset), s);
        let generator = asset.commitment().unwrap();
        let value = confidential::Value::new_confidential(&EC, value, generator, r);
        (asset, value)
    }

    fn nonce() -> String {
        let key = SecretKey::from_slice(&n(9)).unwrap();
        encoded(PublicKey::from_secret_key(&EC, &key).serialize())
    }

    fn refused<T>(result: Result<T, Error>, want: p::ConfbookError) {
        assert_eq!(result.err().unwrap().to_string(), want.to_string());
    }

    #[test]
    fn burn_proof() {
        let (asset, value) = blind(1, 90, [5, 7]);
        let mut statement = json!({
            "genesis": encoded(n(99)), "burn_vout": 2, "v": "90", "fee_credit": encoded(n(1)),
            "output": {
                "asset": serialize_hex(&asset), "value": serialize_hex(&value),
                "nonce": "00", "script_pubkey": "6a",
            },
        });
        let out: TxOut = parse::<TxOutput>(&statement["output"].to_string())
            .unwrap()
            .into();
        let proof = p::BurnStatement::from_tx_out(n(99), 2, 90, n(1), &out)
            .and_then(|b| b.prove(&p::Opening { s: n(5), r: n(7) }))
            .and_then(|p| p.to_bytes())
            .unwrap();
        let check = |s: &Value, proof: &[u8]| verify_fee_credit_burn_proof(&s.to_string(), proof);
        check(&statement, &proof).unwrap();
        for bad in [&proof[..129], &[&proof[..], &[0]].concat(), &[0; 130]] {
            refused(check(&statement, bad), p::ConfbookError::Proof);
        }
        let good = statement.clone();
        for (field, bad) in [
            ("v", json!("91")),
            ("burn_vout", json!(3)),
            ("genesis", json!(encoded(n(98)))),
            ("fee_credit", json!(encoded(n(2)))),
        ] {
            statement[field] = bad;
            refused(check(&statement, &proof), p::ConfbookError::Proof);
            statement = good.clone();
        }
        for (field, bad, want) in [
            ("nonce", json!(nonce()), p::ConfbookError::Outputs),
            ("script_pubkey", json!("6a00"), p::ConfbookError::Outputs),
            (
                "value",
                json!("01000000000000005a"),
                p::ConfbookError::Point,
            ),
        ] {
            statement["output"][field] = bad;
            refused(check(&statement, &proof), want);
            statement = good.clone();
        }
        // Strict encodings.
        for (field, bad) in [
            ("v", json!(90)),
            ("v", json!("090")),
            ("genesis", json!("AA".repeat(32))),
            ("other", json!(1)),
        ] {
            statement[field] = bad;
            assert!(check(&statement, &proof).is_err());
            statement = good.clone();
        }
        statement["output"]["nonce"] = json!("0000");
        assert!(check(&statement, &proof).is_err());
    }

    fn coin(asset: u8, value: u64, opening: Option<[u8; 2]>) -> Value {
        let commitment = opening.map(|o| {
            let (asset, value) = blind(asset, value, o);
            json!({"asset": serialize_hex(&asset), "value": serialize_hex(&value)})
        });
        json!({"amount": amount(asset, value), "commitment": commitment})
    }

    fn amount(asset: u8, value: u64) -> Value {
        json!({"asset": encoded(n(asset)), "value": value.to_string(), "supervised": false})
    }

    fn factors(o: [u8; 2]) -> Value {
        json!({"s": encoded(n(o[0])), "r": encoded(n(o[1]))})
    }

    #[test]
    fn blind_last_swap() {
        let pay = |asset, value, script: &str, taker: bool| json!({"amount": amount(asset, value), "script": script, "taker": taker});
        let quote = json!({
            "genesis": encoded(n(99)), "fee_credit": encoded(n(3)), "quote_asset": encoded(n(1)),
            "maker": pay(1, 9, "51", false), "taker": pay(2, 5, "52", true),
        });
        let input = |vout: u32, asset, value, o: Option<[u8; 2]>, taker: bool| {
            json!({
                "previous": {"txid": encoded(n(7)), "vout": vout},
                "coin": coin(asset, value, o), "taker": taker, "opening": o.map(factors),
            })
        };
        // The explicit inputs contribute no blinding. 9*2 + 9*4 + 5*6 + 3 + 5 + 8
        // = 9*10 + 10 on the two sides.
        let mut request = json!({
            "inputs": [
                input(0, 1, 9, None, true), input(1, 2, 5, None, false),
                input(2, 3, 9, Some([10, 10]), false),
            ],
            "outputs": [quote["maker"], quote["taker"], pay(3, 9, "6a", false)],
            "maker_receive": 0, "taker_receive": 1, "burn_vout": 2, "v": "9",
        });
        let openings = [[2, 3], [6, 8], [4, 5]];
        let outputs: Vec<_> = [(1, 9, "51"), (2, 5, "52"), (3, 9, "6a")]
            .iter()
            .zip(openings)
            .map(|((asset, value, script), o)| {
                let nonce = if *script == "6a" {
                    "00".into()
                } else {
                    nonce()
                };
                json!({"coin": coin(*asset, *value, Some(o)), "script": script, "nonce": nonce})
            })
            .collect();
        let burn = &outputs[2]["coin"]["commitment"];
        let output = json!({
            "asset": burn["asset"], "value": burn["value"], "nonce": "00", "script_pubkey": "6a",
        });
        let out: TxOut = parse::<TxOutput>(&output.to_string()).unwrap().into();
        let proof = p::BurnStatement::from_tx_out(n(99), 2, 9, n(3), &out)
            .and_then(|b| b.prove(&p::Opening { s: n(4), r: n(5) }))
            .and_then(|p| p.to_bytes())
            .unwrap();
        let mut accept = json!({
            "version": 2, "signed_inputs": [],
            "inputs": (0..3).map(|i| request["inputs"][i]["previous"].clone()).collect::<Vec<_>>(),
            "outputs": outputs, "proof": encoded(proof),
        });
        // The maker keeps the opening of its credit.
        request["inputs"][2]["opening"] = Value::Null;
        let taker = json!({"1": factors([6, 8])});
        let check = |request: &Value, accept: &Value, taker: &Value| {
            verify_blind_last_swap(
                &quote.to_string(),
                &request.to_string(),
                &accept.to_string(),
                &taker.to_string(),
            )
        };
        assert_eq!(check(&request, &accept, &taker).unwrap(), "[0]");
        for bad in [json!({}), json!({"1": factors([6, 7])})] {
            refused(check(&request, &accept, &bad), p::ConfbookError::Opening);
        }
        let good = accept.clone();
        accept["proof"] = json!("00".repeat(130));
        refused(check(&request, &accept, &taker), p::ConfbookError::Proof);
        accept = good.clone();
        accept["outputs"][2]["nonce"] = json!(nonce());
        refused(check(&request, &accept, &taker), p::ConfbookError::Outputs);
        accept = good.clone();
        accept["outputs"][1]["coin"] = coin(2, 5, Some([6, 9]));
        refused(check(&request, &accept, &taker), p::ConfbookError::Balance);
        accept = good.clone();
        accept["signed_inputs"] = json!([1]);
        refused(check(&request, &accept, &taker), p::ConfbookError::Unsigned);
        request["v"] = json!("8");
        refused(check(&request, &good, &taker), p::ConfbookError::Quote);
    }

    // The worked example in the covenant's document.
    const ORDER_DATA: &str = "c2b9e1b8e86b42590ed47200cdd915aac4df5c348ae7db7b1be694ea686081b30000000000000007000000000000000300000000000003e8f21dea74d898cfeaf836ecc99ad0331bade09711ff927365e91ada2ff4cb5caf00000000000000321eeafab4876c2bc2ef24e43a445edd17727c75ea2048b844686bd958943f4f2c0207c81dc2cd0ff38cc15e688ccca3d8b8766f4d2fb01cf5747ddd3b9a6ebd8b6907c81dc2cd0ff38cc15e688ccca3d8b8766f4d2fb01cf5747ddd3b9a6ebd8b690000000005b546842bf2a2465d5aefc814c7ae2989e1f3810bd6305f92d45dd558e6d026b4f3eb8cb0aad55c1a62d4b262e1ee0322caa38aa08ee8e37ae7e960d5414dad1a000cd14063479ad69a090b258277ec8fba6f99419a2ffb248981510657c944ccd1148e9700000000000186a0ffe0d54657f1553f80cf90d55a85a79aa7798b04e8d84904b4255d6d847070de";
    const VAULT_DATA: &str = "07c81dc2cd0ff38cc15e688ccca3d8b8766f4d2fb01cf5747ddd3b9a6ebd8b691eeafab4876c2bc2ef24e43a445edd17727c75ea2048b844686bd958943f4f2ce7e43ea372a3083814ffb47bbf8b6a14ea1ae61a00deaf57c326bf8af65d17721abd6fa350968a4ec7e85396433072f167611df5af5385047457cd1a435ac70b";

    #[test]
    fn passive_order() {
        let policy = json!({
            "btc_fee_credit": sha("BtcFeeCredit"), "b_min": 5, "btc_genesis_height": 840000,
            "fee_script_hash": "b546842bf2a2465d5aefc814c7ae2989e1f3810bd6305f92d45dd558e6d026b4",
        });
        let out = |asset: &str, value: u64, key: &str| {
            json!({
                "asset": format!("01{}", sha(asset)), "value": format!("01{value:016x}"),
                "nonce": "00", "script_pubkey": format!("5120{key}"),
            })
        };
        let order = json!({
            "cmr": encoded(p::PAYLOCK_COVENANT_CMR), "tap_data": ORDER_DATA,
            "out": out("asset A", 100_000, "48b90a64d7b687195006bea7384da926cf2e5ca985e5cfae2800a1b5ae7c1b9d"),
        });
        let vault = json!({
            "cmr": encoded(p::PAYLOCK_CREDIT_VAULT_CMR), "tap_data": VAULT_DATA,
            "out": out("BtcFeeCredit", 233_334, "734aafdc4444cfc7b8844d8d4d71b99977f244135a0432a0b36465baa2a75d31"),
        });
        let reservation = json!({
            "u_btc": {"txid": sha("btc funding"), "vout": 3},
            "order_outpoint": {"txid": sha("order funding"), "vout": 0x0102_0304},
            "fill": "40000", "p_sat": "93334", "f_res": 900000,
            "btc_tip": 900002, "conf_target": 3,
        });
        let check = |order: &Value, vault: &Value, reservation: &Value| {
            verify_paylock_covenant_terms(
                &policy.to_string(),
                &order.to_string(),
                &vault.to_string(),
                &reservation.to_string(),
            )
        };
        let result: Value = parse(&check(&order, &vault, &reservation).unwrap()).unwrap();
        assert_eq!(result["credits"], "233334");
        let terms = &result["order"]["terms"];
        assert_eq!(terms["fee_mode"], "PREPAID_CREDIT");
        assert_eq!(terms["expected_n_total"], "100000");
        let again: p::PayLockCovenantTerms = parse::<PayLockCovenantTerms>(&terms.to_string())
            .unwrap()
            .into();
        assert_eq!(encoded(again.encode()), ORDER_DATA);
        let lock = &result["reservation"];
        for (field, want) in [
            (
                "lock_id",
                json!("1787323108959d75c770e9a86ee3b82b79f1b97934f4639f6be5fb8c7c1d6995"),
            ),
            (
                "w_seller_lock",
                json!("869e0e64e56911c513b6f1af0a39310f9a36808356b26142c6e463489489110a"),
            ),
            ("locked", json!("40000")),
            ("credits_left", json!("140000")),
            ("deadline", json!(900012)),
            ("r_long", json!(900300)),
        ] {
            assert_eq!(lock[field], want);
        }
        assert_eq!(
            lock["remainder"]["vault_script_pubkey"],
            "51209cce66db9cbca4d4103f9916ef8a90880755c40184f0d1dd60ab49d52ee3f459"
        );
        let resting = parse::<Value>(&check(&order, &vault, &Value::Null).unwrap()).unwrap();
        assert_eq!(resting["reservation"], Value::Null);
        assert_eq!(resting["order"], result["order"]);

        for (field, bad, want) in [
            ("fill", json!("99001"), p::ConfbookError::Slack),
            ("p_sat", json!("93333"), p::ConfbookError::Price),
            ("btc_tip", json!(900008), p::ConfbookError::Expired),
        ] {
            let mut r = reservation.clone();
            r[field] = bad;
            refused(check(&order, &vault, &r), want);
        }
        refused(
            check(&order, &Value::Null, &reservation),
            p::ConfbookError::Credit,
        );
        let mut bad = order.clone();
        bad["cmr"] = vault["cmr"].clone();
        refused(check(&bad, &vault, &reservation), p::ConfbookError::Cmr);
        bad = order.clone();
        bad["tap_data"] = json!(ORDER_DATA[2..]);
        refused(check(&bad, &vault, &reservation), p::ConfbookError::TapData);
    }
}
