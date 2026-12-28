//! The payment lock for a browser wallet: a Sequentia asset sold for an ordinary
//! on-chain bitcoin payment, with no hash lock and no Bitcoin script.
//!
//! These are the signing and checking halves of `lwk_wollet::btc::paylock`, which
//! holds no I/O. The page reads the chains and passes what it read. Terms cross the
//! boundary as the JSON string both sides of a trade exchange (`PayLockTerms`), so a
//! page never rebuilds them field by field.

use lwk_wollet::bitcoin::bip32::ChildNumber;
use lwk_wollet::btc::paylock as pl;
use lwk_wollet::elements::encode::{deserialize, serialize};
use lwk_wollet::elements::{BlockHash, OutPoint, Script, Transaction};
use serde::Serialize;
use wasm_bindgen::prelude::*;

use crate::{Error, Signer};

fn bad(m: impl std::fmt::Display) -> Error {
    Error::Generic(m.to_string())
}

fn terms(json: &str) -> Result<pl::PayLockTerms, Error> {
    let v = serde_json::from_str(json).map_err(|e| bad(format!("terms: {e}")))?;
    Ok(pl::PayLockTerms::from_json(&v)?)
}

fn outpoint(txid: &str, vout: u32) -> Result<OutPoint, Error> {
    Ok(OutPoint::new(txid.parse().map_err(bad)?, vout))
}

fn tx(hex: &str) -> Result<Transaction, Error> {
    deserialize(&pl::hex_decode(hex)?).map_err(bad)
}

fn btc_network(name: &str) -> Result<lwk_wollet::bitcoin::Network, Error> {
    use lwk_wollet::bitcoin::Network;
    match name {
        "bitcoin" => Ok(Network::Bitcoin),
        "testnet" => Ok(Network::Testnet),
        "regtest" => Ok(Network::Regtest),
        _ => Err(bad("the Bitcoin network is bitcoin, testnet or regtest")),
    }
}

/// Where a claim or a refund takes its fee: the lock itself, or its fee pot.
fn plan(
    t: &pl::PayLockTerms,
    lock_tx: &Transaction,
    vout: u32,
    from_pot: bool,
    fee: u64,
) -> Result<pl::FeePlan, Error> {
    if !from_pot {
        return Ok(pl::FeePlan::locked(fee));
    }
    let pot = pl::fee_pot_vout(t, lock_tx, vout)
        .ok_or_else(|| bad("the lock transaction carries no fee pot"))?;
    Ok(pl::FeePlan {
        source: pl::FeeSource::Pot(pot),
        fee,
        change: None,
    })
}

/// The lock's output script and the address the payment goes to.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct LockJson {
    script_pubkey: String,
    receive_address: String,
    receive_script_pubkey: String,
}

/// The key roles of a payment lock, each its own branch under `m/7`.
#[derive(Clone, Copy)]
enum Role {
    /// The buyer's: signs the claim.
    Buyer = 0,
    /// The seller's: signs the refund.
    Seller = 1,
    /// The seller's Bitcoin receiving key.
    Receive = 2,
}

/// One lock's public keys: x-only for the leaves, compressed for the receiving script.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct KeysJson {
    buyer: String,
    seller: String,
    receive_key: String,
}

impl Signer {
    fn paylock_secret(&self, role: Role, index: u32) -> Result<[u8; 32], Error> {
        let path = [7, role as u32, index]
            .into_iter()
            .map(ChildNumber::from_normal_idx)
            .collect::<Result<Vec<_>, _>>()
            .map_err(bad)?;
        let xprv = self.inner.derive_xprv(&path.into()).map_err(bad)?;
        Ok(xprv.private_key.secret_bytes())
    }

    fn paylock_key(
        &self,
        role: Role,
        index: u32,
    ) -> Result<lwk_wollet::elements::secp256k1_zkp::SecretKey, Error> {
        lwk_wollet::elements::secp256k1_zkp::SecretKey::from_slice(
            &self.paylock_secret(role, index)?,
        )
        .map_err(bad)
    }
}

#[wasm_bindgen]
impl Signer {
    /// The public keys of payment lock `index`: `{buyer, seller, receiveKey}`, from
    /// `m/7/<role>/<index>`.
    ///
    /// Use an index once. Two locks naming one receiving key are two sales paid once, and
    /// the loss is the seller's (section 8.6 of the node's specification).
    #[wasm_bindgen(js_name = payLockKeys)]
    pub fn pay_lock_keys(&self, index: u32) -> Result<JsValue, Error> {
        use lwk_wollet::bitcoin::secp256k1::{PublicKey, Secp256k1, SecretKey};
        let secp = Secp256k1::new();
        let key = |role| -> Result<PublicKey, Error> {
            let sk = SecretKey::from_slice(&self.paylock_secret(role, index)?).map_err(bad)?;
            Ok(PublicKey::from_secret_key(&secp, &sk))
        };
        let xonly = |k: PublicKey| pl::hex_encode(&k.x_only_public_key().0.serialize());
        Ok(serde_wasm_bindgen::to_value(&KeysJson {
            buyer: xonly(key(Role::Buyer)?),
            seller: xonly(key(Role::Seller)?),
            receive_key: pl::hex_encode(&key(Role::Receive)?.serialize()),
        })?)
    }

    /// The buyer's claim, signed before it pays, as hex. It pays the asset to `to` (a
    /// scriptPubKey, hex) and `fee` from the locked asset, or from the fee pot. Anyone
    /// completes it with a proof of the payment. A wallet signs it at two fees: the going
    /// one and [`pay_lock_top_fee`]'s.
    #[wasm_bindgen(js_name = payLockSignClaim)]
    #[allow(clippy::too_many_arguments)]
    pub fn pay_lock_sign_claim(
        &self,
        index: u32,
        terms_json: &str,
        lock_tx: &str,
        vout: u32,
        to: &str,
        fee: u64,
        from_pot: bool,
        genesis: &str,
    ) -> Result<String, Error> {
        let (t, l) = (terms(terms_json)?, tx(lock_tx)?);
        let claim = pl::sign_claim_with(
            &t,
            OutPoint::new(l.txid(), vout),
            Script::from(pl::hex_decode(to)?),
            &plan(&t, &l, vout, from_pot, fee)?,
            genesis.parse::<BlockHash>().map_err(bad)?,
            &self.paylock_key(Role::Buyer, index)?,
            None,
        )?;
        Ok(pl::hex_encode(&serialize(&claim)))
    }

    /// The seller's refund, as hex: valid 60 Sequentia blocks after the first one anchored
    /// at the deadline. A wallet does not send it while a payment to the receiving address
    /// is mined in the lock's heights: that payment is a buyer's.
    #[wasm_bindgen(js_name = payLockSignRefund)]
    #[allow(clippy::too_many_arguments)]
    pub fn pay_lock_sign_refund(
        &self,
        index: u32,
        terms_json: &str,
        lock_tx: &str,
        vout: u32,
        to: &str,
        fee: u64,
        from_pot: bool,
        genesis: &str,
    ) -> Result<String, Error> {
        let (t, l) = (terms(terms_json)?, tx(lock_tx)?);
        let refund = pl::sign_refund_with(
            &t,
            OutPoint::new(l.txid(), vout),
            Script::from(pl::hex_decode(to)?),
            &plan(&t, &l, vout, from_pot, fee)?,
            genesis.parse::<BlockHash>().map_err(bad)?,
            &self.paylock_key(Role::Seller, index)?,
            None,
        )?;
        Ok(pl::hex_encode(&serialize(&refund)))
    }
}

/// The lock these terms make: `{scriptPubkey, receiveAddress, receiveScriptPubkey}`.
/// `network` is `bitcoin`, `testnet` or `regtest`. Refuses terms that make no swap.
#[wasm_bindgen(js_name = payLockScripts)]
pub fn pay_lock_scripts(terms_json: &str, network: &str) -> Result<JsValue, Error> {
    let t = terms(terms_json)?;
    Ok(serde_wasm_bindgen::to_value(&LockJson {
        script_pubkey: pl::hex_encode(t.tree()?.script_pubkey.as_bytes()),
        receive_address: t.receive_address(btc_network(network)?).to_string(),
        receive_script_pubkey: pl::hex_encode(t.receive_script_pubkey().as_bytes()),
    })?)
}

/// The buyer's own checks on a mined lock: every reason it is not payable, in words a
/// wallet can show; empty when these pass. `lock_anchor` is the anchor height of the
/// lock's block and `btc_tip` Bitcoin's height. A buyer also needs what only the chains
/// can tell (a certified child, a live tip, the anchor on Bitcoin's best chain, the
/// lock's ancestry) before it pays.
#[wasm_bindgen(js_name = payLockCheck)]
pub fn pay_lock_check(
    terms_json: &str,
    lock_tx: &str,
    vout: u32,
    lock_anchor: u32,
    btc_tip: u32,
) -> Result<Vec<String>, Error> {
    Ok(pl::check_lock(
        &terms(terms_json)?,
        &pl::LockFacts {
            lock_tx: &tx(lock_tx)?,
            vout,
            lock_anchor,
            btc_tip,
        },
    ))
}

/// Refuses a buyer's Bitcoin payment that does not meet the terms: the price, a size a
/// proof can carry, and an `nLockTime` of at least the floor. Run it before broadcasting.
#[wasm_bindgen(js_name = payLockCheckPayment)]
pub fn pay_lock_check_payment(terms_json: &str, payment: &str) -> Result<(), Error> {
    Ok(pl::check_swap_payment(
        &terms(terms_json)?,
        &pl::hex_decode(payment)?,
    )?)
}

/// The top tier's fee for a signed claim, in atoms of the asset it pays its fee in, where
/// `value` is the locked amount's worth in those atoms: what makes keeping the claim out
/// of the chain cost more than the swap is worth.
#[wasm_bindgen(js_name = payLockTopFee)]
pub fn pay_lock_top_fee(claim: &str, value: u64) -> Result<u64, Error> {
    let v = pl::claim_vsize(&tx(claim)?, pl::PRICED_PROOF_BYTES);
    Ok(pl::top_tier_fee(
        value,
        v,
        pl::BLOCK_VSIZE,
        pl::TOP_TIER_BLOCKS,
        2,
    ))
}

/// Checks a claim another wallet signed as a node will, short of its proof. Refuses one
/// that does not spend this lock under these terms, or that pays its fee from a coin of the
/// buyer's own, which this function cannot read.
#[wasm_bindgen(js_name = payLockVerifyClaim)]
pub fn pay_lock_verify_claim(
    terms_json: &str,
    lock_txid: &str,
    vout: u32,
    claim: &str,
    genesis: &str,
) -> Result<(), Error> {
    pl::verify_claim(
        &terms(terms_json)?,
        outpoint(lock_txid, vout)?,
        &tx(claim)?,
        genesis.parse::<BlockHash>().map_err(bad)?,
        &mut |_| Ok(None),
    )?;
    Ok(())
}

/// The buyer's unsigned cancel of its own payment, as hex: every coin of the payment back
/// to `to` (a scriptPubKey, hex), at the least fee that replaces it, or `fee` when higher.
/// `values` are the satoshis its inputs spend, in order.
#[wasm_bindgen(js_name = payLockCancel)]
pub fn pay_lock_cancel(
    payment: &str,
    values: Vec<u64>,
    to: &str,
    fee: u64,
) -> Result<String, Error> {
    let pay = pl::hex_decode(payment)?;
    let to = lwk_wollet::bitcoin::ScriptBuf::from(pl::hex_decode(to)?);
    let fee = fee.max(pl::cancel_fee_floor(&pay, &values, to.clone())?);
    let tx = pl::cancel_template(&pay, &values, to, fee)?;
    Ok(pl::hex_encode(
        &lwk_wollet::bitcoin::consensus::encode::serialize(&tx),
    ))
}
