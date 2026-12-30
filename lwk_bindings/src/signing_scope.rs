//! Wallet-scoped signing and the JSON reading shared with JavaScript.

use std::sync::Arc;

use elements::pset::PartiallySignedTransaction;
use serde_json::{json, Value};

use lwk_signer::SignError;
use lwk_wollet::{strip_key_origins, ScopeRefusal, SigningScope};

use crate::{LwkError, Pset, Wollet};

fn refusal(
    code: &str,
    input: Option<usize>,
    sighash: Option<u32>,
    name: Option<&str>,
    message: &str,
) -> String {
    json!({ "refusal": {
        "code": code,
        "input": input,
        "sighash": sighash,
        "sighashName": sighash.map(lwk_common::sighash_type_name),
        "name": name,
        "message": message,
    } })
    .to_string()
}

fn allowed_sighash(names: &[String]) -> Result<Vec<u32>, String> {
    crate::signer::allowed_sighash(names)
        .map_err(|r| refusal(r.code(), None, None, Some(r.name()), &r.to_string()))
}

fn scope_refusal(r: ScopeRefusal) -> String {
    refusal(r.code(), r.input(), r.sighash(), None, &r.to_string())
}

fn scope(
    wollet: &lwk_wollet::Wollet,
    pset: &mut PartiallySignedTransaction,
    allowed: &[u32],
) -> Result<SigningScope, String> {
    strip_key_origins(pset);
    wollet.signing_scope(pset, allowed).map_err(scope_refusal)
}

pub(crate) fn read(wollet: &Wollet, pset: &Pset, names: &[String]) -> Result<String, LwkError> {
    let allowed = match allowed_sighash(names) {
        Ok(allowed) => allowed,
        Err(refusal) => return Ok(refusal),
    };
    let wollet = wollet.inner_wollet()?;
    Ok(match scope(&wollet, &mut pset.inner(), &allowed) {
        Ok(reading) => scope_json(&reading).to_string(),
        Err(refusal) => refusal,
    })
}

pub(crate) fn sign(
    wollet: &Wollet,
    pset: &Pset,
    names: &[String],
    shown_digest: Option<&str>,
    sign_filtered: impl FnOnce(
        &mut PartiallySignedTransaction,
        &[usize],
        &[u32],
    ) -> Result<u32, SignError>,
) -> Result<Arc<Pset>, LwkError> {
    let allowed = allowed_sighash(names)?;
    let mut p = pset.inner();
    let wollet = wollet.inner_wollet()?;
    let only = if let Some(digest) = shown_digest {
        let reading = scope(&wollet, &mut p, &allowed)?;
        if reading.digest != digest {
            return Err(refusal(
                "digest-mismatch",
                None,
                None,
                None,
                "the PSET does not give the reading shown; nothing is signed",
            )
            .into());
        }
        reading.signed.iter().map(|coin| coin.index).collect()
    } else {
        wollet.own_inputs(&p).map_err(scope_refusal)?
    };
    if shown_digest.is_some() && only.is_empty() {
        return Err(scope_refusal(ScopeRefusal::NoOwnInput).into());
    }
    wollet.add_details(&mut p)?;
    drop(wollet);

    let added = sign_filtered(&mut p, &only, &allowed).map_err(|e| match e {
        SignError::SighashRefused(r) => scope_refusal(ScopeRefusal::Sighash(r)).into(),
        other => LwkError::from(other),
    })?;
    if shown_digest.is_some() {
        if added as usize != only.len() {
            return Err(refusal(
                "not-all-signed",
                None,
                None,
                None,
                "not every coin of the reading could be signed; nothing is returned",
            )
            .into());
        }
        strip_key_origins(&mut p);
    } else if added == 0 {
        return Err("No signature added".into());
    }
    Ok(Arc::new(p.into()))
}

/// A signing scope as JSON: ids in display hex, amounts as strings of atoms.
fn scope_json(s: &SigningScope) -> Value {
    json!({
        "refusal": null,
        "signedTxid": s.signed_txid.to_string(),
        "lockTime": s.lock_time,
        "lockTimeBinds": s.lock_time_binds,
        "digest": s.digest,
        "signed": s.signed.iter().map(|c| json!({
            "index": c.index,
            "outpoint": c.outpoint.to_string(),
            "asset": c.asset.to_string(),
            "value": c.value.to_string(),
            "sighash": c.sighash,
            "sighashName": c.sighash_name,
            "output": c.output,
            "thisInputOnly": c.this_input_only,
            "sequence": c.sequence,
            "relativeLock": c.relative_lock.map(|l| match l {
                lwk_wollet::RelativeLock::Blocks(n) => json!({ "blocks": n }),
                lwk_wollet::RelativeLock::Seconds(n) => json!({ "seconds": n }),
            }),
        })).collect::<Vec<_>>(),
        "outputs": s.outputs.iter().map(|o| json!({
            "index": o.index,
            "script": o.script,
            "mine": o.mine,
            "hiddenToWallet": o.hidden_to_wallet,
            "fee": o.fee,
            "asset": o.asset.map(|a| a.to_string()),
            "value": o.value.map(|v| v.to_string()),
        })).collect::<Vec<_>>(),
        "covered": s.covered,
        "balance": s.balance.iter().map(|(a, v)| (a.to_string(), json!(v.to_string()))).collect::<serde_json::Map<_, _>>(),
        "coversAllOutputs": s.covers_all_outputs,
        "fees": s.fees.iter().map(|(a, v)| json!({ "asset": a.to_string(), "value": v.to_string() })).collect::<Vec<_>>(),
        "coversAllInputs": s.covers_all_inputs,
        "issuances": s.issuances.iter().map(|i| json!({
            "index": i.index,
            "asset": i.asset.to_string(),
            "amount": i.amount.map(|v| v.to_string()),
            "token": i.token.to_string(),
            "tokenAmount": i.token_amount.map(|v| v.to_string()),
            "reissuance": i.reissuance,
        })).collect::<Vec<_>>(),
    })
}

#[cfg(test)]
mod tests;
