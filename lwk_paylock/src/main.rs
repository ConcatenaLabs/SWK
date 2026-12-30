//! `paylock`: every step of the swap of a Sequentia asset for an on-chain bitcoin
//! payment, as one command, for products that drive it from another language and
//! for the operator of a completion service.
//!
//! Each command prints one JSON object. The nodes are named by environment:
//! `PAYLOCK_SEQ_URL` with `PAYLOCK_SEQ_USER` and `PAYLOCK_SEQ_PASS` (or
//! `PAYLOCK_SEQ_COOKIE`, a cookie file) for the Sequentia node, and the same with
//! `PAYLOCK_BTC_` for the Bitcoin daemon. Secret keys are read from files
//! (`--key-file`), never from the command line.
//!
//! ```text
//! paylock activation
//! paylock terms      --asset A --atoms N --price SAT --buyer X --seller X --receive-key K [--floor F] [--deadline D] [--margin 6]
//!                    [--fee-pot-asset A --fee-pot-atoms N]
//! paylock check-funding --txid T,... [--asset A]
//! paylock check-lock --terms T --lock TXID:VOUT [--fee-coin TXID:VOUT,...]
//! paylock notice     --terms T --maker KEY --coin TXID:VOUT --script SPK [--signed HEX]
//! paylock check-notice --terms T --maker KEY --coins C --book FILE [--surge] [--trace 25] [--window 24]
//!                    [--cooldown SECS] [--unlocked SECS]
//! paylock sign-claim --terms T --lock TXID:VOUT --key-file F --to SPK --fee N [--top-fee N|auto|none] [--value N]
//!                    [--fee-pot | --fee-coin TXID:VOUT [--change SPK] [--wallet-signed HEX,...]]
//! paylock complete   --terms T --lock TXID:VOUT --claim HEX --payment TXID [--send]
//! paylock check-payment --terms T --payment-hex HEX
//! paylock cancel     --payment-hex HEX --values V,V --to SPK --deadline D [--fee SAT]
//! paylock sign-refund --terms T --lock TXID:VOUT --key-file F --to SPK --fee N [--send] [--despite-payment]
//!                    [--fee-pot | --fee-coin TXID:VOUT [--change SPK] [--wallet-signed HEX]]
//! paylock serve      --data DIR --listen HOST:PORT [--interval SECS] [--token-file F] [--max-jobs N]
//!                    [--jobs-per-client 50] [--watch-depth 6] [--watch-every 30]
//!                    [--allow-unreported-finality]
//! ```
//!
//! `T` is a terms file, or the terms' JSON itself.
//!
//! `terms` builds a payment lock only when the node reports the rule it needs active
//! for its next block; otherwise it answers `"payment_lock": false` and no lock, and the
//! product keeps today's swap. A claim pays its fee in an asset block producers accept:
//! the locked asset, the terms' fee pot, or a coin of the buyer's own (`--fee-coin`).
//! `check-lock` is payable only when one of these is accepted, and `sign-claim` refuses a
//! fee in an asset the node does not accept. With `--fee-coin`, `sign-claim` first answers
//! the unsigned `templates`; the buyer's wallet signs the coin's input of each, and the
//! same command with `--wallet-signed` adds the claim's own signature.
//!
//! `check-funding` says, for each transaction a seller's coins come from, whether a buyer
//! would refuse a lock funded from it. A seller runs it before it locks.
//!
//! `notice` answers the transaction a buyer signs to set a bitcoin output aside for one lock
//! (`tx`, spending `prevout` at a value of zero, which exists nowhere), and with `--signed` the
//! signature the notice carries. `check-notice` says, before a seller locks, why it should not
//! for a buyer who names the outputs `C` (`[{txid, vout, sig}]`); `FILE` holds the notices the
//! seller knows, its own and other sellers' (see the `notice` module for the rules).
//!
//! `check-payment` says whether the buyer's signed payment meets the terms: it pays the
//! price, a proof can carry it, and its `nLockTime` is at least the floor `F`. A wallet
//! broadcasts no payment it refuses.
//!
//! `serve` takes a claim as final only when the node reports it proved (`posfinal`).
//! `--allow-unreported-finality` is for a chain below the height its finality proofs start
//! at: there, where the node leaves the field out, the finalized height alone decides.

use std::collections::HashMap;
use std::process::ExitCode;
use std::time::Duration;

use lwk_paylock::{
    activation, complete_claim, lock_report, outpoint, service, BtcChain, Completion, Error, Rpc,
    SeqChain,
};
use lwk_wollet::bitcoin;
use lwk_wollet::btc::paylock::{
    self, fee_of, fee_pot_vout, hex_decode, hex_encode, FeePlan, FeePot, FeeSource, PayLockTerms,
};
use lwk_wollet::elements::encode::{deserialize, serialize};
use lwk_wollet::elements::secp256k1_zkp::{SecretKey, XOnlyPublicKey};
use lwk_wollet::elements::{Script, Transaction};
use serde_json::{json, Value};

type Args = HashMap<String, String>;

fn parse(args: &[String]) -> Result<Args, Error> {
    let mut m = HashMap::new();
    let mut i = 0;
    while i < args.len() {
        let k = args[i]
            .strip_prefix("--")
            .ok_or_else(|| Error(format!("unexpected argument {}", args[i])))?;
        if k == "send"
            || k == "despite-payment"
            || k == "fee-pot"
            || k == "allow-unreported-finality"
        {
            m.insert(k.to_string(), "1".to_string());
            i += 1;
            continue;
        }
        let v = args
            .get(i + 1)
            .ok_or_else(|| Error(format!("--{k} needs a value")))?;
        m.insert(k.to_string(), v.clone());
        i += 2;
    }
    Ok(m)
}

fn arg<'a>(a: &'a Args, k: &str) -> Result<&'a str, Error> {
    a.get(k)
        .map(String::as_str)
        .ok_or_else(|| Error(format!("--{k} is required")))
}

fn num(a: &Args, k: &str) -> Result<u64, Error> {
    arg(a, k)?
        .parse()
        .map_err(|_| Error(format!("--{k} must be a number")))
}

fn rpc(prefix: &str) -> Result<Rpc, Error> {
    rpc_with(prefix, Duration::from_secs(60))
}

fn rpc_with(prefix: &str, timeout: Duration) -> Result<Rpc, Error> {
    let env = |k: &str| std::env::var(format!("PAYLOCK_{prefix}_{k}")).ok();
    let url = env("URL").ok_or_else(|| Error(format!("PAYLOCK_{prefix}_URL is not set")))?;
    let (user, pass) = match env("COOKIE") {
        Some(path) => {
            let c =
                std::fs::read_to_string(&path).map_err(|e| Error(format!("cookie {path}: {e}")))?;
            let (u, p) = c
                .trim()
                .split_once(':')
                .ok_or_else(|| Error("a cookie is user:password".into()))?;
            (u.to_string(), p.to_string())
        }
        None => (
            env("USER").unwrap_or_default(),
            env("PASS").unwrap_or_default(),
        ),
    };
    Rpc::with_timeout(&url, &user, &pass, timeout)
}

fn seq() -> Result<SeqChain, Error> {
    Ok(SeqChain::new(rpc("SEQ")?))
}

fn btc() -> Result<BtcChain, Error> {
    Ok(BtcChain { rpc: rpc("BTC")? })
}

fn terms_of(a: &Args) -> Result<PayLockTerms, Error> {
    let t = arg(a, "terms")?;
    let text = if t.trim_start().starts_with('{') {
        t.to_string()
    } else {
        std::fs::read_to_string(t).map_err(|e| Error(format!("{t}: {e}")))?
    };
    let v: Value = serde_json::from_str(&text).map_err(|e| Error(format!("terms: {e}")))?;
    Ok(PayLockTerms::from_json(&v)?)
}

fn key_of(a: &Args) -> Result<SecretKey, Error> {
    let p = arg(a, "key-file")?;
    let s = std::fs::read_to_string(p).map_err(|e| Error(format!("{p}: {e}")))?;
    SecretKey::from_slice(&hex_decode(s.trim())?).map_err(|e| Error(format!("key: {e}")))
}

fn xonly(a: &Args, k: &str) -> Result<XOnlyPublicKey, Error> {
    XOnlyPublicKey::from_slice(&hex_decode(arg(a, k)?)?).map_err(|e| Error(format!("--{k}: {e}")))
}

fn script(a: &Args, k: &str) -> Result<Script, Error> {
    Ok(Script::from(hex_decode(arg(a, k)?)?))
}

fn tx_hex(tx: &Transaction) -> String {
    hex_encode(&serialize(tx))
}

fn a_fee(a: &Args) -> Result<u64, Error> {
    num(a, "fee")
}

fn coins_of(a: &Args) -> Result<Vec<lwk_wollet::elements::OutPoint>, Error> {
    match a.get("fee-coin") {
        None => Ok(vec![]),
        Some(s) => s.split(',').map(|c| outpoint(c.trim())).collect(),
    }
}

/// The fee source the arguments name: the fee pot (`--fee-pot`), a coin (`--fee-coin`),
/// or the locked asset.
fn fee_source(
    a: &Args,
    seq: &SeqChain,
    t: &PayLockTerms,
    lock: &lwk_wollet::elements::OutPoint,
) -> Result<FeeSource, Error> {
    if a.contains_key("fee-pot") {
        let (tx, _) = seq
            .tx(&lock.txid)?
            .ok_or_else(|| Error("the node does not know the lock transaction".into()))?;
        let v = fee_pot_vout(t, &tx, lock.vout)
            .ok_or_else(|| Error("the lock transaction carries no fee pot of the terms".into()))?;
        return Ok(FeeSource::Pot(v));
    }
    if let Some(c) = a.get("fee-coin") {
        let op = outpoint(c)?;
        let txout = seq
            .txout(&op)?
            .ok_or_else(|| Error(format!("the fee coin {c} is spent or unknown")))?;
        return Ok(FeeSource::Coin {
            outpoint: op,
            txout,
        });
    }
    Ok(FeeSource::Locked)
}

/// A template with the claim leaf's witness on its lock inputs, for sizing only.
fn with_claim_witness(t: &PayLockTerms, s: &paylock::LockSpend) -> Transaction {
    let mut tx = s.tx.clone();
    let tree = t.tree().expect("terms build");
    for &i in &s.lock_inputs {
        tx.input[i].witness.script_witness = vec![
            vec![],
            vec![0; 64],
            tree.claim.to_bytes(),
            tree.claim_control.clone(),
        ];
    }
    tx
}

fn claims_json(claims: &[Transaction]) -> Value {
    json!({
        "claims": claims.iter().map(tx_hex).collect::<Vec<_>>(),
        "txids": claims.iter().map(|c| c.txid().to_string()).collect::<Vec<_>>(),
        "fees": claims.iter().map(|c| fee_of(c).map(|f| f.1)).collect::<Vec<_>>(),
        "fee_asset": claims.first().and_then(fee_of).map(|f| f.0.to_string()),
    })
}

fn btc_network(btc: &BtcChain) -> bitcoin::Network {
    match btc
        .rpc
        .call("getblockchaininfo", json!([]))
        .ok()
        .and_then(|v| v["chain"].as_str().map(String::from))
        .as_deref()
    {
        Some("main") => bitcoin::Network::Bitcoin,
        Some("regtest") => bitcoin::Network::Regtest,
        Some("signet") => bitcoin::Network::Signet,
        _ => bitcoin::Network::Testnet,
    }
}

fn run(cmd: &str, a: &Args) -> Result<Value, Error> {
    match cmd {
        "activation" => {
            let active = activation(&seq()?)?;
            Ok(json!({"payment_lock": active, "btc_payment": active}))
        }
        "terms" => {
            // Activation first: before the rule applies to the next block, the opcodes are
            // OP_SUCCESS and the lock would be anyone's. No lock and no receiving address
            // is built then; the product keeps today's swap.
            let seq = seq()?;
            if !activation(&seq)? {
                return Ok(json!({
                    "payment_lock": false,
                    "use": "today's swap",
                    "reason": "this node does not put its next block under the rule the payment lock needs",
                    "activation": {"btc_payment": false},
                }));
            }
            let btc = btc()?;
            let floor = match a.get("floor") {
                Some(f) => f.parse().map_err(|_| Error("--floor".into()))?,
                None => paylock::floor_for(seq.tip_anchor()?),
            };
            let deadline = match a.get("deadline") {
                Some(d) => d.parse().map_err(|_| Error("--deadline".into()))?,
                None => {
                    let margin = a
                        .get("margin")
                        .map(|m| m.parse().unwrap_or(paylock::DEFAULT_DEADLINE_MARGIN));
                    paylock::deadline_for(
                        btc.tip()?,
                        margin.unwrap_or(paylock::DEFAULT_DEADLINE_MARGIN),
                    )
                }
            };
            let mut t = PayLockTerms::new(
                arg(a, "asset")?
                    .parse()
                    .map_err(|e| Error(format!("--asset: {e}")))?,
                num(a, "atoms")?,
                num(a, "price")?,
                xonly(a, "buyer")?,
                xonly(a, "seller")?,
                bitcoin::PublicKey::from_slice(&hex_decode(arg(a, "receive-key")?)?)
                    .map_err(|e| Error(format!("--receive-key: {e}")))?,
                floor,
                deadline,
            )?;
            if let Some(pa) = a.get("fee-pot-asset") {
                t = t.with_fee_pot(FeePot {
                    asset: pa
                        .parse()
                        .map_err(|e| Error(format!("--fee-pot-asset: {e}")))?,
                    atoms: num(a, "fee-pot-atoms")?,
                })?;
            }
            let tree = t.tree()?;
            let locked_ok = seq.fee_asset_accepted(&t.asset)?;
            let pot_ok = match &t.fee_pot {
                Some(p) => Some(seq.fee_asset_accepted(&p.asset)?),
                None => None,
            };
            let claim_fee = if locked_ok {
                "the locked asset"
            } else if pot_ok == Some(true) {
                "the fee pot"
            } else {
                "none the node accepts: the buyer must pay the claim's fee from a coin of its own, and the seller its refund's"
            };
            let mut out = json!({
                "payment_lock": true,
                "terms": t.to_json(),
                "lock_script_pubkey": hex_encode(tree.script_pubkey.as_bytes()),
                "receive_address": t.receive_address(btc_network(&btc)).to_string(),
                "fee": {"locked_asset_accepted": locked_ok, "fee_pot_accepted": pot_ok, "claim_pays_from": claim_fee},
            });
            if let Some(p) = &t.fee_pot {
                out["fee_pot"] = json!({"asset": p.asset.to_string(), "atoms": p.atoms,
                    "note": "the lock transaction pays the pot to lock_script_pubkey too, as a second output"});
            }
            Ok(out)
        }
        "check-funding" => {
            let (seq, btc) = (seq()?, btc()?);
            let txids = arg(a, "txid")?
                .split(',')
                .map(|t| t.trim().parse())
                .collect::<Result<Vec<_>, _>>()
                .map_err(|e| Error(format!("--txid: {e}")))?;
            let asset = a
                .get("asset")
                .map(|x| x.parse().map_err(|e| Error(format!("--asset: {e}"))))
                .transpose()?;
            let refused = seq.funding_reasons(&btc, &txids, asset.as_ref())?;
            Ok(json!({"ok": refused.is_empty(), "refused": refused}))
        }
        "check-lock" => {
            let (seq, btc) = (seq()?, btc()?);
            lock_report(
                &seq,
                &btc,
                &terms_of(a)?,
                &outpoint(arg(a, "lock")?)?,
                &coins_of(a)?,
            )
        }
        "sign-claim" => {
            let t = terms_of(a)?;
            let lock = outpoint(arg(a, "lock")?)?;
            let seq = seq()?;
            let genesis = seq.genesis()?;
            let sk = key_of(a)?;
            let to = script(a, "to")?;
            let source = fee_source(a, &seq, &t, &lock)?;
            let change = a.get("change").map(|_| script(a, "change")).transpose()?;
            let plan_with = |fee: u64| FeePlan {
                source: source.clone(),
                fee,
                change: change.clone(),
            };
            let fee_asset = plan_with(1).asset(&t)?;
            // Fail closed: a claim whose fee the node does not accept is never mined.
            if !seq.fee_asset_accepted(&fee_asset)? {
                return Err(Error(format!(
                    "block producers do not accept a fee in asset {fee_asset}: a claim paying it would never be mined. \
                     Pay the fee from the lock's fee pot (--fee-pot) or a coin of your own in an accepted asset (--fee-coin)"
                )));
            }
            // The second step of a fee coin: the wallet signed the coin's input of each template.
            if let Some(signed) = a.get("wallet-signed") {
                let mut claims = vec![];
                for h in signed.split(',') {
                    let w: Transaction = deserialize(&hex_decode(h.trim())?)
                        .map_err(|e| Error(format!("--wallet-signed: {e}")))?;
                    let (_, fee) =
                        fee_of(&w).ok_or_else(|| Error("--wallet-signed: no fee output".into()))?;
                    claims.push(paylock::sign_claim_with(
                        &t,
                        lock,
                        to.clone(),
                        &plan_with(fee),
                        genesis,
                        &sk,
                        Some(&w),
                    )?);
                }
                return Ok(claims_json(&claims));
            }
            let going = paylock::lock_spend(
                &t,
                lock,
                to.clone(),
                &plan_with(a_fee(a)?),
                paylock::CLAIM_SEQUENCE,
            )?;
            let mut fees = vec![a_fee(a)?];
            let top = match a.get("top-fee").map(String::as_str) {
                None | Some("auto") => {
                    // V in the fee asset's atoms: the locked atoms, or their worth at the node's
                    // rates, or what the wallet states (--value).
                    let value = if fee_asset == t.asset {
                        t.atoms
                    } else if let Some(v) = a.get("value") {
                        v.parse()
                            .map_err(|_| Error("--value must be a number".into()))?
                    } else {
                        match (seq.fee_asset_rate(&t.asset)?, seq.fee_asset_rate(&fee_asset)?) {
                            (Some(rl), Some(rf)) if rf > 0 => {
                                (u128::from(t.atoms) * u128::from(rl) / u128::from(rf)) as u64
                            }
                            _ => {
                                return Err(Error(
                                    "the top tier is priced at the locked value in the fee asset, and the node prices only one of the two: \
                                     give --value (the locked value in atoms of the fee asset) or --top-fee"
                                        .into(),
                                ))
                            }
                        }
                    };
                    // Sized for the heaviest proof of a payment our wallets make
                    // (`PRICED_PROOF_BYTES`): a heavier claim would lower its fee rate.
                    let v = paylock::claim_vsize(
                        &with_claim_witness(&t, &going),
                        paylock::PRICED_PROOF_BYTES,
                    );
                    Some(paylock::top_tier_fee(
                        value,
                        v,
                        paylock::BLOCK_VSIZE,
                        paylock::TOP_TIER_BLOCKS,
                        2,
                    ))
                }
                Some("none") => None,
                Some(n) => Some(n.parse().map_err(|_| Error("--top-fee".into()))?),
            };
            if let Some(top) = top.filter(|f| *f > fees[0]) {
                paylock::lock_spend(
                    &t,
                    lock,
                    to.clone(),
                    &plan_with(top),
                    paylock::CLAIM_SEQUENCE,
                )
                .map_err(|e| {
                    Error(format!(
                        "the top tier's fee is {top} atoms, and its source cannot pay it ({e}): \
                             use a larger fee coin, or name the tier with --top-fee"
                    ))
                })?;
                fees.push(top);
            }
            if matches!(source, FeeSource::Coin { .. }) {
                let templates = fees
                    .iter()
                    .map(|f| {
                        paylock::lock_spend(
                            &t,
                            lock,
                            to.clone(),
                            &plan_with(*f),
                            paylock::CLAIM_SEQUENCE,
                        )
                        .map(|s| tx_hex(&s.tx))
                    })
                    .collect::<Result<Vec<_>, _>>()?;
                return Ok(json!({
                    "templates": templates,
                    "fees": fees,
                    "fee_asset": fee_asset.to_string(),
                    "sign_input": 1,
                    "next": "sign input 1 of each template with the coin's wallet, then run sign-claim again with --wallet-signed",
                }));
            }
            let claims = fees
                .iter()
                .map(|f| {
                    paylock::sign_claim_with(
                        &t,
                        lock,
                        to.clone(),
                        &plan_with(*f),
                        genesis,
                        &sk,
                        None,
                    )
                })
                .collect::<Result<Vec<_>, _>>()?;
            Ok(claims_json(&claims))
        }
        "complete" => {
            let t = terms_of(a)?;
            let lock = outpoint(arg(a, "lock")?)?;
            let claim: Transaction =
                deserialize(&hex_decode(arg(a, "claim")?)?).map_err(|e| Error(e.to_string()))?;
            let (seq, btc) = (seq()?, btc()?);
            match complete_claim(&seq, &btc, &t, &lock, &claim, arg(a, "payment")?)? {
                Completion::Ready {
                    tx,
                    height,
                    vout,
                    proof_bytes,
                } => {
                    let sent = if a.contains_key("send") {
                        Some(seq.send(&tx).map(|t| t.to_string()))
                    } else {
                        None
                    };
                    Ok(json!({
                        "state": "ready", "hex": tx_hex(&tx), "txid": tx.txid().to_string(),
                        "payment_height": height, "payment_vout": vout, "proof_bytes": proof_bytes,
                        "sent": sent.as_ref().map(|r| r.as_ref().ok().cloned()),
                        "send_error": sent.and_then(|r| r.err().map(|e| e.0)),
                    }))
                }
                Completion::Waiting(w) => Ok(json!({"state": "waiting", "reason": w})),
                Completion::Never(w) => Ok(json!({"state": "never", "reason": w})),
            }
        }
        "check-payment" => {
            let checked =
                paylock::check_swap_payment(&terms_of(a)?, &hex_decode(arg(a, "payment-hex")?)?);
            Ok(json!({"ok": checked.is_ok(), "reason": checked.err().map(|e| e.to_string())}))
        }
        "notice" => {
            use lwk_wollet::btc::notice;
            let coin: bitcoin::OutPoint = arg(a, "coin")?
                .parse()
                .map_err(|e| Error(format!("--coin: {e}")))?;
            let script = bitcoin::ScriptBuf::from(hex_decode(arg(a, "script")?)?);
            let message = notice::message(&terms_of(a)?, &coin, arg(a, "maker")?)?;
            if let Some(h) = a.get("signed") {
                let tx = bitcoin::consensus::encode::deserialize(&hex_decode(h)?)
                    .map_err(|e| Error(format!("--signed: {e}")))?;
                let sig = notice::signature(&tx)?;
                notice::verify(&message, &script, &sig)?;
                return Ok(json!({"message": message, "sig": sig}));
            }
            let first = notice::to_spend(&message, &script).compute_txid();
            Ok(json!({
                "message": message,
                "tx": hex_encode(&bitcoin::consensus::encode::serialize(&notice::unsigned(&message, &script))),
                "prevout": {"txid": first.to_string(), "vout": 0, "scriptPubKey": hex_encode(script.as_bytes()), "amount": 0},
            }))
        }
        "check-notice" => {
            use lwk_paylock::notice::{self, Notice, Rules};
            let read = |k: &str| -> Result<Value, Error> {
                let t = arg(a, k)?;
                let text = if t.trim_start().starts_with('[') {
                    t.to_string()
                } else {
                    std::fs::read_to_string(t).map_err(|e| Error(format!("{t}: {e}")))?
                };
                serde_json::from_str(&text).map_err(|e| Error(format!("--{k}: {e}")))
            };
            let mut rules = Rules {
                surge: a.contains_key("surge"),
                ..Rules::default()
            };
            let set = |k: &str, to: &mut u64| -> Result<(), Error> {
                if a.contains_key(k) {
                    *to = num(a, k)?;
                }
                Ok(())
            };
            let (mut trace, mut window) = (rules.trace as u64, rules.window as u64);
            set("trace", &mut trace)?;
            set("window", &mut window)?;
            set("cooldown", &mut rules.cooldown)?;
            set("unlocked", &mut rules.unlocked)?;
            rules.trace = trace as usize;
            rules.window = u32::try_from(window).map_err(|_| Error("--window".into()))?;
            let coins = match notice::coins(&read("coins")?) {
                Ok(c) => c,
                Err(e) => {
                    return Ok(json!({"ok": false, "refusal": {"code": "bad_notice", "why": e.0}}))
                }
            };
            // Another's notice that does not read is nobody's.
            let book: Vec<Notice> = read("book")?
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|n| Notice::from_json(n).ok())
                .collect();
            let r = notice::judge(
                &btc()?,
                &seq()?,
                &terms_of(a)?,
                arg(a, "maker")?,
                &coins,
                &book,
                &rules,
                service::now_secs(),
            )?;
            Ok(json!({"ok": r.is_none(), "refusal": r.map(|r| r.to_json())}))
        }
        "cancel" => {
            let values = arg(a, "values")?
                .split(',')
                .map(|v| {
                    v.trim()
                        .parse::<u64>()
                        .map_err(|_| Error("--values".into()))
                })
                .collect::<Result<Vec<_>, _>>()?;
            let pay = hex_decode(arg(a, "payment-hex")?)?;
            let to = bitcoin::ScriptBuf::from(hex_decode(arg(a, "to")?)?);
            // The least fee that still replaces the payment (BIP125), unless more is asked.
            let floor = paylock::cancel_fee_floor(&pay, &values, to.clone())?;
            let fee = match a.get("fee") {
                Some(_) => num(a, "fee")?,
                None => floor,
            };
            let deadline =
                u32::try_from(num(a, "deadline")?).map_err(|_| Error("--deadline".into()))?;
            let tx = paylock::cancel_template(&pay, &values, to, fee, deadline)?;
            Ok(json!({
                "hex": hex_encode(&bitcoin::consensus::encode::serialize(&tx)),
                "txid": tx.compute_txid().to_string(),
                "fee": fee,
                "fee_floor": floor,
            }))
        }
        "sign-refund" => {
            let t = terms_of(a)?;
            let lock = outpoint(arg(a, "lock")?)?;
            let seq = seq()?;
            // The seller refunds only when no payment to its receiving script is mined in
            // the lock's heights (section 8.2, step 7): such a payment is a buyer's, and
            // its claim can still be mined. `--despite-payment` signs anyway.
            if !a.contains_key("despite-payment") {
                let btc = btc()?;
                let hi = t.deadline.min(btc.tip()?);
                let spk = t.receive_script_pubkey();
                if let Some((txid, h)) =
                    btc.paid_to(spk.as_bytes(), t.price_sat, t.floor + 1, hi)?
                {
                    return Err(Error(format!(
                        "a payment to the receiving address ({txid}, Bitcoin block {h}) is in the lock's heights: \
                         the buyer's claim can still be mined, so this wallet does not refund"
                    )));
                }
            }
            let source = fee_source(a, &seq, &t, &lock)?;
            let plan = FeePlan {
                source: source.clone(),
                fee: a_fee(a)?,
                change: a.get("change").map(|_| script(a, "change")).transpose()?,
            };
            let fee_asset = plan.asset(&t)?;
            if !seq.fee_asset_accepted(&fee_asset)? {
                return Err(Error(format!(
                    "block producers do not accept a fee in asset {fee_asset}: a refund paying it would never be mined. \
                     Pay the fee from the lock's fee pot (--fee-pot) or a coin of your own in an accepted asset (--fee-coin)"
                )));
            }
            let wallet_signed: Option<Transaction> = match a.get("wallet-signed") {
                Some(h) => Some(
                    deserialize(&hex_decode(h)?)
                        .map_err(|e| Error(format!("--wallet-signed: {e}")))?,
                ),
                None => None,
            };
            if matches!(source, FeeSource::Coin { .. }) && wallet_signed.is_none() {
                let s = paylock::lock_spend(
                    &t,
                    lock,
                    script(a, "to")?,
                    &plan,
                    paylock::CLAIM_SEQUENCE,
                )?;
                return Ok(json!({"template": tx_hex(&s.tx), "sign_input": 1,
                    "next": "sign input 1 with the coin's wallet, then run sign-refund again with --wallet-signed"}));
            }
            let tx = paylock::sign_refund_with(
                &t,
                lock,
                script(a, "to")?,
                &plan,
                seq.genesis()?,
                &key_of(a)?,
                wallet_signed.as_ref(),
            )?;
            let sent = if a.contains_key("send") {
                Some(seq.send(&tx).map(|t| t.to_string()))
            } else {
                None
            };
            Ok(json!({
                "hex": tx_hex(&tx), "txid": tx.txid().to_string(),
                "sent": sent.as_ref().map(|r| r.as_ref().ok().cloned()),
                "send_error": sent.and_then(|r| r.err().map(|e| e.0)),
            }))
        }
        "serve" => {
            let interval = a
                .get("interval")
                .and_then(|s| s.parse::<f64>().ok())
                .unwrap_or(2.0);
            let token = match a.get("token-file") {
                Some(p) => {
                    let t = std::fs::read_to_string(p)
                        .map_err(|e| Error(format!("{p}: {e}")))?
                        .trim()
                        .to_string();
                    if t.len() < 16 {
                        return Err(Error("the token must be at least 16 characters".into()));
                    }
                    Some(t)
                }
                None => None,
            };
            let mut limits = service::Limits::default();
            if let Some(n) = a.get("max-jobs") {
                limits.max_jobs = n.parse().map_err(|_| Error("--max-jobs".into()))?;
            }
            if let Some(n) = a.get("jobs-per-client") {
                limits.jobs_per_client =
                    n.parse().map_err(|_| Error("--jobs-per-client".into()))?;
            }
            if let Some(n) = a.get("watch-depth") {
                limits.watch_depth = n.parse().map_err(|_| Error("--watch-depth".into()))?;
            }
            if let Some(n) = a.get("watch-every") {
                limits.watch_every =
                    Duration::from_secs_f64(n.parse().map_err(|_| Error("--watch-every".into()))?);
            }
            // A slow node is given up on after 15 s, so one job's call cannot hold the
            // round; the cancel thread and intake give up after 3 s, so no send holds a
            // cancel back and no check holds intake for long.
            let (t, tc) = (Duration::from_secs(15), Duration::from_secs(3));
            let allow_unreported_finality = a.contains_key("allow-unreported-finality");
            if allow_unreported_finality {
                eprintln!("paylock: --allow-unreported-finality: where the Sequentia node does not report posfinal, a claim is taken as final by the finalized height alone");
            }
            let seq_with = |timeout| -> Result<SeqChain, Error> {
                Ok(SeqChain {
                    rpc: rpc_with("SEQ", timeout)?,
                    allow_unreported_finality,
                })
            };
            service::serve(
                service::Clients {
                    seq: seq_with(t)?,
                    btc: BtcChain {
                        rpc: rpc_with("BTC", t)?,
                    },
                    seq_refunds: seq_with(t)?,
                    btc_refunds: BtcChain {
                        rpc: rpc_with("BTC", t)?,
                    },
                    seq_cancels: seq_with(tc)?,
                    btc_cancels: BtcChain {
                        rpc: rpc_with("BTC", tc)?,
                    },
                    seq_intake: seq_with(tc)?,
                    btc_intake: BtcChain {
                        rpc: rpc_with("BTC", tc)?,
                    },
                },
                std::path::Path::new(arg(a, "data")?),
                arg(a, "listen")?,
                Duration::from_secs_f64(interval),
                limits,
                service::Access { token },
            )?;
            Ok(json!({}))
        }
        _ => Err(Error(format!(
            "unknown command {cmd}; see the crate documentation"
        ))),
    }
}

fn main() -> ExitCode {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    let Some(cmd) = argv.first() else {
        eprintln!("usage: paylock <activation|terms|check-lock|sign-claim|complete|cancel|sign-refund|serve> [--arg value ...]");
        return ExitCode::from(2);
    };
    match parse(&argv[1..]).and_then(|a| run(cmd, &a)) {
        Ok(v) => {
            println!("{v}");
            ExitCode::SUCCESS
        }
        Err(e) => {
            println!("{}", json!({"error": e.0}));
            ExitCode::from(1)
        }
    }
}
