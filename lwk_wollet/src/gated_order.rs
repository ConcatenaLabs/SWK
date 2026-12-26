//! Gated orders: a holder's resting offer to sell a restricted (OpenAMP) asset
//! on the chain, filled while its maker is offline.
//!
//! The scripts are openampd's (`openampd/internal/elements/gated.go` in the
//! `openamp` repository), checked byte for byte against the same golden
//! vectors, which the node's test framework produced.
//!
//! `P2TR(NUMS, [fill, [refund, claw]])` (no `claw` without clawback):
//!
//! ```text
//! fill  : <K_policy> OP_CHECKSIGVERIFY <a SeqDEX fill covenant>
//! refund: <expiry> OP_CHECKLOCKTIMEVERIFY OP_DROP
//!         OP_PUSHCURRENTINPUTINDEX OP_0 OP_EQUALVERIFY
//!         OP_PUSHCURRENTINPUTINDEX OP_INSPECTINPUTISSUANCE OP_0 OP_EQUALVERIFY
//!         OP_0 OP_INSPECTOUTPUTSCRIPTPUBKEY OP_1 OP_EQUALVERIFY <maker's enclave program> OP_EQUALVERIFY
//!         OP_0 OP_INSPECTOUTPUTASSET OP_1 OP_EQUALVERIFY <asset> OP_EQUALVERIFY
//!         OP_0 OP_INSPECTOUTPUTVALUE OP_1 OP_EQUALVERIFY
//!         OP_0 OP_INSPECTINPUTVALUE OP_1 OP_EQUALVERIFY OP_EQUAL
//! claw  : <K_issuer> OP_CHECKSIGVERIFY <K_policy> OP_CHECKSIG
//! ```
//!
//! The fill is SeqDEX's tapscript fill covenant behind the policy key: every
//! fill needs the policy server's signature, which it gives only together with
//! the broadcast (`POST /v1/cosign` with `order_inputs` and `"broadcast":
//! true`). A taker therefore builds the fill exactly as for an ordinary SeqDEX
//! order, with this tree's `fill` leaf and control block, signs its own inputs,
//! and hands the transaction to the policy server, which completes the order
//! input's witness (`<policy sig> <fill leaf> <control>`) and broadcasts. The
//! taker's receipt of the asset must pay its own enclave.
//!
//! The refund needs no key: after the expiry the order must be input 0 and
//! output 0 must carry its whole value, read from the input, home to the
//! maker's enclave. One refund per transaction, so no refund output can also
//! count for another covenant in the same transaction.

use crate::elements::opcodes::all::*;
use crate::elements::script::Builder;
use crate::elements::secp256k1_zkp::XOnlyPublicKey;
use crate::elements::{AssetId, Script};
use crate::error::Error;
use crate::swap_htlc::{asset_bytes, build, check_sig_pair, time_lock, SwapTree, MIN_TIME_LOCK};

/// The largest fill covenant a gated order wraps (openampd's bound).
pub const GATED_FILL_MAX: usize = 1000;

/// Everything a gated order's scripts commit to.
#[derive(Debug, Clone)]
pub struct GatedOrderTerms {
    /// The asset's policy key.
    pub policy: XOnlyPublicKey,
    /// The SeqDEX fill covenant the order wraps, without the gate.
    pub fill: Vec<u8>,
    /// The clawback key, only where the asset elected clawback.
    pub issuer: Option<XOnlyPublicKey>,
    /// The refund opens at this median time past (at least [`MIN_TIME_LOCK`]).
    pub expiry: u32,
    /// The maker's enclave: its v1 witness program.
    pub maker_program: [u8; 32],
    /// The restricted asset.
    pub asset: AssetId,
}

/// The policy gate followed by the fill covenant.
pub fn gated_fill_leaf(policy: &XOnlyPublicKey, fill: &[u8]) -> Script {
    let mut v = Builder::new()
        .push_slice(&policy.serialize())
        .push_opcode(OP_CHECKSIGVERIFY)
        .into_script()
        .into_bytes();
    v.extend_from_slice(fill);
    Script::from(v)
}

/// The gated order: leaves `fill`, `refund` and, with clawback, `claw`.
pub fn gated_order_tree(t: &GatedOrderTerms) -> Result<SwapTree, Error> {
    gated_order_tree_inner(t, true)
}

/// The pre-upgrade gated order without the refund leaf's input-issuance guard,
/// for refunding pre-upgrade in-flight orders.
pub fn gated_order_tree_legacy(t: &GatedOrderTerms) -> Result<SwapTree, Error> {
    gated_order_tree_inner(t, false)
}

fn gated_order_tree_inner(t: &GatedOrderTerms, guard_issuance: bool) -> Result<SwapTree, Error> {
    if t.expiry < MIN_TIME_LOCK {
        return Err(Error::Generic(format!(
            "expiry {} is a height: an order's expiry is a time (>= {MIN_TIME_LOCK})",
            t.expiry
        )));
    }
    if t.fill.is_empty() || t.fill.len() > GATED_FILL_MAX {
        return Err(Error::Generic(format!(
            "the fill covenant must be 1 to {GATED_FILL_MAX} bytes"
        )));
    }
    let mut refund = time_lock(Builder::new(), t.expiry)
        .push_opcode(OP_PUSHCURRENTINPUTINDEX)
        .push_int(0)
        .push_opcode(OP_EQUALVERIFY);
    if guard_issuance {
        refund = refund
            .push_opcode(OP_PUSHCURRENTINPUTINDEX)
            .push_opcode(OP_INSPECTINPUTISSUANCE)
            .push_int(0)
            .push_opcode(OP_EQUALVERIFY);
    }
    let refund = refund
        .push_int(0)
        .push_opcode(OP_INSPECTOUTPUTSCRIPTPUBKEY)
        .push_int(1)
        .push_opcode(OP_EQUALVERIFY)
        .push_slice(&t.maker_program)
        .push_opcode(OP_EQUALVERIFY)
        .push_int(0)
        .push_opcode(OP_INSPECTOUTPUTASSET)
        .push_int(1)
        .push_opcode(OP_EQUALVERIFY)
        .push_slice(&asset_bytes(&t.asset))
        .push_opcode(OP_EQUALVERIFY)
        .push_int(0)
        .push_opcode(OP_INSPECTOUTPUTVALUE)
        .push_int(1)
        .push_opcode(OP_EQUALVERIFY)
        .push_int(0)
        .push_opcode(OP_INSPECTINPUTVALUE)
        .push_int(1)
        .push_opcode(OP_EQUALVERIFY)
        .push_opcode(OP_EQUAL)
        .into_script();
    let mut leaves = vec![
        ("fill", gated_fill_leaf(&t.policy, &t.fill)),
        ("refund", refund),
    ];
    if let Some(issuer) = &t.issuer {
        leaves.push(("claw", check_sig_pair(issuer, &t.policy).into_script()));
    }
    build(leaves)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::elements::hex::{FromHex, ToHex};
    use std::collections::BTreeMap;

    const VECTORS: &str = include_str!("../tests/data/htlc_vectors.json");

    fn h32(s: &str) -> [u8; 32] {
        Vec::<u8>::from_hex(s).unwrap().try_into().unwrap()
    }

    #[test]
    fn gated_orders_match_the_test_framework() {
        let vs: BTreeMap<String, serde_json::Value> = serde_json::from_str(VECTORS).unwrap();
        for name in ["gated_claw", "gated_noclaw"] {
            let v = &vs[name];
            let s = |k: &str| v[k].as_str().unwrap().to_string();
            let x = |k: &str| XOnlyPublicKey::from_slice(&h32(&s(k))).unwrap();
            let t = GatedOrderTerms {
                policy: x("policy_x"),
                fill: Vec::<u8>::from_hex(&s("fill")).unwrap(),
                issuer: (!s("issuer_x").is_empty()).then(|| x("issuer_x")),
                expiry: v["expiry"].as_u64().unwrap() as u32,
                maker_program: h32(&s("maker_program")),
                asset: AssetId::from_slice(&h32(&s("asset"))).unwrap(),
            };
            let tree = gated_order_tree(&t).unwrap();
            assert_eq!(tree.script_pubkey.to_hex(), s("spk"), "{name} spk");
            let mut leaves = vec!["fill", "refund"];
            if t.issuer.is_some() {
                leaves.push("claw");
            }
            assert_eq!(tree.leaves.len(), leaves.len(), "{name} leaves");
            for l in leaves {
                let (script, control) = tree.leaf(l).unwrap();
                assert_eq!(
                    script.to_hex(),
                    s(&format!("{l}_script")),
                    "{name} {l} script"
                );
                assert_eq!(
                    control.to_hex(),
                    s(&format!("{l}_control")),
                    "{name} {l} control"
                );
            }
        }
    }

    #[test]
    fn an_expiry_is_a_time_and_the_fill_has_a_size() {
        let vs: BTreeMap<String, serde_json::Value> = serde_json::from_str(VECTORS).unwrap();
        let p = XOnlyPublicKey::from_slice(&h32(vs["gated_noclaw"]["policy_x"].as_str().unwrap()))
            .unwrap();
        let t = GatedOrderTerms {
            policy: p,
            fill: vec![0x51],
            issuer: None,
            expiry: MIN_TIME_LOCK,
            maker_program: [7; 32],
            asset: AssetId::from_slice(&[1; 32]).unwrap(),
        };
        assert!(gated_order_tree(&t).is_ok());
        assert!(gated_order_tree(&GatedOrderTerms {
            expiry: MIN_TIME_LOCK - 1,
            ..t.clone()
        })
        .is_err());
        assert!(gated_order_tree(&GatedOrderTerms {
            fill: vec![],
            ..t.clone()
        })
        .is_err());
        assert!(gated_order_tree(&GatedOrderTerms {
            fill: vec![0; GATED_FILL_MAX + 1],
            ..t
        })
        .is_err());
    }

    #[test]
    fn gated_order_refund_forbids_input_issuance_and_keeps_legacy() {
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
        let frozen_legacy = [
            (
                "gated_claw",
                "51206cf63b643cb0f9cf5501ec4fe045721e718c2a3a08d85fffae75766aec0bdb49",
                "04e9b9f46ab175cd008800d151882062c0a046dacce86ddd0343c6d3c7c79c2208ba0d9c9cf24a6d046d21d21f90f78800ce518820000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f8800cf518800c9518887",
                "c550929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac07c6f03515d27cc7b1d13740c343648ce451ed4de790b9b677b7e1691fb44348d75378a33aeb8bb8eeb3d0ffeb2eb34dd51c160dcb696d7c931c203dff18137dc",
            ),
            (
                "gated_noclaw",
                "5120a1c74f07ae190c0bbc291531ee96e68e3b1fb829043bf92d0037f170039c0ff5",
                "0400943577b175cd008800d151882062c0a046dacce86ddd0343c6d3c7c79c2208ba0d9c9cf24a6d046d21d21f90f78800ce518820000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f8800cf518800c9518887",
                "c450929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac075378a33aeb8bb8eeb3d0ffeb2eb34dd51c160dcb696d7c931c203dff18137dc",
            ),
        ];
        let vs: BTreeMap<String, serde_json::Value> = serde_json::from_str(VECTORS).unwrap();
        for (name, want_spk, want_refund, want_control) in frozen_legacy {
            let v = &vs[name];
            let s = |k: &str| v[k].as_str().unwrap().to_string();
            let x = |k: &str| XOnlyPublicKey::from_slice(&h32(&s(k))).unwrap();
            let t = GatedOrderTerms {
                policy: x("policy_x"),
                fill: Vec::<u8>::from_hex(&s("fill")).unwrap(),
                issuer: (!s("issuer_x").is_empty()).then(|| x("issuer_x")),
                expiry: v["expiry"].as_u64().unwrap() as u32,
                maker_program: h32(&s("maker_program")),
                asset: AssetId::from_slice(&h32(&s("asset"))).unwrap(),
            };
            let cur = gated_order_tree(&t).unwrap();
            let leg = gated_order_tree_legacy(&t).unwrap();
            assert_eq!(leg.script_pubkey.to_hex(), want_spk, "{name} legacy spk");
            let (leg_refund_script, leg_cb) = leg.leaf("refund").unwrap();
            assert_eq!(
                leg_refund_script.to_hex(),
                want_refund,
                "{name} legacy refund"
            );
            assert_eq!(leg_cb.to_hex(), want_control, "{name} legacy control");
            let cur_refund = cur.leaf("refund").unwrap().0.as_bytes();
            let leg_refund = leg_refund_script.as_bytes();
            let split = leg_refund
                .windows(anchor.len())
                .position(|w| w == anchor)
                .unwrap()
                + anchor.len();
            let mut want_cur = Vec::with_capacity(leg_refund.len() + guard.len());
            want_cur.extend_from_slice(&leg_refund[..split]);
            want_cur.extend_from_slice(&guard);
            want_cur.extend_from_slice(&leg_refund[split..]);
            assert_eq!(cur_refund, want_cur.as_slice(), "{name} exact splice");
            assert_ne!(cur.script_pubkey, leg.script_pubkey);
            assert_eq!(cur.leaf("fill").unwrap().0, leg.leaf("fill").unwrap().0);
        }
    }
}
