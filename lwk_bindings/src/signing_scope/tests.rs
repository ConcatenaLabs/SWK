use std::sync::Arc;

use elements::bitcoin::PublicKey;
use elements::confidential::{AssetBlindingFactor, ValueBlindingFactor};
use elements::hashes::Hash;
use elements::pset::{Input, Output, PartiallySignedTransaction, PsbtSighashType};
use elements::{
    LockTime, OutPoint, Script, Sequence, Transaction, TxIn, TxOut, TxOutSecrets, Txid,
};
use serde_json::{json, Value};

use lwk_common::Signer as _;
use lwk_wollet::{Chain, DownloadTxResult, Update};

use crate::{types::SecretKey, LwkError, Mnemonic, Network, Pset, Signer, Wollet};

// The wallet holds one coin at index zero. The same seed can also sign the
// second input, whose address the wallet has never scanned.
fn fixture() -> (Arc<Wollet>, Arc<Signer>, SecretKey, Pset) {
    let network = Network::regtest_default();
    let signer = Signer::new(
        &Mnemonic::new(lwk_test_util::TEST_MNEMONIC).unwrap(),
        &network,
    )
    .unwrap();
    let w = Wollet::new(&network, &signer.wpkh_slip77_descriptor().unwrap(), None).unwrap();
    let asset = network.policy_asset().into();
    let script = |i| {
        let address = w.address(Some(i)).unwrap().address();
        Script::from(address.script_pubkey().as_ref())
    };
    let spent = TxOutSecrets::new(
        asset,
        AssetBlindingFactor::zero(),
        30_000,
        ValueBlindingFactor::zero(),
    );
    let (coin, abf, vbf, _) = TxOut::new_not_last_confidential(
        &mut lwk_wollet::secp256k1::rand::thread_rng(),
        &lwk_wollet::EC,
        30_000,
        w.address(Some(0)).unwrap().address().as_ref().into(),
        asset,
        &[spent],
    )
    .unwrap();
    let tx = Transaction {
        version: 2,
        lock_time: LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint::new(Txid::from_byte_array([1; 32]), 0),
            ..Default::default()
        }],
        output: vec![coin.clone()],
    };
    let held = OutPoint::new(tx.txid(), 0);
    let secrets = TxOutSecrets::new(asset, abf, 30_000, vbf);
    let update = Update {
        version: 4,
        wollet_status: w.inner_wollet().unwrap().status(),
        new_txs: DownloadTxResult {
            txs: vec![(tx.txid(), tx)],
            unblinds: vec![(held, secrets)],
        },
        txid_height_new: vec![(held.txid, None)],
        txid_height_delete: vec![],
        timestamps: vec![],
        scripts_with_blinding_pubkey: vec![(
            Chain::External,
            0u32.into(),
            coin.script_pubkey.clone(),
            None,
        )],
        tip: lwk_test_util::liquid_block_1().header,
        unspent: vec![],
        last_unused: Default::default(),
    };
    w.apply_update(&update.into()).unwrap();

    let mut p = PartiallySignedTransaction::new_v2();
    let mut own = Input::from_prevout(held);
    own.in_utxo_rangeproof = coin.witness.rangeproof.clone();
    own.witness_utxo = Some(coin);
    p.add_input(own);
    let mut other = Input::from_prevout(OutPoint::new(Txid::from_byte_array([2; 32]), 0));
    other.witness_utxo = Some(TxOut {
        script_pubkey: script(500),
        ..TxOut::new_fee(100, asset)
    });
    let path = "m/84'/1'/0'/0/500".parse().unwrap();
    let pk = PublicKey::new(signer.inner.derive_xpub(&path).unwrap().public_key);
    other
        .bip32_derivation
        .insert(pk, (signer.inner.fingerprint(), path));
    p.add_input(other);
    p.add_output(Output::new_explicit(script(0), 30_000, asset, None));
    p.add_output(Output::new_explicit(Script::new(), 100, asset, None));
    let key = signer
        .inner
        .derive_xprv(&"m/84'/1'/0'/0/0".parse().unwrap())
        .unwrap()
        .private_key;
    (w, signer, key.into(), p.into())
}

fn read(w: &Wollet, p: &Pset, names: Vec<String>) -> Value {
    serde_json::from_str(&w.signing_scope(p, names).unwrap()).unwrap()
}

fn refused(result: Result<Arc<Pset>, LwkError>) -> Value {
    serde_json::from_str(&result.unwrap_err().to_string()).unwrap()
}

#[test]
fn scope_and_refusal_json_match_javascript() {
    let (w, _, _, p) = fixture();
    let mut p = p.inner();
    p.inputs_mut()[0].sequence = Some(Sequence::from_height(5));
    p.inputs_mut()[1].issuance_value_amount = Some(42);
    p.outputs_mut()[0].amount = Some(29_900);

    // Match lwk_wasm/src/wollet.rs exactly, including null fields and string amounts.
    // The fixture blinds its funding output randomly, so its IDs and digest vary.
    let scope = super::scope(&w.inner_wollet().unwrap(), &mut p, &[]).unwrap();
    let asset = scope.signed[0].asset.to_string();
    let issuance = &scope.issuances[0];
    assert_eq!(
        super::scope_json(&scope),
        json!({
            "refusal": null,
            "signedTxid": scope.signed_txid.to_string(),
            "lockTime": 0,
            "lockTimeBinds": false,
            "digest": scope.digest,
            "signed": [{
                "index": 0,
                "outpoint": scope.signed[0].outpoint.to_string(),
                "asset": asset,
                "value": "30000",
                "sighash": 1,
                "sighashName": "all",
                "output": null,
                "thisInputOnly": false,
                "sequence": 5,
                "relativeLock": { "blocks": 5 },
            }],
            "outputs": [{
                "index": 0, "script": scope.outputs[0].script, "mine": true,
                "hiddenToWallet": false, "fee": false, "asset": asset, "value": "29900",
            }, {
                "index": 1, "script": "", "mine": false,
                "hiddenToWallet": false, "fee": true, "asset": asset, "value": "100",
            }],
            "covered": [0, 1],
            "balance": { (asset.clone()): "-100" },
            "coversAllOutputs": true,
            "fees": [{ "asset": asset, "value": "100" }],
            "coversAllInputs": true,
            "issuances": [{
                "index": 1,
                "asset": issuance.asset.to_string(),
                "amount": "42",
                "token": issuance.token.to_string(),
                "tokenAmount": "0",
                "reissuance": false,
            }],
        })
    );

    p.inputs_mut()[0].sequence = Some(Sequence::from_512_second_intervals(2));
    assert_eq!(
        read(&w, &p.clone().into(), vec![])["signed"][0]["relativeLock"],
        json!({ "seconds": 1024 })
    );

    p.inputs_mut()[0].sighash_type = Some(PsbtSighashType::from_u32(0x81));
    assert_eq!(
        read(&w, &p.into(), vec![]),
        json!({ "refusal": {
            "code": "sighash-not-allowed",
            "input": 0,
            "sighash": 0x81,
            "sighashName": "all|anyonecanpay",
            "name": null,
            "message": "input 0: hash type all|anyonecanpay is not one the caller allowed",
        } })
    );
}

#[test]
fn both_signers_sign_only_the_wallet_coin() {
    let (w, signer, key, p) = fixture();
    assert_eq!(w.own_inputs(&p).unwrap(), [0]);
    assert_eq!(
        signer.sign(&p).unwrap().inner().inputs()[1]
            .partial_sigs
            .len(),
        1
    );
    let reading = read(&w, &p, vec![]);
    assert_eq!(reading["refusal"], Value::Null);
    assert_eq!(reading["signed"].as_array().unwrap().len(), 1);
    assert_eq!(reading["signed"][0]["index"], 0);
    assert_eq!(reading["signed"][0]["value"], "30000");
    assert_eq!(reading["signed"][0].get("relativeLock"), Some(&Value::Null));
    assert_eq!(reading["covered"], json!([0, 1]));
    assert_eq!(reading["fees"][0]["value"], "100");
    let digest = reading["digest"].as_str().unwrap();

    let own = signer.sign_own(&w, &p, vec![]).unwrap();
    assert_eq!(own, key.sign_own(&w, &p, vec![]).unwrap());
    let mut expected = own.inner();
    assert_eq!(expected.inputs()[0].partial_sigs.len(), 1);
    assert!(expected.inputs()[1].partial_sigs.is_empty());
    assert!(!expected.global.xpub.is_empty());
    lwk_wollet::strip_key_origins(&mut expected);
    // A supplied origin on the held coin must not select an extra signing key.
    let mut supplied = p.inner();
    supplied.inputs_mut()[0].bip32_derivation = supplied.inputs()[1].bip32_derivation.clone();
    let supplied = supplied.into();
    assert_eq!(read(&w, &supplied, vec![]), reading);
    let scoped = signer.sign_scoped(&w, &supplied, vec![], digest).unwrap();
    assert_eq!(scoped.inner(), expected);
    assert_eq!(scoped, key.sign_scoped(&w, &p, vec![], digest).unwrap());
    assert!(p.inner().inputs()[0].partial_sigs.is_empty());
    assert!(!p.inner().inputs()[1].bip32_derivation.is_empty());
}

#[test]
fn scoped_signing_requires_the_displayed_digest_and_all_signatures() {
    let (w, signer, key, p) = fixture();
    let reading = read(&w, &p, vec![]);
    let digest = reading["digest"].as_str().unwrap();
    let mut changed = p.inner();
    changed.outputs_mut()[0].amount = Some(29_999);
    let err = refused(signer.sign_scoped(&w, &changed.into(), vec![], digest));
    assert_eq!(err["refusal"]["code"], "digest-mismatch");

    let signed = signer.sign_own(&w, &p, vec![]).unwrap();
    let err = refused(key.sign_scoped(&w, &signed, vec![], digest));
    assert_eq!(err["refusal"]["code"], "not-all-signed");
    for result in [
        signer.sign_own(&w, &signed, vec![]),
        key.sign_own(&w, &signed, vec![]),
    ] {
        assert_eq!(result.unwrap_err().to_string(), "No signature added");
    }
}

#[test]
fn scope_and_signers_agree_on_refusals() {
    let (w, signer, key, p) = fixture();
    let check = |pset: &Pset, names: Vec<String>, code: &str| {
        let reading = read(&w, pset, names.clone());
        assert_eq!(reading["refusal"]["code"], code);
        assert_eq!(
            refused(signer.sign_scoped(&w, pset, names.clone(), "")),
            reading
        );
        assert_eq!(
            refused(key.sign_scoped(&w, pset, names.clone(), "")),
            reading
        );
        assert_eq!(refused(signer.sign_own(&w, pset, names.clone())), reading);
        assert_eq!(refused(key.sign_own(&w, pset, names)), reading);
        reading
    };
    let mut missing = p.inner();
    missing.remove_input(0);
    let missing = missing.into();
    assert!(w.own_inputs(&missing).is_err());
    check(&missing, vec![], "no-own-input");
    let mut wrong = p.inner();
    wrong.inputs_mut()[0].witness_utxo = None;
    let wrong = wrong.into();
    assert!(w.own_inputs(&wrong).is_err());
    check(&wrong, vec![], "witness-utxo-mismatch");

    let mut pegin = p.inner();
    pegin.inputs_mut()[0].previous_output_index |= 1 << 30;
    check(&pegin.into(), vec![], "pegin-on-own-coin");

    let mut single = p.inner();
    single.remove_output(1);
    single.remove_output(0);
    single.inputs_mut()[0].sighash_type = Some(PsbtSighashType::from_u32(3));
    check(
        &single.into(),
        vec!["single".into()],
        "sighash-no-output-at-index",
    );

    for (name, code) in [
        ("none", "sighash-name-covers-no-output"),
        ("invalid", "sighash-name-unknown"),
    ] {
        assert_eq!(check(&p, vec![name.into()], code)["refusal"]["name"], name);
    }
    for (hash, code) in [
        (2, "sighash-covers-no-output"),
        (0x41, "sighash-rangeproof-flag"),
        (4, "sighash-unsupported"),
        (0x81, "sighash-not-allowed"),
        (0x82, "sighash-covers-no-output"),
        (0x83, "sighash-not-allowed"),
        (0xc1, "sighash-rangeproof-flag"),
    ] {
        let mut bad = p.inner();
        bad.inputs_mut()[0].sighash_type = Some(PsbtSighashType::from_u32(hash));
        let reading = check(&bad.into(), vec![], code);
        assert_eq!(reading["refusal"]["input"], 0);
        assert_eq!(reading["refusal"]["sighash"], hash);
    }
}

#[test]
fn issuance_on_a_wallet_coin_is_only_allowed_for_wallet_built_psets() {
    let (w, signer, _, p) = fixture();
    let mut issuance = p.inner();
    issuance.inputs_mut()[0].issuance_value_amount = Some(42);
    let issuance = issuance.into();
    assert_eq!(w.own_inputs(&issuance).unwrap(), [0]);
    signer.sign_own(&w, &issuance, vec![]).unwrap();
    let reading = read(&w, &issuance, vec![]);
    assert_eq!(reading["refusal"]["code"], "issuance-on-own-coin");
    assert_eq!(
        refused(signer.sign_scoped(&w, &issuance, vec![], "")),
        reading
    );
}

#[test]
fn single_anyonecanpay_requires_explicit_approval() {
    let (w, signer, key, p) = fixture();
    let mut p = p.inner();
    p.inputs_mut()[0].sighash_type = Some(PsbtSighashType::from_u32(0x83));
    let p = p.into();
    let allowed = vec!["single|anyonecanpay".to_owned()];
    let reading = read(&w, &p, allowed.clone());
    assert_eq!(reading["covered"], json!([0]));
    assert_eq!(reading["coversAllInputs"], false);
    let digest = reading["digest"].as_str().unwrap();
    let err = refused(key.sign_scoped(&w, &p, vec![], digest));
    assert_eq!(err["refusal"]["code"], "sighash-not-allowed");
    let signed = signer.sign_scoped(&w, &p, allowed.clone(), digest).unwrap();
    let own = signer.sign_own(&w, &p, allowed).unwrap();
    assert_eq!(
        signed.inner().inputs()[0].partial_sigs,
        own.inner().inputs()[0].partial_sigs
    );
}
