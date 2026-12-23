//! What a wallet's reading of a PSET shows as its own is what the kit's signers sign: every
//! signer the kit exports is run over one set of inputs, each in a PSET of its own, and what it
//! signed is compared with what the reading made of that input. An input the reading shows as
//! nobody's gets no signature from any of them; an input one of them signs is read as the
//! wallet's, or refused.
//!
//! ```text
//! cargo test -p lwk_wollet --test reading_and_signers
//! ```

use std::str::FromStr;

use elements::bitcoin::bip32::{ChildNumber, DerivationPath, Fingerprint};
use elements::confidential::{AssetBlindingFactor, ValueBlindingFactor};
use elements::hashes::Hash as _;
use elements::pset::{Input, Output, PartiallySignedTransaction};
use elements::script::Builder;
use elements::{
    Address, AddressParams, BlockExtData, BlockHash, BlockHeader, OutPoint, Script, TxMerkleNode,
    TxOut, TxOutSecrets, Txid,
};
use lwk_common::{Network, Signer as _};
use lwk_signer::{sign_with_seckey, sign_with_seckey_filtered, SwSigner};
use lwk_wollet::clients::LastUnused;
use lwk_wollet::{Chain, DownloadTxResult, Update, Wollet, WolletBuilder, WolletDescriptor};

const MNEMONIC: &str =
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
const PARAMS: &AddressParams = &AddressParams::ELEMENTS;

fn asset() -> elements::AssetId {
    *Network::default_regtest().policy_asset()
}

/// The wallet, knowing its first three receive and change scripts.
fn wallet() -> (SwSigner, Wollet) {
    wallet_holding(None)
}

/// The same, holding the coins of `tx` when given.
fn wallet_holding(tx: Option<elements::Transaction>) -> (SwSigner, Wollet) {
    wallet_of(lwk_common::Singlesig::Wpkh, tx)
}

/// The signer's single-key wallet of `variant`, knowing its first three receive and change
/// scripts, holding the coins of `tx` when given.
fn wallet_of(
    variant: lwk_common::Singlesig,
    tx: Option<elements::Transaction>,
) -> (SwSigner, Wollet) {
    let signer = SwSigner::new(MNEMONIC, false).unwrap();
    let desc =
        lwk_common::singlesig_desc(&signer, variant, lwk_common::DescriptorBlindingKey::Slip77)
            .unwrap();
    let desc = WolletDescriptor::from_str(&desc).unwrap();
    let mut w = WolletBuilder::new(Network::default_regtest(), desc)
        .build()
        .unwrap();
    let mut scripts = vec![];
    for i in 0..3 {
        let child = ChildNumber::from_normal_idx(i).unwrap();
        let a = w.address(Some(i)).unwrap().address().clone();
        scripts.push((Chain::External, child, a.script_pubkey(), a.blinding_pubkey));
        let c = w.change(Some(i)).unwrap().address().clone();
        scripts.push((Chain::Internal, child, c.script_pubkey(), c.blinding_pubkey));
    }
    let status = w.status();
    w.apply_update(Update {
        version: 4,
        wollet_status: status,
        new_txs: DownloadTxResult::default(),
        txid_height_new: vec![],
        txid_height_delete: vec![],
        timestamps: vec![],
        scripts_with_blinding_pubkey: scripts,
        tip: BlockHeader {
            version: 1,
            prev_blockhash: BlockHash::all_zeros(),
            merkle_root: TxMerkleNode::all_zeros(),
            time: 0,
            height: 1,
            ext: BlockExtData::default(),
            bitcoin_anchor: Some((0, BlockHash::all_zeros())),
            pos_witness: None,
        },
        unspent: vec![],
        last_unused: LastUnused::default(),
    })
    .unwrap();
    if let Some(tx) = tx {
        w.apply_transaction(tx).unwrap();
    }
    (signer, w)
}

fn path(s: &str) -> DerivationPath {
    DerivationPath::from_str(s).unwrap()
}

fn key(signer: &SwSigner, at: &str) -> elements::bitcoin::PublicKey {
    elements::bitcoin::PublicKey::new(signer.derive_xpub(&path(at)).unwrap().public_key)
}

fn explicit(script: Script) -> TxOut {
    TxOut {
        asset: elements::confidential::Asset::Explicit(asset()),
        value: elements::confidential::Value::Explicit(30_000),
        nonce: elements::confidential::Nonce::Null,
        script_pubkey: script,
        witness: Default::default(),
    }
}

/// A one-input PSET spending `coin` (a coin the wallet does not hold in its records), with
/// `origin` as the input's key origin, and the witness or redeem script given.
fn pset(
    coin: TxOut,
    origin: (elements::bitcoin::PublicKey, Fingerprint, DerivationPath),
    witness_script: Option<Script>,
    redeem_script: Option<Script>,
) -> PartiallySignedTransaction {
    pset_at(
        OutPoint::new(Txid::from_byte_array([44; 32]), 0),
        coin,
        origin,
        witness_script,
        redeem_script,
    )
}

/// [`pset`] spending `outpoint`.
fn pset_at(
    outpoint: OutPoint,
    coin: TxOut,
    origin: (elements::bitcoin::PublicKey, Fingerprint, DerivationPath),
    witness_script: Option<Script>,
    redeem_script: Option<Script>,
) -> PartiallySignedTransaction {
    let mut pset = PartiallySignedTransaction::new_v2();
    let mut input = Input::from_prevout(outpoint);
    input.in_utxo_rangeproof = coin.witness.rangeproof.clone();
    input.witness_utxo = Some(coin);
    input.witness_script = witness_script;
    input.redeem_script = redeem_script;
    let (pk, fp, p) = origin;
    input.bip32_derivation.insert(pk, (fp, p));
    pset.add_input(input);
    let other = Script::from(
        vec![0x00, 0x14]
            .into_iter()
            .chain([7u8; 20])
            .collect::<Vec<_>>(),
    );
    pset.add_output(Output::new_explicit(other, 29_900, asset(), None));
    pset.add_output(Output::new_explicit(Script::new(), 100, asset(), None));
    pset
}

#[derive(Debug, PartialEq, Clone, Copy)]
enum Reading {
    /// Read as a spend of the wallet's
    Mine,
    /// Shown as nobody's
    Nobody,
    /// Refused
    Refused,
}

fn read(w: &Wollet, p: &PartiallySignedTransaction) -> Reading {
    match w.get_details(p) {
        Err(_) => Reading::Refused,
        Ok(d) if d.balance.balances.is_empty() => Reading::Nobody,
        Ok(_) => Reading::Mine,
    }
}

/// The signatures each exported signer adds: the software signer (`Signer.sign` in the
/// bindings), the same signer filtered to nothing, the raw-secret signer (`SecretKey.sign`)
/// with `secret`, and the software signer limited to the inputs `own_inputs` and
/// `signing_scope` name (the bindings' `signOwn` and `signScoped`).
fn signatures(
    signer: &SwSigner,
    w: &Wollet,
    p: &PartiallySignedTransaction,
    secret: elements::bitcoin::secp256k1::SecretKey,
) -> [(&'static str, u32); 5] {
    let sw = signer.sign(&mut p.clone()).unwrap();
    let filtered = signer.sign_filtered(&mut p.clone(), None, None).unwrap();
    let raw = sign_with_seckey(secret, &mut p.clone()).unwrap();
    let own = match w.own_inputs(p) {
        Ok(only) => {
            let mut q = p.clone();
            w.add_details(&mut q).unwrap();
            signer.sign_filtered(&mut q, Some(&only), None).unwrap()
        }
        Err(_) => 0,
    };
    let scoped = match w.signing_scope(p, &[]) {
        Ok(scope) => {
            let only: Vec<usize> = scope.signed.iter().map(|c| c.index).collect();
            let mut q = p.clone();
            w.add_details(&mut q).unwrap();
            signer.sign_filtered(&mut q, Some(&only), None).unwrap()
        }
        Err(_) => 0,
    };
    [
        ("Signer.sign", sw),
        ("sign_filtered", filtered),
        ("sign_with_seckey", raw),
        ("own_inputs", own),
        ("signing_scope", scoped),
    ]
}

#[test]
fn every_signer_signs_only_what_the_reading_covers() {
    let (signer, unfunded) = wallet();
    let fp = signer.fingerprint();
    let foreign = Fingerprint::from_hex("42424242").unwrap();
    let at0 = "m/84'/1'/0'/0/0";
    let k0 = key(&signer, at0);
    let s0 = signer.derive_xprv(&path(at0)).unwrap().private_key;
    // A key of the wallet's at an index it has not derived.
    let at50 = "m/84'/1'/0'/0/50";
    let k50 = key(&signer, at50);
    let s50 = signer.derive_xprv(&path(at50)).unwrap().private_key;
    let at_other_account = "m/84'/1'/1'/0/0";
    let k_other_account = key(&signer, at_other_account);
    let stranger = key(
        &SwSigner::new("zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo wrong", false).unwrap(),
        at0,
    );

    // The wallet's coin at its address 0, blinded to it as the wallet blinds its own coins.
    let address = unfunded.address(Some(0)).unwrap().address().clone();
    let spent = [TxOutSecrets::new(
        asset(),
        AssetBlindingFactor::zero(),
        30_000,
        ValueBlindingFactor::zero(),
    )];
    let secp = elements::secp256k1_zkp::Secp256k1::new();
    let own_coin = TxOut::new_not_last_confidential(
        &mut rand::thread_rng(),
        &secp,
        30_000,
        address,
        asset(),
        &spent,
    )
    .unwrap()
    .0;
    // The same coin, held: the wallet applied the transaction that paid it.
    let paying = elements::Transaction {
        version: 2,
        lock_time: elements::LockTime::ZERO,
        input: vec![elements::TxIn {
            previous_output: OutPoint::new(Txid::from_byte_array([45; 32]), 0),
            ..Default::default()
        }],
        output: vec![own_coin.clone()],
    };
    let held = OutPoint::new(paying.txid(), 0);
    let (_, w) = wallet_holding(Some(paying));
    let anyone = Script::from(vec![0x51]);
    let checksig = Builder::new()
        .push_key(&k0)
        .push_opcode(elements::opcodes::all::OP_CHECKSIG)
        .into_script();
    let p2pkh_code = Address::p2pkh(&k0, None, PARAMS).script_pubkey();
    let wsh = |ws: &Script| Address::p2wsh(ws, None, PARAMS).script_pubkey();
    let p2wpkh0 = Address::p2wpkh(&k0, None, PARAMS).script_pubkey();
    // With the `sequentia` feature the reading takes a coin's asset and amount only from the
    // wallet's records, so a coin of the wallet's it has not scanned yet is refused, not read.
    let unscanned = if cfg!(feature = "sequentia") {
        Reading::Refused
    } else {
        Reading::Mine
    };

    #[rustfmt::skip]
    let cases: Vec<(&str, PartiallySignedTransaction, _, Reading, u32, u32)> = vec![
        ("the wallet's held coin, as the wallet describes it", pset_at(held, own_coin.clone(), (k0, fp, path(at0)), None, None), s0, Reading::Mine, 1, 1),
        ("the wallet's coin, as the wallet describes it", pset(own_coin.clone(), (k0, fp, path(at0)), None, None), s0, unscanned, 1, 1),
        ("the wallet's coin, its key under a foreign fingerprint and another path", pset(own_coin.clone(), (k0, foreign, path("m/9/9/7")), None, None), s0, unscanned, 0, 1),
        ("the wallet's key under its fingerprint, in a script anyone can spend", pset(explicit(anyone.clone()), (k0, fp, path(at0)), None, None), s0, Reading::Refused, 1, 0),
        ("the wallet's key at its path under a foreign fingerprint, in a script anyone can spend", pset(explicit(anyone.clone()), (k0, foreign, path(at0)), None, None), s0, Reading::Refused, 0, 0),
        ("the wallet's key under a foreign fingerprint, in a P2WSH that checks it", pset(explicit(wsh(&checksig)), (k0, foreign, path(at0)), Some(checksig.clone()), None), s0, Reading::Refused, 0, 1),
        ("the wallet's key under a foreign fingerprint, in a P2WSH of its P2PKH script code", pset(explicit(wsh(&p2pkh_code)), (k0, foreign, path(at0)), Some(p2pkh_code.clone()), None), s0, Reading::Refused, 0, 0),
        ("the wallet's key under a foreign fingerprint and another path, in its P2SH-P2WPKH", pset(explicit(Address::p2shwpkh(&k0, None, PARAMS).script_pubkey()), (k0, foreign, path("m/1")), None, Some(p2wpkh0.clone())), s0, Reading::Refused, 0, 1),
        ("someone else's key, in a script anyone can spend", pset(explicit(anyone.clone()), (stranger, foreign, path(at0)), None, None), s0, Reading::Nobody, 0, 0),
        // The wallet's fingerprint beside a key the written path does not derive: no signer of
        // the wallet signs it, and the reading leaves it out.
        ("the wallet's fingerprint beside someone else's key, in a script anyone can spend", pset(explicit(anyone.clone()), (stranger, fp, path(at0)), None, None), s0, Reading::Nobody, 0, 0),
        // The wallet's fingerprint beside a key of the same seed outside the descriptor (another
        // account): the software signer derives it and signs, so the reading refuses it.
        ("the wallet's fingerprint beside a key of the same seed in another account, in a script anyone can spend", pset(explicit(anyone.clone()), (k_other_account, fp, path(at_other_account)), None, None), s0, Reading::Refused, 1, 0),
        ("a key of the wallet's not yet derived, under a foreign fingerprint and another path, in a script anyone can spend", pset(explicit(anyone.clone()), (k50, foreign, path("m/9/9/999")), None, None), s50, Reading::Nobody, 0, 0),
    ];
    let mut broken = vec![];
    for (what, p, secret, want, want_sw, want_raw) in cases {
        let reading = read(&w, &p);
        let signed = signatures(&signer, &w, &p, secret);
        for (name, n) in signed {
            if reading == Reading::Nobody && n > 0 {
                broken.push(format!("{what}: read as nobody's, {name} signed {n}"));
            }
        }
        let got = (reading, signed[0].1, signed[2].1);
        if got != (want, want_sw, want_raw) {
            broken.push(format!(
                "{what}: reading, Signer.sign, sign_with_seckey = {got:?}, expected {:?}",
                (want, want_sw, want_raw)
            ));
        }
        println!("{what}: {reading:?}, {signed:?}");
    }
    assert!(broken.is_empty(), "{broken:#?}");
}

/// A hash type that covers no output (`none`, `none|anyonecanpay`) lets whoever holds the
/// signature send the coin anywhere. On a coin the reading shows as the wallet's, every exported
/// signer refuses both: the software signer, filtered and not, the raw-secret signer, and the
/// signers limited by `own_inputs` and `signing_scope`.
#[test]
fn every_signer_refuses_a_hash_type_that_covers_no_output() {
    let (signer, unfunded) = wallet();
    let at0 = "m/84'/1'/0'/0/0";
    let k0 = key(&signer, at0);
    let s0 = signer.derive_xprv(&path(at0)).unwrap().private_key;
    let address = unfunded.address(Some(0)).unwrap().address().clone();
    let spent = [TxOutSecrets::new(
        asset(),
        AssetBlindingFactor::zero(),
        30_000,
        ValueBlindingFactor::zero(),
    )];
    let secp = elements::secp256k1_zkp::Secp256k1::new();
    let own_coin = TxOut::new_not_last_confidential(
        &mut rand::thread_rng(),
        &secp,
        30_000,
        address,
        asset(),
        &spent,
    )
    .unwrap()
    .0;
    let paying = elements::Transaction {
        version: 2,
        lock_time: elements::LockTime::ZERO,
        input: vec![elements::TxIn {
            previous_output: OutPoint::new(Txid::from_byte_array([46; 32]), 0),
            ..Default::default()
        }],
        output: vec![own_coin.clone()],
    };
    let held = OutPoint::new(paying.txid(), 0);
    let (_, w) = wallet_holding(Some(paying));
    let fp = signer.fingerprint();

    let mut signed = vec![];
    for t in [0x02u32, 0x82] {
        let mut p = pset_at(held, own_coin.clone(), (k0, fp, path(at0)), None, None);
        p.inputs_mut()[0].sighash_type = Some(elements::pset::PsbtSighashType::from_u32(t));
        assert_eq!(
            read(&w, &p),
            Reading::Mine,
            "hash type {t:#x}: the wallet's coin"
        );
        let refuses = |r: Result<u32, lwk_signer::SignError>| !matches!(r, Ok(n) if n > 0);
        let only_own = w.own_inputs(&p).unwrap_or_default();
        let only_scope: Vec<usize> = w
            .signing_scope(&p, &[])
            .map(|s| s.signed.iter().map(|c| c.index).collect())
            .unwrap_or_default();
        let mut with_details = p.clone();
        w.add_details(&mut with_details).unwrap();
        for (name, refused) in [
            ("Signer.sign", refuses(signer.sign(&mut p.clone()))),
            (
                "sign_filtered",
                refuses(signer.sign_filtered(&mut p.clone(), None, None)),
            ),
            (
                "sign_with_seckey",
                refuses(sign_with_seckey(s0, &mut p.clone())),
            ),
            (
                "own_inputs",
                only_own.is_empty()
                    || refuses(signer.sign_filtered(
                        &mut with_details.clone(),
                        Some(&only_own),
                        None,
                    )),
            ),
            (
                "signing_scope",
                only_scope.is_empty()
                    || refuses(signer.sign_filtered(
                        &mut with_details.clone(),
                        Some(&only_scope),
                        None,
                    )),
            ),
        ] {
            if !refused {
                signed.push(format!("{name} signed hash type {t:#x}"));
            }
        }
    }
    assert!(signed.is_empty(), "{signed:#?}");
}

/// A site's PSET with the wallet's held coin and another input whose previous output is given
/// only as the whole previous transaction, with an index past its outputs (the path the bindings'
/// `psetDetails`, `signingScope`, `signOwn` and `signScoped` take): nothing panics. The wallet's
/// own reading refuses the PSET; the signing-approval reading and `own_inputs` name only the
/// wallet's coin; every signer refuses to sign, since a signature hash reads every input's
/// previous output, and so does finalizing.
#[test]
fn a_previous_output_past_the_transaction_reaches_no_signer() {
    let (signer, unfunded) = wallet();
    let at0 = "m/84'/1'/0'/0/0";
    let k0 = key(&signer, at0);
    let s0 = signer.derive_xprv(&path(at0)).unwrap().private_key;
    let address = unfunded.address(Some(0)).unwrap().address().clone();
    let spent = [TxOutSecrets::new(
        asset(),
        AssetBlindingFactor::zero(),
        30_000,
        ValueBlindingFactor::zero(),
    )];
    let secp = elements::secp256k1_zkp::Secp256k1::new();
    let own_coin = TxOut::new_not_last_confidential(
        &mut rand::thread_rng(),
        &secp,
        30_000,
        address,
        asset(),
        &spent,
    )
    .unwrap()
    .0;
    let paying = elements::Transaction {
        version: 2,
        lock_time: elements::LockTime::ZERO,
        input: vec![elements::TxIn {
            previous_output: OutPoint::new(Txid::from_byte_array([47; 32]), 0),
            ..Default::default()
        }],
        output: vec![own_coin.clone()],
    };
    let held = OutPoint::new(paying.txid(), 0);
    let (_, w) = wallet_holding(Some(paying));
    let fp = signer.fingerprint();

    let other = elements::Transaction {
        version: 2,
        lock_time: elements::LockTime::ZERO,
        input: vec![elements::TxIn::default()],
        output: vec![explicit(Script::from(vec![0x51]))],
    };
    let mut p = pset_at(held, own_coin, (k0, fp, path(at0)), None, None);
    let mut input = Input::from_prevout(OutPoint::new(other.txid(), 0));
    input.previous_output_index = 5;
    input.non_witness_utxo = Some(other);
    p.add_input(input);

    let missing = |r: Result<u32, lwk_signer::SignError>| {
        matches!(
            r,
            Err(lwk_signer::SignError::PreviousOutputMissing { input: 1, index: 5 })
        )
    };
    let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let reading = read(&w, &p);
        // The other parts of the bindings' details, read on their own.
        let _ = lwk_common::pset_signatures(&p);
        let _ = lwk_common::pset_issuances(&p);
        let scope = w.signing_scope(&p, &[]).expect("the approval reading");
        let only: Vec<usize> = scope.signed.iter().map(|c| c.index).collect();
        let own = w.own_inputs(&p).expect("own inputs");
        let mut q = p.clone();
        lwk_wollet::strip_key_origins(&mut q);
        w.add_details(&mut q).unwrap();
        let scoped = missing(signer.sign_filtered(&mut q.clone(), Some(&only), None));
        let plain = missing(signer.sign(&mut p.clone()));
        let raw = missing(sign_with_seckey(s0, &mut p.clone()));
        let finalized = matches!(
            w.finalize(&mut p.clone()),
            Err(lwk_wollet::Error::PsetDetailsError(
                lwk_common::Error::PreviousOutputMissing { input: 1, index: 5 }
            ))
        );
        (reading, only, own, scoped, plain, raw, finalized)
    }));
    let (reading, only, own, scoped, plain, raw, finalized) = outcome.expect("no panic");
    assert_eq!(
        reading,
        Reading::Refused,
        "the wallet's reading: no previous output"
    );
    assert_eq!(
        only,
        vec![0],
        "the approval reading names only the wallet's coin"
    );
    assert_eq!(own, vec![0], "own_inputs names only the wallet's coin");
    assert!(scoped, "the scoped signer (signScoped, signOwn) refuses");
    assert!(plain, "Signer.sign refuses");
    assert!(raw, "SecretKey.sign refuses");
    assert!(finalized, "Wollet.finalize refuses");
}

/// A confidential coin of `value` to `address`, in a transaction paying it.
fn paying(address: elements::Address, value: u64) -> (elements::Transaction, TxOut) {
    let spent = [TxOutSecrets::new(
        asset(),
        AssetBlindingFactor::zero(),
        value,
        ValueBlindingFactor::zero(),
    )];
    let secp = elements::secp256k1_zkp::Secp256k1::new();
    let coin = TxOut::new_not_last_confidential(
        &mut rand::thread_rng(),
        &secp,
        value,
        address,
        asset(),
        &spent,
    )
    .unwrap()
    .0;
    let tx = elements::Transaction {
        version: 2,
        lock_time: elements::LockTime::ZERO,
        input: vec![elements::TxIn {
            previous_output: OutPoint::new(Txid::from_byte_array([48; 32]), 0),
            ..Default::default()
        }],
        output: vec![coin.clone()],
    };
    (tx, coin)
}

/// An app shows the wallet's reading and signs with a raw secret key. The PSET spends the
/// wallet's coin, and another input under the P2WPKH of a key of the wallet's seed at an index
/// the wallet never derived, written beside another fingerprint and a path ending at another
/// index: the reading shows that input as nobody's. `SecretKey.sign` with that key signs it;
/// the scoped call, given the inputs the reading named, does not.
#[test]
fn the_raw_secret_signer_scoped_to_the_reading_signs_nothing_else() {
    let (signer, unfunded) = wallet();
    let (at0, at500) = ("m/84'/1'/0'/0/0", "m/84'/1'/0'/0/500");
    let (k0, k500) = (key(&signer, at0), key(&signer, at500));
    let s0 = signer.derive_xprv(&path(at0)).unwrap().private_key;
    let s500 = signer.derive_xprv(&path(at500)).unwrap().private_key;
    let (tx, coin) = paying(unfunded.address(Some(0)).unwrap().address().clone(), 30_000);
    let held = OutPoint::new(tx.txid(), 0);
    let (_, w) = wallet_holding(Some(tx));

    let mut p = pset_at(
        held,
        coin,
        (k0, signer.fingerprint(), path(at0)),
        None,
        None,
    );
    let mut other = Input::from_prevout(OutPoint::new(Txid::from_byte_array([45; 32]), 0));
    other.witness_utxo = Some(explicit(
        Address::p2wpkh(&k500, None, PARAMS).script_pubkey(),
    ));
    other
        .bip32_derivation
        .insert(k500, (Fingerprint::from([9, 9, 9, 9]), path("m/0/7")));
    p.add_input(other);

    assert_eq!(read(&w, &p), Reading::Mine);
    let only: Vec<usize> = w
        .signing_scope(&p, &[])
        .unwrap()
        .signed
        .iter()
        .map(|c| c.index)
        .collect();
    assert_eq!(only, vec![0], "the reading names the wallet's coin only");

    let mut q = p.clone();
    assert_eq!(sign_with_seckey(s500, &mut q).unwrap(), 1, "SecretKey.sign");
    assert!(!q.inputs()[1].partial_sigs.is_empty());

    let mut q = p.clone();
    let n = sign_with_seckey_filtered(s500, &mut q, Some(&only), Some(&[])).unwrap();
    assert_eq!(n, 0, "the scoped call with the other input's key");
    assert!(q.inputs()[1].partial_sigs.is_empty());

    let mut q = p.clone();
    let n = sign_with_seckey_filtered(s0, &mut q, Some(&only), Some(&[])).unwrap();
    assert_eq!(n, 1, "the scoped call with the wallet coin's key");
    assert!(!q.inputs()[0].partial_sigs.is_empty());
    assert!(q.inputs()[1].partial_sigs.is_empty());

    // An index the PSET does not have is refused, signing nothing; one named twice signs once.
    let mut q = p.clone();
    assert!(matches!(
        sign_with_seckey_filtered(s0, &mut q, Some(&[0, 5]), Some(&[])),
        Err(lwk_signer::SignError::InputIndexOutOfRange {
            index: 5,
            inputs: 2
        })
    ));
    assert!(q.inputs().iter().all(|i| i.partial_sigs.is_empty()));
    let mut q = p.clone();
    let n = sign_with_seckey_filtered(s0, &mut q, Some(&[0, 0]), Some(&[])).unwrap();
    assert_eq!(n, 1, "a repeated index signs once");
}

/// A taproot input that is not the wallet's, its key origin a stranger's x-only key beside the
/// wallet's fingerprint and a path the descriptor derives: no signer of the wallet signs it, and
/// the reading shows it as nobody's rather than refusing it. A taproot input of the wallet's
/// own still reads as the wallet's.
#[test]
fn a_stranger_taproot_key_beside_the_wallet_fingerprint_is_nobodys() {
    let (signer, unfunded) = wallet_of(lwk_common::Singlesig::Tr, None);
    let at = "m/86'/1'/0'/0/0";
    let internal = signer
        .derive_xpub(&path(at))
        .unwrap()
        .public_key
        .x_only_public_key()
        .0;
    let stranger = SwSigner::new("zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo wrong", false)
        .unwrap()
        .derive_xpub(&path(at))
        .unwrap()
        .public_key
        .x_only_public_key()
        .0;
    let fp = signer.fingerprint();

    let mut p = PartiallySignedTransaction::new_v2();
    let mut input = Input::from_prevout(OutPoint::new(Txid::from_byte_array([46; 32]), 0));
    input.witness_utxo = Some(explicit(
        Builder::new()
            .push_int(1)
            .push_slice(&stranger.serialize())
            .into_script(),
    ));
    input
        .tap_key_origins
        .insert(stranger, (vec![], (fp, path(at))));
    p.add_input(input);
    p.add_output(Output::new_explicit(Script::new(), 30_000, asset(), None));
    assert_eq!(read(&unfunded, &p), Reading::Nobody, "the stranger's input");
    assert_eq!(
        signer.sign(&mut p.clone()).unwrap(),
        0,
        "no signer of the wallet signs it"
    );

    let (tx, coin) = paying(unfunded.address(Some(0)).unwrap().address().clone(), 30_000);
    let held = OutPoint::new(tx.txid(), 0);
    let (_, w) = wallet_of(lwk_common::Singlesig::Tr, Some(tx));
    let mut p = PartiallySignedTransaction::new_v2();
    let mut input = Input::from_prevout(held);
    input.in_utxo_rangeproof = coin.witness.rangeproof.clone();
    input.witness_utxo = Some(coin);
    input
        .tap_key_origins
        .insert(internal, (vec![], (fp, path(at))));
    p.add_input(input);
    p.add_output(Output::new_explicit(Script::new(), 30_000, asset(), None));
    assert_eq!(
        read(&w, &p),
        Reading::Mine,
        "the wallet's own taproot input"
    );
}
