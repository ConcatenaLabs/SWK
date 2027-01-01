use crate::bitcoin::{
    absolute::LockTime,
    hashes::hex::DisplayHex,
    secp256k1::{Keypair, SecretKey},
    sighash::{Prevouts, SighashCache, TapSighashType},
    transaction::Version,
    Sequence, Transaction, TxIn,
};

use super::*;

fn x(n: u8) -> [u8; 32] {
    let mut secret = [0; 32];
    secret[31] = n;
    Keypair::from_secret_key(&Secp256k1::new(), &SecretKey::from_slice(&secret).unwrap())
        .x_only_public_key()
        .0
        .serialize()
}

fn spk(k: [u8; 32]) -> ScriptBuf {
    Builder::new().push_int(1).push_slice(k).into_script()
}

fn pledge() -> PledgeStatic {
    let vault = L1BtcMarginVault {
        vault_id: sha(b"vault"),
        reg_outpoint: "05a047c98e82a848dee94efcf32462b065198bebf2404d201ba2e06db30b28f4:0"
            .parse()
            .unwrap(),
        trader: x(39),
        clearing: x(40),
        oracles: std::array::from_fn(|i| x(i as u8 + 1)),
        h_rel: sha(b"h_rel"),
        h_btc_longstop: 954400,
    };
    PledgeStatic {
        token_asset: pledge_token_asset(vault.reg_outpoint),
        q_vault_btc: vault.q_vault_btc().unwrap(),
        vault,
        v_btc_sat: 250000,
        btc_outpoint: OutPoint::new(Txid::from_byte_array(sha(b"btc coin")), 3),
        clearing_btc_spk: spk(sha(b"clearing wallet")),
        h_fund: 950000,
        b_rel_min_atoms: 10_000_000_000,
    }
}

fn transaction(p: &PledgeStatic) -> Transaction {
    Transaction {
        version: Version(3),
        lock_time: LockTime::from_consensus(p.vault.h_btc_longstop - 288),
        input: vec![TxIn {
            previous_output: p.btc_outpoint,
            sequence: Sequence(0xffff_fffd),
            ..Default::default()
        }],
        output: p.liquidation_outputs(200000, false).unwrap(),
    }
}

#[test]
fn oracle_bond_fixture() {
    // The bond fixture supplies independent placeholders for the token and Q.
    let mut p = pledge();
    p.token_asset = sha(b"pledge token");
    p.vault.reg_outpoint =
        elements::OutPoint::new(elements::Txid::from_byte_array(sha(b"registration")), 1);
    p.vault.trader = sha(b"trader");
    p.q_vault_btc = x(41);
    let bytes = p.encode().unwrap();
    assert_eq!(bytes.len(), 548);
    assert_eq!(PledgeStatic::decode(&bytes).unwrap(), p);
    assert_eq!(
        p.hash().unwrap().to_lower_hex_string(),
        "1850116f2b960a6e6f05cf2c8a5dfa81e61c3a5626595d023af1e2a5ed3b22b2"
    );
    let script = p.vault.liquidate_script(p.token_asset);
    assert_eq!(script.len(), 414);
    let leaf = TapLeafHash::from_script(&script, LeafVersion::TapScript);
    assert_eq!(
        leaf.to_string(),
        "831c5b9e0b347ad8205c5413e8fee2039c7a3e2a3ba9e1d6df296d642700560c"
    );
    let outputs = [
        TxOut {
            value: Amount::from_sat(200000),
            script_pubkey: p.clearing_btc_spk.clone(),
        },
        TxOut {
            value: Amount::from_sat(50000),
            script_pubkey: spk(sha(b"csv 144")),
        },
    ];
    let fields = TapSighashFields::canonical(&p, 954112, sha_outputs(&outputs));
    assert_eq!(
        fields.sha_sequences.to_lower_hex_string(),
        "23e9829bfb4e23fbd3c4848baa035af15d73bcb83e510f7f097f90a21a4280d2"
    );
    assert_eq!(
        fields.sighash(&script).to_string(),
        "2fdc620256b697b0cefb85fb98e68217022bbcf9d3743e77890f038a9b17cc29"
    );
    assert!(p.sqp1().is_err());
}

#[test]
fn issued_asset_and_pledge_round_trip() {
    let p = pledge();
    let expected: AssetId = "dcd60818d863b5c026c40b2bc3ba6fdaf5018bcc8606c18adf7db4da0bcd8533"
        .parse()
        .unwrap();
    assert_eq!(p.token_asset, expected.into_inner().to_byte_array());
    let bytes = p.encode().unwrap();
    assert_eq!(PledgeStatic::decode(&bytes).unwrap(), p);
    assert_eq!(&bytes[1..33], &p.token_asset);
    assert_eq!(bytes[177], 34);
    let script = p.sqp1().unwrap();
    assert_eq!(&script.as_bytes()[..6], b"\x6a\x24SQP1");
    assert_eq!(&script.as_bytes()[6..], sha(&bytes));
    for n in 0..bytes.len() {
        assert_eq!(PledgeStatic::decode(&bytes[..n]), Err(PerpError::Encoding));
    }
    for (i, v) in [(0, 0), (0, 2), (177, 35)] {
        let mut malformed = bytes.clone();
        malformed[i] = v;
        assert!(PledgeStatic::decode(&malformed).is_err());
    }
    assert!(PledgeStatic::decode(&[&bytes[..], &[0]].concat()).is_err());
}

#[test]
fn funding_tree_scripts_and_proofs() {
    let p = pledge();
    let v = p.vault;
    let info = v.spend_info().unwrap();
    let liq = v.l_liquidate();
    assert_eq!(liq.len(), 414);
    assert_eq!(&liq.as_bytes()[1..33], &v.vault_id);
    assert_eq!(&liq.as_bytes()[35..67], &p.token_asset);
    assert_eq!(
        &liq.as_bytes()[67..74],
        &[0x75, 0x82, 1, 64, 0x88, 0x20, v.clearing[0]]
    );
    assert_eq!(&liq.as_bytes()[412..], &[0x55, 0xa2]);
    assert_eq!(
        v.l_reclaim().as_bytes(),
        [&[0xa8, 32][..], &v.h_rel, &[0x88, 32], &v.trader, &[0xac]].concat()
    );
    assert_eq!(
        v.l_longstop().as_bytes(),
        [
            &[3][..],
            &954400u32.to_le_bytes()[..3],
            &[0xb1, 0x75, 32],
            &v.trader,
            &[0xac]
        ]
        .concat()
    );
    for (script, depth) in [(v.l_reclaim(), 1), (liq, 2), (v.l_longstop(), 2)] {
        let cb = info
            .control_block(&(script.clone(), LeafVersion::TapScript))
            .unwrap();
        assert_eq!(cb.internal_key.serialize(), NUMS);
        assert_eq!(cb.serialize().len(), 33 + 32 * depth);
        assert!(cb.verify_taproot_commitment(
            &Secp256k1::verification_only(),
            key(p.q_vault_btc).unwrap(),
            &script
        ));
    }
    let csv =
        ScriptBuf::from_bytes([&[2, 0x90, 0, 0xb2, 0x75, 32][..], &v.trader, &[0xac]].concat());
    let surplus = p2tr_csv144(v.trader).unwrap();
    assert_eq!(
        surplus
            .control_block(&(csv, LeafVersion::TapScript))
            .unwrap()
            .serialize()
            .len(),
        33
    );
}

#[test]
fn registration_bounds_and_bindings() {
    let mut p = pledge();
    for (delay, valid) in [(4319, false), (4320, true), (4608, true), (4609, false)] {
        p.h_fund = p.vault.h_btc_longstop - delay;
        assert_eq!(p.validate().is_ok(), valid);
    }
    p.h_fund = u32::MAX;
    assert!(p.validate().is_err());
    p.h_fund = 950000;
    p.v_btc_sat = 49999;
    assert!(p.validate().is_err());
    p.v_btc_sat = 50000;
    p.validate().unwrap();
    p.token_asset[0] ^= 1;
    assert!(p.validate().is_err());
    p.token_asset[0] ^= 1;
    p.vault.oracles.swap(1, 2);
    assert!(p.validate().is_err());
    p.vault.oracles[1] = p.vault.oracles[0];
    assert!(p.vault.spend_info().is_err());
    assert_eq!(
        minimum_release_bond(50000, 10_000_000_000_000, 100).unwrap(),
        100_000_000
    );
    assert_eq!(
        minimum_release_bond(100_000_000, 10_000_000_000_001, 100).unwrap(),
        10_000_000_001
    );
}

#[test]
fn dust_boundaries_and_expiry() {
    let p = pledge();
    for (raw, expected) in [
        (329, vec![]),
        (330, vec![330, 249670]),
        (249670, vec![249670, 330]),
        (249671, vec![250000]),
        (250000, vec![250000]),
    ] {
        let outs = p.liquidation_outputs(raw, false).unwrap();
        assert_eq!(
            outs.iter().map(|o| o.value.to_sat()).collect::<Vec<_>>(),
            expected
        );
        assert!(p.liquidation_outputs(raw, true).unwrap().is_empty());
    }
    assert!(p.liquidation_outputs(250001, false).is_err());
}

#[test]
fn certified_digest_matches_bitcoin() {
    let p = pledge();
    let tx = transaction(&p);
    let fields = TapSighashFields::from_transaction(&p, &tx).unwrap();
    let receipt = Receipt {
        status: 2,
        pledge_static_hash: p.hash().unwrap(),
        expected_sha_outputs: sha_outputs(&tx.output),
    };
    let prevouts = [TxOut {
        value: Amount::from_sat(p.v_btc_sat),
        script_pubkey: spk(p.q_vault_btc),
    }];
    let leaf = TapLeafHash::from_script(&p.vault.l_liquidate(), LeafVersion::TapScript);
    let expected = SighashCache::new(&tx)
        .taproot_script_spend_signature_hash(
            0,
            &Prevouts::All(&prevouts),
            leaf,
            TapSighashType::Default,
        )
        .unwrap();
    assert_eq!(fields.digest(&p, &receipt).unwrap(), expected);
    for change in [
        (|f: &mut TapSighashFields| f.hash_type = 1) as fn(&mut TapSighashFields),
        |f| f.version = 2,
        |f| f.lock_time += 1,
        |f| f.lock_time = u32::MAX,
        |f| f.sha_prevouts[0] ^= 1,
        |f| f.sha_amounts[0] ^= 1,
        |f| f.sha_scriptpubkeys[0] ^= 1,
        |f| f.sha_sequences[0] ^= 1,
        |f| f.spend_type = 3,
        |f| f.input_index = 1,
        |f| f.sha_outputs_or_single[0] ^= 1,
    ] {
        let mut bad = fields.clone();
        change(&mut bad);
        assert_eq!(bad.digest(&p, &receipt), Err(PerpError::Uncertified));
    }
    for bad in [
        Receipt {
            status: 1,
            ..receipt
        },
        Receipt {
            pledge_static_hash: [0; 32],
            ..receipt
        },
        Receipt {
            expected_sha_outputs: [0; 32],
            ..receipt
        },
    ] {
        assert!(fields.digest(&p, &bad).is_err());
    }
}

#[test]
fn reject_noncanonical_parent() {
    let p = pledge();
    for change in [
        (|t: &mut Transaction| t.input.push(t.input[0].clone())) as fn(&mut Transaction),
        |t| t.input[0].previous_output.vout += 1,
        |t| t.input[0].sequence = Sequence::MAX,
        |t| t.input[0].witness.push([0x50]),
        |t| t.output.swap(0, 1),
        |t| t.output[0].value = Amount::from_sat(199999),
        |t| t.output[1].script_pubkey = ScriptBuf::new(),
        |t| t.lock_time = LockTime::from_consensus(954113),
        |t| t.version = Version(2),
    ] {
        let mut tx = transaction(&p);
        change(&mut tx);
        assert!(TapSighashFields::from_transaction(&p, &tx).is_err());
    }
}

#[test]
fn registration_checks_actual_funding_output() {
    let p = pledge();
    let mut coin = TxOut {
        value: Amount::from_sat(p.v_btc_sat),
        script_pubkey: spk(p.q_vault_btc),
    };
    let register = |coin: &TxOut| {
        p.vault.clone().register(
            p.btc_outpoint,
            coin,
            p.clearing_btc_spk.clone(),
            p.h_fund,
            1_000_000_000_000,
            1,
        )
    };
    assert_eq!(register(&coin).unwrap(), p);
    coin.script_pubkey = spk(p.vault.trader);
    assert!(register(&coin).is_err());
}
