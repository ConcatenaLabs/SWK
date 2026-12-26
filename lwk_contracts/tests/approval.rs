//! The five-point gate, with no chain: a one-key contract's spend is shown and
//! signed only as the rule allows. `drip_regtest.rs` makes the same checks on a
//! chain, with a covenant, and puts the transactions in blocks.

use std::collections::BTreeMap;
use std::str::FromStr;
use std::sync::Arc;

use lwk_contracts::approval::{Approval, RegistryName, WalletView};
use lwk_contracts::spend::{
    default_contract_key_path, script_from_hex, Chain, CoinRequest, InputRequest, OutputRequest,
    Spend, SpendRequest, WalletCoin,
};
use lwk_contracts::{known, Contract, Instance};
use lwk_signer::SwSigner;
use serde_json::json;
use simplicityhl::elements::BlockHash;

// Public test mnemonics.
const OWNER: &str = "exist carry drive collect lend cereal occur much tiger just involve mean";
const OTHER: &str =
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
const GENESIS: &str = "ddd11d54c87a2bd94400fd31ce05d8e1110bb4b78e7103f738342086fc4ea92e";
const ASSET: &str = "b2e15d0d7a0c94e4e2ce0fe6e8691b9e451377f6e46e8045a86f7c4b5d4f0f23";

fn setup() -> (Spend, SwSigner) {
    let owner = SwSigner::new(OWNER, false).unwrap();
    let pk = Spend::key_at(&owner, &default_contract_key_path(false)).unwrap();
    let template = Arc::new(known(known::ONE_KEY).unwrap().template().unwrap());
    let instance = Instance {
        instance: 1,
        template_hash: known::ONE_KEY.into(),
        params: BTreeMap::from([("PK".into(), pk.to_string())]),
        slots: BTreeMap::new(),
        genesis: Some(GENESIS.into()),
    };
    let contract = Arc::new(Contract::new(template, instance).unwrap());
    let request = SpendRequest {
        path: "spend".into(),
        coin: CoinRequest {
            txid: "11".repeat(32),
            vout: 1,
            script_pubkey: contract.derived.script_pubkey.clone(),
            asset: ASSET.into(),
            amount: 100_000,
        },
        inputs: None,
        sequence: None,
        lock_time: None,
        outputs: vec![
            OutputRequest {
                to: "pay".into(),
                address: None,
                script: Some(format!("0014{}", "22".repeat(20))),
                asset: ASSET.into(),
                amount: 99_000,
                open: None,
                input: None,
            },
            OutputRequest {
                to: "fee".into(),
                address: None,
                script: None,
                asset: ASSET.into(),
                amount: 1_000,
                open: None,
                input: None,
            },
        ],
        spender: BTreeMap::new(),
        next_slots: None,
    };
    let chain = Chain {
        genesis: BlockHash::from_str(GENESIS).unwrap(),
        mainnet: false,
    };
    (
        Spend::build(contract, chain, &request, &[], None).unwrap(),
        owner,
    )
}

fn view() -> WalletView {
    WalletView {
        known: vec![known::ONE_KEY.into()],
        ..Default::default()
    }
}

#[test]
fn the_approval_shows_what_is_signed_and_only_that_is_signed() {
    let (spend, owner) = setup();
    let a = Approval::prepare(spend.clone(), view(), &owner).unwrap();
    let s = a.summary();
    assert_eq!(
        s["template"]["shown"],
        json!("an unregistered template, root c1a71ea2b1ccb88c315419a16ab142eab3864976863ee3c23ccb6bcaeee546fa")
    );
    assert_eq!(s["path"]["name"], json!("spend"));
    assert_eq!(s["params"][0]["role"], json!("pubkey"));
    assert!(s["params"][0]["shown"]
        .as_str()
        .unwrap()
        .contains("this wallet's contract key"));
    assert_eq!(s["wallet_change"][0]["change"], json!("0"));
    let wc_shown = s["wallet_change"][0]["shown"].as_str().unwrap();
    assert!(
        wc_shown.starts_with(&format!("100000 atoms of {ASSET} elsewhere")),
        "expected balance line to lead with where contract coins go, got: {wc_shown}"
    );
    assert!(
        !wc_shown.contains("no change in any asset"),
        "must not say no change in any asset when contract coins leave: {wc_shown}"
    );
    assert_eq!(s["contract"]["movement"][0]["in_contract"], json!("100000"));
    assert_eq!(s["contract"]["movement"][0]["elsewhere"], json!("100000"));
    assert_eq!(s["contract"]["movement"][0]["to_wallet"], json!("0"));
    assert_eq!(s["contract"]["movement"][0]["to_same_contract"], json!("0"));
    assert_eq!(s["payments"][0]["amount"], json!(99_000));
    assert_eq!(s["fee"][0]["amount"], json!(1_000));
    assert!(s["checks"]["3_program_run"]
        .as_str()
        .unwrap()
        .starts_with("the contract's program (input 0) ran against the final transaction"));

    // Only the digest shown signs.
    let e = a.sign(&"00".repeat(32), &owner).unwrap_err().to_string();
    assert!(e.contains("is not what was shown"), "{e}");
    let tx = a.sign(a.digest(), &owner).unwrap();
    assert_eq!(tx.input[0].witness.script_witness.len(), 4);
    // Another wallet cannot sign what this one prepared.
    let other = SwSigner::new(OTHER, false).unwrap();
    let e = a.sign(a.digest(), &other).unwrap_err().to_string();
    assert!(e.contains("is signed by PK"), "{e}");

    // The registry's name, where it has one.
    let mut v = view();
    v.registry = Some(RegistryName {
        name: "sequentia/one-key".into(),
        version: 1,
    });
    let b = Approval::prepare(spend, v, &owner).unwrap();
    assert_eq!(
        b.summary()["template"]["shown"],
        json!("sequentia/one-key v1 (registered)")
    );
    assert_ne!(
        a.digest(),
        b.digest(),
        "a different screen is a different digest"
    );
}

#[test]
fn the_rule_refuses_what_it_must() {
    let (spend, owner) = setup();
    // 1. A template not on the wallet's list.
    let e = Approval::prepare(spend.clone(), WalletView::default(), &owner)
        .unwrap_err()
        .to_string();
    assert!(
        e.contains("is not on this wallet's list of known templates"),
        "{e}"
    );
    // 5. A key outside the contract account, and a contract key the path does not name.
    let mut v = view();
    v.key_path = Some("m/84h/1h/0h/0/0".into());
    let e = Approval::prepare(spend.clone(), v, &owner)
        .unwrap_err()
        .to_string();
    assert!(e.contains("is not a contract key"), "{e}");
    let mut v = view();
    v.key_path = Some("m/8383h/1h/0h/0/1".into());
    let e = Approval::prepare(spend.clone(), v, &owner)
        .unwrap_err()
        .to_string();
    assert!(e.contains("is signed by PK"), "{e}");
    let other = SwSigner::new(OTHER, false).unwrap();
    let e = Approval::prepare(spend, view(), &other)
        .unwrap_err()
        .to_string();
    assert!(e.contains("is signed by PK"), "{e}");
}

#[test]
fn contract_coin_movement_is_shown_when_wallet_coins_do_not_move() {
    let owner = SwSigner::new(OWNER, false).unwrap();
    let pk = Spend::key_at(&owner, &default_contract_key_path(false)).unwrap();
    let template = Arc::new(known(known::ONE_KEY).unwrap().template().unwrap());
    let instance = Instance {
        instance: 1,
        template_hash: known::ONE_KEY.into(),
        params: BTreeMap::from([("PK".into(), pk.to_string())]),
        slots: BTreeMap::new(),
        genesis: Some(GENESIS.into()),
    };
    let contract = Arc::new(Contract::new(template, instance).unwrap());
    let chain = Chain {
        genesis: BlockHash::from_str(GENESIS).unwrap(),
        mainnet: false,
    };

    // Partial return to the same contract + payment elsewhere: leads with both, never claims none move.
    let partial_req = SpendRequest {
        path: "spend".into(),
        coin: CoinRequest {
            txid: "22".repeat(32),
            vout: 0,
            script_pubkey: contract.derived.script_pubkey.clone(),
            asset: ASSET.into(),
            amount: 100_000,
        },
        inputs: None,
        sequence: None,
        lock_time: None,
        outputs: vec![
            OutputRequest {
                to: "contract".into(),
                address: None,
                script: Some(contract.derived.script_pubkey.clone()),
                asset: ASSET.into(),
                amount: 60_000,
                open: None,
                input: None,
            },
            OutputRequest {
                to: "pay".into(),
                address: None,
                script: Some(format!("0014{}", "33".repeat(20))),
                asset: ASSET.into(),
                amount: 39_000,
                open: None,
                input: None,
            },
            OutputRequest {
                to: "fee".into(),
                address: None,
                script: None,
                asset: ASSET.into(),
                amount: 1_000,
                open: None,
                input: None,
            },
        ],
        spender: BTreeMap::new(),
        next_slots: None,
    };
    let partial_spend = Spend::build(contract.clone(), chain, &partial_req, &[], None).unwrap();
    let partial_s = Approval::prepare(partial_spend, view(), &owner)
        .unwrap()
        .summary();
    let partial_line = partial_s["wallet_change"][0]["shown"].as_str().unwrap();
    assert!(
        partial_line.starts_with(&format!("60000 atoms of {ASSET} back to the same contract"))
            && partial_line.contains("40000 atoms of")
            && partial_line.contains("elsewhere"),
        "unexpected partial movement line: {partial_line}"
    );
    assert!(!partial_line.contains("none of your coins move"));

    // All contract coins return to the exact same contract in the same state (zero fee): says none move.
    let stay_req = SpendRequest {
        path: "spend".into(),
        coin: CoinRequest {
            txid: "33".repeat(32),
            vout: 0,
            script_pubkey: contract.derived.script_pubkey.clone(),
            asset: ASSET.into(),
            amount: 100_000,
        },
        inputs: None,
        sequence: None,
        lock_time: None,
        outputs: vec![
            OutputRequest {
                to: "contract".into(),
                address: None,
                script: Some(contract.derived.script_pubkey.clone()),
                asset: ASSET.into(),
                amount: 100_000,
                open: None,
                input: None,
            },
            OutputRequest {
                to: "fee".into(),
                address: None,
                script: None,
                asset: ASSET.into(),
                amount: 0,
                open: None,
                input: None,
            },
        ],
        spender: BTreeMap::new(),
        next_slots: None,
    };
    let stay_spend = Spend::build(contract.clone(), chain, &stay_req, &[], None).unwrap();
    let stay_s = Approval::prepare(stay_spend, view(), &owner)
        .unwrap()
        .summary();
    let stay_line = stay_s["wallet_change"][0]["shown"].as_str().unwrap();
    assert!(
        stay_line.starts_with(&format!(
            "100000 atoms of {ASSET} back to the same contract"
        )) && stay_line.ends_with("; none of your coins move"),
        "unexpected stay-in-contract line: {stay_line}"
    );
    assert_eq!(
        stay_s["contract"]["movement"][0]["to_same_contract"],
        json!("100000")
    );
    assert_eq!(stay_s["contract"]["movement"][0]["elsewhere"], json!("0"));
    assert_eq!(stay_s["balance_summary"], json!(stay_line));

    // Partial payout to wallet + payment elsewhere: wallet_change is non-empty, and balance_summary
    // STILL leads with where the contract's coins go (to this wallet AND elsewhere).
    let wallet_spk_hex = {
        use simplicityhl::elements::bitcoin::bip32::DerivationPath;
        use simplicityhl::elements::hashes::Hash;
        let x = owner
            .derive_xprv(&DerivationPath::from_str("m/84h/1h/0h/0/0").unwrap())
            .unwrap();
        let pk = simplicityhl::elements::bitcoin::PublicKey::new(
            x.private_key
                .public_key(&simplicityhl::elements::secp256k1_zkp::Secp256k1::new()),
        );
        format!(
            "0014{}",
            lwk_contracts::hex::hex(
                simplicityhl::elements::WPubkeyHash::hash(&pk.to_bytes()).as_byte_array()
            )
        )
    };
    let wallet_script = script_from_hex(&wallet_spk_hex).unwrap();
    let partial_wallet_req = SpendRequest {
        path: "spend".into(),
        coin: CoinRequest {
            txid: "44".repeat(32),
            vout: 0,
            script_pubkey: contract.derived.script_pubkey.clone(),
            asset: ASSET.into(),
            amount: 100_000,
        },
        inputs: None,
        sequence: None,
        lock_time: None,
        outputs: vec![
            OutputRequest {
                to: "wallet".into(),
                address: None,
                script: Some(wallet_spk_hex.clone()),
                asset: ASSET.into(),
                amount: 1_000,
                open: None,
                input: None,
            },
            OutputRequest {
                to: "pay".into(),
                address: None,
                script: Some(format!("0014{}", "55".repeat(20))),
                asset: ASSET.into(),
                amount: 98_000,
                open: None,
                input: None,
            },
            OutputRequest {
                to: "fee".into(),
                address: None,
                script: None,
                asset: ASSET.into(),
                amount: 1_000,
                open: None,
                input: None,
            },
        ],
        spender: BTreeMap::new(),
        next_slots: None,
    };
    let pw_spend = Spend::build(
        contract.clone(),
        chain,
        &partial_wallet_req,
        std::slice::from_ref(&wallet_script),
        None,
    )
    .unwrap();
    let pw_s = Approval::prepare(pw_spend, view(), &owner)
        .unwrap()
        .summary();
    assert_eq!(pw_s["wallet_change"][0]["change"], json!("1000"));
    let pw_bal = pw_s["balance_summary"].as_str().unwrap();
    assert!(
        pw_bal.starts_with(&format!("1000 atoms of {ASSET} to this wallet"))
            && pw_bal.contains("99000 atoms of")
            && pw_bal.contains("elsewhere")
            && pw_bal.contains("wallet net change:"),
        "expected balance_summary to lead with both wallet and elsewhere destinations: {pw_bal}"
    );
    assert_eq!(
        pw_s["contract"]["movement"][0]["mixed_funding"],
        json!(false)
    );

    // Full return to wallet (0 fee): all contract coins come to this wallet -> says none move.
    let all_wallet_req = SpendRequest {
        path: "spend".into(),
        coin: CoinRequest {
            txid: "55".repeat(32),
            vout: 0,
            script_pubkey: contract.derived.script_pubkey.clone(),
            asset: ASSET.into(),
            amount: 100_000,
        },
        inputs: None,
        sequence: None,
        lock_time: None,
        outputs: vec![
            OutputRequest {
                to: "wallet".into(),
                address: None,
                script: Some(wallet_spk_hex.clone()),
                asset: ASSET.into(),
                amount: 100_000,
                open: None,
                input: None,
            },
            OutputRequest {
                to: "fee".into(),
                address: None,
                script: None,
                asset: ASSET.into(),
                amount: 0,
                open: None,
                input: None,
            },
        ],
        spender: BTreeMap::new(),
        next_slots: None,
    };
    let aw_spend = Spend::build(
        contract.clone(),
        chain,
        &all_wallet_req,
        std::slice::from_ref(&wallet_script),
        None,
    )
    .unwrap();
    let aw_s = Approval::prepare(aw_spend, view(), &owner)
        .unwrap()
        .summary();
    let aw_bal = aw_s["balance_summary"].as_str().unwrap();
    assert!(
        aw_bal.starts_with(&format!("100000 atoms of {ASSET} to this wallet"))
            && aw_bal.ends_with("; none of your coins move"),
        "expected destination-first none-move wording when all contract coins come to wallet: {aw_bal}"
    );

    // Mixed funding: wallet pays 1,000 fee in the same asset while contract returns 100,000 to
    // the same contract. Must flag mixed_funding=true and never attribute the fee to the contract.
    let wallet_coin = WalletCoin {
        txid: "66".repeat(32),
        vout: 0,
        asset: ASSET.into(),
        amount: 5_000,
        script_pubkey: wallet_spk_hex.clone(),
        key_path: "m/84h/1h/0h/0/0".into(),
        confidential: false,
    };
    let mixed_req = SpendRequest {
        path: "spend".into(),
        coin: CoinRequest {
            txid: "77".repeat(32),
            vout: 0,
            script_pubkey: contract.derived.script_pubkey.clone(),
            asset: ASSET.into(),
            amount: 100_000,
        },
        inputs: Some(vec![
            InputRequest::Contract,
            InputRequest::Wallet {
                txid: wallet_coin.txid.clone(),
                vout: 0,
                asset: ASSET.into(),
                amount: 5_000,
            },
        ]),
        sequence: None,
        lock_time: None,
        outputs: vec![
            OutputRequest {
                to: "contract".into(),
                address: None,
                script: Some(contract.derived.script_pubkey.clone()),
                asset: ASSET.into(),
                amount: 100_000,
                open: None,
                input: None,
            },
            OutputRequest {
                to: "wallet".into(),
                address: None,
                script: Some(wallet_spk_hex.clone()),
                asset: ASSET.into(),
                amount: 4_000,
                open: None,
                input: None,
            },
            OutputRequest {
                to: "fee".into(),
                address: None,
                script: None,
                asset: ASSET.into(),
                amount: 1_000,
                open: None,
                input: None,
            },
        ],
        spender: BTreeMap::new(),
        next_slots: None,
    };
    let mixed_spend = Spend::build_with_coins(
        contract.clone(),
        chain,
        &mixed_req,
        std::slice::from_ref(&wallet_script),
        std::slice::from_ref(&wallet_coin),
        None,
    )
    .unwrap();
    let mixed_s = Approval::prepare(mixed_spend, view(), &owner)
        .unwrap()
        .summary();
    assert_eq!(
        mixed_s["contract"]["movement"][0]["mixed_funding"],
        json!(true)
    );
    assert_eq!(
        mixed_s["contract"]["movement"][0]["other_inputs"],
        json!("1000")
    );
    assert_eq!(
        mixed_s["contract"]["movement"][0]["to_same_contract"],
        json!("100000")
    );
    assert_eq!(
        mixed_s["contract"]["movement"][0]["elsewhere"],
        json!("1000")
    );
    let mixed_bal = mixed_s["balance_summary"].as_str().unwrap();
    assert!(
        mixed_bal.starts_with(&format!(
            "100000 atoms of {ASSET} back to the same contract"
        )) && mixed_bal.contains("combined with 1000 atoms of")
            && !mixed_bal.contains("none of your coins move"),
        "expected destination-first mixed funding wording: {mixed_bal}"
    );

    // Equal wallet input + equal wallet change (net wallet change = 0) while contract pays elsewhere:
    // wallet_change[0]["shown"] must NOT attribute the wallet's own change to the contract.
    let equal_wallet_req = SpendRequest {
        path: "spend".into(),
        coin: CoinRequest {
            txid: "88".repeat(32),
            vout: 0,
            script_pubkey: contract.derived.script_pubkey.clone(),
            asset: ASSET.into(),
            amount: 100_000,
        },
        inputs: Some(vec![
            InputRequest::Contract,
            InputRequest::Wallet {
                txid: wallet_coin.txid.clone(),
                vout: 0,
                asset: ASSET.into(),
                amount: 5_000,
            },
        ]),
        sequence: None,
        lock_time: None,
        outputs: vec![
            OutputRequest {
                to: "wallet".into(),
                address: None,
                script: Some(wallet_spk_hex),
                asset: ASSET.into(),
                amount: 5_000,
                open: None,
                input: None,
            },
            OutputRequest {
                to: "pay".into(),
                address: None,
                script: Some(format!("0014{}", "66".repeat(20))),
                asset: ASSET.into(),
                amount: 99_000,
                open: None,
                input: None,
            },
            OutputRequest {
                to: "fee".into(),
                address: None,
                script: None,
                asset: ASSET.into(),
                amount: 1_000,
                open: None,
                input: None,
            },
        ],
        spender: BTreeMap::new(),
        next_slots: None,
    };
    let eq_spend = Spend::build_with_coins(
        contract,
        chain,
        &equal_wallet_req,
        std::slice::from_ref(&wallet_script),
        &[wallet_coin],
        None,
    )
    .unwrap();
    let eq_s = Approval::prepare(eq_spend, view(), &owner)
        .unwrap()
        .summary();
    assert_eq!(
        eq_s["contract"]["movement"][0]["mixed_funding"],
        json!(false)
    );
    assert_eq!(eq_s["contract"]["movement"][0]["to_wallet"], json!("0"));
    assert_eq!(
        eq_s["contract"]["movement"][0]["elsewhere"],
        json!("100000")
    );
    let eq_line = eq_s["wallet_change"][0]["shown"].as_str().unwrap();
    assert!(
        eq_line.starts_with(&format!("100000 atoms of {ASSET} elsewhere"))
            && !eq_line.contains("to this wallet"),
        "wallet's own equal change must not be shown as contract coins coming to wallet: {eq_line}"
    );
}
