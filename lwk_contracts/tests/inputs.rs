//! Spends with more than the contract coin, with no chain: what the engine
//! refuses about the wallet's own inputs and foreign inputs before anything is
//! signed, each for its reason. `vault_regtest.rs` spends such inputs on a
//! chain.

use std::collections::BTreeMap;
use std::str::FromStr;
use std::sync::Arc;

use lwk_contracts::approval::{Approval, WalletView};
use lwk_contracts::spend::{
    default_contract_key_path, Chain, ChainFacts, CoinRequest, InputRequest, OutputRequest,
    Prevout, Spend, SpendRequest, WalletCoin,
};
use lwk_contracts::{known, Contract, Error, Instance};
use lwk_signer::SwSigner;
use simplicityhl::elements::BlockHash;

const OWNER: &str = "exist carry drive collect lend cereal occur much tiger just involve mean";
const GENESIS: &str = "ddd11d54c87a2bd94400fd31ce05d8e1110bb4b78e7103f738342086fc4ea92e";
const ASSET: &str = "b2e15d0d7a0c94e4e2ce0fe6e8691b9e451377f6e46e8045a86f7c4b5d4f0f23";
const OTHER_ASSET: &str = "1945f03695fc4bf67e0533af10993793be6a928b927bcc6fcf5d650c3c430a48";
// The P2WPKH script of OWNER's key at m/84h/1h/0h/0/0.
const NUMS: &str = "50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0";
const WALLET_KEY: &str = "m/84h/1h/0h/0/0";

fn chain() -> Chain {
    Chain {
        genesis: BlockHash::from_str(GENESIS).unwrap(),
        mainnet: false,
    }
}

fn wallet_script(owner: &SwSigner) -> String {
    use simplicityhl::elements::bitcoin::bip32::DerivationPath;
    use simplicityhl::elements::hashes::Hash;
    let x = owner
        .derive_xprv(&DerivationPath::from_str(WALLET_KEY).unwrap())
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
}

fn out(to: &str, script: Option<String>, asset: &str, amount: u64) -> OutputRequest {
    OutputRequest {
        to: to.into(),
        address: None,
        script,
        asset: asset.into(),
        amount,
        open: None,
        input: None,
    }
}

struct Case {
    contract: Arc<Contract>,
    owner: SwSigner,
    request: SpendRequest,
    coins: Vec<WalletCoin>,
    facts: ChainFacts,
}

/// A one-key contract coin and a wallet coin, paid to someone.
fn case() -> Case {
    let owner = SwSigner::new(OWNER, false).unwrap();
    let pk = Spend::key_at(&owner, &default_contract_key_path(false)).unwrap();
    let template = Arc::new(known(known::ONE_KEY).unwrap().template().unwrap());
    let contract = Arc::new(
        Contract::new(
            template,
            Instance {
                instance: 1,
                template_hash: known::ONE_KEY.into(),
                params: BTreeMap::from([("PK".into(), pk.to_string())]),
                slots: BTreeMap::new(),
                genesis: Some(GENESIS.into()),
            },
        )
        .unwrap(),
    );
    let ws = wallet_script(&owner);
    let coin = WalletCoin {
        txid: "33".repeat(32),
        vout: 0,
        script_pubkey: ws.clone(),
        asset: OTHER_ASSET.into(),
        amount: 50_000,
        key_path: WALLET_KEY.into(),
        confidential: false,
    };
    let request = SpendRequest {
        path: "spend".into(),
        coin: CoinRequest {
            txid: "11".repeat(32),
            vout: 1,
            script_pubkey: contract.derived.script_pubkey.clone(),
            asset: ASSET.into(),
            amount: 100_000,
        },
        inputs: Some(vec![
            InputRequest::Contract,
            InputRequest::Wallet {
                txid: coin.txid.clone(),
                vout: 0,
                asset: OTHER_ASSET.into(),
                amount: 50_000,
            },
        ]),
        sequence: None,
        lock_time: None,
        outputs: vec![
            out(
                "pay",
                Some(format!("0014{}", "22".repeat(20))),
                ASSET,
                100_000,
            ),
            out("wallet", Some(ws), OTHER_ASSET, 49_000),
            out("fee", None, OTHER_ASSET, 1_000),
        ],
        spender: BTreeMap::new(),
        next_slots: None,
    };
    Case {
        contract,
        owner,
        request,
        coins: vec![coin],
        facts: ChainFacts::default(),
    }
}

fn build(c: &Case) -> Result<Spend, Error> {
    let scripts = vec![lwk_contracts::spend::script_from_hex(&wallet_script(&c.owner)).unwrap()];
    Spend::build_with_coins(
        c.contract.clone(),
        chain(),
        &c.request,
        &scripts,
        &c.coins,
        Some(c.facts.clone()),
    )
}

fn refused(c: &Case) -> String {
    build(c).unwrap_err().to_string()
}

#[test]
fn a_fee_from_a_wallet_coin_in_another_asset_is_shown_and_signed() {
    let c = case();
    let a = Approval::prepare(
        build(&c).unwrap(),
        WalletView {
            known: vec![known::ONE_KEY.into()],
            ..Default::default()
        },
        &c.owner,
    )
    .unwrap();
    let s = a.summary();
    assert_eq!(s["inputs"][1]["is"], "wallet");
    assert_eq!(s["wallet_change"][0]["asset"], OTHER_ASSET);
    assert_eq!(s["wallet_change"][0]["change"], "-1000");
    let tx = a.sign(a.digest(), &c.owner).unwrap();
    // The contract input carries the program; the wallet input its signature and key.
    assert_eq!(tx.input[0].witness.script_witness.len(), 4);
    assert_eq!(tx.input[1].witness.script_witness.len(), 2);
    assert_eq!(tx.input[1].witness.script_witness[1].len(), 33);
}

#[test]
fn the_wallets_inputs_are_spent_only_as_its_own_record_says() {
    // Not among the wallet's coins.
    let mut c = case();
    c.coins.clear();
    assert!(refused(&c).contains("which is not among this wallet's coins"));
    // Another asset than the record.
    let mut c = case();
    if let Some(InputRequest::Wallet { asset, .. }) = c.request.inputs.as_mut().unwrap().get_mut(1)
    {
        *asset = ASSET.into();
    }
    assert!(refused(&c).contains("so it is not spent as shown"));
    // A confidential coin.
    let mut c = case();
    c.coins[0].confidential = true;
    assert!(refused(&c).contains("is confidential"));
    // A contract key answering for a wallet coin.
    let mut c = case();
    c.coins[0].key_path = default_contract_key_path(false);
    assert!(refused(&c).contains("a contract key never answers for a wallet coin"));
    // A script the engine does not sign for.
    let mut c = case();
    c.coins[0].script_pubkey = format!("5120{}", "44".repeat(32));
    assert!(refused(&c).contains("not a P2WPKH script"));
    // The same coin twice.
    let mut c = case();
    let again = c.request.inputs.as_ref().unwrap()[1].clone();
    c.request.inputs.as_mut().unwrap().push(again);
    assert!(refused(&c).contains("a second time"));
    // A key that does not pay the coin's script is refused at signing.
    let mut c = case();
    c.coins[0].key_path = "m/84h/1h/0h/0/1".into();
    let e = Approval::prepare(
        build(&c).unwrap(),
        WalletView {
            known: vec![known::ONE_KEY.into()],
            ..Default::default()
        },
        &c.owner,
    )
    .unwrap_err()
    .to_string();
    assert!(e.contains("not the coin's script"), "{e}");
}

#[test]
fn a_foreign_input_is_taken_only_through_a_committed_leaf_the_chain_backs() {
    let foreign = |witness: Vec<String>| InputRequest::Foreign {
        txid: "55".repeat(32),
        vout: 0,
        script_pubkey: format!("5120{NUMS}"),
        asset: ASSET.into(),
        amount: 1,
        witness,
        sequence: None,
        label: None,
    };
    let with = |w: Vec<String>, record: bool| {
        let mut c = case();
        c.request.inputs.as_mut().unwrap().push(foreign(w));
        c.request.outputs.push(OutputRequest {
            input: Some(2),
            ..out("foreign", None, ASSET, 1)
        });
        if record {
            c.facts.prevouts.insert(
                format!("{}:0", "55".repeat(32)),
                Prevout {
                    script_pubkey: format!("5120{NUMS}"),
                    asset: ASSET.into(),
                    amount: 1,
                },
            );
        }
        c
    };
    let e = refused(&with(
        vec![
            "51".into(),
            format!(
                "c4{}",
                "50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0"
            ),
        ],
        false,
    ));
    assert!(e.contains("the chain's record of it was not given"), "{e}");
    let e = refused(&with(vec!["00".repeat(64)], true));
    assert!(e.contains("is a key-path spend"), "{e}");
    let e = refused(&with(
        vec![
            "51".into(),
            format!(
                "c4{}",
                "50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0"
            ),
        ],
        true,
    ));
    assert!(
        e.contains("is not committed in the coin's output key"),
        "{e}"
    );
    // A foreign coin of this same contract: a chain of contract inputs.
    let mut c = case();
    let script = c.contract.derived.script_pubkey.clone();
    c.request
        .inputs
        .as_mut()
        .unwrap()
        .push(InputRequest::Foreign {
            txid: "77".repeat(32),
            vout: 0,
            script_pubkey: script.clone(),
            asset: ASSET.into(),
            amount: 5,
            witness: vec![],
            sequence: None,
            label: None,
        });
    c.facts.prevouts.insert(
        format!("{}:0", "77".repeat(32)),
        Prevout {
            script_pubkey: script,
            asset: ASSET.into(),
            amount: 5,
        },
    );
    assert!(refused(&c).contains("a chain of several contract inputs"));
}

#[test]
fn an_output_that_opens_a_contract_is_recomputed() {
    let mut c = case();
    c.request.outputs[0] = OutputRequest {
        open: Some(
            serde_json::json!({"instance": 1, "template_hash": "ab".repeat(32), "params": {}, "genesis": GENESIS}),
        ),
        ..out("open", None, ASSET, 100_000)
    };
    assert!(refused(&c).contains("which this kit does not carry"));
}

#[test]
fn the_key_path_and_a_path_of_two_signatures_are_refused() {
    let template = Arc::new(
        lwk_contracts::Template::new(
            include_str!("fixtures/two_keys/descriptor.json"),
            &BTreeMap::new(),
        )
        .unwrap(),
    );
    let contract = Arc::new(
        Contract::new(
            template,
            Instance {
                instance: 2,
                template_hash: "a0feb0b347a437488f19f9efd9d8f56f358c4e6f8b2e26f78feb3959fec6d499"
                    .into(),
                params: BTreeMap::from([
                    (
                        "A".into(),
                        "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798".into(),
                    ),
                    (
                        "B".into(),
                        "50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0".into(),
                    ),
                ]),
                slots: BTreeMap::new(),
                genesis: Some(GENESIS.into()),
            },
        )
        .unwrap(),
    );
    let mut c = case();
    c.request.coin.script_pubkey = contract.derived.script_pubkey.clone();
    c.contract = contract;
    c.request.path = "key".into();
    let e = refused(&c);
    assert!(
        e.contains("spends by the internal key; the engine spends leaves only"),
        "{e}"
    );
    c.request.path = "both".into();
    let e = refused(&c);
    assert!(
        e.contains("takes 2 signatures") && e.contains("multisignature path is not spent here"),
        "{e}"
    );
}

fn encode_bits<F: FnOnce(&mut simplicityhl::simplicity::BitWriter<&mut dyn std::io::Write>)>(
    f: F,
) -> Vec<u8> {
    let mut out = Vec::new();
    {
        let sink: &mut dyn std::io::Write = &mut out;
        let mut w = simplicityhl::simplicity::BitWriter::new(sink);
        f(&mut w);
        w.flush_all().unwrap();
    }
    out
}

/// Builds a canonical maximally-shared DAG producing a 1-bit sum doubled
/// `doublings` times (`width = 2^doublings`, `type_depth = doublings + 2`),
/// then discarding it via `Comp(..., Unit)`.
fn doubled_product_program(doublings: usize) -> Vec<u8> {
    use simplicityhl::simplicity::encode::encode_natural;
    let total = doublings + 4;
    encode_bits(|w| {
        encode_natural(total, w).unwrap();
        w.write_bits_be(0b01001, 5).unwrap(); // 0: Unit
        w.write_bits_be(0b00100, 5).unwrap(); // 1: InjL(0)
        encode_natural(1, w).unwrap();
        for _ in 0..doublings {
            w.write_bits_be(0b00010, 5).unwrap(); // Pair(prev, prev)
            encode_natural(1, w).unwrap();
            encode_natural(1, w).unwrap();
        }
        w.write_bits_be(0b01001, 5).unwrap(); // doublings+2: Unit
        w.write_bits_be(0b00000, 5).unwrap(); // doublings+3: Comp
        encode_natural(2, w).unwrap();
        encode_natural(1, w).unwrap();
    })
}

/// Builds a canonical linear chain of `depth` unary `InjL` nodes over `Unit`
/// (`node_depth = depth + 1`).
fn deep_injl_chain_program(depth: usize) -> Vec<u8> {
    use simplicityhl::simplicity::encode::encode_natural;
    encode_bits(|w| {
        encode_natural(depth + 1, w).unwrap();
        w.write_bits_be(0b01001, 5).unwrap(); // 0: Unit
        for _ in 0..depth {
            w.write_bits_be(0b00100, 5).unwrap(); // InjL(prev)
            encode_natural(1, w).unwrap();
        }
    })
}

/// Commits a single Simplicity leaf (`SIMPLICITY_LEAF` = `0xbe`) with root
/// `leaf_cmr` into a taproot output under `NUMS`, returning `(script_pubkey_hex, control_block_hex)`.
fn simplicity_taproot(leaf_cmr: &[u8; 32]) -> (String, String) {
    use lwk_contracts::hex::hex;
    use lwk_contracts::spend::SIMPLICITY_LEAF;
    use simplicityhl::elements::secp256k1_zkp::{Secp256k1, XOnlyPublicKey};
    use simplicityhl::elements::taproot::{LeafVersion, TaprootBuilder};
    use simplicityhl::elements::Script;

    let secp = Secp256k1::new();
    let internal_key = XOnlyPublicKey::from_str(NUMS).unwrap();
    let ver = LeafVersion::from_u8(SIMPLICITY_LEAF).unwrap();
    let leaf_script = Script::from(leaf_cmr.to_vec());
    let spend_info = TaprootBuilder::new()
        .add_leaf_with_ver(0, leaf_script.clone(), ver)
        .unwrap()
        .finalize(&secp, internal_key)
        .unwrap();
    let spk = Script::new_v1_p2tr_tweaked(spend_info.output_key());
    let cb = spend_info.control_block(&(leaf_script, ver)).unwrap();
    (hex(spk.as_bytes()), hex(&cb.serialize()))
}

fn case_with_foreign_simplicity(leaf_cmr: &[u8; 32], program: &[u8], witness_data: &[u8]) -> Case {
    use lwk_contracts::hex::hex;
    let (spk, cb) = simplicity_taproot(leaf_cmr);
    let txid = "66".repeat(32);
    let mut c = case();
    c.request
        .inputs
        .as_mut()
        .unwrap()
        .push(InputRequest::Foreign {
            txid: txid.clone(),
            vout: 0,
            script_pubkey: spk.clone(),
            asset: ASSET.into(),
            amount: 1,
            witness: vec![hex(witness_data), hex(program), hex(leaf_cmr), cb],
            sequence: None,
            label: None,
        });
    c.request.outputs.push(OutputRequest {
        input: Some(2),
        ..out("foreign", None, ASSET, 1)
    });
    c.facts.prevouts.insert(
        format!("{txid}:0"),
        Prevout {
            script_pubkey: spk,
            asset: ASSET.into(),
            amount: 1,
        },
    );
    c
}

#[test]
fn a_minimal_valid_foreign_simplicity_program_is_accepted_and_signed() {
    let unit_prog = [0x24u8];
    let unit_cmr: [u8; 32] = simplicityhl::simplicity::Cmr::unit().to_byte_array();
    let c = case_with_foreign_simplicity(&unit_cmr, &unit_prog, &[]);

    let spend = build(&c).expect("minimal Unit foreign Simplicity input builds cleanly");
    assert_eq!(spend.inputs[2].role, "foreign");
    assert_eq!(spend.inputs[2].leaf_kind.as_deref(), Some("simplicity"));

    let approval = Approval::prepare(
        spend,
        WalletView {
            known: vec![known::ONE_KEY.into()],
            ..Default::default()
        },
        &c.owner,
    )
    .expect("Approval::prepare executes foreign Simplicity program cleanly");
    let summary = approval.summary();
    assert_eq!(summary["inputs"][2]["is"], "foreign");
    assert_eq!(summary["inputs"][2]["leaf_kind"], "simplicity");
    assert!(
        summary["checks"]["3_program_run"]
            .as_str()
            .unwrap()
            .contains("input 2's program"),
        "expected foreign run in summary: {}",
        summary["checks"]["3_program_run"]
    );

    let tx = approval
        .sign(approval.digest(), &c.owner)
        .expect("Approval::sign succeeds with foreign Simplicity input");
    assert_eq!(tx.input[2].witness.script_witness.len(), 4);
    assert_eq!(tx.input[2].witness.script_witness[0], Vec::<u8>::new());
    assert_eq!(tx.input[2].witness.script_witness[1], unit_prog.to_vec());
}

#[test]
fn hostile_or_invalid_foreign_simplicity_programs_are_refused_before_approval() {
    use sequentia_contracts::{gate_foreign_program, ForeignProgramBounds};
    use simplicityhl::simplicity::encode::encode_natural;

    let unit_prog = [0x24u8];
    let unit_cmr: [u8; 32] = simplicityhl::simplicity::Cmr::unit().to_byte_array();
    let max_prog = ForeignProgramBounds::DEFAULT.max_program_bytes;
    let max_wit = ForeignProgramBounds::DEFAULT.max_witness_bytes;

    // 1. Oversized program (> max_program_bytes).
    let oversized_prog = vec![0u8; max_prog + 1];
    let err = build(&case_with_foreign_simplicity(
        &unit_cmr,
        &oversized_prog,
        &[],
    ))
    .unwrap_err();
    assert!(
        matches!(&err, Error::Program(m) if m.contains("input 2's program is refused") && m.contains("more than the limit")),
        "expected oversized program refusal, got: {err:?}"
    );

    // 2. Oversized witness (> max_witness_bytes).
    let oversized_wit = vec![0u8; max_wit + 1];
    let err = build(&case_with_foreign_simplicity(
        &unit_cmr,
        &unit_prog,
        &oversized_wit,
    ))
    .unwrap_err();
    assert!(
        matches!(&err, Error::Program(m) if m.contains("input 2's program is refused") && m.contains("more than the limit")),
        "expected oversized witness refusal, got: {err:?}"
    );

    // 3. Malformed / truncated bitstream (empty, truncated node count, non-zero pad).
    let truncated = encode_bits(|w| {
        encode_natural(50, w).unwrap();
    });
    for bad in [&[][..], &truncated[..], &[0x25u8][..]] {
        let err = build(&case_with_foreign_simplicity(&unit_cmr, bad, &[])).unwrap_err();
        assert!(
            matches!(&err, Error::Program(m) if m.contains("input 2's program is refused")),
            "expected malformed program refusal for {bad:?}, got: {err:?}"
        );
    }

    // 4. Wrong CMR vs committed taproot leaf.
    let wrong_cmr = [0x11u8; 32];
    assert_ne!(wrong_cmr, unit_cmr);
    let err = build(&case_with_foreign_simplicity(&wrong_cmr, &unit_prog, &[])).unwrap_err();
    assert!(
        matches!(&err, Error::Program(m) if m.contains("input 2's program has root") && m.contains("its leaf commits to")),
        "expected wrong-CMR refusal, got: {err:?}"
    );

    // 5. Over-budget program (cost > earned WU * 1000, committed to its real CMR).
    let over_budget = doubled_product_program(20);
    let over_budget_cmr: [u8; 32] =
        gate_foreign_program(&over_budget, Some(&[]), &ForeignProgramBounds::DEFAULT)
            .expect("over-budget program is structurally valid without cost cap")
            .cmr
            .to_byte_array();
    let err = build(&case_with_foreign_simplicity(
        &over_budget_cmr,
        &over_budget,
        &[],
    ))
    .unwrap_err();
    assert!(
        matches!(&err, Error::Program(m) if m.contains("input 2's program is refused") && m.contains("cost bound")),
        "expected over-budget refusal, got: {err:?}"
    );

    // 6a. Type-depth bound exceeded (> max_type_depth = 512).
    let deep_type = doubled_product_program(512);
    let err = build(&case_with_foreign_simplicity(&unit_cmr, &deep_type, &[])).unwrap_err();
    assert!(
        matches!(&err, Error::Program(m) if m.contains("input 2's program is refused") && m.contains("levels deep")),
        "expected type-depth refusal, got: {err:?}"
    );

    // 6b. Node-depth bound exceeded (> max_node_depth = 1024).
    let deep_nodes = deep_injl_chain_program(1025);
    let err = build(&case_with_foreign_simplicity(&unit_cmr, &deep_nodes, &[])).unwrap_err();
    assert!(
        matches!(&err, Error::Program(m) if m.contains("input 2's program is refused") && m.contains("more than 1024 deep")),
        "expected node-depth refusal, got: {err:?}"
    );

    // 7. Non-maximal sharing (`[Unit, Unit, Comp(0, 1)]`).
    let unshared_units = encode_bits(|w| {
        encode_natural(3, w).unwrap();
        w.write_bits_be(0b01001, 5).unwrap(); // 0: Unit
        w.write_bits_be(0b01001, 5).unwrap(); // 1: Unit
        w.write_bits_be(0b00000, 5).unwrap(); // 2: Comp(0, 1)
        encode_natural(2, w).unwrap();
        encode_natural(1, w).unwrap();
    });
    let err = build(&case_with_foreign_simplicity(
        &unit_cmr,
        &unshared_units,
        &[],
    ))
    .unwrap_err();
    assert!(
        matches!(&err, Error::Program(m) if m.contains("input 2's program is refused")),
        "expected non-maximal sharing refusal, got: {err:?}"
    );
}

#[test]
fn run_foreign_gates_witness_before_decode_as_defense_in_depth() {
    use lwk_contracts::hex::unhex_any;
    use sequentia_contracts::{gate_foreign_program, ForeignProgramBounds};
    use simplicityhl::elements::Script;

    let unit_prog = [0x24u8];
    let unit_cmr: [u8; 32] = simplicityhl::simplicity::Cmr::unit().to_byte_array();
    let view = WalletView {
        known: vec![known::ONE_KEY.into()],
        ..Default::default()
    };

    // Case 1: Mutate a built Spend's foreign witness to an oversized program so
    // it bypasses `build_with_coins` and reaches `run_foreign` directly via
    // `Approval::prepare` -> `Spend::finalize`.
    let c = case_with_foreign_simplicity(&unit_cmr, &unit_prog, &[]);
    let mut spend = build(&c).unwrap();
    let max_prog = ForeignProgramBounds::DEFAULT.max_program_bytes;
    spend.tx.input[2].witness.script_witness[1] = vec![0u8; max_prog + 1];
    let err = Approval::prepare(spend, view.clone(), &c.owner).unwrap_err();
    assert!(
        matches!(&err, Error::Program(m) if m.contains("input 2's program is refused") && m.contains("more than the limit")),
        "expected run_foreign pre-decode gate refusal for oversized program, got: {err:?}"
    );

    // Case 2: Mutate a built Spend's foreign prevout + witness to a taproot-committed
    // over-budget program so `read_foreign` and CMR both match, proving `run_foreign`
    // refuses it at the pre-decode gate before `RedeemNode::decode` / `BitMachine::exec`.
    let over_budget = doubled_product_program(20);
    let over_budget_cmr: [u8; 32] =
        gate_foreign_program(&over_budget, Some(&[]), &ForeignProgramBounds::DEFAULT)
            .unwrap()
            .cmr
            .to_byte_array();
    let (spk_hex, cb_hex) = simplicity_taproot(&over_budget_cmr);
    let mut spend = build(&c).unwrap();
    spend.prevouts[2].script_pubkey = Script::from(unhex_any(&spk_hex).unwrap());
    spend.tx.input[2].witness.script_witness = vec![
        Vec::new(),
        over_budget,
        over_budget_cmr.to_vec(),
        unhex_any(&cb_hex).unwrap(),
    ];
    let err = Approval::prepare(spend, view.clone(), &c.owner).unwrap_err();
    assert!(
        matches!(&err, Error::Program(m) if m.contains("input 2's program is refused") && m.contains("cost bound")),
        "expected run_foreign pre-decode gate refusal for over-budget program, got: {err:?}"
    );

    // Case 3: Mutate a built Spend's foreign prevout + witness to a committed
    // tapscript leaf while `inputs[2].leaf_kind` says `"simplicity"`, proving
    // `run_foreign` rejects non-Simplicity leaves at the gate.
    use simplicityhl::elements::secp256k1_zkp::{Secp256k1, XOnlyPublicKey};
    use simplicityhl::elements::taproot::{LeafVersion, TaprootBuilder};
    let secp = Secp256k1::new();
    let internal_key = XOnlyPublicKey::from_str(NUMS).unwrap();
    let tap_script = Script::from(vec![0x51]);
    let tap_info = TaprootBuilder::new()
        .add_leaf_with_ver(0, tap_script.clone(), LeafVersion::default())
        .unwrap()
        .finalize(&secp, internal_key)
        .unwrap();
    let tap_spk = Script::new_v1_p2tr_tweaked(tap_info.output_key());
    let tap_cb = tap_info
        .control_block(&(tap_script.clone(), LeafVersion::default()))
        .unwrap();
    let mut spend = build(&c).unwrap();
    spend.prevouts[2].script_pubkey = tap_spk;
    spend.tx.input[2].witness.script_witness = vec![tap_script.to_bytes(), tap_cb.serialize()];
    let err = Approval::prepare(spend, view, &c.owner).unwrap_err();
    assert!(
        matches!(&err, Error::Program(m) if m.contains("not a Simplicity leaf")),
        "expected run_foreign non-Simplicity leaf refusal, got: {err:?}"
    );
}

#[test]
fn a_witness_bearing_foreign_program_with_annex_and_merkle_path_is_accepted() {
    use lwk_contracts::hex::hex;
    use lwk_contracts::spend::SIMPLICITY_LEAF;
    use sequentia_contracts::{gate_foreign_program, ForeignProgramBounds};
    use simplicityhl::elements::secp256k1_zkp::{Secp256k1, XOnlyPublicKey};
    use simplicityhl::elements::taproot::{LeafVersion, TaprootBuilder};
    use simplicityhl::elements::Script;
    use simplicityhl::simplicity::encode::encode_natural;

    // Canonical maximally-shared Simplicity program consuming 1 witness bit and
    // performing `d = 11` doublings so its execution cost exceeds a bare 4-item
    // witness stack and requires a BIP-341 annex (`0x50...`) to meet budget.
    let d = 12usize;
    let total = 9 + d;
    let prog = encode_bits(|w| {
        encode_natural(total, w).unwrap();
        w.write_bits_be(0b0111, 4).unwrap(); // 0: Witness (1 -> 1 + 1)
        w.write_bits_be(0b01001, 5).unwrap(); // 1: Unit (1 -> 1)
        w.write_bits_be(0b00010, 5).unwrap(); // 2: Pair(0, 1)
        encode_natural(2, w).unwrap();
        encode_natural(1, w).unwrap();
        w.write_bits_be(0b01001, 5).unwrap(); // 3: Unit (1 * 1 -> 1)
        w.write_bits_be(0b00001, 5).unwrap(); // 4: Case(3, 3)
        encode_natural(1, w).unwrap();
        encode_natural(1, w).unwrap();
        w.write_bits_be(0b00000, 5).unwrap(); // 5: Comp(2, 4) (1 -> 1)
        encode_natural(3, w).unwrap();
        encode_natural(1, w).unwrap();
        w.write_bits_be(0b00100, 5).unwrap(); // 6: InjL(5)
        encode_natural(1, w).unwrap();
        for _ in 0..d {
            w.write_bits_be(0b00010, 5).unwrap(); // Pair(prev, prev)
            encode_natural(1, w).unwrap();
            encode_natural(1, w).unwrap();
        }
        w.write_bits_be(0b01001, 5).unwrap(); // 7+d: Unit (W -> 1)
        w.write_bits_be(0b00000, 5).unwrap(); // 8+d: Comp(6+d, 7+d)
        encode_natural(2, w).unwrap();
        encode_natural(1, w).unwrap();
    });
    let witness_data = [0x80u8]; // 1-bit witness value `true` + 7 zero pad bits
    let summary = gate_foreign_program(&prog, Some(&witness_data), &ForeignProgramBounds::DEFAULT)
        .expect("witness-bearing program gates cleanly with default bounds");
    let leaf_cmr: [u8; 32] = summary.cmr.to_byte_array();

    // Commit the Simplicity leaf inside a 2-leaf taproot tree so the control
    // block carries a 32-byte Merkle path (65 bytes total).
    let secp = Secp256k1::new();
    let internal_key = XOnlyPublicKey::from_str(NUMS).unwrap();
    let ver = LeafVersion::from_u8(SIMPLICITY_LEAF).unwrap();
    let leaf_script = Script::from(leaf_cmr.to_vec());
    let alt_leaf = Script::from(vec![0x51]);
    let spend_info = TaprootBuilder::new()
        .add_leaf_with_ver(1, leaf_script.clone(), ver)
        .unwrap()
        .add_leaf_with_ver(1, alt_leaf, LeafVersion::default())
        .unwrap()
        .finalize(&secp, internal_key)
        .unwrap();
    let spk = hex(Script::new_v1_p2tr_tweaked(spend_info.output_key()).as_bytes());
    let cb_bytes = spend_info
        .control_block(&(leaf_script, ver))
        .unwrap()
        .serialize();
    assert_eq!(
        cb_bytes.len(),
        65,
        "expected 1-step Merkle-path control block"
    );
    let cb = hex(&cb_bytes);

    let make_case = |annex: Option<Vec<u8>>| {
        let txid = "88".repeat(32);
        let mut c = case();
        let mut stack = vec![hex(&witness_data), hex(&prog), hex(&leaf_cmr), cb.clone()];
        if let Some(a) = annex {
            stack.push(hex(&a));
        }
        c.request
            .inputs
            .as_mut()
            .unwrap()
            .push(InputRequest::Foreign {
                txid: txid.clone(),
                vout: 0,
                script_pubkey: spk.clone(),
                asset: ASSET.into(),
                amount: 1,
                witness: stack,
                sequence: None,
                label: None,
            });
        c.request.outputs.push(OutputRequest {
            input: Some(2),
            ..out("foreign", None, ASSET, 1)
        });
        c.facts.prevouts.insert(
            format!("{txid}:0"),
            Prevout {
                script_pubkey: spk.clone(),
                asset: ASSET.into(),
                amount: 1,
            },
        );
        c
    };

    // Without the annex, the 4-item stack does not earn enough budget.
    let err = build(&make_case(None)).unwrap_err();
    assert!(
        matches!(&err, Error::Program(m) if m.contains("input 2's program is refused") && m.contains("cost bound")),
        "expected budget refusal without annex, got: {err:?}"
    );

    // With a minimal 0x50 annex covering the execution cost, build + approval +
    // signing all succeed and preserve the 5-item witness stack.
    let need_bytes = (summary.estimated_cost / 1000 / 4 + 32) as usize;
    let mut annex = vec![0u8; need_bytes];
    annex[0] = 0x50;
    let c = make_case(Some(annex.clone()));
    let spend = build(&c).expect("annex-funded witness-bearing foreign program builds cleanly");
    let approval = Approval::prepare(
        spend,
        WalletView {
            known: vec![known::ONE_KEY.into()],
            ..Default::default()
        },
        &c.owner,
    )
    .expect("Approval::prepare succeeds with annex-funded witness-bearing foreign program");
    let tx = approval
        .sign(approval.digest(), &c.owner)
        .expect("Approval::sign succeeds with annex-funded witness-bearing foreign program");
    assert_eq!(tx.input[2].witness.script_witness.len(), 5);
    assert_eq!(tx.input[2].witness.script_witness[0], witness_data.to_vec());
    assert_eq!(tx.input[2].witness.script_witness[1], prog);
    assert_eq!(tx.input[2].witness.script_witness[4], annex);
}
