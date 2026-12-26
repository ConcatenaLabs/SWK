//! Exact whole-script tapscript leaf reader tests and carried-template checks.

use lwk_contracts::hex::unhex_any;
use lwk_contracts::known;
use lwk_contracts::template::{
    read_tapscript, tapscript_keys, tapscript_locks, Node, ReadableTapscript, WitnessNeed,
};
use sequentia_contracts::descriptor::ScriptItem;

fn bytes(h: &str) -> ScriptItem {
    ScriptItem::Bytes(unhex_any(h).unwrap())
}

fn push(name: &str) -> ScriptItem {
    ScriptItem::Push(name.into())
}

fn num(name: &str) -> ScriptItem {
    ScriptItem::Num(name.into())
}

#[test]
fn exact_whole_script_forms_are_read() {
    // 1. Key alone: <KEY> OP_CHECKSIG
    let key_only = [push("KEY"), bytes("ac")];
    assert_eq!(
        read_tapscript(&key_only),
        Some(ReadableTapscript::Key("KEY"))
    );
    assert_eq!(tapscript_keys(&key_only), vec!["KEY"]);
    assert_eq!(tapscript_locks(&key_only), (None, None));

    // 2. Relative lock then key: <DELAY> OP_CSV OP_DROP <KEY> OP_CHECKSIG
    let csv_key = [num("DELAY"), bytes("b275"), push("KEY"), bytes("ac")];
    assert_eq!(
        read_tapscript(&csv_key),
        Some(ReadableTapscript::RelativeLockThenKey {
            sequence: "DELAY",
            key: "KEY",
        })
    );
    assert_eq!(tapscript_keys(&csv_key), vec!["KEY"]);
    assert_eq!(tapscript_locks(&csv_key), (Some("DELAY".into()), None));

    // 3. Lock time then key: <CLOSE> OP_CLTV OP_DROP <KEY> OP_CHECKSIG
    let cltv_key = [num("CLOSE"), bytes("b175"), push("KEY"), bytes("ac")];
    assert_eq!(
        read_tapscript(&cltv_key),
        Some(ReadableTapscript::LockTimeThenKey {
            lock_time: "CLOSE",
            key: "KEY",
        })
    );
    assert_eq!(tapscript_keys(&cltv_key), vec!["KEY"]);
    assert_eq!(tapscript_locks(&cltv_key), (None, Some("CLOSE".into())));
}

#[test]
fn look_alike_tapscripts_are_refused() {
    let cases: &[(&str, Vec<ScriptItem>)] = &[
        // Look-alike: <KEY> OP_CHECKSIG OP_DROP OP_1
        (
            "checksig_drop_true_single_item",
            vec![push("KEY"), bytes("ac7551")],
        ),
        (
            "checksig_drop_true_split_items",
            vec![push("KEY"), bytes("ac"), bytes("7551")],
        ),
        // Trailing opcodes on lock forms
        (
            "csv_key_trailing_in_sig",
            vec![num("DELAY"), bytes("b275"), push("KEY"), bytes("ac7551")],
        ),
        (
            "cltv_key_trailing_in_sig",
            vec![num("CLOSE"), bytes("b175"), push("KEY"), bytes("ac7551")],
        ),
        (
            "csv_key_trailing_item",
            vec![
                num("DELAY"),
                bytes("b275"),
                push("KEY"),
                bytes("ac"),
                bytes("51"),
            ],
        ),
        (
            "cltv_key_trailing_item",
            vec![
                num("CLOSE"),
                bytes("b175"),
                push("KEY"),
                bytes("ac"),
                bytes("51"),
            ],
        ),
        // Non-OP_CHECKSIG signature opcodes
        ("checksigverify_only", vec![push("KEY"), bytes("ad")]),
        ("checksigverify_true", vec![push("KEY"), bytes("ad51")]),
        ("checksigadd_only", vec![push("KEY"), bytes("ba")]),
        ("checksigadd_true", vec![push("KEY"), bytes("ba51")]),
        (
            "csv_checksigverify",
            vec![num("DELAY"), bytes("b275"), push("KEY"), bytes("ad")],
        ),
        (
            "cltv_checksigverify",
            vec![num("CLOSE"), bytes("b175"), push("KEY"), bytes("ad")],
        ),
        (
            "csv_checksigadd",
            vec![num("DELAY"), bytes("b275"), push("KEY"), bytes("ba")],
        ),
        (
            "cltv_checksigadd",
            vec![num("CLOSE"), bytes("b175"), push("KEY"), bytes("ba")],
        ),
        // Multi-key scripts
        (
            "two_keys_verify_sig",
            vec![push("A"), bytes("ad"), push("B"), bytes("ac")],
        ),
        (
            "two_keys_sig_sig",
            vec![push("A"), bytes("ac"), push("B"), bytes("ac")],
        ),
        // Lock look-alikes & trailing/missing opcodes
        (
            "csv_extra_byte",
            vec![num("DELAY"), bytes("b27551"), push("KEY"), bytes("ac")],
        ),
        (
            "cltv_extra_byte",
            vec![num("CLOSE"), bytes("b17551"), push("KEY"), bytes("ac")],
        ),
        (
            "csv_missing_drop",
            vec![num("DELAY"), bytes("b2"), push("KEY"), bytes("ac")],
        ),
        (
            "cltv_missing_drop",
            vec![num("CLOSE"), bytes("b1"), push("KEY"), bytes("ac")],
        ),
        (
            "csv_split_drop",
            vec![
                num("DELAY"),
                bytes("b2"),
                bytes("75"),
                push("KEY"),
                bytes("ac"),
            ],
        ),
        (
            "cltv_split_drop",
            vec![
                num("CLOSE"),
                bytes("b1"),
                bytes("75"),
                push("KEY"),
                bytes("ac"),
            ],
        ),
        ("csv_without_key", vec![num("DELAY"), bytes("b275")]),
        ("cltv_without_key", vec![num("CLOSE"), bytes("b175")]),
        ("csv_then_true", vec![num("DELAY"), bytes("b27551")]),
        ("cltv_then_true", vec![num("CLOSE"), bytes("b17551")]),
        (
            "both_csv_and_cltv",
            vec![
                num("DELAY"),
                bytes("b275"),
                num("CLOSE"),
                bytes("b175"),
                push("KEY"),
                bytes("ac"),
            ],
        ),
        // Prefix / conditional opcodes
        (
            "prefix_opcode_key",
            vec![bytes("51"), push("KEY"), bytes("ac")],
        ),
        (
            "prefix_opcode_csv_key",
            vec![
                bytes("51"),
                num("DELAY"),
                bytes("b275"),
                push("KEY"),
                bytes("ac"),
            ],
        ),
        (
            "if_else_bypass",
            vec![bytes("63"), push("KEY"), bytes("ac"), bytes("675168")],
        ),
        // Wrong item encoding (Push vs Num)
        (
            "push_instead_of_num_csv",
            vec![push("DELAY"), bytes("b275"), push("KEY"), bytes("ac")],
        ),
        (
            "push_instead_of_num_cltv",
            vec![push("CLOSE"), bytes("b175"), push("KEY"), bytes("ac")],
        ),
        ("num_instead_of_push_key", vec![num("KEY"), bytes("ac")]),
        // Empty / degenerate
        ("empty_script", vec![]),
        (
            "empty_opcode_bytes",
            vec![push("KEY"), ScriptItem::Bytes(vec![])],
        ),
        (
            "trailing_empty_bytes",
            vec![push("KEY"), bytes("ac"), ScriptItem::Bytes(vec![])],
        ),
        ("true_only", vec![bytes("51")]),
    ];

    for (label, items) in cases {
        assert_eq!(
            read_tapscript(items),
            None,
            "{label}: read_tapscript unexpectedly matched"
        );
        assert!(
            tapscript_keys(items).is_empty(),
            "{label}: tapscript_keys unexpectedly read {:?}",
            tapscript_keys(items)
        );
        assert_eq!(
            tapscript_locks(items),
            (None, None),
            "{label}: tapscript_locks unexpectedly read {:?}",
            tapscript_locks(items)
        );
    }
}

#[test]
fn carried_templates_report_expected_tapscript_paths() {
    let check =
        |hash: &str, path_name: &str, key: Option<&str>, seq: Option<&str>, lock: Option<&str>| {
            let t = known::known(hash).unwrap().template().unwrap();
            let p = t
                .paths()
                .into_iter()
                .find(|p| p.name == path_name)
                .unwrap_or_else(|| panic!("missing path {path_name}"));
            assert_eq!(p.kind, "tapscript", "{hash} {path_name}");
            let expected_witness: Vec<WitnessNeed> = key
                .into_iter()
                .map(|k| WitnessNeed {
                    name: format!("signature of {k}"),
                    ty: "Signature".into(),
                    source: format!("signature:{k}"),
                })
                .collect();
            assert_eq!(p.witness, expected_witness, "{hash} {path_name}");
            assert_eq!(p.sequence_param.as_deref(), seq, "{hash} {path_name}");
            assert_eq!(p.lock_time_param.as_deref(), lock, "{hash} {path_name}");
        };

    // Exact-form leaves in carried templates
    check(
        known::ONE_KEY_EXIT,
        "exit",
        Some("EXIT_KEY"),
        Some("EXIT_DELAY"),
        None,
    );
    check(
        known::FAUCET_DRIP,
        "recover",
        Some("TREASURY_KEY"),
        Some("RECOVERY_DELAY"),
        None,
    );
    check(
        known::CAPPED_SALE,
        "reclaim",
        Some("PROJECT_KEY"),
        None,
        Some("CLOSE"),
    );

    // Carried covenant tapscript leaves (keyed by exact template hash)
    check(
        known::SUBSCRIPTION_ESCROW,
        "release",
        Some("ISSUER_KEY"),
        None,
        Some("CLOSE"),
    );
    check(
        known::SUBSCRIPTION_ESCROW,
        "cancel",
        Some("ISSUER_KEY"),
        None,
        None,
    );
    check(
        known::SUBSCRIPTION_ESCROW,
        "refund",
        None,
        None,
        Some("DEADLINE"),
    );

    // The generic script reader does NOT read subscription-escrow's covenant leaves.
    let esc = known::known(known::SUBSCRIPTION_ESCROW)
        .unwrap()
        .template()
        .unwrap();
    for leaf_name in ["release", "cancel", "refund"] {
        let Some(Node::Tapscript { items, .. }) = esc.leaf(leaf_name) else {
            panic!("missing tapscript leaf {leaf_name}");
        };
        assert_eq!(read_tapscript(items), None, "escrow {leaf_name}");
        assert!(tapscript_keys(items).is_empty(), "escrow {leaf_name}");
        assert_eq!(tapscript_locks(items), (None, None), "escrow {leaf_name}");
    }

    // Every entry in KNOWN_TAPSCRIPT_LEAVES points to a real carried tapscript leaf.
    for entry in known::KNOWN_TAPSCRIPT_LEAVES {
        let t = known::known(entry.template)
            .unwrap_or_else(|| panic!("unknown template hash {}", entry.template))
            .template()
            .unwrap();
        assert!(
            matches!(t.leaf(entry.leaf), Some(Node::Tapscript { .. })),
            "{}: {} is not a tapscript leaf",
            entry.template,
            entry.leaf
        );
        if let Some(k) = entry.key {
            assert!(
                t.params()
                    .iter()
                    .any(|p| p.name == k && p.ty == "Pubkey" && p.role == "pubkey"),
                "{}: {k} is not a Pubkey/pubkey param",
                entry.template
            );
        }
        if let Some(s) = entry.sequence {
            assert!(
                t.params()
                    .iter()
                    .any(|p| p.name == s && p.ty == "u32" && p.role == "sequence"),
                "{}: {s} is not a u32/sequence param",
                entry.template
            );
        }
        if let Some(l) = entry.lock_time {
            assert!(
                t.params().iter().any(|p| {
                    p.name == l
                        && p.ty == "u32"
                        && matches!(p.role.as_str(), "height" | "time" | "number")
                }),
                "{}: {l} is not a u32 lock-time param",
                entry.template
            );
        }
    }
}
