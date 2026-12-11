//! The kit's only way into `elements_miniscript`'s PSET finalizer.
//!
//! The finalizer reads the previous output of every input, whichever input it is finalizing: for
//! an input with no `witness_utxo`, the output at the input's index of its `non_witness_utxo`,
//! with the raw index, flag bits included. It panics when that output is not there. Both
//! functions here run [`check_previous_outputs`] first, so such a PSET is refused with
//! [`Error::PreviousOutputMissing`]. Every place in the kit that finalizes calls one of them.
//!
//! Clippy keeps it so: the workspace's `clippy.toml` disallows the dependency's finalizer
//! (`psbt::finalize` and `PsbtExt`'s `finalize*` and `finalize_inp*`), and its other entries that
//! read every previous output (`PsbtExt::extract`, `PsbtExt::sighash_msg`), however the call is
//! written; only the guarded sites allow them, each with its reason. CI runs clippy with that lint
//! as an error. The test `no_file_calls_the_finalizer_directly` is a second, weaker net: a text
//! search of the `lwk_*` directories for the plain spellings of the call, which an alias, a
//! fully qualified call or a call split over lines passes unseen.

use elements::pset::PartiallySignedTransaction;
use elements::secp256k1_zkp::{Secp256k1, Verification};
use elements::BlockHash;
use elements_miniscript::psbt::{self, PsbtExt};

use crate::{check_previous_outputs, Error};

/// Why a PSET was not finalized.
#[derive(thiserror::Error, Debug)]
pub enum FinalizeError {
    /// The PSET was not handed to the finalizer: an input's previous output is missing.
    #[error(transparent)]
    Pset(#[from] Error),

    /// The finalizer refused the PSET ([`finalize`]).
    #[error("{0}")]
    Finalizer(psbt::Error),

    /// The finalizer refused these inputs, each finalized on its own ([`finalize_each_input`]).
    #[error("{}", .0.iter().map(|e| e.to_string()).collect::<Vec<_>>().join("; "))]
    Inputs(Vec<psbt::Error>),
}

/// Finalize every input of `pset`, stopping at the first that cannot be
/// (`elements_miniscript::psbt::finalize`), after [`check_previous_outputs`].
#[allow(clippy::disallowed_methods)] // guarded: check_previous_outputs runs first
pub fn finalize<C: Verification>(
    pset: &mut PartiallySignedTransaction,
    secp: &Secp256k1<C>,
    genesis_hash: BlockHash,
) -> Result<(), FinalizeError> {
    check_previous_outputs(pset)?;
    psbt::finalize(pset, secp, genesis_hash).map_err(FinalizeError::Finalizer)
}

/// Finalize each input of `pset` on its own, leaving the others finalized when one cannot be
/// (`elements_miniscript::psbt::PsbtExt::finalize_mut`), after [`check_previous_outputs`].
#[allow(clippy::disallowed_methods)] // guarded: check_previous_outputs runs first
pub fn finalize_each_input<C: Verification>(
    pset: &mut PartiallySignedTransaction,
    secp: &Secp256k1<C>,
    genesis_hash: BlockHash,
) -> Result<(), FinalizeError> {
    check_previous_outputs(pset)?;
    pset.finalize_mut(secp, genesis_hash)
        .map_err(FinalizeError::Inputs)
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};

    /// The calls into the dependency's finalizer that only `finalize.rs` may make: the free
    /// functions of `elements_miniscript::psbt` (`finalize`, `finalize_mall`, `finalize_input`,
    /// and the module path that reaches them), and `PsbtExt`'s methods (`finalize_mut`,
    /// `finalize_mall_mut`, `finalize_inp*`, and `finalize`/`finalize_mall` called with a
    /// genesis hash as their second argument, which tells them from a taproot builder's
    /// `finalize(secp, key)`).
    fn calls_the_finalizer(line: &str) -> bool {
        let code = line.split("//").next().unwrap_or("");
        let compact: String = code.chars().filter(|c| !c.is_whitespace()).collect();
        [
            "psbt::finalize",
            "finalizer::",
            ".finalize_mut(",
            ".finalize_mall(",
            ".finalize_mall_mut(",
            ".finalize_inp",
        ]
        .iter()
        .any(|p| compact.contains(p))
            || ["BlockHash", "genesis"].iter().any(|g| {
                compact.contains(".finalize(")
                    && compact
                        .split(".finalize(")
                        .skip(1)
                        .any(|args| args.split(',').nth(1).is_some_and(|a| a.contains(g)))
            })
    }

    fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            let name = path.file_name().unwrap().to_string_lossy().to_string();
            if path.is_dir() {
                if name != "target" && !name.starts_with('.') && name != "node_modules" {
                    rust_files(&path, out);
                }
            } else if name.ends_with(".rs") {
                out.push(path);
            }
        }
    }

    /// A text search of every `.rs` file of the `lwk_*` directories for the plain spellings of
    /// the call; only this file may hold them. Clippy's `disallowed-methods` is the check that
    /// sees every form; this one catches the plain ones without a clippy run.
    #[test]
    fn no_file_calls_the_finalizer_directly() {
        let workspace = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
        let mut files = vec![];
        for entry in std::fs::read_dir(workspace).unwrap() {
            let path = entry.unwrap().path();
            let name = path.file_name().unwrap().to_string_lossy().to_string();
            if path.is_dir() && name.starts_with("lwk_") {
                rust_files(&path, &mut files);
            }
        }
        assert!(
            files.len() > 100,
            "the scan found only {} files",
            files.len()
        );
        let this = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/finalize.rs");
        let mut found = vec![];
        for file in files.iter().filter(|f| **f != this) {
            let text = std::fs::read_to_string(file).unwrap();
            for (n, line) in text.lines().enumerate() {
                if calls_the_finalizer(line) {
                    found.push(format!("{}:{}: {}", file.display(), n + 1, line.trim()));
                }
            }
        }
        assert!(
            found.is_empty(),
            "call lwk_common::finalize or finalize_each_input instead:\n{}",
            found.join("\n")
        );
    }

    use elements::bitcoin::bip32::{DerivationPath, Fingerprint};
    use elements::hashes::Hash as _;
    use elements::pset::{Input, PartiallySignedTransaction};
    use elements::{BlockHash, OutPoint, Script, Transaction, TxOut};
    use std::str::FromStr;

    /// The six shapes of an input whose previous output is given only as the whole previous
    /// transaction (one output) at an index the finalizer cannot read: past the outputs (5, and
    /// the output count), with the peg-in bit, with the issuance bit, `u32::MAX`, and 5 with a
    /// key origin on the input.
    pub(crate) fn shapes() -> Vec<(&'static str, PartiallySignedTransaction, u32)> {
        let previous = Transaction {
            version: 2,
            lock_time: elements::LockTime::ZERO,
            input: vec![elements::TxIn::default()],
            output: vec![TxOut::new_fee(1_000, elements::AssetId::default())],
        };
        let mut out = vec![];
        for (name, index, origin) in [
            ("index 5", 5u32, false),
            ("index = output count", 1, false),
            ("peg-in bit", 1 << 30, false),
            ("issuance bit", 1 << 31, false),
            ("u32::MAX", u32::MAX, false),
            ("index 5 with a key origin", 5, true),
        ] {
            let mut pset = PartiallySignedTransaction::new_v2();
            let mut first = Input::from_prevout(OutPoint::default());
            first.witness_utxo = Some(TxOut {
                script_pubkey: Script::from(vec![0x51]),
                ..TxOut::new_fee(1_000, elements::AssetId::default())
            });
            pset.add_input(first);
            let mut input = Input::from_prevout(OutPoint::new(previous.txid(), 0));
            input.previous_output_index = index;
            input.non_witness_utxo = Some(previous.clone());
            if origin {
                let key = elements::bitcoin::PublicKey::from_str(
                    "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
                )
                .unwrap();
                input.bip32_derivation.insert(
                    key,
                    (
                        Fingerprint::from([1, 2, 3, 4]),
                        DerivationPath::from_str("m/84'/1'/0'/0/0").unwrap(),
                    ),
                );
            }
            pset.add_input(input);
            out.push((name, pset, index));
        }
        out
    }

    #[test]
    fn neither_function_panics_on_a_missing_previous_output() {
        let secp = elements::secp256k1_zkp::Secp256k1::verification_only();
        for (name, pset, index) in shapes() {
            for each in [false, true] {
                let mut p = pset.clone();
                let got = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    if each {
                        super::finalize_each_input(&mut p, &secp, BlockHash::all_zeros())
                    } else {
                        super::finalize(&mut p, &secp, BlockHash::all_zeros())
                    }
                }));
                let got = got.unwrap_or_else(|_| panic!("{name}, each input {each}: panicked"));
                assert!(
                    matches!(
                        got,
                        Err(super::FinalizeError::Pset(crate::Error::PreviousOutputMissing {
                            input: 1,
                            index: i
                        })) if i == index
                    ),
                    "{name}, each input {each}: {got:?}"
                );
            }
        }
    }

    /// `test_data/previous_output_missing.txt`, read by the tests of every place that finalizes
    /// (the bindings' and the wasm package's `Pset::finalize`, LiquiDEX), holds these shapes as
    /// `name|index|base64` lines.
    #[test]
    fn the_shapes_file_is_current() {
        let mut expected = String::new();
        for (name, pset, index) in shapes() {
            expected.push_str(&format!("{name}|{index}|{pset}\n"));
        }
        // A checkout may turn the file's line endings into CRLF (Windows).
        let file = include_str!("../test_data/previous_output_missing.txt").replace("\r\n", "\n");
        assert_eq!(
            file, expected,
            "EXPECTED-FILE-START\n{expected}EXPECTED-FILE-END"
        );
    }

    #[test]
    fn the_scan_sees_each_form_of_the_call() {
        for line in [
            "psbt::finalize(&mut pset, &EC, BlockHash::all_zeros())?;",
            "use lwk_wollet::elements_miniscript::psbt::finalize;",
            "let result = pset.finalize_mut(&EC, genesis_hash);",
            "pset.finalize_mall_mut(&secp, hash)",
            "pset.finalize_inp_mut(&secp, 0, hash)",
            "let p = pset.finalize(&EC, BlockHash::all_zeros());",
            "let p = pset.finalize(&secp, genesis_hash).unwrap();",
        ] {
            assert!(super::tests::calls_the_finalizer(line), "{line}");
        }
        for line in [
            ".finalize(&secp, nums()?)",
            "let spend_info = self.inner.clone().finalize(&EC, x_only_key)?;",
            "let tx = wollet.finalize(&mut pset)?;",
            "psets[0].finalize().unwrap_err();",
            "let gait_path_bytes = mac.finalize().into_bytes();",
            "// psbt::finalize is reached through lwk_common::finalize",
        ] {
            assert!(!super::tests::calls_the_finalizer(line), "{line}");
        }
    }
}
