use crate::error::ProgramError;
use crate::runner::run_program;
use crate::scripts::{control_block, create_p2tr_address};

use std::sync::Arc;

use lwk_common::Network;
use simplicityhl::elements::secp256k1_zkp::Message;
use simplicityhl::simplicity::bitcoin::XOnlyPublicKey;
use simplicityhl::simplicity::elements::{Transaction, TxInWitness, TxOut};
use simplicityhl::simplicity::hashes::Hash as _;
use simplicityhl::simplicity::jet::elements::{ElementsEnv, ElementsUtxo};
use simplicityhl::tracker::TrackerLogLevel;
use simplicityhl::{CompiledProgram, WitnessValues};

/// Compute the sighash_all for signing a Simplicity program input.
///
/// `utxos` are the outputs `tx` spends, one per input, in input order.
///
/// This function returns the message that needs to be signed with a Schnorr signature.
/// The caller is responsible for signing the message with the appropriate key.
///
/// # Errors
///
/// Returns error if environment verification fails.
pub fn get_sighash_all(
    tx: &Transaction,
    program: &CompiledProgram,
    program_public_key: &XOnlyPublicKey,
    utxos: &[TxOut],
    input_index: usize,
    network: Network,
) -> Result<Message, ProgramError> {
    let env = get_and_verify_env(tx, program, program_public_key, utxos, network, input_index)?;

    let sighash_all = Message::from_digest(env.c_tx_env().sighash_all().to_byte_array());

    Ok(sighash_all)
}

/// Finalize transaction with a Simplicity witness for the specified input.
///
/// `utxos` are the outputs `tx` spends, one per input, in input order.
///
/// # Errors
/// Returns error if `input_index` is not an input of `tx`, or if environment verification or
/// program execution fails.
#[allow(clippy::too_many_arguments)]
pub fn finalize_transaction(
    mut tx: Transaction,
    program: &CompiledProgram,
    program_public_key: &XOnlyPublicKey,
    utxos: &[TxOut],
    input_index: usize,
    witness_values: WitnessValues,
    network: Network,
    log_level: TrackerLogLevel,
) -> Result<Transaction, ProgramError> {
    let env = get_and_verify_env(
        &tx,
        program,
        program_public_key,
        utxos,
        network,
        input_index,
    )?;

    let pruned = run_program(program, witness_values, &env, log_level)?.0;

    let (simplicity_program_bytes, simplicity_witness_bytes) = pruned.to_vec_with_witness();
    let cmr = pruned.cmr();

    let input_count = tx.input.len();
    let input = tx
        .input
        .get_mut(input_index)
        .ok_or(ProgramError::UtxoIndexOutOfBounds {
            input_index,
            utxo_count: input_count,
        })?;
    input.witness = TxInWitness {
        amount_rangeproof: None,
        inflation_keys_rangeproof: None,
        script_witness: vec![
            simplicity_witness_bytes,
            simplicity_program_bytes,
            cmr.as_ref().to_vec(),
            control_block(cmr, *program_public_key).serialize(),
        ],
        pegin_witness: vec![],
    };

    Ok(tx)
}

/// Build and verify an Elements environment for program execution.
///
/// # Errors
/// Returns error if there is not one UTXO per input of `tx`, if the input index is invalid or if
/// the script pubkey doesn't match.
pub fn get_and_verify_env(
    tx: &Transaction,
    program: &CompiledProgram,
    program_public_key: &XOnlyPublicKey,
    utxos: &[TxOut],
    network: Network,
    input_index: usize,
) -> Result<ElementsEnv<Arc<Transaction>>, ProgramError> {
    let cmr = program.commit().cmr();

    // The environment pairs inputs and UTXOs, and would drop the ones left over.
    if utxos.len() != tx.input.len() {
        return Err(ProgramError::UtxoCountMismatch {
            input_count: tx.input.len(),
            utxo_count: utxos.len(),
        });
    }

    let target_utxo = utxos
        .get(input_index)
        .ok_or(ProgramError::UtxoIndexOutOfBounds {
            input_index,
            utxo_count: utxos.len(),
        })?;
    let script_pubkey =
        create_p2tr_address(cmr, program_public_key, network.address_params()).script_pubkey();

    if target_utxo.script_pubkey != script_pubkey {
        return Err(ProgramError::ScriptPubkeyMismatch {
            expected_hash: script_pubkey.script_hash().to_string(),
            actual_hash: target_utxo.script_pubkey.script_hash().to_string(),
        });
    }

    Ok(ElementsEnv::new(
        Arc::new(tx.clone()),
        utxos
            .iter()
            .map(|utxo| ElementsUtxo {
                script_pubkey: utxo.script_pubkey.clone(),
                asset: utxo.asset,
                value: utxo.value,
            })
            .collect(),
        u32::try_from(input_index)?,
        cmr,
        control_block(cmr, *program_public_key),
        None,
        network.genesis_hash(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scripts::load_program;
    use crate::wallet_abi::schema::runtime_params::bip_0341_example_internal_key;
    use simplicityhl::elements::{confidential, LockTime, Script, TxIn};
    use simplicityhl::Arguments;

    const NETWORK: Network = Network::Liquid;

    /// A program anyone satisfies, a transaction of `inputs` inputs, and `utxos` outputs that all
    /// pay the program.
    fn setup(inputs: usize, utxos: usize) -> (CompiledProgram, Transaction, Vec<TxOut>) {
        let program = load_program("fn main() { }", Arguments::default()).unwrap();
        let script_pubkey = create_p2tr_address(
            program.commit().cmr(),
            &bip_0341_example_internal_key(),
            NETWORK.address_params(),
        )
        .script_pubkey();
        let utxo = TxOut {
            asset: confidential::Asset::Explicit(*NETWORK.policy_asset()),
            value: confidential::Value::Explicit(1_000),
            nonce: confidential::Nonce::Null,
            script_pubkey,
            witness: Default::default(),
        };
        let tx = Transaction {
            version: 2,
            lock_time: LockTime::ZERO,
            input: vec![TxIn::default(); inputs],
            output: vec![TxOut {
                script_pubkey: Script::new(),
                ..utxo.clone()
            }],
        };
        (program, tx, vec![utxo; utxos])
    }

    fn finalize(
        inputs: usize,
        utxos: usize,
        input_index: usize,
    ) -> Result<Transaction, ProgramError> {
        let (program, tx, utxos) = setup(inputs, utxos);
        finalize_transaction(
            tx,
            &program,
            &bip_0341_example_internal_key(),
            &utxos,
            input_index,
            WitnessValues::default(),
            NETWORK,
            TrackerLogLevel::None,
        )
    }

    fn sighash(inputs: usize, utxos: usize, input_index: usize) -> Result<Message, ProgramError> {
        let (program, tx, utxos) = setup(inputs, utxos);
        let key = bip_0341_example_internal_key();
        get_sighash_all(&tx, &program, &key, &utxos, input_index, NETWORK)
    }

    #[test]
    fn every_input_of_the_transaction_is_finalized() {
        for input_index in 0..2 {
            let tx = finalize(2, 2, input_index).unwrap();
            for (i, input) in tx.input.iter().enumerate() {
                let items = if i == input_index { 4 } else { 0 };
                assert_eq!(input.witness.script_witness.len(), items);
            }
            sighash(2, 2, input_index).unwrap();
        }
    }

    #[test]
    fn an_index_past_the_inputs_is_an_error() {
        // The first index past the end, and beyond.
        for (inputs, input_index) in [(0, 0), (1, 1), (2, 2), (2, 3), (1, usize::MAX)] {
            for r in [
                finalize(inputs, inputs, input_index).map(|_| ()),
                sighash(inputs, inputs, input_index).map(|_| ()),
            ] {
                match r {
                    Err(ProgramError::UtxoIndexOutOfBounds {
                        input_index: i,
                        utxo_count,
                    }) => assert_eq!((i, utxo_count), (input_index, inputs)),
                    other => panic!("{inputs} inputs, index {input_index}: {other:?}"),
                }
            }
        }
    }

    #[test]
    fn utxos_that_are_not_one_per_input_are_an_error() {
        // More UTXOs than inputs, at the first index past the inputs and at a valid one; fewer.
        for (inputs, utxos, input_index) in [(1, 2, 1), (0, 1, 0), (1, 2, 0), (2, 1, 0), (2, 1, 1)]
        {
            for r in [
                finalize(inputs, utxos, input_index).map(|_| ()),
                sighash(inputs, utxos, input_index).map(|_| ()),
            ] {
                match r {
                    Err(ProgramError::UtxoCountMismatch {
                        input_count,
                        utxo_count,
                    }) => assert_eq!((input_count, utxo_count), (inputs, utxos)),
                    other => panic!("{inputs} inputs, {utxos} UTXOs: {other:?}"),
                }
            }
        }
    }
}
