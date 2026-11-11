#![cfg_attr(not(test), deny(clippy::unwrap_used))]
#![cfg_attr(docsrs, feature(doc_cfg))]
#![warn(missing_docs)]

//! A crate containing common code used in multiple other crate in the workspace, such as:
//!
//!  * Utils to inspect a PSET: get the net effect of a PSET on a given wallet [`pset_balance()`], or get how many
//!    signatures are missing , and which signers should provide them [`pset_signatures()`].
//!  * [`Signer`] trait: contains the methods to be implemented by a signer such as signing a pset or
//!    returning an xpub
//!
//!  To avoid circular dependencies this crate must not depend on other crate of the workspace

mod address;
mod balance;
mod descriptor;
mod encrypt;
mod error;
mod fee;
mod finalize;
mod keyorigin_xpub;
mod model;
mod network;
pub mod precision;
mod pset;
mod qr;
mod segwit;
mod sighash_rule;
mod signer;
#[cfg(all(feature = "sqlite", not(target_arch = "wasm32")))]
pub mod sqlite;
mod store;

pub use crate::address::{Address, AddressParseError};
pub use crate::balance::{Balance, SignedBalance};
pub use crate::descriptor::{
    electrum_segwit_desc, multisig_desc, singlesig_desc, Bip, DescriptorBlindingKey,
    InvalidBipVariant, InvalidBlindingKeyVariant, InvalidMultisigVariant, InvalidSinglesigVariant,
    Multisig, Singlesig,
};
pub use crate::encrypt::{
    cipher_from_key_bytes, decrypt_with_nonce_prefix, encrypt_with_deterministic_nonce,
    encrypt_with_random_nonce, EncryptError,
};
pub use crate::error::Error;
pub use crate::finalize::{finalize, finalize_each_input, FinalizeError};

/// Whether every input's previous output is where computing a signature hash or finalizing reads
/// it: for an input with no `witness_utxo`, the output at the input's index of its
/// `non_witness_utxo`. Both read every input's previous output, whichever input they are for,
/// with the raw index, flag bits included (the peg-in and issuance bits), and panic when it is
/// past that transaction's outputs. [`Error::PreviousOutputMissing`] names the first such input.
pub fn check_previous_outputs(pset: &PartiallySignedTransaction) -> Result<(), Error> {
    for (input, i) in pset.inputs().iter().enumerate() {
        if i.witness_utxo.is_none() {
            if let Some(previous) = i.non_witness_utxo.as_ref() {
                let index = i.previous_output_index;
                if index as usize >= previous.output.len() {
                    return Err(Error::PreviousOutputMissing { input, index });
                }
            }
        }
    }
    Ok(())
}
pub use crate::keyorigin_xpub::{keyorigin_xpub_from_str, InvalidKeyOriginXpub};
pub use crate::model::*;
pub use crate::network::{
    bip44_coin_type, ElementsParamsBuilder, Network, SEQUENTIA_MAINNET_ADDRESS_PARAMS,
    SEQUENTIA_TESTNET_ADDRESS_PARAMS,
};
pub use crate::precision::Precision;
pub use crate::pset::{get_genesis_hash, set_genesis_hash};
pub use crate::qr::*;
pub use crate::segwit::is_provably_segwit;
pub use crate::sighash_rule::{
    allowed_sighash_from_name, sighash_refusal, sighash_type_name, SighashNameRefusal,
    SighashRefusal,
};
#[cfg(feature = "amp0")]
pub use crate::signer::amp0::{Amp0Signer, Amp0SignerData};
pub use crate::signer::Signer;
#[cfg(all(feature = "sqlite", not(target_arch = "wasm32")))]
pub use crate::sqlite::{SqliteStore, SqliteStoreError};
pub use crate::store::{
    ArcDynStoreError, BoxError, DynStore, EncryptedStore, EncryptedStoreError, FakeStore,
    FileStore, MemoryStore, Store,
};
use elements::bitcoin::bip32::{ChildNumber, DerivationPath, Fingerprint};
use elements::bitcoin::PublicKey as BitcoinPublicKey;
use elements::taproot::TapLeafHash;
use elements_miniscript::elements::secp256k1_zkp::XOnlyPublicKey;
pub use fee::*;

/// A trait for async read/write operations used by hardware wallet connections
pub trait Stream {
    /// The error type returned by read and write operations
    type Error: std::error::Error + Send + Sync + 'static;

    /// Read data from the stream into the provided buffer
    fn read(&self, buf: &mut [u8])
        -> impl std::future::Future<Output = Result<usize, Self::Error>>;
    /// Write data to the stream
    fn write(&self, data: &[u8]) -> impl std::future::Future<Output = Result<(), Self::Error>>;
}

use elements::confidential::{Asset, Value};
use elements_miniscript::confidential::bare::tweak_private_key;
use elements_miniscript::confidential::Key;
use elements_miniscript::descriptor::DescriptorSecretKey;
use elements_miniscript::descriptor::SinglePubKey;
use elements_miniscript::elements::bitcoin::secp256k1::SecretKey;
use elements_miniscript::elements::{
    opcodes::all::OP_RETURN,
    pset::PartiallySignedTransaction,
    script::Builder,
    secp256k1_zkp::{All, Generator, PedersenCommitment, Secp256k1},
    AssetId, BlindAssetProofs, BlindValueProofs, Script, TxOutSecrets,
};
use elements_miniscript::{ConfidentialDescriptor, DescriptorPublicKey, ForEachKey};
use std::collections::btree_map::BTreeMap;
use std::collections::HashMap;

/// The sockets of the Blockstream Liquid Electrum servers.
pub mod electrum_ssl {
    /// The socket of the Blockstream Liquid mainnet Electrum server.
    pub const LIQUID_SOCKET: &str = "elements-mainnet.blockstream.info:50002";
    /// The socket of the Blockstream Liquid testnet Electrum server.
    pub const LIQUID_TESTNET_SOCKET: &str = "elements-testnet.blockstream.info:50002";
}

/// Derive the script pubkey from a confidential descriptor and an index.
pub fn derive_script_pubkey(
    descriptor: &ConfidentialDescriptor<DescriptorPublicKey>,
    index: u32,
) -> Result<Script, Error> {
    Ok(descriptor
        .descriptor
        .at_derivation_index(index)?
        .script_pubkey())
}

/// Derive the blinding secret key from a confidential descriptor and a script pubkey.
pub fn derive_blinding_key(
    descriptor: &ConfidentialDescriptor<DescriptorPublicKey>,
    script_pubkey: &Script,
) -> Option<SecretKey> {
    let secp = Secp256k1::new();
    match &descriptor.key {
        Key::Slip77(k) => Some(k.blinding_private_key(script_pubkey)),
        Key::View(DescriptorSecretKey::XPrv(dxk)) => {
            let k = dxk.xkey.to_priv();
            Some(tweak_private_key(&secp, script_pubkey, &k.inner))
        }
        Key::View(DescriptorSecretKey::Single(k)) => {
            Some(tweak_private_key(&secp, script_pubkey, &k.key.inner))
        }
        _ => None,
    }
}

fn commitments(
    secp: &Secp256k1<All>,
    txout_secrets: &TxOutSecrets,
) -> (Generator, PedersenCommitment) {
    let asset_comm = Generator::new_blinded(
        secp,
        txout_secrets.asset.into_inner().to_byte_array().into(),
        txout_secrets.asset_bf.into_inner(),
    );
    let amount_comm = PedersenCommitment::new(
        secp,
        txout_secrets.value,
        txout_secrets.value_bf.into_inner(),
        asset_comm,
    );
    (asset_comm, amount_comm)
}

fn is_mine(
    script_pubkey: &Script,
    descriptor: &ConfidentialDescriptor<DescriptorPublicKey>,
    bip32_derivation: &BTreeMap<BitcoinPublicKey, (Fingerprint, DerivationPath)>,
    tap_key_origins: &BTreeMap<XOnlyPublicKey, (Vec<TapLeafHash>, (Fingerprint, DerivationPath))>,
) -> Result<bool, Error> {
    let paths: Vec<&DerivationPath> = if script_pubkey.is_v1_p2tr() {
        tap_key_origins
            .values()
            .map(|(_, (_, path))| path)
            .collect()
    } else {
        bip32_derivation.values().map(|(_, path)| path).collect()
    };
    for path in paths {
        // TODO should I check descriptor derivation path is compatible with given bip32_derivation?
        // TODO consider fingerprint if available
        if path.is_empty() {
            continue;
        }
        let wildcard_index = path[path.len() - 1];
        for d in descriptor.descriptor.clone().into_single_descriptors()? {
            // TODO improve by checking only the descriptor ending with the given path
            let mine = d
                .at_derivation_index(wildcard_index.into())?
                .script_pubkey();
            if &mine == script_pubkey {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

/// Whether `pk`, written in a PSET beside `fingerprint` and `path`, is one of the wallet's keys.
///
/// Each signer the kit exports decides by a different part of that entry: the software signer by
/// the fingerprint and the key it derives at the path, the raw-secret signer by the key alone.
/// So the key is the wallet's when any part says so: the fingerprint is one of the descriptor's
/// and the key derived at the written path is not another key ([`derived_at`]), or the
/// key is one of the descriptor's single keys, or the descriptor derives it at the path's last
/// index, or one of its single-key scripts is among `own_script` (the scripts the wallet has
/// derived), whatever fingerprint and path are written beside it.
fn is_own_key(
    descriptor: &ConfidentialDescriptor<DescriptorPublicKey>,
    pk: &BitcoinPublicKey,
    fingerprint: &Fingerprint,
    path: &DerivationPath,
    own_script: &dyn Fn(&Script) -> bool,
) -> bool {
    let mut fp_matched = false;
    let mut fp_path_checked = false;
    let mut fp_derived_match = false;
    let mut single_match = false;
    descriptor.descriptor.for_each_key(|k| {
        if k.master_fingerprint() == *fingerprint {
            fp_matched = true;
            if let Some(d) = derived_at(k, path) {
                fp_path_checked = true;
                if d == pk.inner {
                    fp_derived_match = true;
                }
            }
        }
        if let DescriptorPublicKey::Single(single) = k {
            if single.key == SinglePubKey::FullKey(*pk) {
                single_match = true;
            }
        }
        true
    });
    let mut own = single_match
        || if fp_path_checked {
            fp_derived_match
        } else {
            fp_matched
        };
    if own {
        return true;
    }
    if let Some(ChildNumber::Normal { index }) = path.into_iter().last() {
        let secp = Secp256k1::verification_only();
        if let Ok(singles) = descriptor.descriptor.clone().into_single_descriptors() {
            for d in singles {
                if let Ok(definite) = d.at_derivation_index(*index) {
                    definite.for_each_key(|k| {
                        if k.derive_public_key(&secp).ok().as_ref() == Some(pk) {
                            own = true;
                        }
                        true
                    });
                }
            }
        }
    }
    if own {
        return true;
    }
    let params = &elements::AddressParams::ELEMENTS;
    [
        elements::Address::p2wpkh(pk, None, params),
        elements::Address::p2shwpkh(pk, None, params),
        elements::Address::p2pkh(pk, None, params),
    ]
    .iter()
    .any(|a| own_script(&a.script_pubkey()))
}

/// The key the descriptor key `k` derives at the written `path`, when it can be known: the path
/// runs through `k`'s origin and the rest of it is normal steps from `k`'s extended key. A
/// fingerprint matching `k`'s beside another key than this one names nothing this wallet signs.
/// A path outside `k`'s derivation (another account of the same seed, say) cannot be checked
/// from the descriptor (`None`), and the fingerprint is counted: the software signer derives
/// that key from the master key and signs.
fn derived_at(
    k: &DescriptorPublicKey,
    path: &DerivationPath,
) -> Option<elements_miniscript::elements::bitcoin::secp256k1::PublicKey> {
    let (origin, xkey) = match k {
        DescriptorPublicKey::XPub(x) => (x.origin.as_ref(), &x.xkey),
        DescriptorPublicKey::MultiXPub(x) => (x.origin.as_ref(), &x.xkey),
        DescriptorPublicKey::Single(_) => return None,
    };
    let origin_path: Vec<ChildNumber> = origin
        .map(|(_, p)| p.into_iter().copied().collect())
        .unwrap_or_default();
    let written: Vec<ChildNumber> = path.into_iter().copied().collect();
    if written.len() < origin_path.len() || written[..origin_path.len()] != origin_path[..] {
        return None;
    }
    let rest = &written[origin_path.len()..];
    if rest.iter().any(|c| c.is_hardened()) {
        return None;
    }
    let secp = Secp256k1::verification_only();
    xkey.derive_pub(&secp, &rest.to_vec())
        .ok()
        .map(|d| d.public_key)
}

/// [`is_own_key`] for a taproot key origin: by fingerprint, unless the written path derives
/// another key ([`derived_at`]), or by the key the descriptor derives at the path's last index.
fn is_own_xonly_key(
    descriptor: &ConfidentialDescriptor<DescriptorPublicKey>,
    pk: &XOnlyPublicKey,
    fingerprint: &Fingerprint,
    path: &DerivationPath,
) -> bool {
    let mut fp_matched = false;
    let mut fp_path_checked = false;
    let mut fp_derived_match = false;
    let mut single_match = false;
    descriptor.descriptor.for_each_key(|k| {
        if k.master_fingerprint() == *fingerprint {
            fp_matched = true;
            if let Some(d) = derived_at(k, path) {
                fp_path_checked = true;
                if d.x_only_public_key().0 == *pk {
                    fp_derived_match = true;
                }
            }
        }
        if let DescriptorPublicKey::Single(single) = k {
            match single.key {
                SinglePubKey::XOnly(x) if x == *pk => single_match = true,
                SinglePubKey::FullKey(fk) if fk.inner.x_only_public_key().0 == *pk => {
                    single_match = true;
                }
                _ => {}
            }
        }
        true
    });
    let mut own = single_match
        || if fp_path_checked {
            fp_derived_match
        } else {
            fp_matched
        };
    if let (false, Some(ChildNumber::Normal { index })) = (own, path.into_iter().last()) {
        let secp = Secp256k1::verification_only();
        if let Ok(singles) = descriptor.descriptor.clone().into_single_descriptors() {
            for d in singles {
                if let Ok(definite) = d.at_derivation_index(*index) {
                    definite.for_each_key(|k| {
                        if let Ok(derived) = k.derive_public_key(&secp) {
                            if derived.inner.x_only_public_key().0 == *pk {
                                own = true;
                            }
                        }
                        true
                    });
                }
            }
        }
    }
    own
}

/// What refuses an input of the wallet's, whether or not the wallet holds its coin in its
/// records: a peg-in, and an issuance or reissuance whose amount or token amount is hidden (its
/// reading would be unknown, while a signature commits to it).
fn input_refusal(idx: usize, input: &elements::pset::Input) -> Option<Error> {
    if input.is_pegin() {
        return Some(Error::InputPeginUnsupported { idx });
    }
    if input.has_issuance() {
        let issuance = input.asset_issuance();
        if issuance.amount.is_confidential() || issuance.inflation_keys.is_confidential() {
            return Some(Error::InputBlindedIssuance { idx });
        }
    }
    None
}

/// Whether an input carries one of the wallet's keys in its `bip32_derivation` or
/// `tap_key_origins` maps (matching by descriptor fingerprint, derived key, single key, or
/// single-key script recognised by `own_script`).
pub fn carries_own_key(
    input: &elements::pset::Input,
    descriptor: &ConfidentialDescriptor<DescriptorPublicKey>,
    own_script: &dyn Fn(&Script) -> bool,
) -> bool {
    input
        .bip32_derivation
        .iter()
        .any(|(pk, (fp, path))| is_own_key(descriptor, pk, fp, path, own_script))
        || input
            .tap_key_origins
            .iter()
            .any(|(pk, (_, (fp, path)))| is_own_xonly_key(descriptor, pk, fp, path))
}

/// Return the net balance of a PSET from the perspective of the given `descriptor`.
/// It returns also the fee and the recipients (external receivers) of the PSET.
///
/// An input that carries one of the wallet's keys in its key origins (by its fingerprint, or by
/// the key itself, whatever fingerprint is written beside it) is the wallet's: it is read when
/// its script is the wallet's, and refused ([`Error::InputOwnKeyNotOwnScript`]) when it is not,
/// since a signer of the wallet signs it whatever script it is presented under. So an input this
/// reading shows as nobody's carries no key of the wallet, and no signer of the wallet signs it.
pub fn pset_balance(
    pset: &PartiallySignedTransaction,
    descriptor: &ConfidentialDescriptor<DescriptorPublicKey>,
    params: &'static elements::AddressParams,
) -> Result<PsetBalance, Error> {
    pset_balance_with_scripts(pset, descriptor, params, &|_| false)
}

/// [`pset_balance`] for a wallet that knows the scripts it has derived (`own_script`): an input
/// or output on one of them is the wallet's, and a key whose single-key script is one of them is
/// the wallet's key.
pub fn pset_balance_with_scripts(
    pset: &PartiallySignedTransaction,
    descriptor: &ConfidentialDescriptor<DescriptorPublicKey>,
    params: &'static elements::AddressParams,
    own_script: &dyn Fn(&Script) -> bool,
) -> Result<PsetBalance, Error> {
    pset_balance_with(
        pset,
        descriptor,
        params,
        own_script,
        &|_| None,
        false,
        false,
    )
}

/// [`pset_balance`] for a wallet that knows more than its descriptor's derivations.
///
/// - `held_script`: a script the wallet holds besides those the descriptor derives at the
///   PSET's key origins (on Sequentia, its scanned scripts and its staking key's); an input or
///   output on one is the wallet's, whatever key origins the PSET carries or omits, and a key
///   whose single-key script is one of them is the wallet's key.
/// - `held_coin`: the wallet's own record of a coin it holds (the stored output and its
///   secrets), by outpoint. It is consulted first, for every input, whatever script the PSET
///   presents: an input spending a coin the wallet holds is the wallet's, counted at the recorded
///   asset and amount, and a PSET that presents that coin differently from the stored output
///   (its script, asset, amount or nonce) is refused ([`Error::InputNotAsRecorded`]). Every
///   other refusal an input of the wallet's meets ([`input_refusal`]) holds for it as well.
/// - `explicit_ok`: an explicit (unblinded) input or output of the wallet's is counted at its
///   explicit asset and amount, as on Sequentia, where explicit is the default; otherwise it is
///   an error, as on Liquid.
/// - `records_only`: an input of the wallet's whose coin `held_coin` does not know is refused
///   ([`Error::InputNotInRecords`]) instead of being read at what the PSET states. A signature
///   over a segwit v0 input commits to the coin's amount but not to its asset, so the PSET's word
///   for a coin the wallet has not scanned yet is not evidence of what it spends. So is any input
///   the records do not hold that carries one of the wallet's keys in its key origins
///   ([`is_own_key`]), whatever script it is presented under: a signer signs by origin.
#[allow(clippy::too_many_arguments)]
pub fn pset_balance_with(
    pset: &PartiallySignedTransaction,
    descriptor: &ConfidentialDescriptor<DescriptorPublicKey>,
    params: &'static elements::AddressParams,
    held_script: &dyn Fn(&Script) -> bool,
    held_coin: &dyn Fn(&elements::OutPoint) -> Option<(elements::TxOut, elements::TxOutSecrets)>,
    explicit_ok: bool,
    records_only: bool,
) -> Result<PsetBalance, Error> {
    let secp = Secp256k1::new();
    let mut balances: BTreeMap<AssetId, i64> = BTreeMap::new();
    let mut fees: HashMap<AssetId, u64> = HashMap::new();
    for (idx, input) in pset.inputs().iter().enumerate() {
        match input.witness_utxo.as_ref() {
            None => {
                let previous_outpoint = input.previous_outpoint();
                return Err(Error::MissingPreviousOutput {
                    idx,
                    previous_outpoint,
                });
            }
            Some(txout) => {
                // The wallet's records first: a coin it holds is its own, whatever the PSET
                // says about it, and must be presented exactly as stored.
                let outpoint = input.previous_outpoint();
                if let Some((stored, secrets)) = held_coin(&outpoint) {
                    if stored.script_pubkey != txout.script_pubkey
                        || stored.asset != txout.asset
                        || stored.value != txout.value
                        || stored.nonce != txout.nonce
                    {
                        return Err(Error::InputNotAsRecorded { idx, outpoint });
                    }
                    if let Some(refusal) = input_refusal(idx, input) {
                        return Err(refusal);
                    }
                    *balances.entry(secrets.asset).or_default() -= secrets.value as i64;
                    continue;
                }
                // Not in the records, but carrying one of the wallet's keys: a signer of the
                // wallet would sign it whatever script it is presented under, so it is never
                // read as someone else's.
                let own_key = carries_own_key(input, descriptor, held_script);
                if records_only && own_key {
                    return Err(Error::InputNotInRecords { idx, outpoint });
                }
                if !held_script(&txout.script_pubkey)
                    && !is_mine(
                        &txout.script_pubkey,
                        descriptor,
                        &input.bip32_derivation,
                        &input.tap_key_origins,
                    )
                    .unwrap_or(false)
                {
                    if own_key {
                        return Err(Error::InputOwnKeyNotOwnScript { idx });
                    }
                    // Ignore outputs we don't own
                    continue;
                }

                if let Some(refusal) = input_refusal(idx, input) {
                    return Err(refusal);
                }

                if records_only {
                    return Err(Error::InputNotInRecords {
                        idx,
                        outpoint: input.previous_outpoint(),
                    });
                }

                // We expect the input to be blinded
                let (asset_comm, amount_comm) = match (txout.asset, txout.value) {
                    (Asset::Confidential(g), Value::Confidential(c)) => (g, c),
                    (Asset::Explicit(asset), Value::Explicit(value)) if explicit_ok => {
                        *balances.entry(asset).or_default() -= value as i64;
                        continue;
                    }
                    _ => return Err(Error::InputNotBlinded { idx }),
                };

                let (asset, value) = match (
                    input.blind_asset_proof.as_ref(),
                    input.blind_value_proof.as_ref(),
                    input.asset,
                    input.amount,
                ) {
                    (Some(bap), Some(bvp), Some(asset), Some(value)) => {
                        if !bap.blind_asset_proof_verify(&secp, asset, asset_comm) {
                            return Err(Error::InvalidAssetBlindProof { idx });
                        }
                        if !bvp.blind_value_proof_verify(&secp, value, asset_comm, amount_comm) {
                            return Err(Error::InvalidValueBlindProof { idx });
                        }
                        (asset, value)
                    }
                    _ => {
                        // To handle PSETs created before we started adding input blind proofs,
                        // we also try to unblind the input with the descriptor blinding key
                        let private_blinding_key =
                            derive_blinding_key(descriptor, &txout.script_pubkey)
                                .ok_or(Error::MissingPrivateBlindingKey)?;
                        // However the rangeproof is stored in another field
                        // since the output witness, which includes the rangeproof,
                        // is not serialized.
                        let mut txout_with_rangeproof = txout.clone();
                        txout_with_rangeproof
                            .witness
                            .rangeproof
                            .clone_from(&input.in_utxo_rangeproof);
                        let txout_secrets = txout_with_rangeproof
                            .unblind(&secp, private_blinding_key)
                            .map_err(|_| Error::InputMineNotUnblindable { idx })?;
                        if (asset_comm, amount_comm) != commitments(&secp, &txout_secrets) {
                            return Err(Error::InputCommitmentsMismatch { idx });
                        }
                        (txout_secrets.asset, txout_secrets.value)
                    }
                };

                *balances.entry(asset).or_default() -= value as i64;
            }
        }
    }

    let mut recipients = vec![];
    for (idx, output) in pset.outputs().iter().enumerate() {
        if output.script_pubkey.is_empty() {
            // Candidate fee output
            if output.asset.is_none()
                || output.asset_comm.is_some()
                || output.amount.is_none()
                || output.amount_comm.is_some()
            {
                return Err(Error::BlindedFee);
            }
            let asset = output.asset.expect("previous if prevent this to be none");
            let entry = fees.entry(asset).or_insert(0);
            *entry += output.amount.expect("previous if prevent this to be none");
            continue;
        }

        if is_blinding_carrier_output(output) {
            // It holds 0 and pays no one.
            continue;
        }

        if !held_script(&output.script_pubkey)
            && !is_mine(
                &output.script_pubkey,
                descriptor,
                &output.bip32_derivation,
                &output.tap_key_origins,
            )
            .unwrap_or(false)
        {
            // external recipients
            let blinding_pubkey = output.blinding_key.as_ref().map(|k| k.inner);
            let address =
                elements::Address::from_script(&output.script_pubkey, blinding_pubkey, params);
            let recipient = Recipient {
                address,
                vout: idx as u32,
                asset: output.asset,
                value: output.amount,
            };

            recipients.push(recipient);

            continue;
        }

        if explicit_ok && output.asset_comm.is_none() && output.amount_comm.is_none() {
            if let (Some(asset), Some(amount)) = (output.asset, output.amount) {
                *balances.entry(asset).or_default() += amount as i64;
                continue;
            }
        }

        // Expect all outputs to be blinded and with blind proofs
        match (
            output.asset,
            output.asset_comm,
            output.blind_asset_proof.as_ref(),
            output.amount,
            output.amount_comm,
            output.blind_value_proof.as_ref(),
        ) {
            (None, _, _, None, _, _) => return Err(Error::OutputAssetValueNone { idx }),
            (None, _, _, Some(_), _, _) => return Err(Error::OutputValueNone { idx }),
            (Some(_), _, _, None, _, _) => return Err(Error::OutputAssetNone { idx }),
            (
                Some(asset),
                Some(asset_comm),
                Some(blind_asset_proof),
                Some(amount),
                Some(amount_comm),
                Some(blind_value_proof),
            ) => {
                if !blind_asset_proof.blind_asset_proof_verify(&secp, asset, asset_comm) {
                    return Err(Error::InvalidAssetBlindProof { idx });
                }
                if !blind_value_proof.blind_value_proof_verify(
                    &secp,
                    amount,
                    asset_comm,
                    amount_comm,
                ) {
                    return Err(Error::InvalidValueBlindProof { idx });
                }

                // Check that we can later unblind the output
                let private_blinding_key = derive_blinding_key(descriptor, &output.script_pubkey)
                    .ok_or(Error::MissingPrivateBlindingKey)?;
                let txout_secrets = output
                    .to_txout()
                    .unblind(&secp, private_blinding_key)
                    .map_err(|_| Error::OutputMineNotUnblindable { idx })?;
                if (asset_comm, amount_comm) != commitments(&secp, &txout_secrets) {
                    return Err(Error::OutputCommitmentsMismatch { idx });
                }

                *balances.entry(asset).or_default() += amount as i64;
            }
            _ => return Err(Error::OutputNotBlinded { idx }),
        }
    }

    // Remove assets with 0 balance which are not changing the net balance.
    // For example it happens with reissuance tokens.
    balances.retain(|_, v| *v != 0);

    Ok(PsetBalance {
        fees,
        balances: balances.into(),
        recipients,
    })
}

/// Return the signatures of a PSET, for each input return a [`PsetSignatures`] which includes a
/// list of signatures that are available and a list of signatures that are missing.
pub fn pset_signatures(pset: &PartiallySignedTransaction) -> Vec<PsetSignatures> {
    pset.inputs()
        .iter()
        .map(|input| {
            let mut has_signature = vec![];
            let mut missing_signature = vec![];
            for (pk, ks) in input.bip32_derivation.clone() {
                if input.partial_sigs.contains_key(&pk) {
                    has_signature.push((pk, ks));
                } else {
                    missing_signature.push((pk, ks));
                }
            }
            PsetSignatures {
                has_signature,
                missing_signature,
            }
        })
        .collect()
}

/// Return the issuances of a PSET, for each input return an Issuance but the struct must be checked with [`Issuance::is_issuance`] if it's a real issuance or reissuance.
pub fn pset_issuances(pset: &PartiallySignedTransaction) -> Vec<Issuance> {
    pset.inputs().iter().map(Issuance::new).collect()
}

/// Create the same burn script that Elements Core wallet creates
pub fn burn_script() -> Script {
    Builder::new().push_opcode(OP_RETURN).into_script()
}

/// Whether `txout` only carries its transaction's blinding: a bare `OP_RETURN` (script `6a`) with
/// no nonce, whose committed value carries a range proof that proves it is exactly 0. A
/// transaction that spends a confidential coin needs such an output when none of its other
/// outputs is blinded. It holds nothing, so it is neither a burn nor a payment. Anything else
/// with that script, a committed value of anything but 0, an explicit or null value, a nonce,
/// is not one.
pub fn is_blinding_carrier(txout: &elements::TxOut) -> bool {
    use elements::confidential::{Asset, Value};
    if txout.script_pubkey != burn_script() || !txout.nonce.is_null() {
        return false;
    }
    let Value::Confidential(commitment) = txout.value else {
        return false;
    };
    let generator = match txout.asset {
        Asset::Confidential(generator) => generator,
        Asset::Explicit(asset) => elements::secp256k1_zkp::Generator::new_unblinded(
            elements::secp256k1_zkp::SECP256K1,
            asset.into_tag(),
        ),
        Asset::Null => return false,
    };
    txout.witness.rangeproof.as_deref().is_some_and(|proof| {
        proves_exactly_zero(proof, commitment, &txout.script_pubkey, generator)
    })
}

/// [`is_blinding_carrier`] for an output of a PSET, read from the fields a PSET carries.
pub fn is_blinding_carrier_output(output: &elements::pset::Output) -> bool {
    if output.script_pubkey != burn_script()
        || output.blinding_key.is_some()
        || output.ecdh_pubkey.is_some()
    {
        return false;
    }
    let Some(commitment) = output.amount_comm else {
        return false;
    };
    let generator = match (output.asset_comm, output.asset) {
        (Some(generator), _) => generator,
        (None, Some(asset)) => elements::secp256k1_zkp::Generator::new_unblinded(
            elements::secp256k1_zkp::SECP256K1,
            asset.into_tag(),
        ),
        (None, None) => return false,
    };
    output.value_rangeproof.as_deref().is_some_and(|proof| {
        proves_exactly_zero(proof, commitment, &output.script_pubkey, generator)
    })
}

/// Whether `proof` is a valid range proof of `commitment`, bound to `script`, whose range is
/// exactly 0 to 0.
///
/// The proof's first byte is its header: `0` marks a proof of one exact value with no minimum,
/// that is of exactly 0 (secp256k1-zkp `rangeproof_impl.h`: a range of more than one value sets
/// bit 64, a minimum sets bit 32). Any other proof is refused before it is verified, so that the
/// library never computes the end of a range that reaches the largest value.
fn proves_exactly_zero(
    proof: &elements::secp256k1_zkp::RangeProof,
    commitment: elements::secp256k1_zkp::PedersenCommitment,
    script: &Script,
    generator: elements::secp256k1_zkp::Generator,
) -> bool {
    if proof.serialize().first() != Some(&0) {
        return false;
    }
    proof
        .verify(
            elements::secp256k1_zkp::SECP256K1,
            commitment,
            script.as_bytes(),
            generator,
        )
        .is_ok_and(|range| range.start == 0 && range.end == 1)
}

/// Create a debug string of a PSET, but remove new lines on number arrays.
pub fn pset_debug(pset: &PartiallySignedTransaction) -> String {
    let debug_str = format!("{pset:#?}");
    let mut result = String::new();

    // Remove new line for lines that contain only a number ending with a comma so that the output is more readable
    for line in debug_str.lines() {
        let trimmed = line.trim();

        if trimmed.ends_with(',') {
            if let Some(num_part) = trimmed.strip_suffix(",") {
                if num_part.parse::<u64>().is_ok() {
                    result.push_str(trimmed);
                    continue;
                }
            }
        }

        // For other lines, append with newline
        result.push_str(line);
        result.push('\n');
    }

    result
}

#[cfg(test)]
mod test {
    use elements::{pset::PartiallySignedTransaction, AssetId};
    use elements_miniscript::{ConfidentialDescriptor, DescriptorPublicKey};

    use crate::pset_balance;

    fn normalize_newlines(s: &str) -> String {
        s.replace("\r\n", "\n")
    }

    fn setup_pset_details() -> (AssetId, ConfidentialDescriptor<DescriptorPublicKey>) {
        let asset_id_str = "38fca2d939696061a8f76d4e6b5eecd54e3b4221c846f24a6b279e79952850a5";
        let asset_id: AssetId = asset_id_str.parse().unwrap();
        let desc_str = include_str!("../test_data/pset_details/descriptor");
        let desc: ConfidentialDescriptor<DescriptorPublicKey> = desc_str.parse().unwrap();
        (asset_id, desc)
    }

    #[test]
    fn test_pset_details_redeposit_balance() {
        let (asset_id, desc) = setup_pset_details();
        let pset_str = include_str!("../test_data/pset_details/pset.base64");
        let pset: PartiallySignedTransaction = pset_str.parse().unwrap();
        let balance = pset_balance(&pset, &desc, &elements::AddressParams::LIQUID_TESTNET).unwrap();
        assert!(
            !balance.balances.contains_key(&asset_id),
            "redeposit (balance = 0) should disappear from the list"
        );

        // Same for newly created psets with blind proofs
        let pset_str =
            include_str!("../test_data/pset_details/pset_with_input_blind_proofs.base64");
        let pset: PartiallySignedTransaction = pset_str.parse().unwrap();
        let balance = pset_balance(&pset, &desc, &elements::AddressParams::LIQUID_TESTNET).unwrap();
        assert!(
            !balance.balances.contains_key(&asset_id),
            "redeposit (balance = 0) should disappear from the list"
        );
    }

    #[test]
    fn test_pset_details_negative_balance() {
        let (asset_id, desc) = setup_pset_details();
        let pset_str = include_str!("../test_data/pset_details/pset2.base64");
        let pset: PartiallySignedTransaction = pset_str.parse().unwrap();
        let balance = pset_balance(&pset, &desc, &elements::AddressParams::LIQUID_TESTNET).unwrap();
        let v = balance.balances.get(&asset_id).unwrap();
        assert_eq!(*v, -1);

        // Same for newly created psets with blind proofs
        let pset_str =
            include_str!("../test_data/pset_details/pset2_with_input_blind_proofs.base64");
        let pset: PartiallySignedTransaction = pset_str.parse().unwrap();
        let balance = pset_balance(&pset, &desc, &elements::AddressParams::LIQUID_TESTNET).unwrap();
        let v = balance.balances.get(&asset_id).unwrap();
        assert_eq!(*v, -1);
    }

    #[test]
    fn test_pset_outputs() {
        let pset_str = include_str!("../test_data/pset_outputs/pset.base64");
        let pset: PartiallySignedTransaction = pset_str.parse().unwrap();
        let desc_str = include_str!("../test_data/pset_outputs/descriptor");
        let desc = desc_str.parse().unwrap();
        let expected_dest = "tlq1qqwx9sng3htz6u2yeqrgf2w525att79vnvwtcqsar7xyqj8hf7s32usgvct9q9f4u3nmnnkwhkfayswc853egs7cvnfs3t7zty";
        let expected_asset_id = "144c654344aa716d6f3abcc1ca90e5641e4e2a7f633bc09fe3baf64585819a49";
        let expected_value = 120;
        let balance = pset_balance(&pset, &desc, &elements::AddressParams::LIQUID_TESTNET).unwrap();
        assert_eq!(balance.recipients.len(), 1);
        let recipient = balance.recipients.first().unwrap();
        let dest = recipient.address.as_ref().unwrap();
        assert_eq!(dest.to_string(), expected_dest);
        assert_eq!(recipient.asset.unwrap().to_string(), expected_asset_id);
        assert_eq!(recipient.value.unwrap(), expected_value);
        assert_eq!(recipient.vout, 0);

        let balance = pset_balance(&pset, &desc, &elements::AddressParams::LIQUID).unwrap();
        assert_eq!(balance.recipients.len(), 1);
        let recipient = balance.recipients.first().unwrap();
        let dest = recipient.address.as_ref().unwrap();
        assert_ne!(dest.to_string(), expected_dest);
        assert_eq!(dest.to_string(), "lq1qqwx9sng3htz6u2yeqrgf2w525att79vnvwtcqsar7xyqj8hf7s32usgvct9q9f4u3nmnnkwhkfayswc853egsw4pnw8lktr6d");
        assert_eq!(recipient.asset.unwrap().to_string(), expected_asset_id);
        assert_eq!(recipient.value.unwrap(), expected_value);
        assert_eq!(recipient.vout, 0);
    }

    #[test]
    fn test_pset_debug() {
        let pset_str = include_str!("../test_data/pset_outputs/pset.base64");
        let pset: PartiallySignedTransaction = pset_str.parse().unwrap();
        let debug = crate::pset_debug(&pset);
        let expected = include_str!("../test_data/pset_debug.txt");
        assert_eq!(normalize_newlines(&debug), normalize_newlines(expected));
    }

    #[test]
    fn blinding_carrier_is_neither_burn_nor_payment() {
        use elements::confidential::{Asset, Nonce, Value};
        use elements::secp256k1_zkp::{
            Generator, PedersenCommitment, RangeProof, Secp256k1, SecretKey, Tag, Tweak,
        };
        let secp = Secp256k1::new();
        let asset = AssetId::default();
        let abf = Tweak::from_slice(&[7u8; 32]).unwrap();
        let vbf = Tweak::from_slice(&[9u8; 32]).unwrap();
        let generator = Generator::new_blinded(&secp, Tag::from(asset.into_inner().0), abf);
        let script = crate::burn_script();
        let sk = SecretKey::from_slice(&[3u8; 32]).unwrap();
        // A committed value and its range proof: exact (exp -1) or hiding (exp 0, 52 bits).
        let proved = |value: u64, exact: bool| {
            let comm = PedersenCommitment::new(&secp, value, vbf, generator);
            let (min, exp, bits) = if exact { (value, -1, 0) } else { (1, 0, 52) };
            let proof = RangeProof::new(
                &secp,
                min,
                comm,
                value,
                vbf,
                &[],
                script.as_bytes(),
                sk,
                exp,
                bits,
                generator,
            )
            .unwrap();
            (comm, proof)
        };
        let txout =
            |value: Value, nonce: Nonce, script: elements::Script, proof: Option<RangeProof>| {
                let mut out = elements::TxOut {
                    asset: Asset::Confidential(generator),
                    value,
                    nonce,
                    script_pubkey: script,
                    witness: Default::default(),
                };
                out.witness.rangeproof = proof.map(Box::new);
                out
            };
        let (zero, zero_proof) = proved(0, true);
        let carrier = txout(
            Value::Confidential(zero),
            Nonce::Null,
            script.clone(),
            Some(zero_proof.clone()),
        );
        assert!(crate::is_blinding_carrier(&carrier));
        // A committed 5 with no nonce, proved exactly or hidden: not the carrier.
        let (five, five_exact) = proved(5, true);
        let (_, five_hidden) = proved(5, false);
        for proof in [five_exact, five_hidden] {
            let out = txout(
                Value::Confidential(five),
                Nonce::Null,
                script.clone(),
                Some(proof),
            );
            assert!(!crate::is_blinding_carrier(&out));
        }
        // A commitment to 0 without its proof, or with another commitment's proof.
        let out = txout(Value::Confidential(zero), Nonce::Null, script.clone(), None);
        assert!(!crate::is_blinding_carrier(&out));
        let out = txout(
            Value::Confidential(five),
            Nonce::Null,
            script.clone(),
            Some(zero_proof.clone()),
        );
        assert!(!crate::is_blinding_carrier(&out));
        // A null value, an explicit value (a burn), data after 6a, a nonce.
        let out = txout(Value::Null, Nonce::Null, script.clone(), None);
        assert!(!crate::is_blinding_carrier(&out));
        let out = txout(Value::Explicit(1000), Nonce::Null, script.clone(), None);
        assert!(!crate::is_blinding_carrier(&out));
        let data = elements::Script::from(vec![0x6a, 0x01, 0x00]);
        let out = txout(
            Value::Confidential(zero),
            Nonce::Null,
            data,
            Some(zero_proof.clone()),
        );
        assert!(!crate::is_blinding_carrier(&out));
        let pk = elements::secp256k1_zkp::PublicKey::from_secret_key(&secp, &sk);
        let out = txout(
            Value::Confidential(zero),
            Nonce::from(pk),
            script.clone(),
            Some(zero_proof.clone()),
        );
        assert!(!crate::is_blinding_carrier(&out));

        // With an explicit asset, the commitment is to the unblinded generator.
        let plain = Generator::new_unblinded(&secp, Tag::from(asset.into_inner().0));
        let comm = PedersenCommitment::new(&secp, 0, vbf, plain);
        let proof = RangeProof::new(
            &secp,
            0,
            comm,
            0,
            vbf,
            &[],
            script.as_bytes(),
            sk,
            -1,
            0,
            plain,
        )
        .unwrap();
        let mut out = txout(
            Value::Confidential(comm),
            Nonce::Null,
            script.clone(),
            Some(proof),
        );
        out.asset = Asset::Explicit(asset);
        assert!(crate::is_blinding_carrier(&out));

        // The PSET form reads the same from the PSET's fields.
        let pset_out =
            |comm: Option<PedersenCommitment>, proof: Option<RangeProof>| elements::pset::Output {
                script_pubkey: script.clone(),
                amount_comm: comm,
                asset_comm: Some(generator),
                value_rangeproof: proof.map(Box::new),
                ..Default::default()
            };
        assert!(crate::is_blinding_carrier_output(&pset_out(
            Some(zero),
            Some(zero_proof.clone())
        )));
        assert!(!crate::is_blinding_carrier_output(&pset_out(
            Some(five),
            Some(proved(5, true).1)
        )));
        assert!(!crate::is_blinding_carrier_output(&pset_out(
            Some(zero),
            None
        )));
        assert!(!crate::is_blinding_carrier_output(&pset_out(None, None)));
        let mut with_key = pset_out(Some(zero), Some(zero_proof.clone()));
        with_key.blinding_key = Some(elements::bitcoin::PublicKey::new(pk));
        assert!(!crate::is_blinding_carrier_output(&with_key));
        let mut with_ecdh = pset_out(Some(zero), Some(zero_proof));
        with_ecdh.ecdh_pubkey = Some(elements::bitcoin::PublicKey::new(pk));
        assert!(!crate::is_blinding_carrier_output(&with_ecdh));
    }

    #[test]
    fn test_pset_balance_explicit_confidential_and_mixed() {
        use elements::confidential::{Asset, Nonce, Value};
        use elements::pset::{Input, Output};

        let (asset_id, desc) = setup_pset_details();
        let conf_pset: PartiallySignedTransaction =
            include_str!("../test_data/pset_details/pset2_with_input_blind_proofs.base64")
                .parse()
                .unwrap();
        let params = &elements::AddressParams::LIQUID_TESTNET;
        let balance_explicit = |p: &PartiallySignedTransaction| {
            crate::pset_balance_with(p, &desc, params, &|_| false, &|_| None, true, false)
        };

        // 1. Confidential-only PSET matches pset_balance when explicit_ok = true.
        let conf_strict = pset_balance(&conf_pset, &desc, params).unwrap();
        let conf_allowed = balance_explicit(&conf_pset).unwrap();
        assert_eq!(conf_allowed.balances.get(&asset_id), Some(&-1));
        assert_eq!(conf_allowed.balances, conf_strict.balances);
        assert_eq!(conf_allowed.fees, conf_strict.fees);
        let recip_summary = |b: &crate::PsetBalance| -> Vec<_> {
            b.recipients
                .iter()
                .map(|r| {
                    (
                        r.vout,
                        r.asset,
                        r.value,
                        r.address.as_ref().map(|a| a.to_string()),
                    )
                })
                .collect()
        };
        assert_eq!(recip_summary(&conf_allowed), recip_summary(&conf_strict));

        // Reuse the wallet's own scriptPubKey and key derivation from the fixture.
        let wallet_in = &conf_pset.inputs()[0];
        let wallet_utxo = wallet_in.witness_utxo.as_ref().unwrap();
        let wallet_spk = wallet_utxo.script_pubkey.clone();
        let wallet_deriv = wallet_in.bip32_derivation.clone();
        let external_spk = elements::Script::from(vec![
            0x00, 0x14, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11,
            0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11,
        ]);

        let make_wallet_input = |asset: Asset, value: Value| {
            let mut input =
                Input::from_prevout(elements::OutPoint::new(wallet_in.previous_txid, 1));
            input.witness_utxo = Some(elements::TxOut {
                asset,
                value,
                nonce: Nonce::Null,
                script_pubkey: wallet_spk.clone(),
                witness: Default::default(),
            });
            input.bip32_derivation = wallet_deriv.clone();
            input
        };
        let make_wallet_output = |amount: u64| {
            let mut out = Output::new_explicit(wallet_spk.clone(), amount, asset_id, None);
            out.bip32_derivation = wallet_deriv.clone();
            out
        };

        // 2. Explicit-only PSET: counted with explicit_ok = true, refused with explicit_ok = false.
        let mut explicit_pset = PartiallySignedTransaction::new_v2();
        explicit_pset.add_input(make_wallet_input(
            Asset::Explicit(asset_id),
            Value::Explicit(1_000),
        ));
        explicit_pset.add_output(make_wallet_output(700));
        explicit_pset.add_output(Output::new_explicit(
            external_spk.clone(),
            250,
            asset_id,
            None,
        ));
        explicit_pset.add_output(Output::new_explicit(
            elements::Script::new(),
            50,
            asset_id,
            None,
        ));

        let bal = balance_explicit(&explicit_pset).unwrap();
        assert_eq!(bal.balances.get(&asset_id), Some(&-300));
        assert_eq!(bal.fees.get(&asset_id), Some(&50));
        assert_eq!(bal.recipients.len(), 1);
        assert_eq!(bal.recipients[0].asset, Some(asset_id));
        assert_eq!(bal.recipients[0].value, Some(250));

        assert!(matches!(
            pset_balance(&explicit_pset, &desc, params),
            Err(crate::Error::InputNotBlinded { idx: 0 })
        ));

        // 3. Mixed PSET spending both a confidential coin (-1 net) and an explicit coin (-400 net).
        let mut mixed_pset = conf_pset.clone();
        let mixed_explicit_idx = mixed_pset.inputs().len();
        mixed_pset.add_input(make_wallet_input(
            Asset::Explicit(asset_id),
            Value::Explicit(1_000),
        ));
        mixed_pset.add_output(make_wallet_output(600));
        mixed_pset.add_output(Output::new_explicit(external_spk, 400, asset_id, None));

        let mixed_bal = balance_explicit(&mixed_pset).unwrap();
        assert_eq!(mixed_bal.balances.get(&asset_id), Some(&-401));
        assert_eq!(mixed_bal.fees, conf_strict.fees);
        assert!(mixed_bal
            .recipients
            .iter()
            .any(|r| r.asset == Some(asset_id) && r.value == Some(400)));
        assert!(matches!(
            pset_balance(&mixed_pset, &desc, params),
            Err(crate::Error::InputNotBlinded { idx }) if idx == mixed_explicit_idx
        ));

        // 3b. Strict mode (explicit_ok = false) also rejects an explicit wallet output
        // even when all inputs are confidential.
        let mut conf_in_explicit_out = conf_pset.clone();
        let explicit_out_idx = conf_in_explicit_out.outputs().len();
        conf_in_explicit_out.add_output(make_wallet_output(500));
        assert!(matches!(
            pset_balance(&conf_in_explicit_out, &desc, params),
            Err(crate::Error::OutputNotBlinded { idx }) if idx == explicit_out_idx
        ));

        // 4. Half-explicit previous outputs stay refused even when explicit_ok = true.
        let mut explicit_asset_conf_val = PartiallySignedTransaction::new_v2();
        explicit_asset_conf_val.add_input(make_wallet_input(
            Asset::Explicit(asset_id),
            wallet_utxo.value,
        ));
        assert!(matches!(
            balance_explicit(&explicit_asset_conf_val),
            Err(crate::Error::InputNotBlinded { idx: 0 })
        ));

        let mut conf_asset_explicit_val = PartiallySignedTransaction::new_v2();
        conf_asset_explicit_val
            .add_input(make_wallet_input(wallet_utxo.asset, Value::Explicit(1_000)));
        assert!(matches!(
            balance_explicit(&conf_asset_explicit_val),
            Err(crate::Error::InputNotBlinded { idx: 0 })
        ));

        // 5. Half-explicit wallet outputs stay refused even when explicit_ok = true.
        let (Asset::Confidential(conf_gen), Value::Confidential(conf_comm)) =
            (wallet_utxo.asset, wallet_utxo.value)
        else {
            panic!("fixture input must be confidential");
        };
        let mut half_out_asset = PartiallySignedTransaction::new_v2();
        half_out_asset.add_input(make_wallet_input(
            Asset::Explicit(asset_id),
            Value::Explicit(1_000),
        ));
        let mut bad_out = make_wallet_output(1_000);
        bad_out.asset_comm = Some(conf_gen);
        half_out_asset.add_output(bad_out);
        assert!(matches!(
            balance_explicit(&half_out_asset),
            Err(crate::Error::OutputNotBlinded { idx: 0 })
        ));

        let mut half_out_val = PartiallySignedTransaction::new_v2();
        half_out_val.add_input(make_wallet_input(
            Asset::Explicit(asset_id),
            Value::Explicit(1_000),
        ));
        let mut bad_out_val = make_wallet_output(1_000);
        bad_out_val.amount_comm = Some(conf_comm);
        half_out_val.add_output(bad_out_val);
        assert!(matches!(
            balance_explicit(&half_out_val),
            Err(crate::Error::OutputNotBlinded { idx: 0 })
        ));
    }

    #[test]
    fn test_two_accounts_same_seed_stranger_key_not_own() {
        use elements::bitcoin::bip32::{DerivationPath, Xpriv, Xpub};
        use elements::bitcoin::secp256k1::{PublicKey, Secp256k1, SecretKey};
        use elements::bitcoin::NetworkKind;
        use elements::confidential::{Asset, Nonce, Value};
        use elements::pset::{Input, Output};
        use std::str::FromStr;

        let secp = Secp256k1::new();
        let master = Xpriv::new_master(NetworkKind::Test, &[0x42; 32]).unwrap();
        let fp = master.fingerprint(&secp);
        let acct0_path = DerivationPath::from_str("m/84'/1'/0'").unwrap();
        let acct1_path = DerivationPath::from_str("m/84'/1'/1'").unwrap();
        let acct0_xpub = Xpub::from_priv(&secp, &master.derive_priv(&secp, &acct0_path).unwrap());
        let acct1_xpub = Xpub::from_priv(&secp, &master.derive_priv(&secp, &acct1_path).unwrap());

        let desc_str = format!(
            "ct(slip77(0000000000000000000000000000000000000000000000000000000000000001),elwsh(multi(2,[{fp}/84'/1'/0']{acct0_xpub}/<0;1>/*,[{fp}/84'/1'/1']{acct1_xpub}/<0;1>/*)))"
        );
        let desc: ConfidentialDescriptor<DescriptorPublicKey> = desc_str.parse().unwrap();

        let stranger_sk = SecretKey::from_slice(&[0x77; 32]).unwrap();
        let stranger_pk =
            elements::bitcoin::PublicKey::new(PublicKey::from_secret_key(&secp, &stranger_sk));
        let acct1_leaf_path = DerivationPath::from_str("m/84'/1'/1'/0/0").unwrap();
        let acct0_leaf_path = DerivationPath::from_str("m/84'/1'/0'/0/0").unwrap();
        let acct2_leaf_path = DerivationPath::from_str("m/84'/1'/2'/0/0").unwrap();
        // Path inside account 1's origin but outside the descriptor's <0;1>/* branches,
        // isolating fp_derived_match from the last-index descriptor fallback.
        let acct1_nonbranch_path = DerivationPath::from_str("m/84'/1'/1'/5/0").unwrap();

        // 1. Stranger's key with the wallet's fingerprint and account 1's or
        // account 0's path: one descriptor key follows the path and proves it
        // derives a different key, so the sibling account must not claim it.
        let txid0 = elements::Txid::from_str(
            "0101010101010101010101010101010101010101010101010101010101010101",
        )
        .unwrap();
        let mut stranger_in = Input::from_prevout(elements::OutPoint::new(txid0, 1));
        stranger_in
            .bip32_derivation
            .insert(stranger_pk, (fp, acct1_leaf_path.clone()));
        assert!(!crate::carries_own_key(&stranger_in, &desc, &|_| false));

        let mut stranger_acct0_in = Input::from_prevout(elements::OutPoint::new(txid0, 2));
        stranger_acct0_in
            .bip32_derivation
            .insert(stranger_pk, (fp, acct0_leaf_path.clone()));
        assert!(!crate::carries_own_key(&stranger_acct0_in, &desc, &|_| {
            false
        }));

        // Same check for taproot x-only key origins.
        let mut stranger_tr_in = Input::from_prevout(elements::OutPoint::default());
        stranger_tr_in.tap_key_origins.insert(
            stranger_pk.inner.x_only_public_key().0,
            (vec![], (fp, acct1_leaf_path.clone())),
        );
        assert!(!crate::carries_own_key(&stranger_tr_in, &desc, &|_| false));

        // 2. Positive isolation of fp_derived_match (both BIP32 and taproot x-only):
        // a genuine key derived under account 1 at non-descriptor branch /5/0
        // (unreachable by the last-index fallback) still reads as own.
        let acct1_nonbranch_pk = elements::bitcoin::PublicKey::new(
            master
                .derive_priv(&secp, &acct1_nonbranch_path)
                .unwrap()
                .to_keypair(&secp)
                .public_key(),
        );
        let mut nonbranch_in = Input::from_prevout(elements::OutPoint::new(txid0, 3));
        nonbranch_in
            .bip32_derivation
            .insert(acct1_nonbranch_pk, (fp, acct1_nonbranch_path.clone()));
        assert!(crate::carries_own_key(&nonbranch_in, &desc, &|_| false));

        let mut nonbranch_tr_in = Input::from_prevout(elements::OutPoint::new(txid0, 4));
        nonbranch_tr_in.tap_key_origins.insert(
            acct1_nonbranch_pk.inner.x_only_public_key().0,
            (vec![], (fp, acct1_nonbranch_path)),
        );
        assert!(crate::carries_own_key(&nonbranch_tr_in, &desc, &|_| false));

        // 3. Path outside both descriptor accounts (account 2 of the same seed):
        // neither descriptor key can follow the path, so the fingerprint fallback
        // still conservatively treats the key as own.
        let mut acct2_in = Input::from_prevout(elements::OutPoint::default());
        acct2_in
            .bip32_derivation
            .insert(stranger_pk, (fp, acct2_leaf_path.clone()));
        assert!(crate::carries_own_key(&acct2_in, &desc, &|_| false));

        let mut acct2_tr_in = Input::from_prevout(elements::OutPoint::default());
        acct2_tr_in.tap_key_origins.insert(
            stranger_pk.inner.x_only_public_key().0,
            (vec![], (fp, acct2_leaf_path)),
        );
        assert!(crate::carries_own_key(&acct2_tr_in, &desc, &|_| false));

        // 4. Each genuine account key reads as own independently (both BIP32 and
        // taproot x-only), and the wallet's own 2-of-2 input still reads as its
        // own while a stranger's input beside it reads as nobody's.
        let child0 = elements::bitcoin::PublicKey::new(
            master
                .derive_priv(&secp, &acct0_leaf_path)
                .unwrap()
                .to_keypair(&secp)
                .public_key(),
        );
        let child1 = elements::bitcoin::PublicKey::new(
            master
                .derive_priv(&secp, &acct1_leaf_path)
                .unwrap()
                .to_keypair(&secp)
                .public_key(),
        );
        for (pk, path) in [(child0, &acct0_leaf_path), (child1, &acct1_leaf_path)] {
            let mut single_b32 = Input::from_prevout(elements::OutPoint::new(txid0, 5));
            single_b32.bip32_derivation.insert(pk, (fp, path.clone()));
            assert!(crate::carries_own_key(&single_b32, &desc, &|_| false));

            let mut single_tr = Input::from_prevout(elements::OutPoint::new(txid0, 6));
            single_tr
                .tap_key_origins
                .insert(pk.inner.x_only_public_key().0, (vec![], (fp, path.clone())));
            assert!(crate::carries_own_key(&single_tr, &desc, &|_| false));
        }
        let own_spk = desc.descriptor.clone().into_single_descriptors().unwrap()[0]
            .at_derivation_index(0)
            .unwrap()
            .script_pubkey();
        let stranger_spk = elements::Script::from(vec![
            0x00, 0x14, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22,
            0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22,
        ]);
        let asset = elements::AssetId::from_slice(&[0x11; 32]).unwrap();

        let mut own_in = Input::from_prevout(elements::OutPoint::new(txid0, 0));
        own_in.witness_utxo = Some(elements::TxOut {
            asset: Asset::Explicit(asset),
            value: Value::Explicit(1_000),
            nonce: Nonce::Null,
            script_pubkey: own_spk.clone(),
            witness: Default::default(),
        });
        own_in
            .bip32_derivation
            .insert(child0, (fp, acct0_leaf_path));
        own_in
            .bip32_derivation
            .insert(child1, (fp, acct1_leaf_path.clone()));
        assert!(crate::carries_own_key(&own_in, &desc, &|_| false));

        stranger_in.witness_utxo = Some(elements::TxOut {
            asset: Asset::Explicit(asset),
            value: Value::Explicit(500),
            nonce: Nonce::Null,
            script_pubkey: stranger_spk.clone(),
            witness: Default::default(),
        });

        let mut pset = PartiallySignedTransaction::new_v2();
        pset.add_input(own_in);
        pset.add_input(stranger_in);
        pset.add_output(Output::new_explicit(own_spk.clone(), 700, asset, None));
        pset.add_output(Output::new_explicit(stranger_spk, 750, asset, None));
        pset.add_output(Output::new_explicit(
            elements::Script::new(),
            50,
            asset,
            None,
        ));

        let bal = crate::pset_balance_with(
            &pset,
            &desc,
            &elements::AddressParams::LIQUID_TESTNET,
            &|s| s == &own_spk,
            &|_| None,
            true,
            false,
        )
        .unwrap();
        assert_eq!(bal.balances.get(&asset), Some(&-300));
        assert_eq!(bal.fees.get(&asset), Some(&50));
    }
}
