//! Contains a software signer [`SwSigner`] and an [`AnySigner`] that can be a Jade or a Software signer.
//!
//! Signers should implement [`lwk_common::Signer`]

#![cfg_attr(not(test), deny(clippy::unwrap_used))]
#![cfg_attr(docsrs, feature(doc_cfg))]
#![warn(missing_docs)]

pub mod csfs;
pub mod electrum;
mod software;
pub mod tapscript;
pub use crate::csfs::{ArcaMessage, CsfsError};
pub use crate::electrum::ElectrumSeedType;
pub use crate::software::{
    sign_with_seckey, sign_with_seckey_filtered, NewError, SignError, SwSigner,
};
pub use crate::tapscript::{ScriptPathSpend, TapscriptError};
pub use bip39;

use elements_miniscript::bitcoin::bip32::{self, DerivationPath, Fingerprint};
use elements_miniscript::bitcoin::sign_message::MessageSignature;
use elements_miniscript::elements::bitcoin::bip32::Xpub;
use elements_miniscript::elements::pset::PartiallySignedTransaction;
use lwk_common::Signer;

/// Possible errors when signing with [`AnySigner`]
#[derive(thiserror::Error, Debug)]
#[allow(missing_docs)]
pub enum SignerError {
    #[error(transparent)]
    Software(#[from] SignError),

    #[cfg(feature = "jade")]
    #[error(transparent)]
    JadeError(#[from] lwk_jade::error::Error),

    #[cfg(feature = "ledger")]
    #[error(transparent)]
    LedgerError(#[from] lwk_ledger::Error),

    #[error(transparent)]
    Bip32Error(#[from] bip32::Error),

    /// An input this signer would sign asks for a signature hash type it does not make
    /// ([`lwk_common::sighash_refusal`]; [`lwk_common::SighashRefusal::code`] names which)
    #[error("{0}")]
    SighashRefused(lwk_common::SighashRefusal),
}

#[cfg(any(feature = "jade", feature = "ledger", test))]
fn check_pset_sighash(
    pset: &PartiallySignedTransaction,
    signer_fingerprint: Fingerprint,
    allowed: &[u32],
) -> Result<(), SignerError> {
    let n_outputs = pset.outputs().len();
    for (i, inp) in pset.inputs().iter().enumerate() {
        let is_taproot = inp
            .witness_utxo
            .as_ref()
            .map(|o| o.script_pubkey.is_v1_p2tr())
            .unwrap_or(false);
        let mine = inp
            .bip32_derivation
            .values()
            .any(|(fp, _)| fp == &signer_fingerprint)
            || inp
                .tap_key_origins
                .values()
                .any(|(_, (fp, _))| fp == &signer_fingerprint);
        if mine {
            let t = inp
                .sighash_type
                .map(|h| h.to_u32())
                .unwrap_or(if is_taproot { 0x00 } else { 0x01 });
            if let Some(r) = lwk_common::sighash_refusal(i, t, n_outputs, Some(allowed)) {
                return Err(SignerError::SighashRefused(r));
            }
        }
    }
    Ok(())
}

/// A signer that can be a software signer [`SwSigner`] or a [`lwk_jade::Jade`]
#[derive(Debug)]
pub enum AnySigner {
    /// A software signer [`SwSigner`]
    Software(SwSigner),

    /// A Jade signer [`lwk_jade::Jade`]
    #[cfg(feature = "jade")]
    Jade(lwk_jade::Jade, elements_miniscript::bitcoin::XKeyIdentifier),

    /// A Ledger signer [`lwk_ledger::Ledger`]
    #[cfg(feature = "ledger")]
    Ledger(
        lwk_ledger::Ledger<lwk_ledger::TransportTcp>,
        elements_miniscript::bitcoin::XKeyIdentifier,
    ),
}

impl AnySigner {
    /// Sign as [`Signer::sign`] does, with the hash types `allowed` lists besides `default` and
    /// `all`: the opt-in for a PSET that has to be signed with `single` or `anyonecanpay`, such as
    /// a LiquiDEX maker's. See [`SwSigner::sign_filtered`].
    ///
    /// Every backend checks this signer's inputs against [`lwk_common::sighash_refusal`] before
    /// signing, so a refused hash type is rejected before anything is sent to a hardware device.
    /// Jade only signs `all`, so any other requested hash type is refused even when listed in
    /// `allowed`; Ledger may still apply stricter device rules of its own.
    pub fn sign_allowing(
        &self,
        pset: &mut PartiallySignedTransaction,
        allowed: &[u32],
    ) -> Result<u32, SignerError> {
        match self {
            AnySigner::Software(signer) => match signer.sign_filtered(pset, None, Some(allowed)) {
                Ok(n) => Ok(n),
                Err(SignError::SighashRefused(r)) => Err(SignerError::SighashRefused(r)),
                Err(e) => Err(SignerError::Software(e)),
            },

            #[cfg(feature = "jade")]
            AnySigner::Jade(signer, _) => {
                // Jade's sign_liquid_tx requests SIGHASH_ALL (0x01) for every signed input;
                // refuse any non-ALL sighash up front rather than silently signing ALL.
                check_pset_sighash(pset, signer.fingerprint()?, &[])?;
                Ok(signer.sign(pset)?)
            }

            #[cfg(feature = "ledger")]
            AnySigner::Ledger(signer, _) => {
                check_pset_sighash(pset, signer.fingerprint()?, allowed)?;
                Ok(signer.sign(pset)?)
            }
        }
    }
}

impl Signer for AnySigner {
    type Error = SignerError;

    fn sign(&self, pset: &mut PartiallySignedTransaction) -> Result<u32, Self::Error> {
        Signer::sign(&self, pset)
    }

    fn derive_xpub(&self, path: &DerivationPath) -> Result<Xpub, Self::Error> {
        Signer::derive_xpub(&self, path)
    }

    fn slip77_master_blinding_key(
        &self,
    ) -> Result<elements_miniscript::slip77::MasterBlindingKey, Self::Error> {
        Signer::slip77_master_blinding_key(&self)
    }

    fn fingerprint(&self) -> Result<Fingerprint, Self::Error> {
        Signer::fingerprint(&self)
    }

    fn sign_message(
        &self,
        message: &str,
        path: &DerivationPath,
    ) -> Result<MessageSignature, Self::Error> {
        Signer::sign_message(&self, message, path)
    }
}

impl Signer for &AnySigner {
    type Error = SignerError;

    fn sign(&self, pset: &mut PartiallySignedTransaction) -> Result<u32, Self::Error> {
        self.sign_allowing(pset, &[])
    }

    fn derive_xpub(&self, path: &DerivationPath) -> Result<Xpub, Self::Error> {
        Ok(match self {
            AnySigner::Software(s) => s.derive_xpub(path)?,

            #[cfg(feature = "jade")]
            AnySigner::Jade(s, _) => s.derive_xpub(path)?,

            #[cfg(feature = "ledger")]
            AnySigner::Ledger(s, _) => s.derive_xpub(path)?,
        })
    }

    fn slip77_master_blinding_key(
        &self,
    ) -> Result<elements_miniscript::slip77::MasterBlindingKey, Self::Error> {
        Ok(match self {
            AnySigner::Software(s) => s.slip77_master_blinding_key()?,

            #[cfg(feature = "jade")]
            AnySigner::Jade(s, _) => s.slip77_master_blinding_key()?,

            #[cfg(feature = "ledger")]
            AnySigner::Ledger(s, _) => s.slip77_master_blinding_key()?,
        })
    }

    fn fingerprint(&self) -> Result<Fingerprint, Self::Error> {
        Ok(match self {
            AnySigner::Software(s) => s.fingerprint(),

            #[cfg(feature = "jade")]
            AnySigner::Jade(s, _) => s.fingerprint()?,

            #[cfg(feature = "ledger")]
            AnySigner::Ledger(s, _) => s.fingerprint()?,
        })
    }

    fn sign_message(
        &self,
        message: &str,
        path: &DerivationPath,
    ) -> Result<MessageSignature, Self::Error> {
        Ok(match self {
            AnySigner::Software(s) => s.sign_message(message, path)?,

            #[cfg(feature = "jade")]
            AnySigner::Jade(s, _) => s.sign_message(message, path)?,

            #[cfg(feature = "ledger")]
            AnySigner::Ledger(s, _) => s.sign_message(message, path)?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use elements_miniscript::elements::{
        confidential, hashes::Hash, pset::PsbtSighashType, AssetId, LockTime, OutPoint, Script,
        Sequence, Transaction, TxIn, TxOut, Txid,
    };

    fn pset_with_sighash(
        fp: Fingerprint,
        sighash: Option<u32>,
        n_outputs: usize,
        taproot: bool,
    ) -> PartiallySignedTransaction {
        let signer = SwSigner::new(lwk_test_util::TEST_MNEMONIC, false).unwrap();
        let path: DerivationPath = "m/84'/1'/0'/0/0".parse().unwrap();
        let pk = elements_miniscript::bitcoin::PublicKey::new(
            signer.derive_xpub(&path).unwrap().public_key,
        );
        let xonly = pk.inner.x_only_public_key().0;
        let asset = AssetId::from_slice(&[9; 32]).unwrap();
        let tx = Transaction {
            version: 2,
            lock_time: LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint::new(Txid::from_byte_array([7; 32]), 0),
                sequence: Sequence::MAX,
                ..Default::default()
            }],
            output: (0..n_outputs).map(|_| TxOut::new_fee(1_000, asset)).collect(),
        };
        let mut pset = PartiallySignedTransaction::from_tx(tx);
        let inp = &mut pset.inputs_mut()[0];
        if taproot {
            inp.witness_utxo = Some(TxOut {
                asset: confidential::Asset::Explicit(asset),
                value: confidential::Value::Explicit(10_000),
                nonce: confidential::Nonce::Null,
                script_pubkey: Script::new_v1_p2tr(&signer.secp, xonly, None),
                witness: Default::default(),
            });
            inp.tap_key_origins.insert(xonly, (vec![], (fp, path)));
        } else {
            inp.bip32_derivation.insert(pk, (fp, path));
        }
        inp.sighash_type = sighash.map(PsbtSighashType::from_u32);
        pset
    }

    #[test]
    fn hardware_sighash_precheck_enforces_default_and_opt_in() {
        let mine = Fingerprint::from([0x11, 0x22, 0x33, 0x44]);
        let other = Fingerprint::from([0xaa, 0xbb, 0xcc, 0xdd]);

        for taproot in [false, true] {
            // Default (&[]) accepts None, 0x00, 0x01 and rejects every other sighash.
            for t in [None, Some(0x00), Some(0x01)] {
                let pset = pset_with_sighash(mine, t, 1, taproot);
                assert!(check_pset_sighash(&pset, mine, &[]).is_ok());
            }
            for (t, want_code) in [
                (0x02, "sighash-covers-no-output"),
                (0x82, "sighash-covers-no-output"),
                (0x03, "sighash-not-allowed"),
                (0x81, "sighash-not-allowed"),
                (0x83, "sighash-not-allowed"),
                (0x41, "sighash-rangeproof-flag"),
                (0x04, "sighash-unsupported"),
            ] {
                let pset = pset_with_sighash(mine, Some(t), 1, taproot);
                match check_pset_sighash(&pset, mine, &[]) {
                    Err(SignerError::SighashRefused(r)) => {
                        assert_eq!(r.input(), 0);
                        assert_eq!(r.sighash(), t);
                        assert_eq!(r.code(), want_code);
                    }
                    other => panic!("expected refusal for {t:#x}, got {other:?}"),
                }
            }

            // Explicit opt-in allows only the listed type (when an output exists for single).
            let pset_83 = pset_with_sighash(mine, Some(0x83), 1, taproot);
            assert!(check_pset_sighash(&pset_83, mine, &[0x83]).is_ok());
            assert!(matches!(
                check_pset_sighash(&pset_83, mine, &[0x81]),
                Err(SignerError::SighashRefused(r)) if r.code() == "sighash-not-allowed"
            ));

            // single|anyonecanpay with no output at index is always refused even when listed.
            let pset_83_no_out = pset_with_sighash(mine, Some(0x83), 0, taproot);
            assert!(matches!(
                check_pset_sighash(&pset_83_no_out, mine, &[0x83]),
                Err(SignerError::SighashRefused(r)) if r.code() == "sighash-no-output-at-index"
            ));

            // Inputs belonging only to another fingerprint are not rejected.
            let pset_foreign = pset_with_sighash(other, Some(0x02), 1, taproot);
            assert!(check_pset_sighash(&pset_foreign, mine, &[]).is_ok());

            // Mixed-input PSET: foreign input 0 is ignored, owned input 1 is checked at index 1.
            let mut mixed = pset_with_sighash(other, Some(0x02), 1, taproot);
            let mut owned_input = pset_with_sighash(mine, Some(0x83), 1, taproot)
                .inputs()
                .first()
                .unwrap()
                .clone();
            mixed.add_input(owned_input.clone());
            // Only 1 output exists, so input 1 with SINGLE|ANYONECANPAY (0x83) has no output at index 1.
            match check_pset_sighash(&mixed, mine, &[0x83]) {
                Err(SignerError::SighashRefused(r)) => {
                    assert_eq!(r.input(), 1);
                    assert_eq!(r.sighash(), 0x83);
                    assert_eq!(r.code(), "sighash-no-output-at-index");
                }
                other => panic!("expected no-output-at-index on input 1, got {other:?}"),
            }
            // With ALL|ANYONECANPAY (0x81) on input 1, default (&[]) rejects at index 1 while &[0x81] allows it.
            owned_input.sighash_type = Some(PsbtSighashType::from_u32(0x81));
            mixed.inputs_mut()[1] = owned_input;
            match check_pset_sighash(&mixed, mine, &[]) {
                Err(SignerError::SighashRefused(r)) => {
                    assert_eq!(r.input(), 1);
                    assert_eq!(r.sighash(), 0x81);
                    assert_eq!(r.code(), "sighash-not-allowed");
                }
                other => panic!("expected not-allowed on input 1, got {other:?}"),
            }
            assert!(check_pset_sighash(&mixed, mine, &[0x81]).is_ok());
        }
    }
}
