use crate::{Error, Pset};

use lwk_wollet::elements::bitcoin::secp256k1;

use wasm_bindgen::prelude::*;

/// A secret key
#[wasm_bindgen]
#[derive(PartialEq, Eq, Debug, Clone, Copy)]
pub struct SecretKey {
    inner: secp256k1::SecretKey,
}

impl From<secp256k1::SecretKey> for SecretKey {
    fn from(inner: secp256k1::SecretKey) -> Self {
        SecretKey { inner }
    }
}

impl From<SecretKey> for secp256k1::SecretKey {
    fn from(value: SecretKey) -> Self {
        value.inner
    }
}

impl From<&SecretKey> for secp256k1::SecretKey {
    fn from(value: &SecretKey) -> Self {
        value.inner
    }
}

#[wasm_bindgen]
impl SecretKey {
    /// Creates a `SecretKey` from a 32-byte array
    #[wasm_bindgen(js_name = fromBytes)]
    pub fn from_bytes(bytes: &[u8]) -> Result<SecretKey, Error> {
        let inner = secp256k1::SecretKey::from_slice(bytes)?;
        Ok(SecretKey { inner })
    }

    /// Creates a `SecretKey` from a WIF (Wallet Import Format) string
    #[wasm_bindgen(js_name = fromWif)]
    pub fn from_wif(wif: &str) -> Result<SecretKey, Error> {
        let inner = lwk_wollet::elements::bitcoin::PrivateKey::from_wif(wif)?.inner;
        Ok(SecretKey { inner })
    }

    /// Returns the bytes of the secret key (32 bytes)
    pub fn to_bytes(&self) -> Vec<u8> {
        self.inner.secret_bytes().to_vec()
    }

    /// Sign the given `pset`: every input whose key origins list this key, that has a
    /// `witnessUtxo`, and whose script commits to the key (its P2WPKH or P2SH-P2WPKH, or a
    /// P2WSH, P2SH-P2WSH or legacy P2SH whose script holds it). This knows no wallet: it signs
    /// such an input whatever a wallet's reading made of it. An app that shows a reading signs
    /// with `signScoped` or `signOwn`, which also take the hash types to allow: this signs `all` only.
    pub fn sign(&self, pset: &Pset) -> Result<Pset, Error> {
        let mut pset_inner = pset.clone().into();
        lwk_signer::sign_with_seckey(self.inner, &mut pset_inner)?;
        Ok(pset_inner.into())
    }

    /// `Signer.signScoped` with this key: a PSET someone else built, as `Wollet.signingScope`
    /// showed it (`shownDigest`); exactly the coins the scope names are signed, or nothing is
    /// returned. The error's message is JSON as for `Signer.signScoped`.
    #[wasm_bindgen(js_name = signScoped)]
    pub fn sign_scoped(
        &self,
        wollet: &crate::Wollet,
        pset: &Pset,
        allow_sighash: Vec<String>,
        shown_digest: &str,
    ) -> Result<Pset, Error> {
        crate::signer::sign_scoped_with(wollet, pset, allow_sighash, shown_digest, |p, only, a| {
            lwk_signer::sign_with_seckey_filtered(self.inner, p, Some(only), Some(a))
        })
    }

    /// `Signer.signOwn` with this key: a PSET this wallet built itself; only the inputs that
    /// spend the wallet's unspent coins are signed.
    #[wasm_bindgen(js_name = signOwn)]
    pub fn sign_own(
        &self,
        wollet: &crate::Wollet,
        pset: Pset,
        allow_sighash: Vec<String>,
    ) -> Result<Pset, Error> {
        crate::signer::sign_own_with(wollet, pset, allow_sighash, |p, only, a| {
            lwk_signer::sign_with_seckey_filtered(self.inner, p, Some(only), Some(a))
        })
    }
}

#[cfg(all(test, target_arch = "wasm32"))]
mod tests {
    use super::*;
    use wasm_bindgen_test::*;

    wasm_bindgen_test_configure!(run_in_browser);

    #[wasm_bindgen_test]
    fn test_secret_key() {
        let bytes = [0xcd; 32];
        let sk = SecretKey::from_bytes(&bytes).unwrap();
        assert_eq!(sk.to_bytes(), bytes);

        let wif_test = "cTJTN1hGHqucsgqmYVbhU3g4eU9g5HzE1sxuSY32M1xap1K4sYHF";
        let wif_main = "L2wTu6hQrnDMiFNWA5na6jB12ErGQqtXwqpSL7aWquJaZG8Ai3ch";
        let key_test = SecretKey::from_wif(wif_test).unwrap();
        let key_main = SecretKey::from_wif(wif_main).unwrap();
        assert_eq!(key_test.to_bytes(), key_main.to_bytes());

        assert!(SecretKey::from_bytes(&[0; 31]).is_err());
        assert!(SecretKey::from_bytes(&[0; 33]).is_err());
        assert!(SecretKey::from_bytes(&[0; 32]).is_err());
    }
}
