use std::sync::Arc;

use elements::bitcoin::secp256k1;

use crate::{LwkError, Pset, Wollet};

/// A secret key
#[derive(uniffi::Object, PartialEq, Eq, Debug, Clone, Copy)]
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

#[uniffi::export]
impl SecretKey {
    /// Creates a `SecretKey` from a byte array
    ///
    /// The bytes can be used to create a `SecretKey` with `from_bytes()`
    #[uniffi::constructor]
    pub fn from_bytes(bytes: &[u8]) -> Result<Arc<Self>, LwkError> {
        let inner = secp256k1::SecretKey::from_slice(bytes)?;
        Ok(Arc::new(SecretKey { inner }))
    }

    /// Returns the bytes of the secret key, the bytes can be used to create a `SecretKey` with `from_bytes()`
    pub fn bytes(&self) -> Vec<u8> {
        self.inner.secret_bytes().to_vec()
    }

    /// Creates a `SecretKey` from a WIF (Wallet Import Format) string
    #[uniffi::constructor]
    pub fn from_wif(wif: &str) -> Result<Arc<Self>, LwkError> {
        let inner = elements::bitcoin::PrivateKey::from_wif(wif)?.inner;
        Ok(Arc::new(SecretKey { inner }))
    }

    /// Sign with the hash type `all` only. This signs every input whose key origins
    /// list this key, that has a `witness_utxo`, and whose script commits to the key
    /// (its P2WPKH or P2SH-P2WPKH, or a P2WSH, P2SH-P2WSH or legacy P2SH whose script
    /// holds it). This method ignores wallet ownership. Use `sign_own` or `sign_scoped`
    /// to restrict signing to wallet inputs and specify additional hash types.
    pub fn sign(&self, pset: &Pset) -> Result<Arc<Pset>, LwkError> {
        let mut pset = pset.inner();
        lwk_signer::sign_with_seckey(self.inner, &mut pset)?;
        Ok(Arc::new(pset.into()))
    }

    /// Sign a PSET this wallet built, limited to `Wollet::own_inputs`. Pass an empty
    /// `allow_sighash` list for the default policy.
    ///
    /// **Warning:** Never call `sign_own` on a PSET you did not build yourself. It trusts
    /// supplied key origins and can sign an issuance on a wallet coin. Use `sign_scoped`
    /// for third-party PSETs.
    ///
    /// Scope and sighash refusals carry JSON (`{"refusal":{"code":...}}`). Wallet lock
    /// errors and other signing errors are plain messages, including `No signature added`
    /// when no new signature was added, as in JavaScript's `signOwn`.
    pub fn sign_own(
        &self,
        wollet: &Wollet,
        pset: &Pset,
        allow_sighash: Vec<String>,
    ) -> Result<Arc<Pset>, LwkError> {
        crate::signing_scope::sign(wollet, pset, &allow_sighash, None, |p, only, allowed| {
            lwk_signer::sign_with_seckey_filtered(self.inner, p, Some(only), Some(allowed))
        })
    }

    /// Sign a third-party PSET only if `Wollet::signing_scope` still gives `shown_digest`.
    /// This succeeds only when every wallet coin spent by the PSET is locked to this key.
    /// Returns a copy without key origins and with a signature added for each named coin.
    ///
    /// Scope, sighash, digest (`digest-mismatch`) and completeness (`not-all-signed`)
    /// refusals carry JSON (`{"refusal":{"code":...}}`). Wallet lock errors and other
    /// signing errors are plain messages.
    pub fn sign_scoped(
        &self,
        wollet: &Wollet,
        pset: &Pset,
        allow_sighash: Vec<String>,
        shown_digest: &str,
    ) -> Result<Arc<Pset>, LwkError> {
        crate::signing_scope::sign(
            wollet,
            pset,
            &allow_sighash,
            Some(shown_digest),
            |p, only, allowed| {
                lwk_signer::sign_with_seckey_filtered(self.inner, p, Some(only), Some(allowed))
            },
        )
    }

    /// [`SecretKey::sign`] limited to the inputs of `pset` at the indices in `inputs`, those a
    /// reading of it named (for a PSET the wallet built, `Wollet::own_inputs`); every other
    /// input is left unsigned. An index the PSET does not have is refused, signing nothing; an
    /// index named twice is signed once. Besides `all`, only the hash types named in
    /// `allow_sighash` are signed (`single`, `all|anyonecanpay`, `single|anyonecanpay`).
    pub fn sign_inputs(
        &self,
        pset: &Pset,
        inputs: Vec<u32>,
        allow_sighash: Vec<String>,
    ) -> Result<Arc<Pset>, LwkError> {
        let allowed = crate::signer::allowed_sighash(&allow_sighash).map_err(|e| e.to_string())?;
        let mut pset = pset.inner();
        let only: Vec<usize> = inputs.iter().map(|i| *i as usize).collect();
        lwk_signer::sign_with_seckey_filtered(self.inner, &mut pset, Some(&only), Some(&allowed))?;
        Ok(Arc::new(pset.into()))
    }
}

#[cfg(test)]
mod tests {
    use super::SecretKey;
    use elements::bitcoin::secp256k1;

    #[test]
    fn test_secret_key() {
        let bytes = [0xcd; 32];
        let secp_key = secp256k1::SecretKey::from_slice(&bytes).unwrap();
        let key: SecretKey = secp_key.into();
        let key1 = SecretKey::from_bytes(&bytes).unwrap();

        assert_eq!(key, *key1);
        assert_eq!(&key.bytes(), &bytes);

        let wif_test = "cTJTN1hGHqucsgqmYVbhU3g4eU9g5HzE1sxuSY32M1xap1K4sYHF";
        let wif_main = "L2wTu6hQrnDMiFNWA5na6jB12ErGQqtXwqpSL7aWquJaZG8Ai3ch";
        let key_test = SecretKey::from_wif(wif_test).unwrap();
        let key_main = SecretKey::from_wif(wif_main).unwrap();
        assert_eq!(key_test.bytes(), key_main.bytes());
    }
}
