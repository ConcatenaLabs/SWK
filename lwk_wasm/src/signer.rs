use std::collections::HashMap;

use crate::{Bip, Error, Mnemonic, Network, Pset, WolletDescriptor, Xpub};
use lwk_common::Signer as SignerTrait;
use lwk_wollet::{
    bitcoin::bip32, bitcoin::sign_message::MessageSignature,
    elements::pset::PartiallySignedTransaction, elements_miniscript::slip77,
};
use wasm_bindgen::prelude::*;

/// A Software signer.
#[wasm_bindgen]
pub struct Signer {
    pub(crate) inner: lwk_signer::SwSigner,
    /// The network the signer was made for. Script-path and Arca message
    /// signatures commit to its genesis hash, and the signer refuses any other.
    pub(crate) network: lwk_common::Network,
}

#[wasm_bindgen]
impl Signer {
    /// Creates a `Signer`
    #[wasm_bindgen(constructor)]
    pub fn new(mnemonic: &Mnemonic, network: &Network) -> Result<Signer, Error> {
        let inner = lwk_signer::SwSigner::new(&mnemonic.to_string(), network.is_mainnet())?;
        Ok(Self {
            inner,
            network: network.into(),
        })
    }

    /// Creates a `Signer` from an Electrum seed phrase (Electrum 2.0 and later), with its
    /// optional passphrase ("seed extension").
    ///
    /// Accepts `standard` and `segwit` seeds; 2FA seeds are refused. The signer holds no
    /// BIP39 mnemonic, and its single-sig descriptor follows the Electrum account: see
    /// [`Self::wpkh_slip77_descriptor`].
    #[wasm_bindgen(js_name = fromElectrumSeed)]
    pub fn from_electrum_seed(
        phrase: &str,
        passphrase: &str,
        network: &Network,
    ) -> Result<Signer, Error> {
        let inner =
            lwk_signer::SwSigner::from_electrum_seed(phrase, passphrase, network.is_mainnet())?;
        Ok(Self {
            inner,
            network: network.into(),
        })
    }

    /// The Electrum seed type `phrase` declares: "standard", "segwit", "2fa" or
    /// "2fa_segwit", or undefined when it is not an Electrum seed (Electrum 1.x seeds
    /// are not recognised). A phrase can be both a valid BIP39 mnemonic and an Electrum
    /// seed; telling them apart is the caller's choice.
    #[wasm_bindgen(js_name = electrumSeedType)]
    pub fn electrum_seed_type(phrase: &str) -> Option<String> {
        lwk_signer::electrum::electrum_seed_type(phrase).map(|t| t.as_str().to_string())
    }

    /// The 64-byte BIP32 seed (hex) of an Electrum phrase and passphrase, for code
    /// outside this signer that derives keys from the same master key
    #[wasm_bindgen(js_name = electrumSeedHex)]
    pub fn electrum_seed_hex(phrase: &str, passphrase: &str) -> String {
        lwk_signer::electrum::electrum_seed(phrase, passphrase)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect()
    }

    /// The Electrum seed type of this signer, or undefined if it was made from a mnemonic
    #[wasm_bindgen(getter = electrumType)]
    pub fn electrum_type(&self) -> Option<String> {
        self.inner
            .electrum_seed_type()
            .map(|t| t.as_str().to_string())
    }

    /// Sign and consume the given PSET, returning the signed one. Signs with the hash type `all`
    /// (or `default`) only: a PSET that asks for any other is refused, signing nothing. To sign
    /// `single`, `all|anyonecanpay` or `single|anyonecanpay`, name it in `signOwn` or `signScoped`.
    pub fn sign(&self, pset: Pset) -> Result<Pset, Error> {
        let mut pset: PartiallySignedTransaction = pset.into();
        let added = lwk_common::Signer::sign(&self.inner, &mut pset)?;
        if added == 0 {
            return Err(Error::Generic("No signature added".to_string()));
        }
        Ok(pset.into())
    }

    /// Sign a PSET someone else built, as `Wollet.signingScope` showed it: every key origin on
    /// it is taken off, the scope is read again and must give `shownDigest`, the wallet's own
    /// origins are added, and exactly the coins the scope names are signed, each with the hash
    /// type the scope allowed. Nothing is signed otherwise: the error's message is JSON,
    /// `{ refusal: { code, ... } }` as `Wollet.signingScope` gives it, or `code`
    /// `digest-mismatch` (the PSET no longer gives the reading shown) or `not-all-signed`.
    /// Returns the PSET with no key origin left on it, neither finalized nor broadcast.
    #[wasm_bindgen(js_name = signScoped)]
    pub fn sign_scoped(
        &self,
        wollet: &crate::Wollet,
        pset: &Pset,
        allow_sighash: Vec<String>,
        shown_digest: &str,
    ) -> Result<Pset, Error> {
        sign_scoped_with(
            wollet,
            pset,
            allow_sighash,
            shown_digest,
            |p, only, allowed| self.inner.sign_filtered(p, Some(only), Some(allowed)),
        )
    }

    /// Sign a PSET this wallet built itself: only the inputs that spend the wallet's unspent
    /// coins, each one's witness utxo being the wallet's stored output
    /// (`lwk_wollet::Wollet::own_inputs`), with `all` (or `default`) and the types listed in
    /// `allowSighash`. Refuses, signing nothing, any other type on those inputs, and every
    /// `none`; the error's message is JSON as for `signScoped`.
    #[wasm_bindgen(js_name = signOwn)]
    pub fn sign_own(
        &self,
        wollet: &crate::Wollet,
        pset: Pset,
        allow_sighash: Vec<String>,
    ) -> Result<Pset, Error> {
        sign_own_with(wollet, pset, allow_sighash, |p, only, allowed| {
            self.inner.sign_filtered(p, Some(only), Some(allowed))
        })
    }

    /// Sign a message with the master key, return the signature as a base64 string
    #[wasm_bindgen(js_name = signMessage)]
    pub fn sign_message(&self, message: &str) -> Result<String, Error> {
        // TODO: make path parameter
        let signature = self
            .inner
            .sign_message(message, &bip32::DerivationPath::master())?;
        Ok(signature.to_string())
    }

    /// Return the witness public key hash, slip77 descriptor of this signer
    ///
    /// The account is BIP84 (`m/84'/coin'/0'`) for a mnemonic signer and `m/0'` for an
    /// Electrum `segwit` one. An Electrum `standard` seed has p2pkh addresses, which
    /// this descriptor cannot express, so it is refused.
    #[wasm_bindgen(js_name = wpkhSlip77Descriptor)]
    pub fn wpkh_slip77_descriptor(&self) -> Result<WolletDescriptor, Error> {
        // TODO: make script_variant and blinding_variant parameters

        let script_variant = lwk_common::Singlesig::Wpkh;
        let blinding_variant = lwk_common::DescriptorBlindingKey::Slip77;
        let desc_str = match self.inner.electrum_seed_type() {
            None => lwk_common::singlesig_desc(&self.inner, script_variant, blinding_variant),
            Some(lwk_signer::ElectrumSeedType::Segwit) => {
                lwk_common::electrum_segwit_desc(&self.inner, blinding_variant)
            }
            Some(t) => Err(format!(
                "Electrum {} seeds have no wpkh descriptor",
                t.as_str()
            )),
        }
        .map_err(Error::Generic)?;

        WolletDescriptor::new(&desc_str)
    }

    /// Return the extended public key of the signer
    #[wasm_bindgen(js_name = getMasterXpub)]
    pub fn get_master_xpub(&self) -> Result<Xpub, Error> {
        Ok(self.inner.xpub().into())
    }

    /// Return a dedicated Sequentia staking public key (33-byte compressed hex)
    /// derived from the master key at m/2/0. The wallet controls the matching
    /// private key, so a stake bonded to this key can later be unbonded.
    #[wasm_bindgen(js_name = stakerPublicKey)]
    pub fn staker_public_key(&self) -> Result<String, Error> {
        use lwk_wollet::bitcoin::secp256k1::Secp256k1;
        let secp = Secp256k1::verification_only();
        let path = bip32::DerivationPath::from(vec![
            bip32::ChildNumber::Normal { index: 2 },
            bip32::ChildNumber::Normal { index: 0 },
        ]);
        let child = self
            .inner
            .xpub()
            .derive_pub(&secp, &path)
            .map_err(|e| Error::Generic(e.to_string()))?;
        Ok(child.public_key.to_string())
    }

    /// Sign a message with the Sequentia STAKING key (m/2/0), in exactly the
    /// form [`Self::sign_message`] returns for the master key: a recoverable
    /// ECDSA signature over the Bitcoin signed-message digest, base64.
    ///
    /// This exists so a wallet can prove it controls the key its stake is bonded
    /// to without the user copying anything by hand. The stake sits under
    /// m/2/0, so a signature from the master key proves control of a DIFFERENT
    /// key and says nothing about the stake; anyone verifying has to be able to
    /// recover this key specifically.
    ///
    /// The secret never leaves Rust, as with the OpenAMP identity below.
    #[wasm_bindgen(js_name = signMessageWithStakerKey)]
    pub fn sign_message_with_staker_key(&self, message: &str) -> Result<String, Error> {
        let path = bip32::DerivationPath::from(vec![
            bip32::ChildNumber::Normal { index: 2 },
            bip32::ChildNumber::Normal { index: 0 },
        ]);
        let signature = self.inner.sign_message(message, &path)?;
        Ok(signature.to_string())
    }

    /// Return keyorigin and xpub of an Electrum `segwit` signer's account, like
    /// "[73c5da0a/0h]tpub..."
    #[wasm_bindgen(js_name = electrumKeyoriginXpub)]
    pub fn electrum_keyorigin_xpub(&self) -> Result<String, Error> {
        if self.inner.electrum_seed_type() != Some(lwk_signer::ElectrumSeedType::Segwit) {
            return Err(Error::Generic(
                "not a signer from an Electrum segwit seed".to_string(),
            ));
        }
        let path = bip32::DerivationPath::from(vec![bip32::ChildNumber::Hardened { index: 0 }]);
        let xpub = self.inner.derive_xpub(&path)?;
        Ok(format!("[{}/0h]{}", self.inner.fingerprint(), xpub))
    }

    /// Return keyorigin and xpub, like "[73c5da0a/84h/1h/0h]tpub..."
    #[wasm_bindgen(js_name = keyoriginXpub)]
    pub fn keyorigin_xpub(&self, bip: &Bip) -> Result<String, Error> {
        Ok(lwk_common::Signer::keyorigin_xpub(
            &self.inner,
            bip.into(),
            self.inner.is_mainnet(),
        )?)
    }

    /// Return the signer fingerprint
    pub fn fingerprint(&self) -> Result<String, Error> {
        Ok(self.inner.fingerprint().to_string())
    }

    /// Return the mnemonic of the signer; a signer from an Electrum seed has none
    pub fn mnemonic(&self) -> Result<Mnemonic, Error> {
        self.inner
            .mnemonic()
            .map(Into::into)
            .ok_or_else(|| Error::Generic("this signer has no BIP39 mnemonic".to_string()))
    }

    /// Return the derived BIP85 mnemonic
    pub fn derive_bip85_mnemonic(&self, index: u32, word_count: u32) -> Result<Mnemonic, Error> {
        Ok(self.inner.derive_bip85_mnemonic(index, word_count)?.into())
    }

    // ---- Script-path signing ------------------------------------------------

    /// The x-only public key (64 hex) at the BIP32 derivation `path`, such as
    /// `"m/6/0"`: the form in which a tapscript leaf names a key.
    #[wasm_bindgen(js_name = xonlyPublicKeyAt)]
    pub fn xonly_public_key_at(&self, path: &str) -> Result<String, Error> {
        use lwk_wollet::elements::hex::ToHex;
        let path = parse_path(path)?;
        Ok(self.inner.xonly_public_key(&path)?.serialize().to_hex())
    }

    /// Sign input `inputIndex` of `txHex` through one leaf of the taproot
    /// output it spends, with the key at `path`: a BIP341 script-path
    /// signature over the Elements signature hash (the Elements tagged hashes
    /// and the genesis hash), at the leaf version the control block carries,
    /// with no auxiliary randomness.
    ///
    /// - `prevoutsHex`: every input's spent output, consensus-serialised hex,
    ///   in input order.
    /// - `leafScriptHex`, `controlBlockHex`: the leaf and its control block,
    ///   as they go in the witness.
    /// - `sighashType`: the BIP341 type byte; 0 is `SIGHASH_DEFAULT`.
    /// - `genesisHex`: the chain's genesis hash, display hex. It must be the
    ///   genesis hash of the network this signer was made for.
    /// - `allowSighash`: optional. The signer signs `SIGHASH_DEFAULT` (0) and
    ///   `SIGHASH_ALL` (1) only, which cover every input and output. To sign
    ///   any other type, name it here: `"none"`, `"single"`,
    ///   `"all|anyonecanpay"`, `"none|anyonecanpay"` or
    ///   `"single|anyonecanpay"`, and show `tapscriptDescribe` first.
    ///
    /// Refuses when the control block does not commit the leaf to the output
    /// the input spends, when the key at `path` is not checked by a signature
    /// opcode in the leaf, when the genesis hash is not this signer's
    /// network's, and when the sighash type is neither `SIGHASH_DEFAULT`,
    /// `SIGHASH_ALL` nor the one named. Returns the witness signature as hex:
    /// 64 bytes for `SIGHASH_DEFAULT`, 65 otherwise.
    #[wasm_bindgen(js_name = signTapscript)]
    #[allow(clippy::too_many_arguments)]
    pub fn sign_tapscript(
        &self,
        path: &str,
        tx_hex: &str,
        input_index: u32,
        prevouts_hex: Vec<String>,
        leaf_script_hex: &str,
        control_block_hex: &str,
        sighash_type: u8,
        genesis_hex: &str,
        allow_sighash: Option<String>,
    ) -> Result<String, Error> {
        use lwk_wollet::elements::hex::ToHex;
        let path = parse_path(path)?;
        let parts = crate::tapscript::SpendParts::parse(
            tx_hex,
            input_index,
            &prevouts_hex,
            leaf_script_hex,
            control_block_hex,
            sighash_type,
            genesis_hex,
        )?;
        self.check_genesis(&parts.genesis)?;
        let sig = match allow_sighash {
            None => self.inner.sign_tapscript(&path, &parts.spend())?,
            Some(name) => {
                let allow = lwk_signer::tapscript::sighash_type_from_name(&name)?;
                self.inner
                    .sign_tapscript_allowing(&path, &parts.spend(), allow)?
            }
        };
        Ok(sig.to_vec().to_hex())
    }

    /// Signs a contract spend the wallet has shown: `shownDigest` is the
    /// `digest` of the approval's summary as displayed. Refuses any other
    /// digest, prepares the spend again and refuses if anything differs, then
    /// signs with the contract key when the path takes one, signs the
    /// wallet's own inputs with their funding keys, and runs every program
    /// against the transaction it returns (hex, ready to broadcast).
    #[wasm_bindgen(js_name = signContractSpend)]
    pub fn sign_contract_spend(
        &self,
        approval: &crate::ContractApproval,
        shown_digest: &str,
    ) -> Result<String, Error> {
        let tx = approval
            .inner
            .sign(shown_digest, &self.inner)
            .map_err(|e| Error::Generic(e.to_string()))?;
        Ok(lwk_wollet::elements::encode::serialize_hex(&tx))
    }

    /// A statement signed with this wallet's contract key
    /// (`m/8383h/{coin}h/0h/0/0`): BIP340 over the tagged hash
    /// `sha256(sha256(tag) || sha256(tag) || message)`, as `{signature,
    /// xonly}` JSON. It proves the key to a platform that names it in a
    /// contract. Reserved tags (`tap…`, `bip340…`, `sequentia/…`, anything
    /// with `sighash`) are refused, so the signature cannot stand for a spend.
    #[wasm_bindgen(js_name = contractSignTagged)]
    pub fn contract_sign_tagged(&self, tag: &str, message_hex: &str) -> Result<String, Error> {
        use lwk_wollet::elements::hex::FromHex;
        let message = Vec::<u8>::from_hex(message_hex)
            .map_err(|e| Error::Generic(format!("invalid message hex: {e}")))?;
        let mainnet = self.network.is_mainnet();
        let (signature, xonly) = lwk_contracts::statement::sign(
            &self.inner,
            mainnet,
            &lwk_contracts::spend::default_contract_key_path(mainnet),
            tag,
            &message,
        )
        .map_err(|e| Error::Generic(e.to_string()))?;
        Ok(serde_json::json!({ "signature": signature, "xonly": xonly }).to_string())
    }

    /// The genesis hash (display hex) of the network this signer was made for.
    #[wasm_bindgen(js_name = genesisHash)]
    pub fn genesis_hash(&self) -> String {
        self.network.genesis_hash().to_string()
    }

    fn check_genesis(&self, genesis: &lwk_wollet::elements::BlockHash) -> Result<(), Error> {
        let mine = self.network.genesis_hash();
        if *genesis != mine {
            return Err(Error::Generic(format!(
                "the spend is for the chain with genesis {genesis}, not this signer's network ({mine})"
            )));
        }
        Ok(())
    }

    /// Sign an Arca message for `OP_CHECKSIGFROMSTACK` with the key at `path`.
    ///
    /// `message` is the message as its fields (see `csfsDescribe` for the
    /// shape) and `digestHex` the 32-byte hash the caller expects to be
    /// signed. The signer rebuilds the digest from the fields and refuses when
    /// the two differ, so it never signs a hash whose meaning it has not
    /// checked. A rebind or a release for another chain than this signer's
    /// network is refused.
    ///
    /// `limits` bounds what a rebind leaves uncommitted, which goes to
    /// whoever broadcasts: `{ feeFloorPerKvb }`, the relay floor in atoms of
    /// the coin's asset per 1,000 vbytes, gives the specification's fee
    /// margin, four times the floor for the spend; `{ maxUncommitted }` sets
    /// the ceiling in atoms. Without either, a rebind must commit the whole
    /// coin. What is left is reckoned over the transaction's inputs: the
    /// coin and the rebind's `otherInputs`; without that field a reassignment
    /// (`path: "checkpoint"`), or a rebind whose outputs take more of the
    /// coin's asset than it holds, is refused under any limit. Amounts are
    /// numbers or decimal strings. A rebind built from the leaf's record is
    /// also refused when the key at `path` is not the record's owner key or
    /// the coin is not the record's.
    ///
    /// Returns a 64-byte BIP340 signature as hex, made with no auxiliary
    /// randomness.
    #[wasm_bindgen(js_name = signCsfs)]
    pub fn sign_csfs(
        &self,
        path: &str,
        message: JsValue,
        digest_hex: &str,
        limits: JsValue,
    ) -> Result<String, Error> {
        use lwk_wollet::elements::hex::ToHex;
        let path = parse_path(path)?;
        let message = crate::csfs::parse_message(message)?;
        let digest: [u8; 32] = crate::tapscript::unhex(digest_hex, "digest")?
            .try_into()
            .map_err(|_| Error::Generic("digest must be 32 bytes".into()))?;
        let policy = crate::csfs::parse_limits(limits, self.network.genesis_hash())?;
        let sig = self.inner.sign_csfs(&path, &message, &digest, &policy)?;
        Ok(sig.serialize().to_hex())
    }

    // ---- OpenAMP identity + signing (SWK-1) --------------------------------
    // The canonical OpenAMP enclave key is BIP32 m/5/0 (spec 1.1), matching Ambra
    // (m/2/0 = staker, m/3/0 = SeqDEX HTLC, m/5/0 = OpenAMP). The secret NEVER
    // leaves Rust: signing happens here, deterministically (no aux rand), so
    // signatures are cross-implementation reproducible against Ambra's
    // `openamp_sign_sighash`. This is deliberately NOT the m/3/0 `htlcKeypair` the
    // web wallet reused (WW-1 security bug), and NOT the randomized-aux
    // `Keypair.signSchnorr`.

    fn openamp_keypair(
        &self,
    ) -> Result<lwk_wollet::bitcoin::secp256k1::Keypair, Error> {
        use lwk_wollet::bitcoin::secp256k1::{Keypair, Secp256k1};
        let path = bip32::DerivationPath::from(vec![
            bip32::ChildNumber::Normal { index: 5 },
            bip32::ChildNumber::Normal { index: 0 },
        ]);
        let xprv = self
            .inner
            .derive_xprv(&path)
            .map_err(|e| Error::Generic(e.to_string()))?;
        let secp = Secp256k1::new();
        Ok(Keypair::from_secret_key(&secp, &xprv.private_key))
    }

    /// The wallet's OpenAMP identity: the x-only pubkey of the m/5/0 key, 64-hex.
    /// This is the pubkey registered with openampd (`POST /v1/users`) and the one
    /// the local AID is computed from.
    #[wasm_bindgen(js_name = openampXonlyPubkey)]
    pub fn openamp_xonly_pubkey(&self) -> Result<String, Error> {
        use lwk_wollet::elements::hex::ToHex;
        let keypair = self.openamp_keypair()?;
        let (xonly, _parity) = keypair.x_only_public_key();
        Ok(xonly.serialize().to_hex())
    }

    /// Sign a 32-byte Elements taproot enclave sighash (given as 64-hex) with the
    /// m/5/0 key, returning a 128-hex plain (untagged) BIP340 signature (spec
    /// 0.4(1)). DETERMINISTIC: aux rand is all-zeros, so the signature matches
    /// Ambra byte-for-byte.
    ///
    /// SAFETY: the caller MUST have recomputed this digest itself from the
    /// transaction and prevouts (SWK-6, `enclaveSighash`) and shown the decoded
    /// effects; this method never inspects what it signs (spec 0.4(3)). It is only
    /// reached by the hosted-send / settlement path, never a deep link.
    #[wasm_bindgen(js_name = openampSignSighash)]
    pub fn openamp_sign_sighash(&self, digest_hex: &str) -> Result<String, Error> {
        use lwk_wollet::bitcoin::secp256k1::{Message, Secp256k1};
        use lwk_wollet::elements::hex::{FromHex, ToHex};
        let bytes = Vec::<u8>::from_hex(digest_hex)
            .map_err(|e| Error::Generic(format!("invalid digest hex: {e}")))?;
        let digest: [u8; 32] = bytes
            .try_into()
            .map_err(|_| Error::Generic("digest must be 32 bytes".into()))?;
        let keypair = self.openamp_keypair()?;
        let secp = Secp256k1::new();
        let msg = Message::from_digest(digest);
        let sig = secp.sign_schnorr_no_aux_rand(&msg, &keypair);
        Ok(sig.serialize().to_hex())
    }

    /// The secret of a swap the buyer pays BTC for (restricted assets traded
    /// for on-chain BTC), derived from the m/5/0 key and a per-swap `nonce` (hex,
    /// the wallet's swap id): `tagged_hash("openamp-swap-secret-v1", key || nonce)`,
    /// returned as 64-hex. Deriving it from the seed means a restored wallet can
    /// still claim a swap it had locked bitcoin for. The secret is published on
    /// the chain by the claim; a hash of the key does not reveal the key.
    #[wasm_bindgen(js_name = swapSecret)]
    pub fn swap_secret(&self, nonce_hex: &str) -> Result<String, Error> {
        use lwk_wollet::elements::hex::{FromHex, ToHex};
        let nonce = Vec::<u8>::from_hex(nonce_hex)
            .map_err(|e| Error::Generic(format!("invalid nonce hex: {e}")))?;
        if nonce.is_empty() || nonce.len() > 64 {
            return Err(Error::Generic("the nonce must be 1 to 64 bytes".into()));
        }
        let keypair = self.openamp_keypair()?;
        let mut msg = keypair.secret_bytes().to_vec();
        msg.extend_from_slice(&nonce);
        Ok(lwk_wollet::tagged_hash("openamp-swap-secret-v1", &msg).to_hex())
    }

    /// Sign a TAGGED message with the m/5/0 key (spec 0.4(2)): computes
    /// `tagged_hash(tag, message) = sha256(sha256(tag)||sha256(tag)||message)` then
    /// plain BIP340 over that, returning 128-hex. `message_hex` is the message
    /// bytes as hex (the UTF-8 challenge string for `openamp-challenge-v1`, or the
    /// 32-byte document hash for `openamp-document-v1`).
    ///
    /// This surface can NEVER authorize an enclave spend: it has no raw-digest
    /// mode, and the tagged hash domain-separates it from any transfer sighash.
    /// It refuses every other `openamp-` tag (`check_site_tag`): openampd acts
    /// on those (a co-sign request, a trade's expiry), and a site must not be
    /// able to obtain one.
    #[wasm_bindgen(js_name = openampSignTagged)]
    pub fn openamp_sign_tagged(&self, tag: &str, message_hex: &str) -> Result<String, Error> {
        use lwk_wollet::bitcoin::secp256k1::{Message, Secp256k1};
        use lwk_wollet::elements::hex::{FromHex, ToHex};
        lwk_wollet::openamp::check_site_tag(tag)?;
        let message = Vec::<u8>::from_hex(message_hex)
            .map_err(|e| Error::Generic(format!("invalid message hex: {e}")))?;
        let digest = lwk_wollet::tagged_hash(tag, &message);
        let keypair = self.openamp_keypair()?;
        let secp = Secp256k1::new();
        let msg = Message::from_digest(digest);
        let sig = secp.sign_schnorr_no_aux_rand(&msg, &keypair);
        Ok(sig.serialize().to_hex())
    }

    /// Sign a tagged UTF-8 challenge string directly (convenience over
    /// [`Self::openamp_sign_tagged`] for the common challenge case): the message is
    /// the raw UTF-8 bytes of `challenge` under the `openamp-challenge-v1` tag.
    #[wasm_bindgen(js_name = openampSignChallenge)]
    pub fn openamp_sign_challenge(&self, challenge: &str) -> Result<String, Error> {
        use lwk_wollet::bitcoin::secp256k1::{Message, Secp256k1};
        use lwk_wollet::elements::hex::ToHex;
        let digest = lwk_wollet::tagged_hash(lwk_wollet::TAG_CHALLENGE, challenge.as_bytes());
        let keypair = self.openamp_keypair()?;
        let secp = Secp256k1::new();
        let msg = Message::from_digest(digest);
        let sig = secp.sign_schnorr_no_aux_rand(&msg, &keypair);
        Ok(sig.serialize().to_hex())
    }
}

fn parse_path(path: &str) -> Result<bip32::DerivationPath, Error> {
    use std::str::FromStr;
    Ok(bip32::DerivationPath::from_str(path)?)
}

#[allow(dead_code)]
#[derive(Debug)]
// Used internally to emulate a sync signer for some methods
pub(crate) struct FakeSigner {
    pub(crate) paths: HashMap<bip32::DerivationPath, bip32::Xpub>,
    pub(crate) slip77: slip77::MasterBlindingKey,
}

impl lwk_common::Signer for FakeSigner {
    type Error = String;

    fn sign(&self, _pset: &mut PartiallySignedTransaction) -> Result<u32, Self::Error> {
        unimplemented!()
    }

    fn derive_xpub(&self, path: &bip32::DerivationPath) -> Result<bip32::Xpub, Self::Error> {
        self.paths
            .get(path)
            .cloned()
            .ok_or("Should contain all needed derivations".to_string())
    }

    fn slip77_master_blinding_key(&self) -> Result<slip77::MasterBlindingKey, Self::Error> {
        Ok(self.slip77)
    }

    fn sign_message(
        &self,
        _message: &str,
        _path: &bip32::DerivationPath,
    ) -> Result<MessageSignature, Self::Error> {
        unimplemented!()
    }
}

#[cfg(all(test, target_arch = "wasm32"))]
mod tests {
    use crate::{Bip, Mnemonic, Network, Pset, Signer};
    use lwk_wollet::elements;
    use std::str::FromStr;
    use wasm_bindgen_test::*;

    pub fn regtest_policy_asset() -> elements::AssetId {
        elements::AssetId::from_str(
            "5ac9f65c0efcc4775e0baec4ec03abdde22473cd3cf33c0419ca290e0751b225",
        )
        .unwrap()
    }

    pub fn network_regtest() -> lwk_common::Network {
        let policy_asset = regtest_policy_asset();
        lwk_common::Network::CustomElements(
            lwk_common::ElementsParamsBuilder::new()
                .with_policy_asset(policy_asset.into())
                .build()
                .expect("static"),
        )
    }

    #[wasm_bindgen_test]
    fn electrum_signer() {
        let network = Network::testnet();
        // Electrum's test_electrum_seed_segwit and test_electrum_seed_standard.
        let segwit = "bitter grass shiver impose acquire brush forget axis eager alone wine silver";
        let standard =
            "cycle rocket west magnet parrot shuffle foot correct salt library feed song";
        assert_eq!(
            Signer::electrum_seed_type(segwit).as_deref(),
            Some("segwit")
        );
        assert_eq!(
            Signer::electrum_seed_type(standard).as_deref(),
            Some("standard")
        );
        assert_eq!(Signer::electrum_seed_type("abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"), None);

        let signer = Signer::from_electrum_seed(segwit, "", &network).unwrap();
        assert_eq!(signer.electrum_type().as_deref(), Some("segwit"));
        assert!(signer.mnemonic().is_err());
        let fingerprint = signer.fingerprint().unwrap();
        let keyorigin = signer.electrum_keyorigin_xpub().unwrap();
        assert!(keyorigin.starts_with(&format!("[{fingerprint}/0h]tpub")));
        let desc = signer.wpkh_slip77_descriptor().unwrap().to_string();
        // The descriptor spells the hardened step 0' where the key origin spells it 0h.
        let keyorigin = keyorigin.replace("/0h]", "/0']");
        assert!(
            desc.contains(&format!("elwpkh({keyorigin}/<0;1>/*)")),
            "{desc}"
        );

        let standard = Signer::from_electrum_seed(standard, "", &network).unwrap();
        assert!(standard.wpkh_slip77_descriptor().is_err());
        assert!(standard.electrum_keyorigin_xpub().is_err());
    }

    #[wasm_bindgen_test]
    fn signer() {
        let mnemonic_str =  "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
        let mnemonic = Mnemonic::new(mnemonic_str).unwrap();
        let network: crate::Network = network_regtest().into();

        let signer = Signer::new(&mnemonic, &network).unwrap();

        let pset_string =
            include_str!("../../lwk_jade/test_data/pset_to_be_signed.base64").to_string();
        let pset = Pset::new(&pset_string).unwrap();

        let signed_pset = signer.sign(pset.clone()).unwrap();

        assert_ne!(pset, signed_pset);

        assert_eq!(signer.get_master_xpub().unwrap().fingerprint(), "73c5da0a");

        assert_eq!(signer.keyorigin_xpub(&Bip::bip49()).unwrap(), "[73c5da0a/49h/1h/0h]tpubDD7tXK8KeQ3YY83yWq755fHY2JW8Ha8Q765tknUM5rSvjPcGWfUppDFMpQ1ScziKfW3ZNtZvAD7M3u7bSs7HofjTD3KP3YxPK7X6hwV8Rk2");

        assert_eq!(signer.keyorigin_xpub(&Bip::bip86()).unwrap(), "[73c5da0a/86h/1h/0h]tpubDDfvzhdVV4unsoKt5aE6dcsNsfeWbTgmLZPi8LQDYU2xixrYemMfWJ3BaVneH3u7DBQePdTwhpybaKRU95pi6PMUtLPBJLVQRpzEnjfjZzX");

        assert_eq!(signer.mnemonic().unwrap(), mnemonic);
        assert_eq!(signer.electrum_type(), None);

        assert_eq!(signer.sign_message("Hello, world!").unwrap(), "Hwlg40qLYZXEj9AoA3oZpfJMJPxaXzBL0+siHAJRhTIvSFiwSdtCsqxqB7TxgWfhqIr/YnGE4nagWzPchFJElTo=");

        // The staking signature must recover to the STAKING key, not the master
        // one: proving control of the wrong key would let a wallet claim a
        // stake it does not own, or fail to claim one it does.
        let staker_sig = signer.sign_message_with_staker_key("Hello, world!").unwrap();
        assert_ne!(staker_sig, signer.sign_message("Hello, world!").unwrap());
        let parsed = lwk_wollet::bitcoin::sign_message::MessageSignature::from_base64(&staker_sig)
            .expect("staker signature parses");
        let secp = lwk_wollet::bitcoin::secp256k1::Secp256k1::new();
        let digest = lwk_wollet::bitcoin::sign_message::signed_msg_hash("Hello, world!");
        let recovered = parsed
            .recover_pubkey(&secp, digest)
            .expect("staker signature recovers");
        assert_eq!(recovered.to_string(), signer.staker_public_key().unwrap());

        // Test BIP85 derivation
        assert_eq!(
            signer.derive_bip85_mnemonic(0, 12).unwrap().to_string(),
            "prosper short ramp prepare exchange stove life snack client enough purpose fold"
        );

        assert_eq!(signer.derive_bip85_mnemonic(0, 24).unwrap().to_string(), "stick exact spice sock filter ginger museum horse kit multiply manual wear grief demand derive alert quiz fault december lava picture immune decade jaguar");

        assert_ne!(
            signer.derive_bip85_mnemonic(0, 12).unwrap().to_string(),
            signer.derive_bip85_mnemonic(1, 12).unwrap().to_string()
        );

        assert_eq!(
            signer.derive_bip85_mnemonic(0, 12).unwrap().to_string(),
            signer.derive_bip85_mnemonic(0, 12).unwrap().to_string()
        );
    }
}

fn refused(j: serde_json::Value) -> Error {
    Error::Generic(serde_json::json!({ "refusal": j }).to_string())
}

fn sign_error(e: lwk_signer::SignError) -> Error {
    match e {
        lwk_signer::SignError::SighashRefused(r) => refused(crate::wollet::refusal_json(
            r.code(),
            Some(r.input()),
            Some(r.sighash()),
            None,
            r.to_string(),
        )),
        e => Error::from(e),
    }
}

/// `signScoped` of either signer: the scope read again on the PSET with its key origins taken
/// off must give `shown_digest`; the wallet's own origins are added and `sign` signs exactly the
/// coins the scope names, or nothing is returned.
pub(crate) fn sign_scoped_with(
    wollet: &crate::Wollet,
    pset: &Pset,
    allow_sighash: Vec<String>,
    shown_digest: &str,
    sign: impl FnOnce(
        &mut PartiallySignedTransaction,
        &[usize],
        &[u32],
    ) -> Result<u32, lwk_signer::SignError>,
) -> Result<Pset, Error> {
    let allowed = crate::wollet::allowed_sighash(&allow_sighash).map_err(refused)?;
    let w: &lwk_wollet::Wollet = wollet.as_ref();
    let mut p: PartiallySignedTransaction = pset.clone().into();
    lwk_wollet::strip_key_origins(&mut p);
    let scope = w
        .signing_scope(&p, &allowed)
        .map_err(|r| refused(crate::wollet::scope_refusal_json(&r)))?;
    if scope.digest != shown_digest {
        return Err(refused(crate::wollet::refusal_json(
            "digest-mismatch",
            None,
            None,
            None,
            "the PSET does not give the reading shown; nothing is signed".to_string(),
        )));
    }
    w.add_details(&mut p)?;
    let only: Vec<usize> = scope.signed.iter().map(|c| c.index).collect();
    let added = sign(&mut p, &only, &allowed).map_err(sign_error)?;
    if added as usize != only.len() {
        return Err(refused(crate::wollet::refusal_json(
            "not-all-signed",
            None,
            None,
            None,
            "not every coin of the reading could be signed; nothing is returned".to_string(),
        )));
    }
    lwk_wollet::strip_key_origins(&mut p);
    Ok(p.into())
}

/// `signOwn` of either signer: `sign` signs only the inputs that spend the wallet's unspent
/// coins (`lwk_wollet::Wollet::own_inputs`).
pub(crate) fn sign_own_with(
    wollet: &crate::Wollet,
    pset: Pset,
    allow_sighash: Vec<String>,
    sign: impl FnOnce(
        &mut PartiallySignedTransaction,
        &[usize],
        &[u32],
    ) -> Result<u32, lwk_signer::SignError>,
) -> Result<Pset, Error> {
    let allowed = crate::wollet::allowed_sighash(&allow_sighash).map_err(refused)?;
    let w: &lwk_wollet::Wollet = wollet.as_ref();
    let mut p: PartiallySignedTransaction = pset.into();
    let own = w
        .own_inputs(&p)
        .map_err(|r| refused(crate::wollet::scope_refusal_json(&r)))?;
    w.add_details(&mut p)?;
    let added = sign(&mut p, &own, &allowed).map_err(sign_error)?;
    if added == 0 {
        return Err(Error::Generic("No signature added".to_string()));
    }
    Ok(p.into())
}
