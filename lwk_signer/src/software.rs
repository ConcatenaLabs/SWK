use bip39::Mnemonic;
use elements_miniscript::{
    bitcoin::{
        self,
        bip32::DerivationPath,
        hashes::{sha512, HashEngine, Hmac, HmacEngine},
        secp256k1::Message,
        sign_message::{MessageSignature, MessageSignatureError},
        PrivateKey,
    },
    elements::{
        bitcoin::{
            bip32::{self, Fingerprint, Xpriv, Xpub},
            Network,
        },
        hashes::Hash,
        pset::PartiallySignedTransaction,
        schnorr::TapTweak,
        secp256k1_zkp::{All, Secp256k1},
        sighash::SighashCache,
        EcdsaSighashType, SchnorrSig, SchnorrSighashType,
    },
    elementssig_to_rawsig,
    psbt::{PsbtExt, PsbtSighashMsg},
    slip77::MasterBlindingKey,
};
use lwk_common::{get_genesis_hash, Signer};

use crate::electrum::{electrum_seed, electrum_seed_type, ElectrumSeedType};

/// Possible errors when signing with the software signer [`SwSigner`]
#[derive(thiserror::Error, Debug)]
#[allow(missing_docs)]
pub enum SignError {
    #[error(transparent)]
    Pset(#[from] elements_miniscript::elements::pset::Error),

    #[error(transparent)]
    ElementsEncode(#[from] elements_miniscript::elements::encode::Error),

    #[error(transparent)]
    Sighash(#[from] elements_miniscript::psbt::SighashError),

    #[error(transparent)]
    PsetParse(#[from] elements_miniscript::elements::pset::ParseError),

    #[error(transparent)]
    Bip32(#[from] bip32::Error),

    #[error("Cannot derive slip77 key (mnemonic/seed not available)")]
    DeterministicSlip77NotAvailable,

    #[error("Cannot derive BIP85 mnemonic (mnemonic/seed not available)")]
    Bip85MnemonicNotAvailable,

    #[error("BIP85 derivation failed: {0}")]
    Bip85Derivation(String),

    /// An input this signer would sign asks for a signature hash type it does not make
    /// ([`lwk_common::sighash_refusal`]; [`lwk_common::SighashRefusal::code`] names which)
    #[error("{0}")]
    SighashRefused(lwk_common::SighashRefusal),

    /// An input of the PSET gives its previous output only as the whole previous transaction,
    /// and its output index (flag bits included) is past that transaction's outputs: no signature
    /// hash can be computed, for any input
    #[error("input {input}: the previous transaction given has no output {index}")]
    PreviousOutputMissing { input: usize, index: u32 },

    /// A scoped call was handed an input index the PSET does not have
    #[error("input {index} was named to be signed, but the PSET has {inputs} inputs")]
    InputIndexOutOfRange { index: usize, inputs: usize },
}

/// The indices a scoped call was handed must be inputs of the PSET.
fn check_named_inputs(
    pset: &PartiallySignedTransaction,
    only: Option<&[usize]>,
) -> Result<(), SignError> {
    let inputs = pset.inputs().len();
    match only.and_then(|o| o.iter().find(|i| **i >= inputs)) {
        Some(index) => Err(SignError::InputIndexOutOfRange {
            index: *index,
            inputs,
        }),
        None => Ok(()),
    }
}

/// [`lwk_common::check_previous_outputs`], as this signer's error.
fn check_previous_outputs(pset: &PartiallySignedTransaction) -> Result<(), SignError> {
    match lwk_common::check_previous_outputs(pset) {
        Err(lwk_common::Error::PreviousOutputMissing { input, index }) => {
            Err(SignError::PreviousOutputMissing { input, index })
        }
        _ => Ok(()),
    }
}

/// Possible errors when creating a new software signer [`SwSigner`]
#[derive(thiserror::Error, Debug)]
pub enum NewError {
    /// Error parsing the mnemonic
    #[error(transparent)]
    Bip39(#[from] bip39::Error),

    /// Error deriving the extended private key
    #[error(transparent)]
    Bip32(#[from] bip32::Error),

    /// The phrase is not an Electrum seed
    #[error("Not an Electrum seed")]
    NotElectrumSeed,

    /// The Electrum seed is of a type this signer cannot stand for alone
    #[error("Electrum {0} seeds are not supported")]
    UnsupportedElectrumSeed(&'static str),
}

/// Options for ECDSA signing
#[derive(Clone, Debug, Default)]
enum EcdsaSignOpt {
    /// Create signature with low r
    #[default]
    LowR,

    /// Create signatures without grinding the nonce
    NoGrind,
}

/// A software signer
#[derive(Clone)]
pub struct SwSigner {
    pub(crate) xprv: Xpriv,
    pub(crate) secp: Secp256k1<All>, // could be sign only, but it is likely the caller already has the All context.
    pub(crate) mnemonic: Option<Mnemonic>,
    seed: Option<[u8; 64]>,
    electrum_seed_type: Option<ElectrumSeedType>,
    ecdsa_sign_opt: EcdsaSignOpt,
}

impl core::fmt::Debug for SwSigner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Signer({})", self.fingerprint())
    }
}

impl SwSigner {
    /// Creates a new software signer from the given mnemonic.
    ///
    /// Takes also a flag if the network is mainnet so that generated extended keys are in the
    /// correct form xpub/tpub (there is no need to discriminate between regtest and testnet)
    pub fn new(mnemonic: &str, is_mainnet: bool) -> Result<Self, NewError> {
        let secp = Secp256k1::new();
        let mnemonic: Mnemonic = mnemonic.parse()?;
        let seed = mnemonic.to_seed("");

        let network = if is_mainnet {
            bitcoin::Network::Bitcoin
        } else {
            bitcoin::Network::Testnet
        };

        let xprv = Xpriv::new_master(network, &seed)?;

        Ok(Self {
            xprv,
            secp,
            mnemonic: Some(mnemonic),
            seed: Some(seed),
            electrum_seed_type: None,
            ecdsa_sign_opt: EcdsaSignOpt::default(),
        })
    }

    /// Creates a new software signer from an Electrum seed phrase (Electrum 2.0 and later).
    ///
    /// The master key comes from the Electrum BIP32 seed, so the signer holds no BIP39
    /// mnemonic. Only the single-signature types are accepted: `standard` (addresses at
    /// `m/0/i`, `m/1/i`) and `segwit` (at `m/0'/0/i`, `m/0'/1/i`); see
    /// [`ElectrumSeedType::account_path`]. 2FA seeds are refused, as their wallets need a
    /// cosigner.
    pub fn from_electrum_seed(
        phrase: &str,
        passphrase: &str,
        is_mainnet: bool,
    ) -> Result<Self, NewError> {
        let seed_type = electrum_seed_type(phrase).ok_or(NewError::NotElectrumSeed)?;
        if seed_type.account_path().is_none() {
            return Err(NewError::UnsupportedElectrumSeed(seed_type.as_str()));
        }
        let seed = electrum_seed(phrase, passphrase);

        let network = if is_mainnet {
            bitcoin::Network::Bitcoin
        } else {
            bitcoin::Network::Testnet
        };

        let xprv = Xpriv::new_master(network, &seed)?;

        Ok(Self {
            xprv,
            secp: Secp256k1::new(),
            mnemonic: None,
            seed: Some(seed),
            electrum_seed_type: Some(seed_type),
            ecdsa_sign_opt: EcdsaSignOpt::default(),
        })
    }

    /// The Electrum seed type, if the signer was created with [`Self::from_electrum_seed`]
    pub fn electrum_seed_type(&self) -> Option<ElectrumSeedType> {
        self.electrum_seed_type
    }

    /// Return true if the signer is for mainnet. There is no need to discriminate between regtest and testnet.
    pub fn is_mainnet(&self) -> bool {
        self.xprv.network == bitcoin::NetworkKind::Main
    }

    /// Create a new software signer from a random mnemonic
    pub fn random(is_mainnet: bool) -> Result<(Self, Mnemonic), NewError> {
        let mnemonic = Mnemonic::generate(12)?;
        Ok((SwSigner::new(&mnemonic.to_string(), is_mainnet)?, mnemonic))
    }

    /// Create a new software signer from a given extended private key
    pub fn from_xprv(xprv: Xpriv) -> Self {
        Self {
            xprv,
            secp: Secp256k1::new(),
            mnemonic: None,
            seed: None,
            electrum_seed_type: None,
            ecdsa_sign_opt: EcdsaSignOpt::default(),
        }
    }

    /// Produce "low R" ECDSA signatures (default and recommended option)
    pub fn set_ecdsa_sign_low_r(&mut self) {
        self.ecdsa_sign_opt = EcdsaSignOpt::LowR;
    }

    /// Produce no grind "R" in ECDSA signatures
    pub fn set_ecdsa_sign_no_grind(&mut self) {
        self.ecdsa_sign_opt = EcdsaSignOpt::NoGrind;
    }

    /// Return the extended public key of the signer
    pub fn xpub(&self) -> Xpub {
        Xpub::from_priv(&self.secp, &self.xprv)
    }

    /// Return the seed of the signer if it has been initialized with a mnemonic or an Electrum
    /// seed (can't provide the seed if initialized with xprv)
    pub fn seed(&self) -> Option<[u8; 64]> {
        self.seed
    }

    /// Return the mnemonic of the signer if it has been initialized with the mnemonic (can't provide the mnemonic if initialized with xprv)
    pub fn mnemonic(&self) -> Option<Mnemonic> {
        self.mnemonic.clone()
    }

    /// Return the fingerprint of the signer (4 bytes)
    pub fn fingerprint(&self) -> Fingerprint {
        self.xprv.fingerprint(&self.secp)
    }

    /// Derive an xprv from the master, path can contains hardened derivations.
    pub fn derive_xprv(&self, path: &DerivationPath) -> Result<Xpriv, SignError> {
        Ok(self.xprv.derive_priv(&self.secp, path)?)
    }

    /// Derive a BIP85 mnemonic from the signer's mnemonic.
    ///
    /// This method uses BIP85 to deterministically derive a new mnemonic from the signer's
    /// master mnemonic. The derived mnemonic can be used for creating separate wallets
    /// while maintaining deterministic derivation from the original seed.
    ///
    /// # Arguments
    /// * `index` - The index for the derived mnemonic (0-based)
    /// * `word_count` - The number of words in the derived mnemonic (12 or 24)
    ///
    /// # Returns
    /// * `Ok(Mnemonic)` - The derived BIP85 mnemonic
    /// * `Err(SignError::Bip85MnemonicNotAvailable)` - If the signer was not initialized with a mnemonic
    /// * `Err(SignError::Bip85Derivation)` - If BIP85 derivation fails
    ///
    /// # Example
    /// ```rust
    /// use lwk_signer::SwSigner;
    ///
    /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// let signer = SwSigner::new("abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about", false)?;
    /// let derived_mnemonic = signer.derive_bip85_mnemonic(0, 12)?;
    /// println!("Derived mnemonic: {}", derived_mnemonic);
    /// # Ok(())
    /// # }
    /// ```
    pub fn derive_bip85_mnemonic(
        &self,
        index: u32,
        word_count: u32,
    ) -> Result<Mnemonic, SignError> {
        // Check if we have a mnemonic available
        let _mnemonic = self
            .mnemonic
            .as_ref()
            .ok_or_else(|| SignError::Bip85MnemonicNotAvailable)?;

        // Convert the elements Xpriv to a standard bitcoin Xpriv for BIP85
        let seed = self
            .seed()
            .ok_or_else(|| SignError::Bip85MnemonicNotAvailable)?;

        // Create a standard bitcoin Xpriv from the seed
        let bitcoin_xprv = bitcoin::bip32::Xpriv::new_master(bitcoin::Network::Bitcoin, &seed)
            .map_err(|e| SignError::Bip85Derivation(format!("Failed to create Xpriv: {e}")))?;

        // Implement BIP85 derivation directly
        let derived_mnemonic = Self::bip85_derive_mnemonic(&bitcoin_xprv, index, word_count)?;

        Ok(derived_mnemonic)
    }

    /// Internal BIP85 mnemonic derivation implementation
    fn bip85_derive_mnemonic(
        xprv: &bitcoin::bip32::Xpriv,
        index: u32,
        word_count: u32,
    ) -> Result<Mnemonic, SignError> {
        // BIP85 constants
        const BIP85_PURPOSE: u32 = 83696968; // "m/83696968'"
        const BIP85_APPLICATION_39: u32 = 39; // BIP39 application
        const BIP85_ENTROPY_HMAC_KEY: &[u8] = b"bip-entropy-from-k";

        // Validate word count
        if word_count != 12 && word_count != 24 {
            return Err(SignError::Bip85Derivation(
                "Word count must be 12 or 24".to_string(),
            ));
        }

        // Derive the BIP85 path: m/83696968'/39'/language'/word_count'/index'
        let language = 0; // English
        let path = [
            BIP85_PURPOSE,        // hardened
            BIP85_APPLICATION_39, // hardened
            language,             // hardened
            word_count,           // hardened
            index,                // hardened
        ];

        // Convert path to DerivationPath
        let child_numbers: Result<Vec<_>, _> = path
            .iter()
            .map(|&i| bitcoin::bip32::ChildNumber::from_hardened_idx(i))
            .collect();
        let child_numbers = child_numbers
            .map_err(|e| SignError::Bip85Derivation(format!("Path creation failed: {e}")))?;
        let derivation_path = bitcoin::bip32::DerivationPath::from(child_numbers);

        // Derive the key using the path
        let derived_key = xprv
            .derive_priv(&bitcoin::secp256k1::Secp256k1::new(), &derivation_path)
            .map_err(|e| SignError::Bip85Derivation(format!("Key derivation failed: {e}")))?;

        // HMAC-SHA512 the derived private key with the fixed BIP85 key
        let mut hmac_engine = HmacEngine::<sha512::Hash>::new(BIP85_ENTROPY_HMAC_KEY);

        // Use the private key bytes (excluding the first byte which is the network prefix)
        let priv_key_bytes = &derived_key.private_key.secret_bytes();
        hmac_engine.input(priv_key_bytes);
        let hmac_result = Hmac::<sha512::Hash>::from_engine(hmac_engine);

        // Extract the appropriate amount of entropy based on word count
        let entropy_len = if word_count == 12 { 16 } else { 32 }; // 128 or 256 bits
        let entropy = &hmac_result.to_byte_array()[..entropy_len];

        // Create mnemonic from entropy
        let mnemonic = Mnemonic::from_entropy(entropy)
            .map_err(|e| SignError::Bip85Derivation(format!("Mnemonic creation failed: {e}")))?;

        Ok(mnemonic)
    }
}

#[allow(dead_code)]
fn verify(
    secp: &Secp256k1<All>,
    address: &bitcoin::Address,
    message: &str,
    signature: &MessageSignature,
) -> Result<bool, MessageSignatureError> {
    let msg_hash = bitcoin::sign_message::signed_msg_hash(message);
    signature.is_signed_by_address(secp, address, msg_hash)
}

#[allow(dead_code)]
fn p2pkh(xpub: &Xpub) -> bitcoin::Address {
    let bitcoin_pubkey = bitcoin::PublicKey::new(xpub.public_key);
    bitcoin::Address::p2pkh(bitcoin_pubkey, xpub.network)
}

impl SwSigner {
    /// Sign as [`Signer::sign`] does, limited to the inputs in `only` (all of them when `None`),
    /// with the hash types `allowed` lists besides `default` and `all`. This is how a caller opts
    /// in to a type that leaves part of the transaction free (`single`, `all|anyonecanpay`,
    /// `single|anyonecanpay`): [`Signer::sign`] lists none. `None` allows all three, so it is not
    /// for a PSET someone else built. An index in `only` the PSET does not have is refused
    /// ([`SignError::InputIndexOutOfRange`]), signing nothing; an index named twice is signed
    /// once.
    ///
    /// Nothing is signed when any input it would sign asks for a type it refuses
    /// ([`lwk_common::sighash_refusal`]): the error names the input and the type.
    ///
    /// `none` in any combination, and `single` on an input with no output at its index, are refused
    /// for every caller: such a signature covers no output. So are a type with the rangeproof flag
    /// and one that is not defined. A builder whose script needs one computes the signature hash itself
    /// (`elements_miniscript::psbt::PsbtExt::sighash_msg`) and signs it with a key from
    /// [`SwSigner::derive_xprv`], outside this signer.
    pub fn sign_filtered(
        &self,
        pset: &mut PartiallySignedTransaction,
        only: Option<&[usize]>,
        allowed: Option<&[u32]>,
    ) -> Result<u32, SignError> {
        check_named_inputs(pset, only)?;
        let wanted = |i: usize| only.map(|o| o.contains(&i)).unwrap_or(true);
        let tx = pset.extract_tx()?;
        let mut sighash_cache = SighashCache::new(&tx);
        let mut signature_added = 0;

        let genesis_hash = get_genesis_hash(pset);

        let signer_fingerprint = self.fingerprint();
        let mut messages = vec![];
        for (i, inp) in pset.inputs().iter().enumerate() {
            // computing all the messages to sign
            // since the pset is borrowed, we can't do this action in a inputs_mut() for loop
            let is_taproot = inp
                .witness_utxo
                .as_ref()
                .map(|o| o.script_pubkey.is_v1_p2tr())
                .unwrap_or(false);

            let mine = if is_taproot {
                inp.tap_key_origins
                    .values()
                    .any(|(_, (fp, _))| fp == &signer_fingerprint)
            } else {
                inp.bip32_derivation
                    .values()
                    .any(|(fp, _)| fp == &signer_fingerprint)
            };

            let mine = mine && wanted(i);
            if mine {
                let t = inp
                    .sighash_type
                    .map(|h| h.to_u32())
                    .unwrap_or(if is_taproot { 0x00 } else { 0x01 });
                if let Some(r) = lwk_common::sighash_refusal(i, t, tx.output.len(), allowed) {
                    return Err(SignError::SighashRefused(r));
                }
            }
            #[allow(clippy::disallowed_methods)] // guarded: check_previous_outputs runs first
            let msg = if mine {
                check_previous_outputs(pset)?;
                Some(pset.sighash_msg(i, &mut sighash_cache, None, genesis_hash)?)
            } else {
                None
            };
            messages.push((msg, is_taproot));
        }

        for (input, (msg, is_taproot)) in pset.inputs_mut().iter_mut().zip(messages) {
            let msg = match msg {
                None => continue,
                Some(m) => m,
            };

            if is_taproot {
                for (pubkey, (_, (fingerprint, derivation_path))) in input.tap_key_origins.iter() {
                    if fingerprint == &signer_fingerprint {
                        let derived = self.xprv.derive_priv(&self.secp, derivation_path)?;
                        let keypair = derived.to_keypair(&self.secp);

                        let (x_only_pubkey, _) = bitcoin::XOnlyPublicKey::from_keypair(&keypair);

                        if input.tap_internal_key != Some(x_only_pubkey)
                            || input.tap_key_sig.is_some()
                            || &x_only_pubkey != pubkey
                        {
                            continue;
                        }

                        if let PsbtSighashMsg::TapSighash(hash) = msg {
                            let msg = Message::from_digest(hash.to_byte_array());

                            let tweaked_keypair =
                                keypair.tap_tweak(&self.secp, input.tap_merkle_root);

                            let sig = self.secp.sign_schnorr(&msg, &tweaked_keypair.to_inner());
                            let hash_ty = input
                                .sighash_type
                                .and_then(|h| h.schnorr_hash_ty())
                                .unwrap_or(SchnorrSighashType::Default);

                            input.tap_key_sig = Some(SchnorrSig { sig, hash_ty });
                            signature_added += 1;
                        }
                    }
                }
            } else {
                let hash_ty = input
                    .sighash_type
                    .map(|h| h.ecdsa_hash_ty().unwrap_or(EcdsaSighashType::All))
                    .unwrap_or(EcdsaSighashType::All);
                for (want_public_key, (fingerprint, derivation_path)) in
                    input.bip32_derivation.iter()
                {
                    if &signer_fingerprint == fingerprint {
                        let ext_derived = self.xprv.derive_priv(&self.secp, derivation_path)?;
                        let private_key =
                            PrivateKey::new(ext_derived.private_key, Network::Bitcoin);
                        let public_key = private_key.public_key(&self.secp);
                        if want_public_key == &public_key {
                            let sig = match self.ecdsa_sign_opt {
                                EcdsaSignOpt::LowR => self
                                    .secp
                                    .sign_ecdsa_low_r(&msg.to_secp_msg(), &private_key.inner),
                                EcdsaSignOpt::NoGrind => {
                                    self.secp.sign_ecdsa(&msg.to_secp_msg(), &private_key.inner)
                                }
                            };
                            let sig = elementssig_to_rawsig(&(sig, hash_ty));

                            let inserted = input.partial_sigs.insert(public_key, sig);
                            if inserted.is_none() {
                                signature_added += 1;
                            }
                        }
                    }
                }
            }
        }

        Ok(signature_added)
    }
}

impl Signer for SwSigner {
    type Error = SignError;

    /// Signs every input the signer can, with `default` and `all` only. The hash type is the
    /// PSET's to name, so any other is refused, signing nothing; a caller that wants one lists it
    /// in [`SwSigner::sign_filtered`].
    fn sign(&self, pset: &mut PartiallySignedTransaction) -> Result<u32, Self::Error> {
        self.sign_filtered(pset, None, Some(&[]))
    }

    fn derive_xpub(&self, path: &DerivationPath) -> Result<Xpub, Self::Error> {
        let derived = self.xprv.derive_priv(&self.secp, path)?;
        Ok(Xpub::from_priv(&self.secp, &derived))
    }

    fn slip77_master_blinding_key(&self) -> Result<MasterBlindingKey, Self::Error> {
        let seed = self
            .seed()
            .ok_or_else(|| SignError::DeterministicSlip77NotAvailable)?;
        Ok(MasterBlindingKey::from_seed(&seed[..]))
    }

    fn sign_message(
        &self,
        message: &str,
        path: &DerivationPath,
    ) -> Result<MessageSignature, Self::Error> {
        let digest = bitcoin::sign_message::signed_msg_hash(message);
        let message = Message::from_digest_slice(digest.as_ref()).expect("digest is 32");
        let derived = self.xprv.derive_priv(&self.secp, path)?;
        let signature = self
            .secp
            .sign_ecdsa_recoverable(&message, &derived.private_key);
        let signature = MessageSignature {
            signature,
            compressed: true,
        };
        Ok(signature)
    }
}

#[cfg(feature = "amp0")]
impl lwk_common::Amp0Signer for SwSigner {}

/// Whether the script of `input`'s `witness_utxo` commits to `pk`: the key's P2WPKH or
/// P2SH-P2WPKH, or a P2WSH, P2SH-P2WSH or legacy P2SH whose witness or redeem script (in the
/// PSET, matching the script's hash) holds the key. An input with no `witness_utxo` does not.
///
/// A signature binds the script code computed from what the PSET presents. Under a script that
/// does not commit to the key (one anyone can spend, say) the key's signature serves only to be
/// moved onto a coin that does, and a wallet's reading of the PSET does not see that coin.
fn script_binds_key(
    input: &elements_miniscript::elements::pset::Input,
    pk: &bitcoin::PublicKey,
) -> bool {
    use elements_miniscript::elements::{script::Instruction, Address, AddressParams, Script};
    let Some(spk) = input.witness_utxo.as_ref().map(|o| &o.script_pubkey) else {
        return false;
    };
    let params = &AddressParams::ELEMENTS;
    let holds = |s: &Script| {
        let key = pk.to_bytes();
        s.instructions()
            .any(|i| matches!(i, Ok(Instruction::PushBytes(b)) if b == key.as_slice()))
    };
    let wsh_binds = |wsh: &Script| {
        input
            .witness_script
            .as_ref()
            .is_some_and(|ws| &Address::p2wsh(ws, None, params).script_pubkey() == wsh && holds(ws))
    };
    if spk == &Address::p2wpkh(pk, None, params).script_pubkey()
        || spk == &Address::p2shwpkh(pk, None, params).script_pubkey()
    {
        return true;
    }
    if spk.is_v0_p2wsh() {
        return wsh_binds(spk);
    }
    if spk.is_p2sh() {
        return input.redeem_script.as_ref().is_some_and(|rs| {
            &Address::p2sh(rs, None, params).script_pubkey() == spk
                && if rs.is_v0_p2wsh() {
                    wsh_binds(rs)
                } else {
                    holds(rs)
                }
        });
    }
    false
}

/// Sign a PSET with a given secret key, every input it can: an input is signed when the key's
/// public key is listed in its `bip32_derivation`, it has a `witness_utxo`, and that output's
/// script commits to the key ([`script_binds_key`]): the key's P2WPKH or P2SH-P2WPKH, or a P2WSH,
/// P2SH-P2WSH or legacy P2SH whose script (in the PSET, matching the hash) holds the key. A
/// listed key under bare P2PKH or P2PK, or under any other script, is left unsigned.
///
/// This signer knows no wallet: it signs such an input whatever a wallet's reading of the PSET
/// made of it, including one the reading shows as nobody's (a key at an index the wallet never
/// derived, written beside another fingerprint and path). An app that shows a reading signs with
/// [`sign_with_seckey_filtered`], given the inputs that reading named.
///
/// The kit's hash-type rule applies as it does to [`Signer::sign`] ([`lwk_common::sighash_refusal`]
/// with an empty list of allowed types): any type but `default` and `all` is refused, and nothing is
/// signed. A caller that wants another lists it in [`sign_with_seckey_filtered`].
pub fn sign_with_seckey(
    seckey: bitcoin::secp256k1::SecretKey,
    pset: &mut PartiallySignedTransaction,
) -> Result<u32, SignError> {
    sign_with_seckey_filtered(seckey, pset, None, Some(&[]))
}

/// [`sign_with_seckey`] limited to the inputs at the indices in `only` (every input it can, when
/// `None`), with the hash types besides `all` listed in `allowed` accepted as
/// [`SwSigner::sign_filtered`] accepts them. An input outside `only` is not signed, whatever it
/// is presented under. An index in `only` the PSET does not have is refused
/// ([`SignError::InputIndexOutOfRange`]), signing nothing; an index named twice is signed once.
pub fn sign_with_seckey_filtered(
    seckey: bitcoin::secp256k1::SecretKey,
    pset: &mut PartiallySignedTransaction,
    only: Option<&[usize]>,
    allowed: Option<&[u32]>,
) -> Result<u32, SignError> {
    check_named_inputs(pset, only)?;
    let wanted = |i: usize| only.map(|o| o.contains(&i)).unwrap_or(true);
    // TODO: share code with fn.sign above
    let secp = Secp256k1::new();
    let signing_pk = seckey.public_key(&secp);
    let signing_pk = bitcoin::key::PublicKey::new(signing_pk);

    let tx = pset.extract_tx()?;
    // The kit's hash-type rule: nothing is signed when an input this would sign asks for a type
    // it refuses.
    let signs = |i: usize, input: &elements_miniscript::elements::pset::Input| {
        wanted(i)
            && script_binds_key(input, &signing_pk)
            && input.bip32_derivation.contains_key(&signing_pk)
    };
    for (i, input) in pset.inputs().iter().enumerate() {
        if signs(i, input) {
            let t = input.sighash_type.map(|h| h.to_u32()).unwrap_or(0x01);
            if let Some(r) = lwk_common::sighash_refusal(i, t, tx.output.len(), allowed) {
                return Err(SignError::SighashRefused(r));
            }
        }
    }
    let mut sighash_cache = SighashCache::new(&tx);
    let mut signature_added = 0;
    let genesis_hash = elements_miniscript::elements::BlockHash::all_zeros();
    // A signature hash only for the inputs this signs, each checked to have its previous output.
    let mut messages = vec![];
    for (i, input) in pset.inputs().iter().enumerate() {
        #[allow(clippy::disallowed_methods)] // guarded: check_previous_outputs runs first
        let msg = if signs(i, input) {
            check_previous_outputs(pset)?;
            Some(
                pset.sighash_msg(i, &mut sighash_cache, None, genesis_hash)?
                    .to_secp_msg(),
            )
        } else {
            None
        };
        messages.push(msg);
    }

    for (input, msg) in pset.inputs_mut().iter_mut().zip(messages) {
        let hash_ty = input
            .sighash_type
            .map(|h| h.ecdsa_hash_ty().unwrap_or(EcdsaSighashType::All))
            .unwrap_or(EcdsaSighashType::All);
        let Some(msg) = msg else {
            continue;
        };
        for pk in input.bip32_derivation.keys() {
            if pk == &signing_pk {
                let sig = secp.sign_ecdsa_low_r(&msg, &seckey);
                let sig = elementssig_to_rawsig(&(sig, hash_ty));

                let inserted = input.partial_sigs.insert(signing_pk, sig);
                if inserted.is_none() {
                    signature_added += 1;
                }
            }
        }
    }

    Ok(signature_added)
}

#[cfg(test)]
mod tests {
    use elements_miniscript::elements::hex::ToHex;

    use super::*;

    #[test]
    fn electrum_seed_signer() {
        use bitcoin::{Address, CompressedPublicKey};
        use std::str::FromStr;

        // Electrum's test_electrum_seed_* in tests/test_wallet_vertical.py: the first
        // receive and change address of each wallet.
        let addr = |signer: &SwSigner, path: &str, segwit: bool| {
            let path = DerivationPath::from_str(path).unwrap();
            let pk = signer.derive_xpub(&path).unwrap().public_key;
            if segwit {
                Address::p2wpkh(&CompressedPublicKey(pk), bitcoin::Network::Bitcoin).to_string()
            } else {
                Address::p2pkh(CompressedPublicKey(pk), bitcoin::Network::Bitcoin).to_string()
            }
        };

        let standard = SwSigner::from_electrum_seed(
            "cycle rocket west magnet parrot shuffle foot correct salt library feed song",
            "",
            true,
        )
        .unwrap();
        assert_eq!(
            standard.electrum_seed_type(),
            Some(ElectrumSeedType::Standard)
        );
        assert_eq!(standard.xpub().to_string(), "xpub661MyMwAqRbcFWohJWt7PHsFEJfZAvw9ZxwQoDa4SoMgsDDM1T7WK3u9E4edkC4ugRnZ8E4xDZRpk8Rnts3Nbt97dPwT52CwBdDWroaZf8U");
        assert_eq!(
            addr(&standard, "m/0/0", false),
            "1NNkttn1YvVGdqBW4PR6zvc3Zx3H5owKRf"
        );
        assert_eq!(
            addr(&standard, "m/1/0", false),
            "1KSezYMhAJMWqFbVFB2JshYg69UpmEXR4D"
        );
        assert!(standard.mnemonic().is_none());
        assert!(standard.seed().is_some());

        let words = "bitter grass shiver impose acquire brush forget axis eager alone wine silver";
        let segwit = SwSigner::from_electrum_seed(words, "", true).unwrap();
        assert_eq!(segwit.electrum_seed_type(), Some(ElectrumSeedType::Segwit));
        assert_eq!(
            addr(&segwit, "m/0'/0/0", true),
            "bc1q3g5tmkmlvxryhh843v4dz026avatc0zzr6h3af"
        );
        assert_eq!(
            addr(&segwit, "m/0'/1/0", true),
            "bc1qdy94n2q5qcp0kg7v9yzwe6wvfkhnvyzje7nx2p"
        );

        // test_electrum_seed_segwit_passphrase
        let horror = String::from_utf8(
            (0..crate::electrum::tests::UNICODE_HORROR_HEX.len())
                .step_by(2)
                .map(|i| {
                    u8::from_str_radix(&crate::electrum::tests::UNICODE_HORROR_HEX[i..i + 2], 16)
                        .unwrap()
                })
                .collect(),
        )
        .unwrap();
        let with_passphrase = SwSigner::from_electrum_seed(words, &horror, true).unwrap();
        assert_eq!(
            addr(&with_passphrase, "m/0'/0/0", true),
            "bc1qx94dutas7ysn2my645cyttujrms5d9p57f6aam"
        );
        assert_eq!(
            addr(&with_passphrase, "m/0'/1/0", true),
            "bc1qcywwsy87sdp8vz5rfjh3sxdv6rt95kujdqq38g"
        );

        assert!(matches!(
            SwSigner::from_electrum_seed(lwk_test_util::TEST_MNEMONIC, "", false),
            Err(NewError::NotElectrumSeed)
        ));
    }

    #[test]
    fn new_signer() {
        let signer = SwSigner::new(lwk_test_util::TEST_MNEMONIC, false).unwrap();
        assert_eq!(format!("{signer:?}"), "Signer(73c5da0a)");
        assert_eq!(
            "mnemonic has an invalid word count: 1. Word count must be 12, 15, 18, 21, or 24",
            SwSigner::new("bad", false).expect_err("test").to_string()
        );
        assert_eq!(
            lwk_test_util::TEST_MNEMONIC_XPUB,
            &signer.xpub().to_string()
        );

        let slip77 = signer.slip77_master_blinding_key().unwrap();
        assert_eq!(slip77.as_bytes().to_hex(), format!("{slip77}"));
        assert_eq!(
            slip77.as_bytes().to_hex(),
            lwk_test_util::TEST_MNEMONIC_SLIP77
        );

        let path: DerivationPath = "m/0'".parse().unwrap();
        let xprv = signer.derive_xprv(&path).unwrap();
        let xpub = signer.derive_xpub(&path).unwrap();
        let secp = Secp256k1::new();
        assert_eq!(xpub, Xpub::from_priv(&secp, &xprv));
    }

    #[test]
    fn from_xprv() {
        use std::str::FromStr;
        let xprv = Xpriv::from_str("tprv8bxtvyWEZW9M4n8ByZVSG2NNP4aeiRdhDZXNEv1eVNtrhLLnc6vJ1nf9DN5cHAoxMwqRR1CD6YXBvw2GncSojF8DknPnQVMgbpkjnKHkrGY").unwrap();
        let xpub = Xpub::from_str("tpubD8ew5PYUhsq1xF9ysDA2fS2Ux66askpbns89XS3wuehFXpbZEVjtCHH1PUhj6KAfCs4iCx5wKgswv1n3we2ZHEs2sP5pw9PnLsCFwiVgdjw").unwrap();
        let signer = SwSigner::from_xprv(xprv);
        assert_eq!(signer.xpub(), xpub);
        assert!(signer.mnemonic().is_none());
        assert!(signer.seed().is_none());
    }

    #[test]
    fn signer_ecdsa_opt() {
        // Sign with the default option (low R) and then with the "no grind" option
        let mut signer = SwSigner::new(lwk_test_util::TEST_MNEMONIC, false).unwrap();
        let b64 = include_str!("../../lwk_jade/test_data/pset_to_be_signed.base64");
        let mut pset_low_r: PartiallySignedTransaction = b64.parse().unwrap();
        let sig_added = signer.sign(&mut pset_low_r).unwrap();
        assert_eq!(sig_added, 1);

        signer.set_ecdsa_sign_no_grind();
        let mut pset_no_grind: PartiallySignedTransaction = b64.parse().unwrap();
        let sig_added = signer.sign(&mut pset_no_grind).unwrap();
        assert_eq!(sig_added, 1);

        // In the case the signatures are different, but in general signatures might not
        // differ, since the grinding for low R might not be necessary.
        assert_ne!(pset_no_grind, pset_low_r);
        let sig_no_grind = pset_no_grind.inputs()[0]
            .partial_sigs
            .values()
            .next()
            .unwrap();
        let sig_low_r = pset_low_r.inputs()[0].partial_sigs.values().next().unwrap();
        assert_ne!(sig_low_r, sig_no_grind);
        assert!(sig_low_r.len() < sig_no_grind.len());
    }

    /// The hash types a signer makes: `none` never, `single` with no output at the input's index
    /// never, for every caller; by default and with a list, only `all` and the listed types; and
    /// only the inputs a caller names. Nothing is signed when one input is refused.
    #[test]
    fn sign_filtered_refuses_what_covers_nothing_and_what_is_not_allowed() {
        use elements_miniscript::elements::{
            confidential, hashes::hash160, pset::PsbtSighashType, AssetId, LockTime, OutPoint,
            Script, Sequence, Transaction, TxIn, TxOut, Txid, WPubkeyHash,
        };
        let signer = SwSigner::new(lwk_test_util::TEST_MNEMONIC, false).unwrap();
        let path: DerivationPath = "m/84'/1'/0'/0/0".parse().unwrap();
        let pk = bitcoin::PublicKey::new(signer.derive_xpub(&path).unwrap().public_key);
        let h = hash160::Hash::hash(&pk.to_bytes()).to_byte_array();
        let spk = Script::new_v0_wpkh(&WPubkeyHash::from_byte_array(h));
        let asset = AssetId::from_slice(&[9; 32]).unwrap();
        // Two inputs of this signer, one output (the fee).
        let make = |t0: Option<u32>, t1: Option<u32>| {
            let input = |vout| TxIn {
                previous_output: OutPoint::new(Txid::from_byte_array([7; 32]), vout),
                sequence: Sequence::MAX,
                ..Default::default()
            };
            let tx = Transaction {
                version: 2,
                lock_time: LockTime::ZERO,
                input: vec![input(0), input(1)],
                output: vec![TxOut::new_fee(20_000, asset)],
            };
            let mut pset = PartiallySignedTransaction::from_tx(tx);
            for (i, t) in [(0, t0), (1, t1)] {
                let inp = &mut pset.inputs_mut()[i];
                inp.witness_utxo = Some(TxOut {
                    asset: confidential::Asset::Explicit(asset),
                    value: confidential::Value::Explicit(10_000),
                    nonce: confidential::Nonce::Null,
                    script_pubkey: spk.clone(),
                    witness: Default::default(),
                });
                inp.bip32_derivation
                    .insert(pk, (signer.fingerprint(), path.clone()));
                inp.sighash_type = t.map(PsbtSighashType::from_u32);
            }
            pset
        };
        let refused = |r: Result<u32, SignError>, want: &str| match r {
            Err(SignError::SighashRefused(m)) => assert_eq!(m.code(), want, "{m}"),
            other => panic!("expected a refusal {want:?}, got {other:?}"),
        };
        // none, every caller
        for t in [0x02, 0x82] {
            let mut p = make(None, Some(t));
            refused(signer.sign(&mut p), "sighash-covers-no-output");
            assert!(p.inputs()[0].partial_sigs.is_empty(), "nothing signed");
        }
        // single at input 1 with one output: covers nothing
        let mut p = make(None, Some(0x83));
        refused(signer.sign(&mut p), "sighash-no-output-at-index");
        // by default only `all`, named or not, for either signer
        let secret = signer.derive_xprv(&path).unwrap().private_key;
        let mut p = make(Some(0x01), None);
        assert_eq!(signer.sign(&mut p).unwrap(), 2);
        let mut p = make(Some(0x01), None);
        assert_eq!(sign_with_seckey(secret, &mut p).unwrap(), 2);
        // any other type the PSET names is refused, though it has an output to cover
        for (t, code) in [
            (0x03, "sighash-not-allowed"),
            (0x81, "sighash-not-allowed"),
            (0x83, "sighash-not-allowed"),
            (0x41, "sighash-rangeproof-flag"),
            (0xc3, "sighash-rangeproof-flag"),
            (0x04, "sighash-unsupported"),
            (0x101, "sighash-unsupported"),
        ] {
            let mut p = make(Some(t), None);
            refused(signer.sign(&mut p), code);
            refused(sign_with_seckey(secret, &mut p), code);
            assert!(
                p.inputs().iter().all(|i| i.partial_sigs.is_empty()),
                "{t:#x}: nothing signed"
            );
        }
        // opted in: signed, with the type named
        for t in [0x03, 0x81, 0x83] {
            let mut p = make(Some(t), None);
            assert_eq!(signer.sign_filtered(&mut p, None, Some(&[t])).unwrap(), 2);
            let sig = p.inputs()[0].partial_sigs.values().next().unwrap();
            assert_eq!(sig.last().copied().map(u32::from), Some(t));
            let mut p = make(Some(t), None);
            assert_eq!(
                sign_with_seckey_filtered(secret, &mut p, None, Some(&[t])).unwrap(),
                2
            );
        }
        // the flag and undefined values are not signed even when listed
        for t in [0x41, 0x04] {
            let mut p = make(Some(t), None);
            assert!(matches!(
                signer.sign_filtered(&mut p, None, Some(&[t])),
                Err(SignError::SighashRefused(_))
            ));
        }
        // with a list: refused unless listed
        let mut p = make(Some(0x83), None);
        refused(
            signer.sign_filtered(&mut p, None, Some(&[])),
            "sighash-not-allowed",
        );
        assert!(p.inputs()[1].partial_sigs.is_empty(), "nothing signed");
        let mut p = make(Some(0x83), None);
        assert_eq!(
            signer.sign_filtered(&mut p, None, Some(&[0x83])).unwrap(),
            2
        );
        // only the named inputs
        let mut p = make(None, None);
        assert_eq!(
            signer.sign_filtered(&mut p, Some(&[1]), Some(&[])).unwrap(),
            1
        );
        assert!(p.inputs()[0].partial_sigs.is_empty());
        assert_eq!(p.inputs()[1].partial_sigs.len(), 1);
        // an input not named is not checked either: its none is never signed
        let mut p = make(Some(0x02), None);
        assert_eq!(
            signer.sign_filtered(&mut p, Some(&[1]), Some(&[])).unwrap(),
            1
        );
        // an index the PSET does not have is refused, signing nothing
        let mut p = make(None, None);
        assert!(matches!(
            signer.sign_filtered(&mut p, Some(&[1, 7]), Some(&[])),
            Err(SignError::InputIndexOutOfRange {
                index: 7,
                inputs: 2
            })
        ));
        assert!(p.inputs().iter().all(|i| i.partial_sigs.is_empty()));
        // a repeated index signs once
        let mut p = make(None, None);
        assert_eq!(
            signer
                .sign_filtered(&mut p, Some(&[1, 1]), Some(&[]))
                .unwrap(),
            1
        );
    }

    /// A taproot key-path input: `default` and `all` are signed, any other type is refused unless
    /// the caller lists it, through [`AnySigner`](crate::AnySigner) as well.
    #[test]
    fn a_taproot_input_is_signed_with_default_and_all_only() {
        use elements_miniscript::elements::{
            confidential, pset::PsbtSighashType, AssetId, LockTime, OutPoint, Script, Sequence,
            Transaction, TxIn, TxOut, Txid,
        };
        let signer = SwSigner::new(lwk_test_util::TEST_MNEMONIC, false).unwrap();
        let path: DerivationPath = "m/86'/1'/0'/0/0".parse().unwrap();
        let xonly = signer
            .derive_xpub(&path)
            .unwrap()
            .public_key
            .x_only_public_key()
            .0;
        let asset = AssetId::from_slice(&[9; 32]).unwrap();
        let make = |t: Option<u32>| {
            let tx = Transaction {
                version: 2,
                lock_time: LockTime::ZERO,
                input: vec![TxIn {
                    previous_output: OutPoint::new(Txid::from_byte_array([7; 32]), 0),
                    sequence: Sequence::MAX,
                    ..Default::default()
                }],
                output: vec![TxOut::new_fee(10_000, asset)],
            };
            let mut pset = PartiallySignedTransaction::from_tx(tx);
            let inp = &mut pset.inputs_mut()[0];
            inp.witness_utxo = Some(TxOut {
                asset: confidential::Asset::Explicit(asset),
                value: confidential::Value::Explicit(10_000),
                nonce: confidential::Nonce::Null,
                script_pubkey: Script::new_v1_p2tr(&signer.secp, xonly, None),
                witness: Default::default(),
            });
            inp.tap_internal_key = Some(xonly);
            inp.tap_key_origins
                .insert(xonly, (vec![], (signer.fingerprint(), path.clone())));
            inp.sighash_type = t.map(PsbtSighashType::from_u32);
            pset
        };
        for t in [None, Some(0x00), Some(0x01)] {
            assert_eq!(signer.sign(&mut make(t)).unwrap(), 1, "{t:?}");
        }
        let any = crate::AnySigner::Software(signer.clone());
        for t in [0x02, 0x03, 0x81, 0x82, 0x83] {
            let mut p = make(Some(t));
            assert!(
                matches!(signer.sign(&mut p), Err(SignError::SighashRefused(_))),
                "{t:#x}"
            );
            assert!(
                matches!(any.sign(&mut p), Err(crate::SignerError::SighashRefused(_))),
                "{t:#x}"
            );
            assert!(
                matches!(
                    any.sign_allowing(&mut p, &[]),
                    Err(crate::SignerError::SighashRefused(_))
                ),
                "{t:#x}"
            );
            assert!(p.inputs()[0].tap_key_sig.is_none(), "{t:#x}: not signed");
        }
        for t in [0x03, 0x81, 0x83] {
            let mut p = make(Some(t));
            assert_eq!(any.sign_allowing(&mut p, &[t]).unwrap(), 1);
            let sig = p.inputs()[0].tap_key_sig.unwrap();
            assert_eq!(sig.hash_ty as u32, t);
        }
    }

    /// A caller holding a whole transaction signs it through a PSET made
    /// from it. For an input that issues an asset, the signature must cover
    /// that transaction: the outpoint it spends and its issuance, whose
    /// denomination Sequentia serializes and so signs over.
    #[test]
    fn an_issuing_input_is_signed_over_its_own_transaction() {
        use elements_miniscript::elements::{
            confidential, hashes::hash160, secp256k1_zkp::ecdsa, AssetId, AssetIssuance, LockTime,
            OutPoint, PubkeyHash, Script, Sequence, Transaction, TxIn, TxOut, Txid, WPubkeyHash,
        };
        let signer = SwSigner::new(lwk_test_util::TEST_MNEMONIC, false).unwrap();
        let path: DerivationPath = "m/84'/1'/0'/0/0".parse().unwrap();
        let pk = bitcoin::PublicKey::new(signer.derive_xpub(&path).unwrap().public_key);
        let h = hash160::Hash::hash(&pk.to_bytes()).to_byte_array();
        let spk = Script::new_v0_wpkh(&WPubkeyHash::from_byte_array(h));
        let script_code = Script::new_p2pkh(&PubkeyHash::from_byte_array(h));
        let asset = AssetId::from_slice(&[9; 32]).unwrap();
        let value = 10_000;
        for (vout, denomination) in [(0, 8), (1, 8), (1, 0), (3, 2)] {
            let input = TxIn {
                previous_output: OutPoint::new(Txid::from_byte_array([7; 32]), vout),
                sequence: Sequence::MAX,
                asset_issuance: AssetIssuance {
                    amount: confidential::Value::Explicit(1),
                    denomination,
                    ..AssetIssuance::null()
                },
                ..Default::default()
            };
            let tx = Transaction {
                version: 2,
                lock_time: LockTime::ZERO,
                input: vec![input],
                output: vec![TxOut::new_fee(value, asset)],
            };
            let mut pset = PartiallySignedTransaction::from_tx(tx.clone());
            let utxo = TxOut {
                asset: confidential::Asset::Explicit(asset),
                value: confidential::Value::Explicit(value),
                nonce: confidential::Nonce::Null,
                script_pubkey: spk.clone(),
                witness: Default::default(),
            };
            pset.inputs_mut()[0].witness_utxo = Some(utxo);
            pset.inputs_mut()[0]
                .bip32_derivation
                .insert(pk, (signer.fingerprint(), path.clone()));
            assert_eq!(signer.sign(&mut pset).unwrap(), 1);
            let raw = pset.inputs()[0].partial_sigs[&pk].clone();
            let sig = ecdsa::Signature::from_der(&raw[..raw.len() - 1]).unwrap();
            // The signature hash of the transaction itself.
            let digest = SighashCache::new(&tx).segwitv0_sighash(
                0,
                &script_code,
                confidential::Value::Explicit(value),
                EcdsaSighashType::All,
            );
            let msg = Message::from_digest(digest.to_byte_array());
            signer
                .secp
                .verify_ecdsa(&msg, &sig, &pk.inner)
                .unwrap_or_else(|e| {
                    panic!("vout {vout}, denomination {denomination}: the signature does not cover the transaction: {e}")
                });
        }
    }

    #[test]
    fn test_sign_verify() {
        let signer = SwSigner::new(lwk_test_util::TEST_MNEMONIC, true).unwrap();
        let message = "Hello, world!";
        let path = DerivationPath::master();
        let signature = signer.sign_message(message, &path).unwrap();
        let xpub = signer.derive_xpub(&path).unwrap();
        let address = p2pkh(&xpub);
        assert_eq!(address.to_string(), "1BZ9j3F7m4H1RPyeDp5iFwpR31SB6zrs19");
        assert_eq!(signature.to_string(), "Hwlg40qLYZXEj9AoA3oZpfJMJPxaXzBL0+siHAJRhTIvSFiwSdtCsqxqB7TxgWfhqIr/YnGE4nagWzPchFJElTo=");
        let verified = verify(&signer.secp, &address, message, &signature).unwrap();
        assert!(verified);

        // result checked also with bitcoin-cli
        // bitcoin-cli verifymessage "1BZ9j3F7m4H1RPyeDp5iFwpR31SB6zrs19" "Hwlg40qLYZXEj9AoA3oZpfJMJPxaXzBL0+siHAJRhTIvSFiwSdtCsqxqB7TxgWfhqIr/YnGE4nagWzPchFJElTo=" 'Hello, world!'
    }

    #[test]
    fn test_bip85_mnemonic_derivation() {
        // Test with a known mnemonic
        let signer = SwSigner::new(lwk_test_util::TEST_MNEMONIC, false).unwrap();

        // Derive a 12-word mnemonic at index 0
        let derived_0_12 = signer.derive_bip85_mnemonic(0, 12).unwrap();
        assert_eq!(derived_0_12.word_count(), 12);

        // Derive a 24-word mnemonic at index 0
        let derived_0_24 = signer.derive_bip85_mnemonic(0, 24).unwrap();
        assert_eq!(derived_0_24.word_count(), 24);

        // Derive different mnemonics at different indices
        let derived_1_12 = signer.derive_bip85_mnemonic(1, 12).unwrap();
        let derived_2_12 = signer.derive_bip85_mnemonic(2, 12).unwrap();
        let derived_3_12 = signer.derive_bip85_mnemonic(3, 12).unwrap();

        // check derived mnemonics
        assert_eq!(signer.mnemonic().unwrap().to_string(), "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about");
        assert_eq!(
            derived_0_12.to_string(),
            "prosper short ramp prepare exchange stove life snack client enough purpose fold"
        );
        assert_eq!(derived_0_24.to_string(), "stick exact spice sock filter ginger museum horse kit multiply manual wear grief demand derive alert quiz fault december lava picture immune decade jaguar");
        assert_eq!(
            derived_1_12.to_string(),
            "sing slogan bar group gauge sphere rescue fossil loyal vital model desert"
        );
        assert_eq!(
            derived_2_12.to_string(),
            "comfort onion auto dizzy upgrade mutual banner announce section poet point pudding"
        );
        assert_eq!(
            derived_3_12.to_string(),
            "tuna mention protect shrimp mushroom access cat cattle license bind equip trial"
        );

        // derived mnemonics can be checked using bip85-cli (pip install bip85-cli)
    }

    #[test]
    fn test_bip85_mnemonic_derivation_testvectors() {
        // Test with a known mnemonic from jade testvectors
        let mnemonic = "fish inner face ginger orchard permit useful method fence kidney chuckle party favorite sunset draw limb science crane oval letter slot invite sadness banana";
        let signer = SwSigner::new(mnemonic, false).unwrap();

        // Derive menmonics from testvectors
        let derived_0_12 = signer.derive_bip85_mnemonic(0, 12).unwrap();
        let derived_12_12 = signer.derive_bip85_mnemonic(12, 12).unwrap();
        let derived_100_12 = signer.derive_bip85_mnemonic(100, 12).unwrap();
        let derived_65535_12 = signer.derive_bip85_mnemonic(65535, 12).unwrap();
        let derived_0_24 = signer.derive_bip85_mnemonic(0, 24).unwrap();
        let derived_24_24 = signer.derive_bip85_mnemonic(24, 24).unwrap();
        let derived_1024_24 = signer.derive_bip85_mnemonic(1024, 24).unwrap();
        let derived_65535_24 = signer.derive_bip85_mnemonic(65535, 24).unwrap();

        // check derived mnemonics
        assert_eq!(
            derived_0_12.to_string(),
            "elephant this puppy lucky fatigue skate aerobic emotion peanut outer clinic casino"
        );
        assert_eq!(
            derived_12_12.to_string(),
            "prevent marriage menu outside total tone prison few sword coffee print salad"
        );
        assert_eq!(
            derived_100_12.to_string(),
            "lottery divert goat drink tackle picture youth text stem marriage call tip"
        );
        assert_eq!(
            derived_65535_12.to_string(),
            "curtain angle fatigue siren involve bleak detail frame name spare size cycle"
        );
        assert_eq!(
            derived_0_24.to_string(),
            "certain act palace ball plug they divide fold climb hand tuition inside choose sponsor grass scheme choose split top twenty always vendor fit thank"
        );
        assert_eq!(
            derived_24_24.to_string(),
            "flip meat face wood hammer crack fat topple admit canvas bid capital leopard angry fan gate domain exile patient recipe nut honey resist inner"
        );
        assert_eq!(
            derived_1024_24.to_string(),
            "phone goat wheel unique local maximum sand reflect scissors one have spin weasel dignity antenna acid pulp increase fitness typical bacon strike spy festival"
        );
        assert_eq!(
            derived_65535_24.to_string(),
            "humble museum grab fitness wrap window front job quarter update rich grape gap daring blame cricket traffic sad trade easily genius boost lumber rhythm"
        );

        // derived mnemonics from jade testvectors https://github.com/Blockstream/Jade/blob/master/test_jade.py
    }

    #[test]
    fn test_bip85_mnemonic_derivation_without_mnemonic() {
        // Test that BIP85 derivation fails when signer was created from xprv
        use std::str::FromStr;
        let xprv = Xpriv::from_str("tprv8bxtvyWEZW9M4n8ByZVSG2NNP4aeiRdhDZXNEv1eVNtrhLLnc6vJ1nf9DN5cHAoxMwqRR1CD6YXBvw2GncSojF8DknPnQVMgbpkjnKHkrGY").unwrap();
        let signer = SwSigner::from_xprv(xprv);

        // Should fail because no mnemonic is available
        let result = signer.derive_bip85_mnemonic(0, 12);
        assert!(result.is_err());
        assert!(matches!(
            result.unwrap_err(),
            SignError::Bip85MnemonicNotAvailable
        ));
    }

    #[test]
    #[allow(unused)]
    fn test_snippet() -> Result<(), Box<dyn std::error::Error>> {
        // ANCHOR: test_bip85_derivation
        // Load mnemonic
        let mnemonic = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

        // Create signer
        let is_mainnet = false;
        let signer = SwSigner::new(mnemonic, is_mainnet)?;

        // Derive menmonics
        let derived_0_12 = signer.derive_bip85_mnemonic(0, 12)?;
        let derived_0_24 = signer.derive_bip85_mnemonic(0, 24)?;
        let derived_1_12 = signer.derive_bip85_mnemonic(1, 12)?;
        // ANCHOR_END: test_bip85_derivation

        Ok(())
    }

    /// An input whose previous output is given only as the whole previous transaction, with an
    /// index past that transaction's outputs, or with the peg-in or issuance flag bit set in its
    /// index: no signer panics on it; each returns, signing nothing.
    #[test]
    fn no_signer_panics_on_a_previous_output_index_past_the_transaction() {
        use elements_miniscript::elements::{
            confidential, pset::Input, pset::Output, AssetId, OutPoint, Script, Transaction, TxIn,
            TxOut,
        };
        let signer = SwSigner::new(
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
            false,
        )
        .unwrap();
        let path: DerivationPath = "m/84'/1'/0'/0/0".parse().unwrap();
        let xprv = signer.derive_xprv(&path).unwrap();
        let secp = Secp256k1::new();
        let pk = bitcoin::PublicKey::new(xprv.private_key.public_key(&secp));
        let asset = AssetId::from_slice(&[1; 32]).unwrap();
        let script = elements_miniscript::elements::Address::p2wpkh(
            &pk,
            None,
            &elements_miniscript::elements::AddressParams::ELEMENTS,
        )
        .script_pubkey();
        let previous = Transaction {
            version: 2,
            lock_time: elements_miniscript::elements::LockTime::ZERO,
            input: vec![TxIn::default()],
            output: vec![TxOut {
                asset: confidential::Asset::Explicit(asset),
                value: confidential::Value::Explicit(10_000),
                nonce: confidential::Nonce::Null,
                script_pubkey: script,
                witness: Default::default(),
            }],
        };
        let mut panicked = vec![];
        for (what, index) in [
            ("an index past the outputs", 5u32),
            ("the peg-in flag", 1 << 30),
            ("the issuance flag", 1 << 31),
        ] {
            let mut pset = PartiallySignedTransaction::new_v2();
            let mut input = Input::from_prevout(OutPoint::new(previous.txid(), 0));
            input.previous_output_index = index;
            input.non_witness_utxo = Some(previous.clone());
            input
                .bip32_derivation
                .insert(pk, (signer.fingerprint(), path.clone()));
            pset.add_input(input);
            pset.add_output(Output::new_explicit(Script::new(), 10_000, asset, None));
            let mut a = pset.clone();
            if std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                let _ = sign_with_seckey(xprv.private_key, &mut a);
            }))
            .is_err()
            {
                panicked.push(format!("sign_with_seckey, {what}"));
            }
            let mut b = pset.clone();
            if std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                let _ = signer.sign(&mut b);
            }))
            .is_err()
            {
                panicked.push(format!("SwSigner::sign, {what}"));
            }
        }
        assert!(panicked.is_empty(), "{panicked:#?}");
    }
}
