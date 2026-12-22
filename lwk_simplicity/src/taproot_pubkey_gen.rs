//! Ephemeral Taproot pubkey and address generator for argument-bound programs.
//!
//! Produces a deterministic X-only public key and corresponding address without
//! holding a private key, based on a random seed. The resulting trio
//! `<seed_or_ext-xonly_hex>:<pubkey_hex>:<taproot_address>` can be printed and
//! later verified with the same arguments to prevent mismatches.
//!
//! Identity field formats:
//! - `seed_hex`: 32-byte random seed (legacy/current default)
//! - `ext-<xonly_hex>`: externally supplied 32-byte x-only key handle
//!
//! Whoever holds the secret of the internal key spends the output by the taproot key path, past the
//! program. Nobody holds the secret of a seed's key, which is a hash. An `ext-` handle names its key
//! outright, so it verifies only when the key is the BIP-0341 unspendable point, unless the caller
//! says the key is its own ([`TaprootPubkeyGen::build_from_str_allow_external`]).

use crate::error::ProgramError;
use crate::simplicityhl::elements::{schnorr::XOnlyPublicKey, Address};
use crate::simplicityhl::simplicity::bitcoin::key::Parity;
use crate::simplicityhl::simplicity::bitcoin::PublicKey;
use crate::simplicityhl::simplicity::ToXOnlyPubkey;
use crate::wallet_abi::schema::runtime_params::bip_0341_example_internal_key;

use std::fmt::Display;
use std::str::FromStr;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use lwk_common::Network;
use lwk_signer::bip39::rand::{thread_rng, RngCore};

use lwk_wollet::elements::hex::ToHex;
use lwk_wollet::hashes::hex::FromHex;
use lwk_wollet::hashes::{sha256, Hash, HashEngine};

/// Errors from taproot pubkey generation and verification.
#[derive(Debug, thiserror::Error)]
pub enum TaprootPubkeyGenError {
    #[error("Invalid pubkey recovered: expected {expected}, got {actual}")]
    InvalidPubkey { expected: String, actual: String },

    #[error("Invalid address recovered: expected {expected}, got {actual}")]
    InvalidAddress { expected: String, actual: String },

    #[error(
        "Invalid taproot pubkey gen string: expected 3 parts separated by ':', got {parts_count}"
    )]
    InvalidFormat { parts_count: usize },

    #[error("Invalid seed length: expected 32 bytes, got {actual}")]
    InvalidSeedLength { actual: usize },

    #[error("Failed to parse public key: {0}")]
    PublicKeyParse(#[from] simplicityhl::simplicity::bitcoin::key::ParsePublicKeyError),

    #[error("Failed to parse address: {0}")]
    AddressParse(#[from] simplicityhl::elements::address::AddressError),

    #[error("Failed to create X-only public key from bytes: {0}")]
    XOnlyPublicKey(#[from] simplicityhl::simplicity::bitcoin::secp256k1::Error),

    #[error("Invalid external x-only key: {0}")]
    InvalidExternalKey(String),

    /// Whoever supplied the handle may hold the key's secret, and so spend past the program.
    #[error("External internal key {0} is not provably unspendable: its holder could spend the output without the program")]
    SpendableInternalKey(XOnlyPublicKey),

    #[error("Failed to generate address: {0}")]
    AddressGeneration(#[from] ProgramError),

    #[error("hex error: {0}")]
    Hex(#[from] lwk_wollet::hashes::hex::HexToBytesError),
}

/// Generate a valid ephemeral public key and its seed; repeats until valid.
pub fn generate_public_key_without_private() -> (PublicKey, Vec<u8>) {
    let derived_public_key;
    loop {
        if let Ok(public_key) = try_generate_public_key_without_private() {
            derived_public_key = public_key;
            break;
        }
    }

    derived_public_key
}

/// System-random 32-byte seed.
///
/// # Panics
/// Panics if the system random number generator fails.
pub fn get_random_seed() -> [u8; 32] {
    let mut bytes: [u8; 32] = [0; 32];
    thread_rng().fill_bytes(&mut bytes);
    bytes
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
enum TaprootIdentity {
    Seed(Vec<u8>),
    ExternalXOnly(XOnlyPublicKey),
}

/// Container for the seed, public key and derived address.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct TaprootPubkeyGen {
    identity: TaprootIdentity,
    pub pubkey: PublicKey,
    pub address: Address,
}

impl TaprootPubkeyGen {
    /// Build from current process randomness and compute the address given `arguments`.
    ///
    /// Kept as `from` for compatibility with existing callers.
    ///
    /// # Errors
    /// Returns error if address generation fails.
    pub fn from<A>(
        arguments: &A,
        network: Network,
        get_address: &impl Fn(&XOnlyPublicKey, &A, Network) -> Result<Address, ProgramError>,
    ) -> Result<Self, TaprootPubkeyGenError> {
        let (derived_public_key, seed) = generate_public_key_without_private();

        let address = get_address(&derived_public_key.to_x_only_pubkey(), arguments, network)?;

        Ok(Self {
            identity: TaprootIdentity::Seed(seed),
            pubkey: derived_public_key,
            address,
        })
    }

    /// Parse from string and verify that pubkey and address match the provided arguments, and that
    /// the key path is closed ([`Self::verify`]). This is the check for a handle someone else sent.
    ///
    /// # Errors
    /// Returns error if parsing fails, verification doesn't match, or the internal key is not
    /// provably unspendable.
    pub fn build_from_str<A>(
        s: &str,
        arguments: &A,
        network: Network,
        get_address: &impl Fn(&XOnlyPublicKey, &A, Network) -> Result<Address, ProgramError>,
    ) -> Result<Self, TaprootPubkeyGenError> {
        let taproot_pubkey_gen = Self::parse_from_str(s)?;

        taproot_pubkey_gen.verify(arguments, network, get_address)?;

        Ok(taproot_pubkey_gen)
    }

    /// [`Self::build_from_str`], accepting any key in an `ext-` handle.
    ///
    /// Only for a handle whose internal key is the caller's own, or of a party meant to spend the
    /// output without the program: the key's holder can do that at any time.
    /// [`Self::is_key_path_closed`] tells whether the key path is closed all the same.
    ///
    /// # Errors
    /// Returns error if parsing fails or verification doesn't match.
    pub fn build_from_str_allow_external<A>(
        s: &str,
        arguments: &A,
        network: Network,
        get_address: &impl Fn(&XOnlyPublicKey, &A, Network) -> Result<Address, ProgramError>,
    ) -> Result<Self, TaprootPubkeyGenError> {
        let taproot_pubkey_gen = Self::parse_from_str(s)?;

        taproot_pubkey_gen.verify_allow_external(arguments, network, get_address)?;

        Ok(taproot_pubkey_gen)
    }

    /// Verify that the stored pubkey and address are consistent with `arguments`, and that the
    /// internal key is provably unspendable, so that only the program spends the output.
    ///
    /// # Errors
    /// Returns error if pubkey or address doesn't match the expected values, or if the handle names
    /// an external key other than the BIP-0341 unspendable point.
    pub fn verify<A>(
        &self,
        arguments: &A,
        network: Network,
        get_address: &impl Fn(&XOnlyPublicKey, &A, Network) -> Result<Address, ProgramError>,
    ) -> Result<(), TaprootPubkeyGenError> {
        self.verify_allow_external(arguments, network, get_address)?;

        if !self.is_key_path_closed() {
            return Err(TaprootPubkeyGenError::SpendableInternalKey(
                self.get_x_only_pubkey(),
            ));
        }

        Ok(())
    }

    /// Whether the internal key is provably unspendable: the one its seed hashes to, or the
    /// BIP-0341 unspendable point. When it is not, assume that someone can spend the output by the
    /// key path, without the program.
    pub fn is_key_path_closed(&self) -> bool {
        let unspendable = match &self.identity {
            TaprootIdentity::Seed(seed) => match seed_x_only_pubkey(seed) {
                Ok(key) => key,
                Err(_) => return false,
            },
            TaprootIdentity::ExternalXOnly(_) => bip_0341_example_internal_key(),
        };
        self.get_x_only_pubkey() == unspendable
    }

    /// [`Self::verify`], accepting any external key: see [`Self::build_from_str_allow_external`].
    ///
    /// # Errors
    /// Returns error if pubkey or address doesn't match the expected values.
    pub fn verify_allow_external<A>(
        &self,
        arguments: &A,
        network: Network,
        get_address: &impl Fn(&XOnlyPublicKey, &A, Network) -> Result<Address, ProgramError>,
    ) -> Result<(), TaprootPubkeyGenError> {
        match &self.identity {
            TaprootIdentity::Seed(seed) => {
                let expected_pubkey: PublicKey =
                    seed_x_only_pubkey(seed)?.public_key(Parity::Even).into();

                if expected_pubkey != self.pubkey {
                    return Err(TaprootPubkeyGenError::InvalidPubkey {
                        expected: expected_pubkey.to_string(),
                        actual: self.pubkey.to_string(),
                    });
                }
            }
            TaprootIdentity::ExternalXOnly(xonly) => {
                if &self.pubkey.to_x_only_pubkey() != xonly {
                    let expected_pubkey: PublicKey = xonly.public_key(Parity::Even).into();
                    return Err(TaprootPubkeyGenError::InvalidPubkey {
                        expected: expected_pubkey.to_string(),
                        actual: self.pubkey.to_string(),
                    });
                }
            }
        }

        let expected_address = get_address(&self.pubkey.to_x_only_pubkey(), arguments, network)?;
        if self.address != expected_address {
            return Err(TaprootPubkeyGenError::InvalidAddress {
                expected: expected_address.to_string(),
                actual: self.address.to_string(),
            });
        }

        Ok(())
    }

    /// Get the X-only public key.
    pub fn get_x_only_pubkey(&self) -> XOnlyPublicKey {
        self.pubkey.to_x_only_pubkey()
    }

    /// Serializes the structure into JSON
    ///
    /// # Errors
    ///
    /// Returns an error when arguments serialization failed
    pub fn to_json(&self) -> serde_json::Result<Value> {
        serde_json::to_value(self)
    }

    /// Parse `<seed_or_ext-xonly_hex>:<pubkey>:<address>` representation.
    fn parse_from_str(s: &str) -> Result<Self, TaprootPubkeyGenError> {
        let parts = s.split(':').collect::<Vec<&str>>();

        if parts.len() != 3 {
            return Err(TaprootPubkeyGenError::InvalidFormat {
                parts_count: parts.len(),
            });
        }

        let identity = if let Some(xonly_hex) = parts[0].strip_prefix("ext-") {
            let xonly_bytes = Vec::<u8>::from_hex(xonly_hex)?;
            TaprootIdentity::ExternalXOnly(
                XOnlyPublicKey::from_slice(&xonly_bytes)
                    .map_err(|e| TaprootPubkeyGenError::InvalidExternalKey(e.to_string()))?,
            )
        } else {
            let seed = Vec::<u8>::from_hex(parts[0])?;
            if seed.len() != 32 {
                return Err(TaprootPubkeyGenError::InvalidSeedLength { actual: seed.len() });
            }
            TaprootIdentity::Seed(seed)
        };

        Ok(Self {
            identity,
            pubkey: PublicKey::from_str(parts[1])?,
            address: Address::from_str(parts[2])?,
        })
    }
}

impl Display for TaprootPubkeyGen {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let id = match &self.identity {
            TaprootIdentity::Seed(seed) => seed.to_hex(),
            TaprootIdentity::ExternalXOnly(xonly) => {
                format!("ext-{}", xonly.serialize().to_hex())
            }
        };
        write!(f, "{}:{}:{}", id, self.pubkey, self.address)
    }
}

/// Deterministically map a seed into an X-only pubkey, if its candidate bytes are one.
///
/// Compatibility note:
/// candidate bytes are derived as `sha256(seed || seed || seed)`.
/// This is a deterministic mapping used by `wallet-abi-0.1`, not a standard KDF.
fn seed_x_only_pubkey(seed: &[u8]) -> Result<XOnlyPublicKey, TaprootPubkeyGenError> {
    let mut eng = sha256::Hash::engine();
    eng.input(seed);
    eng.input(seed);
    eng.input(seed);
    let potential_pubkey: [u8; 32] = sha256::Hash::from_engine(eng).to_byte_array();

    Ok(XOnlyPublicKey::from_slice(&potential_pubkey)?)
}

/// Try to map a random seed into a valid X-only pubkey ([`seed_x_only_pubkey`]).
fn try_generate_public_key_without_private() -> Result<(PublicKey, Vec<u8>), TaprootPubkeyGenError>
{
    let rand_seed: [u8; 32] = get_random_seed();

    Ok((
        seed_x_only_pubkey(&rand_seed)?
            .public_key(Parity::Even)
            .into(),
        rand_seed.to_vec(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scripts::{create_p2tr_address, load_program};
    use simplicityhl::Arguments;

    const FIXED_ADDRESS: &str =
        "lq1qqvxk052kf3qtkxmrakx50a9gc3smqad2ync54hzntjt980kfej9kkfe0247rp5h4yzmdftsahhw64uy8pzfe7cpg4fgykm7cv";
    const ALTERNATE_ADDRESS: &str =
        "lq1qqtmf5e3g4ats3yexwdfn6kfhp9sl68kdl47g75k58rvw2w33zuarwfe0247rp5h4yzmdftsahhw64uy8pzfe7k9s63c7cku58";

    fn fixed_address(_: &XOnlyPublicKey, _: &(), _: Network) -> Result<Address, ProgramError> {
        Ok(Address::from_str(FIXED_ADDRESS).expect("valid fixed address"))
    }

    #[test]
    fn roundtrip_display_and_build_from_str() {
        let generated = TaprootPubkeyGen::from(&(), Network::Liquid, &fixed_address)
            .expect("generate taproot handle");
        let serialized = generated.to_string();

        let rebuilt =
            TaprootPubkeyGen::build_from_str(&serialized, &(), Network::Liquid, &fixed_address)
                .expect("rebuild and verify");

        assert_eq!(rebuilt, generated);
    }

    /// The address of a program under `key`, as an integrator derives it.
    fn program_address(
        key: &XOnlyPublicKey,
        _: &(),
        network: Network,
    ) -> Result<Address, ProgramError> {
        let program = load_program("fn main() { }", Arguments::default())?;
        let cmr = program.commit().cmr();
        Ok(create_p2tr_address(cmr, key, network.address_params()))
    }

    /// A self-consistent `ext-` handle of `key`, its compressed key at `parity`.
    fn external_handle(key: XOnlyPublicKey, parity: Parity) -> String {
        let pubkey: PublicKey = key.public_key(parity).into();
        let address = program_address(&key, &(), Network::Liquid).unwrap();
        format!("ext-{}:{pubkey}:{address}", key.serialize().to_hex())
    }

    /// A key whose secret is known: the generator, whose secret is 1.
    fn spendable_key() -> XOnlyPublicKey {
        XOnlyPublicKey::from_str("79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798")
            .unwrap()
    }

    #[test]
    fn external_key_someone_can_hold_is_rejected() {
        for parity in [Parity::Even, Parity::Odd] {
            let handle = external_handle(spendable_key(), parity);
            let err =
                TaprootPubkeyGen::build_from_str(&handle, &(), Network::Liquid, &program_address)
                    .expect_err("a key path someone can use must fail");
            assert!(
                matches!(err, TaprootPubkeyGenError::SpendableInternalKey(k) if k == spendable_key())
            );

            // For a caller that says so, it is accepted, and still told apart.
            let own = TaprootPubkeyGen::build_from_str_allow_external(
                &handle,
                &(),
                Network::Liquid,
                &program_address,
            )
            .expect("own key");
            assert!(!own.is_key_path_closed());
            assert_eq!(own.get_x_only_pubkey(), spendable_key());
            assert_eq!(own.to_string(), handle);
            // Verifying what was built, or read back from JSON, applies the same rule.
            let read: TaprootPubkeyGen = serde_json::from_value(own.to_json().unwrap()).unwrap();
            for handle in [own, read] {
                assert!(matches!(
                    handle.verify(&(), Network::Liquid, &program_address),
                    Err(TaprootPubkeyGenError::SpendableInternalKey(_))
                ));
            }
        }
    }

    #[test]
    fn external_unspendable_key_is_accepted() {
        let handle = external_handle(bip_0341_example_internal_key(), Parity::Even);
        let built =
            TaprootPubkeyGen::build_from_str(&handle, &(), Network::Liquid, &program_address)
                .expect("the unspendable point");
        assert!(built.is_key_path_closed());
        assert_eq!(built.to_string(), handle);
    }

    #[test]
    fn external_handle_that_names_another_key_is_rejected() {
        // The unspendable point in the identity, a spendable key in the output, and the reverse.
        let (closed, open) = (
            external_handle(bip_0341_example_internal_key(), Parity::Even),
            external_handle(spendable_key(), Parity::Even),
        );
        for (identity, rest) in [(&closed, &open), (&open, &closed)] {
            let mixed = format!(
                "{}:{}",
                identity.split_once(':').unwrap().0,
                rest.split_once(':').unwrap().1
            );
            for r in [
                TaprootPubkeyGen::build_from_str(&mixed, &(), Network::Liquid, &program_address),
                TaprootPubkeyGen::build_from_str_allow_external(
                    &mixed,
                    &(),
                    Network::Liquid,
                    &program_address,
                ),
            ] {
                assert!(matches!(
                    r,
                    Err(TaprootPubkeyGenError::InvalidPubkey { .. })
                ));
            }
        }
        // The address of another key.
        let (head, _) = closed.rsplit_once(':').unwrap();
        let (_, address) = open.rsplit_once(':').unwrap();
        let r = TaprootPubkeyGen::build_from_str(
            &format!("{head}:{address}"),
            &(),
            Network::Liquid,
            &program_address,
        );
        assert!(matches!(
            r,
            Err(TaprootPubkeyGenError::InvalidAddress { .. })
        ));
    }

    #[test]
    fn seed_key_path_is_closed() {
        let mut generated = TaprootPubkeyGen::from(&(), Network::Liquid, &program_address).unwrap();
        assert!(generated.is_key_path_closed());
        generated
            .verify(&(), Network::Liquid, &program_address)
            .unwrap();
        // The key is a public field: one the seed does not give is not closed.
        generated.pubkey = spendable_key().public_key(Parity::Even).into();
        assert!(!generated.is_key_path_closed());
    }

    #[test]
    fn invalid_format_is_rejected() {
        let err =
            TaprootPubkeyGen::build_from_str("qwerty:12345", &(), Network::Liquid, &fixed_address)
                .expect_err("invalid format must fail");
        assert!(matches!(
            err,
            TaprootPubkeyGenError::InvalidFormat { parts_count: 2 }
        ));
    }

    #[test]
    fn tampered_pubkey_is_rejected() {
        let generated = TaprootPubkeyGen::from(&(), Network::Liquid, &fixed_address)
            .expect("generate taproot handle");
        let mut parts = generated
            .to_string()
            .split(':')
            .map(ToOwned::to_owned)
            .collect::<Vec<_>>();
        parts[1] = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798".to_string();
        let tampered = parts.join(":");

        let err = TaprootPubkeyGen::build_from_str(&tampered, &(), Network::Liquid, &fixed_address)
            .expect_err("tampered pubkey must fail");
        assert!(matches!(err, TaprootPubkeyGenError::InvalidPubkey { .. }));
    }

    #[test]
    fn tampered_address_is_rejected() {
        let generated = TaprootPubkeyGen::from(&(), Network::Liquid, &fixed_address)
            .expect("generate taproot handle");
        let mut parts = generated
            .to_string()
            .split(':')
            .map(ToOwned::to_owned)
            .collect::<Vec<_>>();
        parts[2] = ALTERNATE_ADDRESS.to_string();
        let tampered = parts.join(":");

        let err = TaprootPubkeyGen::build_from_str(&tampered, &(), Network::Liquid, &fixed_address)
            .expect_err("tampered address must fail");
        assert!(matches!(err, TaprootPubkeyGenError::InvalidAddress { .. }));
    }
}
