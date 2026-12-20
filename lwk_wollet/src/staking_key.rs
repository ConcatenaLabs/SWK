//! The wallet's staking key as part of the wallet.
//!
//! A Sequentia wallet stakes, delegates and receives staking rewards with one
//! key, the **staking key**: BIP32 `m/2/0` under the wallet's master key (the key
//! `Signer.stakerPublicKey()` returns). Coins reach that key's `P2WPKH` in three
//! ways: a split or lottery pool pays its members there, a solo staker's block
//! reward lands there, and a join whose record never went out leaves its coin
//! there. Anyone can also pay it like any other address.
//!
//! The wallet's descriptor cannot reach the key: its account key sits at a
//! hardened path, and `m/2/0` is outside it. So a [`crate::Wollet`] built with
//! [`crate::WolletBuilder::with_staking_key`] tracks the key's `P2WPKH` beside the
//! descriptor's scripts:
//!
//! * every scan also reads that script's history;
//! * its coins count in [`crate::Wollet::balance`] and are spent by every
//!   transaction the kit builds, which signs them through the key's origin
//!   (`[fingerprint/2/0]`), as the software signer signs any other input;
//! * [`crate::Wollet::utxos`] and [`crate::Wollet::txos`] keep listing the
//!   descriptor's coins only, since a caller that signs a coin itself from its
//!   `(ext_int, wildcard_index)` would derive the wrong key for one of the
//!   staking key's coins; [`crate::Wollet::staking_key_coins`] lists those.
//!
//! One kind of coin is held back from [`crate::Wollet::balance`] and from coin
//! selection, wherever it is: a coinbase output until the next block may spend
//! it (the chain's coinbase maturity, [`coinbase_maturity`]). Nothing else can
//! be set aside. Stake and record outputs are bare scripts of the key, not its
//! `P2WPKH`, so the wallet never holds them as coins and never selects them.
//!
//! A join builds and signs its payment to the key (when no coin there is large
//! enough) and its record before sending either, so no other transaction can
//! take the coin between them. A record that is never mined (dropped by the
//! network at its statement's expiry, or never relayed) leaves the wallet's
//! history at the next scan, and the coin it spent is spendable again.

use std::str::FromStr;

use elements::bitcoin::bip32::{ChildNumber, Fingerprint};
use elements::{OutPoint, Script};
use elements_miniscript::descriptor::DescriptorPublicKey;
use elements_miniscript::{DefiniteDescriptorKey, Descriptor, ForEachKey};
use lwk_common::Network;

use crate::descriptor::Chain;
use crate::{BlindingPublicKey, Error, WolletDescriptor};

/// The staking key's BIP32 path under the master key: `m/2/0`.
pub const STAKING_KEY_PATH: [u32; 2] = [2, 0];

/// The `wildcard_index` a [`crate::WalletTxOut`] of the staking key carries:
/// `0x8000_0000`, a hardened index, which no descriptor of a watch-only wallet
/// can derive. A caller that derives a key from it fails instead of signing
/// with the wrong one.
pub const STAKING_KEY_WILDCARD_INDEX: u32 = 0x8000_0000;

/// The slot the staking key's script holds in the wallet cache: the external
/// chain at hardened index 0, a place no descriptor derivation fills.
pub(crate) const STAKING_KEY_SLOT: (Chain, ChildNumber) =
    (Chain::External, ChildNumber::Hardened { index: 0 });

/// Bitcoin Core's coinbase maturity, which every chain inherits unless it sets
/// its own.
pub const DEFAULT_COINBASE_MATURITY: u32 = 100;

/// The Sequentia testnet's coinbase maturity from
/// [`SEQUENTIA_TESTNET_COINBASE_MATURITY_HEIGHT`] (the node's
/// `consensus.coinbase_maturity`).
pub const SEQUENTIA_TESTNET_COINBASE_MATURITY: u32 = 1000;

/// The first block the testnet's [`SEQUENTIA_TESTNET_COINBASE_MATURITY`] binds
/// in; below it the testnet used [`DEFAULT_COINBASE_MATURITY`].
pub const SEQUENTIA_TESTNET_COINBASE_MATURITY_HEIGHT: u32 = 93_800;

/// The Sequentia mainnet's coinbase maturity, from its first block (the node's
/// `consensus.coinbase_maturity` for the `sequentia` chain).
pub const SEQUENTIA_MAINNET_COINBASE_MATURITY: u32 = 1000;

/// The coinbase maturity a spend in the block at `spend_height` must meet on
/// `network`, as the node reads it (`CoinbaseMaturityAt`):
///
/// * the Sequentia testnet, recognised by its genesis hash, however the
///   network value was built: 1,000 blocks from block 93,800, 100 below it;
/// * the Sequentia mainnet, recognised by its addresses (`bc` and `sqb`):
///   1,000 from block 1;
/// * any other network: 100, the figure every chain inherits.
///
/// A custom chain started with `-con_coinbase_maturity` has another figure,
/// which the app must give to [`crate::WolletBuilder::with_coinbase_maturity`].
pub fn coinbase_maturity(network: &Network, spend_height: u32) -> u32 {
    if network.genesis_hash() == Network::sequentia_testnet().genesis_hash() {
        if spend_height >= SEQUENTIA_TESTNET_COINBASE_MATURITY_HEIGHT {
            SEQUENTIA_TESTNET_COINBASE_MATURITY
        } else {
            DEFAULT_COINBASE_MATURITY
        }
    } else if is_sequentia_mainnet(network) {
        SEQUENTIA_MAINNET_COINBASE_MATURITY
    } else {
        DEFAULT_COINBASE_MATURITY
    }
}

/// Whether `network` has the Sequentia mainnet's addresses: bech32 `bc`,
/// blech32 `sqb` (the node's `sequentia` chain). The mainnet's genesis is not
/// fixed yet, so its addresses are what names it.
fn is_sequentia_mainnet(network: &Network) -> bool {
    let params = network.address_params();
    params.bech_hrp.to_string() == "bc" && params.blech_hrp.to_string() == "sqb"
}

/// Blocks until the coinbase output of a transaction confirmed at `height` may
/// be spent in the next block, with the chain's tip at `tip_height` and a
/// maturity of `maturity`: 0 once `tip + 1 - height >= maturity`, the node's
/// test for a spend in the next block (`bad-txns-premature-spend-of-coinbase`
/// below it). An unconfirmed coinbase waits the whole maturity.
pub fn coinbase_blocks_to_spend(height: Option<u32>, tip_height: u32, maturity: u32) -> u32 {
    match height {
        None => maturity,
        Some(h) => {
            let next = tip_height.saturating_add(1);
            let depth = next.saturating_sub(h);
            maturity.saturating_sub(depth)
        }
    }
}

/// The staking key's public key at `m/2/0` under `signer`'s master key: the one
/// source of the key a wallet is built with
/// ([`crate::WolletBuilder::with_staking_key`]). In the browser bindings it is
/// `Signer.stakerPublicKey()`.
pub fn staking_public_key<S: lwk_common::Signer>(signer: &S) -> Result<String, Error> {
    let path = elements::bitcoin::bip32::DerivationPath::from(
        STAKING_KEY_PATH
            .iter()
            .map(|i| ChildNumber::Normal { index: *i })
            .collect::<Vec<_>>(),
    );
    let xpub = signer
        .derive_xpub(&path)
        .map_err(|e| Error::Generic(format!("derive the staking key: {e:?}")))?;
    Ok(xpub.public_key.to_string())
}

/// The wallet's staking key, as the wallet tracks it.
#[derive(Debug, Clone)]
pub(crate) struct StakingKey {
    /// The key, as given.
    pub(crate) public_key: elements::bitcoin::PublicKey,
    /// Its `P2WPKH`.
    pub(crate) script: Script,
    /// The blinding public key the wallet's descriptor gives that script, so a
    /// confidential payment to the key's `blech32` address is unblinded like
    /// any other of the wallet's.
    pub(crate) blinding_pubkey: Option<BlindingPublicKey>,
    /// `elwpkh([fingerprint/2/0]key)`: what a spend of one of its coins is
    /// signed and finalised with.
    pub(crate) descriptor: Descriptor<DefiniteDescriptorKey>,
}

impl StakingKey {
    /// The staking key `public_key` (33-byte compressed, hex) of the wallet with
    /// `descriptor`, whose master fingerprint is read from the descriptor's key
    /// origin.
    pub(crate) fn new(descriptor: &WolletDescriptor, public_key: &str) -> Result<Self, Error> {
        let key = elements::bitcoin::PublicKey::from_str(public_key.trim())
            .map_err(|e| Error::Generic(format!("invalid staking key: {e}")))?;
        if !key.compressed {
            return Err(Error::Generic(
                "the staking key must be a 33-byte compressed public key".into(),
            ));
        }
        let fingerprint = master_fingerprint(descriptor)?;
        let text = format!(
            "elwpkh([{fingerprint}/{}/{}]{key})",
            STAKING_KEY_PATH[0], STAKING_KEY_PATH[1]
        );
        let descriptor_key = Descriptor::<DescriptorPublicKey>::from_str(&text)
            .map_err(|e| Error::Generic(format!("staking key descriptor: {e}")))?;
        let definite = descriptor_key
            .at_derivation_index(0)
            .map_err(|e| Error::Generic(format!("staking key descriptor: {e}")))?;
        let script = definite.script_pubkey();
        let blinding_pubkey = descriptor
            .blinding_key_for_script(&script)
            .map(|sk| sk.public_key(&crate::EC));
        Ok(Self {
            public_key: key,
            script,
            blinding_pubkey,
            descriptor: definite,
        })
    }
}

/// The master fingerprint every key of `descriptor` names in its origin. The
/// staking key's origin must name the same master, or the signer cannot tell
/// the coin is its own.
fn master_fingerprint(descriptor: &WolletDescriptor) -> Result<Fingerprint, Error> {
    let desc = descriptor.descriptor()?;
    let mut fingerprints = vec![];
    let mut without_origin = false;
    desc.for_each_key(|k| {
        match k {
            DescriptorPublicKey::XPub(x) => match &x.origin {
                Some((fp, _)) => fingerprints.push(*fp),
                None => without_origin = true,
            },
            DescriptorPublicKey::MultiXPub(x) => match &x.origin {
                Some((fp, _)) => fingerprints.push(*fp),
                None => without_origin = true,
            },
            DescriptorPublicKey::Single(s) => match &s.origin {
                Some((fp, _)) => fingerprints.push(*fp),
                None => without_origin = true,
            },
        }
        true
    });
    fingerprints.dedup();
    match (fingerprints.as_slice(), without_origin) {
        ([fp], false) => Ok(*fp),
        _ => Err(Error::Generic(
            "a staking key needs a descriptor with one key and its key origin, which names the master fingerprint the key is derived under".into(),
        )),
    }
}

/// A coin of the wallet's staking key, as [`crate::Wollet::staking_key_coins`]
/// reports it.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct StakingKeyCoin {
    /// The coin.
    pub outpoint: OutPoint,
    /// Its asset.
    pub asset: elements::AssetId,
    /// Its value, in the asset's atoms.
    pub value: u64,
    /// The height of the block that confirmed it; `None` while unconfirmed.
    pub height: Option<u32>,
    /// Whether it was paid in confidence (a blinded output this wallet unblinds).
    pub confidential: bool,
    /// Whether it is a block's coinbase output (a block reward or a lottery draw).
    pub coinbase: bool,
    /// Blocks before the next block may spend it: 0 for any coin but an
    /// immature coinbase output.
    pub blocks_to_spend: u32,
    /// Whether the wallet's balance counts it and a transaction the kit builds
    /// may spend it: any coin but an immature coinbase output.
    pub spendable: bool,
}

#[cfg(test)]
mod tests {
    use std::str::FromStr;

    use elements::bitcoin::bip32::DerivationPath;
    use elements::pset::PartiallySignedTransaction;
    use lwk_common::Signer as _;
    use lwk_signer::SwSigner;

    use super::*;
    use crate::{WolletBuilder, WolletDescriptor};

    const MNEMONIC: &str =
        "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

    fn signer_and_desc() -> (SwSigner, WolletDescriptor, String) {
        let signer = SwSigner::new(MNEMONIC, false).unwrap();
        let desc = signer.wpkh_slip77_descriptor().unwrap();
        let path = DerivationPath::from_str("m/2/0").unwrap();
        let key = signer.derive_xpub(&path).unwrap().public_key.to_string();
        (signer, WolletDescriptor::from_str(&desc).unwrap(), key)
    }

    #[test]
    fn a_coinbase_waits_until_the_next_block_may_spend_it() {
        // Confirmed at 10 with a maturity of 100: the next block may spend it
        // from height 110, so from a tip of 109.
        assert_eq!(coinbase_blocks_to_spend(Some(10), 108, 100), 1);
        assert_eq!(coinbase_blocks_to_spend(Some(10), 109, 100), 0);
        assert_eq!(coinbase_blocks_to_spend(Some(10), 10, 100), 99);
        assert_eq!(coinbase_blocks_to_spend(None, 500, 100), 100);
        assert_eq!(coinbase_blocks_to_spend(Some(10), 5_000, 100), 0);
    }

    #[test]
    fn the_testnet_matures_coinbases_in_a_thousand_blocks() {
        let testnet = Network::sequentia_testnet();
        assert_eq!(coinbase_maturity(&testnet, 93_799), 100);
        assert_eq!(coinbase_maturity(&testnet, 93_800), 1_000);
        assert_eq!(coinbase_maturity(&Network::default_regtest(), 93_800), 100);
    }

    #[test]
    fn the_testnet_is_known_by_its_genesis_however_built() {
        let testnet = Network::sequentia_testnet();
        let built_otherwise = Network::CustomElements(
            lwk_common::ElementsParamsBuilder::new()
                .with_genesis_hash(testnet.genesis_hash())
                .with_policy_asset(*testnet.policy_asset())
                .with_name("my-testnet")
                .build()
                .unwrap(),
        );
        assert_ne!(built_otherwise, testnet);
        assert_eq!(coinbase_maturity(&built_otherwise, 93_800), 1_000);
        assert_eq!(coinbase_maturity(&built_otherwise, 93_799), 100);
    }

    #[test]
    fn the_mainnet_matures_coinbases_in_a_thousand_blocks_from_the_first() {
        use elements::bitcoin::bech32::Hrp;
        static MAINNET: elements::AddressParams = elements::AddressParams {
            p2pkh_prefix: 0,
            p2sh_prefix: 5,
            blinded_prefix: 12,
            bech_hrp: Hrp::parse_unchecked("bc"),
            blech_hrp: Hrp::parse_unchecked("sqb"),
        };
        let mainnet = Network::CustomElements(
            lwk_common::ElementsParamsBuilder::new()
                .with_address_params(&MAINNET)
                .build()
                .unwrap(),
        );
        assert_eq!(coinbase_maturity(&mainnet, 1), 1_000);
        assert_eq!(coinbase_maturity(&mainnet, 500_000), 1_000);
    }

    #[test]
    fn a_staking_key_is_a_compressed_key_under_the_descriptors_master() {
        let (_, desc, key) = signer_and_desc();
        let staking = StakingKey::new(&desc, &key).unwrap();
        let pk = elements::bitcoin::PublicKey::from_str(&key).unwrap();
        assert_eq!(
            staking.script,
            crate::sequentia_stake_records::key_coin_script(&pk.to_bytes())
        );
        assert!(staking.blinding_pubkey.is_some());
        assert!(StakingKey::new(&desc, "02").is_err());
        let uncompressed = elements::bitcoin::PublicKey {
            compressed: false,
            inner: pk.inner,
        };
        assert!(StakingKey::new(&desc, &uncompressed.to_string()).is_err());
        // A descriptor with no key origin names no master to sign under.
        let text = desc.to_string();
        let text = text.split('#').next().unwrap();
        let bare = WolletDescriptor::from_str(&text.replace(&desc_origin(&desc), "")).unwrap();
        let err = StakingKey::new(&bare, &key).unwrap_err().to_string();
        assert!(err.contains("key origin"), "{err}");
    }

    /// The `[fingerprint/84h/1h/0h]` part of a descriptor.
    fn desc_origin(desc: &WolletDescriptor) -> String {
        let s = desc.to_string();
        let start = s.find('[').unwrap();
        let end = s.find(']').unwrap();
        s[start..=end].to_string()
    }

    #[test]
    fn the_key_changes_neither_the_state_nor_the_descriptors_coins() {
        let (_, desc, key) = signer_and_desc();
        let network = Network::default_regtest();
        let with = WolletBuilder::new(network, desc.clone())
            .with_staking_key(&key)
            .build()
            .unwrap();
        let without = WolletBuilder::new(network, desc).build().unwrap();
        assert_eq!(with.status(), without.status());
        assert!(with.staking_key_script().is_some());
        assert!(without.staking_key_script().is_none());
        assert_eq!(
            with.address(Some(0)).unwrap().address(),
            without.address(Some(0)).unwrap().address()
        );
        // A utxo_only wallet has no history of the key to read.
        let (_, desc, key) = signer_and_desc();
        assert!(WolletBuilder::new(network, desc)
            .utxo_only(true)
            .with_staking_key(&key)
            .build()
            .is_err());
    }

    #[test]
    fn a_zero_value_payment_to_the_key_is_not_a_coin() {
        use elements::hashes::Hash as _;
        let (_, desc, key) = signer_and_desc();
        let wollet = WolletBuilder::new(Network::default_regtest(), desc)
            .with_staking_key(&key)
            .build()
            .unwrap();
        let script = wollet.staking_key_script().unwrap();
        let asset = *Network::default_regtest().policy_asset();
        let pays = |value: u64| {
            let mut tx = elements::Transaction {
                version: 2,
                lock_time: elements::LockTime::ZERO,
                input: vec![elements::TxIn::default()],
                output: vec![elements::TxOut {
                    script_pubkey: script.clone(),
                    value: elements::confidential::Value::Explicit(value),
                    asset: elements::confidential::Asset::Explicit(asset),
                    ..Default::default()
                }],
            };
            tx.input[0].previous_output =
                OutPoint::new(elements::Txid::all_zeros(), value as u32 + 1);
            tx
        };
        let mut wollet = wollet;
        wollet.apply_transaction(pays(0)).unwrap();
        wollet.apply_transaction(pays(5_000)).unwrap();
        let coins = wollet.staking_key_coins().unwrap();
        assert_eq!(coins.len(), 1, "{coins:?}");
        assert_eq!(coins[0].value, 5_000);
        assert_eq!(*wollet.balance().unwrap().get(&asset).unwrap(), 5_000);
    }

    #[test]
    fn a_coin_of_the_key_is_signed_through_its_origin() {
        let (signer, desc, key) = signer_and_desc();
        let wollet = WolletBuilder::new(Network::default_regtest(), desc)
            .with_staking_key(&key)
            .build()
            .unwrap();
        let script = wollet.staking_key_script().unwrap();
        let mut pset = PartiallySignedTransaction::new_v2();
        let mut input = elements::pset::Input::from_prevout(OutPoint::default());
        input.witness_utxo = Some(elements::TxOut {
            script_pubkey: script,
            value: elements::confidential::Value::Explicit(1_000),
            asset: elements::confidential::Asset::Explicit(elements::AssetId::default()),
            ..Default::default()
        });
        pset.add_input(input);
        wollet.add_details(&mut pset).unwrap();
        let origins: Vec<_> = pset.inputs()[0].bip32_derivation.iter().collect();
        assert_eq!(origins.len(), 1);
        let (pk, (fp, path)) = origins[0];
        assert_eq!(pk.to_string(), key);
        assert_eq!(*fp, signer.fingerprint());
        assert_eq!(*path, DerivationPath::from_str("m/2/0").unwrap());
    }
}
