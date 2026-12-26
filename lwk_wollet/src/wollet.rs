use crate::bitcoin::bip32::Fingerprint;
use crate::cache::{Cache, Height, ScriptBatch, Timestamp, BATCH_SIZE};
use crate::clients::{try_unblind, LastUnused};
use crate::descriptor::Chain;
use crate::elements::confidential::{AssetBlindingFactor, ValueBlindingFactor};
use crate::elements::pset::PartiallySignedTransaction;
use crate::elements::secp256k1_zkp::ZERO_TWEAK;
use crate::elements::{AssetId, BlockHash, OutPoint, Script, Transaction, TxOutSecrets, Txid};
use crate::error::Error;
use crate::hashes::{sha256t_hash_newtype, Hash};
use crate::model::{
    AddressResult, BitcoinAddressResult, ExternalUtxo, IssuanceDetails, WalletTx, WalletTxOut,
};
use crate::staking_key::{
    coinbase_blocks_to_spend, coinbase_maturity, StakingKey, StakingKeyCoin, STAKING_KEY_SLOT,
    STAKING_KEY_WILDCARD_INDEX,
};
use crate::tx_builder::{extract_issuances, WolletTxBuilder};
use crate::update::UpdatesPersister;
use crate::util::EC;
use crate::Network;
use crate::{BlindingPublicKey, WolletDescriptor};
use elements::bitcoin::bip32::ChildNumber;
use elements::{bitcoin, Address};
use elements_miniscript::psbt::PsbtExt;
use elements_miniscript::{BtcDescriptor, ForEachKey};
use elements_miniscript::{
    ConfidentialDescriptor, DefiniteDescriptorKey, Descriptor, DescriptorPublicKey,
};
use fxhash::FxHasher;
use lwk_common::{
    burn_script, get_genesis_hash, pset_issuances, pset_signatures, Balance, DynStore,
    EncryptedStore, FakeStore, FileStore, MemoryStore, PsetDetails,
};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::hash::Hasher;
use std::path::Path;
use std::sync::{atomic, Arc};

sha256t_hash_newtype! {
    /// The tag of the hash
    pub struct DirectoryIdTag = hash_str("LWK-FS-Directory-Id/1.0");

    /// A tagged hash to generate the name of the subdirectory to store cache content
    #[hash_newtype(forward)]
    pub struct DirectoryIdHash(_);
}

/// A watch-only wallet defined by a CT descriptor.
pub struct Wollet {
    pub(crate) network: Network,
    pub(crate) cache: Cache,
    pub(crate) descriptor: WolletDescriptor,

    // Fields for managing `Update`s
    pub(crate) updates_persister: UpdatesPersister,

    /// cached value
    max_weight_to_satisfy: usize,
    utxo_only: bool,

    /// The wallet's staking key, tracked beside the descriptor
    /// ([`crate::staking_key`]).
    pub(crate) staking_key: Option<StakingKey>,
    /// The chain's coinbase maturity, when it is not the network's default.
    coinbase_maturity: Option<u32>,
}

/// A builder for constructing [`Wollet`] instances
#[derive(Debug)]
pub struct WolletBuilder {
    network: Network,
    descriptor: WolletDescriptor,
    with_stores_disallowed: bool,
    updates_store: Arc<dyn DynStore>,
    /// Number of updates to trigger merge. None disables merging.
    merge_threshold: Option<usize>,
    encrypt_updates_store: Option<bool>,
    txs_store: Arc<dyn DynStore>,
    encrypt_txs_store: Option<bool>,
    utxo_only: bool,
    staking_key: Option<String>,
    coinbase_maturity: Option<u32>,
}

impl WolletBuilder {
    /// Create a `Wollet` builder
    pub fn new(network: Network, descriptor: WolletDescriptor) -> Self {
        Self {
            network,
            descriptor,
            with_stores_disallowed: false,
            updates_store: Arc::new(FakeStore::new()),
            encrypt_updates_store: None,
            txs_store: Arc::new(MemoryStore::new()),
            encrypt_txs_store: None,
            merge_threshold: None,
            utxo_only: false,
            staking_key: None,
            coinbase_maturity: None,
        }
    }

    /// Track the wallet's staking key (`m/2/0` under the master key, given as a
    /// 33-byte compressed public key in hex) as part of the wallet: its coins
    /// count in the balance and every transaction the kit builds may spend them
    /// ([`crate::staking_key`]). The key's origin is the master fingerprint of
    /// the descriptor's key origin, so the descriptor must carry one.
    ///
    /// Take the key from the wallet's own signer and nowhere else:
    /// [`crate::staking_key::staking_public_key`] (in the browser bindings,
    /// `Signer.stakerPublicKey()`), and check it with
    /// [`Wollet::check_staking_key`] where the signer is at hand.
    pub fn with_staking_key(mut self, public_key: &str) -> Self {
        self.staking_key = Some(public_key.to_string());
        self
    }

    /// The chain's coinbase maturity, in blocks, when it is not the network's
    /// ([`crate::staking_key::coinbase_maturity`]). The kit knows the Sequentia
    /// testnet's (by its genesis) and mainnet's (by its `bc`/`sqb` addresses),
    /// and gives any other network 100. Pass the figure here on a custom chain
    /// started with `-con_coinbase_maturity`, and on a custom chain that uses
    /// the mainnet's address prefixes, which the kit would otherwise take for
    /// the mainnet (1,000): a wrong figure counts a block reward before the
    /// chain lets it be spent, or after.
    pub fn with_coinbase_maturity(mut self, blocks: u32) -> Self {
        self.coinbase_maturity = Some(blocks);
        self
    }

    /// Set all key-value stores for peristence
    ///
    /// **Experimental**: this API might change without notice.
    ///
    /// Use `store` for all key-value stores used by the `Wollet`.
    pub fn with_stores(mut self, store: Arc<dyn DynStore>) -> Result<Self, Error> {
        if self.with_stores_disallowed {
            return Err(Error::Generic(
                "`with_stores` must be called before other functions".into(),
            ));
        }
        self.updates_store = store.clone();
        self.txs_store = store;
        self.merge_threshold = Some(1);
        Ok(self)
    }

    /// Set a threshold to merge updates
    ///
    /// **Experimental**: this API might change without notice.
    ///
    /// When the number of updates exceeds the threshold, they are merged into one.
    /// Set to None to disable merging (default).
    pub fn with_merge_threshold(mut self, threshold: Option<usize>) -> Self {
        self.merge_threshold = threshold;
        self.with_stores_disallowed = true;
        self
    }

    /// Allow the `Wollet` to work with `utxo_only` clients
    ///
    /// **Experimental**: this API might change without notice.
    ///
    /// [`crate::clients::EsploraClientBuilder`] allows to create clients will only fetch transactions with
    /// unspent outputs to minimize the network and memory usage.
    ///
    /// If `utxo_only` is `true`, the `Wollet` will only work with `utxo_only` clients.
    /// If `utxo_only` is `false` (default), the `Wollet` will only work with non-`utxo_only` clients.
    pub fn utxo_only(mut self, utxo_only: bool) -> Self {
        self.utxo_only = utxo_only;
        self
    }

    /// Specify the store used to persist `Update`s
    ///
    /// **Experimental**: this API might change without notice.
    pub fn with_updates_store(mut self, store: Arc<dyn DynStore>) -> Self {
        self.updates_store = store;
        self.with_stores_disallowed = true;
        self
    }

    /// Specify the `Wollet` store for persistence
    #[deprecated(
        since = "0.17.0",
        note = "please use `with_stores` or `with_updates_store`"
    )]
    pub fn with_store(mut self, store: Arc<dyn DynStore>) -> Self {
        self.updates_store = store;
        self.with_stores_disallowed = true;
        self
    }

    /// Specify the store used to persist wallet transactions
    ///
    /// **Experimental**: this API might change without notice.
    pub fn with_txs_store(mut self, store: Arc<dyn DynStore>) -> Self {
        self.txs_store = store;
        self.with_stores_disallowed = true;
        self
    }

    /// Set encryption for txs store
    ///
    /// **Experimental**: this API might change without notice.
    ///
    /// Default: encrypted if store is persisted
    pub fn set_encryption_txs_store(mut self, encrypt: bool) -> Self {
        self.encrypt_txs_store = Some(encrypt);
        self
    }

    /// Set encryption for updates store
    ///
    /// **Experimental**: this API might change without notice.
    ///
    /// Default: encrypted if store is persisted
    pub fn set_encryption_updates_store(mut self, encrypt: bool) -> Self {
        self.encrypt_updates_store = Some(encrypt);
        self
    }

    /// Create the legacy `Wollet` (unencrypted) updates store
    pub fn create_legacy_fs_store<P: AsRef<Path>>(&self, datadir: P) -> Result<FileStore, Error> {
        // Build path: datadir/network/enc_cache/hash(descriptor)
        let mut path = datadir.as_ref().to_path_buf();
        path.push(self.network.as_str());
        path.push("enc_cache");
        path.push(DirectoryIdHash::hash(self.descriptor.to_string().as_bytes()).to_string());

        let file_store = FileStore::new(path)?;
        Ok(file_store)
    }

    /// Use the legacy `Wollet` store
    pub fn with_legacy_fs_store<P: AsRef<Path>>(mut self, datadir: P) -> Result<Self, Error> {
        let file_store = self.create_legacy_fs_store(datadir)?;
        self.updates_store = Arc::new(file_store);
        self.with_stores_disallowed = true;
        Ok(self)
    }

    /// Build the `Wollet`
    pub fn build(self) -> Result<Wollet, Error> {
        if self.txs_store.is_persisted() && self.merge_threshold != Some(1) {
            // This simplifies implementation, otherwise we would need to remember in which
            // update each transaction was added.
            return Err(Error::Generic(
                "If txs store is persited, merge threshold must be 1".into(),
            ));
        }

        let encrypt_txs_store = self
            .encrypt_txs_store
            .unwrap_or(self.txs_store.is_persisted());
        let txs_store = if encrypt_txs_store {
            let key_bytes = self.descriptor.encryption_key_bytes();
            let encrypted_store =
                EncryptedStore::new_with_key_encryption(self.txs_store, key_bytes);
            Arc::new(encrypted_store)
        } else {
            self.txs_store
        };

        let encrypt_updates_store = self
            .encrypt_updates_store
            .unwrap_or(self.updates_store.is_persisted());
        let updates_store = if encrypt_updates_store {
            let key_bytes = self.descriptor.encryption_key_bytes();
            // For updates, keys are not encrypted
            let encrypted_store = EncryptedStore::new(self.updates_store, key_bytes);
            Arc::new(encrypted_store)
        } else {
            self.updates_store
        };

        let staking_key = match &self.staking_key {
            Some(key) => {
                if self.utxo_only {
                    return Err(Error::Generic(
                        "a staking key needs a wallet that reads whole histories, not a utxo_only one".into(),
                    ));
                }
                let staking = StakingKey::new(&self.descriptor, key)?;
                // A descriptor that derives the key itself would hold its
                // coins twice. The key's path ends in 0, so it can only be a
                // descriptor's script at index 0, or a single-key descriptor's.
                for chain in [Chain::External, Chain::Internal] {
                    if let Ok(script) = self.descriptor.script_pubkey(chain, 0) {
                        if script == staking.script {
                            return Err(Error::Generic(
                                "this descriptor derives the staking key itself; build the wallet without with_staking_key".into(),
                            ));
                        }
                    }
                }
                Some(staking)
            }
            None => None,
        };
        let mut cache = Cache::new(txs_store);
        // The staking key's script takes its slot before any persisted update is
        // replayed, so that its coins are tracked from the first one.
        if let Some(key) = &staking_key {
            cache.paths.insert(key.script.clone(), STAKING_KEY_SLOT);
            cache
                .scripts
                .insert(STAKING_KEY_SLOT, (key.script.clone(), key.blinding_pubkey));
        }
        let max_weight_to_satisfy = match self.descriptor.definite_descriptor(Chain::External, 0) {
            Ok(d) => d.max_weight_to_satisfy()?,
            Err(_) => 0, // If we don't have the descriptor we don't know this value
        };
        let updates_persister = UpdatesPersister::new(updates_store, self.merge_threshold);
        let mut wollet = Wollet {
            cache,
            network: self.network,
            descriptor: self.descriptor,
            updates_persister,
            max_weight_to_satisfy,
            utxo_only: self.utxo_only,
            staking_key,
            coinbase_maturity: self.coinbase_maturity,
        };

        wollet.restore_updates()?;

        wollet.cache.add_txids_from_txs_store();
        Ok(wollet)
    }
}

/// A coincise state of the wallet, in particular having only transactions ids instead of full
/// transactions and missing other things not strictly needed for a scan.
/// By using this instead of a borrow of the wallet we can release locks
pub struct WolletConciseState {
    wollet_status: u64,
    descriptor: WolletDescriptor,
    txs: HashSet<Txid>,
    paths: HashMap<Script, (Chain, ChildNumber)>,
    scripts: HashMap<(Chain, ChildNumber), (Script, Option<BlindingPublicKey>)>,
    heights: HashMap<Txid, Option<Height>>,
    tip: (Height, BlockHash),
    last_unused: LastUnused,
    utxo_only: bool,
    staking_key_script: Option<Script>,
}

pub trait WolletState {
    fn get_script_batch(&self, batch: u32, ext_int: Chain) -> Result<ScriptBatch, Error>;
    fn get_or_derive(
        &self,
        ext_int: Chain,
        child: ChildNumber,
    ) -> Result<(Script, Option<BlindingPublicKey>, bool), Error>;
    fn heights(&self) -> &HashMap<Txid, Option<Height>>;
    fn paths(&self) -> &HashMap<Script, (Chain, ChildNumber)>;
    fn txs(&self) -> HashSet<Txid>;
    fn tip(&self) -> (Height, BlockHash);
    fn last_unused(&self) -> LastUnused; // TODO change to &LastUnused when possible
    fn descriptor(&self) -> WolletDescriptor;
    fn wollet_status(&self) -> u64;
    fn utxo_only(&self) -> bool;
    /// The wallet's staking key script, which every scan reads beside the
    /// descriptor's scripts ([`crate::staking_key`]).
    fn staking_key_script(&self) -> Option<Script> {
        None
    }
}

impl WolletState for WolletConciseState {
    // TODO duplicated from Wollet
    fn get_script_batch(&self, batch: u32, ext_int: Chain) -> Result<ScriptBatch, Error> {
        let descriptor = &self.descriptor;
        let mut result = ScriptBatch {
            cached: true,
            ..Default::default()
        };

        // For Spks, return all scripts in batch 0, empty for subsequent batches
        if let Some(count) = descriptor.spk_count() {
            if batch > 0 {
                return Ok(result);
            }
            for j in 0..count as u32 {
                let child = ChildNumber::from_normal_idx(j)?;
                let (script, blinding_pubkey, cached) =
                    self.get_or_derive(Chain::External, child)?;
                result.cached = cached;
                result
                    .value
                    .push((script, (Chain::External, child, blinding_pubkey)));
            }
            return Ok(result);
        }

        let start = batch * BATCH_SIZE;
        let end = start + BATCH_SIZE;
        for j in start..end {
            let child = ChildNumber::from_normal_idx(j)?;
            let (script, blinding_pubkey, cached) = self.get_or_derive(ext_int, child)?;
            result.cached = cached;
            result
                .value
                .push((script, (ext_int, child, blinding_pubkey)));
        }

        Ok(result)
    }

    fn get_or_derive(
        &self,
        ext_int: Chain,
        child: ChildNumber,
    ) -> Result<(Script, Option<BlindingPublicKey>, bool), Error> {
        let opt_script = self.scripts.get(&(ext_int, child));
        let (script, blinding_pubkey, cached) = match opt_script {
            Some((script, blinding_pubkey)) => (script.clone(), *blinding_pubkey, true),
            None => {
                let (script, blinding_pubkey) = self
                    .descriptor
                    .derive_script_and_blinding_key(ext_int, child)?;
                (script, blinding_pubkey, false)
            }
        };
        Ok((script, blinding_pubkey, cached))
    }

    fn heights(&self) -> &HashMap<Txid, Option<Height>> {
        &self.heights
    }

    fn paths(&self) -> &HashMap<Script, (Chain, ChildNumber)> {
        &self.paths
    }

    fn txs(&self) -> HashSet<Txid> {
        self.txs.clone()
    }

    fn tip(&self) -> (Height, BlockHash) {
        self.tip
    }

    fn last_unused(&self) -> LastUnused {
        self.last_unused.clone()
    }

    fn descriptor(&self) -> WolletDescriptor {
        self.descriptor.clone()
    }

    fn wollet_status(&self) -> u64 {
        self.wollet_status
    }

    fn utxo_only(&self) -> bool {
        self.utxo_only
    }

    fn staking_key_script(&self) -> Option<Script> {
        self.staking_key_script.clone()
    }
}

impl std::fmt::Debug for Wollet {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> Result<(), std::fmt::Error> {
        write!(f, "wollet({:?})", self.descriptor)
    }
}

impl WolletState for Wollet {
    fn get_script_batch(&self, batch: u32, ext_int: Chain) -> Result<ScriptBatch, Error> {
        self.cache
            .get_script_batch(batch, &self.descriptor, ext_int)
    }

    fn get_or_derive(
        &self,
        ext_int: Chain,
        child: ChildNumber,
    ) -> Result<(Script, Option<BlindingPublicKey>, bool), Error> {
        self.cache.get_or_derive(ext_int, child, &self.descriptor)
    }

    fn heights(&self) -> &HashMap<Txid, Option<Height>> {
        self.cache.heights()
    }

    fn paths(&self) -> &HashMap<Script, (Chain, ChildNumber)> {
        &self.cache.paths
    }

    fn txs(&self) -> HashSet<Txid> {
        self.cache.all_txids().clone()
    }

    fn tip(&self) -> (Height, BlockHash) {
        self.cache.tip
    }

    fn last_unused(&self) -> LastUnused {
        // TODO use LastUnused internally in Wollet
        LastUnused {
            internal: self.last_unused_internal(),
            external: self.last_unused_external(),
        }
    }

    fn descriptor(&self) -> WolletDescriptor {
        self.wollet_descriptor()
    }

    fn wollet_status(&self) -> u64 {
        self.status()
    }

    fn utxo_only(&self) -> bool {
        self.utxo_only
    }

    fn staking_key_script(&self) -> Option<Script> {
        self.staking_key.as_ref().map(|k| k.script.clone())
    }
}

impl std::hash::Hash for Wollet {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.network.hash(state);
        self.cache.hash(state);
        self.descriptor.hash(state);
    }
}

impl Wollet {
    /// Create a new wallet
    pub fn new(
        network: Network,
        store: Arc<dyn DynStore>,
        descriptor: WolletDescriptor,
    ) -> Result<Self, Error> {
        WolletBuilder::new(network, descriptor)
            .with_updates_store(store)
            .build()
    }

    /// Whether the wallet is segwit (BIP141)
    pub fn is_segwit(&self) -> bool {
        self.descriptor()
            .is_ok_and(|d| d.descriptor.desc_type().segwit_version().is_some())
    }

    /// Whether the wallet is AMP0
    #[cfg(feature = "amp0")]
    pub fn is_amp0(&self) -> bool {
        self.descriptor.is_amp0()
    }

    /// Whether the wallet is `utxo_only`
    pub fn utxo_only(&self) -> bool {
        self.utxo_only
    }

    /// Max weight to satisfy for inputs belonging to this wallet
    pub fn max_weight_to_satisfy(&self) -> usize {
        self.max_weight_to_satisfy
    }

    /// Get a concise state of the wallet, allowing to perform a scan (like [`crate::clients::blocking::BlockchainBackend::full_scan()`]) without holding the lock on the wallet.
    pub fn state(&self) -> WolletConciseState {
        let cache = &self.cache;
        WolletConciseState {
            wollet_status: self.status(),
            descriptor: self.wollet_descriptor(),
            txs: cache.all_txids().clone(),
            paths: cache.paths.clone(),
            scripts: cache.scripts.clone(),
            heights: cache.heights().clone(),
            tip: cache.tip,
            last_unused: LastUnused {
                internal: cache.last_unused_internal.load(atomic::Ordering::Relaxed),
                external: cache.last_unused_external.load(atomic::Ordering::Relaxed),
            },
            utxo_only: self.utxo_only,
            staking_key_script: self.staking_key.as_ref().map(|k| k.script.clone()),
        }
    }

    /// Create a new wallet persisting on file system
    #[deprecated(since = "0.16.0", note = "please use `WolletBuilder` instead")]
    pub fn with_fs_persist<P: AsRef<Path>>(
        network: Network,
        descriptor: WolletDescriptor,
        datadir: P,
    ) -> Result<Self, Error> {
        WolletBuilder::new(network, descriptor)
            .with_legacy_fs_store(datadir)?
            .build()
    }

    /// Create a new wallet which does not persist anything
    #[deprecated(since = "0.16.0", note = "please use `WolletBuilder` instead")]
    pub fn without_persist(network: Network, descriptor: WolletDescriptor) -> Result<Self, Error> {
        Self::new(network, Arc::new(FakeStore::new()), descriptor)
    }

    /// Get the network policy asset
    pub fn policy_asset(&self) -> AssetId {
        *self.network.policy_asset()
    }

    /// Creates a transaction builder with a reference to this wallet
    pub fn tx_builder(&self) -> WolletTxBuilder<'_> {
        WolletTxBuilder::new(self)
    }

    /// Get the network
    pub fn network(&self) -> Network {
        self.network
    }

    /// Get a reference of the wallet descriptor
    pub fn descriptor(&self) -> Result<&ConfidentialDescriptor<DescriptorPublicKey>, Error> {
        self.descriptor.ct_descriptor()
    }

    /// Get a copy of the wallet descriptor
    pub fn wollet_descriptor(&self) -> WolletDescriptor {
        self.descriptor.clone()
    }

    /// Get the blockchain tip
    pub fn tip(&self) -> Tip {
        let (height, hash) = self.cache.tip;
        let timestamp = self.cache.timestamps.get(&height).cloned();
        Tip {
            height,
            hash,
            timestamp,
        }
    }

    fn inner_address(&self, chain: Chain, index: Option<u32>) -> Result<AddressResult, Error> {
        let has_descriptor = self.descriptor.spk_count().is_none();
        if has_descriptor && !self.descriptor.has_wildcard() && index.is_some() {
            // Descriptor wollets without wildcard cannot pass the index
            return Err(Error::IndexWithoutWildcard);
        }
        if !has_descriptor && index.is_none() {
            // For wollets without descriptors, caller must pass index
            return Err(Error::UnsupportedWithoutDescriptor);
        }
        let index = match (chain, index) {
            (_, Some(i)) => i,
            (Chain::Internal, None) => self.last_unused_internal(),
            (Chain::External, None) => self.last_unused_external(),
        };

        let address = self
            .descriptor
            .inner_address(index, self.network.address_params(), chain)?;
        Ok(AddressResult::new(address, index))
    }

    /// Get a wallet address
    ///
    /// If Some return the address at the given index,
    /// otherwise the last unused address.
    pub fn address(&self, index: Option<u32>) -> Result<AddressResult, Error> {
        self.inner_address(Chain::External, index)
    }

    /// Get a wallet pegin address
    ///
    /// A pegin address is a bitcoin address, funds sent to this address are
    /// converted to liquid bitcoins.
    ///
    /// If Some return the address at the given index,
    /// otherwise the last unused address.
    pub fn pegin_address(
        &self,
        index: Option<u32>,
        fed_desc: BtcDescriptor<bitcoin::PublicKey>,
    ) -> Result<BitcoinAddressResult, Error> {
        let index = self.unwrap_or_last_unused(index);
        let network = match self.network() {
            Network::Liquid => bitcoin::Network::Bitcoin,
            Network::TestnetLiquid => bitcoin::Network::Testnet,
            Network::CustomElements(_) => bitcoin::Network::Regtest,
        };

        let address = self.descriptor.pegin_address(index, network, fed_desc)?;
        Ok(BitcoinAddressResult::new(address, index))
    }

    pub(crate) fn last_unused_external(&self) -> u32 {
        let cache = &self.cache;
        cache.last_unused_external.load(atomic::Ordering::Relaxed)
    }

    pub(crate) fn last_unused_internal(&self) -> u32 {
        let cache = &self.cache;
        cache.last_unused_internal.load(atomic::Ordering::Relaxed)
    }

    /// Returns the given `index` unwrapped if Some, otherwise
    /// takes the last unused external index of the wallet
    fn unwrap_or_last_unused(&self, index: Option<u32>) -> u32 {
        match index {
            Some(i) => i,
            None => self.last_unused_external(),
        }
    }

    /// Get a wallet change address
    ///
    /// If a specific descriptor is given for change addresses  it's used to derive this address
    /// Otherwise this is the same as `address()`
    ///
    /// If Some return the address at the given index,
    /// otherwise the last unused address.
    pub fn change(&self, index: Option<u32>) -> Result<AddressResult, Error> {
        self.inner_address(Chain::Internal, index)
    }

    fn utxos_inner(&self) -> Result<Vec<WalletTxOut>, Error> {
        let mut utxos = vec![];
        for (outpoint, script_pubkey) in self.cache.unspent() {
            // Technically all these unwrap and error mapping should not be necessary
            // as all these values should be in the cache, but better be safer here and don't panic
            let unblinded = *self
                .cache
                .get_unblinded(outpoint)
                .ok_or_else(|| Error::Generic("missing unblinded".into()))?;
            // On Sequentia the default is non-confidential, so explicit (unblinded)
            // outputs to our scripts are first-class wallet funds. Upstream Liquid
            // treats them as external-only and skips them here.
            #[cfg(not(feature = "sequentia"))]
            if is_explicit(&unblinded) {
                continue;
            }
            let height = self.cache.tx_height(&outpoint.txid).unwrap_or(&None);
            let index = self
                .index(script_pubkey)
                .ok()
                .ok_or_else(|| Error::Generic("missing index".into()))?;
            let blinding_pubkey = (!is_explicit(&unblinded))
                .then(|| {
                    self.cache
                        .scripts
                        .get(&(index.0, index.1.into()))
                        .and_then(|(_, blinding_pubkey)| *blinding_pubkey)
                })
                .flatten();
            let address = Address::from_script(
                script_pubkey,
                blinding_pubkey,
                self.network().address_params(),
            )
            .ok_or_else(|| Error::Generic("invalid scriptpubkey".into()))?;
            utxos.push(WalletTxOut {
                outpoint: *outpoint,
                script_pubkey: script_pubkey.clone(),
                height: *height,
                unblinded,
                wildcard_index: index.1,
                ext_int: index.0,
                is_spent: false,
                address,
            })
        }
        Ok(utxos)
    }

    /// True if the wallet holds any confidential (blinded) unspent output.
    /// On Sequentia, change is kept confidential only when a confidential input
    /// might be spent (Elements requires a confidential output to balance one);
    /// otherwise change is explicit, so spends of explicit funds stay fully
    /// non-confidential, matching Sequentia's default.
    #[cfg(feature = "sequentia")]
    pub(crate) fn has_confidential_utxo(&self) -> bool {
        for (outpoint, _) in self.cache.unspent() {
            if let Some(secrets) = self.cache.get_unblinded(outpoint) {
                if !is_explicit(secrets) {
                    return true;
                }
            }
        }
        false
    }

    fn txos_inner(&self) -> Result<Vec<WalletTxOut>, Error> {
        let mut txos = vec![];
        let unspent = self.cache.unspent();
        for (tx_id, height) in self.cache.sorted_txids() {
            let tx = self
                .cache
                .tx(tx_id)
                .ok_or_else(|| Error::Generic(format!("txos no tx {tx_id}")))?;
            let tx_txos = tx
                .output
                .iter()
                .enumerate()
                .map(|(vout, output)| {
                    let out_point = OutPoint {
                        txid: *tx_id,
                        vout: vout as u32,
                    };
                    (out_point, output, !unspent.contains_key(&out_point))
                })
                .filter_map(|(outpoint, output, is_spent)| {
                    let unblinded = *self.cache.get_unblinded(&outpoint)?;
                    let index = self.index(&output.script_pubkey).ok()?;
                    let blinding_pubkey = (!is_explicit(&unblinded))
                        .then(|| {
                            self.cache
                                .scripts
                                .get(&(index.0, index.1.into()))
                                .and_then(|(_, blinding_pubkey)| *blinding_pubkey)
                        })
                        .flatten();
                    let address = Address::from_script(
                        &output.script_pubkey,
                        blinding_pubkey,
                        self.network().address_params(),
                    )?;
                    Some(WalletTxOut {
                        outpoint,
                        script_pubkey: output.script_pubkey.clone(),
                        height: *height,
                        unblinded,
                        wildcard_index: index.1,
                        ext_int: index.0,
                        is_spent,
                        address,
                    })
                });
            txos.extend(tx_txos);
        }

        Ok(txos)
    }

    /// Get the wallet UTXOs: the unspent outputs on the descriptor's scripts.
    ///
    /// The staking key's coins are not listed here, since a caller that signs a
    /// listed coin itself from its `ext_int` and `wildcard_index` would derive
    /// the wrong key for one of them; [`Wollet::staking_key_coins`] lists those.
    /// [`Wollet::spendable_utxos`] lists what the balance counts and the kit's
    /// transactions may spend.
    pub fn utxos(&self) -> Result<Vec<WalletTxOut>, Error> {
        let mut utxos: Vec<_> = self
            .utxos_inner()?
            .into_iter()
            .filter(|u| !u.is_staking_key())
            .collect();
        utxos.sort_by(|a, b| b.unblinded.value.cmp(&a.unblinded.value));
        Ok(utxos)
    }

    /// Get the wallet outputs on the descriptor's scripts, including spent ones
    pub fn txos(&self) -> Result<Vec<WalletTxOut>, Error> {
        Ok(self
            .txos_inner()?
            .into_iter()
            .filter(|u| !u.is_staking_key())
            .collect())
    }

    pub(crate) fn txos_map(&self) -> Result<HashMap<OutPoint, WalletTxOut>, Error> {
        Ok(self
            .txos_inner()?
            .into_iter()
            .map(|txo| (txo.outpoint, txo))
            .collect())
    }

    /// The coins a transaction the kit builds may select: [`Wollet::spendable_utxos`].
    pub(crate) fn utxos_map(&self) -> Result<HashMap<OutPoint, WalletTxOut>, Error> {
        Ok(self
            .spendable_utxos()?
            .into_iter()
            .map(|txo| (txo.outpoint, txo))
            .collect())
    }

    /// The coins the wallet can spend in the next block, which are what
    /// [`Wollet::balance`] counts and what every transaction the kit builds
    /// selects from: the descriptor's coins and the staking key's
    /// ([`crate::staking_key`]), less any coinbase output the next block may not
    /// spend yet. Largest first.
    pub fn spendable_utxos(&self) -> Result<Vec<WalletTxOut>, Error> {
        let mut utxos = vec![];
        for u in self.utxos_inner()? {
            if is_empty_key_coin(&u) {
                continue;
            }
            if self.blocks_to_spend(&u)? > 0 {
                continue;
            }
            utxos.push(u);
        }
        utxos.sort_by(|a, b| b.unblinded.value.cmp(&a.unblinded.value));
        Ok(utxos)
    }

    /// Check that the wallet's staking key is `signer`'s own (`m/2/0` under its
    /// master key, [`crate::staking_key::staking_public_key`]). A wrong key
    /// would have the wallet count coins that its signer cannot spend.
    pub fn check_staking_key<S: lwk_common::Signer>(&self, signer: &S) -> Result<(), Error> {
        let Some(key) = self.staking_key.as_ref() else {
            return Err(Error::Generic("this wallet has no staking key".into()));
        };
        let expected = crate::staking_key::staking_public_key(signer)?;
        if key.public_key.to_string() != expected {
            return Err(Error::Generic(format!(
                "the wallet's staking key {} is not this signer's ({expected}, at m/2/0)",
                key.public_key
            )));
        }
        Ok(())
    }

    /// Whether `script_pubkey` is the wallet's staking key's.
    pub fn is_staking_key_script(&self, script_pubkey: &Script) -> bool {
        self.staking_key
            .as_ref()
            .is_some_and(|k| k.script == *script_pubkey)
    }

    /// The wallet's staking key's `P2WPKH`, when the wallet was built with one
    /// ([`WolletBuilder::with_staking_key`]).
    pub fn staking_key_script(&self) -> Option<Script> {
        self.staking_key.as_ref().map(|k| k.script.clone())
    }

    /// The chain's coinbase maturity for a spend in the block at `spend_height`
    /// ([`WolletBuilder::with_coinbase_maturity`], or the network's).
    pub fn coinbase_maturity(&self, spend_height: u32) -> u32 {
        self.coinbase_maturity
            .unwrap_or_else(|| coinbase_maturity(&self.network, spend_height))
    }

    /// Blocks before the next block may spend `utxo`: 0 for any coin but an
    /// immature coinbase output.
    pub fn blocks_to_spend(&self, utxo: &WalletTxOut) -> Result<u32, Error> {
        let tx = match self.cache.tx(&utxo.outpoint.txid) {
            Some(tx) => tx,
            None => return Ok(0),
        };
        if !tx.is_coinbase() {
            return Ok(0);
        }
        let tip = self.cache.tip.0;
        let maturity = self.coinbase_maturity(tip.saturating_add(1));
        Ok(coinbase_blocks_to_spend(utxo.height, tip, maturity))
    }

    /// Every unspent coin of the wallet's staking key, including an immature
    /// coinbase output, which the balance does not count yet. Empty when the
    /// wallet has no staking key.
    pub fn staking_key_coins(&self) -> Result<Vec<StakingKeyCoin>, Error> {
        let mut coins = vec![];
        for u in self.utxos_inner()? {
            if !u.is_staking_key() || is_empty_key_coin(&u) {
                continue;
            }
            let coinbase = self
                .cache
                .tx(&u.outpoint.txid)
                .is_some_and(|tx| tx.is_coinbase());
            let blocks_to_spend = self.blocks_to_spend(&u)?;
            coins.push(StakingKeyCoin {
                outpoint: u.outpoint,
                asset: u.unblinded.asset,
                value: u.unblinded.value,
                height: u.height,
                confidential: !is_explicit(&u.unblinded),
                coinbase,
                blocks_to_spend,
                spendable: blocks_to_spend == 0,
            });
        }
        coins.sort_by(|a, b| {
            b.value
                .cmp(&a.value)
                .then_with(|| a.outpoint.txid.cmp(&b.outpoint.txid))
                .then_with(|| a.outpoint.vout.cmp(&b.outpoint.vout))
        });
        Ok(coins)
    }
    /// Get the explicit UTXOs sent to script pubkeys owned by the wallet
    ///
    /// They can be spent as external utxos using [`crate::TxBuilder::add_external_utxos()`].
    pub fn explicit_utxos(&self) -> Result<Vec<ExternalUtxo>, Error> {
        let mut utxos = vec![];
        for outpoint in self.cache.unspent().keys() {
            // Technically all these unwrap and error mapping should not be necessary
            // as all these values should be in the cache, but better be safer here and don't panic
            let unblinded = *self
                .cache
                .get_unblinded(outpoint)
                .ok_or_else(|| Error::Generic("missing unblinded".into()))?;
            if !is_explicit(&unblinded) {
                continue;
            }
            let tx = self
                .cache
                .tx(&outpoint.txid)
                .ok_or_else(|| Error::Generic("missing tx".into()))?;
            let txout = tx
                .output
                .get(outpoint.vout as usize)
                .ok_or_else(|| Error::Generic("missing output".into()))?;
            let tx_ = if self.is_segwit() {
                None
            } else {
                Some(tx.clone())
            };
            utxos.push(ExternalUtxo {
                outpoint: *outpoint,
                txout: txout.clone(),
                tx: tx_,
                unblinded,
                max_weight_to_satisfy: self.max_weight_to_satisfy,
            });
        }
        Ok(utxos)
    }

    /// Sequentia: package a wallet-owned outpoint — possibly already spent by an unconfirmed
    /// transaction, so absent from the unspent set — as an [`ExternalUtxo`], so it can be
    /// re-spent via [`crate::TxBuilder::add_external_utxos()`]. This is the basis of the RBF
    /// fee-bump and CPFP rescues: it resolves from the cache (which retains spent outputs'
    /// secrets and parent tx), not from the unspent set.
    #[cfg(feature = "sequentia")]
    fn external_utxo_for(&self, outpoint: OutPoint) -> Result<ExternalUtxo, Error> {
        let unblinded = *self
            .cache
            .get_unblinded(&outpoint)
            .ok_or(Error::MissingWalletUtxo(outpoint))?;
        let tx = self
            .cache
            .tx(&outpoint.txid)
            .ok_or(Error::MissingTransaction)?;
        let txout = tx
            .output
            .get(outpoint.vout as usize)
            .ok_or_else(|| Error::Generic("missing output".into()))?
            .clone();
        let tx_ = if self.is_segwit() {
            None
        } else {
            Some(tx.clone())
        };
        Ok(ExternalUtxo {
            outpoint,
            txout,
            tx: tx_,
            unblinded,
            max_weight_to_satisfy: self.max_weight_to_satisfy,
        })
    }

    /// Sequentia: re-pin an unconfirmed transaction's wallet inputs as external utxos, so any
    /// replacement that spends them conflicts with the original per BIP125 — the shared basis of
    /// both the "bump fee" and "replace" RBF flows. Auto-selection stays enabled (force-including
    /// inputs does not disable it), so the caller can fund a higher fee, in any accepted asset, by
    /// pulling in further wallet utxos.
    #[cfg(feature = "sequentia")]
    fn repin_wallet_inputs(
        &self,
        txid: Txid,
    ) -> Result<(crate::TxBuilder, crate::WalletTx), Error> {
        let wtx = self.transaction(&txid)?.ok_or(Error::MissingTransaction)?;
        let mut externals = vec![];
        for txin in &wtx.tx.input {
            let op = txin.previous_output;
            if self.cache.get_unblinded(&op).is_some() {
                externals.push(self.external_utxo_for(op)?);
            }
        }
        if externals.is_empty() {
            return Err(Error::Generic(
                "cannot replace: none of the transaction's inputs belong to this wallet".into(),
            ));
        }
        // The replacement must not spend any of the ORIGINAL's outputs (our own recipient/change
        // are wallet utxos once the original is in the mempool): doing so would make the replacement
        // a descendant of the tx it replaces, which the node rejects under BIP125 Rule 2
        // (bad-txns-spends-conflicting-tx). Keep them out of coin selection.
        let avoid: Vec<OutPoint> = (0..wtx.tx.output.len() as u32)
            .map(|vout| OutPoint::new(txid, vout))
            .collect();
        let b = crate::TxBuilder::new(self.network())
            .add_external_utxos(externals)?
            .avoid_utxos(avoid);
        Ok((b, wtx))
    }

    /// Sequentia: build an opt-in-RBF *replace* of an unconfirmed transaction — re-pins the original
    /// wallet inputs (so it conflicts with the original per BIP125) but does NOT recreate the
    /// recipients. The caller adds entirely new recipients (a different address, asset, or amount),
    /// a higher `.fee_rate(...)`, optionally `.fee_asset(asset, rate)`, then `.finish(wollet)`. Use
    /// this to correct a still-unconfirmed payment; use [`Wollet::bump_fee_of`] to merely outbid the
    /// *same* payment. (The replacement must still pay a higher absolute fee and meet the node's
    /// incremental-relay floor, which the node enforces on broadcast.)
    #[cfg(feature = "sequentia")]
    pub fn replace_tx_of(&self, txid: Txid) -> Result<crate::TxBuilder, Error> {
        Ok(self.repin_wallet_inputs(txid)?.0)
    }

    /// Sequentia: build an opt-in-RBF *fee bump* for an unconfirmed transaction — re-pins the
    /// original inputs and re-adds the genuine recipients, dropping the old fee output and our own
    /// change, so the same payment goes through at a higher fee. The caller chains a higher
    /// `.fee_rate(...)` and, to pay the bump in a non-policy asset, `.fee_asset(asset, rate)` —
    /// *any* accepted asset; no asset is privileged — then `.finish(wollet)`. (This is
    /// [`Wollet::replace_tx_of`] with the original recipients re-added.)
    #[cfg(feature = "sequentia")]
    pub fn bump_fee_of(&self, txid: Txid) -> Result<crate::TxBuilder, Error> {
        let (mut b, wtx) = self.repin_wallet_inputs(txid)?;
        for (i, txout) in wtx.tx.output.iter().enumerate() {
            if txout.script_pubkey.is_empty() {
                continue; // the explicit fee output
            }
            if lwk_common::is_blinding_carrier(txout) {
                continue; // it carries the blinding; the builder adds one again when needed
            }
            if matches!(wtx.outputs.get(i), Some(Some(o)) if o.ext_int == Chain::Internal) {
                continue; // our own change — the builder regenerates it
            }
            let satoshi = txout.value.explicit().ok_or_else(|| {
                Error::Generic("cannot fee-bump a confidential recipient output".into())
            })?;
            let asset = txout.asset.explicit().ok_or_else(|| {
                Error::Generic("cannot fee-bump a confidential-asset recipient".into())
            })?;
            b = b.add_validated_recipient(crate::model::Recipient {
                satoshi,
                script_pubkey: txout.script_pubkey.clone(),
                blinding_pubkey: None,
                asset,
            });
        }
        Ok(b)
    }

    /// Sequentia: an unconfirmed output of `txid` that this wallet can spend — the link a CPFP child
    /// pins so a miner evaluates the two as a package. Prefers our own change (sender-side CPFP) and
    /// falls back to any unconfirmed wallet output (receiver-side CPFP — speeding up a payment we
    /// were sent). It is only the *link*: the child's fee is funded separately, so the asset of this
    /// output does not dictate the fee asset.
    #[cfg(feature = "sequentia")]
    fn cpfp_spendable_outpoint(&self, txid: Txid) -> Result<OutPoint, Error> {
        let wtx = self.transaction(&txid)?.ok_or(Error::MissingTransaction)?;
        let pick = wtx
            .outputs
            .iter()
            .flatten()
            .filter(|o| o.height.is_none())
            .find(|o| o.ext_int == Chain::Internal)
            .or_else(|| wtx.outputs.iter().flatten().find(|o| o.height.is_none()))
            .ok_or_else(|| {
                Error::Generic("no unconfirmed wallet output to attach a CPFP child to".into())
            })?;
        Ok(pick.outpoint)
    }

    /// Sequentia: build a child-pays-for-parent rescue for a parent stuck on too low a fee. The
    /// child force-includes an unconfirmed wallet output of the parent — establishing the
    /// parent→child link a miner evaluates as a package — while leaving normal coin selection on, so
    /// the caller funds a high fee in *any producer-accepted* asset (default the policy asset, which
    /// producers always mine) rather than being confined to the pinned output's asset. The caller
    /// chains `.fee_rate(...)` (see [`Wollet::cpfp_suggested_feerate`]) and, for a non-policy fee
    /// asset, `.fee_asset(asset, rate)`, then `.finish(wollet)`.
    ///
    /// CPFP only helps a parent producers will already relay (a low fee in an *accepted* asset); it
    /// cannot rescue one stranded because producers reject its fee asset — that is a job for
    /// [`Wollet::replace_tx_of`], re-paying the fee in an accepted asset.
    #[cfg(feature = "sequentia")]
    pub fn cpfp_of(&self, txid: Txid) -> Result<crate::TxBuilder, Error> {
        let ext = self.external_utxo_for(self.cpfp_spendable_outpoint(txid)?)?;
        Ok(crate::TxBuilder::new(self.network()).add_external_utxos(vec![ext])?)
    }

    /// Sequentia: a conservative child fee rate (sat/kvb) that lifts the {parent, child} package to
    /// `target_feerate` (sat/kvb). Sizes the child so that, even crediting the parent with zero
    /// effective fee, the package clears the target:
    /// `child = target * (vsize_parent + vsize_child) / vsize_child`. It can only over-pay (the
    /// parent's own fee further helps), which is the safe side for a rescue. The caller passes the
    /// result to `.fee_rate(...)` on [`Wollet::cpfp_of`].
    #[cfg(feature = "sequentia")]
    pub fn cpfp_suggested_feerate(&self, txid: Txid, target_feerate: f32) -> Result<f32, Error> {
        let wtx = self.transaction(&txid)?.ok_or(Error::MissingTransaction)?;
        let parent_vsize = (wtx.tx.weight() as f32 / 4.0).max(1.0);
        let child_vsize = 1100.0_f32; // rough confidential-child estimate; conservative
        Ok(target_feerate * (parent_vsize + child_vsize) / child_vsize)
    }

    /// Extract the wallet UTXOs that a PSET is creating
    ///
    /// This function returns [`crate::model::ExternalUtxo`]s so it possible to spend them (using
    /// [`crate::TxBuilder::add_external_utxos()`]) without broadcasting the transaction.
    pub fn extract_wallet_utxos(
        &self,
        pset: &PartiallySignedTransaction,
    ) -> Result<Vec<ExternalUtxo>, Error> {
        let mut utxos = vec![];
        let tx = pset.extract_tx()?;
        let txid = tx.txid();
        for (vout, output) in pset.outputs().iter().enumerate() {
            if self.cache.paths.contains_key(&output.script_pubkey) {
                let outpoint = OutPoint::new(txid, vout as u32);
                // FIXME: also extract explicit utxos
                let txout = output.to_txout();
                if let Ok(unblinded) = try_unblind(&txout, &self.descriptor) {
                    let tx_ = if self.is_segwit() {
                        None
                    } else {
                        Some(tx.clone())
                    };
                    utxos.push(ExternalUtxo {
                        outpoint,
                        txout,
                        tx: tx_,
                        unblinded,
                        max_weight_to_satisfy: self.max_weight_to_satisfy,
                    });
                }
            }
        }
        Ok(utxos)
    }

    /// Get the transaction outputs that the wallet was unable to unbind
    ///
    /// In some particular situation they can be unblinded with [`crate::Wollet::reunblind()`].
    pub fn txos_cannot_unblind(&self) -> Result<Vec<OutPoint>, Error> {
        let mut txos = vec![];
        for (txid, tx) in self.cache.all_txs() {
            for (vout, o) in tx.output.iter().enumerate() {
                let outpoint = OutPoint::new(txid, vout as u32);
                if !o.script_pubkey.is_empty()
                    && self.cache.paths.contains_key(&o.script_pubkey)
                    && self.cache.get_unblinded(&outpoint).is_none()
                {
                    txos.push(outpoint);
                }
            }
        }
        Ok(txos)
    }

    /// Return UTXOs unblinded with a custom blinding key
    ///
    /// They can be spent using [`crate::TxBuilder::add_external_utxos()`]
    ///
    /// Note: if the blinding key is the one derived from the wallet descriptor,
    /// this function will NOT return that UTXO. That UTXO is available with the normal flow.
    ///
    /// Note: this function might return spent transaction outputs too
    pub fn unblind_utxos_with(
        &self,
        blinding_key: bitcoin::secp256k1::SecretKey,
    ) -> Result<Vec<ExternalUtxo>, Error> {
        let mut utxos = vec![];
        for (txid, tx) in self.cache.all_txs() {
            for (i, txout) in tx.output.iter().enumerate() {
                if self.cache.paths.contains_key(&txout.script_pubkey) {
                    let outpoint = OutPoint::new(txid, i as u32);
                    if self.cache.get_unblinded(&outpoint).is_none() {
                        if let Ok(unblinded) = txout.unblind(&EC, blinding_key) {
                            let tx_ = if self.is_segwit() {
                                None
                            } else {
                                Some(tx.clone())
                            };
                            let external_utxo = ExternalUtxo {
                                outpoint,
                                txout: txout.clone(),
                                tx: tx_,
                                unblinded,
                                max_weight_to_satisfy: self.max_weight_to_satisfy(),
                            };
                            utxos.push(external_utxo);
                        }
                    }
                }
            }
        }
        Ok(utxos)
    }

    /// Attempt to unblind transaction outputs again
    ///
    /// In some quite particular situations, the wollet might have not unblinded some of
    /// its transaction outputs. This function allows to attempt to unblind them again.
    pub fn reunblind(&mut self) -> Result<Vec<OutPoint>, Error> {
        let mut new = HashMap::new();
        let mut txos = vec![];
        for (txid, tx) in self.cache.all_txs() {
            for (vout, txout) in tx.output.iter().enumerate() {
                if self.cache.paths.contains_key(&txout.script_pubkey) {
                    let outpoint = OutPoint::new(txid, vout as u32);
                    if self.cache.get_unblinded(&outpoint).is_none() {
                        if let Ok(unblinded) = try_unblind(txout, &self.descriptor) {
                            new.insert(outpoint, unblinded);
                            txos.push(outpoint);
                        }
                    }
                }
            }
        }
        self.cache.extend_unblinded(new);
        Ok(txos)
    }

    /// Get all unblinded values
    ///
    /// **Experimental**: this API might change without notice.
    pub fn all_unblinded(&self) -> HashMap<OutPoint, TxOutSecrets> {
        self.cache.all_unblinded()
    }

    pub(crate) fn balance_from_utxos(&self, utxos: &[WalletTxOut]) -> Result<Balance, Error> {
        let mut r = BTreeMap::new();
        r.entry(self.policy_asset()).or_insert(0);
        for u in utxos.iter() {
            *r.entry(u.unblinded.asset).or_default() += u.unblinded.value;
        }
        Ok(r.into())
    }

    /// Get the wallet balance: what [`Wollet::spendable_utxos`] holds, per asset.
    pub fn balance(&self) -> Result<Balance, Error> {
        let utxos = self.spendable_utxos()?;
        self.balance_from_utxos(&utxos)
    }

    /// Get the asset identifiers owned by the wallet: those of every unspent
    /// coin, the staking key's included.
    pub fn assets_owned(&self) -> Result<HashSet<AssetId>, Error> {
        let utxos = self.utxos_inner()?;
        Ok(utxos.iter().map(|utxo| utxo.unblinded.asset).collect())
    }

    /// Get the wallet transactions with pagination
    pub fn transactions_paginated(
        &self,
        offset: usize,
        limit: usize,
    ) -> Result<Vec<WalletTx>, Error> {
        let mut txs = vec![];

        let txos = self.txos_map()?;
        for (txid, height) in self.cache.sorted_txids().skip(offset).take(limit) {
            let tx = self
                .cache
                .tx(txid)
                .ok_or_else(|| Error::Generic(format!("list_tx no tx {txid}")))?;

            let balance = tx_balance(*txid, &tx, &txos);
            let inputs = tx_inputs(&tx, &txos);
            let outputs = tx_outputs(*txid, &tx, &txos);
            if balance.is_empty()
                && inputs.iter().all(|i| i.is_none())
                && outputs.iter().all(|o| o.is_none())
            {
                // Transaction has no output or input that the wollet can unblind or
                // match as explicit, ignore this transaction
                continue;
            }
            let fee = tx_fee(&tx);
            let policy_asset = self.policy_asset();
            let type_ = tx_type(&tx, &policy_asset, &balance, fee);
            let timestamp = height.and_then(|h| self.cache.timestamps.get(&h).cloned());
            txs.push(WalletTx {
                tx,
                txid: *txid,
                height: *height,
                balance: balance.into(),
                fee,
                type_,
                timestamp,
                inputs,
                outputs,
            });
        }

        Ok(txs)
    }

    /// Get the wallet transactions
    pub fn transactions(&self) -> Result<Vec<WalletTx>, Error> {
        self.transactions_paginated(0, usize::MAX)
    }

    /// Get a wallet transaction
    ///
    /// Note: this returns any transaction that the wallet has in its storage,
    /// which in some circumstances might include non-wallet txs.
    pub fn transaction(&self, txid: &Txid) -> Result<Option<WalletTx>, Error> {
        let height = self.cache.tx_height(txid).unwrap_or(&None);
        if let Some(tx) = self.cache.tx(txid) {
            let txos = self.txos_map()?;

            let balance = tx_balance(*txid, &tx, &txos);
            let fee = tx_fee(&tx);
            let policy_asset = self.policy_asset();
            let type_ = tx_type(&tx, &policy_asset, &balance, fee);
            let timestamp = height.and_then(|h| self.cache.timestamps.get(&h).cloned());
            let inputs = tx_inputs(&tx, &txos);
            let outputs = tx_outputs(*txid, &tx, &txos);

            Ok(Some(WalletTx {
                tx,
                txid: *txid,
                height: *height,
                balance: balance.into(),
                fee,
                type_,
                timestamp,
                inputs,
                outputs,
            }))
        } else {
            Ok(None)
        }
    }

    /// Get the wallet (re)issuances
    pub fn issuances(&self) -> Result<Vec<IssuanceDetails>, Error> {
        let mut r = vec![];
        for tx in self.transactions()? {
            r.extend(extract_issuances(&tx.tx));
        }
        Ok(r)
    }

    /// Get the issuance details for a certain asset
    ///
    /// This only works if the asset was issued by this wallet
    pub fn issuance(&self, asset: &AssetId) -> Result<IssuanceDetails, Error> {
        self.issuances()?
            .iter()
            .find(|d| &d.asset == asset && !d.is_reissuance)
            .cloned()
            .ok_or_else(|| Error::MissingIssuance)
    }

    /// Get the PSET details with respect to the wallet: the net effect on its
    /// balance, the fee, the recipients, the signatures and issuances.
    ///
    /// This reading is for a transaction **this wallet built**
    /// ([`crate::TxBuilder::finish`]). A transaction built by anyone else is
    /// read by the signing-approval reading only, never by this one.
    ///
    /// Sequentia: every input is first looked up by its outpoint in the
    /// wallet's records. A coin the wallet holds is its own, whatever the PSET
    /// says about it, and is read at the record; a PSET that presents it
    /// differently from the stored output (script, asset, amount or nonce) is
    /// refused ([`lwk_common::Error::InputNotAsRecorded`]). An input on any
    /// script the wallet holds, its staking key's included, whose coin is not
    /// in its records (a payment it has not scanned yet) is refused
    /// ([`lwk_common::Error::InputNotInRecords`]: update and try again), and
    /// so is any input the records do not hold that carries one of the
    /// wallet's keys in its key origins, recognised by its fingerprint or by
    /// the key itself whatever fingerprint is written beside it, under any
    /// script. A peg-in, and an issuance or reissuance with a hidden amount or
    /// token amount, are refused whether or not the wallet holds the coin.
    /// An output to the wallet's script that it cannot open (blinded to
    /// another key) is refused too. Explicit amounts are read as they are.
    pub fn get_details(&self, pset: &PartiallySignedTransaction) -> Result<PsetDetails, Error> {
        // Sequentia: what the wallet holds counts as its own, its staking key's
        // scripts and coins included ([`crate::staking_key`]), whether or not
        // the PSET carries key origins; a coin it holds is counted at the
        // wallet's own record of it, and an input of its own whose coin it has
        // no record of refuses the reading; explicit amounts are read as they
        // are.
        #[cfg(feature = "sequentia")]
        let balance = lwk_common::pset_balance_with(
            pset,
            self.descriptor()?,
            self.network.address_params(),
            &|s| self.cache.paths.contains_key(s),
            &|o| {
                let secrets = *self.cache.get_unblinded(o)?;
                let stored = self.cache.tx(&o.txid)?.output.get(o.vout as usize)?.clone();
                Some((stored, secrets))
            },
            true,
            true,
        )?;
        #[cfg(not(feature = "sequentia"))]
        let balance = lwk_common::pset_balance_with_scripts(
            pset,
            self.descriptor()?,
            self.network.address_params(),
            &|s| self.cache.paths.contains_key(s),
        )?;
        Ok(PsetDetails {
            balance,
            sig_details: pset_signatures(pset),
            issuances: pset_issuances(pset),
        })
    }

    pub(crate) fn index(&self, script_pubkey: &Script) -> Result<(Chain, u32), Error> {
        let (ext_int, index) = self
            .cache
            .paths
            .get(script_pubkey)
            .ok_or_else(|| Error::ScriptNotMine)?;
        let index = match index {
            ChildNumber::Normal { index } => *index,
            ChildNumber::Hardened { index: _ } if self.is_staking_key_script(script_pubkey) => {
                STAKING_KEY_WILDCARD_INDEX
            }
            ChildNumber::Hardened { index: _ } => {
                return Err(Error::Generic("unexpected hardened derivation".into()));
            }
        };
        Ok((*ext_int, index))
    }

    // TODO: move to WolletDescriptor::definite_descriptor(index)
    pub(crate) fn definite_descriptor(
        &self,
        script_pubkey: &Script,
    ) -> Result<Descriptor<DefiniteDescriptorKey>, Error> {
        if let Some(key) = self.staking_key.as_ref() {
            if key.script == *script_pubkey {
                return Ok(key.descriptor.clone());
            }
        }
        let (ext_int, utxo_index) = self.index(script_pubkey)?;
        self.descriptor.definite_descriptor(ext_int, utxo_index)
    }

    /// Add the PSET details with respect to the wallet
    pub fn add_details(&self, pset: &mut PartiallySignedTransaction) -> Result<(), Error> {
        if self.descriptor.spk_count().is_some() {
            // The wollet does not have a descriptor, nothing to add
            // Since this method is also called internally, we prefer not to raise an error
            return Ok(());
        }
        let pset_clone = pset.clone();
        for (idx, input) in pset_clone.inputs().iter().enumerate() {
            if let Some(txout) = input.witness_utxo.as_ref() {
                match self.definite_descriptor(&txout.script_pubkey) {
                    Ok(desc) => {
                        pset.update_input_with_descriptor(idx, &desc)?;
                    }
                    Err(Error::ScriptNotMine) => (),
                    Err(e) => return Err(e),
                }
            }
        }

        for (idx, output) in pset_clone.outputs().iter().enumerate() {
            match self.definite_descriptor(&output.script_pubkey) {
                Ok(desc) => {
                    pset.update_output_with_descriptor(idx, &desc)?;
                }
                Err(Error::ScriptNotMine) => (),
                Err(e) => return Err(e),
            }
        }

        // Set PSET xpub origin
        self.descriptor()?.descriptor.for_each_key(|k| {
            match k {
                DescriptorPublicKey::XPub(x) => {
                    if let Some(origin) = &x.origin {
                        pset.global.xpub.insert(x.xkey, origin.clone());
                    }
                }
                DescriptorPublicKey::MultiXPub(x) => {
                    if let Some(origin) = &x.origin {
                        pset.global.xpub.insert(x.xkey, origin.clone());
                    }
                }
                _ => {}
            }
            true
        });

        Ok(())
    }

    /// Get the signers' fingerprints involved in this descriptor
    pub fn signers(&self) -> Vec<Fingerprint> {
        let mut signers = vec![];
        let _ = self.descriptor().map(|d| {
            d.descriptor.for_each_key(|k| {
                // xpub without key origin and single pubkey unexpectedly return a master fingerprint,
                // see tests below for the actual behaviour.
                // This should not be dangerous though, worst case is that we report a signer that
                // cannot sign.
                signers.push(k.master_fingerprint());
                true
            })
        });
        signers
    }

    /// Combine a vector of PSET
    pub fn combine(
        &self,
        psets: &[PartiallySignedTransaction],
    ) -> Result<PartiallySignedTransaction, Error> {
        let mut res = psets.first().ok_or_else(|| Error::MissingPset)?.clone();
        for pset in psets.iter().skip(1) {
            res.merge(pset.clone())?;
        }
        Ok(res)
    }

    /// Finalize a PSET, extracting a broadcastable transaction
    pub fn finalize(&self, pset: &mut PartiallySignedTransaction) -> Result<Transaction, Error> {
        // Finalizing reads every input's previous output, and panics on one that is missing.
        lwk_common::check_previous_outputs(pset)?;
        // elements-miniscript does not finalize PSET inputs if they have signature with different
        // sighashes. To workaround this, if necessary we replace the sighash in the signatures
        // with the sighash set in the PSET input. Then we finalize the PSET and later we replace
        // the sighashes with the original ones.
        let mut original_sigs = vec![];
        for i in pset.inputs_mut() {
            let sighash = i.sighash_type.map(|s| s.to_u32()).unwrap_or(1) as u8;
            if i.partial_sigs.len() > 1 {
                for sig in i.partial_sigs.values_mut() {
                    let sig_len = sig.len();
                    if sig_len > 0 && sig[sig_len - 1] != sighash {
                        original_sigs.push(sig.clone());
                        sig[sig_len - 1] = sighash;
                    }
                }
            }
        }

        // ELIP-101 key written by TxBuilder: https://github.com/ElementsProject/ELIPs/blob/main/elip-0101.mediawiki
        let genesis_hash = get_genesis_hash(pset);

        // genesis_hash is only used for BIP341 (taproot) sighash computation
        let result = match lwk_common::finalize_each_input(pset, &EC, genesis_hash) {
            Ok(()) => Ok(()),
            Err(lwk_common::FinalizeError::Inputs(errors)) => Err(errors),
            Err(e) => return Err(e.into()),
        };

        // Replace the original sighashes in the finalized signatures
        for original_sig in original_sigs {
            for i in pset.inputs_mut() {
                // TODO: also for pre-segwit inputs
                if let Some(witness) = &mut i.final_script_witness {
                    for e in witness.iter_mut() {
                        let len = original_sig.len();
                        if e.len() == len && e[0..(len - 1)] == original_sig[0..(len - 1)] {
                            *e = original_sig.clone();
                        }
                    }
                }
            }
        }

        if let Err(errors) = result {
            if !errors.is_empty() && errors.len() == pset.inputs().len() {
                // In some case "finalize" finalizes all inputs but return some error
                let seems_finalized = |i: &elements::pset::Input| -> bool {
                    i.partial_sigs.is_empty()
                        && (!i
                            .final_script_witness
                            .as_ref()
                            .is_some_and(|v| v.is_empty())
                            || !i.final_script_sig.as_ref().is_some_and(|v| v.is_empty()))
                };
                if !pset.inputs().iter().all(seems_finalized) {
                    // Failed to finalize all inputs
                    // TODO: do not use Generic
                    return Err(Error::Generic(format!("{errors:?}")));
                }
            }
            // If some inputs have been finalized ignore the other errors
        }

        Ok(pset.extract_tx()?)
    }

    /// A deterministic value derived from the descriptor, the config and the content of this wollet,
    /// including what's in the wallet cache (transactions etc)
    ///
    /// In this case, we don't need cryptographic assurance guaranteed by the std default hasher (siphash)
    /// And we can use a much faster hasher, which is used also in the rust compiler.
    /// ([source](https://nnethercote.github.io/2021/12/08/a-brutally-effective-hash-function-in-rust.html))
    pub fn status(&self) -> u64 {
        let mut hasher = FxHasher::default();
        std::hash::Hash::hash(&self, &mut hasher);
        hasher.finish()
    }

    /// Returns true if this wollet has never received an updated applyed to it
    pub fn never_scanned(&self) -> bool {
        self.cache.tip == (0, BlockHash::all_zeros())
    }
}

/// An explicit output of value 0 at the staking key: worth nothing to list or
/// spend, and a cost to spend. The node pays a block's producer no output at
/// all when the block collected no fee; anyone may still pay the key zero.
fn is_empty_key_coin(utxo: &WalletTxOut) -> bool {
    utxo.is_staking_key() && is_explicit(&utxo.unblinded) && utxo.unblinded.value == 0
}

fn is_explicit(txoutsecrets: &TxOutSecrets) -> bool {
    txoutsecrets.asset_bf == AssetBlindingFactor::zero()
        && txoutsecrets.value_bf == ValueBlindingFactor::zero()
}

fn tx_balance(
    txid: Txid,
    tx: &Transaction,
    txos: &HashMap<OutPoint, WalletTxOut>,
) -> BTreeMap<AssetId, i64> {
    debug_assert_eq!(txid, tx.txid());
    let mut balance = BTreeMap::new();

    // On Sequentia, explicit (non-confidential) amounts are normal wallet funds
    // and must be reflected in per-tx balance deltas; upstream counts only blinded.
    let counts = |s: &TxOutSecrets| cfg!(feature = "sequentia") || !is_explicit(s);

    for out_idx in 0..tx.output.len() {
        if let Some(txout) = txos.get(&OutPoint::new(txid, out_idx as u32)) {
            if counts(&txout.unblinded) {
                *balance.entry(txout.unblinded.asset).or_default() += txout.unblinded.value as i64;
            }
        }
    }
    for input in &tx.input {
        if let Some(txout) = txos.get(&input.previous_output) {
            if counts(&txout.unblinded) {
                *balance.entry(txout.unblinded.asset).or_default() -= txout.unblinded.value as i64;
            }
        }
    }
    balance
}

/// Performs a full blockchain scan using an Electrum client and applies any updates to the wallet.
///
/// For details about the scan see ['BlockchainBackend::full_scan']
#[cfg(feature = "electrum")]
pub fn full_scan_with_electrum_client(
    wollet: &mut Wollet,
    electrum_client: &mut crate::ElectrumClient,
) -> Result<(), Error> {
    full_scan_to_index_with_electrum_client(wollet, 0, electrum_client)
}

/// Like [`full_scan_with_electrum_client`] but scans up to a specific derivation index (see ['BlockchainBackend::full_scan_to_index'] for details)
#[cfg(feature = "electrum")]
pub fn full_scan_to_index_with_electrum_client(
    wollet: &mut Wollet,
    index: u32,
    electrum_client: &mut crate::ElectrumClient,
) -> Result<(), Error> {
    use crate::clients::blocking::BlockchainBackend;

    let update = electrum_client.full_scan_to_index(wollet, index)?;
    if let Some(update) = update {
        wollet.apply_update(update)?
    }

    Ok(())
}

fn tx_fee(tx: &Transaction) -> u64 {
    tx.output
        .iter()
        .filter(|o| o.script_pubkey.is_empty())
        .map(|o| o.value.explicit().unwrap_or(0))
        .sum()
}

/// Get a string that hopefully defines the transaction type.
///
/// Defining clear rules for types is highly arbitrary so here we provide a string that should
/// define the type, but it might be inaccurate in some cases.
fn tx_type(
    tx: &Transaction,
    policy_asset: &AssetId,
    balance: &BTreeMap<AssetId, i64>,
    fee: u64,
) -> String {
    let burn_script = burn_script();
    if tx
        .input
        .iter()
        .any(|i| !i.asset_issuance.is_null() && i.asset_issuance.asset_blinding_nonce == ZERO_TWEAK)
    {
        "issuance".to_string()
    } else if tx
        .input
        .iter()
        .any(|i| !i.asset_issuance.is_null() && i.asset_issuance.asset_blinding_nonce != ZERO_TWEAK)
    {
        "reissuance".to_string()
    } else if tx
        .output
        .iter()
        .any(|o| o.script_pubkey == burn_script && !lwk_common::is_blinding_carrier(o))
    {
        "burn".to_string()
    } else if balance.len() == 1 && balance.get(policy_asset) == Some(&(fee as i64)) {
        "redeposit".to_string()
    } else if balance.is_empty() {
        "unknown".to_string()
    } else if balance.values().all(|v| *v > 0) {
        "incoming".to_string()
    } else if balance.values().all(|v| *v < 0) {
        // redeposit case handled above
        "outgoing".to_string()
    } else {
        "unknown".to_string()
    }
}

fn tx_inputs(tx: &Transaction, txos: &HashMap<OutPoint, WalletTxOut>) -> Vec<Option<WalletTxOut>> {
    tx.input
        .iter()
        .map(|i| txos.get(&i.previous_output).cloned())
        .collect()
}

fn tx_outputs(
    txid: Txid, // passed to avoid expensive re-computation
    tx: &Transaction,
    txos: &HashMap<OutPoint, WalletTxOut>,
) -> Vec<Option<WalletTxOut>> {
    debug_assert_eq!(txid, tx.txid());

    (0..(tx.output.len() as u32))
        .map(|idx| txos.get(&OutPoint::new(txid, idx)).cloned())
        .collect()
}

/// Blockchain tip, the highest valid block in the blockchain
pub struct Tip {
    height: Height,
    hash: BlockHash,
    timestamp: Option<Timestamp>,
}

impl Tip {
    /// The height of the tip
    pub fn height(&self) -> Height {
        self.height
    }

    /// The hash of the block at the tip
    pub fn hash(&self) -> BlockHash {
        self.hash
    }

    /// The timestamp of the tip as unix timestamp (seconds since epoch)
    pub fn timestamp(&self) -> Option<Timestamp> {
        self.timestamp
    }
}

#[cfg(feature = "test_wallet")]
impl Wollet {
    /// Create a new random test wallet with its signer.
    pub fn test_wallet() -> Result<(lwk_signer::SwSigner, Self), Error> {
        use lwk_common::Signer;
        use std::str::FromStr;

        let signer = lwk_signer::SwSigner::random(false)?.0;
        let desc = signer.wpkh_slip77_descriptor().map_err(Error::Generic)?;
        let desc = WolletDescriptor::from_str(&desc)?;
        Ok((
            signer,
            WolletBuilder::new(Network::default_regtest(), desc).build()?,
        ))
    }
}

#[cfg(test)]
mod tests {
    use std::collections::hash_map::DefaultHasher;
    use std::hash::{Hash, Hasher};
    use std::str::FromStr;

    use super::*;
    use crate::elements::bitcoin::bip32::{Xpriv, Xpub};
    use crate::elements::bitcoin::network::Network as BitcoinNetwork;
    use crate::elements::AddressParams;
    use crate::{DownloadTxResult, Update};
    use elements_miniscript::confidential::bare::tweak_private_key;
    use elements_miniscript::confidential::Key;
    use elements_miniscript::descriptor::checksum::desc_checksum;
    use elements_miniscript::descriptor::DescriptorSecretKey;
    use lwk_common::{singlesig_desc, DescriptorBlindingKey, Singlesig};
    use lwk_signer::SwSigner;

    #[test]
    fn test_desc() {
        let xpub = "tpubDD7tXK8KeQ3YY83yWq755fHY2JW8Ha8Q765tknUM5rSvjPcGWfUppDFMpQ1ScziKfW3ZNtZvAD7M3u7bSs7HofjTD3KP3YxPK7X6hwV8Rk2";
        let master_blinding_key =
            "9c8e4f05c7711a98c838be228bcb84924d4570ca53f35fa1c793e58841d47023";
        let checksum = "qw2qy2ml";
        let desc_str = format!("ct(slip77({master_blinding_key}),elwpkh({xpub}))#{checksum}");
        let desc = ConfidentialDescriptor::<DefiniteDescriptorKey>::from_str(&desc_str).unwrap();
        let addr = desc.address(&EC, &AddressParams::ELEMENTS).unwrap();
        let expected_addr = "el1qqthj9zn320epzlcgd07kktp5ae2xgx82fkm42qqxaqg80l0fszueszj4mdsceqqfpv24x0cmkvd8awux8agrc32m9nj9sp0hk";
        assert_eq!(addr.to_string(), expected_addr.to_string());
    }

    #[test]
    fn test_directory_id_hash_empty_input_regression() {
        let got = <crate::wollet::DirectoryIdHash as crate::hashes::Hash>::hash(b"").to_string();
        let exp = "318c87cf9bafe6a65c82e0124e3c2ab31e656d4f64ee8459017b1f9dd91ba818";
        assert_eq!(got, exp);
    }

    #[test]
    fn test_blinding_private() {
        // Get a confidential address from a "view" descriptor
        let seed = [0u8; 16];
        let xprv = Xpriv::new_master(BitcoinNetwork::Regtest, &seed).unwrap();
        let xpub = Xpub::from_priv(&EC, &xprv);
        let checksum = "h0ej28gv";
        let desc_str = format!("ct({xprv},elwpkh({xpub}))#{checksum}");
        let desc = ConfidentialDescriptor::<DefiniteDescriptorKey>::from_str(&desc_str).unwrap();
        let address = desc.address(&EC, &AddressParams::ELEMENTS).unwrap();
        // and extract the public blinding key
        let pk_from_addr = address.blinding_pubkey.unwrap();

        // Get the public blinding key from the descriptor blinding key
        let key = match desc.key {
            Key::View(DescriptorSecretKey::XPrv(dxk)) => dxk.xkey.to_priv(),
            _ => todo!(),
        };
        let tweaked_key = tweak_private_key(&EC, &address.script_pubkey(), &key.inner);
        let pk_from_view = tweaked_key.public_key(&EC);

        assert_eq!(pk_from_addr, pk_from_view);
    }

    #[test]
    fn test_view_single() {
        let descriptor_blinding_key =
            "1111111111111111111111111111111111111111111111111111111111111111";
        let xpub = "tpubDD7tXK8KeQ3YY83yWq755fHY2JW8Ha8Q765tknUM5rSvjPcGWfUppDFMpQ1ScziKfW3ZNtZvAD7M3u7bSs7HofjTD3KP3YxPK7X6hwV8Rk2";
        let desc_str = format!("ct({descriptor_blinding_key},elwpkh({xpub}))");
        let desc_str = format!("{desc_str}#{}", desc_checksum(&desc_str).unwrap());
        let _desc = ConfidentialDescriptor::<DefiniteDescriptorKey>::from_str(&desc_str).unwrap();
    }

    fn new_wollet(desc: &str) -> Wollet {
        let desc: WolletDescriptor = format!("{desc}#{}", desc_checksum(desc).unwrap())
            .parse()
            .unwrap();
        WolletBuilder::new(Network::TestnetLiquid, desc)
            .build()
            .unwrap()
    }

    fn fast_tempdir() -> tempfile::TempDir {
        tempfile::tempdir_in("/dev/shm").unwrap_or_else(|_| tempfile::tempdir().unwrap())
    }

    #[test]
    fn test_signers() {
        let view_key = "1111111111111111111111111111111111111111111111111111111111111111";
        let xpub = "tpubDD7tXK8KeQ3YY83yWq755fHY2JW8Ha8Q765tknUM5rSvjPcGWfUppDFMpQ1ScziKfW3ZNtZvAD7M3u7bSs7HofjTD3KP3YxPK7X6hwV8Rk2";

        let fp1 = Fingerprint::from_str("11111111").unwrap();
        let fp2 = Fingerprint::from_str("22222222").unwrap();
        let fp_xpub = Fingerprint::from_str("0a55db61").unwrap();
        let fp_single = Fingerprint::from_str("51814f10").unwrap();

        let signer1 = format!("[{fp1}/0h/0h/0h]{xpub}/0/*");
        let signer1_mp = format!("[{fp1}/0h/0h/0h]{xpub}/<0;1>/*");
        let signer2 = format!("[{fp2}/0h/0h/0h]{xpub}/0/*");
        let signer_xpub = format!("{xpub}/0/*"); // no keyorigin
        let signer_single = "020202020202020202020202020202020202020202020202020202020202020202";

        let desc_s_1 = format!("ct({view_key},elwpkh({signer1}))");
        let desc_s_1mp = format!("ct({view_key},elwpkh({signer1_mp}))");
        let desc_s_xpub = format!("ct({view_key},elwpkh({signer_xpub}))");
        let desc_m_1single = format!("ct({view_key},elwsh(multi(2,{signer1},{signer_single})))");
        let desc_m_12 = format!("ct({view_key},elwsh(multi(2,{signer1},{signer2})))");

        assert_eq!(new_wollet(&desc_s_1).signers(), vec![fp1]);
        assert_eq!(new_wollet(&desc_s_1mp).signers(), vec![fp1]);
        assert_eq!(new_wollet(&desc_s_xpub).signers(), vec![fp_xpub]);
        assert_eq!(new_wollet(&desc_m_1single).signers(), vec![fp1, fp_single]);
        assert_eq!(new_wollet(&desc_m_12).signers(), vec![fp1, fp2]);
    }

    #[test]
    fn test_restore_only_tip() {
        let desc_str = "ct(slip77(9c8e4f05c7711a98c838be228bcb84924d4570ca53f35fa1c793e58841d47023),elwpkh([73c5da0a/84'/1'/0']tpubDC8msFGeGuwnKG9Upg7DM2b4DaRqg3CUZa5g8v2SRQ6K4NSkxUgd7HsL2XVWbVm39yBA4LAxysQAm397zwQSQoQgewGiYZqrA9DsP4zbQ1M/<0;1>/*))";
        let desc: WolletDescriptor = format!("{desc_str}#{}", desc_checksum(desc_str).unwrap())
            .parse()
            .unwrap();

        let tempdir = fast_tempdir();
        let mut wollet = WolletBuilder::new(Network::TestnetLiquid, desc.clone())
            .with_legacy_fs_store(&tempdir)
            .unwrap()
            .build()
            .unwrap();

        let tip = lwk_test_util::liquid_block_1().header;
        let update = Update {
            version: 1,
            wollet_status: wollet.status(),
            new_txs: DownloadTxResult::default(),
            txid_height_new: Vec::new(),
            txid_height_delete: Vec::new(),
            timestamps: vec![(tip.height, tip.time)],
            scripts_with_blinding_pubkey: Vec::new(),
            tip,
            unspent: Vec::new(),
            last_unused: Default::default(),
        };

        wollet.apply_update(update.clone()).unwrap();

        // Apply second only tip update with different block timestamps
        let new_tip = lwk_test_util::liquid_block_header_2_963_520();
        let update2 = Update {
            tip: new_tip.clone(),
            timestamps: vec![(new_tip.height, new_tip.time)],
            wollet_status: wollet.status(),
            ..update.clone()
        };
        wollet.apply_update(update2).unwrap();

        // We restore the wallet and expects the same status
        let restored_wollet = WolletBuilder::new(Network::TestnetLiquid, desc)
            .with_legacy_fs_store(&tempdir)
            .unwrap()
            .build()
            .unwrap();
        assert_eq!(wollet.status(), restored_wollet.status());
    }

    #[test]
    fn test_with_fs_persist_loads_encrypted_update_backward_compat() {
        let desc: WolletDescriptor = lwk_test_util::wollet_descriptor_string2().parse().unwrap();
        let enc_bytes = lwk_test_util::update_test_vector_encrypted_bytes2();
        let expected_update = Update::deserialize_decrypted(&enc_bytes, &desc).unwrap();

        let tempdir = fast_tempdir();
        let mut update_path = tempdir.path().to_path_buf();
        update_path.push(Network::TestnetLiquid.as_str());
        update_path.push("enc_cache");
        update_path.push(
            <crate::wollet::DirectoryIdHash as crate::hashes::Hash>::hash(
                desc.to_string().as_bytes(),
            )
            .to_string(),
        );
        std::fs::create_dir_all(&update_path).unwrap();
        update_path.push("000000000000");
        std::fs::write(update_path, &enc_bytes).unwrap();

        let wollet = WolletBuilder::new(Network::TestnetLiquid, desc)
            .with_legacy_fs_store(tempdir.path())
            .unwrap()
            .build()
            .unwrap();

        assert_eq!(wollet.updates().unwrap().len(), 1);
        assert_eq!(wollet.tip().height(), 1360180);
        assert_eq!(wollet.updates().unwrap()[0], expected_update);
    }

    #[test]
    fn test_apply_old_update() {
        let bytes = lwk_test_util::update_test_vector_bytes();

        let update_1 = crate::Update::deserialize(&bytes[..]).unwrap();
        assert_eq!(update_1.tip.height, 1);
        let mut update_3 = update_1.clone();
        update_3.tip.height = 3;
        let mut update_4 = update_1.clone();
        update_4.tip.height = 4;

        let exp = "ct(slip77(9c8e4f05c7711a98c838be228bcb84924d4570ca53f35fa1c793e58841d47023),elwpkh([73c5da0a/84'/1'/0']tpubDC8msFGeGuwnKG9Upg7DM2b4DaRqg3CUZa5g8v2SRQ6K4NSkxUgd7HsL2XVWbVm39yBA4LAxysQAm397zwQSQoQgewGiYZqrA9DsP4zbQ1M/<0;1>/*))";
        let mut wollet = new_wollet(exp);
        wollet.apply_update(update_4).unwrap();
        wollet.apply_update(update_3).unwrap(); // 1 block behing it's ok, maximum possible reorg on liquid
        let err = wollet.apply_update(update_1).unwrap_err();
        assert_eq!(
            err.to_string(),
            "Update height 1 too old (internal height 3)"
        );
    }

    /// Test that verifies the merge test updates can be deserialized and applied correctly.
    /// This is a unit test that uses hard-coded binary data (no external nodes required).
    #[test]
    fn test_merge_updates_deserialize() {
        use lwk_test_util::{
            update_merge_test_1, update_merge_test_2, update_merge_test_3,
            update_merge_test_descriptor,
        };

        // Load the descriptor
        let desc_str = update_merge_test_descriptor();
        let desc: WolletDescriptor = desc_str.parse().unwrap();

        // Load and deserialize the three updates
        let update1_bytes = update_merge_test_1();
        let update2_bytes = update_merge_test_2();
        let update3_bytes = update_merge_test_3();

        let update1 = Update::deserialize(&update1_bytes).unwrap();
        let update2 = Update::deserialize(&update2_bytes).unwrap();
        let update3 = Update::deserialize(&update3_bytes).unwrap();

        // Verify updates can be applied sequentially
        let mut wollet = WolletBuilder::new(Network::default_regtest(), desc.clone())
            .build()
            .unwrap();

        // After update 1: should be empty (tip only update)
        wollet.apply_update(update1).unwrap();
        let balance1 = wollet.balance().unwrap();
        let txs1 = wollet.transactions().unwrap();
        let utxos1 = wollet.utxos().unwrap();
        assert!(
            balance1.is_empty() || balance1.values().all(|&v| v == 0),
            "Balance should be 0 after update 1"
        );
        assert_eq!(txs1.len(), 0, "Should have 0 transactions after update 1");
        assert_eq!(utxos1.len(), 0, "Should have 0 UTXOs after update 1");

        // After update 2: should have 1,000,000 sats from funding
        wollet.apply_update(update2).unwrap();
        let balance2 = wollet.balance().unwrap();
        let txs2 = wollet.transactions().unwrap();
        let utxos2 = wollet.utxos().unwrap();
        let policy_asset = wollet.policy_asset();
        let btc_balance2 = balance2.get(&policy_asset).copied().unwrap_or(0);
        assert_eq!(
            btc_balance2, 1_000_000,
            "Balance should be 1,000,000 after funding"
        );
        assert_eq!(txs2.len(), 1, "Should have 1 transaction after funding");
        assert_eq!(utxos2.len(), 1, "Should have 1 UTXO after funding");

        // After update 3: should have reduced balance after spending
        wollet.apply_update(update3).unwrap();
        let balance3 = wollet.balance().unwrap();
        let txs3 = wollet.transactions().unwrap();
        let utxos3 = wollet.utxos().unwrap();
        let btc_balance3 = balance3.get(&policy_asset).copied().unwrap_or(0);
        assert!(
            btc_balance3 < 900_000,
            "Balance should be less than 900,000 after spending (sent 100k + fee)"
        );
        assert!(
            btc_balance3 > 800_000,
            "Balance should be more than 800,000 (fee should be less than 100k)"
        );
        assert_eq!(txs3.len(), 2, "Should have 2 transactions after sending");
        assert_eq!(utxos3.len(), 1, "Should have 1 UTXO after sending (change)");
    }

    #[test]
    fn test_desc_no_wildcard_with_index() {
        let k = "9c8e4f05c7711a98c838be228bcb84924d4570ca53f35fa1c793e58841d47023";
        let x = "tpubDC8msFGeGuwnKG9Upg7DM2b4DaRqg3CUZa5g8v2SRQ6K4NSkxUgd7HsL2XVWbVm39yBA4LAxysQAm397zwQSQoQgewGiYZqrA9DsP4zbQ1M";
        let desc = format!("ct(slip77({k}),elwpkh({x}))");
        let w = new_wollet(&desc);
        let a = w.address(None).unwrap();
        assert_eq!(a.address().to_string(), "tlq1qqtkq6nptvwfycgsvkclsg8uyslwy9pn5mmw6049nmqq02y7l9330a6vmsc5zdfq2xtpyc7tct5rtr80rlvrk7jll6mc5gjfup");
        let err = "Cannot use derivation index when the descriptor has no wildcard";
        assert_eq!(w.address(Some(0)).unwrap_err().to_string(), err);
        // With change
        let desc = format!("ct(slip77({k}),elwpkh({x}/<0;1>))");
        let w = new_wollet(&desc);
        let a = w.address(None).unwrap().address().to_string();
        let c = w.change(None).unwrap().address().to_string();
        assert_ne!(a, c);
        assert_eq!(w.address(Some(0)).unwrap_err().to_string(), err);
        assert_eq!(w.change(Some(0)).unwrap_err().to_string(), err);
    }

    #[test]
    fn fixed_addresses_test() {
        // The mainnet (Liquid) rows derive at Bitcoin's coin type 0
        // (`lwk_common::bip44_coin_type`); the others at coin type 1.
        let expected = [
            "lq1qq00s84ydgaey97y50a8e8s9agtelqehlznant4qlqz63eemcws6knsxwhntv8572336achkx96l92vcwlygwyl7xv68eevt5y", //  network: Liquid variant: Wpkh blinding_variant: Slip77
            "lq1qqf204tqek9qut40zt9w6d3732l9w39e8g05y84j9k8vde3n2k2wwesxwhntv8572336achkx96l92vcwlygwyvnhczyw08mqn", // network: Liquid variant: Wpkh blinding_variant: Elip151
            "VJLBUbdCnwWSiyucAYs8bchcwY2zxoAZs7Avn3Lwq1dZMuauME18uT2sbr6QKcgaNArRxG8dzBPUB7yr", // network: Liquid variant: ShWpkh blinding_variant: Slip77
            "VJLJzsYWTRXVATxRvwwEcLmJGDHZ2aAXBThvJmyRNsxTNUqCE2PnRJXGF27epNfRefoSVq1aVGqLLxRc", // network: Liquid variant: ShWpkh blinding_variant: Elip151
            "tlq1qq2xvpcvfup5j8zscjq05u2wxxjcyewk7979f3mmz5l7uw5pqmx6xf5xy50hsn6vhkm5euwt72x878eq6zxx2z58hd7zrsg9qn", // network: TestnetLiquid variant: Wpkh blinding_variant: Slip77
            "tlq1qqv74shw44vxlpdhtmwqc2zfr5365hm8p6rg8cjnu77w57000dmuc05xy50hsn6vhkm5euwt72x878eq6zxx2z4zm4jus26k72", // network: TestnetLiquid variant: Wpkh blinding_variant: Elip151 i:5
            "vjTwLVioiKrDJ7zZZn9iQQrxP6RPpcvpHBhzZrbdZKKVZE29FuXSnkXdKcxK3qD5t1rYsdxcm9KYRMji", // network: TestnetLiquid variant: ShWpkh blinding_variant: Slip77
            "vjU3guCqyPrnKFXsUhpKPhUyduT6Zjr3b2ukPhE9BpiW4LpehTRvw4FHKxkMw7TRAzE7KhtsnkZ4rPth", // network: TestnetLiquid variant: ShWpkh blinding_variant: Elip151 i:7
            "el1qq2xvpcvfup5j8zscjq05u2wxxjcyewk7979f3mmz5l7uw5pqmx6xf5xy50hsn6vhkm5euwt72x878eq6zxx2z0z676mna6kdq", // network: CustomElements { policy_asset: 0000000000000000000000000000000000000000000000000000000000000000 } variant: Wpkh blinding_variant: Slip77
            "el1qqv74shw44vxlpdhtmwqc2zfr5365hm8p6rg8cjnu77w57000dmuc05xy50hsn6vhkm5euwt72x878eq6zxx2zw8kxk9q8g9ne", // network: CustomElements { policy_asset: 0000000000000000000000000000000000000000000000000000000000000000 } variant: Wpkh blinding_variant: Elip151 i:9
            "AzpmUtw4GMrEsfz6GKx5SKT1DV3qLS3xtSGdKG351rMjGxoUwS6Vsbu3zu2opBiPtjWs1GnE48uMFFnb", // network: CustomElements { policy_asset: 0000000000000000000000000000000000000000000000000000000000000000 } variant: ShWpkh blinding_variant: Slip77
            "AzpsqJR6XRrotoXQBFcgRc52UJ5Y5YyCCHUP96faeMkjn5bzNyzz1uci1EprhTxjBhtRTLiV5k6sWP7j", // network: CustomElements { policy_asset: 0000000000000000000000000000000000000000000000000000000000000000 } variant: ShWpkh blinding_variant: Elip151 i:11
            ];
        let mut i = 0usize;
        let mnemonic = lwk_test_util::TEST_MNEMONIC;

        for network in [
            Network::Liquid,
            Network::TestnetLiquid,
            Network::CustomElements(
                lwk_common::ElementsParamsBuilder::new()
                    .with_policy_asset(AssetId::default())
                    .build()
                    .expect("static"),
            ),
        ] {
            let is_mainnet = matches!(network, Network::Liquid);
            let signer = SwSigner::new(mnemonic, is_mainnet).unwrap();
            for script_variant in [Singlesig::Wpkh, Singlesig::ShWpkh] {
                for blinding_variant in [
                    DescriptorBlindingKey::Slip77,
                    DescriptorBlindingKey::Elip151,
                ] {
                    let desc: WolletDescriptor =
                        singlesig_desc(&signer, script_variant, blinding_variant)
                            .unwrap()
                            .parse()
                            .unwrap();

                    let wollet = WolletBuilder::new(network, desc).build().unwrap();
                    let first_address = wollet.address(Some(0)).unwrap();
                    assert_eq!(first_address.address().to_string(), expected[i], "network: {network:?} variant: {script_variant:?} blinding_variant: {blinding_variant:?} i:{i}");
                    i += 1;
                }
            }
        }
    }

    #[test]
    fn test_wollet_status() {
        let bytes = lwk_test_util::update_test_vector_bytes();

        let update = crate::Update::deserialize(&bytes[..]).unwrap();
        let exp = "ct(slip77(9c8e4f05c7711a98c838be228bcb84924d4570ca53f35fa1c793e58841d47023),elwpkh([73c5da0a/84'/1'/0']tpubDC8msFGeGuwnKG9Upg7DM2b4DaRqg3CUZa5g8v2SRQ6K4NSkxUgd7HsL2XVWbVm39yBA4LAxysQAm397zwQSQoQgewGiYZqrA9DsP4zbQ1M/<0;1>/*))";
        let mut wollet = new_wollet(exp);

        let mut hasher = DefaultHasher::new();
        wollet.hash(&mut hasher);
        assert_eq!(12092173119280468224, hasher.finish());

        assert!(wollet.never_scanned());
        wollet.apply_update(update).unwrap();
        assert!(!wollet.never_scanned());

        let mut hasher = FxHasher::default();
        wollet.hash(&mut hasher);
        assert_eq!(13389250803542343749, hasher.finish());

        assert_eq!(13389250803542343749, wollet.status());
    }

    #[test]
    fn test_wollet_pegin_address() {
        let fed_desc: BtcDescriptor<bitcoin::PublicKey> =
            BtcDescriptor::<bitcoin::PublicKey>::from_str(lwk_test_util::FED_PEG_DESC).unwrap();
        let wollet = new_wollet(lwk_test_util::PEGIN_TEST_DESC);
        let addr = wollet.pegin_address(Some(0), fed_desc).unwrap();
        assert_eq!(addr.tweak_index(), 0);
        assert_eq!(addr.address().to_string(), lwk_test_util::PEGIN_TEST_ADDR);
    }

    #[test]
    fn test_txos_inner() {
        let wollet = test_wollet_with_many_transactions();
        let utxos = wollet.utxos_inner().unwrap();
        assert_eq!(utxos.len(), 26);
        let txos = wollet.txos_inner().unwrap();
        assert_eq!(txos.len(), 132);
    }

    #[test]
    fn test_acceptable_performance() {
        let wollet = test_wollet_with_many_transactions();

        // This constant represents the maximum acceptable duration for the tested methods.
        // The value needs to account for tests running in debug mode, which is much slower
        // than release mode where benchmarks show these methods take less than 1ms.
        // Also, CI is slow, so we need to account for that.
        // We chose 150ms to catch significant performance regressions.
        const MAX_DURATION: std::time::Duration = std::time::Duration::from_millis(150);

        let start = std::time::Instant::now();
        let _txs = wollet.transactions().unwrap();
        let duration = start.elapsed();
        println!("duration: {duration:?}");
        assert!(duration < MAX_DURATION);

        let start = std::time::Instant::now();
        let _utxos = wollet.utxos().unwrap();
        let duration = start.elapsed();
        assert!(duration < MAX_DURATION);

        let start = std::time::Instant::now();
        let _txos = wollet.txos().unwrap();
        let duration = start.elapsed();
        assert!(duration < MAX_DURATION);
    }

    #[test]
    fn test_transactions_pagination() {
        let wollet = test_wollet_with_many_transactions();

        // Get all transactions
        let all_txs = wollet.transactions().unwrap();
        let total_txs = all_txs.len();
        assert!(total_txs > 0, "Test wallet should have some transactions");

        // Test pagination with different offsets and limits
        let test_cases = vec![
            (0, 5),             // First 5 transactions
            (5, 5),             // Next 5 transactions
            (10, 10),           // Next 10 transactions
            (0, 1),             // Just the first transaction
            (total_txs - 1, 1), // Just the last transaction
            (total_txs, 1),     // Offset beyond available transactions
            (0, total_txs + 1), // Limit larger than available transactions
        ];

        for (offset, limit) in test_cases {
            let paginated_txs = wollet.transactions_paginated(offset, limit).unwrap();

            // Verify the number of returned transactions
            let expected_count = if offset >= total_txs {
                0
            } else {
                std::cmp::min(limit, total_txs - offset)
            };
            assert_eq!(
                paginated_txs.len(),
                expected_count,
                "Wrong number of transactions for offset={offset}, limit={limit}",
            );

            // Verify the transactions match the expected slice of all transactions
            if !paginated_txs.is_empty() {
                let expected_txs = &all_txs[offset..offset + paginated_txs.len()];
                assert_eq!(
                    paginated_txs, expected_txs,
                    "Transactions don't match for offset={offset}, limit={limit}",
                );
            }
        }
    }

    // duplicated from tests/test_wollet.rs
    pub fn test_wollet_with_many_transactions() -> Wollet {
        let update = lwk_test_util::update_test_vector_many_transactions();
        let descriptor = lwk_test_util::wollet_descriptor_many_transactions();
        let descriptor: WolletDescriptor = descriptor.parse().unwrap();
        let update = Update::deserialize(&update).unwrap();
        let network = Network::TestnetLiquid;
        let mut wollet = WolletBuilder::new(network, descriptor).build().unwrap();
        wollet.apply_update(update).unwrap();
        wollet
    }
}
