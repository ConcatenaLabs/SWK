use crate::descriptor::{Chain, WolletDescriptor};
use crate::elements::{BlockHash, OutPoint, Script, Transaction, TxOutSecrets, Txid};
use crate::hashes::Hash;
use crate::{BlindingPublicKey, Error};
use elements::bitcoin::bip32::ChildNumber;
use lwk_common::{DynStore, MemoryStore};
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;

pub const BATCH_SIZE: u32 = 20;
pub type Height = u32;
pub type Timestamp = u32;

type ResolvedInputs = Vec<(Txid, Option<Vec<OutPoint>>)>;

const TXIDS_KEY: &str = "wollet:txids";

fn tx_key(txid: &Txid) -> String {
    format!("wollet:tx:{}", txid)
}

/// `Cache` is a cache of wallet data, like wallet transactions.
/// It is fully reconstructable from the CT Descriptor and the blockchain.
pub struct Cache {
    /// Store for all wallet transactions
    txs_store: Arc<dyn DynStore>,

    /// all txids in txs_store
    txids: HashSet<Txid>,

    /// contains all my script up to an empty batch of BATCHSIZE
    pub paths: HashMap<Script, (Chain, ChildNumber)>,

    /// inverse of `paths`, with the blinding public key for each script
    pub scripts: HashMap<(Chain, ChildNumber), (Script, Option<BlindingPublicKey>)>,

    /// contains only my wallet txs with the relative heights (None if unconfirmed)
    heights: HashMap<Txid, Option<Height>>,

    /// txids sorted by height descending, then txid descending (unconfirmed first)
    sorted_txids: Vec<Txid>,

    /// Wallet unspent outpoints and their script pubkeys
    unspent: HashMap<OutPoint, Script>,

    /// Outpoints spent by currently held transactions (`heights`), mapped to
    /// the set of held txids spending each outpoint. Maintained in full-history
    /// mode and kept out of `Hash` like `unspent`.
    spent_by: HashMap<OutPoint, HashSet<Txid>>,

    /// Inputs of each currently held transaction (`heights`), kept alongside
    /// `spent_by` (and out of `Hash`) so deletions and height updates do not
    /// depend on re-reading the transaction store.
    tx_inputs: HashMap<Txid, Vec<OutPoint>>,

    /// unblinded values
    unblinded: HashMap<OutPoint, TxOutSecrets>,

    /// Secrets of outputs that are not on a script the descriptor derives: the
    /// staking key's (`crate::staking_key`), whether an update carried them or
    /// the wallet read them itself. Kept apart from `unblinded` and out of the
    /// state hash, so that a wallet built with the key and one built without
    /// it reach the same state from the same updates, in any order.
    key_unblinded: HashMap<OutPoint, TxOutSecrets>,

    /// height and hash of tip of the blockchain
    pub tip: (Height, BlockHash),

    /// Contains the time of blocks at the given height. There are only heights containinig wallet txs
    pub timestamps: HashMap<Height, Timestamp>,

    /// last unused index for external addresses for current descriptor
    pub last_unused_external: AtomicU32,

    /// last unused index for internal addresses (changes) for current descriptor
    pub last_unused_internal: AtomicU32,
}

impl Default for Cache {
    fn default() -> Self {
        Self {
            txs_store: Arc::new(MemoryStore::default()),
            txids: HashSet::default(),
            paths: HashMap::default(),
            scripts: HashMap::default(),
            heights: HashMap::default(),
            sorted_txids: vec![],
            unspent: HashMap::new(),
            spent_by: HashMap::new(),
            tx_inputs: HashMap::new(),
            unblinded: HashMap::default(),
            key_unblinded: HashMap::default(),
            tip: (0, BlockHash::all_zeros()),
            last_unused_internal: 0.into(),
            last_unused_external: 0.into(),
            timestamps: HashMap::default(),
        }
    }
}

impl std::hash::Hash for Cache {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        let mut vec: Vec<_> = self.all_txids().iter().collect();
        vec.sort();
        vec.hash(state);

        // A hardened slot is the staking key's (crate::staking_key), which the
        // wallet holds from how it was built, not from what it scanned. Leaving
        // it out keeps the state, and so an update's status, the same with or
        // without the key.
        let mut vec: Vec<_> = self
            .paths
            .iter()
            .filter(|(_, (_, child))| child.is_normal())
            .collect();
        vec.sort();
        vec.hash(state);

        // We don't hash the blinding public key for backward compatibility reasons
        let mut vec: Vec<_> = self
            .scripts
            .iter()
            .filter(|(k, _)| k.1.is_normal())
            .map(|(k, v)| (k, &v.0))
            .collect();
        vec.sort();
        vec.hash(state);

        let mut vec: Vec<_> = self.heights.iter().collect();
        vec.sort();
        vec.hash(state);

        let mut vec: Vec<_> = self.unblinded.iter().collect();
        vec.sort_by_key(|kv| kv.0);
        vec.hash(state);

        self.tip.hash(state);

        let mut vec: Vec<_> = self.timestamps.iter().collect();
        vec.sort();
        vec.hash(state);

        self.last_unused_external
            .load(Ordering::Relaxed)
            .hash(state);

        self.last_unused_internal
            .load(Ordering::Relaxed)
            .hash(state);
    }
}

#[derive(Default, Debug)]
pub struct ScriptBatch {
    pub cached: bool,
    #[allow(clippy::type_complexity)]
    pub value: Vec<(Script, (Chain, ChildNumber, Option<BlindingPublicKey>))>,
}

impl Cache {
    pub fn new(txs_store: Arc<dyn DynStore>) -> Self {
        Self {
            txs_store,
            ..Self::default()
        }
    }

    pub fn get_script_batch(
        &self,
        batch: u32,
        descriptor: &WolletDescriptor,
        ext_int: Chain,
    ) -> Result<ScriptBatch, Error> {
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
                    self.get_or_derive(Chain::External, child, descriptor)?;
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
            let (script, blinding_pubkey, cached) =
                self.get_or_derive(ext_int, child, descriptor)?;
            result.cached = cached;
            result
                .value
                .push((script, (ext_int, child, blinding_pubkey)));
        }

        Ok(result)
    }

    pub fn get_or_derive(
        &self,
        ext_int: Chain,
        child: ChildNumber,
        descriptor: &WolletDescriptor,
    ) -> Result<(Script, Option<BlindingPublicKey>, bool), Error> {
        let opt_script = self.scripts.get(&(ext_int, child));
        let (script, blinding_pubkey, cached) = match opt_script {
            Some((script, blinding_pubkey)) => (script.clone(), *blinding_pubkey, true),
            None => {
                let (script, blinding_pubkey) =
                    descriptor.derive_script_and_blinding_key(ext_int, child)?;
                (script, blinding_pubkey, false)
            }
        };
        Ok((script, blinding_pubkey, cached))
    }

    pub fn sorted_txids(&self) -> impl Iterator<Item = (&Txid, &Option<Height>)> {
        self.sorted_txids.iter().map(|txid| {
            let height = self.heights.get(txid).unwrap_or(&None);
            (txid, height)
        })
    }

    pub fn unspent(&self) -> &HashMap<OutPoint, Script> {
        &self.unspent
    }

    pub fn tx_height(&self, txid: &Txid) -> Option<&Option<Height>> {
        self.heights.get(txid)
    }

    pub fn heights(&self) -> &HashMap<Txid, Option<Height>> {
        &self.heights
    }

    /// The outpoints spent by the transactions the wallet holds, confirmed or
    /// not, each with the txid of the transaction spending it.
    ///
    /// This reads every held transaction, so it is meant for occasional
    /// callers such as [`crate::Wollet::apply_transaction()`], not for scans.
    pub(crate) fn held_spends(&self) -> HashMap<OutPoint, Txid> {
        let mut spends = HashMap::new();
        for txid in self.heights.keys() {
            match self.tx(txid) {
                Some(tx) => {
                    for input in tx.input.iter() {
                        spends.insert(input.previous_output, *txid);
                    }
                }
                None => log::warn!("held transaction {txid} is missing from the store"),
            }
        }
        spends
    }

    pub fn all_txs(&self) -> impl Iterator<Item = (Txid, Transaction)> + '_ {
        self.all_txids()
            .iter()
            .filter_map(|&txid| self.tx(&txid).map(|tx| (txid, tx)))
    }

    pub fn tx(&self, txid: &Txid) -> Option<Transaction> {
        // TODO: return result to handle the case where the store errors
        let bytes = self.txs_store.get(&tx_key(txid)).ok()??;
        elements::encode::deserialize(&bytes).ok()
    }

    fn try_tx(&self, txid: &Txid) -> Result<Option<Transaction>, Error> {
        let Some(bytes) = self
            .txs_store
            .get(&tx_key(txid))
            .map_err(Error::StoreError)?
        else {
            if self.txids.contains(txid) {
                return Err(Error::Generic(format!(
                    "transaction {txid} is missing from the store"
                )));
            }
            return Ok(None);
        };
        elements::encode::deserialize(&bytes)
            .map(Some)
            .map_err(Error::from)
    }

    fn try_outpoint_script(
        &self,
        outpoint: &OutPoint,
        txs_map: &HashMap<&Txid, &Transaction>,
    ) -> Result<Option<Script>, Error> {
        if let Some(tx) = txs_map.get(&outpoint.txid) {
            return Ok(tx
                .output
                .get(outpoint.vout as usize)
                .map(|txout| txout.script_pubkey.clone()));
        }
        Ok(self.try_tx(&outpoint.txid)?.and_then(|tx| {
            tx.output
                .get(outpoint.vout as usize)
                .map(|txout| txout.script_pubkey.clone())
        }))
    }

    /// Return the transaction from the in-memory `txs` slice when available, and
    /// fall back to the cache/store otherwise.
    ///
    /// This avoids hitting `self.tx()` for transactions downloaded in the current
    /// update, which can be more expensive when it reads from disk. The fallback is
    /// still required because some callers pass txids for already-known
    /// transactions, for example when only their confirmation height changed.
    pub(crate) fn tx_as_fallback(
        &self,
        txid: &Txid,
        txs: &[(Txid, Transaction)],
    ) -> Option<Transaction> {
        // Usually txs is small thus we do a linear search instead of building an HashMap
        txs.iter()
            .find(|(candidate, _)| candidate == txid)
            .map(|(_, tx)| tx.clone())
            .or_else(|| self.tx(txid))
    }

    fn outpoint_script(&self, outpoint: &OutPoint, txs: &[(Txid, Transaction)]) -> Option<Script> {
        self.tx_as_fallback(&outpoint.txid, txs).and_then(|tx| {
            tx.output
                .get(outpoint.vout as usize)
                .map(|txout| txout.script_pubkey.clone())
        })
    }

    pub fn all_txids(&self) -> &HashSet<Txid> {
        &self.txids
    }

    pub fn add_txids_from_txs_store(&mut self) {
        let txids: HashSet<Txid> = self
            .txs_store
            .get(TXIDS_KEY)
            .ok()
            .flatten()
            .and_then(|b| serde_json::from_slice::<Vec<String>>(&b).ok())
            .unwrap_or_default()
            .into_iter()
            .filter_map(|s| s.parse().ok())
            .collect();
        self.txids.extend(txids);
    }

    pub fn txs_store_is_persisted(&self) -> bool {
        self.txs_store.is_persisted()
    }

    fn rebuild_sorted_txids(&mut self) {
        let mut sorted: Vec<Txid> = self.heights.keys().cloned().collect();
        sorted.sort_by(|a, b| {
            // cannot panic here, sorted is heights keys
            let ha = self.heights[a].unwrap_or(u32::MAX);
            let hb = self.heights[b].unwrap_or(u32::MAX);
            hb.cmp(&ha).then(b.cmp(a))
        });
        self.sorted_txids = sorted;
    }

    fn resolve_full_history_inputs(
        &self,
        txid_height_new: &[(Txid, Option<u32>)],
        deleted_txids: &[Txid],
        txs_map: &HashMap<&Txid, &Transaction>,
    ) -> Result<(ResolvedInputs, ResolvedInputs), Error> {
        let mut deleted_resolved = Vec::with_capacity(deleted_txids.len());
        for txid in deleted_txids {
            let inputs = if let Some(inputs) = self.tx_inputs.get(txid) {
                Some(inputs.clone())
            } else if let Some(tx) = txs_map.get(txid) {
                Some(tx.input.iter().map(|i| i.previous_output).collect())
            } else if self.heights.contains_key(txid) {
                self.try_tx(txid)?
                    .map(|tx| tx.input.into_iter().map(|i| i.previous_output).collect())
            } else {
                // Unknown phantom deletion not in `heights` or `new_txs`: nothing
                // to remove from `spent_by` and no body to restore from.
                None
            };
            deleted_resolved.push((*txid, inputs));
        }

        let mut new_resolved = Vec::with_capacity(txid_height_new.len());
        let mut seen_new: HashSet<Txid> = HashSet::with_capacity(txid_height_new.len());
        for (txid, _) in txid_height_new {
            let inputs = if let Some(tx) = txs_map.get(txid) {
                Some(tx.input.iter().map(|i| i.previous_output).collect())
            } else if let Some(inputs) = self.tx_inputs.get(txid) {
                Some(inputs.clone())
            } else {
                self.try_tx(txid)?
                    .map(|tx| tx.input.into_iter().map(|i| i.previous_output).collect())
            };
            seen_new.insert(*txid);
            new_resolved.push((*txid, inputs));
        }

        // Also index late-arriving bodies for already-held transactions that
        // previously lacked cached inputs (and are not deleted in this update).
        let deleted_set: HashSet<&Txid> = deleted_txids.iter().collect();
        for (&txid, tx) in txs_map {
            if !seen_new.contains(txid)
                && !deleted_set.contains(txid)
                && self.heights.contains_key(txid)
                && !self.tx_inputs.contains_key(txid)
            {
                let inputs = tx.input.iter().map(|i| i.previous_output).collect();
                new_resolved.push((*txid, Some(inputs)));
            }
        }

        Ok((deleted_resolved, new_resolved))
    }

    fn remove_tx_spends(&mut self, txid: &Txid, inputs: &[OutPoint]) {
        for op in inputs {
            if let Some(spenders) = self.spent_by.get_mut(op) {
                spenders.remove(txid);
                if spenders.is_empty() {
                    self.spent_by.remove(op);
                }
            }
        }
    }

    fn apply_spent_by(
        &mut self,
        deleted_resolved: &[(Txid, Option<Vec<OutPoint>>)],
        new_resolved: &[(Txid, Option<Vec<OutPoint>>)],
    ) {
        // Apply deletions before insertions, matching `update_heights`.
        for (txid, inputs) in deleted_resolved {
            let prev = self.tx_inputs.remove(txid);
            if let Some(prev_inputs) = prev.as_deref() {
                self.remove_tx_spends(txid, prev_inputs);
                if let Some(resolved_inputs) = inputs.as_deref() {
                    if resolved_inputs != prev_inputs {
                        self.remove_tx_spends(txid, resolved_inputs);
                    }
                }
            } else if let Some(resolved_inputs) = inputs.as_deref() {
                self.remove_tx_spends(txid, resolved_inputs);
            }
        }
        for (txid, inputs) in new_resolved {
            if let Some(inputs) = inputs {
                if let Some(prev_inputs) = self.tx_inputs.insert(*txid, inputs.clone()) {
                    if prev_inputs != *inputs {
                        self.remove_tx_spends(txid, &prev_inputs);
                    }
                }
                for op in inputs {
                    self.spent_by.entry(*op).or_default().insert(*txid);
                }
            }
        }
    }

    fn update_full_history(
        &mut self,
        txid_height_new: &[(Txid, Option<u32>)],
        deleted_txids: &[Txid],
        new_txs: &[(Txid, Transaction)],
    ) -> Result<(), Error> {
        let txs_map: HashMap<&Txid, &Transaction> =
            new_txs.iter().map(|(txid, tx)| (txid, tx)).collect();

        // Resolve all transaction inputs and scripts before writing `txs` or
        // mutating any cache field so a store/deserialization read failure
        // leaves `txids`, `Cache::hash`, and all in-memory indices unchanged.
        let (deleted_resolved, new_resolved) =
            self.resolve_full_history_inputs(txid_height_new, deleted_txids, &txs_map)?;

        let txids_new: HashSet<&Txid> = new_resolved.iter().map(|(txid, _)| txid).collect();
        let mut outputs_new_candidates: Vec<(OutPoint, Script)> = Vec::new();
        for op in self.unblinded.keys().chain(self.key_unblinded.keys()) {
            if !txids_new.contains(&op.txid) {
                continue;
            }
            if let Some(script) = self.try_outpoint_script(op, &txs_map)? {
                if self.paths.contains_key(&script) {
                    outputs_new_candidates.push((*op, script));
                }
            }
        }

        // Compute post-update held membership so we only resolve scripts for
        // inputs whose creating transaction remains held.
        let txids_height_new: HashSet<&Txid> =
            txid_height_new.iter().map(|(txid, _)| txid).collect();
        let deleted_set: HashSet<&Txid> = deleted_txids.iter().collect();
        let is_held_after = |txid: &Txid| -> bool {
            txids_height_new.contains(txid)
                || (self.heights.contains_key(txid) && !deleted_set.contains(txid))
        };
        let mut restore_candidates: Vec<(OutPoint, Script)> = Vec::new();
        for (_, inputs) in &deleted_resolved {
            let Some(inputs) = inputs else {
                continue;
            };
            for op in inputs {
                if !is_held_after(&op.txid) || self.get_unblinded(op).is_none() {
                    continue;
                }
                if let Some(script) = self.try_outpoint_script(op, &txs_map)? {
                    if self.paths.contains_key(&script) {
                        restore_candidates.push((*op, script));
                    }
                }
            }
        }

        // Persist incoming transactions now that all read checks succeeded,
        // then commit in-memory indices atomically.
        self.extend_all_txs(new_txs)?;
        self.update_heights(txid_height_new, deleted_txids);
        self.apply_spent_by(&deleted_resolved, &new_resolved);
        self.rebuild_sorted_txids();

        for (op, script) in outputs_new_candidates {
            if !self.spent_by.contains_key(&op) {
                self.unspent.insert(op, script);
            }
        }
        for (op, script) in restore_candidates {
            if !self.spent_by.contains_key(&op) {
                self.unspent.insert(op, script);
            }
        }
        self.unspent
            .retain(|o, _| self.heights.contains_key(&o.txid) && !self.spent_by.contains_key(o));
        Ok(())
    }

    fn update_unspent_utxos_only(&mut self, unspent: Vec<OutPoint>, txs: &[(Txid, Transaction)]) {
        let unspent = unspent
            .into_iter()
            .filter_map(|op| {
                self.unspent
                    .get(&op)
                    .cloned()
                    .or_else(|| self.outpoint_script(&op, txs))
                    .map(|script| (op, script))
            })
            .collect();
        self.unspent = unspent;
    }

    fn update_heights(&mut self, new: &[(Txid, Option<u32>)], to_delete: &[Txid]) {
        self.heights.retain(|k, _| !to_delete.contains(k));
        self.heights.extend(new.iter().copied());
    }

    fn extend_all_txs(&mut self, txs: &[(Txid, Transaction)]) -> Result<(), Error> {
        for (txid, tx) in txs {
            self.txs_store
                .put(&tx_key(txid), &elements::encode::serialize(tx))
                .map_err(Error::StoreError)?;
            self.txids.insert(*txid);
        }
        if !txs.is_empty() {
            // TODO: order keys
            let txids =
                serde_json::to_vec(&self.txids.iter().map(|t| t.to_string()).collect::<Vec<_>>())
                    .map_err(Error::from)?;
            self.txs_store
                .put(TXIDS_KEY, &txids)
                .map_err(Error::StoreError)?;
        }
        Ok(())
    }

    pub fn update(
        &mut self,
        txid_height_new: &[(Txid, Option<u32>)],
        deleted_txids: &[Txid],
        txs: &[(Txid, Transaction)],
        utxo_only: bool,
        unspent: Vec<OutPoint>,
    ) -> Result<(), Error> {
        // TODO: cleanup this functions
        if utxo_only {
            self.extend_all_txs(txs)?;
            self.update_heights(txid_height_new, deleted_txids);
            self.rebuild_sorted_txids();
            self.update_unspent_utxos_only(unspent, txs);
        } else {
            self.update_full_history(txid_height_new, deleted_txids, txs)?;
        }
        Ok(())
    }

    pub fn get_unblinded(&self, outpoint: &OutPoint) -> Option<&TxOutSecrets> {
        self.unblinded
            .get(outpoint)
            .or_else(|| self.key_unblinded.get(outpoint))
    }

    /// Every output secret the wallet holds, the staking key's included.
    pub fn all_unblinded(&self) -> HashMap<OutPoint, TxOutSecrets> {
        let mut all = self.key_unblinded.clone();
        all.extend(self.unblinded.iter().map(|(k, v)| (*k, *v)));
        all
    }

    /// Add secrets of outputs not on a script the descriptor derives
    /// (`key_unblinded`).
    pub(crate) fn extend_key_unblinded(
        &mut self,
        unblinded: impl IntoIterator<Item = (OutPoint, TxOutSecrets)>,
    ) {
        self.key_unblinded.extend(unblinded);
    }

    pub fn extend_unblinded(
        &mut self,
        unblinded: impl IntoIterator<Item = (OutPoint, TxOutSecrets)>,
    ) {
        self.unblinded.extend(unblinded);
    }
}

#[cfg(test)]
mod tests {
    use crate::{cache::Cache, WolletDescriptor};
    use elements::{Address, AddressParams, Txid};
    use elements_miniscript::ConfidentialDescriptor;
    use std::{
        collections::hash_map::DefaultHasher,
        convert::TryInto,
        hash::{Hash, Hasher},
        str::FromStr,
    };
    use tempfile::TempDir;

    #[test]
    fn test_address_derivation() {
        let tempdir = TempDir::new().unwrap();
        let mut dir = tempdir.path().to_path_buf();
        dir.push("store");
        let xpub = "tpubDD7tXK8KeQ3YY83yWq755fHY2JW8Ha8Q765tknUM5rSvjPcGWfUppDFMpQ1ScziKfW3ZNtZvAD7M3u7bSs7HofjTD3KP3YxPK7X6hwV8Rk2";
        let master_blinding_key =
            "9c8e4f05c7711a98c838be228bcb84924d4570ca53f35fa1c793e58841d47023";
        let checksum = "8w7cjcha";
        let desc_str = format!("ct(slip77({master_blinding_key}),elwpkh({xpub}/*))#{checksum}");
        let desc = ConfidentialDescriptor::<_>::from_str(&desc_str).unwrap();
        let desc: WolletDescriptor = desc.try_into().unwrap();
        let addr1 = desc.address(0, &AddressParams::LIQUID_TESTNET).unwrap();

        let cache = Cache::default();

        let x = cache
            .get_script_batch(
                0,
                &desc.as_single_descriptors().unwrap()[0],
                crate::descriptor::Chain::External,
            )
            .unwrap();
        assert_eq!(format!("{:?}", x.value[0]), "(Script(OP_0 OP_PUSHBYTES_20 d11ef9e68385138627b09d52d6fe12662d049224), (External, Normal { index: 0 }, Some(PublicKey(0525054b498a69342d90750ed5e8f91cb6fb4da48735fd7011fdbcfc0e8edee1f0a30ed1e5c1d730e281b73f70f02dec2cbe20d0ac864d3d3d6942a02d66c6e3))))");
        assert_ne!(x.value[0], x.value[1]);
        let addr2 = Address::from_script(
            &x.value[0].0,
            x.value[0].1 .2,
            &AddressParams::LIQUID_TESTNET,
        )
        .unwrap();
        assert_eq!(addr1, addr2)
    }

    #[test]
    fn test_cache_hash() {
        let mut cache = Cache::default();
        let mut hasher = DefaultHasher::new();
        cache.hash(&mut hasher);
        assert_eq!(11565483422739161174, hasher.finish());

        cache
            .heights
            .insert(<Txid as elements::hashes::Hash>::all_zeros(), None);
        let mut hasher = DefaultHasher::new();
        cache.hash(&mut hasher);
        assert_eq!(12004253425667158821, hasher.finish());

        // TODO test other fields change the hash
    }
}
