//! NOTE This module is temporary, as soon we make the other clients async this will be merged in
//! the standard esplora client of which contain a lot of duplicated code.

use crate::async_util::async_sleep;
use crate::clients::{try_unblind, Capability, History, TokenProvider};
use crate::clients::{EsploraClientBuilder, LastUnused};
use crate::descriptor::url_encode_descriptor;
use crate::BlindingPublicKey;
use crate::{
    cache::{Cache, Height, Timestamp, BATCH_SIZE},
    clients::Data,
    update::DownloadTxResult,
    wollet::WolletState,
    Chain, Error, Network, Update, Wollet, WolletDescriptor,
};
use age::x25519::Recipient;
use base64::Engine;
use elements::{bitcoin::bip32::ChildNumber, Address, OutPoint};
use elements::{
    encode::Decodable, hashes::hex::FromHex, hex::ToHex, pset::serialize::Serialize, BlockHash,
    Script, Txid,
};
use elements_miniscript::DescriptorPublicKey;

#[cfg(target_arch = "wasm32")]
use futures::lock::Mutex;
#[cfg(not(target_arch = "wasm32"))]
use tokio::sync::Mutex;

use futures::stream::{iter, StreamExt, TryStreamExt};
use reqwest::{Response, StatusCode};
use serde::Deserialize;
use std::sync::atomic::AtomicUsize;
use std::{
    collections::{HashMap, HashSet},
    io::Write,
    str::FromStr,
    sync::atomic,
};

// TODO: Perhaps the waterfalls server's MAX_ADDRESSES could be configurable and return
// the max page size in the response, so we know when we have to request another page
const WATERFALLS_MAX_ADDRESSES: usize = 1_000;

#[derive(Debug)]
/// A blockchain backend implementation based on the
/// [esplora HTTP API](https://github.com/blockstream/esplora/blob/master/API.md)
/// But can also use the [waterfalls](https://github.com/RCasatta/waterfalls) endpoint to speed up the scan if supported by the server.
///
/// Esplora's `/address/:address/txs` returns at most 50 unconfirmed transactions per
/// address. No endpoint pages through the rest, so additional pending transactions
/// can be missing from the wallet until they confirm. Applications that use high-volume
/// addresses for shops or faucets should count only confirmed transactions as complete.
pub struct EsploraClient {
    client: reqwest::Client,
    base_url: String,
    tip_hash_url: String,
    broadcast_url: String,
    waterfalls: bool,
    pub(crate) utxo_only: bool,
    waterfalls_server_recipient: Option<Recipient>,

    /// Map of a descriptor to its encrypted descriptor.
    /// This is used to avoid encrypting the descriptor field at every requst, which cause
    /// to have a different URL for each request (different salt) which cause http caching to be ineffective.
    /// It's a map because the same client can be used with effectively different descriptor.
    waterfalls_encrypted_descriptors: HashMap<String, String>,

    concurrency: usize,

    /// Avoid encrypting the descriptor field
    pub(crate) waterfalls_avoid_encryption: bool,

    network: Network,

    /// Number of network requests made by this client
    requests: AtomicUsize,

    /// The token provider
    token_provider: TokenProvider,

    /// The cached token for authenticated services, it will be Some only when
    /// the token provider is `TokenProvider::Blockstream`
    token: Mutex<Option<String>>,

    /// The builder's timeout in seconds. Natively the client applies it to every request when
    /// set; in wasm, where the client has none, each request is given it (or
    /// [`DEFAULT_WASM_REQUEST_TIMEOUT_SECS`]) across waiting for headers and streaming the body.
    timeout: Option<u8>,
}

impl EsploraClient {
    /// Creates a new esplora client with default options using the given `url` as endpoint.
    ///
    /// To specify different options use the [`EsploraClientBuilder`]
    pub fn new(network: Network, url: &str) -> Self {
        EsploraClientBuilder::new(url, network)
            .build()
            .expect("cannot fail with this configuration")
    }

    pub(crate) async fn last_block_hash(&mut self) -> Result<elements::BlockHash, crate::Error> {
        let response = self.get_with_retry(&self.tip_hash_url).await?;
        Ok(BlockHash::from_str(&read_text(response).await?)?)
    }

    /// Async version of [`crate::blocking::BlockchainBackend::tip()`]
    pub async fn tip(&mut self) -> Result<elements::BlockHeader, crate::Error> {
        let last_block_hash = self.last_block_hash().await?;

        self.header(last_block_hash).await
    }

    async fn header(&mut self, last_block_hash: BlockHash) -> Result<elements::BlockHeader, Error> {
        let header_url = format!("{}/block/{}/header", self.base_url, last_block_hash);
        let response = self.get_with_retry(&header_url).await?;
        let header_bytes = Vec::<u8>::from_hex(&read_text(response).await?)?;

        let header = elements::BlockHeader::consensus_decode(&header_bytes[..])?;
        Ok(header)
    }

    /// Async version of [`crate::blocking::BlockchainBackend::broadcast()`]
    pub async fn broadcast(
        &self,
        tx: &elements::Transaction,
    ) -> Result<elements::Txid, crate::Error> {
        // TODO: check that the transaction contains some signatures

        let tx_hex = tx.serialize().to_hex();
        let response = self.post_with_retry(&self.broadcast_url, &tx_hex).await?;
        let text = read_text(response).await?;
        let txid = elements::Txid::from_str(&text).map_err(|e| {
            crate::Error::Generic(format!(
                "Failed to parse response to txid. Response: {text}, Error: {e}"
            ))
        })?;
        Ok(txid)
    }

    /// Fetch a transaction
    pub async fn get_transaction(&self, txid: Txid) -> Result<elements::Transaction, Error> {
        let tx_url = format!("{}/tx/{}/raw", self.base_url, txid);
        let response = self.get_with_retry(&tx_url).await?;
        let tx = elements::Transaction::consensus_decode(&read_body(response).await?[..])?;

        Ok(tx)
    }

    /// Fetch concurrently a list of transactions. The first that cannot be fetched ends the batch
    /// with its error.
    pub async fn get_transactions(
        &self,
        txids: &[Txid],
    ) -> Result<Vec<elements::Transaction>, Error> {
        let stream = iter(txids.iter().cloned())
            .map(|txid| self.get_transaction(txid))
            .buffer_unordered(self.concurrency);

        stream.try_collect().await
    }

    /// Fetch concurrently a list of block headers
    ///
    /// Optionally pass known blockhash to avoid some network roundtrips if already known. The first
    /// header that cannot be fetched ends the batch with its error.
    pub async fn get_headers(
        &self,
        heights: &[Height],
        height_blockhash: &HashMap<Height, BlockHash>,
    ) -> Result<Vec<elements::BlockHeader>, Error> {
        let stream = iter(heights.iter().cloned())
            .map(|height| async move {
                let block_hash = match height_blockhash.get(&height) {
                    Some(block_hash) => *block_hash,
                    None => {
                        let block_height = format!("{}/block-height/{}", self.base_url, height);
                        let response = self.get_with_retry(&block_height).await?;
                        BlockHash::from_str(&read_text(response).await?)?
                    }
                };

                let block_header = format!("{}/block/{}/header", self.base_url, block_hash);
                let response = self.get_with_retry(&block_header).await?;
                let header_bytes = Vec::<u8>::from_hex(&read_text(response).await?)?;

                let header = elements::BlockHeader::consensus_decode(&header_bytes[..])?;

                Ok::<elements::BlockHeader, Error>(header)
            })
            .buffered(self.concurrency);

        stream.try_collect().await
    }

    // examples:
    // https://blockstream.info/liquidtestnet/api/address/tex1qntw9m0j2e93n84x975t47ddhgkzx3x8lhfv2nj/txs
    // https://blockstream.info/liquidtestnet/api/scripthash/b50a2a798d876db54acfa0d8dfdc49154ea8defed37b225ec4c9ec7415358ba3/txs
    /// Get the transactions involved in a list of scripts
    pub async fn get_scripts_history(
        &self,
        scripts: &[&Script],
    ) -> Result<Vec<Vec<History>>, Error> {
        let addresses = scripts
            .iter()
            .filter_map(|script| Address::from_script(script, None, self.network.address_params()))
            .collect::<Vec<_>>();
        if addresses.len() != scripts.len() {
            return Err(Error::Generic(
                "script generated is not a known template".to_owned(),
            ));
        }
        if self.waterfalls {
            self.get_scripts_history_waterfalls(&addresses).await
        } else {
            self.get_scripts_history_esplora(&addresses).await
        }
    }

    /// Read all available pages for `script` from Esplora or Waterfalls.
    /// Esplora limits the result to 50 unconfirmed transactions per address.
    /// The wallet's staking key is read this way ([`crate::staking_key`]): a
    /// transaction missing from a scan is deleted from the wallet.
    pub async fn get_script_history_complete(
        &self,
        script: &Script,
    ) -> Result<Vec<History>, Error> {
        let address = Address::from_script(script, None, self.network.address_params())
            .ok_or_else(|| Error::Generic("script generated is not a known template".to_owned()))?;
        if self.waterfalls {
            self.get_address_history_waterfalls(&address.to_string())
                .await
        } else {
            self.get_address_history_esplora(&address).await
        }
    }

    /// Sequentia: the histories of `addresses`, in the same order, fetched `concurrency` at a time.
    ///
    /// A scan asks for one batch of addresses per call and each address is one round trip, so
    /// walking them one after another made every sync cost a round trip per address in sequence:
    /// about nine seconds for a small wallet against the public testnet. `buffered` keeps the
    /// results in input order, which the caller pairs back to its scripts by position. The first
    /// address whose history cannot be read ends the batch: that error fails the scan whatever
    /// the others give, so the others are not asked for.
    async fn get_scripts_history_esplora(
        &self,
        addresses: &[Address],
    ) -> Result<Vec<Vec<History>>, Error> {
        // Addresses are moved into each future: a closure handing out a borrowed address cannot
        // satisfy the higher-ranked bound a `Send` caller puts on it (lwk_boltz is one).
        iter(addresses.iter().cloned())
            .map(|address| async move { self.get_address_history_esplora(&address).await })
            .buffered(self.concurrency.max(1))
            .try_collect()
            .await
    }

    /// Read one address's history, following Esplora's confirmed transaction pages.
    ///
    /// `/address/:address/txs` returns up to 50 mempool transactions followed by the
    /// newest 25 confirmed transactions. Only confirmed transactions have further pages
    /// at `/address/:address/txs/chain/:last_seen_txid`. No endpoint pages through the
    /// remaining mempool transactions, so the wallet can miss them until they confirm.
    ///
    /// Those pages are keyed by a transaction rather than by an offset, so an entry coming or
    /// going between two requests shifts no later page; the unconfirmed transactions come only
    /// in the first answer, before its confirmed part. The key itself can go: a block
    /// reorganised away takes its transactions out of the confirmed history, and the server then
    /// answers the page after one of them as empty, which reads as the end. So a history longer
    /// than one page is read twice, completely, and accepted only when the second reading
    /// contains the first ([`second_contains_first`]); the list is the second reading. Each
    /// reading that followed a key also ends by asking whether the last key is still confirmed.
    /// Anything else, or a key no longer confirmed, starts the reading again from the start after
    /// a pause ([`pause_before_restart`]), up to [`MAX_HISTORY_RESTARTS`] readings in all, then
    /// [`Error::HistoryKeptChanging`]; the scan then fails as a whole, and the remedy is to scan
    /// again. A reading stops with an error at [`MAX_ESPLORA_PAGES`] pages, or at a full page that
    /// brings nothing new. Every request asks not to be answered from a cache
    /// ([`Self::get_fresh_with_retry`]). What two readings catch, and what they do not, is stated
    /// on the Waterfalls pager ([`Self::get_address_history_waterfalls`]).
    ///
    /// Cost of one double reading: 1 request for up to 24 confirmed transactions; 6 for 25 or
    /// 26, 8 for 50 or 51, 10 for 80 (the pages, then the key's status, twice); as much again
    /// for each restart.
    async fn get_address_history_esplora(&self, address: &Address) -> Result<Vec<History>, Error> {
        for attempt in 0..MAX_HISTORY_RESTARTS {
            if attempt > 0 {
                pause_before_restart(attempt).await;
            }
            let Some(first) = self
                .read_address_history_esplora(address, MAX_ESPLORA_PAGES)
                .await?
            else {
                continue;
            };
            if first.len() == 1 {
                return Ok(first.concat());
            }
            let Some(second) = self
                .read_address_history_esplora(address, MAX_ESPLORA_PAGES)
                .await?
            else {
                continue;
            };
            if second_contains_first(&first, &second) {
                return Ok(second.concat());
            }
        }
        Err(history_moved(&address.to_string()))
    }

    /// One complete reading of `address`'s esplora history, page by page
    /// ([`Self::get_address_history_esplora`]), or `None` when the last transaction it paged by
    /// is no longer confirmed.
    async fn read_address_history_esplora(
        &self,
        address: &Address,
        max_pages: usize,
    ) -> Result<Option<Vec<Vec<History>>>, Error> {
        let url = format!("{}/address/{}/txs", self.base_url, address);
        let mut txs = self.get_esplora_txs(&url).await?;
        let mut seen: HashSet<Txid> = txs.iter().map(|t| t.txid).collect();
        let mut page_confirmed = txs
            .iter()
            .filter(|t| t.status.block_height.is_some())
            .count();
        let mut marker = None;
        let mut pages = vec![];
        while page_confirmed >= ESPLORA_CHAIN_PAGE {
            let Some(last_seen) = txs.iter().rev().find(|t| t.status.block_height.is_some()) else {
                break;
            };
            if pages.len() + 1 >= max_pages {
                return Err(Error::Generic(format!(
                    "the history of {address} has more than {max_pages} pages: refused"
                )));
            }
            let url = format!(
                "{}/address/{}/txs/chain/{}",
                self.base_url, address, last_seen.txid
            );
            marker = Some(last_seen.txid);
            let page = self.get_esplora_txs(&url).await?;
            page_confirmed = page.len();
            // A full page that brings no transaction not already read would have the reader
            // ask for the same page again for ever: an error, not the end of the history.
            let new = page.iter().filter(|t| seen.insert(t.txid)).count();
            if new == 0 && page_confirmed >= ESPLORA_CHAIN_PAGE {
                return Err(Error::Generic(format!(
                    "the history of {address}: a full page brings nothing new: scan again"
                )));
            }
            pages.push(std::mem::replace(&mut txs, page));
        }
        pages.push(txs);
        if let Some(txid) = marker {
            if !self.esplora_tx_confirmed(&txid).await? {
                return Ok(None);
            }
        }
        Ok(Some(
            pages
                .into_iter()
                .map(|page| page.into_iter().map(Into::into).collect())
                .collect(),
        ))
    }

    /// Whether esplora says `txid` is confirmed (`/tx/:txid/status`); a transaction it does not
    /// know is not.
    async fn esplora_tx_confirmed(&self, txid: &Txid) -> Result<bool, Error> {
        #[derive(Deserialize)]
        struct TxStatus {
            confirmed: bool,
        }
        let url = format!("{}/tx/{}/status", self.base_url, txid);
        let response = match self.get_fresh_with_retry(&url).await {
            Ok(response) => response,
            Err(Error::EsploraHttpError { status: 404, .. }) => return Ok(false),
            Err(e) => return Err(e),
        };
        if response.status() != StatusCode::OK {
            return Err(Error::Generic(read_text(response).await?));
        }
        let status: TxStatus = serde_json::from_str(&read_text(response).await?)?;
        Ok(status.confirmed)
    }

    async fn get_esplora_txs(&self, url: &str) -> Result<Vec<EsploraTx>, Error> {
        let response = self.get_fresh_with_retry(url).await?;
        // TODO going through string and then json is not as efficient as it could be but we prioritize debugging for now
        let text = read_text(response).await?;
        match serde_json::from_str(&text) {
            Ok(e) => Ok(e),
            Err(e) => {
                log::warn!("error {e:?} in converting following text:\n{text}");
                Err(e.into())
            }
        }
    }

    async fn get_scripts_history_waterfalls(
        &self,
        addresses: &[Address],
    ) -> Result<Vec<Vec<History>>, Error> {
        let mut result = vec![];
        for address_batch in addresses.chunks(50) {
            let url = format!(
                "{}/v2/waterfalls?addresses={}",
                self.base_url,
                address_batch
                    .iter()
                    .map(|a| a.to_string())
                    .collect::<Vec<_>>()
                    .join(",")
            );
            let response = self.get_fresh_with_retry(&url).await?;
            let status = response.status().as_u16();
            let body = read_text(response).await?;

            if status != 200 {
                return Err(Error::Generic(body));
            }

            let waterfalls_result: WaterfallsResult = serde_json::from_str(&body)?;
            let more: HashSet<String> = waterfalls_result
                .has_more
                .clone()
                .unwrap_or_default()
                .into_iter()
                .collect();
            let mut histories: Vec<Vec<History>> = waterfalls_result
                .txs_seen
                .into_iter()
                .flat_map(|(_, chain_history)| chain_history)
                .collect();
            // An address whose history goes on past this answer is read whole, page by page,
            // with the same two readings as `get_address_history_waterfalls`.
            for (i, address) in address_batch.iter().enumerate() {
                let address = address.to_string();
                if more.contains(&address) {
                    if let Some(history) = histories.get_mut(i) {
                        *history = self.get_address_history_waterfalls(&address).await?;
                    }
                }
            }
            result.extend(histories);
        }
        Ok(result)
    }

    /// Fetch all Waterfalls history pages for one address.
    ///
    /// Waterfalls pages are offsets into the address's history as it stands at each request, and
    /// the server gives no cursor that stays valid while entries come and go: an entry removed or
    /// added between two requests shifts every later page, which skips an entry or repeats one.
    /// So a history longer than one page is read twice, completely, and accepted only when the
    /// second reading contains the first, entry for entry and page for page, adding only
    /// unconfirmed entries the first did not have (`second_contains_first`); the list is the
    /// second reading. An entry of the first missing from the second (confirmed or not), or with
    /// another height or on another page, starts the reading again from page 0 after a pause
    /// (`pause_before_restart`), up to `MAX_HISTORY_RESTARTS` readings in all, then
    /// [`Error::HistoryKeptChanging`]; the scan then fails as a whole, and the remedy is to scan
    /// again. Unconfirmed entries that only arrive cost no restart; one replaced between the
    /// readings costs one, and replacements at every request end in that error. Every page
    /// request asks not to be answered from a cache (`Self::get_fresh_with_retry`).
    ///
    /// A page that brings nothing new while the server says more follow is an error too, and so
    /// is a history longer than the page counter: the scan fails and is tried again.
    ///
    /// What the tests measure, on small histories served two a page, with changes between
    /// requests:
    ///
    /// - No single change and no pair of changes loses an entry the history held throughout or
    ///   yields a list it never was: confirmed and unconfirmed entries, blocks mined and
    ///   reorganised away, on both servers and through the descriptor and batch requests
    ///   (162,323 pairs of block events); and every pair of single removals or insertions at any
    ///   position (36,900 schedules).
    /// - Three block events can lose an entry that moves between a block and the mempool: with
    ///   confirmed `[1, 2, 3, 4, 5]` and unconfirmed `[50]`, the newest block reorganised away
    ///   after request 1 (5 back in the mempool), 5 mined again after request 2, and its block
    ///   reorganised away again after request 3, the list read is `[1, 2, 50, 3, 4]`: 5, confirmed
    ///   at the start and in the mempool at the end, is missing
    ///   (`three_block_events_can_lose_an_entry`). Of 283,920 such triples, 3 lose an entry and 7
    ///   list one twice; none loses an entry confirmed throughout.
    /// - With removals and insertions at any position: three changes can lose an entry held
    ///   throughout when another entry leaves and comes back (remove the first entry after
    ///   request 1, put it back after request 2, remove it after request 3: `[1, 2, 4, 5]`, with
    ///   3, which never left, missing), and four with entries that never come back
    ///   (`[1, 2, 2, 3, 5]`, with 4 missing); three changes with entries that never come back
    ///   list an entry twice in 36 of 1,546,980 schedules, and leave none out.
    ///
    /// A missing entry is absent from the wallet's view until the next scan reads it; a doubled
    /// one changes nothing, the scan's maps hold each transaction once.
    ///
    /// Cost of one double reading: 1 request for a history of one page; 2 requests a page for a
    /// longer one; as much again for each restart.
    pub async fn get_address_history_waterfalls(
        &self,
        address: &str,
    ) -> Result<Vec<History>, Error> {
        agreed_paged_history(
            &|page| self.get_address_page_waterfalls(address, page),
            &pause_before_restart,
            address,
        )
        .await
    }

    /// One page of `address`'s Waterfalls history, and whether the server says more follow.
    async fn get_address_page_waterfalls(
        &self,
        address: &str,
        page: u16,
    ) -> Result<(Vec<History>, bool), Error> {
        let url = format!(
            "{}/v2/waterfalls?addresses={}&page={}",
            self.base_url, address, page
        );
        let response = self.get_fresh_with_retry(&url).await?;
        let status = response.status().as_u16();
        let body = read_text(response).await?;

        if status != 200 {
            return Err(Error::Generic(body));
        }

        let waterfalls_result: WaterfallsResult = serde_json::from_str(&body)?;
        let has_more = waterfalls_result
            .has_more
            .as_ref()
            .is_some_and(|has_more| has_more.iter().any(|addr| addr == address));
        let entries = waterfalls_result
            .txs_seen
            .get("addresses")
            .and_then(|chain_history| chain_history.first())
            .cloned()
            .unwrap_or_default();
        Ok((entries, has_more))
    }

    /// `address`'s Waterfalls history after a descriptor's answer gave its page 0 (`first`) and
    /// said more follow: accepted when a second complete reading, from page 0, agrees with the
    /// first page by page ([`agreed_pages`]); `None` when it does not.
    async fn agreed_pages_from(
        &self,
        address: &str,
        first: Vec<History>,
    ) -> Result<Option<Vec<History>>, Error> {
        agreed_pages(
            &|page| self.get_address_page_waterfalls(address, page),
            Some(first),
            address,
        )
        .await
    }

    /// Scan the blockchain for the scripts generated by a watch-only wallet
    ///
    /// This method scans both external and internal address chains, stopping after finding
    /// 20 consecutive unused addresses (the gap limit) as recommended by
    /// [BIP44](https://github.com/bitcoin/bips/blob/master/bip-0044.mediawiki#address-gap-limit).
    ///
    /// Returns `Some(Update)` if any changes were found during scanning, or `None` if no changes
    /// were detected.
    ///
    /// To scan beyond the gap limit use [`crate::clients::blocking::BlockchainBackend::full_scan_to_index()`] instead.
    pub async fn full_scan(&mut self, wollet: &Wollet) -> Result<Option<Update>, Error> {
        self.full_scan_to_index(wollet, 0).await
    }

    /// Scan the blockchain for the scripts generated by a watch-only wallet up to a specified derivation index
    ///
    /// While [`Self::full_scan()`] stops after finding 20 consecutive unused addresses (the gap limit),
    /// this method will scan at least up to the given derivation index. This is useful to prevent
    /// missing funds in cases where outputs exist beyond the gap limit.
    ///
    /// Will scan both external and internal address chains up to the given index for maximum safety,
    /// even though internal addresses may not need such deep scanning.
    ///
    /// If transactions are found beyond the gap limit during this scan, subsequent calls to
    /// [`Self::full_scan()`] will automatically scan up to the highest used index, preventing any
    /// previously-found transactions from being missed.
    ///
    /// See [`crate::blocking::BlockchainBackend::full_scan_to_index()`] for a blocking version of this method.
    pub async fn full_scan_to_index(
        &mut self,
        wollet: &Wollet,
        index: u32,
    ) -> Result<Option<Update>, Error> {
        if wollet.utxo_only() != self.utxo_only {
            return Err(Error::UtxoOnlyIncompatible);
        }
        let descriptor = wollet.wollet_descriptor();
        let cache = &wollet.cache;

        let mut data = if self.waterfalls {
            match self
                .get_history_waterfalls(&descriptor, wollet, index)
                .await
            {
                Ok(d) => d,
                Err(Error::UsingWaterfallsWithElip151) => {
                    self.get_history(&descriptor, cache, index, wollet.last_unused())
                        .await?
                }
                Err(e) => return Err(e),
            }
        } else {
            self.get_history(&descriptor, cache, index, wollet.last_unused())
                .await?
        };
        // The staking key's script, beside the descriptor's on either path: a
        // transaction of the wallet's that no scan returns is deleted from it.
        if let Some(script) = wollet.staking_key_script() {
            let history = self.get_script_history_complete(&script).await?;
            data.add_history(history);
        }
        let Data {
            txid_height,
            scripts,
            last_unused,
            height_blockhash,
            height_timestamp,
            tip,
            unspent,
        } = data;

        let tip = if let Some(tip) = tip {
            self.header(tip).await?
        } else {
            self.tip().await?
        };

        let history_txs_id: HashSet<Txid> = txid_height.keys().cloned().collect();
        let new_txs = self
            .download_txs(&history_txs_id, &scripts, cache, &descriptor)
            .await?;

        let history_txs_heights_plus_tip: HashSet<Height> = txid_height
            .values()
            .filter_map(|e| *e)
            .chain(std::iter::once(tip.height))
            .collect();
        let timestamps = self
            .download_headers(
                &history_txs_heights_plus_tip,
                &height_blockhash,
                &height_timestamp,
                cache,
            )
            .await?;

        let cache_last_unused_external = cache.last_unused_external.load(atomic::Ordering::Relaxed);
        let cache_last_unused_internal = cache.last_unused_internal.load(atomic::Ordering::Relaxed);

        let last_unused_changed = cache_last_unused_external != last_unused.external
            || cache_last_unused_internal != last_unused.internal;

        let txid_height_new: Vec<_> = txid_height
            .iter()
            .filter(|(k, v)| match cache.tx_height(k) {
                Some(e) => e != *v,
                None => true,
            })
            .map(|(k, v)| (*k, *v))
            .collect();
        let txid_height_delete: Vec<_> = cache
            .heights()
            .keys()
            .filter(|k| !txid_height.contains_key(*k))
            .cloned()
            .collect();
        // A transaction that left the chain and the mempool, or changed its height,
        // is a change even when nothing else moved (the tip included).
        let changed = !new_txs.txs.is_empty()
            || !txid_height_new.is_empty()
            || !txid_height_delete.is_empty()
            || last_unused_changed
            || !scripts.is_empty()
            || !timestamps.is_empty()
            || cache.tip != (tip.height, tip.block_hash());

        if changed {
            log::debug!("something changed: !new_txs.txs.is_empty():{} last_unused_changed:{} !scripts.is_empty():{} !timestamps.is_empty():{}", !new_txs.txs.is_empty(), last_unused_changed, !scripts.is_empty(), !timestamps.is_empty() );

            let wollet_status = wollet.status();

            let scripts_with_blinding_pubkey: Vec<(_, _, _, _)> = scripts
                .iter()
                .map(|(script, (chain, child, blinding_pubkey))| {
                    (*chain, *child, script.clone(), *blinding_pubkey)
                })
                .collect();

            let update = Update {
                version: 4,
                wollet_status,
                new_txs,
                txid_height_new,
                txid_height_delete,
                timestamps,
                scripts_with_blinding_pubkey,
                tip,
                unspent,
                last_unused,
            };
            Ok(Some(update))
        } else {
            Ok(None)
        }
    }

    /// Async version of [`crate::blocking::BlockchainBackend::get_history()`]
    async fn get_history(
        &mut self,
        descriptor: &WolletDescriptor,
        cache: &Cache,
        index: u32,
        last_unused: LastUnused,
    ) -> Result<Data, Error> {
        let mut data = Data::default();

        for descriptor in descriptor.as_single_descriptors()? {
            let mut batch_count = 0;
            let chain: Chain = (&descriptor).try_into().unwrap_or(Chain::External);
            let index = index.max(last_unused[chain]);
            loop {
                let batch = cache.get_script_batch(batch_count, &descriptor, chain)?;

                let s: Vec<_> = batch.value.iter().map(|e| &e.0).collect();
                let result: Vec<Vec<History>> = self.get_scripts_history(&s).await?;
                if !batch.cached {
                    data.scripts.extend(batch.value);
                }
                let max = result
                    .iter()
                    .enumerate()
                    .filter(|(_, v)| !v.is_empty())
                    .map(|(i, _)| i as u32)
                    .max();
                if let Some(max) = max {
                    match chain {
                        Chain::External => {
                            data.last_unused.external = 1 + max + batch_count * BATCH_SIZE
                        }
                        Chain::Internal => {
                            data.last_unused.internal = 1 + max + batch_count * BATCH_SIZE
                        }
                    }
                };

                let flattened: Vec<History> = result.into_iter().flatten().collect();

                if flattened.is_empty() && index <= 1 + batch_count * BATCH_SIZE {
                    break;
                }

                for el in flattened {
                    // el.height = -1 means unconfirmed with unconfirmed parents
                    // el.height =  0 means unconfirmed with confirmed parents
                    // but we threat those tx the same
                    let height = el.height.max(0);
                    let txid = el.txid;
                    if height == 0 {
                        data.txid_height.insert(txid, None);
                    } else {
                        data.txid_height.insert(txid, Some(height as u32));
                        if let Some(block_hash) = el.block_hash {
                            data.height_blockhash.insert(height as u32, block_hash);
                        }
                    }
                }

                batch_count += 1;

                if !descriptor.has_wildcard() {
                    // No wildcard, 1 loop is enough
                    return Ok(data);
                }
            }
        }
        Ok(data)
    }

    /// Returns the waterfall server recipient key using a cached value or by asking the server its key
    pub(crate) async fn waterfalls_server_recipient(&mut self) -> Result<Recipient, Error> {
        match self.waterfalls_server_recipient.as_ref() {
            Some(r) => Ok(r.clone()),
            None => {
                let url = format!("{}/v1/server_recipient", self.base_url);
                let response = self.get_with_retry(&url).await?;
                let status = response.status().as_u16();
                let body = read_text(response).await?;
                if status != 200 {
                    return Err(Error::Generic(body));
                }
                let rec = Recipient::from_str(&body).map_err(|_| Error::CannotParseRecipientKey)?;
                self.waterfalls_server_recipient = Some(rec.clone());
                Ok(rec)
            }
        }
    }

    /// Returns a descriptor, potentially encrypted if encryption is enabled.
    ///
    /// Uses cached encrypted descriptors when available to enable HTTP caching.
    async fn get_or_encrypt_descriptor(&mut self, base_desc: &str) -> Result<String, Error> {
        if self.waterfalls_avoid_encryption {
            return Ok(base_desc.to_string());
        }

        if let Some(encrypted_descriptor) = self.waterfalls_encrypted_descriptors.get(base_desc) {
            return Ok(encrypted_descriptor.clone());
        }

        let recipient = self.waterfalls_server_recipient().await?;
        let encrypted_descriptor = encrypt(base_desc, recipient)?;
        self.waterfalls_encrypted_descriptors
            .insert(base_desc.to_string(), encrypted_descriptor.clone());
        Ok(encrypted_descriptor)
    }

    /// Return the descriptor string to use with Waterfalls descriptor endpoints.
    ///
    /// This is a temporary API exposed to let callers use Waterfalls subscription
    /// endpoints directly. It may be removed once subscription support is
    /// implemented in LWK.
    ///
    /// The returned descriptor has key origin information stripped and is encrypted
    /// for the Waterfalls server recipient unless descriptor encryption has been
    /// explicitly disabled on this client.
    pub async fn waterfalls_descriptor(
        &mut self,
        descriptor: &WolletDescriptor,
    ) -> Result<String, Error> {
        if !self.waterfalls {
            return Err(Error::WaterfallsUnimplemented);
        }
        if descriptor.is_elip151() {
            return Err(Error::UsingWaterfallsWithElip151);
        }

        let base_desc = descriptor.bitcoin_descriptor_without_key_origin()?;
        self.get_or_encrypt_descriptor(&base_desc).await
    }

    /// The descriptor's history, read again whole, after a pause, when the second reading of an
    /// address's paged history does not contain the first
    /// ([`Self::get_address_history_waterfalls`]), up to [`MAX_HISTORY_RESTARTS`] readings in
    /// all, then [`Error::HistoryKeptChanging`]: one address whose history keeps changing fails
    /// the whole scan, and the remedy is to scan again.
    pub(crate) async fn get_history_waterfalls<S: WolletState>(
        &mut self,
        descriptor: &WolletDescriptor,
        cache: &S,
        to_index: u32,
    ) -> Result<Data, Error> {
        for attempt in 0..MAX_HISTORY_RESTARTS {
            if attempt > 0 {
                pause_before_restart(attempt).await;
            }
            if let Some(data) = self
                .get_history_waterfalls_once(descriptor, cache, to_index)
                .await?
            {
                return Ok(data);
            }
        }
        Err(history_moved("the descriptor's addresses"))
    }

    async fn get_history_waterfalls_once<S: WolletState>(
        &mut self,
        descriptor: &WolletDescriptor,
        cache: &S,
        to_index: u32,
    ) -> Result<Option<Data>, Error> {
        let descriptor_url = format!("{}/v2/waterfalls", self.base_url);
        if descriptor.is_elip151() {
            return Err(Error::UsingWaterfallsWithElip151);
        }
        let base_desc = descriptor.bitcoin_descriptor_without_key_origin()?;

        let mut page: u16 = 0;
        let mut data = Data::default();
        let mut scripts_by_address = HashMap::new();
        let mut first_pages: HashMap<String, Vec<History>> = HashMap::new();
        let mut has_more = HashSet::new();
        let mut retry_count = 0;
        const MAX_RETRIES: usize = 1;

        loop {
            self.requests
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);

            // Log the full URL including query parameters
            log::debug!(
                "Requesting URL: {}?descriptor={}&page={}&to_index={}&utxo_only={}",
                descriptor_url,
                url_encode_descriptor(&base_desc),
                page,
                to_index,
                self.utxo_only
            );

            let desc = self.get_or_encrypt_descriptor(&base_desc).await?;

            let full_url = format!(
                "{}?descriptor={}&page={}&to_index={}&utxo_only={}",
                descriptor_url,
                url_encode_descriptor(&desc),
                page,
                to_index,
                self.utxo_only
            );
            let response = self.get_fresh_with_retry(&full_url).await?;

            let status = response.status();
            let body = read_text(response).await?;

            if status != StatusCode::OK {
                if status == StatusCode::UNPROCESSABLE_ENTITY && retry_count < MAX_RETRIES {
                    // This can be caused by a change in server recipient.
                    // Clear the recipeient and descriptor cache and force a retry
                    self.waterfalls_encrypted_descriptors.clear();
                    self.waterfalls_server_recipient = None;
                    retry_count += 1;
                    continue;
                }
                return Err(Error::Generic(body));
            }

            let waterfalls_result: WaterfallsResult = serde_json::from_str(&body)?;
            // The child indexes below are counted from the page number, so a
            // server that answers another page than the one asked for is not
            // read at all.
            if waterfalls_result.page != page {
                return Err(Error::Generic(format!(
                    "the waterfalls server answered page {} when page {page} was asked for",
                    waterfalls_result.page
                )));
            }
            // An address this answer says has more is read whole later, and merged from that
            // reading alone: its first page here is not merged.
            let follows: HashSet<String> = waterfalls_result
                .has_more
                .clone()
                .unwrap_or_default()
                .into_iter()
                .collect();
            if let Some(addresses) = &waterfalls_result.has_more {
                has_more.extend(addresses.iter().cloned());
            }

            if self.utxo_only {
                let unspent = waterfalls_result
                    .txs_seen
                    .values()
                    .flatten()
                    .flatten()
                    .map(waterfalls_outpoint)
                    .collect::<Result<Vec<_>, _>>()?;
                data.unspent.extend(unspent);
            }

            for (desc, chain_history) in waterfalls_result.txs_seen.iter() {
                let desc: elements_miniscript::Descriptor<DescriptorPublicKey> = desc.parse()?;

                // NOTE: in case of descriptors without path ending, the Chain will be wrong, and the
                // `Data::scripts` will be wrong too, this doesn't seem to impact the correctness of the scan.
                let chain: Chain = (&desc).try_into().unwrap_or(Chain::External);

                let max = chain_history
                    .iter()
                    .enumerate()
                    .filter(|(_, v)| !v.is_empty())
                    .map(|(i, _)| i as u32)
                    .max();
                if let Some(max) = max {
                    data.last_unused[chain] = max + 1;
                }
                for (i, script_history) in chain_history.iter().enumerate() {
                    let child = ChildNumber::from(
                        waterfalls_result.page as u32 * WATERFALLS_MAX_ADDRESSES as u32 + i as u32,
                    );
                    let (script, blinding_pubkey, cached) = cache.get_or_derive(chain, child)?;
                    if !cached {
                        data.scripts
                            .insert(script.clone(), (chain, child, blinding_pubkey));
                    }
                    let mut read_whole_later = false;
                    if let Some(address) =
                        Address::from_script(&script, None, self.network.address_params())
                    {
                        read_whole_later = follows.contains(&address.to_string());
                        first_pages.insert(address.to_string(), script_history.clone());
                        scripts_by_address.insert(
                            address.to_string(),
                            (script.clone(), chain, child, blinding_pubkey),
                        );
                    }

                    if !read_whole_later {
                        for tx_seen in script_history {
                            merge_waterfalls_history(&mut data, tx_seen);
                        }
                    }
                }
            }
            data.tip = waterfalls_result.tip;
            page = page
                .checked_add(1)
                .ok_or_else(|| history_too_long("the wallet's descriptor"))?;

            let total = waterfalls_result
                .txs_seen
                .values()
                .map(|chain_history| chain_history.len())
                .max()
                .unwrap_or(0);

            if total < WATERFALLS_MAX_ADDRESSES {
                break;
            }
        }

        if self.utxo_only && !has_more.is_empty() {
            // This is non-hittable because waterfalls return an error in this case, however we keep this
            // as defensive measure
            return Err(Error::Generic(
                "Waterfalls does not support paginated reused-address history in utxo_only mode"
                    .to_string(),
            ));
        }

        for address in has_more {
            let Some((script, chain, child, blinding_pubkey)) =
                scripts_by_address.get(&address).cloned()
            else {
                // Test are not covering here because LWK doesn't support descriptor generating script not rendering to addresses
                return Err(Error::Generic(format!(
                    "Waterfalls returned has_more for unsupported script: {address}"
                )));
            };
            data.scripts.insert(script, (chain, child, blinding_pubkey));
            let first = first_pages.remove(&address).unwrap_or_default();
            let Some(history) = self.agreed_pages_from(&address, first).await? else {
                return Ok(None);
            };
            for tx_seen in history.iter() {
                if self.utxo_only {
                    data.unspent.push(waterfalls_outpoint(tx_seen)?);
                }
                merge_waterfalls_history(&mut data, tx_seen);
            }
        }

        Ok(Some(data))
    }

    /// Query the last used derivation index for a descriptor from the waterfalls server.
    ///
    /// This method queries the waterfalls `/v1/last_used_index` endpoint to get the last used
    /// derivation index for both external and internal chains of the given descriptor.
    ///
    /// # Errors
    ///
    /// Returns `Error::WaterfallsUnimplemented` if this client was not configured with waterfalls support.
    /// Returns `Error::UsingWaterfallsWithElip151` if the descriptor uses ELIP151 blinding.
    pub async fn last_used_index(
        &mut self,
        descriptor: &WolletDescriptor,
    ) -> Result<LastUsedIndexResponse, Error> {
        let desc = self.waterfalls_descriptor(descriptor).await?;

        let url = format!(
            "{}/v1/last_used_index?descriptor={}",
            self.base_url,
            url_encode_descriptor(&desc)
        );

        let response = self.get_with_retry(&url).await?;
        let status = response.status();
        let body = read_text(response).await?;

        if status != StatusCode::OK {
            return Err(Error::Generic(body));
        }

        let result: LastUsedIndexResponse = serde_json::from_str(&body)?;
        Ok(result)
    }

    /// Avoid encrypting the descriptor when calling the waterfalls endpoint.
    pub fn avoid_encryption(&mut self) {
        self.waterfalls_avoid_encryption = true;
    }

    /// Set the waterfalls server recipient key. This is used to encrypt the descriptor when calling the waterfalls endpoint.
    pub fn set_waterfalls_server_recipient(&mut self, recipient: Recipient) {
        self.waterfalls_server_recipient = Some(recipient);
    }

    async fn download_txs(
        &self,
        history_txs_id: &HashSet<Txid>,
        scripts: &HashMap<Script, (Chain, ChildNumber, Option<BlindingPublicKey>)>,
        cache: &Cache,
        descriptor: &WolletDescriptor,
    ) -> Result<DownloadTxResult, Error> {
        let mut txs = vec![];
        let mut unblinds = vec![];

        let txs_in_db = cache.all_txids();
        let txs_to_download: Vec<Txid> = history_txs_id.difference(txs_in_db).cloned().collect();

        let mut stream = iter(txs_to_download.iter().cloned())
            .map(|txid| async move {
                let tx = self.get_transaction(txid).await?;
                Ok::<(Txid, elements::Transaction), Error>((txid, tx))
            })
            .buffer_unordered(self.concurrency);

        while let Some(result) = stream.next().await {
            match result {
                Ok((txid, tx)) => {
                    for (i, output) in tx.output.iter().enumerate() {
                        // could be the searched script it's not yet in the cache, because created in the current run, thus it's searched also in the `scripts`
                        if cache.paths.contains_key(&output.script_pubkey)
                            || scripts.contains_key(&output.script_pubkey)
                        {
                            let vout = i as u32;
                            let outpoint = OutPoint { txid, vout };

                            match try_unblind(output, descriptor) {
                                    Ok(unblinded) => unblinds.push((outpoint, unblinded)),
                                    Err(_) => log::info!("{outpoint} cannot unblind, ignoring (could be sender messed up with the blinding process)"),
                                }
                        }
                    }

                    txs.push((txid, tx));
                }
                Err(e) => return Err(e),
            }
        }

        Ok(DownloadTxResult { txs, unblinds })
    }

    async fn download_headers(
        &self,
        history_txs_heights_plus_tip: &HashSet<Height>,
        height_blockhash: &HashMap<Height, BlockHash>,
        height_timestamp: &HashMap<Height, Timestamp>,
        cache: &Cache,
    ) -> Result<Vec<(Height, Timestamp)>, Error> {
        let mut result = vec![];
        let heights_in_db: HashSet<Height> = cache.timestamps.keys().cloned().collect();
        let heights_in_response: HashSet<Height> = height_timestamp.keys().cloned().collect();
        let heights_in_both: HashSet<Height> =
            heights_in_db.union(&heights_in_response).cloned().collect();

        let heights_to_download: Vec<Height> = history_txs_heights_plus_tip
            .difference(&heights_in_both)
            .cloned()
            .collect();
        if !heights_to_download.is_empty() {
            for h in self
                .get_headers(&heights_to_download, height_blockhash)
                .await?
            {
                result.push((h.height, h.time))
            }

            log::debug!("{} headers_downloaded", heights_to_download.len());
        }

        let heights_to_insert = height_timestamp
            .iter()
            .filter(|e| !heights_in_db.contains(e.0))
            .map(|(h, t)| (*h, *t));
        result.extend(heights_to_insert);

        Ok(result)
    }

    #[allow(unused)]
    pub(crate) fn capabilities(&self) -> HashSet<Capability> {
        if self.waterfalls {
            vec![Capability::Waterfalls].into_iter().collect()
        } else {
            HashSet::new()
        }
    }

    /// Return the number of network requests made by this client.
    pub fn requests(&self) -> usize {
        self.requests.load(std::sync::atomic::Ordering::Relaxed)
    }

    const MAX_HTTP_RETRIES: u32 = 6;

    /// The time bound on one request, when one applies: natively the builder's `timeout` (none
    /// when unset); in wasm the builder's `timeout`, or [`DEFAULT_WASM_REQUEST_TIMEOUT_SECS`].
    fn request_timeout(&self) -> Option<std::time::Duration> {
        #[cfg(target_arch = "wasm32")]
        {
            let secs = self
                .timeout
                .map(u64::from)
                .unwrap_or(DEFAULT_WASM_REQUEST_TIMEOUT_SECS);
            Some(std::time::Duration::from_secs(secs))
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            self.timeout
                .map(|secs| std::time::Duration::from_secs(u64::from(secs)))
        }
    }

    /// A request bounded in time. Natively the client's own timeout (the builder's, when it sets
    /// one) applies and this changes nothing. In wasm the client has no timeout of its own, and a
    /// fetch has none either: a server that never finishes its answer would hold the request for
    /// ever. So each request is given [`Self::request_timeout`], and [`read_body`] enforces the
    /// remaining deadline while streaming chunks as well, so a body that keeps arriving under node
    /// stops at the bound too ([`Error::RequestTimedOut`]).
    fn bounded(&self, builder: reqwest::RequestBuilder) -> reqwest::RequestBuilder {
        #[cfg(target_arch = "wasm32")]
        if let Some(timeout) = self.request_timeout() {
            return builder.timeout(timeout);
        }
        builder
    }

    async fn get_with_retry(&self, url: &str) -> Result<BoundedResponse, Error> {
        self.get_with_retry_as(url, false).await
    }

    /// [`Self::get_with_retry`] for a request that should not be answered from a cache: a page of
    /// a history read page by page (the descriptor request that gives a paged history's first
    /// page included), and the status of the transaction it paged by. Natively the request
    /// carries `Cache-Control: no-cache`: a request directive that asks a cache between the
    /// client and the server to revalidate before answering, and that a cache may ignore. In the
    /// browser what counts is the fetch cache mode `no-store`, which is not a request header (so
    /// it asks for no CORS preflight): the browser neither answers from its own cache nor stores
    /// the answer, and by the Fetch standard sends `Cache-Control: no-cache` and
    /// `Pragma: no-cache` itself.
    async fn get_fresh_with_retry(&self, url: &str) -> Result<BoundedResponse, Error> {
        self.get_with_retry_as(url, true).await
    }

    async fn get_with_retry_as(&self, url: &str, fresh: bool) -> Result<BoundedResponse, Error> {
        let mut num_attempts = 0;
        let mut last_status = StatusCode::default();

        while num_attempts < Self::MAX_HTTP_RETRIES {
            self.requests
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let builder = self.bounded(self.client.get(url));
            let builder = if fresh { no_cache(builder) } else { builder };
            let builder = match &self.token_provider {
                TokenProvider::None => builder,
                TokenProvider::Static(token) => {
                    builder.header("Authorization", format!("Bearer {token}"))
                }
                TokenProvider::Blockstream {
                    url,
                    client_id,
                    client_secret,
                } => {
                    let mut cached_token = self.token.lock().await;
                    match cached_token.as_mut() {
                        Some(token) => builder.header("Authorization", format!("Bearer {token}")),
                        None => {
                            log::debug!("fetching authentication token");
                            let token = fetch_oauth_token(
                                &self.client,
                                |b| self.bounded(b),
                                self.request_timeout(),
                                url,
                                client_id,
                                client_secret,
                            )
                            .await?;
                            *cached_token = Some(token.clone());
                            builder.header("Authorization", format!("Bearer {token}"))
                        }
                    }
                }
            };
            let bounded = send_bounded(url, builder, self.request_timeout()).await?;
            let status = bounded.status();

            let level = if status == 200 {
                log::Level::Trace
            } else {
                log::Level::Info
            };
            log::log!(
                level,
                "{} status_code:{} - body bytes:{:?}",
                &url,
                status,
                bounded.content_length(),
            );

            // 429 Too many requests
            // 503 Service Temporarily Unavailable
            if status == 429 || status == 503 {
                let secs = 1 << num_attempts;

                log::debug!("{url} waiting {secs}");

                async_sleep(secs * 1000).await?;
            } else if status == 401 {
                // 401 Unauthorized, the token is expired, so we need to refresh it
                let mut cached_token = self.token.lock().await;
                *cached_token = None;
            } else if status != 422 && !status.is_success() {
                // Surface the server's status and message instead of letting
                // callers misparse an error body (e.g. a JSON `{"error": ...}`)
                // as the expected success payload.
                //
                // 422 Unprocessable Entity is passed through untouched: the
                // Waterfalls history path (`get_history_waterfalls`) treats it
                // as a signal that the server recipient rotated and recovers by
                // clearing its caches and retrying. Erroring here would make
                // that recovery unreachable.
                return Err(error_for_status(url, bounded).await);
            } else {
                return Ok(bounded);
            }

            num_attempts += 1;
            last_status = status;
        }

        log::warn!("{url} tried {num_attempts} times, failing");
        Err(Error::Generic(format!(
            "Too many retries, last status: {last_status}",
        )))
    }

    async fn post_with_retry(&self, url: &str, body: &str) -> Result<BoundedResponse, Error> {
        let mut num_attempts = 0;
        let mut last_status = StatusCode::default();

        while num_attempts < Self::MAX_HTTP_RETRIES {
            self.requests
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let builder = self.bounded(self.client.post(url).body(body.to_owned()));
            let builder = match &self.token_provider {
                TokenProvider::None => builder,
                TokenProvider::Static(token) => {
                    builder.header("Authorization", format!("Bearer {token}"))
                }
                TokenProvider::Blockstream {
                    url,
                    client_id,
                    client_secret,
                } => {
                    let mut cached_token = self.token.lock().await;
                    match cached_token.as_mut() {
                        Some(token) => builder.header("Authorization", format!("Bearer {token}")),
                        None => {
                            log::debug!("fetching authentication token");
                            let token = fetch_oauth_token(
                                &self.client,
                                |b| self.bounded(b),
                                self.request_timeout(),
                                url,
                                client_id,
                                client_secret,
                            )
                            .await?;
                            *cached_token = Some(token.clone());
                            builder.header("Authorization", format!("Bearer {token}"))
                        }
                    }
                }
            };
            let bounded = send_bounded(url, builder, self.request_timeout()).await?;
            let status = bounded.status();

            let level = if status == 200 {
                log::Level::Trace
            } else {
                log::Level::Info
            };
            log::log!(
                level,
                "{} status_code:{} - body bytes:{:?}",
                &url,
                status,
                bounded.content_length(),
            );

            // 429 Too many requests
            // 503 Service Temporarily Unavailable
            if status == 429 || status == 503 {
                let secs = 1 << num_attempts;

                log::debug!("{url} waiting {secs}");

                async_sleep(secs * 1000).await?;
            } else if status == 401 {
                // 401 Unauthorized, the token is expired, so we need to refresh it
                let mut cached_token = self.token.lock().await;
                *cached_token = None;
            } else if !status.is_success() {
                // Surface the server's status and message instead of letting
                // callers misparse an error body (e.g. a JSON `{"error": ...}`)
                // as the expected success payload.
                return Err(error_for_status(url, bounded).await);
            } else {
                return Ok(bounded);
            }

            num_attempts += 1;
            last_status = status;
        }

        log::warn!("{url} tried {num_attempts} times, failing");
        Err(Error::Generic(format!(
            "Too many retries, last status: {last_status}",
        )))
    }

    /// Returns true if the wallet has any tx using the first gap_limit addresses (default 20)
    pub async fn has_txs(
        &self,
        descriptor: &WolletDescriptor,
        gap_limit: Option<u32>,
    ) -> Result<bool, Error> {
        let limit = gap_limit.unwrap_or(20);

        let scripts = descriptor.derive_scripts_to_gap_limit(limit)?;
        if scripts.is_empty() {
            return Ok(false);
        }

        let histories = self
            .get_scripts_history(&scripts.iter().collect::<Vec<_>>())
            .await?;
        let has_any_tx = histories.into_iter().any(|history| !history.is_empty());

        Ok(has_any_tx)
    }
}

impl EsploraClientBuilder {
    /// Consume the builder and build a new [`EsploraClient`]
    pub fn build(self) -> Result<EsploraClient, Error> {
        if !self.waterfalls && self.utxo_only {
            return Err(Error::Generic(
                "UTXO only can be used only with waterfalls".to_string(),
            ));
        }
        if self.timeout == Some(0) {
            return Err(Error::Generic(
                "a timeout of 0 seconds would fail every request: set 1 or more".to_string(),
            ));
        }
        let headers = (&self.headers).try_into().expect("Expected valid headers");
        #[cfg(target_arch = "wasm32")]
        let builder = reqwest::Client::builder().default_headers(headers);
        #[cfg(not(target_arch = "wasm32"))]
        let mut builder = reqwest::Client::builder().default_headers(headers);
        // See https://github.com/seanmonstar/reqwest/issues/1135
        #[cfg(not(target_arch = "wasm32"))]
        if let Some(timeout) = self.timeout {
            builder = builder.timeout(std::time::Duration::from_secs(timeout as u64));
        }
        let client = builder.build().expect("Failed to create client"); // TODO: handle error but note that this is equivalent to the new() which panics
        Ok(EsploraClient {
            client,
            base_url: self.base_url.clone(),
            tip_hash_url: format!("{}/blocks/tip/hash", self.base_url),
            broadcast_url: format!("{}/tx", self.base_url),
            waterfalls: self.waterfalls,
            utxo_only: self.utxo_only,
            waterfalls_server_recipient: None,
            waterfalls_avoid_encryption: false,
            network: self.network,
            concurrency: self.concurrency.unwrap_or(1),
            requests: AtomicUsize::new(0),
            timeout: self.timeout,
            waterfalls_encrypted_descriptors: HashMap::new(),
            token_provider: self.token_provider,
            #[cfg(not(target_arch = "wasm32"))]
            token: tokio::sync::Mutex::new(None),
            #[cfg(target_arch = "wasm32")]
            token: futures::lock::Mutex::new(None),
        })
    }
}

impl From<EsploraTx> for History {
    fn from(value: EsploraTx) -> Self {
        History {
            txid: value.txid,
            height: value.status.block_height.unwrap_or(-1),
            block_hash: value.status.block_hash,
            block_timestamp: None,
            v: 0,
        }
    }
}

/// Confirmed transactions esplora returns per page of an address history.
const ESPLORA_CHAIN_PAGE: usize = 25;

fn history_repeated(what: &str) -> Error {
    Error::Generic(format!(
        "the server says {what} has more history but its next page brings nothing new; scan again"
    ))
}

fn history_too_long(what: &str) -> Error {
    Error::Generic(format!(
        "the history of {what} runs past the pages a server may answer in; it was not read"
    ))
}

#[derive(Deserialize)]
struct EsploraTx {
    txid: elements::Txid,
    status: Status,
}

// TODO some of this fields may be Option in unconfirmed

#[derive(Deserialize)]
struct Status {
    block_height: Option<i32>,
    block_hash: Option<BlockHash>,
}

/// The result of a "waterfalls" descriptor endpoint call
#[derive(Deserialize)]
struct WaterfallsResult {
    pub txs_seen: HashMap<String, Vec<Vec<History>>>,
    pub page: u16,
    pub tip: Option<BlockHash>,
    pub has_more: Option<Vec<String>>,
}

/// Response from the last_used_index endpoint
///
/// Returns the highest derivation index that has been used (has transaction history)
/// for both external and internal chains. This is useful for quickly determining
/// the next unused address without downloading full transaction history.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct LastUsedIndexResponse {
    /// Last used index on the external (receive) chain, or None if no addresses have been used.
    pub external: Option<u32>,
    /// Last used index on the internal (change) chain, or None if no addresses have been used.
    pub internal: Option<u32>,
    /// Current blockchain tip hash for reference.
    pub tip: Option<BlockHash>,
}

/// How many double readings a history read page by page makes before it fails because the
/// history kept moving: the first and up to four restarts.
const MAX_HISTORY_RESTARTS: usize = 5;

/// The pause before the first restart of a history read page by page; each later one doubles it
/// (250, 500, 1,000 and 2,000 ms before restarts one to four).
#[cfg(not(test))]
const HISTORY_RESTART_PAUSE_MS: u64 = 250;
/// In tests, which restart thousands of reads, the pauses are 1, 2, 4 and 8 ms.
#[cfg(test)]
const HISTORY_RESTART_PAUSE_MS: u64 = 1;

/// The most pages one reading of an esplora history may take: 100,000 pages of 25, 2,500,000
/// confirmed transactions. No address a wallet tracks comes near it, and it bounds what a server
/// that keeps answering full pages can make the client ask for and hold.
const MAX_ESPLORA_PAGES: usize = 100_000;

/// Waits before restart `attempt` (from 1) of a history read page by page: 250, 500, 1,000 and
/// 2,000 ms. Natively on the runtime's timer; in the wasm build on the JavaScript global scope's
/// `setTimeout`, which a page, a web worker, an extension's service worker and node all have.
async fn pause_before_restart(attempt: usize) {
    let ms = HISTORY_RESTART_PAUSE_MS << (attempt.saturating_sub(1).min(16));
    let _ = async_sleep(ms).await;
}

fn history_moved(what: &str) -> Error {
    Error::HistoryKeptChanging {
        what: what.to_string(),
    }
}

#[cfg(target_arch = "wasm32")]
fn no_cache(builder: reqwest::RequestBuilder) -> reqwest::RequestBuilder {
    builder.fetch_cache_no_store()
}

#[cfg(not(target_arch = "wasm32"))]
fn no_cache(builder: reqwest::RequestBuilder) -> reqwest::RequestBuilder {
    builder.header(reqwest::header::CACHE_CONTROL, "no-cache")
}

/// One complete reading of a history served in pages: from `first` (page 0, already read, with
/// more to follow) or from page 0, to the page after which the server says nothing follows.
async fn read_pages<F, Fut>(
    fetch: &F,
    first: Option<Vec<History>>,
    what: &str,
) -> Result<Vec<Vec<History>>, Error>
where
    F: Fn(u16) -> Fut,
    Fut: std::future::Future<Output = Result<(Vec<History>, bool), Error>>,
{
    let (entries, mut more) = match first {
        Some(entries) => (entries, true),
        None => fetch(0).await?,
    };
    let mut seen: HashSet<(Txid, i32)> = entries.iter().map(|h| (h.txid, h.height)).collect();
    let mut pages = vec![entries];
    let mut page: u16 = 0;
    while more {
        page = page.checked_add(1).ok_or_else(|| history_too_long(what))?;
        let (entries, has_more) = fetch(page).await?;
        // A page that brings nothing new while more is said to follow is an error, not the end
        // of a shorter history.
        let new = entries
            .iter()
            .filter(|h| seen.insert((h.txid, h.height)))
            .count();
        if has_more && new == 0 {
            return Err(history_repeated(what));
        }
        pages.push(entries);
        more = has_more;
    }
    Ok(pages)
}

/// A history served in pages, accepted only when a second complete reading contains the first
/// ([`second_contains_first`]): the second reading, or `None`. A history of one page is read
/// once.
async fn agreed_pages<F, Fut>(
    fetch: &F,
    first: Option<Vec<History>>,
    what: &str,
) -> Result<Option<Vec<History>>, Error>
where
    F: Fn(u16) -> Fut,
    Fut: std::future::Future<Output = Result<(Vec<History>, bool), Error>>,
{
    let one = read_pages(fetch, first, what).await?;
    if one.len() == 1 {
        return Ok(Some(one.concat()));
    }
    let two = read_pages(fetch, None, what).await?;
    Ok(second_contains_first(&one, &two).then(|| two.concat()))
}

/// [`agreed_pages`], read again from the start while the second reading does not contain the
/// first, after a pause (`pause`, given the restart's number from 1), up to
/// [`MAX_HISTORY_RESTARTS`] readings in all, then [`Error::HistoryKeptChanging`].
async fn agreed_paged_history<F, Fut, P, PFut>(
    fetch: &F,
    pause: &P,
    what: &str,
) -> Result<Vec<History>, Error>
where
    F: Fn(u16) -> Fut,
    Fut: std::future::Future<Output = Result<(Vec<History>, bool), Error>>,
    P: Fn(usize) -> PFut,
    PFut: std::future::Future<Output = ()>,
{
    for attempt in 0..MAX_HISTORY_RESTARTS {
        if attempt > 0 {
            pause(attempt).await;
        }
        if let Some(history) = agreed_pages(fetch, None, what).await? {
            return Ok(history);
        }
    }
    Err(history_moved(what))
}

/// Whether the second reading of a paged history contains the first, entry for entry and page
/// for page, adding only unconfirmed entries the first did not have: the same number of pages;
/// on each page the same confirmed entries in the same order, and every unconfirmed entry of the
/// first, unchanged; and every other entry of the second unconfirmed and absent from the whole
/// first reading. An entry of the first missing from the second (confirmed or not), or with
/// another height or on another page, fails it; new arrivals in the mempool do not.
fn second_contains_first(first: &[Vec<History>], second: &[Vec<History>]) -> bool {
    let key = |h: &History| (h.txid, h.height, h.block_hash, h.v);
    let confirmed = |page: &Vec<History>| -> Vec<History> {
        page.iter().filter(|h| h.height > 0).cloned().collect()
    };
    let in_first: HashSet<Txid> = first.iter().flatten().map(|h| h.txid).collect();
    first.len() == second.len()
        && first.iter().zip(second).all(|(a, b)| {
            let kept: HashSet<_> = a.iter().map(key).collect();
            same_page(&confirmed(a), &confirmed(b))
                && a.iter()
                    .filter(|h| h.height <= 0)
                    .all(|h| b.iter().any(|g| key(g) == key(h)))
                && b.iter()
                    .filter(|g| !kept.contains(&key(g)))
                    .all(|g| g.height <= 0 && !in_first.contains(&g.txid))
        })
}

/// Whether two readings of one page list the same entries.
fn same_page(a: &[History], b: &[History]) -> bool {
    a.len() == b.len()
        && a.iter().zip(b).all(|(x, y)| {
            (x.txid, x.height, x.block_hash, x.v) == (y.txid, y.height, y.block_hash, y.v)
        })
}

/// Merge one Waterfalls history entry into scan data, preserving confirmation metadata.
fn merge_waterfalls_history(data: &mut Data, tx_seen: &History) {
    let height = if tx_seen.height > 0 {
        Some(tx_seen.height as u32)
    } else {
        None
    };
    if let Some(height) = height.as_ref() {
        if let Some(block_hash) = tx_seen.block_hash.as_ref() {
            data.height_blockhash.insert(*height, *block_hash);
        }
        if let Some(ts) = tx_seen.block_timestamp.as_ref() {
            data.height_timestamp.insert(*height, *ts);
        }
    }

    data.txid_height.insert(tx_seen.txid, height);
}

fn waterfalls_outpoint(tx_seen: &History) -> Result<OutPoint, Error> {
    // Waterfalls serializes output positions as vout + 1; 0 is undefined and negative values
    // refer to inputs, neither of which can identify an unspent output.
    let vout = tx_seen
        .v
        .checked_sub(1)
        .and_then(|vout| u32::try_from(vout).ok())
        .ok_or_else(|| {
            Error::Generic(format!(
                "Waterfalls UTXO entry has invalid output index {} for txid {}",
                tx_seen.v, tx_seen.txid
            ))
        })?;
    Ok(OutPoint::new(tx_seen.txid, vout))
}

/// Encrypt a plaintext using a recipient key
///
/// This can be used to encrypt a descriptor to share with a "waterfalls" server
fn encrypt(plaintext: &str, recipient: Recipient) -> Result<String, Error> {
    let recipients = [recipient];
    let encryptor =
        age::Encryptor::with_recipients(recipients.iter().map(|e| e as &dyn age::Recipient))
            .expect("we provided a recipient");

    let mut encrypted = vec![];
    let mut writer = encryptor
        .wrap_output(&mut encrypted)
        .map_err(|_| Error::CannotEncrypt)?;
    writer.write_all(plaintext.as_ref())?;
    writer.finish()?;
    let result = base64::prelude::BASE64_STANDARD_NO_PAD.encode(encrypted);
    Ok(result)
}

/// The most bytes the client reads of one answer, natively and in wasm alike: 128 MiB. The
/// largest honest answers are an Esplora address's first answer (up to 50 unconfirmed and 25
/// confirmed transactions, in full) and a Waterfalls descriptor page (with the server's defaults,
/// 2 paths of 1,000 addresses of up to 100 confirmed entries, about 42 MB of JSON at 208 bytes an
/// entry). The largest first answer measured on the testnet is 3.3 MB: 29 transactions, one of
/// 2,755 inputs and 2.2 MB of JSON. The cap is about 40 times that, and 3.2 times a full
/// Waterfalls page. A larger answer is refused ([`Error::ResponseTooLarge`]) before more is read.
/// Each request in flight holds up to the cap: one at a time, or `concurrency` at a time where
/// the client asks for many at once (transactions, headers, Esplora histories).
///
/// Natively the body is read piece by piece with [`Response::chunk`]; in wasm it is read piece by
/// piece with [`Response::bytes_stream`], enforcing both [`MAX_ANSWER_BYTES`] and the request's
/// remaining deadline so a body that keeps arriving under node stops at the time bound too
/// ([`Error::RequestTimedOut`]).
#[cfg(not(test))]
const MAX_ANSWER_BYTES: usize = 128 * 1024 * 1024;
/// In tests, which send endless answers, the cap is 1 MiB.
#[cfg(test)]
const MAX_ANSWER_BYTES: usize = 1024 * 1024;

/// Cap on upfront buffer preallocation from an untrusted `Content-Length` header, so a server
/// declaring `MAX_ANSWER_BYTES` on a tiny or trickling answer cannot force a 128 MiB allocation
/// before sending the bytes.
const MAX_INITIAL_ANSWER_CAPACITY: usize = 64 * 1024;

/// Maximum bytes read from an unsuccessful HTTP response to extract its diagnostic status snippet.
const MAX_ERROR_BODY_BYTES: usize = 64 * 1024;

/// The time bound on one request in wasm when the builder sets no timeout, in seconds.
#[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
pub const DEFAULT_WASM_REQUEST_TIMEOUT_SECS: u64 = 60;

/// An HTTP response paired with the request's remaining deadline, when bounded in time.
struct BoundedResponse {
    response: Response,
    deadline: Option<(Deadline, std::time::Duration)>,
}

impl BoundedResponse {
    fn new(response: Response, deadline: Option<(Deadline, std::time::Duration)>) -> Self {
        Self { response, deadline }
    }

    #[cfg(test)]
    fn unbounded(response: Response) -> Self {
        Self {
            response,
            deadline: None,
        }
    }

    fn status(&self) -> StatusCode {
        self.response.status()
    }

    fn content_length(&self) -> Option<u64> {
        self.response.content_length()
    }

    fn url(&self) -> &reqwest::Url {
        self.response.url()
    }
}

/// Monotonic deadline for a single HTTP request attempt (waiting for headers plus reading the
/// response body).
#[derive(Clone, Copy, Debug)]
struct Deadline {
    #[cfg(not(target_arch = "wasm32"))]
    at: tokio::time::Instant,
    #[cfg(target_arch = "wasm32")]
    at_ms: u64,
}

impl Deadline {
    fn after(duration: std::time::Duration) -> Self {
        #[cfg(not(target_arch = "wasm32"))]
        {
            let now = tokio::time::Instant::now();
            let at = now
                .checked_add(duration)
                .unwrap_or_else(|| now + std::time::Duration::from_secs(365 * 24 * 3600));
            Self { at }
        }
        #[cfg(target_arch = "wasm32")]
        {
            let millis = u64::try_from(duration.as_millis()).unwrap_or(u64::MAX);
            Self {
                at_ms: monotonic_now_ms().saturating_add(millis),
            }
        }
    }

    fn remaining(self) -> Option<std::time::Duration> {
        #[cfg(not(target_arch = "wasm32"))]
        {
            self.at
                .checked_duration_since(tokio::time::Instant::now())
                .filter(|d| !d.is_zero())
        }
        #[cfg(target_arch = "wasm32")]
        {
            let now = monotonic_now_ms();
            (self.at_ms > now).then(|| std::time::Duration::from_millis(self.at_ms - now))
        }
    }
}

#[cfg(target_arch = "wasm32")]
fn monotonic_now_ms() -> u64 {
    let perf_now = js_sys::Reflect::get(
        &js_sys::global(),
        &wasm_bindgen::JsValue::from_str("performance"),
    )
    .ok()
    .filter(|p| p.is_object())
    .and_then(|p| {
        let now_fn = js_sys::Reflect::get(&p, &wasm_bindgen::JsValue::from_str("now")).ok()?;
        let func = wasm_bindgen::JsCast::dyn_ref::<js_sys::Function>(&now_fn)?;
        func.call0(&p).ok()?.as_f64()
    });
    perf_now.unwrap_or_else(js_sys::Date::now).max(0.0) as u64
}

#[cfg(not(target_arch = "wasm32"))]
async fn sleep_until(deadline: Deadline) -> Result<(), Error> {
    tokio::time::sleep_until(deadline.at).await;
    Ok(())
}

/// Sleeps until `deadline` on the JavaScript global scope's `setTimeout`, clearing the timer on
/// drop so a completed request leaves no active timer handle holding node's event loop open.
#[cfg(target_arch = "wasm32")]
async fn sleep_until(deadline: Deadline) -> Result<(), Error> {
    use wasm_bindgen::closure::Closure;
    use wasm_bindgen::JsCast;

    #[wasm_bindgen::prelude::wasm_bindgen]
    extern "C" {
        #[wasm_bindgen(js_name = setTimeout, catch)]
        fn set_timeout(
            handler: &js_sys::Function,
            millis: i32,
        ) -> Result<wasm_bindgen::JsValue, wasm_bindgen::JsValue>;

        #[wasm_bindgen(js_name = clearTimeout, catch)]
        fn clear_timeout(
            handle: &wasm_bindgen::JsValue,
        ) -> Result<wasm_bindgen::JsValue, wasm_bindgen::JsValue>;
    }

    struct TimerGuard {
        id: Option<wasm_bindgen::JsValue>,
        _closure: Closure<dyn FnMut()>,
    }

    impl Drop for TimerGuard {
        fn drop(&mut self) {
            if let Some(id) = self.id.take() {
                let _ = clear_timeout(&id);
            }
        }
    }

    let Some(remaining) = deadline.remaining() else {
        return Ok(());
    };
    let millis = i32::try_from(remaining.as_millis()).unwrap_or(i32::MAX);
    let (tx, rx) = futures::channel::oneshot::channel::<()>();
    let closure = Closure::once(move || {
        let _ = tx.send(());
    });
    let id = set_timeout(closure.as_ref().unchecked_ref(), millis)
        .map_err(|err| Error::AsyncSleepFailed(format!("{err:?}")))?;
    let mut guard = TimerGuard {
        id: Some(id),
        _closure: closure,
    };
    let _ = rx.await;
    guard.id = None;
    Ok(())
}

/// Sends `builder`, recording a single per-attempt [`Deadline`] before sending and, in wasm,
/// racing `send()` against [`sleep_until`] as well so stalled response headers do not rely solely
/// on `reqwest`'s internal abort timer.
async fn send_bounded(
    url: &str,
    builder: reqwest::RequestBuilder,
    timeout: Option<std::time::Duration>,
) -> Result<BoundedResponse, Error> {
    let deadline = timeout.map(|t| (Deadline::after(t), t));
    #[cfg(target_arch = "wasm32")]
    let send_res = match deadline {
        Some((dl, t)) => {
            let send_fut = std::pin::pin!(builder.send());
            let timer_fut = std::pin::pin!(sleep_until(dl));
            match futures::future::select(timer_fut, send_fut).await {
                futures::future::Either::Left((Ok(()), _)) => {
                    return Err(Error::RequestTimedOut {
                        url: url.to_string(),
                        timeout: t,
                    });
                }
                futures::future::Either::Left((Err(err), _)) => return Err(err),
                futures::future::Either::Right((res, _)) => res,
            }
        }
        None => builder.send().await,
    };
    #[cfg(not(target_arch = "wasm32"))]
    let send_res = builder.send().await;

    let response = send_res.map_err(|e| map_reqwest_error(url, timeout, e))?;
    Ok(BoundedResponse::new(response, deadline))
}

fn is_reqwest_timeout(err: &reqwest::Error) -> bool {
    if err.is_timeout() {
        return true;
    }
    #[cfg(target_arch = "wasm32")]
    {
        use std::error::Error as _;
        if err
            .source()
            .is_some_and(|s| s.to_string().contains("reqwest::errors::TimedOut"))
        {
            return true;
        }
    }
    false
}

fn map_reqwest_error(
    url: &str,
    timeout: Option<std::time::Duration>,
    err: reqwest::Error,
) -> Error {
    if is_reqwest_timeout(&err) {
        if let Some(timeout) = timeout {
            return Error::RequestTimedOut {
                url: url.to_string(),
                timeout,
            };
        }
    }
    Error::Reqwest(err)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum LimitPolicy {
    /// Refuse the response with [`Error::ResponseTooLarge`] as soon as declared or streamed bytes
    /// exceed `limit`.
    Refuse,
    /// Stop reading and drop the stream once `limit` bytes have been collected, returning that
    /// prefix (used for diagnostic HTTP error snippets).
    Truncate,
}

/// Collects chunks from `stream` into a buffer bounded to `limit` bytes (under `policy`) and,
/// when `deadline` is set, to the remaining time of the request. The buffer grows by doubling,
/// clamped to `declared` (`Content-Length`) while bytes remain within it and never past `limit`;
/// upfront preallocation from `declared` is capped at [`MAX_INITIAL_ANSWER_CAPACITY`]. Dropping
/// `stream` on an error or truncation cancels the underlying HTTP stream immediately.
async fn collect_bounded_chunks<S, B>(
    url: &str,
    declared: Option<u64>,
    limit: usize,
    policy: LimitPolicy,
    deadline: Option<(Deadline, std::time::Duration)>,
    stream: S,
) -> Result<Vec<u8>, Error>
where
    S: futures::Stream<Item = Result<B, reqwest::Error>>,
    B: AsRef<[u8]>,
{
    let too_large = || Error::ResponseTooLarge {
        url: url.to_string(),
        limit,
    };
    let timed_out = |timeout: std::time::Duration| Error::RequestTimedOut {
        url: url.to_string(),
        timeout,
    };
    let declared = declared.map(|n| usize::try_from(n).unwrap_or(usize::MAX));
    if policy == LimitPolicy::Refuse && declared.is_some_and(|n| n > limit) {
        return Err(too_large());
    }
    if let Some((dl, timeout)) = deadline {
        if dl.remaining().is_none() {
            return Err(timed_out(timeout));
        }
    }
    let initial_cap = declared
        .unwrap_or(0)
        .min(limit)
        .min(MAX_INITIAL_ANSWER_CAPACITY);
    let mut body = Vec::with_capacity(initial_cap);
    let mut stream = std::pin::pin!(stream);
    let mut timer = std::pin::pin!(async {
        match deadline {
            Some((dl, timeout)) => match sleep_until(dl).await {
                Ok(()) => Err(timed_out(timeout)),
                Err(err) => Err(err),
            },
            None => futures::future::pending().await,
        }
    });

    loop {
        if let Some((dl, timeout)) = deadline {
            if dl.remaining().is_none() {
                return Err(timed_out(timeout));
            }
        }
        let next_chunk = match futures::future::select(timer.as_mut(), stream.next()).await {
            futures::future::Either::Left((err, _)) => return err,
            futures::future::Either::Right((item, _)) => item,
        };
        let Some(chunk) = next_chunk else {
            break;
        };
        let chunk = chunk.map_err(|e| map_reqwest_error(url, deadline.map(|(_, t)| t), e))?;
        let slice = match policy {
            LimitPolicy::Refuse => chunk.as_ref(),
            LimitPolicy::Truncate => {
                let remaining_space = limit.saturating_sub(body.len());
                let all = chunk.as_ref();
                &all[..all.len().min(remaining_space)]
            }
        };
        let needed = body
            .len()
            .checked_add(slice.len())
            .filter(|&n| n <= limit)
            .ok_or_else(too_large)?;
        if needed > body.capacity() {
            let ceiling = match declared {
                Some(d) if needed <= d && d <= limit => d,
                _ => limit,
            };
            let grown = body.capacity().saturating_mul(2).max(needed).min(ceiling);
            body.reserve_exact(grown - body.len());
        }
        body.extend_from_slice(slice);
        if policy == LimitPolicy::Truncate && body.len() >= limit {
            break;
        }
    }
    Ok(body)
}

#[cfg(not(target_arch = "wasm32"))]
async fn read_body_with_policy(
    bounded: BoundedResponse,
    limit: usize,
    policy: LimitPolicy,
) -> Result<Vec<u8>, Error> {
    let BoundedResponse { response, deadline } = bounded;
    let url = response.url().to_string();
    let declared = response.content_length();
    let chunks = futures::stream::unfold(response, |mut resp| async move {
        resp.chunk().await.transpose().map(|item| (item, resp))
    });
    collect_bounded_chunks(&url, declared, limit, policy, deadline, chunks).await
}

#[cfg(target_arch = "wasm32")]
async fn read_body_with_policy(
    bounded: BoundedResponse,
    limit: usize,
    policy: LimitPolicy,
) -> Result<Vec<u8>, Error> {
    let BoundedResponse { response, deadline } = bounded;
    let url = response.url().to_string();
    let declared = response.content_length();
    collect_bounded_chunks(
        &url,
        declared,
        limit,
        policy,
        deadline,
        response.bytes_stream(),
    )
    .await
}

/// An answer's body, at most [`MAX_ANSWER_BYTES`], read piece by piece (`Response::chunk`
/// natively, `Response::bytes_stream` in wasm) and refused as soon as it goes past the size cap or
/// the request's remaining deadline.
async fn read_body(bounded: BoundedResponse) -> Result<Vec<u8>, Error> {
    read_body_with_policy(bounded, MAX_ANSWER_BYTES, LimitPolicy::Refuse).await
}

/// An answer's body as text ([`read_body`]), taken as it is: a body that is not UTF-8 is
/// refused ([`Error::ResponseNotUtf8`]) rather than altered.
async fn read_text(response: BoundedResponse) -> Result<String, Error> {
    let url = response.url().to_string();
    String::from_utf8(read_body(response).await?).map_err(|_| Error::ResponseNotUtf8 { url })
}

/// Builds an [`Error`] describing an unsuccessful HTTP response, reading at most
/// [`MAX_ERROR_BODY_BYTES`] (64 KiB) for a 500-character diagnostic snippet so failures like
/// `402 Insufficient credits` are surfaced clearly without buffering large error pages. If reading
/// that diagnostic prefix exceeds the request's remaining deadline, [`Error::RequestTimedOut`] is
/// propagated directly rather than swallowed.
async fn error_for_status(url: &str, response: BoundedResponse) -> Error {
    let status = response.status().as_u16();
    let bytes =
        match read_body_with_policy(response, MAX_ERROR_BODY_BYTES, LimitPolicy::Truncate).await {
            Ok(bytes) => bytes,
            Err(err @ Error::RequestTimedOut { .. }) => return err,
            Err(_) => Vec::new(),
        };
    let text = String::from_utf8_lossy(&bytes);
    let snippet: String = text.trim().chars().take(500).collect();
    Error::EsploraHttpError {
        url: url.to_string(),
        status,
        body: (!snippet.is_empty()).then_some(snippet),
    }
}

/// Fetches an OAuth2 access token using client credentials flow. `bound` gives the request the
/// client's time bound ([`EsploraClient::bounded`]), and the answer is read as every other one
/// ([`read_text`]).
async fn fetch_oauth_token(
    client: &reqwest::Client,
    bound: impl FnOnce(reqwest::RequestBuilder) -> reqwest::RequestBuilder,
    timeout: Option<std::time::Duration>,
    url: &str,
    client_id: &str,
    client_secret: &str,
) -> Result<String, Error> {
    let builder = bound(client.post(url))
        .header("Content-Type", "application/x-www-form-urlencoded")
        .form(&[
            ("client_id", client_id),
            ("client_secret", client_secret),
            ("grant_type", "client_credentials"),
            ("scope", "openid"),
        ]);
    let response = send_bounded(url, builder, timeout).await?;

    // Surface OAuth/HTTP errors from the token endpoint (e.g. a 401 with
    // `{"error":"invalid_client"}` for bad credentials) instead of falling
    // through to a generic "missing access_token" message below.
    if !response.status().is_success() {
        return Err(error_for_status(url, response).await);
    }

    let token_response: serde_json::Value = serde_json::from_str(&read_text(response).await?)?;

    let token = token_response["access_token"]
        .as_str()
        .ok_or_else(|| Error::Generic("Missing access_token in response".to_string()))?
        .to_string();

    Ok(token)
}

#[cfg(test)]
mod tests {
    use std::{collections::HashMap, str::FromStr, time::Duration};

    use crate::{
        asyncr::{esplora::fetch_oauth_token, EsploraClientBuilder},
        clients::{asyncr::async_sleep, Data, History, TokenProvider},
        Network, WolletBuilder, WolletDescriptor,
    };

    use super::{merge_waterfalls_history, waterfalls_outpoint, EsploraClient};
    use base64::Engine;
    use elements::{encode::Decodable, BlockHash};
    use std::io::Read;
    use tokio::time::sleep;

    async fn get_block(base_url: &str, hash: BlockHash) -> elements::Block {
        let url = format!("{base_url}/block/{hash}/raw");
        let client = EsploraClient::new(Network::Liquid, base_url);
        let response = client.get_with_retry(&url).await.unwrap();
        elements::Block::consensus_decode(&super::read_body(response).await.unwrap()[..]).unwrap()
    }

    #[ignore = "Should be integration test, but it is testing private function"]
    #[tokio::test]
    async fn esplora_wasm_local() {
        let env = lwk_test_util::TestEnvBuilder::from_env()
            .with_esplora()
            .build();

        test_esplora_url(&env.esplora_url()).await;
    }

    #[tokio::test]
    async fn sleep_test() {
        // TODO this doesn't last a second when run, is it right?
        async_sleep(1).await.unwrap();
    }

    #[tokio::test]
    async fn waterfalls_descriptor_is_encrypted_and_cached() {
        let desc_str = "ct(slip77(ab5824f4477b4ebb00a132adfd8eb0b7935cf24f6ac151add5d1913db374ce92),elwpkh([759db348/84'/1'/0']tpubDCRMaF33e44pcJj534LXVhFbHibPbJ5vuLhSSPFAw57kYURv4tzXFL6LSnd78bkjqdmE3USedkbpXJUPA1tdzKfuYSL7PianceqAhwL2UkA/<0;1>/*))#cch6wrnp";
        let desc: WolletDescriptor = desc_str.parse().unwrap();
        let expected = desc.bitcoin_descriptor_without_key_origin().unwrap();
        let identity = age::x25519::Identity::generate();

        let mut client = EsploraClientBuilder::new("http://example.com", Network::Liquid)
            .waterfalls(true)
            .build()
            .unwrap();
        client.set_waterfalls_server_recipient(identity.to_public());

        let encrypted = client.waterfalls_descriptor(&desc).await.unwrap();
        assert_ne!(encrypted, expected);
        assert_eq!(
            encrypted,
            client.waterfalls_descriptor(&desc).await.unwrap()
        );

        let encrypted = base64::prelude::BASE64_STANDARD_NO_PAD
            .decode(encrypted)
            .unwrap();
        let mut reader = age::Decryptor::new(&encrypted[..])
            .unwrap()
            .decrypt(std::iter::once(&identity as &dyn age::Identity))
            .unwrap();
        let mut decrypted = String::new();
        reader.read_to_string(&mut decrypted).unwrap();
        assert_eq!(decrypted, expected);
    }

    #[test]
    fn test_merge_waterfalls_history() {
        let txid = elements::Txid::from_str(
            "6ac214c3833ee06f7a30636dac66f0e5c025ece2693cc3f85a8c22fb2dcb2fa1",
        )
        .unwrap();
        let block_hash =
            BlockHash::from_str("2f7499435ae332f8a94e330ad1a28914e560eab5acee430bd50e446a66d89e1a")
                .unwrap();
        let mut data = Data::default();

        merge_waterfalls_history(
            &mut data,
            &History {
                txid,
                height: 123,
                block_hash: Some(block_hash),
                block_timestamp: Some(456),
                v: 0,
            },
        );

        assert_eq!(data.txid_height.get(&txid), Some(&Some(123)));
        assert_eq!(data.height_blockhash.get(&123), Some(&block_hash));
        assert_eq!(data.height_timestamp.get(&123), Some(&456));

        merge_waterfalls_history(
            &mut data,
            &History {
                txid,
                height: 0,
                block_hash: None,
                block_timestamp: None,
                v: 0,
            },
        );

        assert_eq!(data.txid_height.get(&txid), Some(&None));
        assert_eq!(data.height_blockhash.get(&123), Some(&block_hash));
        assert_eq!(data.height_timestamp.get(&123), Some(&456));
    }

    #[test]
    fn test_waterfalls_outpoint_uses_one_based_vout() {
        let txid = elements::Txid::from_str(
            "6ac214c3833ee06f7a30636dac66f0e5c025ece2693cc3f85a8c22fb2dcb2fa1",
        )
        .unwrap();
        let history = History {
            txid,
            height: 1,
            block_hash: None,
            block_timestamp: None,
            v: 1,
        };

        assert_eq!(waterfalls_outpoint(&history).unwrap().vout, 0);

        let history = History { v: 0, ..history };
        assert!(waterfalls_outpoint(&history).is_err());

        let history = History { v: -1, ..history };
        assert!(waterfalls_outpoint(&history).is_err());
    }

    #[ignore]
    #[tokio::test]
    async fn esplora_wasm_testnet() {
        test_esplora_url("https://blockstream.info/liquidtestnet/api").await;
        test_esplora_url("https://liquid.network/liquidtestnet/api").await;
        test_esplora_url("https://waterfalls.liquidwebwallet.org/liquidtestnet/api").await;

        test_esplora_url("https://blockstream.info/liquid/api").await;
        test_esplora_url("https://liquid.network/liquid/api").await;
        test_esplora_url("https://waterfalls.liquidwebwallet.org/liquid/api").await;
    }

    async fn test_esplora_url(esplora_url: &str) {
        let (network, txid) = if esplora_url.contains("liquidtestnet") {
            (
                Network::TestnetLiquid,
                "0471d2f856b3fdbc4397af272bee1660b77aaf9a4aeb86fdd96110ce00f2b158",
            )
        } else if esplora_url.contains("liquid") {
            (
                Network::Liquid,
                "efb331fb5051a3b638ddbe719482dcb5232096448bd0a73550408c84bc2269ea",
            )
        } else {
            (
                Network::default_regtest(),
                "0000000000000000000000000000000000000000000000000000000000000000",
            )
        };
        let is_waterfalls = esplora_url.contains("waterfalls");
        let mut client = EsploraClient::new(network, esplora_url);
        let header = client.tip().await.unwrap();
        assert!(header.height > 100);

        let headers = client.get_headers(&[0], &HashMap::new()).await.unwrap();
        let genesis_header = &headers[0];
        assert_eq!(genesis_header.height, 0);

        if !is_waterfalls {
            // waterfalls doesn't have the block endpoint
            let _ = get_block(esplora_url, genesis_header.block_hash()).await;
        }
        let txid = elements::Txid::from_str(txid).unwrap();

        let tx = client.get_transaction(txid).await.unwrap();
        assert_eq!(tx.txid(), txid);

        // Test get_transactions method with the same txid
        let txs_batch = client.get_transactions(&[txid]).await.unwrap();
        assert_eq!(txs_batch.len(), 1);
        assert_eq!(txs_batch[0].txid(), txid);

        let existing_script =
            elements::Script::from_str("001414fe45f2c2a2b7c00d0940d694a3b6af6c9bf165").unwrap();

        let histories = client
            .get_scripts_history(&[&existing_script])
            .await
            .unwrap();
        assert!(!histories.is_empty())
    }

    #[test]
    fn test_esplora_client_builder_error() {
        let client = crate::asyncr::EsploraClientBuilder::new("", Network::Liquid)
            .waterfalls(false)
            .utxo_only(true)
            .build();
        assert!(client.is_err());
    }

    // Tiny local server that replies with the given status for each request.
    async fn serve(status_line: &'static str, body: &'static str) -> String {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let (mut sock, _) = listener.accept().await.unwrap();
                let mut buf = [0u8; 1024];
                let _ = sock.read(&mut buf).await;
                let resp = format!(
                        "HTTP/1.1 {status_line}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });
        format!("http://{addr}")
    }

    /// A server that never stops sending: chunked, a page of JSON whose array never closes.
    /// The client reads at most `MAX_ANSWER_BYTES` of it and fails with an error of its own,
    /// rather than holding everything the server sends.
    #[tokio::test]
    async fn an_answer_that_never_ends_is_refused_at_the_cap() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let sent = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counted = sent.clone();
        tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            let _ = sock.read(&mut buf).await;
            let head = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n";
            if sock.write_all(head.as_bytes()).await.is_err() {
                return;
            }
            let piece = format!("{{\"txid\":\"{}\"}},", "0".repeat(64));
            let chunk = format!("{:x}\r\n{}\r\n", piece.len() * 100, piece.repeat(100));
            let _ = sock.write_all(b"5\r\n[{},{\r\n").await;
            loop {
                if sock.write_all(chunk.as_bytes()).await.is_err() {
                    return;
                }
                counted.fetch_add(piece.len() * 100, std::sync::atomic::Ordering::Relaxed);
            }
        });
        let client = EsploraClient::new(Network::Liquid, &format!("http://{addr}"));
        let key = elements::bitcoin::PublicKey::from_str(
            "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
        )
        .unwrap();
        let address = elements::Address::p2wpkh(&key, None, &elements::AddressParams::LIQUID);
        let err = client
            .get_address_history_esplora(&address)
            .await
            .unwrap_err();
        assert!(
            matches!(err, crate::Error::ResponseTooLarge { limit, .. } if limit == super::MAX_ANSWER_BYTES),
            "{err:?}"
        );
        // The client dropped the connection: the server's writes fail and the count stops.
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        let then = sent.load(std::sync::atomic::Ordering::Relaxed);
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        let now = sent.load(std::sync::atomic::Ordering::Relaxed);
        assert_eq!(
            then, now,
            "the server is still sending: the client did not stop reading"
        );
    }

    /// A server that answers every request once with `head` and then `body` (in pieces of
    /// `piece` bytes), and closes.
    async fn serve_raw(head: String, body: Vec<u8>, piece: usize) -> String {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let (mut sock, _) = listener.accept().await.unwrap();
                let (head, body) = (head.clone(), body.clone());
                tokio::spawn(async move {
                    let mut buf = [0u8; 2048];
                    let _ = sock.read(&mut buf).await;
                    let _ = sock.write_all(head.as_bytes()).await;
                    for part in body.chunks(piece.max(1)) {
                        if sock.write_all(part).await.is_err() {
                            return;
                        }
                        let _ = sock.flush().await;
                    }
                });
            }
        });
        format!("http://{addr}")
    }

    /// An honest answer just under the cap is read whole, and the buffer it is read into never
    /// grows past the cap; one byte more, or a declared length past the cap, is refused.
    #[tokio::test]
    async fn the_answer_buffer_never_grows_past_the_cap() {
        let cap = super::MAX_ANSWER_BYTES;
        let under = vec![b'a'; cap - 10];
        let base = serve_raw(
            "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n".to_string(),
            under.clone(),
            3_000,
        )
        .await;
        let body = super::read_body(super::BoundedResponse::unbounded(
            reqwest::get(&base).await.unwrap(),
        ))
        .await
        .unwrap();
        assert_eq!(body.len(), cap - 10);
        assert!(body.capacity() <= cap, "capacity {}", body.capacity());

        let over = vec![b'a'; cap + 1];
        let base = serve_raw(
            "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n".to_string(),
            over,
            3_000,
        )
        .await;
        let err = super::read_body(super::BoundedResponse::unbounded(
            reqwest::get(&base).await.unwrap(),
        ))
        .await
        .unwrap_err();
        assert!(
            matches!(err, crate::Error::ResponseTooLarge { .. }),
            "{err:?}"
        );

        let base = serve_raw(
            format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                cap + 1
            ),
            vec![],
            1,
        )
        .await;
        let err = super::read_body(super::BoundedResponse::unbounded(
            reqwest::get(&base).await.unwrap(),
        ))
        .await
        .unwrap_err();
        assert!(
            matches!(err, crate::Error::ResponseTooLarge { .. }),
            "{err:?}"
        );
    }

    /// An answer that is not UTF-8 is refused with an error of its own, not altered.
    #[tokio::test]
    async fn an_answer_that_is_not_utf8_is_refused() {
        let base = serve_raw(
            "HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\n".to_string(),
            vec![b'a', 0xff, 0xfe, b'b'],
            4,
        )
        .await;
        let err = super::read_text(super::BoundedResponse::unbounded(
            reqwest::get(&base).await.unwrap(),
        ))
        .await
        .unwrap_err();
        assert!(
            matches!(err, crate::Error::ResponseNotUtf8 { .. }),
            "{err:?}"
        );
    }

    /// The token request's answer is read as every other one.
    #[tokio::test]
    async fn the_token_answer_is_read_through_the_capped_reader() {
        let base = serve("200 OK", r#"{"access_token":"tok"}"#).await;
        let token = fetch_oauth_token(&reqwest::Client::new(), |b| b, None, &base, "id", "secret")
            .await
            .unwrap();
        assert_eq!(token, "tok");
    }

    async fn read_via_bytes_stream(
        resp: reqwest::Response,
        limit: usize,
        deadline: Option<(super::Deadline, Duration)>,
    ) -> Result<Vec<u8>, crate::Error> {
        let url = resp.url().to_string();
        let declared = resp.content_length();
        super::collect_bounded_chunks(
            &url,
            declared,
            limit,
            super::LimitPolicy::Refuse,
            deadline,
            resp.bytes_stream(),
        )
        .await
    }

    /// Normal answers under the cap succeed with `Content-Length`, with `Transfer-Encoding:
    /// chunked`, without `Content-Length`, and right at `MAX_ANSWER_BYTES` across Esplora,
    /// Waterfalls, and `bytes_stream()`.
    #[tokio::test]
    async fn honest_answers_with_content_length_and_chunked_succeed() {
        let script =
            elements::Script::from_str("001414fe45f2c2a2b7c00d0940d694a3b6af6c9bf165").unwrap();
        let address =
            elements::Address::from_script(&script, None, Network::Liquid.address_params())
                .unwrap();

        // 1. With Content-Length on Esplora history.
        let body_json = esplora_txs(0..3);
        let base = serve_raw(
            format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body_json.len()
            ),
            body_json.clone().into_bytes(),
            64,
        )
        .await;
        let history = EsploraClient::new(Network::Liquid, &base)
            .get_address_history_esplora(&address)
            .await
            .unwrap();
        assert_eq!(history.len(), 3);

        // 2. Chunked transfer encoding (no Content-Length) split across multiple HTTP chunks on
        //    both Esplora and Waterfalls history endpoints.
        let encode_chunked = |payload: &[u8], chunk_size: usize| -> Vec<u8> {
            let mut out = Vec::new();
            for part in payload.chunks(chunk_size) {
                out.extend_from_slice(format!("{:x}\r\n", part.len()).as_bytes());
                out.extend_from_slice(part);
                out.extend_from_slice(b"\r\n");
            }
            out.extend_from_slice(b"0\r\n\r\n");
            out
        };

        let chunked_esplora = encode_chunked(body_json.as_bytes(), 37);
        let base = serve_raw(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n".to_string(),
            chunked_esplora,
            29,
        )
        .await;
        let history = EsploraClient::new(Network::Liquid, &base)
            .get_address_history_esplora(&address)
            .await
            .unwrap();
        assert_eq!(history.len(), 3);

        let wf_json = format!(
            r#"{{"txs_seen":{{"addresses":[[{{"txid":"{:064x}","height":10,"block_hash":null,"block_timestamp":null,"v":0}},{{"txid":"{:064x}","height":11,"block_hash":null,"block_timestamp":null,"v":0}}]]}},"page":0,"tip":null,"has_more":null}}"#,
            1, 2
        );
        let chunked_wf = encode_chunked(wf_json.as_bytes(), 41);
        let base = serve_raw(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n".to_string(),
            chunked_wf,
            31,
        )
        .await;
        let wf_client = EsploraClientBuilder::new(&base, Network::Liquid)
            .waterfalls(true)
            .build()
            .unwrap();
        let wf_history = wf_client
            .get_address_history_waterfalls(&address.to_string())
            .await
            .unwrap();
        assert_eq!(wf_history.len(), 2);

        // 3. Exact cap boundary (`len == MAX_ANSWER_BYTES`) succeeds via `bytes_stream()` (the
        //    wasm streaming path) without growing the buffer past the cap.
        let cap = super::MAX_ANSWER_BYTES;
        let exact = vec![b'x'; cap];
        let base = serve_raw(
            "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n".to_string(),
            exact,
            8_192,
        )
        .await;
        let resp = reqwest::get(&base).await.unwrap();
        let got = read_via_bytes_stream(resp, cap, None).await.unwrap();
        assert_eq!(got.len(), cap);
        assert_eq!(got.capacity(), cap);

        // 4. When `Content-Length` is declared (`<= cap`), doubling growth clamps to the declared
        //    length (400_000 bytes stops at 400_000, not 512 KiB).
        let declared_len = 400_000usize;
        let base = serve_raw(
            format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {declared_len}\r\nConnection: close\r\n\r\n"
            ),
            vec![b'y'; declared_len],
            16_384,
        )
        .await;
        let resp = reqwest::get(&base).await.unwrap();
        let got = read_via_bytes_stream(resp, cap, None).await.unwrap();
        assert_eq!(got.len(), declared_len);
        assert_eq!(got.capacity(), declared_len);

        // Sanity-check the static X25519 recipient vector used by the Node wasm test.
        assert!(
            "age1pyqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq8r66x"
                .parse::<age::x25519::Recipient>()
                .is_ok()
        );
    }

    /// Oversized answers are refused early with `Error::ResponseTooLarge` whether `Content-Length`
    /// lies high, lies low on a larger decoded stream, or is absent on chunked Esplora/Waterfalls
    /// responses and `bytes_stream()`.
    #[tokio::test]
    async fn oversized_answers_with_lied_or_missing_content_length_abort_early() {
        use std::sync::{
            atomic::{AtomicUsize, Ordering},
            Arc,
        };
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let cap = super::MAX_ANSWER_BYTES;

        // 1. A server declaring `Content-Length: MAX_ANSWER_BYTES` (at the cap) on a tiny 2-byte
        //    body cannot force a `MAX_ANSWER_BYTES` upfront allocation.
        let declared_at_cap: Vec<Result<&[u8], reqwest::Error>> = vec![Ok(&b"[]"[..])];
        let got = super::collect_bounded_chunks(
            "http://127.0.0.1/txs",
            Some(cap as u64),
            cap,
            super::LimitPolicy::Refuse,
            None,
            futures::stream::iter(declared_at_cap),
        )
        .await
        .unwrap();
        assert_eq!(got, b"[]");
        assert!(
            got.capacity() <= super::MAX_INITIAL_ANSWER_CAPACITY,
            "upfront capacity {} exceeded MAX_INITIAL_ANSWER_CAPACITY",
            got.capacity()
        );

        // 2. A server declaring a tiny `Content-Length: 16` whose decoded stream yields more than
        //    `MAX_ANSWER_BYTES` (e.g. a compressed fetch stream in wasm) is stopped as soon as the
        //    streamed bytes cross the cap, without polling the remaining chunks.
        let polled = Arc::new(AtomicUsize::new(0));
        let polled_stream = {
            let polled = polled.clone();
            let piece = vec![b'z'; 64 * 1024];
            futures::stream::unfold(0usize, move |idx| {
                let polled = polled.clone();
                let piece = piece.clone();
                async move {
                    if idx >= 100 {
                        return None;
                    }
                    polled.fetch_add(1, Ordering::SeqCst);
                    Some((Ok::<Vec<u8>, reqwest::Error>(piece), idx + 1))
                }
            })
        };
        let err = super::collect_bounded_chunks(
            "http://127.0.0.1/compressed",
            Some(16),
            cap,
            super::LimitPolicy::Refuse,
            None,
            polled_stream,
        )
        .await
        .unwrap_err();
        assert!(
            matches!(err, crate::Error::ResponseTooLarge { limit, .. } if limit == cap),
            "{err:?}"
        );
        // 1 MiB / 64 KiB = 16 chunks fit; the 17th crosses the cap and stops the stream well
        // before all 100 chunks are read.
        assert_eq!(polled.load(Ordering::SeqCst), (cap / (64 * 1024)) + 1);

        // 3. Endless chunked Waterfalls page and `bytes_stream()` both abort at the cap and close
        //    the socket so the server stops sending.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let sent = Arc::new(AtomicUsize::new(0));
        let counted = sent.clone();
        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    return;
                };
                let counted = counted.clone();
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    let _ = sock.read(&mut buf).await;
                    let head = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n";
                    if sock.write_all(head.as_bytes()).await.is_err() {
                        return;
                    }
                    let piece = "a".repeat(16 * 1024);
                    let chunk = format!("{:x}\r\n{}\r\n", piece.len(), piece);
                    loop {
                        if sock.write_all(chunk.as_bytes()).await.is_err() {
                            return;
                        }
                        counted.fetch_add(piece.len(), Ordering::Relaxed);
                    }
                });
            }
        });
        let base = format!("http://{addr}");

        // Waterfalls reader path:
        let wf_client = EsploraClientBuilder::new(&base, Network::Liquid)
            .waterfalls(true)
            .build()
            .unwrap();
        let err = wf_client
            .get_address_history_waterfalls("addr")
            .await
            .unwrap_err();
        assert!(
            matches!(err, crate::Error::ResponseTooLarge { limit, .. } if limit == cap),
            "{err:?}"
        );

        // `bytes_stream()` path (used on wasm32):
        let resp = reqwest::get(&base).await.unwrap();
        let err = read_via_bytes_stream(resp, cap, None).await.unwrap_err();
        assert!(
            matches!(err, crate::Error::ResponseTooLarge { limit, .. } if limit == cap),
            "{err:?}"
        );

        tokio::time::sleep(Duration::from_millis(80)).await;
        let then = sent.load(Ordering::Relaxed);
        tokio::time::sleep(Duration::from_millis(80)).await;
        let now = sent.load(Ordering::Relaxed);
        assert_eq!(then, now, "both streams dropped their connections");
    }

    /// Unsuccessful HTTP responses read at most `MAX_ERROR_BODY_BYTES` (64 KiB) for their 500-char
    /// diagnostic snippet (even on endless error streams), and propagate `Error::RequestTimedOut`
    /// when an error body trickles past the client's time bound.
    #[tokio::test]
    async fn error_responses_bound_diagnostic_body_and_propagate_timeouts() {
        use std::sync::{
            atomic::{AtomicUsize, Ordering},
            Arc,
        };
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let script =
            elements::Script::from_str("001414fe45f2c2a2b7c00d0940d694a3b6af6c9bf165").unwrap();

        // 1. Endless chunked 500 response stops reading at 64 KiB, drops the socket, and surfaces
        //    `EsploraHttpError` with the truncated 500-character snippet.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let sent = Arc::new(AtomicUsize::new(0));
        let counted = sent.clone();
        tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            let _ = sock.read(&mut buf).await;
            let head = "HTTP/1.1 500 Internal Server Error\r\nContent-Type: text/plain\r\nTransfer-Encoding: chunked\r\n\r\n";
            if sock.write_all(head.as_bytes()).await.is_err() {
                return;
            }
            let _ = sock.write_all(b"e\r\ncredits-error:\r\n").await;
            let piece = "x".repeat(8 * 1024);
            let chunk = format!("{:x}\r\n{}\r\n", piece.len(), piece);
            loop {
                if sock.write_all(chunk.as_bytes()).await.is_err() {
                    return;
                }
                counted.fetch_add(piece.len(), Ordering::Relaxed);
            }
        });
        let client = EsploraClient::new(Network::Liquid, &format!("http://{addr}"));
        let err = client.get_scripts_history(&[&script]).await.unwrap_err();
        match err {
            crate::Error::EsploraHttpError {
                status: 500,
                body: Some(snippet),
                ..
            } => {
                assert!(snippet.starts_with("credits-error:"), "{snippet}");
                assert_eq!(snippet.chars().count(), 500);
            }
            other => panic!("expected EsploraHttpError(500), got {other:?}"),
        }
        tokio::time::sleep(Duration::from_millis(80)).await;
        let then = sent.load(Ordering::Relaxed);
        tokio::time::sleep(Duration::from_millis(80)).await;
        let now = sent.load(Ordering::Relaxed);
        assert_eq!(then, now, "error body reader closed the endless 500 stream");

        // 2. Trickling 500 response past `timeout(1)` propagates `Error::RequestTimedOut` rather
        //    than swallowing the timeout into `EsploraHttpError`.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            let _ = sock.read(&mut buf).await;
            let head = "HTTP/1.1 500 Internal Server Error\r\nContent-Type: text/plain\r\nTransfer-Encoding: chunked\r\n\r\n";
            if sock.write_all(head.as_bytes()).await.is_err() {
                return;
            }
            loop {
                tokio::time::sleep(Duration::from_millis(50)).await;
                if sock.write_all(b"1\r\nx\r\n").await.is_err() {
                    return;
                }
                let _ = sock.flush().await;
            }
        });
        let client = EsploraClientBuilder::new(&format!("http://{addr}"), Network::Liquid)
            .timeout(1)
            .build()
            .unwrap();
        let err = client.get_scripts_history(&[&script]).await.unwrap_err();
        assert!(
            matches!(
                err,
                crate::Error::RequestTimedOut { timeout, .. } if timeout == Duration::from_secs(1)
            ),
            "expected RequestTimedOut on trickling 500 body, got {err:?}"
        );
    }

    /// A server that answers `200 OK` right away and then trickles body chunks past the client's
    /// timeout is cut off at the time bound with `Error::RequestTimedOut`, and its connection is
    /// closed.
    #[tokio::test]
    async fn a_trickling_body_past_the_time_bound_aborts_at_the_deadline() {
        use std::sync::{
            atomic::{AtomicUsize, Ordering},
            Arc,
        };
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let chunks_sent = Arc::new(AtomicUsize::new(0));
        let counted = chunks_sent.clone();
        tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            let _ = sock.read(&mut buf).await;
            let head = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n";
            if sock.write_all(head.as_bytes()).await.is_err() {
                return;
            }
            if sock.write_all(b"1\r\n[\r\n").await.is_err() {
                return;
            }
            // Trickle one tiny chunk every 50 ms: no individual gap exceeds 1 s, and total bytes
            // at 1 s are < 1 KiB (nowhere near MAX_ANSWER_BYTES), yet total elapsed time passes 1 s.
            loop {
                tokio::time::sleep(Duration::from_millis(50)).await;
                if sock.write_all(b"1\r\n \r\n").await.is_err() {
                    return;
                }
                let _ = sock.flush().await;
                counted.fetch_add(1, Ordering::Relaxed);
            }
        });

        let base = format!("http://{addr}");
        let client = EsploraClientBuilder::new(&base, Network::Liquid)
            .timeout(1)
            .build()
            .unwrap();
        let script =
            elements::Script::from_str("001414fe45f2c2a2b7c00d0940d694a3b6af6c9bf165").unwrap();
        let started = tokio::time::Instant::now();
        let err = client.get_scripts_history(&[&script]).await.unwrap_err();
        let elapsed = started.elapsed();

        assert!(
            matches!(
                err,
                crate::Error::RequestTimedOut { timeout, .. } if timeout == Duration::from_secs(1)
            ),
            "{err:?}"
        );
        assert!(
            elapsed >= Duration::from_millis(850) && elapsed < Duration::from_millis(5000),
            "expected ~1s timeout, elapsed {elapsed:?}"
        );

        tokio::time::sleep(Duration::from_millis(80)).await;
        let then = chunks_sent.load(Ordering::Relaxed);
        tokio::time::sleep(Duration::from_millis(80)).await;
        let now = chunks_sent.load(Ordering::Relaxed);
        assert_eq!(then, now, "the client closed the trickling connection");
    }

    /// Reproduces the wasm-under-node situation directly on `bytes_stream()` from a `reqwest`
    /// client that has NO body timeout of its own: `collect_bounded_chunks` enforces the remaining
    /// request deadline across trickling bodies, stalled bodies, and bodies preceded by slow
    /// headers.
    #[tokio::test]
    async fn bytes_stream_deadline_stops_trickling_stalled_and_header_delayed_bodies() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let raw_client = reqwest::Client::new();

        // 1. Trickling body: headers arrive immediately, chunks arrive every 25 ms for 5 s,
        //    deadline is 120 ms.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            let _ = sock.read(&mut buf).await;
            let _ = sock
                .write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1\r\n[\r\n")
                .await;
            for _ in 0..200 {
                tokio::time::sleep(Duration::from_millis(25)).await;
                if sock.write_all(b"1\r\n \r\n").await.is_err() {
                    return;
                }
                let _ = sock.flush().await;
            }
            let _ = sock.write_all(b"1\r\n]\r\n0\r\n\r\n").await;
        });
        let timeout = Duration::from_millis(120);
        let started = tokio::time::Instant::now();
        let deadline = Some((super::Deadline::after(timeout), timeout));
        let resp = raw_client
            .get(format!("http://{addr}/trickle"))
            .send()
            .await
            .unwrap();
        let err = read_via_bytes_stream(resp, super::MAX_ANSWER_BYTES, deadline)
            .await
            .unwrap_err();
        let elapsed = started.elapsed();
        assert!(
            matches!(err, crate::Error::RequestTimedOut { timeout: t, .. } if t == timeout),
            "{err:?}"
        );
        assert!(
            elapsed < Duration::from_millis(2500),
            "trickling stream stopped at deadline, not after 5s: {elapsed:?}"
        );

        // 2. Stalled body: headers and one chunk arrive, then the server holds the stream open.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            let _ = sock.read(&mut buf).await;
            let _ = sock
                .write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1\r\n[\r\n")
                .await;
            let _ = sock.flush().await;
            tokio::time::sleep(Duration::from_secs(10)).await;
        });
        let timeout = Duration::from_millis(100);
        let started = tokio::time::Instant::now();
        let deadline = Some((super::Deadline::after(timeout), timeout));
        let resp = raw_client
            .get(format!("http://{addr}/stall"))
            .send()
            .await
            .unwrap();
        let err = read_via_bytes_stream(resp, super::MAX_ANSWER_BYTES, deadline)
            .await
            .unwrap_err();
        assert!(
            matches!(err, crate::Error::RequestTimedOut { timeout: t, .. } if t == timeout),
            "{err:?}"
        );
        assert!(
            started.elapsed() < Duration::from_millis(2500),
            "stalled stream stopped at deadline"
        );

        // 3. Header delay + body trickle share ONE deadline: 300 ms total bound, 160 ms spent
        //    before headers arrive, then a finite body trickles for 200 ms before closing cleanly.
        //    Either phase alone (< 300 ms) would succeed under separate timers, so failing with
        //    `RequestTimedOut` proves the body read inherits the remaining post-header deadline
        //    by outcome without depending on a tight upper wall-clock assertion.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            let _ = sock.read(&mut buf).await;
            tokio::time::sleep(Duration::from_millis(160)).await;
            let _ = sock
                .write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1\r\n[\r\n")
                .await;
            let _ = sock.flush().await;
            for _ in 0..8 {
                tokio::time::sleep(Duration::from_millis(25)).await;
                if sock.write_all(b"1\r\n \r\n").await.is_err() {
                    return;
                }
                let _ = sock.flush().await;
            }
            let _ = sock.write_all(b"1\r\n]\r\n0\r\n\r\n").await;
        });
        let timeout = Duration::from_millis(300);
        let started = tokio::time::Instant::now();
        let deadline = Some((super::Deadline::after(timeout), timeout));
        let resp = raw_client
            .get(format!("http://{addr}/combined"))
            .send()
            .await
            .unwrap();
        let err = read_via_bytes_stream(resp, super::MAX_ANSWER_BYTES, deadline)
            .await
            .unwrap_err();
        let elapsed = started.elapsed();
        assert!(
            matches!(err, crate::Error::RequestTimedOut { timeout: t, .. } if t == timeout),
            "{err:?}"
        );
        assert!(
            elapsed >= Duration::from_millis(250) && elapsed < Duration::from_millis(2500),
            "combined header + body time bounded by single 300ms deadline, elapsed {elapsed:?}"
        );
    }

    /// A timeout of 0 seconds would fail every request: the client refuses to be built with it.
    #[test]
    fn a_timeout_of_zero_is_refused() {
        let build = |t| {
            EsploraClientBuilder::new("http://127.0.0.1:1", Network::Liquid)
                .timeout(t)
                .build()
        };
        assert!(build(0).is_err());
        assert!(build(1).is_ok());
    }

    /// The first address of a batch whose history cannot be read ends the batch, with the same
    /// error the batch gave when it read every address: the error of the first address that
    /// fails, in order. The addresses after it are not asked for.
    #[tokio::test]
    async fn a_failing_address_ends_its_batch_with_the_same_error() {
        let secp = elements::secp256k1_zkp::Secp256k1::new();
        let addresses: Vec<elements::Address> = (1u8..=4)
            .map(|i| {
                let sk = elements::secp256k1_zkp::SecretKey::from_slice(&[i; 32]).unwrap();
                let pk = elements::bitcoin::PublicKey::new(sk.public_key(&secp));
                elements::Address::p2wpkh(&pk, None, &elements::AddressParams::LIQUID)
            })
            .collect();
        let mut pages = std::collections::HashMap::new();
        for a in [&addresses[0], &addresses[2], &addresses[3]] {
            pages.insert(format!("/address/{a}/txs"), "[]".to_string());
        }
        let base = serve_paths(pages).await;
        let client = EsploraClient::new(Network::Liquid, &base);
        let err = client
            .get_scripts_history_esplora(&addresses)
            .await
            .unwrap_err();
        match err {
            crate::Error::EsploraHttpError { url, status, .. } => {
                assert_eq!(status, 404);
                assert!(url.contains(&addresses[1].to_string()), "{url}");
            }
            e => panic!("{e:?}"),
        }
        assert_eq!(
            client.requests.load(std::sync::atomic::Ordering::Relaxed),
            2,
            "the batch ended at the failing address"
        );
    }

    // A local esplora that answers by request path, from `pages` (path -> JSON body); 404 otherwise.
    async fn serve_paths(pages: std::collections::HashMap<String, String>) -> String {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let (mut sock, _) = listener.accept().await.unwrap();
                let pages = pages.clone();
                tokio::spawn(async move {
                    let mut buf = [0u8; 2048];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let path = req.split_whitespace().nth(1).unwrap_or("").to_string();
                    let (status, body) = match pages.get(&path) {
                        Some(b) => ("200 OK", b.clone()),
                        None => ("404 Not Found", String::new()),
                    };
                    let resp = format!(
                        "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        });
        format!("http://{addr}")
    }

    // An esplora `/address/.../txs` body: confirmed transactions with txids `range`, newest first.
    fn esplora_txs(range: std::ops::Range<u32>) -> String {
        let txs: Vec<String> = range
            .map(|i| {
                format!(
                    r#"{{"txid":"{:064x}","status":{{"confirmed":true,"block_height":{}}}}}"#,
                    i,
                    1000 - i
                )
            })
            .collect();
        format!("[{}]", txs.join(","))
    }

    /// Esplora answers an address history 25 confirmed transactions at a time; the older ones come
    /// from `/txs/chain/:last_seen_txid`. Reading only the first page lost them.
    #[tokio::test]
    async fn address_history_follows_esplora_paging() {
        let script =
            elements::Script::from_str("001414fe45f2c2a2b7c00d0940d694a3b6af6c9bf165").unwrap();
        let address =
            elements::Address::from_script(&script, None, Network::Liquid.address_params())
                .unwrap();
        let mut pages = std::collections::HashMap::new();
        pages.insert(format!("/address/{address}/txs"), esplora_txs(0..25));
        pages.insert(
            format!("/address/{address}/txs/chain/{:064x}", 24),
            esplora_txs(25..28),
        );
        pages.insert(
            format!("/tx/{:064x}/status", 24),
            r#"{"confirmed":true}"#.to_string(),
        );
        let base = serve_paths(pages).await;
        let client = EsploraClient::new(Network::Liquid, &base);

        let histories = client.get_scripts_history(&[&script]).await.unwrap();
        assert_eq!(histories.len(), 1);
        assert_eq!(histories[0].len(), 28);
    }

    /// A server that answers the same full page again does not keep the reader going round, and
    /// does not end it quietly either: a page that brings nothing new while there is more is an
    /// error rather than a shorter history.
    #[tokio::test]
    async fn esplora_paging_ends_on_a_repeated_page() {
        let script =
            elements::Script::from_str("001414fe45f2c2a2b7c00d0940d694a3b6af6c9bf165").unwrap();
        let address =
            elements::Address::from_script(&script, None, Network::Liquid.address_params())
                .unwrap();
        let mut pages = std::collections::HashMap::new();
        pages.insert(format!("/address/{address}/txs"), esplora_txs(0..25));
        // The "next" page is the first one again.
        pages.insert(
            format!("/address/{address}/txs/chain/{:064x}", 24),
            esplora_txs(0..25),
        );
        let base = serve_paths(pages).await;
        let client = EsploraClient::new(Network::Liquid, &base);
        let err = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            client.get_scripts_history(&[&script]),
        )
        .await
        .expect("the reading ends")
        .unwrap_err()
        .to_string();
        assert!(err.contains("brings nothing new"), "{err}");
    }

    /// The same for the waterfalls address pager: a server that answers page 1 with page 0's
    /// transactions, still saying it has more, is an error.
    #[tokio::test]
    async fn waterfalls_paging_ends_on_a_repeated_page() {
        let script =
            elements::Script::from_str("001414fe45f2c2a2b7c00d0940d694a3b6af6c9bf165").unwrap();
        let address =
            elements::Address::from_script(&script, None, Network::Liquid.address_params())
                .unwrap()
                .to_string();
        let page = |n: u16| {
            format!(
                r#"{{"txs_seen":{{"addresses":[[{{"txid":"{:064x}","height":7,"block_hash":null,"block_timestamp":null,"v":0}}]]}},"page":{n},"tip":null,"has_more":["{address}"]}}"#,
                1
            )
        };
        let mut pages = std::collections::HashMap::new();
        pages.insert(
            format!("/v2/waterfalls?addresses={address}&page=0"),
            page(0),
        );
        // Page 1 repeats page 0, and claims to be page 0.
        pages.insert(
            format!("/v2/waterfalls?addresses={address}&page=1"),
            page(0),
        );
        let base = serve_paths(pages).await;
        let client = crate::asyncr::EsploraClientBuilder::new(&base, Network::Liquid)
            .waterfalls(true)
            .build()
            .unwrap();
        let err = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            client.get_address_history_waterfalls(&address),
        )
        .await
        .expect("the reading ends")
        .unwrap_err()
        .to_string();
        assert!(err.contains("brings nothing new"), "{err}");
    }

    /// A server whose page 1 gives page 0's entry again while saying more follow, its history
    /// not moving: the reading is an error rather than a complete history of one entry. A
    /// history that does move between pages is read again whole
    /// (`waterfalls_history_read_again_when_an_entry_is_removed_between_pages`).
    #[tokio::test]
    async fn a_waterfalls_history_shifted_between_pages_is_an_error() {
        let script =
            elements::Script::from_str("001414fe45f2c2a2b7c00d0940d694a3b6af6c9bf165").unwrap();
        let address =
            elements::Address::from_script(&script, None, Network::Liquid.address_params())
                .unwrap()
                .to_string();
        let page = |n: u16| {
            format!(
                r#"{{"txs_seen":{{"addresses":[[{{"txid":"{:064x}","height":7,"block_hash":null,"block_timestamp":null,"v":0}}]]}},"page":{n},"tip":null,"has_more":["{address}"]}}"#,
                7
            )
        };
        let mut pages = std::collections::HashMap::new();
        pages.insert(
            format!("/v2/waterfalls?addresses={address}&page=0"),
            page(0),
        );
        pages.insert(
            format!("/v2/waterfalls?addresses={address}&page=1"),
            page(1),
        );
        let base = serve_paths(pages).await;
        let client = crate::asyncr::EsploraClientBuilder::new(&base, Network::Liquid)
            .waterfalls(true)
            .build()
            .unwrap();
        let err = client
            .get_address_history_waterfalls(&address)
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("brings nothing new"), "{err}");
    }

    /// An esplora server answering each path from a list, one answer a request, the last answer
    /// repeated; a path it has no answers for, or an answer "not found", is not found.
    async fn changing_esplora(
        port: u16,
        answers: std::collections::HashMap<String, Vec<String>>,
    ) -> String {
        use std::sync::{Arc, Mutex};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind(("127.0.0.1", port)).await.unwrap();
        let answers = Arc::new(Mutex::new(answers));
        tokio::spawn(async move {
            loop {
                let (mut sock, _) = listener.accept().await.unwrap();
                let mut buf = [0u8; 2048];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]).to_string();
                let path = req.split_whitespace().nth(1).unwrap_or("").to_string();
                let answer = {
                    let mut all = answers.lock().unwrap();
                    all.get_mut(&path).map(|list| {
                        if list.len() > 1 {
                            list.remove(0)
                        } else {
                            list[0].clone()
                        }
                    })
                };
                let resp = match answer.filter(|body| body != "not found") {
                    Some(body) => format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    ),
                    None => {
                        "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                            .to_string()
                    }
                };
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });
        format!("http://127.0.0.1:{port}")
    }

    /// The transaction esplora's next page is keyed by is reorganised away between two requests:
    /// the page after it comes back empty, which would read as the end of a 25-transaction
    /// history. The reading asks whether the key is still confirmed, finds it is not, and reads
    /// again; by then the history has settled (the transaction confirmed again in another block)
    /// and the whole 28 are read. A key that does not come back makes the read fail rather than
    /// return the 25.
    #[tokio::test]
    async fn esplora_history_read_again_when_its_page_key_is_reorganised_away() {
        let script =
            elements::Script::from_str("001414fe45f2c2a2b7c00d0940d694a3b6af6c9bf165").unwrap();
        let address =
            elements::Address::from_script(&script, None, Network::Liquid.address_params())
                .unwrap();
        let first = format!("/address/{address}/txs");
        let next = format!("/address/{address}/txs/chain/{:064x}", 24);
        let status = format!("/tx/{:064x}/status", 24);
        let unconfirmed = r#"{"confirmed":false}"#.to_string();
        let confirmed = r#"{"confirmed":true}"#.to_string();

        let mut answers = std::collections::HashMap::new();
        answers.insert(first.clone(), vec![esplora_txs(0..25)]);
        answers.insert(next.clone(), vec!["[]".to_string(), esplora_txs(25..28)]);
        answers.insert(status.clone(), vec![unconfirmed.clone(), confirmed]);
        let base = changing_esplora(27267, answers).await;
        let histories = EsploraClient::new(Network::Liquid, &base)
            .get_scripts_history(&[&script])
            .await
            .unwrap();
        assert_eq!(histories[0].len(), 28);

        // The server does not know the key at all for a while (a transaction reorganised out of
        // its index): not confirmed, read again.
        let mut answers = std::collections::HashMap::new();
        answers.insert(first.clone(), vec![esplora_txs(0..25)]);
        answers.insert(next.clone(), vec!["[]".to_string(), esplora_txs(25..28)]);
        answers.insert(
            status.clone(),
            vec!["not found".to_string(), r#"{"confirmed":true}"#.to_string()],
        );
        let base = changing_esplora(27269, answers).await;
        let histories = EsploraClient::new(Network::Liquid, &base)
            .get_scripts_history(&[&script])
            .await
            .unwrap();
        assert_eq!(histories[0].len(), 28);

        let mut answers = std::collections::HashMap::new();
        answers.insert(first, vec![esplora_txs(0..25)]);
        answers.insert(next, vec!["[]".to_string()]);
        answers.insert(status, vec![unconfirmed]);
        let base = changing_esplora(27268, answers).await;
        let err = EsploraClient::new(Network::Liquid, &base)
            .get_scripts_history(&[&script])
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("kept changing"), "{err}");
    }

    /// Histories are fetched several addresses at a time, and still come back in the order the
    /// scripts were given: the caller pairs them back to its scripts by position.
    #[tokio::test]
    async fn scripts_history_keeps_order_when_concurrent() {
        let s1 =
            elements::Script::from_str("001414fe45f2c2a2b7c00d0940d694a3b6af6c9bf165").unwrap();
        let s2 =
            elements::Script::from_str("00140000000000000000000000000000000000000001").unwrap();
        let a1 =
            elements::Address::from_script(&s1, None, Network::Liquid.address_params()).unwrap();
        let a2 =
            elements::Address::from_script(&s2, None, Network::Liquid.address_params()).unwrap();
        let mut pages = std::collections::HashMap::new();
        pages.insert(format!("/address/{a1}/txs"), esplora_txs(0..1));
        pages.insert(format!("/address/{a2}/txs"), esplora_txs(10..12));
        let base = serve_paths(pages).await;
        let client = crate::asyncr::EsploraClientBuilder::new(&base, Network::Liquid)
            .concurrency(4)
            .build()
            .unwrap();

        let histories = client.get_scripts_history(&[&s1, &s2]).await.unwrap();
        assert_eq!(
            histories.iter().map(Vec::len).collect::<Vec<_>>(),
            vec![1, 2]
        );
    }

    /// Regression test for the 422 carve-out in `get_with_retry`.
    ///
    /// A 422 must be surfaced as `Ok(response)`, not turned into an error: the
    /// Waterfalls history path relies on receiving the 422 to detect a decryption
    /// failure (e.g. a rotated server recipient key) and recover by clearing its
    /// caches and retrying. Erroring here would make that recovery unreachable.
    /// Other non-success statuses must still become errors.
    #[tokio::test]
    async fn get_with_retry_passes_422_through() {
        // 422 is passed through so the caller can run its recovery.
        let base = serve("422 Unprocessable Entity", "CannotDecrypt").await;
        let client = EsploraClient::new(Network::Liquid, &base);
        let response = client.get_with_retry(&base).await.unwrap();
        assert_eq!(response.status().as_u16(), 422);

        // A genuine server error is still surfaced as an Err.
        let base = serve("500 Internal Server Error", "boom").await;
        let client = EsploraClient::new(Network::Liquid, &base);
        assert!(client.get_with_retry(&base).await.is_err());
    }

    /// Regression test: `get_with_retry` must not loop forever on repeated 401s.
    #[tokio::test]
    async fn get_with_retry_401_exhausts_retries() {
        // defined locally in `get_with_retry``
        const MAX_RETRIES: usize = 6;

        let base = serve("401 Unauthorized", "").await;
        let client = EsploraClient::new(Network::Liquid, &base);
        assert!(client.get_with_retry(&base).await.is_err());

        assert_eq!(
            client.requests.load(std::sync::atomic::Ordering::Relaxed),
            MAX_RETRIES
        );
    }

    #[ignore = "requires internet connection and env vars"]
    #[tokio::test]
    async fn esplora_authenticated() {
        let client_id = std::env::var("CLIENT_ID").unwrap();
        let client_secret = std::env::var("CLIENT_SECRET").unwrap();
        let staging_login = "https://login.staging.blockstream.com/realms/blockstream-public/protocol/openid-connect/token";

        let token_id = fetch_oauth_token(
            &reqwest::Client::new(),
            |b| b,
            None,
            staging_login,
            &client_id,
            &client_secret,
        )
        .await
        .unwrap();

        let mut client = EsploraClientBuilder::new(
            "https://enterprise.staging.blockstream.info/liquid/api",
            Network::Liquid,
        )
        .token_provider(TokenProvider::Static(token_id))
        .build()
        .unwrap();

        let tip = client.tip().await.unwrap();
        assert!(tip.height > 100);

        let mut client = EsploraClientBuilder::new(
            "https://enterprise.staging.blockstream.info/liquid/api",
            Network::Liquid,
        )
        .token_provider(TokenProvider::Blockstream {
            url: staging_login.to_string(),
            client_id: client_id.clone(),
            client_secret: client_secret.clone(),
        })
        .build()
        .unwrap();

        let tip = client.tip().await.unwrap();
        assert!(tip.height > 100);
    }

    #[ignore = "requires internet connection and env vars"]
    #[tokio::test]
    async fn esplora_authenticated_wallet_scan_staging() {
        esplora_authenticated_wallet_scan_env(".staging.").await;
    }

    #[ignore = "requires internet connection and env vars"]
    #[tokio::test]
    async fn esplora_authenticated_wallet_scan_uat() {
        esplora_authenticated_wallet_scan_env(".uat.").await;
    }

    #[ignore = "requires internet connection and env vars"]
    #[tokio::test]
    async fn esplora_authenticated_wallet_scan_prod() {
        esplora_authenticated_wallet_scan_env(".").await;
    }

    async fn esplora_authenticated_wallet_scan_env(env: &str) {
        lwk_test_util::init_logging();
        let client_id = std::env::var("CLIENT_ID").unwrap();
        let client_secret = std::env::var("CLIENT_SECRET").unwrap();
        let staging_login = format!("https://login{env}blockstream.com/realms/blockstream-public/protocol/openid-connect/token");

        for waterfalls in [false, true] {
            log::info!("starting testing with waterfalls={waterfalls}");
            let base_url = if waterfalls {
                format!("https://enterprise{env}blockstream.info/liquid/api/waterfalls")
            } else {
                format!("https://enterprise{env}blockstream.info/liquid/api")
            };
            let mut client = EsploraClientBuilder::new(&base_url, Network::Liquid)
                .token_provider(TokenProvider::Blockstream {
                    url: staging_login.to_string(),
                    client_id: client_id.clone(),
                    client_secret: client_secret.clone(),
                })
                .waterfalls(waterfalls)
                .concurrency(4)
                .build()
                .unwrap();

            // Get mainnet descriptor from test data
            let descriptor_str = lwk_test_util::descriptor_pset_usdt_no_contracts();
            let descriptor: WolletDescriptor = descriptor_str.parse().unwrap();

            // Create wallet
            let mut wollet = WolletBuilder::new(Network::Liquid, descriptor)
                .build()
                .unwrap();

            // Perform full scan
            let update = client.full_scan(&wollet).await.unwrap();

            assert!(update.is_some());
            wollet.apply_update(update.unwrap()).unwrap();
            assert!(wollet.transactions().unwrap().len() > 16);
            log::info!("ending testing with waterfalls={waterfalls}");
        }
    }

    #[ignore = "requires internet connection and env vars"]
    #[tokio::test]
    async fn esplora_authenticated_refresh() {
        lwk_test_util::init_logging();
        let client_id = std::env::var("CLIENT_ID").unwrap();
        let client_secret = std::env::var("CLIENT_SECRET").unwrap();
        let staging_login = "https://login.staging.blockstream.com/realms/blockstream-public/protocol/openid-connect/token";

        let mut client = EsploraClientBuilder::new(
            "https://enterprise.staging.blockstream.info/liquid/api",
            Network::Liquid,
        )
        .token_provider(TokenProvider::Blockstream {
            url: staging_login.to_string(),
            client_id: client_id.clone(),
            client_secret: client_secret.clone(),
        })
        .build()
        .unwrap();

        for _ in 0..10 {
            // token expires in 300 seconds, thus this code should trigger that and the logs should show "fetching authentication token"
            let tip = client.tip().await.unwrap();
            log::info!("tip height: {}", tip.height);
            assert!(tip.height > 100);
            sleep(Duration::from_secs(60)).await;
        }
    }

    /// A change to an address's history: an entry removed at a position, or one inserted.
    #[derive(Clone, Copy, Debug)]
    enum Moved {
        Removed(usize),
        Inserted(usize, u64),
    }

    /// A Waterfalls server holding one address's history (txids by number), two entries a page,
    /// answering `?addresses=..&page=N` from the history as it stands at each request. `moves`
    /// lists changes, each made just after the request numbered as given (from 1). Returns the
    /// base url and the count of requests answered.
    async fn moving_waterfalls(
        port: u16,
        address: &'static str,
        history: Vec<u64>,
        moves: Vec<(usize, Moved)>,
    ) -> (String, std::sync::Arc<std::sync::atomic::AtomicUsize>) {
        moving_waterfalls_for(port, address.to_string(), history, moves, None, None).await
    }

    /// [`moving_waterfalls`], also answering a descriptor's request when `descriptors` (its
    /// external and internal single descriptors) is given: the address is the external one at
    /// index 0, and the answer gives its first page, as a Waterfalls server does. Each request's
    /// text, lower-cased, goes to `log` when given.
    async fn moving_waterfalls_for(
        port: u16,
        address: String,
        history: Vec<u64>,
        moves: Vec<(usize, Moved)>,
        descriptors: Option<[String; 2]>,
        log: Option<std::sync::Arc<std::sync::Mutex<Vec<String>>>>,
    ) -> (String, std::sync::Arc<std::sync::atomic::AtomicUsize>) {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::{Arc, Mutex};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind(("127.0.0.1", port)).await.unwrap();
        let count = Arc::new(AtomicUsize::new(0));
        let served = count.clone();
        let history = Arc::new(Mutex::new(history));
        tokio::spawn(async move {
            loop {
                let (mut sock, _) = listener.accept().await.unwrap();
                let mut buf = [0u8; 2048];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]).to_string();
                if let Some(log) = &log {
                    log.lock().unwrap().push(req.to_lowercase());
                }
                let page: usize = req
                    .split("page=")
                    .nth(1)
                    .and_then(|r| r.split(|c: char| !c.is_ascii_digit()).next())
                    .and_then(|d| d.parse().ok())
                    .unwrap_or(0);
                let body = {
                    let mut h = history.lock().unwrap();
                    let entries: Vec<String> = h
                        .iter()
                        .skip(page * 2)
                        .take(2)
                        .map(|id| {
                            format!(
                                r#"{{"txid":"{id:064x}","height":7,"block_hash":null,"block_timestamp":null,"v":0}}"#
                            )
                        })
                        .collect();
                    let more = h.len() > page * 2 + 2;
                    let has_more = if more {
                        format!(r#"["{address}"]"#)
                    } else {
                        "null".to_string()
                    };
                    let body = match (&descriptors, req.contains("descriptor=")) {
                        (Some([external, internal]), true) => format!(
                            r#"{{"txs_seen":{{"{external}":[[{}]],"{internal}":[[]]}},"page":0,"tip":null,"has_more":{has_more}}}"#,
                            entries.join(",")
                        ),
                        _ => format!(
                            r#"{{"txs_seen":{{"addresses":[[{}]]}},"page":{page},"tip":null,"has_more":{has_more}}}"#,
                            entries.join(",")
                        ),
                    };
                    let number = served.fetch_add(1, Ordering::SeqCst) + 1;
                    for (after, m) in &moves {
                        if *after == number {
                            match *m {
                                Moved::Removed(i) => {
                                    h.remove(i);
                                }
                                Moved::Inserted(i, id) => h.insert(i, id),
                            }
                        }
                    }
                    body
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });
        (format!("http://127.0.0.1:{port}"), count)
    }

    fn ids(history: &[crate::clients::History]) -> Vec<u64> {
        history
            .iter()
            .map(|h| u64::from_str_radix(&h.txid.to_string()[48..], 16).unwrap())
            .collect()
    }

    fn waterfalls_client(base: &str) -> EsploraClient {
        crate::clients::asyncr::EsploraClientBuilder::new(base, Network::default_regtest())
            .waterfalls(true)
            .build()
            .unwrap()
    }

    /// History [11,12,13,14]; 11 is removed after page 0 is read, so page 1 is [14] and 13 would
    /// be skipped. Page 0 read again differs, the history is read again from the start, and the
    /// list returned is the history after the removal, whole.
    #[tokio::test]
    async fn waterfalls_history_read_again_when_an_entry_is_removed_between_pages() {
        let (base, _) = moving_waterfalls(
            27161,
            "addr",
            vec![11, 12, 13, 14],
            vec![(1, Moved::Removed(0))],
        )
        .await;
        let history = waterfalls_client(&base)
            .get_address_history_waterfalls("addr")
            .await
            .unwrap();
        assert_eq!(ids(&history), vec![12, 13, 14]);
    }

    /// An entry removed or inserted at every position of a three-page history, after every
    /// request a quiet read makes: the list returned is the whole history before the change or
    /// the whole history after it.
    #[tokio::test]
    async fn waterfalls_history_after_one_change_is_a_list_the_history_was() {
        let before: Vec<u64> = vec![1, 2, 3, 4, 5];
        // A quiet read of three pages: two complete readings of pages 0, 1 and 2.
        let quiet_requests = 6;
        let mut port = 27170;
        let mut moves = vec![];
        for i in 0..before.len() {
            moves.push(Moved::Removed(i));
        }
        for i in 0..=before.len() {
            moves.push(Moved::Inserted(i, 100));
        }
        for m in moves {
            let mut after = before.clone();
            match m {
                Moved::Removed(i) => {
                    after.remove(i);
                }
                Moved::Inserted(i, id) => after.insert(i, id),
            }
            for at in 1..=quiet_requests {
                port += 1;
                let (base, _) =
                    moving_waterfalls(port, "addr", before.clone(), vec![(at, m)]).await;
                let got = ids(&waterfalls_client(&base)
                    .get_address_history_waterfalls("addr")
                    .await
                    .unwrap());
                assert!(
                    got == before || got == after,
                    "{m:?} after request {at}: read {got:?}, neither {before:?} nor {after:?}"
                );
            }
        }
    }

    /// A history that does not move costs no restart: one request for a history of one page, two
    /// complete readings (two requests a page) for a longer one.
    #[tokio::test]
    async fn a_quiet_waterfalls_history_costs_no_restart() {
        for (n, (port, len)) in [(27261u16, 1usize), (27262, 2), (27263, 3), (27264, 7)]
            .into_iter()
            .enumerate()
        {
            let history: Vec<u64> = (1..=len as u64).collect();
            let (base, count) = moving_waterfalls(port, "addr", history.clone(), vec![]).await;
            let got = waterfalls_client(&base)
                .get_address_history_waterfalls("addr")
                .await
                .unwrap();
            assert_eq!(ids(&got), history, "case {n}");
            let pages = len.div_ceil(2);
            let want = if pages == 1 { 1 } else { 2 * pages };
            assert_eq!(
                count.load(std::sync::atomic::Ordering::SeqCst),
                want,
                "case {n}"
            );
        }
    }

    /// A descriptor's scan follows an address whose history goes on past the descriptor's answer.
    /// History [1,2,3,4]; 1 is removed once the descriptor's answer gave [1,2]: the next page is
    /// [4], and reading the address's page 0 again gives [2,3]. The whole scan starts again, and
    /// its result is the history after the removal: no 1, no 3 lost.
    #[tokio::test]
    async fn a_descriptor_scan_starts_again_when_an_address_history_moves() {
        let desc: crate::WolletDescriptor = "ct(slip77(ac53739ddde9fdf6bba3dbc51e989b09aa8c9cdce7b7d7eddd49cec86ddf71f7),elwpkh([93970d14/84'/1'/0']tpubDC3BrFCCjXq4jAceV8k6UACxDDJCFb1eb7R7BiKYUGZdNagEhNfJoYtUrRdci9JFs1meiGGModvmNm8PrqkrEjJ6mpt6gA1DRNU8vu7GqXH/<0;1>/*))#u0y4axgs".parse().unwrap();
        let wollet = crate::WolletBuilder::new(Network::default_regtest(), desc.clone())
            .build()
            .unwrap();
        let address = wollet
            .address(Some(0))
            .unwrap()
            .address()
            .to_unconfidential()
            .to_string();
        let singles: Vec<String> = desc
            .bitcoin_descriptor_without_key_origin()
            .unwrap()
            .parse::<elements_miniscript::Descriptor<elements_miniscript::DescriptorPublicKey>>()
            .unwrap()
            .into_single_descriptors()
            .unwrap()
            .iter()
            .map(|d| d.to_string())
            .collect();
        let (base, _) = moving_waterfalls_for(
            27266,
            address,
            vec![1, 2, 3, 4],
            vec![(1, Moved::Removed(0))],
            Some([singles[0].clone(), singles[1].clone()]),
            None,
        )
        .await;
        let mut client = waterfalls_client(&base);
        client.avoid_encryption();
        let data = client
            .get_history_waterfalls(&desc, &wollet, 0)
            .await
            .unwrap();
        let mut got: Vec<u64> = data
            .txid_height
            .keys()
            .map(|t| u64::from_str_radix(&t.to_string()[48..], 16).unwrap())
            .collect();
        got.sort();
        assert_eq!(got, vec![2, 3, 4]);
    }

    /// A history that moves at every request ends in an error after five fresh starts. Here an
    /// entry is added at its front after every request, so each complete reading lasts about
    /// twice as many requests as the one before it: the read fails after 1,769 requests.
    #[tokio::test]
    async fn a_waterfalls_history_that_never_settles_is_an_error() {
        let moves = (1..=1_000)
            .map(|n| (n, Moved::Inserted(0, 10_000 + n as u64)))
            .collect();
        let (base, count) = moving_waterfalls(27265, "addr", vec![1, 2, 3, 4], moves).await;
        let err = waterfalls_client(&base)
            .get_address_history_waterfalls("addr")
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("kept changing"), "{err}");
        let asked = count.load(std::sync::atomic::Ordering::SeqCst);
        println!("a history that never settles: an error after {asked} requests");
        assert!(asked <= 1_769, "{asked} requests");
    }

    /// The paged reading against a history held in memory, two entries a page, with `moves`
    /// each applied just after the request numbered as given: the list it returns (ids), or
    /// `None` when it ends in an error.
    async fn read_moving_in_memory(history: &[u64], moves: &[(usize, Moved)]) -> Option<Vec<u64>> {
        use std::cell::RefCell;
        let state = RefCell::new((history.to_vec(), 0usize));
        let fetch = |page: u16| {
            let mut st = state.borrow_mut();
            let page = page as usize;
            let entries: Vec<crate::clients::History> =
                st.0.iter()
                    .skip(page * 2)
                    .take(2)
                    .map(|id| crate::clients::History {
                        txid: elements::Txid::from_str(&format!("{id:064x}")).unwrap(),
                        height: 7,
                        block_hash: None,
                        block_timestamp: None,
                        v: 0,
                    })
                    .collect();
            let more = st.0.len() > page * 2 + 2;
            st.1 += 1;
            let served = st.1;
            for (after, m) in moves {
                if *after == served {
                    match *m {
                        Moved::Removed(i) => {
                            if i < st.0.len() {
                                st.0.remove(i);
                            }
                        }
                        Moved::Inserted(i, id) => {
                            if i <= st.0.len() {
                                st.0.insert(i, id)
                            }
                        }
                    }
                }
            }
            std::future::ready(Ok((entries, more)))
        };
        super::agreed_paged_history(&fetch, &|_| std::future::ready(()), "addr")
            .await
            .ok()
            .map(|h| ids(&h))
    }

    /// Every single change to [1,2,3,4,5]: removing the entry at 0..=5, or inserting one at
    /// 0..=6. `None` where it does not apply.
    fn apply_move(history: &[u64], m: Moved) -> Option<Vec<u64>> {
        let mut h = history.to_vec();
        match m {
            Moved::Removed(i) if i < h.len() => {
                h.remove(i);
            }
            Moved::Inserted(i, id) if i <= h.len() => h.insert(i, id),
            _ => return None,
        }
        Some(h)
    }

    fn single_moves() -> Vec<Moved> {
        let mut set: Vec<Moved> = (0..6).map(Moved::Removed).collect();
        set.extend((0..7).map(|i| Moved::Inserted(i, 100 + i as u64)));
        set
    }

    /// Every pair of single changes to a history of three pages, the first after any request up
    /// to the 24th (four complete readings) and the second at or after it: the list returned is
    /// one the history was at some point (before, between, after), or the read fails.
    #[tokio::test]
    async fn every_pair_of_changes_gives_a_list_the_history_was() {
        let before = vec![1u64, 2, 3, 4, 5];
        let (mut schedules, mut failed, mut wrong) = (0usize, 0usize, vec![]);
        for m1 in single_moves() {
            let Some(h1) = apply_move(&before, m1) else {
                continue;
            };
            for m2 in single_moves() {
                let Some(h2) = apply_move(&h1, m2) else {
                    continue;
                };
                for at1 in 1..=24usize {
                    for at2 in at1..=24usize {
                        schedules += 1;
                        match read_moving_in_memory(&before, &[(at1, m1), (at2, m2)]).await {
                            None => failed += 1,
                            Some(got) if got != before && got != h1 && got != h2 => {
                                wrong.push(format!("{m1:?}@{at1}, {m2:?}@{at2}: {got:?}"))
                            }
                            Some(_) => {}
                        }
                    }
                }
            }
        }
        println!(
            "pairs: {schedules} schedules, {failed} reads failed, {} wrong lists",
            wrong.len()
        );
        assert!(wrong.is_empty(), "{wrong:#?}");
    }

    /// Every triple of single changes to the same history, each after any request up to the
    /// 18th (three complete readings), in order: how many schedules return a list the history
    /// never was. The count is what the documentation states.
    #[tokio::test]
    async fn every_triple_of_changes_counted() {
        let before = vec![1u64, 2, 3, 4, 5];
        let (mut schedules, mut failed, mut wrong) = (0usize, 0usize, vec![]);
        for m1 in single_moves() {
            let Some(h1) = apply_move(&before, m1) else {
                continue;
            };
            for m2 in single_moves() {
                let Some(h2) = apply_move(&h1, m2) else {
                    continue;
                };
                for m3 in single_moves() {
                    let Some(h3) = apply_move(&h2, m3) else {
                        continue;
                    };
                    for at1 in 1..=18usize {
                        for at2 in at1..=18usize {
                            for at3 in at2..=18usize {
                                schedules += 1;
                                let moves = [(at1, m1), (at2, m2), (at3, m3)];
                                match read_moving_in_memory(&before, &moves).await {
                                    None => failed += 1,
                                    Some(got)
                                        if got != before && got != h1 && got != h2 && got != h3 =>
                                    {
                                        wrong.push(format!(
                                            "{m1:?}@{at1}, {m2:?}@{at2}, {m3:?}@{at3}: {got:?}"
                                        ))
                                    }
                                    Some(_) => {}
                                }
                            }
                        }
                    }
                }
            }
        }
        println!(
            "triples: {schedules} schedules, {failed} reads failed, {} wrong lists",
            wrong.len()
        );
        for w in &wrong {
            println!("  {w}");
        }
        assert_eq!(wrong.len(), TRIPLE_WRONG_LISTS);
    }

    /// The number of wrong lists [`every_triple_of_changes_counted`] finds.
    const TRIPLE_WRONG_LISTS: usize = 36;

    /// The same pairs as [`every_pair_of_changes_gives_a_list_the_history_was`], served over
    /// HTTP by a Waterfalls server, with changes after any of the first 12 requests (two complete
    /// readings): the client returns no list the history never was.
    #[tokio::test]
    async fn every_pair_of_changes_over_http_gives_a_list_the_history_was() {
        use std::sync::{Arc, Mutex};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        type Schedule = (Vec<u64>, usize, Vec<(usize, Moved)>);
        let listener = TcpListener::bind(("127.0.0.1", 27280)).await.unwrap();
        let state: Arc<Mutex<Schedule>> = Arc::new(Mutex::new((vec![], 0, vec![])));
        let served = state.clone();
        let server = tokio::spawn(async move {
            loop {
                let (mut sock, _) = listener.accept().await.unwrap();
                let mut buf = [0u8; 2048];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]).to_string();
                let page: usize = req
                    .split("page=")
                    .nth(1)
                    .and_then(|r| r.split(|c: char| !c.is_ascii_digit()).next())
                    .and_then(|d| d.parse().ok())
                    .unwrap_or(0);
                let body = {
                    let mut st = served.lock().unwrap();
                    let entries: Vec<String> = st
                        .0
                        .iter()
                        .skip(page * 2)
                        .take(2)
                        .map(|id| {
                            format!(
                                r#"{{"txid":"{id:064x}","height":7,"block_hash":null,"block_timestamp":null,"v":0}}"#
                            )
                        })
                        .collect();
                    let has_more = if st.0.len() > page * 2 + 2 {
                        r#"["addr"]"#.to_string()
                    } else {
                        "null".to_string()
                    };
                    let body = format!(
                        r#"{{"txs_seen":{{"addresses":[[{}]]}},"page":{page},"tip":null,"has_more":{has_more}}}"#,
                        entries.join(",")
                    );
                    st.1 += 1;
                    let number = st.1;
                    let moves = st.2.clone();
                    for (after, m) in moves {
                        if after == number {
                            if let Some(h) = apply_move(&st.0, m) {
                                st.0 = h;
                            }
                        }
                    }
                    body
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });
        let client = waterfalls_client("http://127.0.0.1:27280");
        let before = vec![1u64, 2, 3, 4, 5];
        let (mut schedules, mut failed, mut wrong) = (0usize, 0usize, vec![]);
        for m1 in single_moves() {
            let Some(h1) = apply_move(&before, m1) else {
                continue;
            };
            for m2 in single_moves() {
                let Some(h2) = apply_move(&h1, m2) else {
                    continue;
                };
                for at1 in 1..=12usize {
                    for at2 in at1..=12usize {
                        schedules += 1;
                        *state.lock().unwrap() = (before.clone(), 0, vec![(at1, m1), (at2, m2)]);
                        match client.get_address_history_waterfalls("addr").await {
                            Err(_) => failed += 1,
                            Ok(h) => {
                                let got = ids(&h);
                                if got != before && got != h1 && got != h2 {
                                    wrong.push(format!("{m1:?}@{at1}, {m2:?}@{at2}: {got:?}"));
                                }
                            }
                        }
                    }
                }
            }
        }
        server.abort();
        println!(
            "pairs over HTTP: {schedules} schedules, {failed} reads failed, {} wrong lists",
            wrong.len()
        );
        assert!(wrong.is_empty(), "{wrong:#?}");
    }

    /// The transaction an Esplora page is keyed by is gone from the index when the page after
    /// it is asked for (a block disconnected, its transactions not connected again yet), and
    /// back, confirmed, when its status is asked: the page after it came back empty, and 25 of
    /// the 28 entries would read as the whole history. The second complete reading differs, and
    /// the history is read again.
    #[tokio::test]
    async fn esplora_key_gone_and_back_between_requests_is_read_again() {
        let script =
            elements::Script::from_str("001414fe45f2c2a2b7c00d0940d694a3b6af6c9bf165").unwrap();
        let address =
            elements::Address::from_script(&script, None, Network::Liquid.address_params())
                .unwrap();
        let mut answers = std::collections::HashMap::new();
        answers.insert(
            format!("/address/{address}/txs"),
            vec![esplora_txs(0..25), esplora_txs(0..25)],
        );
        answers.insert(
            format!("/address/{address}/txs/chain/{:064x}", 24),
            vec!["[]".to_string(), esplora_txs(25..28)],
        );
        answers.insert(
            format!("/tx/{:064x}/status", 24),
            vec![r#"{"confirmed":true}"#.to_string()],
        );
        let base = changing_esplora(27281, answers).await;
        let histories = EsploraClient::new(Network::Liquid, &base)
            .get_scripts_history(&[&script])
            .await
            .unwrap();
        assert_eq!(histories[0].len(), 28);
    }

    /// Every request a paged history read makes asks that no cache answer it.
    #[tokio::test]
    async fn a_paged_history_is_read_past_any_cache() {
        use std::sync::{Arc, Mutex};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind(("127.0.0.1", 27282)).await.unwrap();
        let seen: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(vec![]));
        let log = seen.clone();
        let server = tokio::spawn(async move {
            loop {
                let (mut sock, _) = listener.accept().await.unwrap();
                let mut buf = [0u8; 4096];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]).to_lowercase();
                let page: usize = req
                    .split("page=")
                    .nth(1)
                    .and_then(|r| r.split(|c: char| !c.is_ascii_digit()).next())
                    .and_then(|d| d.parse().ok())
                    .unwrap_or(0);
                log.lock().unwrap().push(req.clone());
                let (entries, more) = if page == 0 {
                    ("1,2", true)
                } else {
                    ("3", false)
                };
                let entries: Vec<String> = entries
                    .split(',')
                    .map(|id| {
                        format!(
                            r#"{{"txid":"{:064x}","height":7,"block_hash":null,"block_timestamp":null,"v":0}}"#,
                            id.parse::<u64>().unwrap()
                        )
                    })
                    .collect();
                let body = format!(
                    r#"{{"txs_seen":{{"addresses":[[{}]]}},"page":{page},"tip":null,"has_more":{}}}"#,
                    entries.join(","),
                    if more { r#"["addr"]"# } else { "null" }
                );
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nCache-Control: public, max-age=10\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });
        let history = waterfalls_client("http://127.0.0.1:27282")
            .get_address_history_waterfalls("addr")
            .await
            .unwrap();
        server.abort();
        assert_eq!(ids(&history), vec![1, 2, 3]);
        let seen = seen.lock().unwrap();
        assert_eq!(seen.len(), 4, "two complete readings of two pages");
        assert!(
            seen.iter().all(|r| r.contains("cache-control: no-cache")),
            "{seen:#?}"
        );
    }

    /// The stated limit, pinned: the smallest schedules of changes between requests that make
    /// two agreeing readings return a list the history never was. Each test asserts the wrong
    /// list the reader gives today. This is the limit the documentation states, not what is
    /// wished for: a change to the reader that catches one of them should update the test and the
    /// documentation together.
    #[tokio::test]
    async fn limit_three_changes_with_an_entry_returning_lose_an_entry() {
        use Moved::*;
        // Remove 1 after request 1, put it back after request 2, remove it after request 3.
        let got = read_moving_in_memory(
            &[1, 2, 3, 4, 5],
            &[(1, Removed(0)), (2, Inserted(0, 1)), (3, Removed(0))],
        )
        .await;
        assert_eq!(got, Some(vec![1, 2, 4, 5]), "the stated limit: 3 is lost");
    }

    /// The stated limit, pinned (see above): an entry moved to the end and back.
    #[tokio::test]
    async fn limit_three_changes_moving_an_entry_lose_an_entry() {
        use Moved::*;
        // 1 moved to the end after request 1, back after request 3, to the end after request 4.
        let got = read_moving_in_memory(
            &[1, 2, 3, 4, 5],
            &[
                (1, Removed(0)),
                (1, Inserted(4, 1)),
                (3, Removed(4)),
                (3, Inserted(0, 1)),
                (4, Removed(0)),
                (4, Inserted(4, 1)),
            ],
        )
        .await;
        assert_eq!(
            got,
            Some(vec![1, 2, 4, 5, 1]),
            "the stated limit: 3 is lost"
        );
    }

    /// The stated limit, pinned (see above): four changes with entries that never come back.
    #[tokio::test]
    async fn limit_four_changes_with_new_entries_lose_an_entry() {
        use Moved::*;
        // Insert 100 at 1 after request 1, remove it after 2; insert 101 at 1 after 4, remove it
        // after 5.
        let got = read_moving_in_memory(
            &[1, 2, 3, 4, 5],
            &[
                (1, Inserted(1, 100)),
                (2, Removed(1)),
                (4, Inserted(1, 101)),
                (5, Removed(1)),
            ],
        )
        .await;
        assert_eq!(
            got,
            Some(vec![1, 2, 2, 3, 5]),
            "the stated limit: 4 is lost"
        );
    }

    /// The stated limit, pinned (see above): the last entry lost.
    #[tokio::test]
    async fn limit_three_changes_lose_the_last_entry() {
        use Moved::*;
        // Remove 1 after request 2, put it back after request 3, remove an entry before 5
        // (the first) after request 5.
        let got = read_moving_in_memory(
            &[1, 2, 3, 4, 5],
            &[(2, Removed(0)), (3, Inserted(0, 1)), (5, Removed(0))],
        )
        .await;
        assert_eq!(got, Some(vec![1, 2, 3, 4]), "the stated limit: 5 is lost");
    }

    /// A Waterfalls history of seven confirmed entries (four pages) whose page 0 carries the
    /// unconfirmed entries the server appends there, read with `unconfirmed(request)` giving the
    /// unconfirmed ids page 0 shows at that request: the list and the number of requests.
    async fn read_with_unconfirmed(unconfirmed: &dyn Fn(u64) -> Vec<u64>) -> (Vec<u64>, u64) {
        use std::cell::Cell;
        let confirmed: Vec<u64> = (1..=7).collect();
        let asked = Cell::new(0u64);
        let entry = |id: u64, height: i32| crate::clients::History {
            txid: elements::Txid::from_str(&format!("{id:064x}")).unwrap(),
            height,
            block_hash: None,
            block_timestamp: None,
            v: 0,
        };
        let fetch = |page: u16| {
            asked.set(asked.get() + 1);
            let page = page as usize;
            let mut entries: Vec<crate::clients::History> = confirmed
                .iter()
                .skip(page * 2)
                .take(2)
                .map(|id| entry(*id, 7))
                .collect();
            if page == 0 {
                entries.extend(unconfirmed(asked.get()).into_iter().map(|id| entry(id, 0)));
            }
            let more = confirmed.len() > page * 2 + 2;
            std::future::ready(Ok((entries, more)))
        };
        let history = super::agreed_paged_history(&fetch, &|_| std::future::ready(()), "addr")
            .await
            .unwrap();
        (ids(&history), asked.get())
    }

    /// Unconfirmed entries that only arrive (one more at every request) cost no restart: one
    /// double reading of four pages, eight requests, with the later reading's entries.
    #[tokio::test]
    async fn unconfirmed_arrivals_on_page_zero_cost_no_restart() {
        let (got, asked) =
            read_with_unconfirmed(&|request| (1001..=1000 + request).collect()).await;
        assert_eq!(asked, 8, "one double reading of four pages");
        assert_eq!(got, vec![1, 2, 1001, 1002, 1003, 1004, 1005, 3, 4, 5, 6, 7]);
    }

    /// An unconfirmed entry replaced by another between the readings (the first gone from the
    /// second) costs one restart, then the readings agree: sixteen requests.
    #[tokio::test]
    async fn an_unconfirmed_replacement_costs_one_restart() {
        let (got, asked) = read_with_unconfirmed(&|request| {
            if request < 5 {
                vec![1001]
            } else {
                vec![2001]
            }
        })
        .await;
        assert_eq!(asked, 16, "one restart, then one double reading");
        assert_eq!(got, vec![1, 2, 2001, 3, 4, 5, 6, 7]);
    }

    /// An entry confirmed between the two readings whose block is then reorganised away (back
    /// in the mempool) after the second reading's first page: the second reading lacks it on any
    /// page and does not contain the first, so the history is read again, and the list keeps the
    /// entry. History c[1, 2, 3] m[50], two a page.
    #[tokio::test]
    async fn a_confirmation_then_its_reorganisation_keeps_the_entry() {
        use std::cell::RefCell;
        // (confirmed, mempool, requests answered)
        let state = RefCell::new((vec![1u64, 2, 3], vec![50u64], 0usize));
        let entry = |id: u64, height: i32| crate::clients::History {
            txid: elements::Txid::from_str(&format!("{id:064x}")).unwrap(),
            height,
            block_hash: None,
            block_timestamp: None,
            v: 0,
        };
        let fetch = |page: u16| {
            let mut st = state.borrow_mut();
            let page = page as usize;
            let mut entries: Vec<crate::clients::History> =
                st.0.iter()
                    .skip(page * 2)
                    .take(2)
                    .map(|id| entry(*id, 7))
                    .collect();
            if page == 0 {
                entries.extend(st.1.iter().map(|id| entry(*id, 0)));
            }
            let more = st.0.len() > page * 2 + 2;
            st.2 += 1;
            match st.2 {
                // 50 confirmed after request 2
                2 => {
                    let mined = st.1.remove(0);
                    st.0.push(mined);
                }
                // its block reorganised away after request 3
                3 => {
                    let back = st.0.pop().unwrap();
                    st.1.push(back);
                }
                _ => {}
            }
            std::future::ready(Ok((entries, more)))
        };
        let got = super::agreed_paged_history(&fetch, &|_| std::future::ready(()), "addr")
            .await
            .unwrap();
        assert!(ids(&got).contains(&50), "{:?}", ids(&got));
        assert_eq!(ids(&got), vec![1, 2, 50, 3]);
    }

    /// The stated limit of three block events, pinned: history c[1, 2, 3, 4, 5] m[50], two a
    /// page. The newest block is reorganised away after request 1 (5 back in the mempool), 5 is
    /// mined again after request 2, and its block is reorganised away again after request 3. The
    /// two readings agree and the list lacks 5, an entry confirmed at the start and in the
    /// mempool at the end. No entry confirmed throughout is lost.
    #[tokio::test]
    async fn three_block_events_can_lose_an_entry() {
        use std::cell::RefCell;
        // (confirmed, mempool, requests answered)
        let state = RefCell::new((vec![1u64, 2, 3, 4, 5], vec![50u64], 0usize));
        let entry = |id: u64, height: i32| crate::clients::History {
            txid: elements::Txid::from_str(&format!("{id:064x}")).unwrap(),
            height,
            block_hash: None,
            block_timestamp: None,
            v: 0,
        };
        let fetch = |page: u16| {
            let mut st = state.borrow_mut();
            let page = page as usize;
            let mut entries: Vec<crate::clients::History> =
                st.0.iter()
                    .skip(page * 2)
                    .take(2)
                    .map(|id| entry(*id, 7))
                    .collect();
            if page == 0 {
                entries.extend(st.1.iter().map(|id| entry(*id, 0)));
            }
            let more = st.0.len() > page * 2 + 2;
            st.2 += 1;
            match st.2 {
                // the newest block reorganised away: 5 back in the mempool
                1 | 3 => {
                    let back = st.0.pop().unwrap();
                    st.1.push(back);
                }
                // 5 mined again
                2 => {
                    let at = st.1.iter().position(|id| *id == 5).unwrap();
                    let mined = st.1.remove(at);
                    st.0.push(mined);
                }
                _ => {}
            }
            std::future::ready(Ok((entries, more)))
        };
        let got = super::agreed_paged_history(&fetch, &|_| std::future::ready(()), "addr")
            .await
            .unwrap();
        assert_eq!(
            ids(&got),
            vec![1, 2, 50, 3, 4],
            "the stated limit: 5 is lost"
        );
        assert_eq!(
            state.borrow().1,
            vec![50, 5],
            "5 is in the mempool at the end"
        );
    }

    /// An Esplora answer of unconfirmed transactions before the confirmed ones, `confirmed` the
    /// ids of the confirmed ones.
    fn esplora_txs_with_unconfirmed(
        unconfirmed: &[u32],
        confirmed: std::ops::Range<u32>,
    ) -> String {
        let mut txs: Vec<String> = unconfirmed
            .iter()
            .map(|i| format!(r#"{{"txid":"{i:064x}","status":{{"confirmed":false}}}}"#))
            .collect();
        txs.extend(confirmed.map(|i| {
            format!(
                r#"{{"txid":"{:064x}","status":{{"confirmed":true,"block_height":{}}}}}"#,
                i,
                1000 - i
            )
        }));
        format!("[{}]", txs.join(","))
    }

    /// A busy Esplora address (28 confirmed transactions, and unconfirmed ones that are
    /// different at every request) beside a quiet one: the scan reads both, the busy one in one
    /// double reading with the later reading's unconfirmed transaction.
    #[tokio::test]
    async fn a_busy_esplora_address_beside_a_quiet_one_is_read() {
        let busy =
            elements::Script::from_str("001414fe45f2c2a2b7c00d0940d694a3b6af6c9bf165").unwrap();
        let quiet =
            elements::Script::from_str("0014aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa").unwrap();
        let params = Network::Liquid.address_params();
        let busy_address = elements::Address::from_script(&busy, None, params).unwrap();
        let quiet_address = elements::Address::from_script(&quiet, None, params).unwrap();
        let mut answers = std::collections::HashMap::new();
        answers.insert(
            format!("/address/{busy_address}/txs"),
            (900..910)
                .map(|last| esplora_txs_with_unconfirmed(&(900..=last).collect::<Vec<_>>(), 0..25))
                .collect::<Vec<_>>(),
        );
        answers.insert(
            format!("/address/{busy_address}/txs/chain/{:064x}", 24),
            vec![esplora_txs(25..28)],
        );
        answers.insert(
            format!("/tx/{:064x}/status", 24),
            vec![r#"{"confirmed":true}"#.to_string()],
        );
        answers.insert(
            format!("/address/{quiet_address}/txs"),
            vec![esplora_txs(50..53)],
        );
        let base = changing_esplora(27283, answers).await;
        let histories = EsploraClient::new(Network::Liquid, &base)
            .get_scripts_history(&[&busy, &quiet])
            .await
            .unwrap();
        assert_eq!(histories[0].len(), 30);
        let busy_ids = ids(&histories[0]);
        assert!(
            busy_ids.contains(&900) && busy_ids.contains(&901),
            "the later reading's unconfirmed entries"
        );
        assert_eq!(histories[1].len(), 3);
    }

    /// An Esplora unconfirmed transaction replaced by another between the readings costs one
    /// restart, then the readings agree on the replacement.
    #[tokio::test]
    async fn an_esplora_unconfirmed_replacement_costs_one_restart() {
        let script =
            elements::Script::from_str("001414fe45f2c2a2b7c00d0940d694a3b6af6c9bf165").unwrap();
        let address =
            elements::Address::from_script(&script, None, Network::Liquid.address_params())
                .unwrap();
        let mut answers = std::collections::HashMap::new();
        answers.insert(
            format!("/address/{address}/txs"),
            vec![
                esplora_txs_with_unconfirmed(&[900], 0..25),
                esplora_txs_with_unconfirmed(&[901], 0..25),
            ],
        );
        answers.insert(
            format!("/address/{address}/txs/chain/{:064x}", 24),
            vec![esplora_txs(25..28)],
        );
        answers.insert(
            format!("/tx/{:064x}/status", 24),
            vec![r#"{"confirmed":true}"#.to_string()],
        );
        let base = changing_esplora(27290, answers).await;
        let histories = EsploraClient::new(Network::Liquid, &base)
            .get_scripts_history(&[&script])
            .await
            .unwrap();
        let got = ids(&histories[0]);
        assert_eq!(got.len(), 29);
        assert!(got.contains(&901) && !got.contains(&900));
    }

    /// A confirmed change between the two readings still restarts: the first reading has the
    /// confirmed transactions 0..28, the second 1..28 (one reorganised away); the history is
    /// read again and the agreeing 27 are returned.
    #[tokio::test]
    async fn a_confirmed_change_between_esplora_readings_restarts() {
        let (script, address) = (
            elements::Script::from_str("001414fe45f2c2a2b7c00d0940d694a3b6af6c9bf165").unwrap(),
            elements::Address::from_script(
                &elements::Script::from_str("001414fe45f2c2a2b7c00d0940d694a3b6af6c9bf165")
                    .unwrap(),
                None,
                Network::Liquid.address_params(),
            )
            .unwrap(),
        );
        let mut answers = std::collections::HashMap::new();
        answers.insert(
            format!("/address/{address}/txs"),
            vec![esplora_txs(0..25), esplora_txs(1..26)],
        );
        answers.insert(
            format!("/address/{address}/txs/chain/{:064x}", 24),
            vec![esplora_txs(25..28)],
        );
        answers.insert(
            format!("/address/{address}/txs/chain/{:064x}", 25),
            vec![esplora_txs(26..28)],
        );
        for key in [24u32, 25] {
            answers.insert(
                format!("/tx/{key:064x}/status"),
                vec![r#"{"confirmed":true}"#.to_string()],
            );
        }
        let base = changing_esplora(27284, answers).await;
        let histories = EsploraClient::new(Network::Liquid, &base)
            .get_scripts_history(&[&script])
            .await
            .unwrap();
        assert_eq!(histories[0].len(), 27);
        assert!(!ids(&histories[0]).contains(&0));
    }

    /// A history that never settles ends in an error of its own kind, which an app can tell from
    /// a network failure.
    #[tokio::test]
    async fn a_history_that_keeps_changing_is_an_error_of_its_own_kind() {
        let moves = (1..=1_000)
            .map(|n| (n, Moved::Inserted(0, 20_000 + n as u64)))
            .collect();
        let (base, _) = moving_waterfalls(27285, "addr", vec![1, 2, 3, 4], moves).await;
        let err = waterfalls_client(&base)
            .get_address_history_waterfalls("addr")
            .await
            .unwrap_err();
        assert!(
            matches!(err, crate::Error::HistoryKeptChanging { .. }),
            "{err:?}"
        );
    }

    /// The Waterfalls batch request (`get_scripts_history`) follows an address whose history
    /// goes on past its answer: the whole history of five entries, not the first page.
    #[tokio::test]
    async fn the_waterfalls_batch_path_follows_a_long_history() {
        let script =
            elements::Script::from_str("001414fe45f2c2a2b7c00d0940d694a3b6af6c9bf165").unwrap();
        let address = elements::Address::from_script(
            &script,
            None,
            Network::default_regtest().address_params(),
        )
        .unwrap()
        .to_string();
        let log = std::sync::Arc::new(std::sync::Mutex::new(vec![]));
        let (base, _) = moving_waterfalls_for(
            27286,
            address,
            vec![1, 2, 3, 4, 5],
            vec![],
            None,
            Some(log.clone()),
        )
        .await;
        let histories = waterfalls_client(&base)
            .get_scripts_history(&[&script])
            .await
            .unwrap();
        assert_eq!(ids(&histories[0]), vec![1, 2, 3, 4, 5]);
        // The batch request, like the address pages after it, asks not to be answered from a
        // cache: a cached answer saying nothing follows would cut the history short.
        let seen = log.lock().unwrap();
        assert!(
            seen.iter().any(|r| !r.contains("page=")),
            "the batch request"
        );
        assert!(
            seen.iter().all(|r| r.contains("cache-control: no-cache")),
            "{seen:#?}"
        );
    }

    /// An Esplora server that answers the next page with the same full page: the reading ends
    /// with an error instead of asking for that page for ever.
    #[tokio::test]
    async fn an_esplora_page_that_brings_nothing_new_ends_the_reading() {
        let script =
            elements::Script::from_str("001414fe45f2c2a2b7c00d0940d694a3b6af6c9bf165").unwrap();
        let address =
            elements::Address::from_script(&script, None, Network::Liquid.address_params())
                .unwrap();
        let mut answers = std::collections::HashMap::new();
        answers.insert(format!("/address/{address}/txs"), vec![esplora_txs(0..25)]);
        answers.insert(
            format!("/address/{address}/txs/chain/{:064x}", 24),
            vec![esplora_txs(0..25)],
        );
        let base = changing_esplora(27287, answers).await;
        let err = tokio::time::timeout(
            std::time::Duration::from_secs(20),
            EsploraClient::new(Network::Liquid, &base).get_scripts_history(&[&script]),
        )
        .await
        .expect("the reading ends")
        .unwrap_err()
        .to_string();
        assert!(err.contains("brings nothing new"), "{err}");
    }

    /// An Esplora history of more pages than the reader may take ends with an error: here a cap
    /// of 3 pages against a server with five full pages.
    #[tokio::test]
    async fn an_esplora_history_past_the_page_cap_is_refused() {
        let script =
            elements::Script::from_str("001414fe45f2c2a2b7c00d0940d694a3b6af6c9bf165").unwrap();
        let address =
            elements::Address::from_script(&script, None, Network::Liquid.address_params())
                .unwrap();
        let mut answers = std::collections::HashMap::new();
        answers.insert(format!("/address/{address}/txs"), vec![esplora_txs(0..25)]);
        for k in 0..4u32 {
            answers.insert(
                format!("/address/{address}/txs/chain/{:064x}", 24 + 25 * k),
                vec![esplora_txs(25 * (k + 1)..25 * (k + 2))],
            );
        }
        answers.insert(
            format!("/address/{address}/txs/chain/{:064x}", 124),
            vec!["[]".to_string()],
        );
        answers.insert(
            format!("/tx/{:064x}/status", 124),
            vec![r#"{"confirmed":true}"#.to_string()],
        );
        let base = changing_esplora(27288, answers).await;
        let client = EsploraClient::new(Network::Liquid, &base);
        let err = client
            .read_address_history_esplora(&address, 3)
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("more than 3 pages"), "{err}");
        let whole = client
            .read_address_history_esplora(&address, super::MAX_ESPLORA_PAGES)
            .await
            .unwrap()
            .unwrap()
            .concat();
        assert_eq!(whole.len(), 125);
    }

    /// In a descriptor scan, the descriptor request that gives an address's first page asks not
    /// to be answered from a cache, like every other request of the reading.
    #[tokio::test]
    async fn the_descriptor_request_asks_past_any_cache() {
        let desc: crate::WolletDescriptor = "ct(slip77(ac53739ddde9fdf6bba3dbc51e989b09aa8c9cdce7b7d7eddd49cec86ddf71f7),elwpkh([93970d14/84'/1'/0']tpubDC3BrFCCjXq4jAceV8k6UACxDDJCFb1eb7R7BiKYUGZdNagEhNfJoYtUrRdci9JFs1meiGGModvmNm8PrqkrEjJ6mpt6gA1DRNU8vu7GqXH/<0;1>/*))#u0y4axgs".parse().unwrap();
        let wollet = crate::WolletBuilder::new(Network::default_regtest(), desc.clone())
            .build()
            .unwrap();
        let address = wollet
            .address(Some(0))
            .unwrap()
            .address()
            .to_unconfidential()
            .to_string();
        let singles: Vec<String> = desc
            .bitcoin_descriptor_without_key_origin()
            .unwrap()
            .parse::<elements_miniscript::Descriptor<elements_miniscript::DescriptorPublicKey>>()
            .unwrap()
            .into_single_descriptors()
            .unwrap()
            .iter()
            .map(|d| d.to_string())
            .collect();
        let log = std::sync::Arc::new(std::sync::Mutex::new(vec![]));
        let (base, _) = moving_waterfalls_for(
            27289,
            address,
            vec![1, 2, 3, 4],
            vec![],
            Some([singles[0].clone(), singles[1].clone()]),
            Some(log.clone()),
        )
        .await;
        let mut client = waterfalls_client(&base);
        client.avoid_encryption();
        client
            .get_history_waterfalls(&desc, &wollet, 0)
            .await
            .unwrap();
        let seen = log.lock().unwrap();
        assert!(seen.iter().any(|r| r.contains("descriptor=")));
        assert!(
            seen.iter().all(|r| r.contains("cache-control: no-cache")),
            "{seen:#?}"
        );
    }

    /// A descriptor scan whose address has a long history and one unconfirmed entry on page 0
    /// of the descriptor's answer, gone before the address is read again: every confirmed entry
    /// is in the scan's data, and the gone entry is not. History c[1..5] m[50], two a page; 50
    /// leaves after request 1 (the descriptor's answer).
    #[tokio::test]
    async fn a_descriptor_scan_keeps_every_confirmed_entry_when_page_zero_changes() {
        use std::sync::{Arc, Mutex};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let desc: crate::WolletDescriptor = "ct(slip77(ac53739ddde9fdf6bba3dbc51e989b09aa8c9cdce7b7d7eddd49cec86ddf71f7),elwpkh([93970d14/84'/1'/0']tpubDC3BrFCCjXq4jAceV8k6UACxDDJCFb1eb7R7BiKYUGZdNagEhNfJoYtUrRdci9JFs1meiGGModvmNm8PrqkrEjJ6mpt6gA1DRNU8vu7GqXH/<0;1>/*))#u0y4axgs".parse().unwrap();
        let wollet = crate::WolletBuilder::new(Network::default_regtest(), desc.clone())
            .build()
            .unwrap();
        let address = wollet
            .address(Some(0))
            .unwrap()
            .address()
            .to_unconfidential()
            .to_string();
        let singles: Vec<String> = desc
            .bitcoin_descriptor_without_key_origin()
            .unwrap()
            .parse::<elements_miniscript::Descriptor<elements_miniscript::DescriptorPublicKey>>()
            .unwrap()
            .into_single_descriptors()
            .unwrap()
            .iter()
            .map(|d| d.to_string())
            .collect();
        // (confirmed, mempool, requests answered)
        let state = Arc::new(Mutex::new((vec![1u64, 2, 3, 4, 5], vec![50u64], 0usize)));
        let listener = TcpListener::bind(("127.0.0.1", 27291)).await.unwrap();
        let served = state.clone();
        let server = tokio::spawn(async move {
            loop {
                let (mut sock, _) = listener.accept().await.unwrap();
                let mut buf = [0u8; 4096];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]).to_string();
                let page: usize = req
                    .split("page=")
                    .nth(1)
                    .and_then(|r| r.split(|c: char| !c.is_ascii_digit()).next())
                    .and_then(|d| d.parse().ok())
                    .unwrap_or(0);
                let body = {
                    let mut st = served.lock().unwrap();
                    let line = |id: &u64, height: i32| {
                        format!(
                            r#"{{"txid":"{id:064x}","height":{height},"block_hash":null,"block_timestamp":null,"v":0}}"#
                        )
                    };
                    let descriptor = req.contains("descriptor=");
                    let p = if descriptor { 0 } else { page };
                    let mut entries: Vec<String> =
                        st.0.iter()
                            .skip(p * 2)
                            .take(2)
                            .map(|id| line(id, 7))
                            .collect();
                    if p == 0 {
                        entries.extend(st.1.iter().map(|id| line(id, 0)));
                    }
                    let has_more = if st.0.len() > p * 2 + 2 {
                        format!(r#"["{address}"]"#)
                    } else {
                        "null".to_string()
                    };
                    let body = if descriptor {
                        format!(
                            r#"{{"txs_seen":{{"{}":[[{}]],"{}":[[]]}},"page":0,"tip":null,"has_more":{has_more}}}"#,
                            singles[0],
                            entries.join(","),
                            singles[1]
                        )
                    } else {
                        format!(
                            r#"{{"txs_seen":{{"addresses":[[{}]]}},"page":{page},"tip":null,"has_more":{has_more}}}"#,
                            entries.join(",")
                        )
                    };
                    st.2 += 1;
                    if st.2 == 1 {
                        st.1.clear();
                    }
                    body
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });
        let mut client = waterfalls_client("http://127.0.0.1:27291");
        client.avoid_encryption();
        let data = client
            .get_history_waterfalls(&desc, &wollet, 0)
            .await
            .unwrap();
        server.abort();
        let mut got: Vec<u64> = data
            .txid_height
            .keys()
            .map(|t| u64::from_str_radix(&t.to_string()[48..], 16).unwrap())
            .collect();
        got.sort();
        assert_eq!(
            got,
            vec![1, 2, 3, 4, 5],
            "every confirmed entry, and not the gone one"
        );
    }
}
