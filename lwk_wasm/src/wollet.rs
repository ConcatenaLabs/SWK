use crate::blockdata::asset_id::AssetIds;
use crate::{
    AddressResult, Balance, Error, Network, Pset, PsetDetails, Transaction, TxBuilder, Txid,
    Update, WalletTx, WalletTxOut, WolletDescriptor,
};
use lwk_jade::derivation_path_to_vec;
use lwk_wollet::elements::pset::PartiallySignedTransaction;
use lwk_wollet::elements_miniscript::ForEachKey;
use wasm_bindgen::prelude::*;

/// A coin of the staking key, as `Wollet.stakingKeyCoins()` returns it.
#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
struct StakingKeyCoinJs {
    txid: String,
    vout: u32,
    asset: String,
    value: String,
    height: Option<u32>,
    confidential: bool,
    coinbase: bool,
    blocks_to_spend: u32,
    spendable: bool,
}

/// A watch-only wallet defined by a CT descriptor.
#[wasm_bindgen]
pub struct Wollet {
    inner: lwk_wollet::Wollet,
}

impl From<lwk_wollet::Wollet> for Wollet {
    fn from(inner: lwk_wollet::Wollet) -> Self {
        Self { inner }
    }
}

impl AsRef<lwk_wollet::Wollet> for Wollet {
    fn as_ref(&self) -> &lwk_wollet::Wollet {
        &self.inner
    }
}

impl AsMut<lwk_wollet::Wollet> for Wollet {
    fn as_mut(&mut self) -> &mut lwk_wollet::Wollet {
        &mut self.inner
    }
}

#[wasm_bindgen]
impl Wollet {
    /// Create a `Wollet`
    ///
    /// `stakingPublicKey`, when given, is the wallet's staking key
    /// (`Signer.stakerPublicKey()`, 33-byte compressed hex). The wallet then
    /// tracks that key's address as part of itself: a scan reads it, its coins
    /// (a pool's payouts, block rewards, the coin of a join that did not finish,
    /// anything paid to it) count in `balance()`, and every transaction built
    /// with `TxBuilder.finish(wollet)` may spend them, signed by `Signer.sign`
    /// like any other input. The descriptor must carry its key origin, which
    /// names the master fingerprint the key is under.
    ///
    /// `coinbaseMaturity`, when given, is the chain's coinbase maturity in
    /// blocks. The kit knows the Sequentia testnet's (1,000, by its genesis)
    /// and mainnet's (1,000, by its `bc`/`sqb` addresses), and gives any other
    /// network 100. Pass the figure on a custom chain started with
    /// `-con_coinbase_maturity`, and on a custom chain that uses the mainnet's
    /// address prefixes, or block rewards count before the chain lets them be
    /// spent, or after.
    ///
    /// Take `stakingPublicKey` from the wallet's own signer and nowhere else
    /// (`Signer.stakerPublicKey()`), and check it with `checkStakingKey(signer)`.
    #[wasm_bindgen(constructor)]
    pub fn new(
        network: &Network,
        descriptor: &WolletDescriptor,
        staking_public_key: Option<String>,
        coinbase_maturity: Option<u32>,
    ) -> Result<Wollet, Error> {
        let mut builder = lwk_wollet::WolletBuilder::new(network.into(), descriptor.into());
        if let Some(key) = staking_public_key {
            builder = builder.with_staking_key(&key);
        }
        if let Some(blocks) = coinbase_maturity {
            builder = builder.with_coinbase_maturity(blocks);
        }
        let inner = builder.build()?;
        Ok(Self { inner })
    }

    pub(crate) fn inner(&self) -> &lwk_wollet::Wollet {
        &self.inner
    }

    /// Get a wallet address with the correspondong derivation index
    ///
    /// If Some return the address at the given index,
    /// otherwise the last unused address.
    pub fn address(&self, index: Option<u32>) -> Result<AddressResult, Error> {
        let address_result = self.inner.address(index)?;
        Ok(address_result.into())
    }

    /// Return the [ELIP152](https://github.com/ElementsProject/ELIPs/blob/main/elip-0152.mediawiki) deterministic wallet identifier.
    pub fn dwid(&self) -> Result<String, Error> {
        Ok(self
            .inner
            .wollet_descriptor()
            .dwid(Network::from(self.inner.network()).into())?)
    }

    /// Get the full derivation path for an address
    ///
    /// Note: will be removed once we add the full path to lwk_wollet::AddressResult
    #[wasm_bindgen(js_name = addressFullPath)]
    pub fn address_full_path(&self, index: u32) -> Result<Vec<u32>, Error> {
        // TODO we should add the full path to lwk_wollet::AddressResult

        let definite_desc = self
            .inner
            .wollet_descriptor()
            .definite_descriptor(lwk_wollet::Chain::External, index)?;
        let mut full_path: Vec<u32> = vec![];
        definite_desc.for_each_key(|k| {
            if let Some(path) = k.full_derivation_path() {
                full_path = derivation_path_to_vec(&path);
            }

            true
        });

        Ok(full_path)
    }

    /// Apply an update containing blockchain data
    ///
    /// To update the wallet you need to first obtain the blockchain data relevant for the wallet.
    /// This can be done using a `full_scan()`, which
    /// returns an `Update` that contains new transaction and other data relevant for the
    /// wallet.
    /// The update must then be applied to the `Wollet` so that wollet methods such as
    /// `balance()` or `transactions()` include the new data.
    ///
    /// However getting blockchain data involves network calls, so between the full scan start and
    /// when the update is applied it might elapse a significant amount of time.
    /// In that interval, applying any update, or any transaction using `apply_transaction()`,
    /// will cause this function to return a `Error::UpdateOnDifferentStatus`.
    /// Callers should either avoid applying updates and transactions, or they can catch the error
    /// and wait for a new full scan to be completed and applied.
    #[wasm_bindgen(js_name = applyUpdate)]
    pub fn apply_update(&mut self, update: &Update) -> Result<(), Error> {
        Ok(self.inner.apply_update(update.into())?)
    }

    /// Apply a transaction to the wallet state
    ///
    /// Wallet transactions are normally obtained using a `full_scan()`
    /// and applying the result with `apply_update()`. However a
    /// full scan involves network calls and it can take a significant amount of time.
    ///
    /// If the caller does not want to wait for a full scan containing the transaction, it can
    /// apply the transaction to the wallet state using this function.
    ///
    /// Applying a transaction the wallet already holds changes nothing: it keeps its confirmation
    /// height, and its outputs stay spent or unspent as they were. An output of a new transaction
    /// that a transaction the wallet holds (confirmed or not) already spends stays spent.
    ///
    /// Note: if this transaction is *not* returned by a next full scan, after `apply_update()` it will disappear from the
    /// transactions list, will not be included in balance computations, and by the remaining
    /// wollet methods.
    ///
    /// Calling this method, might cause `apply_update()` to fail with a
    /// `Error::UpdateOnDifferentStatus`, make sure to either avoid it or handle the error properly.
    #[wasm_bindgen(js_name = applyTransaction)]
    pub fn apply_transaction(&mut self, tx: &Transaction) -> Result<Balance, Error> {
        Ok(self.inner.apply_transaction(tx.clone().into())?.into())
    }

    /// Get the wallet balance for each assets
    pub fn balance(&self) -> Result<Balance, Error> {
        let balance = self.inner.balance()?;
        Ok(balance.into())
    }

    /// Get the asset identifiers owned by the wallet
    #[wasm_bindgen(js_name = assetsOwned)]
    pub fn assets_owned(&self) -> Result<AssetIds, Error> {
        Ok(self.inner.assets_owned()?.into())
    }

    /// Get the wallet transactions, sorted by height descending, then txid descending with unconfirmed first
    pub fn transactions(&self) -> Result<Vec<WalletTx>, Error> {
        self.transactions_paginated(0, u32::MAX)
    }

    /// Get the wallet transactions with pagination sorted by height descending, then txid descending with unconfirmed first
    #[wasm_bindgen(js_name = transactionsPaginated)]
    pub fn transactions_paginated(&self, offset: u32, limit: u32) -> Result<Vec<WalletTx>, Error> {
        Ok(self
            .inner
            .transactions_paginated(offset as usize, limit as usize)?
            .into_iter()
            .map(Into::into)
            .collect())
    }

    /// Get the unspent transaction outputs on the descriptor's addresses.
    ///
    /// The staking key's coins are not listed (`stakingKeyCoins()` lists them):
    /// a caller that signs a listed coin itself from `extInt()` and
    /// `wildcardIndex()` would derive the wrong key for one of them.
    /// `spendableUtxos()` lists what `balance()` counts.
    pub fn utxos(&self) -> Result<Vec<WalletTxOut>, Error> {
        Ok(self.inner.utxos()?.into_iter().map(Into::into).collect())
    }

    /// Get all the transaction outputs on the descriptor's addresses, both spent and unspent
    pub fn txos(&self) -> Result<Vec<WalletTxOut>, Error> {
        Ok(self.inner.txos()?.into_iter().map(Into::into).collect())
    }

    /// The coins the next block may see spent, which `balance()` counts and
    /// `TxBuilder.finish(wollet)` selects from: the descriptor's and the staking
    /// key's, less any immature coinbase output. Largest first. Sign them only
    /// through `Signer.sign`.
    #[wasm_bindgen(js_name = spendableUtxos)]
    pub fn spendable_utxos(&self) -> Result<Vec<WalletTxOut>, Error> {
        Ok(self
            .inner
            .spendable_utxos()?
            .into_iter()
            .map(Into::into)
            .collect())
    }

    /// Every unspent coin of the staking key, as plain objects
    /// `{ txid, vout, asset, value, height, confidential, coinbase,
    /// blocksToSpend, spendable }`: `value` is a decimal string of atoms,
    /// `height` is null while unconfirmed, `blocksToSpend` counts the blocks
    /// before an immature coinbase may be spent, and `spendable` is whether
    /// `balance()` counts it. Empty for a wallet built without a staking key.
    ///
    /// A coin that can fund a record (`buildDelegationCreateTx`) is one whose
    /// asset is the Sequence token, which is not confidential and is spendable.
    #[wasm_bindgen(js_name = stakingKeyCoins)]
    pub fn staking_key_coins(&self) -> Result<JsValue, Error> {
        let coins: Vec<StakingKeyCoinJs> = self
            .inner
            .staking_key_coins()?
            .into_iter()
            .map(|c| StakingKeyCoinJs {
                txid: c.outpoint.txid.to_string(),
                vout: c.outpoint.vout,
                asset: c.asset.to_string(),
                value: c.value.to_string(),
                height: c.height,
                confidential: c.confidential,
                coinbase: c.coinbase,
                blocks_to_spend: c.blocks_to_spend,
                spendable: c.spendable,
            })
            .collect();
        Ok(serde_wasm_bindgen::to_value(&coins)?)
    }

    /// Fails unless the wallet's staking key is `signer`'s own (`m/2/0` under
    /// its master key). A wrong key would have the wallet count coins its
    /// signer cannot spend.
    #[wasm_bindgen(js_name = checkStakingKey)]
    pub fn check_staking_key(&self, signer: &crate::Signer) -> Result<(), Error> {
        Ok(self.inner.check_staking_key(&signer.inner)?)
    }

    /// The staking key's script (its `P2WPKH`), or undefined for a wallet
    /// built without one.
    #[wasm_bindgen(js_name = stakingKeyScript)]
    pub fn staking_key_script(&self) -> Option<crate::Script> {
        self.inner.staking_key_script().map(Into::into)
    }

    /// Sequentia: build an opt-in-RBF *fee bump* for an unconfirmed transaction — re-pins the
    /// original wallet inputs and re-adds the *same* recipients (the same payment, higher fee).
    /// Chain a higher `feeRate` and, to pay the bump in a non-policy asset, `feeAsset(asset, rate)`
    /// (any accepted asset — no asset is privileged), then `finish(wollet)`.
    #[wasm_bindgen(js_name = bumpFeeOf)]
    pub fn bump_fee_of(&self, txid: &Txid) -> Result<TxBuilder, Error> {
        Ok(self.inner.bump_fee_of(txid.into())?.into())
    }

    /// Sequentia: build an opt-in-RBF *replace* of an unconfirmed transaction — re-pins the original
    /// inputs (so it conflicts per BIP125) but leaves the recipients empty for the caller to set
    /// anew (a different address, asset, or amount). Add new recipients, a higher `feeRate`,
    /// optionally `feeAsset(asset, rate)`, then `finish(wollet)`. Use to *correct* a payment;
    /// `bumpFeeOf` merely outbids the same one.
    #[wasm_bindgen(js_name = replaceTxOf)]
    pub fn replace_tx_of(&self, txid: &Txid) -> Result<TxBuilder, Error> {
        Ok(self.inner.replace_tx_of(txid.into())?.into())
    }

    /// Sequentia: build a child-pays-for-parent rescue for a parent stuck on too low a fee. Pins an
    /// unconfirmed wallet output of the parent (the link) but keeps coin selection on, so you fund a
    /// high fee in any *producer-accepted* asset (default the policy asset) — not the pinned
    /// output's asset. Chain `feeRate` (see `cpfpSuggestedFeerate`) and, for a non-policy fee asset,
    /// `feeAsset(asset, rate)`, then `finish(wollet)`. CPFP cannot rescue a wrong-fee-asset
    /// stranding (use `replaceTxOf`).
    #[wasm_bindgen(js_name = cpfpOf)]
    pub fn cpfp_of(&self, txid: &Txid) -> Result<TxBuilder, Error> {
        Ok(self.inner.cpfp_of(txid.into())?.into())
    }

    /// Sequentia: a conservative child `feeRate` (sat/kvb) that lifts the {parent, child} package to
    /// `targetFeerate` (sat/kvb), sized from the parent's vsize. Pass to `feeRate` on the `cpfpOf`
    /// builder.
    #[wasm_bindgen(js_name = cpfpSuggestedFeerate)]
    pub fn cpfp_suggested_feerate(&self, txid: &Txid, target_feerate: f32) -> Result<f32, Error> {
        Ok(self
            .inner
            .cpfp_suggested_feerate(txid.into(), target_feerate)?)
    }

    /// Finalize and consume the given PSET, returning the finalized one
    pub fn finalize(&self, pset: Pset) -> Result<Pset, Error> {
        let mut pset: PartiallySignedTransaction = pset.into();
        self.inner.finalize(&mut pset)?;
        Ok(pset.into())
    }

    /// Get the PSET details with respect to the wallet.
    ///
    /// For a transaction this wallet built (`TxBuilder.finish(wollet)`) only.
    /// A transaction built by anyone else (a site, a counterparty) is read by
    /// the signing-approval reading, never by this one.
    ///
    /// Every input is looked up by its outpoint in the wallet's records
    /// first; a coin the wallet holds is read at the record. It throws when an
    /// input presents a held coin differently from the record ("describes
    /// this wallet's coin ... differently from the wallet's records"), when
    /// an input on the wallet's address spends a coin not yet scanned ("a
    /// coin at your address ... is not in this wallet's records yet: update
    /// and try again": scan, then read again), with the same words when an
    /// input the records do not hold carries one of the wallet's keys (by its
    /// fingerprint, or by the key itself whatever fingerprint is written
    /// beside it) under any script; for a peg-in, and for an issuance or
    /// reissuance with a hidden amount or token amount, held coin or not; and
    /// when an output to the wallet's script is blinded to a key it cannot
    /// open.
    #[wasm_bindgen(js_name = psetDetails)]
    pub fn pset_details(&self, pset: &Pset) -> Result<PsetDetails, Error> {
        let pset: PartiallySignedTransaction = pset.clone().into();
        let details = self.inner.get_details(&pset)?;
        Ok(details.into())
    }

    /// What this wallet's signatures over a PSET someone else built would commit it to, read only
    /// from the transaction the signer extracts, witnesses and script_sigs aside, and from this
    /// wallet's own records (its unspent coins by outpoint, its scripts); never from a witness, a
    /// proof, or a PSET field the signature hash does not reach (`lwk_wollet::Wollet::signing_scope`).
    /// A blinded output to the wallet's own script is reported as `hiddenToWallet` and not counted.
    ///
    /// Returns JSON. When the wallet signs nothing: `{ refusal: { code, input, sighash,
    /// sighashName, name, message } }`, `code` one of `unreadable`, `no-own-input`,
    /// `coin-not-held`, `witness-utxo-mismatch`, `issuance-on-own-coin`, `pegin-on-own-coin`,
    /// `sighash-covers-no-output`, `sighash-no-output-at-index`, `sighash-not-allowed`,
    /// `sighash-rangeproof-flag`, `sighash-unsupported`, `sighash-name-covers-no-output`,
    /// `sighash-name-unknown`, `fee-not-explicit`, for the application to word. Otherwise
    /// `{ refusal: null, signedTxid, lockTime, lockTimeBinds (the lock time is enforced: every
    /// signature commits to a sequence that is not final), digest, signed: [{ index, outpoint,
    /// asset, value, sighash, sighashName, output, thisInputOnly, sequence, relativeLock: { blocks } |
    /// { seconds } | null }], outputs: [{ index, script, mine, hiddenToWallet, fee, asset, value }],
    /// covered, balance: { asset: atoms }, coversAllOutputs, fees: [{ asset, value }] (the covered
    /// fee outputs, per asset), coversAllInputs, issuances: [{ index, asset, amount, token,
    /// tokenAmount, reissuance }] (other inputs' issuances, only when every signature covers every
    /// input) }`, amounts as decimal strings of atoms. `allowSighash` lists the
    /// hash types besides `all` the caller accepts, by the kit's names. Sign what it shows with
    /// `Signer.signScoped(wollet, pset, allowSighash, digest)`.
    #[wasm_bindgen(js_name = signingScope)]
    pub fn signing_scope(&self, pset: &Pset, allow_sighash: Vec<String>) -> Result<String, Error> {
        let allowed = match allowed_sighash(&allow_sighash) {
            Ok(a) => a,
            Err(r) => return Ok(serde_json::json!({ "refusal": r }).to_string()),
        };
        let mut p: PartiallySignedTransaction = pset.clone().into();
        lwk_wollet::strip_key_origins(&mut p);
        Ok(match self.inner.signing_scope(&p, &allowed) {
            Ok(scope) => scope_json(&scope),
            Err(r) => serde_json::json!({ "refusal": scope_refusal_json(&r) }),
        }
        .to_string())
    }

    /// Get a copy of the wallet descriptor of this wallet.
    pub fn descriptor(&self) -> Result<WolletDescriptor, Error> {
        Ok(self.inner.wollet_descriptor().into())
    }

    /// A deterministic value derived from the descriptor, the config and the content of this wollet,
    /// including what's in the wallet store (transactions etc)
    ///
    /// In this case, we don't need cryptographic assurance guaranteed by the std default hasher (siphash)
    /// And we can use a much faster hasher, which is used also in the rust compiler.
    /// ([source](https://nnethercote.github.io/2021/12/08/a-brutally-effective-hash-function-in-rust.html))
    pub fn status(&self) -> u64 {
        self.inner.status()
    }

    /// Get the blockchain tip at the time of the last update of this wollet.
    pub fn tip(&self) -> Tip {
        self.inner.tip().into()
    }

    /// Returns true if this wollet has never received an updated applyed to it
    #[wasm_bindgen(js_name = neverScanned)]
    pub fn never_scanned(&self) -> bool {
        self.inner.never_scanned()
    }

    /// Whether the wallet is AMP0
    #[wasm_bindgen(js_name = isAmp0)]
    pub fn is_amp0(&self) -> bool {
        self.inner.is_amp0()
    }
}

/// Blockchain tip, the highest valid block in the blockchain
#[wasm_bindgen]
pub struct Tip {
    inner: lwk_wollet::Tip,
}

impl From<lwk_wollet::Tip> for Tip {
    fn from(inner: lwk_wollet::Tip) -> Self {
        Self { inner }
    }
}

#[wasm_bindgen]
impl Tip {
    pub fn height(&self) -> u32 {
        self.inner.height()
    }
    pub fn hash(&self) -> String {
        self.inner.hash().to_string()
    }
    pub fn timestamp(&self) -> Option<u32> {
        self.inner.timestamp()
    }
}

/// The values of the kit's names of the hash types a caller allows besides `all`, or the refusal
/// of a name, as JSON.
pub(crate) fn allowed_sighash(names: &[String]) -> Result<Vec<u32>, serde_json::Value> {
    names
        .iter()
        .map(|n| {
            lwk_common::allowed_sighash_from_name(n)
                .map_err(|r| refusal_json(r.code(), None, None, Some(r.name()), r.to_string()))
        })
        .collect()
}

/// A refusal as JSON: a stable code for the application to word, and a neutral sentence.
pub(crate) fn refusal_json(
    code: &str,
    input: Option<usize>,
    sighash: Option<u32>,
    name: Option<&str>,
    message: String,
) -> serde_json::Value {
    serde_json::json!({
        "code": code,
        "input": input,
        "sighash": sighash,
        "sighashName": sighash.map(lwk_common::sighash_type_name),
        "name": name,
        "message": message,
    })
}

pub(crate) fn scope_refusal_json(r: &lwk_wollet::ScopeRefusal) -> serde_json::Value {
    refusal_json(r.code(), r.input(), r.sighash(), None, r.to_string())
}

/// A signing scope as JSON: ids in display hex, amounts as strings of atoms.
pub(crate) fn scope_json(s: &lwk_wollet::SigningScope) -> serde_json::Value {
    use serde_json::json;
    json!({
        "refusal": null,
        "signedTxid": s.signed_txid.to_string(),
        "lockTime": s.lock_time,
        "lockTimeBinds": s.lock_time_binds,
        "digest": s.digest,
        "signed": s.signed.iter().map(|c| json!({
            "index": c.index,
            "outpoint": c.outpoint.to_string(),
            "asset": c.asset.to_string(),
            "value": c.value.to_string(),
            "sighash": c.sighash,
            "sighashName": c.sighash_name,
            "output": c.output,
            "thisInputOnly": c.this_input_only,
            "sequence": c.sequence,
            "relativeLock": c.relative_lock.map(|l| match l {
                lwk_wollet::RelativeLock::Blocks(n) => json!({ "blocks": n }),
                lwk_wollet::RelativeLock::Seconds(n) => json!({ "seconds": n }),
            }),
        })).collect::<Vec<_>>(),
        "outputs": s.outputs.iter().map(|o| json!({
            "index": o.index,
            "script": o.script,
            "mine": o.mine,
            "hiddenToWallet": o.hidden_to_wallet,
            "fee": o.fee,
            "asset": o.asset.map(|a| a.to_string()),
            "value": o.value.map(|v| v.to_string()),
        })).collect::<Vec<_>>(),
        "covered": s.covered,
        "balance": s.balance.iter().map(|(a, v)| (a.to_string(), json!(v.to_string()))).collect::<serde_json::Map<_, _>>(),
        "coversAllOutputs": s.covers_all_outputs,
        "fees": s.fees.iter().map(|(a, v)| json!({ "asset": a.to_string(), "value": v.to_string() })).collect::<Vec<_>>(),
        "coversAllInputs": s.covers_all_inputs,
        "issuances": s.issuances.iter().map(|i| json!({
            "index": i.index,
            "asset": i.asset.to_string(),
            "amount": i.amount.map(|v| v.to_string()),
            "token": i.token.to_string(),
            "tokenAmount": i.token_amount.map(|v| v.to_string()),
            "reissuance": i.reissuance,
        })).collect::<Vec<_>>(),
    })
}

#[cfg(all(test, target_arch = "wasm32"))]
#[wasm_bindgen]
pub fn big_number() -> Result<JsValue, Error> {
    use serde::Serialize;
    use serde_wasm_bindgen::Serializer;

    let big = 11988790300000000u64;
    let serializer = Serializer::new().serialize_large_number_types_as_bigints(true);
    Ok(big.serialize(&serializer)?)
}

#[cfg(all(test, target_arch = "wasm32"))]
mod tests {

    use crate::{Network, Wollet, WolletDescriptor};
    use lwk_wollet::elements::hex::FromHex;
    use std::collections::HashMap;
    use wasm_bindgen_test::*;

    wasm_bindgen_test_configure!(run_in_browser);

    const DESCRIPTOR: &str = "ct(slip77(0371e66dde8ab9f3cb19d2c20c8fa2d7bd1ddc73454e6b7ef15f0c5f624d4a86),elsh(wpkh([75ea4a43/49'/1776'/0']xpub6D3Y5EKNsmegjE7azkF2foAYFivHrV5u7tcnN2TXELxv1djNtabCHtp3jMvxqEhTU737mYSUqHD1sA5MdZXQ8DWJLNft1gwtpzXZDsRnrZd/<0;1>/*)))#efvhq75f";

    #[wasm_bindgen_test]
    fn test_big_number() {
        super::big_number().unwrap();
    }

    #[wasm_bindgen_test]
    fn test_wollet_address() {
        let descriptor = WolletDescriptor::new(DESCRIPTOR).unwrap();
        let network = Network::mainnet();
        let wollet = Wollet::new(&network, &descriptor, None, None).unwrap();
        assert_eq!(
            wollet.address(Some(0)).unwrap().address().to_string(),
            "VJLAQiChRTcVDXEBKrRnSBnGccJLxNg45zW8cuDwkhbxb8NVFkb4U2QMWAzot4idqhLMWjtZ7SXA4nrA"
        );
        assert_eq!(wollet.descriptor().unwrap().to_string(), "ct(slip77(0371e66dde8ab9f3cb19d2c20c8fa2d7bd1ddc73454e6b7ef15f0c5f624d4a86),elsh(wpkh([75ea4a43/49'/1776'/0']xpub6D3Y5EKNsmegjE7azkF2foAYFivHrV5u7tcnN2TXELxv1djNtabCHtp3jMvxqEhTU737mYSUqHD1sA5MdZXQ8DWJLNft1gwtpzXZDsRnrZd/<0;1>/*)))#efvhq75f");
        assert_eq!(wollet.status(), 1421324647);
    }

    #[ignore = "requires internet connection and takes a while"]
    #[wasm_bindgen_test]
    async fn test_balance_and_transactions() {
        inner_test_balance_and_transactions(true).await;
    }

    #[wasm_bindgen_test]
    async fn test_balance_and_transactions_no_internet() {
        inner_test_balance_and_transactions(false).await;
    }

    async fn inner_test_balance_and_transactions(with_internet: bool) {
        let descriptor = WolletDescriptor::new(DESCRIPTOR).unwrap();
        let network = Network::mainnet();
        let mut wollet = Wollet::new(&network, &descriptor, None, None).unwrap();

        let update = if with_internet {
            let mut client = network.default_esplora_client();
            client.full_scan(&wollet).await.unwrap().unwrap()
        } else {
            let bytes = Vec::<u8>::from_hex(include_str!(
                "../test_data/update_test_balance_and_transactions.hex"
            ))
            .unwrap();
            crate::Update::new(&bytes).unwrap()
        };

        wollet.apply_update(&update).unwrap();
        let balance = wollet.balance().unwrap();
        let balance: HashMap<lwk_wollet::elements::AssetId, u64> =
            serde_wasm_bindgen::from_value(balance.entries().unwrap()).unwrap();
        let lbtc = lwk_common::Network::Liquid.policy_asset();
        assert!(*balance.get(&lbtc).unwrap() >= 5000);

        let txs = wollet.transactions().unwrap();
        assert!(!txs.is_empty());
        let tx = &txs[0];
        let expected = "b93dbfb3fa1929b6f82ed46c4a5d8e1c96239ca8b3d9fce00c321d7dadbdf6e0";
        assert_eq!(tx.txid().to_string(), expected);
        assert_eq!(tx.outputs()[0].get().unwrap().unblinded().value(), 5000);
        assert_eq!(tx.unblinded_url("https://blockstream.info/liquid/"), "https://blockstream.info/liquid/tx/b93dbfb3fa1929b6f82ed46c4a5d8e1c96239ca8b3d9fce00c321d7dadbdf6e0#blinded=5000,6f0279e9ed041c3d710a9f57d0c02928416460c4b722ae3457a11eec381c526d,996317a530241d05658cd5e7cecbaf89a3a23962c944c3459b21964410d08176,1eccf2fd5e8160343f2c69e2e9d261fec783a6f0f942387c0e78b25471672462");

        let utxos = wollet.utxos().unwrap();
        assert!(!utxos.is_empty());
        let utxo = &utxos[0];
        assert_eq!(
            utxo.address().to_string(),
            "VJLAQiChRTcVDXEBKrRnSBnGccJLxNg45zW8cuDwkhbxb8NVFkb4U2QMWAzot4idqhLMWjtZ7SXA4nrA"
        );

        let txos = wollet.txos().unwrap();
        assert!(!txos.is_empty());
        assert!(txos.len() >= utxos.len());
        let txo = &txos[0];
        assert_eq!(
            txo.address().to_string(),
            "VJLAQiChRTcVDXEBKrRnSBnGccJLxNg45zW8cuDwkhbxb8NVFkb4U2QMWAzot4idqhLMWjtZ7SXA4nrA"
        );
    }
}
