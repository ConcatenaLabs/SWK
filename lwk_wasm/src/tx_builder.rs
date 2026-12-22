use std::fmt::Display;

use lwk_wollet::{elements, UnvalidatedRecipient, Validated};
use wasm_bindgen::prelude::*;

use crate::{
    liquidex::ValidatedLiquidexProposal, Address, AssetId, Contract, Error, Network, OutPoint,
    Pset, Transaction, Wollet,
};
use lwk_wollet::elements::hex::ToHex;
use lwk_wollet::hashes::hex::FromHex;

/// Build the canonical Sequentia stake script for a 33-byte hex `staker_pubkey`
/// and a `csv` relative-timelock; returns the scriptPubKey as hex. Can be
/// cross-checked byte-for-byte against the node's `getstakescript`.
#[wasm_bindgen(js_name = sequentiaStakeScript)]
pub fn sequentia_stake_script(staker_pubkey: &str, csv: u32) -> Result<String, Error> {
    let pubkey = Vec::<u8>::from_hex(staker_pubkey)?;
    Ok(lwk_wollet::sequentia_stake_script(&pubkey, csv)
        .as_bytes()
        .to_hex())
}

/// A transaction builder
#[wasm_bindgen]
#[derive(Debug)]
pub struct TxBuilder {
    inner: lwk_wollet::TxBuilder,
}

impl From<lwk_wollet::TxBuilder> for TxBuilder {
    fn from(value: lwk_wollet::TxBuilder) -> Self {
        Self { inner: value }
    }
}

impl From<TxBuilder> for lwk_wollet::TxBuilder {
    fn from(value: TxBuilder) -> Self {
        value.inner
    }
}

#[wasm_bindgen]
impl TxBuilder {
    /// Creates a transaction builder
    #[wasm_bindgen(constructor)]
    pub fn new(network: &Network) -> TxBuilder {
        TxBuilder {
            inner: lwk_wollet::TxBuilder::new(network.into()),
        }
    }

    /// Build the transaction
    pub fn finish(self, wollet: &Wollet) -> Result<Pset, Error> {
        Ok(self.inner.finish(wollet.as_ref())?.into())
    }

    /// Build the transaction for AMP0
    #[cfg(all(feature = "serial", target_arch = "wasm32"))]
    #[wasm_bindgen(js_name = finishForAmp0)]
    pub fn finish_for_amp0(self, wollet: &Wollet) -> Result<crate::amp0::Amp0Pset, Error> {
        Ok(self.inner.finish_for_amp0(wollet.as_ref())?.into())
    }

    /// Set the fee rate
    #[wasm_bindgen(js_name = feeRate)]
    pub fn fee_rate(self, fee_rate: Option<f32>) -> TxBuilder {
        self.inner.fee_rate(fee_rate).into()
    }

    /// Sequentia: pay the transaction fee in `asset`, any accepted asset, the policy asset
    /// included, at the node's published exchange rate (atoms-of-asset per reference unit,
    /// scaled by 1e8). The fee rate (`feeRate`) is then in the reference unit.
    #[wasm_bindgen(js_name = feeAsset)]
    pub fn fee_asset(self, asset: &AssetId, rate: u64) -> TxBuilder {
        self.inner.fee_asset((*asset).into(), rate).into()
    }

    /// Select all available L-BTC inputs
    #[wasm_bindgen(js_name = drainLbtcWallet)]
    pub fn drain_lbtc_wallet(self) -> TxBuilder {
        self.inner.drain_lbtc_wallet().into()
    }

    /// Sets the address to drain excess L-BTC to
    #[wasm_bindgen(js_name = drainLbtcTo)]
    pub fn drain_lbtc_to(self, address: Address) -> TxBuilder {
        self.inner.drain_lbtc_to(address.into()).into()
    }

    /// Add a recipient receiving L-BTC
    ///
    /// Errors if address's network is incompatible
    #[wasm_bindgen(js_name = addLbtcRecipient)]
    pub fn add_lbtc_recipient(self, address: &Address, satoshi: u64) -> Result<TxBuilder, Error> {
        let unvalidated_recipient = UnvalidatedRecipient::lbtc(address.to_string(), satoshi);
        // TODO error variant should contain the TxBuilder so that caller can recover it
        Ok(self
            .inner
            .add_unvalidated_recipient(&unvalidated_recipient)?
            .into())
    }

    /// Add a recipient receiving the given asset
    ///
    /// Errors if address's network is incompatible
    #[wasm_bindgen(js_name = addRecipient)]
    pub fn add_recipient(
        self,
        address: &Address,
        satoshi: u64,
        asset: &AssetId,
    ) -> Result<TxBuilder, Error> {
        let unvalidated_recipient = UnvalidatedRecipient {
            satoshi,
            address: address.to_string(),
            asset: asset.to_string(),
        };
        Ok(self
            .inner
            .add_unvalidated_recipient(&unvalidated_recipient)?
            .into())
    }

    /// Burn satoshi units of the given asset
    #[wasm_bindgen(js_name = addBurn)]
    pub fn add_burn(self, satoshi: u64, asset: &AssetId) -> TxBuilder {
        let unvalidated_recipient = UnvalidatedRecipient::burn(asset.to_string(), satoshi);
        self.inner
            .add_unvalidated_recipient(&unvalidated_recipient)
            .expect("recipient can't be invalid")
            .into()
    }

    /// Add a data output: `OP_RETURN <data>`, value 0, explicit, in `asset`. `data` is at most
    /// 80 bytes, the caller's own; the builder gives them no meaning. The output asks for no
    /// coin of `asset`, so naming an asset the transaction already moves (the asset sent, or the
    /// fee asset) adds no input and no change. A node's default policy relays one data output
    /// per transaction.
    #[wasm_bindgen(js_name = addDataOutput)]
    pub fn add_data_output(self, data: &[u8], asset: &AssetId) -> Result<TxBuilder, Error> {
        Ok(self.inner.add_data_output(data, (*asset).into())?.into())
    }

    /// Add explicit recipient
    #[wasm_bindgen(js_name = addExplicitRecipient)]
    pub fn add_explicit_recipient(
        self,
        address: &Address,
        satoshi: u64,
        asset: &AssetId,
    ) -> Result<TxBuilder, Error> {
        Ok(self
            .inner
            .add_explicit_recipient(&address.into(), satoshi, (*asset).into())?
            .into())
    }

    /// Add a Sequentia staking output (bond): sends `satoshi` of the Sequence token (SEQ)
    /// to the canonical stake script for `staker_pubkey` (33-byte hex)
    /// with a `csv` BIP68 relative-timelock. Spending it (unbonding) requires
    /// the staker key and csv maturity.
    #[wasm_bindgen(js_name = addStakeOutput)]
    pub fn add_stake_output(
        self,
        staker_pubkey: &str,
        csv: u32,
        satoshi: u64,
    ) -> Result<TxBuilder, Error> {
        let pubkey = Vec::<u8>::from_hex(staker_pubkey)?;
        Ok(self.inner.add_stake_output(&pubkey, csv, satoshi).into())
    }

    /// Add a Sequentia delegation record: lends this wallet's stake weight to
    /// `signer_pubkey` (33-byte hex) while the output stays unspent, WITHOUT
    /// moving the staked coins, and without the pool ever being able to spend
    /// them. `satoshi` is the record's own small value, which comes back when
    /// the record is spent.
    ///
    /// This creates a FIRST delegation. Moving to a different pool must spend
    /// the old record and create the new one in one transaction (consensus
    /// permits at most one live record per controller); use
    /// `buildDelegationSpendTx` with `rotateTo` for that, and for leaving.
    ///
    /// The network accepts a record only from a transaction that spends a coin
    /// of its controller (from `pos_hardening_height`: 163,000 on the testnet,
    /// block 1 on every other chain), which a wallet's own coins are not, and,
    /// from the stake-authorization height, carries the controller's signed
    /// statement over the record, which this output does not. Create the record
    /// with `addRecordAuthorization` and `buildDelegationCreateTx` instead; this
    /// output alone is valid only below both heights.
    #[wasm_bindgen(js_name = addDelegationOutput)]
    pub fn add_delegation_output(
        self,
        controller_pubkey: &str,
        signer_pubkey: &str,
        satoshi: u64,
    ) -> Result<TxBuilder, Error> {
        let controller = lwk_wollet::sequentia_delegation::delegation_pubkey_from_hex(
            controller_pubkey,
            "controller",
        )?;
        let signer =
            lwk_wollet::sequentia_delegation::delegation_pubkey_from_hex(signer_pubkey, "signer")?;
        if controller == signer {
            return Err(Error::Generic(
                "delegating to your own staking key is what already happens with no record at all"
                    .into(),
            ));
        }
        Ok(self
            .inner
            .add_delegation_output(&controller, &signer, satoshi)
            .into())
    }

    /// Pay `satoshi` of the Sequence token (SEQ), unblinded, to the `P2WPKH` of
    /// `pubkey` (33-byte hex, normally `Signer.stakerPublicKey()`): the coin of
    /// the staking key that `buildDelegationCreateTx` spends to create a
    /// delegation record. Pay the record's value plus that transaction's fee.
    ///
    /// The record carries a statement signed for the network's genesis, so
    /// on a network with a Liquid genesis (`Network.regtest`,
    /// `Network.regtestDefault`) `finish` refuses this payment: use
    /// `Network.regtestWithGenesis` with the chain's own genesis.
    #[wasm_bindgen(js_name = addRecordAuthorization)]
    pub fn add_record_authorization(self, pubkey: &str, satoshi: u64) -> Result<TxBuilder, Error> {
        let key = lwk_wollet::sequentia_delegation::delegation_pubkey_from_hex(pubkey, "key")?;
        Ok(self.inner.add_record_authorization(&key, satoshi).into())
    }

    /// Issue an asset
    ///
    /// There will be `asset_sats` units of this asset that will be received by
    /// `asset_receiver` if it's set, otherwise to an address of the wallet generating the issuance.
    ///
    /// There will be `token_sats` reissuance tokens that allow token holder to reissue the created
    /// asset. Reissuance token will be received by `token_receiver` if it's some, or to an
    /// address of the wallet generating the issuance if none.
    ///
    /// If a `contract` is provided, it's metadata will be committed in the generated asset id.
    ///
    /// Can't be used if `reissue_asset` has been called
    #[wasm_bindgen(js_name = issueAsset)]
    pub fn issue_asset(
        self,
        asset_sats: u64,
        asset_receiver: Option<Address>,
        token_sats: u64,
        token_receiver: Option<Address>,
        contract: Option<Contract>,
    ) -> Result<TxBuilder, Error> {
        Ok(self
            .inner
            .issue_asset(
                asset_sats,
                asset_receiver.map(Into::into),
                token_sats,
                token_receiver.map(Into::into),
                contract.map(Into::into),
            )?
            .into())
    }

    /// Reissue an asset
    ///
    /// reissue the asset defined by `asset_to_reissue`, provided the reissuance token is owned
    /// by the wallet generating te reissuance.
    ///
    /// Generated transaction will create `satoshi_to_reissue` new asset units, and they will be
    /// sent to the provided `asset_receiver` address if some, or to an address from the wallet
    /// generating the reissuance transaction if none.
    ///
    /// If the issuance transaction does not involve this wallet,
    /// pass the issuance transaction in `issuance_tx`.
    #[wasm_bindgen(js_name = reissueAsset)]
    pub fn reissue_asset(
        self,
        asset_to_reissue: &AssetId,
        satoshi_to_reissue: u64,
        asset_receiver: Option<Address>,
        issuance_tx: Option<Transaction>,
    ) -> Result<TxBuilder, Error> {
        Ok(self
            .inner
            .reissue_asset(
                asset_to_reissue.into(),
                satoshi_to_reissue,
                asset_receiver.map(Into::into),
                issuance_tx.map(Into::into),
            )?
            .into())
    }

    /// Switch to manual coin selection by giving a list of internal UTXOs to use.
    ///
    /// All passed UTXOs are added to the transaction.
    /// No other wallet UTXO is added to the transaction, caller is supposed to add enough UTXOs to
    /// cover for all recipients and fees.
    ///
    /// This method never fails, any error will be raised in [`TxBuilder::finish`].
    ///
    /// Possible errors:
    /// * OutPoint doesn't belong to the wallet
    /// * Insufficient funds (remember to include L-BTC utxos for fees)
    #[wasm_bindgen(js_name = setWalletUtxos)]
    pub fn set_wallet_utxos(self, outpoints: Vec<OutPoint>) -> TxBuilder {
        let outpoints: Vec<elements::OutPoint> = outpoints.into_iter().map(Into::into).collect();
        self.inner.set_wallet_utxos(outpoints).into()
    }

    /// Return a string representation of the transaction builder (mostly for debugging)
    #[wasm_bindgen(js_name = toString)]
    pub fn to_string_js(&self) -> String {
        self.to_string()
    }

    /// Set data to create a PSET from which you
    /// can create a LiquiDEX proposal
    ///
    /// The PSET asks for a `single|anyonecanpay` signature, which `Signer` signs only when the caller
    /// lists that type: `signOwn(wollet, pset, ["single|anyonecanpay"])`.
    #[wasm_bindgen(js_name = liquidexMake)]
    pub fn liquidex_make(
        self,
        utxo: &OutPoint,
        address: &Address,
        satoshi: u64,
        asset_id: &AssetId,
    ) -> Result<TxBuilder, Error> {
        Ok(self
            .inner
            .liquidex_make(utxo.into(), &(address.into()), satoshi, asset_id.into())?
            .into())
    }

    /// Set data to take LiquiDEX proposals
    #[wasm_bindgen(js_name = liquidexTake)]
    pub fn liquidex_take(self, proposals: Vec<ValidatedLiquidexProposal>) -> Result<Self, Error> {
        let proposals: Vec<lwk_wollet::LiquidexProposal<Validated>> =
            proposals.into_iter().map(Into::into).collect();
        Ok(self.inner.liquidex_take(proposals)?.into())
    }

    /// Add input rangeproofs
    #[wasm_bindgen(js_name = addInputRangeproofs)]
    pub fn add_input_rangeproofs(self, add_rangeproofs: bool) -> TxBuilder {
        self.inner.add_input_rangeproofs(add_rangeproofs).into()
    }
}

impl Display for TxBuilder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:?}", self.inner)
    }
}

#[cfg(all(test, target_arch = "wasm32"))]
mod tests {
    use wasm_bindgen_test::*;

    use crate::{Network, OutPoint};

    use super::TxBuilder;

    wasm_bindgen_test_configure!(run_in_browser);

    // A builder for Liquid takes the discount for confidential transactions by default: its
    // nodes accept it. The text is the inner builder's, with the `sequentia` fields this crate
    // always enables.
    #[wasm_bindgen_test]
    fn test_builder() {
        let network = Network::mainnet();
        let policy = network.policy_asset();

        let mut builder = TxBuilder::new(&network);
        assert_eq!(builder.to_string(), "TxBuilder { network: Liquid, recipients: [], fee_rate: 100.0, ct_discount: true, issuance_request: None, drain_lbtc: false, drain_to: None, external_utxos: [], selected_utxos: None, add_input_rangeproofs: true, fee_asset: None, enable_rbf: true, avoid_utxos: [], is_liquidex_make: false, liquidex_proposals: [] }");

        builder = builder.fee_rate(Some(200.0));
        assert_eq!(builder.to_string(), "TxBuilder { network: Liquid, recipients: [], fee_rate: 200.0, ct_discount: true, issuance_request: None, drain_lbtc: false, drain_to: None, external_utxos: [], selected_utxos: None, add_input_rangeproofs: true, fee_asset: None, enable_rbf: true, avoid_utxos: [], is_liquidex_make: false, liquidex_proposals: [] }");

        builder = builder.add_burn(1000, &policy);
        assert_eq!(builder.to_string(), "TxBuilder { network: Liquid, recipients: [Recipient { satoshi: 1000, script_pubkey: Script(OP_RETURN), blinding_pubkey: None, asset: 6f0279e9ed041c3d710a9f57d0c02928416460c4b722ae3457a11eec381c526d }], fee_rate: 200.0, ct_discount: true, issuance_request: None, drain_lbtc: false, drain_to: None, external_utxos: [], selected_utxos: None, add_input_rangeproofs: true, fee_asset: None, enable_rbf: true, avoid_utxos: [], is_liquidex_make: false, liquidex_proposals: [] }");

        let o = OutPoint::new(
            "[elements]b93dbfb3fa1929b6f82ed46c4a5d8e1c96239ca8b3d9fce00c321d7dadbdf6e0:0",
        )
        .unwrap();
        builder = builder.set_wallet_utxos(vec![o]);
        assert_eq!(builder.to_string(), "TxBuilder { network: Liquid, recipients: [Recipient { satoshi: 1000, script_pubkey: Script(OP_RETURN), blinding_pubkey: None, asset: 6f0279e9ed041c3d710a9f57d0c02928416460c4b722ae3457a11eec381c526d }], fee_rate: 200.0, ct_discount: true, issuance_request: None, drain_lbtc: false, drain_to: None, external_utxos: [], selected_utxos: Some([OutPoint { txid: b93dbfb3fa1929b6f82ed46c4a5d8e1c96239ca8b3d9fce00c321d7dadbdf6e0, vout: 0 }]), add_input_rangeproofs: true, fee_asset: None, enable_rbf: true, avoid_utxos: [], is_liquidex_make: false, liquidex_proposals: [] }");
    }
}
