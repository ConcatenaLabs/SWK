#![cfg_attr(not(test), deny(clippy::unwrap_used))]
#![cfg_attr(docsrs, feature(doc_cfg))]
#![warn(missing_docs)]

//! LWK is a collection of libraries for Liquid wallets.
//! `lwk_wollet` is the library for Watch-Only Wallets, the `wollet` spelling is not a typo but highlights the fact it is Watch-Only.
//!
//! A [`Wollet`] is defined by a [CT descriptor](https://github.com/ElementsProject/ELIPs/blob/main/elip-0150.mediawiki),
//! which consists in a Bitcoin descriptor plus the descriptor blinding key. More precisely a subset of descriptors are supported, everything parsed by [`WolletDescriptor`].
//! Every method on the `Wollet` will operate on local data, without network calls. The wallet data is updated via the [`Wollet::apply_update()`] method.
//!
//! With a wallet you can:
//! * Generate addresses via [`Wollet::address()`].
//! * Pass it to a blockchain backend ([`ElectrumClient`], [`blocking::EsploraClient`]) to retrieve wallet history via the [`blocking::BlockchainBackend::full_scan()`] trait.
//!   Or asyncronously via the [`asyncr::EsploraClient::full_scan()`] method. The convenience method [`full_scan_with_electrum_client()`] is also provided.
//! * Create transactions, inclunding issuances, reissuances and burn via the [`TxBuilder`].
//! * Analyze a partially signed transaction with respect to the wallet via [`Wollet::get_details()`].
//!
//! ## Examples
//!
//! ### Generate an address
//! ```rust
//! # use lwk_wollet::{WolletBuilder, WolletDescriptor, Wollet, Network};
//! # fn main() -> Result<(), lwk_wollet::Error> {
//! let desc = "ct(slip77(ab5824f4477b4ebb00a132adfd8eb0b7935cf24f6ac151add5d1913db374ce92),elwpkh([759db348/84'/1'/0']tpubDCRMaF33e44pcJj534LXVhFbHibPbJ5vuLhSSPFAw57kYURv4tzXFL6LSnd78bkjqdmE3USedkbpXJUPA1tdzKfuYSL7PianceqAhwL2UkA/<0;1>/*))#cch6wrnp";
//!
//! // Parse the descriptor and create the watch only wallet
//! let descriptor: WolletDescriptor = desc.parse()?;
//! let mut wollet = WolletBuilder::new(
//!    Network::TestnetLiquid,
//!    descriptor,
//! ).build()?;
//!
//! // Generate the address
//! let addr = wollet.address(None)?;
//! println!("Address: {} (index {})", addr.address(), addr.index());
//! # Ok(())
//! # }
//! ```
//!
//! ### Sync wallet
//! ```rust,no_run
//! # use lwk_wollet::{WolletBuilder, WolletDescriptor, Wollet, Network, ElectrumClient, ElectrumUrl,
//! full_scan_with_electrum_client};
//! # fn main() -> Result<(), lwk_wollet::Error> {
//! # let desc = "ct(slip77(ab5824f4477b4ebb00a132adfd8eb0b7935cf24f6ac151add5d1913db374ce92),elwpkh([759db348/84'/1'/0']tpubDCRMaF33e44pcJj534LXVhFbHibPbJ5vuLhSSPFAw57kYURv4tzXFL6LSnd78bkjqdmE3USedkbpXJUPA1tdzKfuYSL7PianceqAhwL2UkA/<0;1>/*))#cch6wrnp";
//! # let descriptor: WolletDescriptor = desc.parse()?;
//! # let mut wollet = WolletBuilder::new(
//! #    Network::TestnetLiquid,
//! #    descriptor,
//! # ).build()?;
//! // Use an Electrum server
//! let electrum_url = ElectrumUrl::new("elements-testnet.blockstream.info:50002", true, true)?;
//! let mut electrum_client = ElectrumClient::new(&electrum_url)?;
//! full_scan_with_electrum_client(&mut wollet, &mut electrum_client)?;
//!
//! // Print a summary of the wallet transactions
//! for tx in wollet.transactions()?.into_iter().rev() {
//!     println!("TXID: {}, balance {:?}", tx.txid, tx.balance);
//! }
//! # Ok(())
//! # }
//! ```
//!
//! ### Create transaction
//! ```rust,no_run
//! # use lwk_wollet::{WolletBuilder, WolletDescriptor, Wollet, Network, UnvalidatedRecipient};
//! # fn main() -> Result<(), lwk_wollet::Error> {
//! # let desc = "ct(slip77(ab5824f4477b4ebb00a132adfd8eb0b7935cf24f6ac151add5d1913db374ce92),elwpkh([759db348/84'/1'/0']tpubDCRMaF33e44pcJj534LXVhFbHibPbJ5vuLhSSPFAw57kYURv4tzXFL6LSnd78bkjqdmE3USedkbpXJUPA1tdzKfuYSL7PianceqAhwL2UkA/<0;1>/*))#cch6wrnp";
//! # let descriptor: WolletDescriptor = desc.parse()?;
//! # let mut wollet = WolletBuilder::new(
//! #    Network::TestnetLiquid,
//! #    descriptor,
//! # ).build()?;
//! // Create a transaction
//! let recipient = UnvalidatedRecipient {
//!     satoshi: 1000,
//!     address: "tlq1qqgpjea0jcel4tqeln5kyxlrgqx2eh4vw67ecswm54476mddy3n0klrlmty5gn0wsdw4045rtl2y2wdtr4rdu6v93zds6zn8xd".to_string(),
//!     asset: "144c654344aa716d6f3abcc1ca90e5641e4e2a7f633bc09fe3baf64585819a49".to_string(),
//! };
//! let pset = wollet
//!     .tx_builder()
//!     .add_unvalidated_recipient(&recipient)?
//!     .finish()?;
//!
//! // Then pass the PSET to the signer(s) for them to sign.
//! # Ok(())
//! # }
//! ```

#[cfg(feature = "amp0")]
pub mod amp0;
#[cfg(feature = "amp2")]
pub mod amp2;

#[cfg(feature = "ark")]
pub mod ark;
mod async_util;
mod cache;
pub mod clients;
pub mod confbook;
mod contract;
mod descriptor;
mod domain;
mod elements_wallet;
mod error;
mod liquidex;
mod model;
pub mod pegin;
pub mod perp;
mod tx_details;

#[cfg(feature = "prices")]
mod pos;

#[cfg(feature = "adaptor")]
pub mod adaptor;
#[cfg(feature = "openamp")]
pub mod gated_order;
#[cfg(feature = "openamp")]
pub mod openamp;
mod pset_create;
#[cfg(feature = "registry")]
pub mod registry;
#[cfg(feature = "sequentia")]
mod seqdex_htlc;
#[cfg(feature = "sequentia")]
mod seqob_covenant;
#[cfg(feature = "openamp")]
pub mod swap_htlc;
// SEQUENTIA staking pools: build a delegation record, and (the part a descriptor
// wallet cannot do on its own) spend one to re-point or leave a pool.
#[cfg(feature = "sequentia")]
pub mod sequentia_delegation;
// SEQUENTIA stake records: which signature a spend of a staking, unbonding,
// delegation or payout output carries at a given height, and unbonding in two
// steps.
#[cfg(feature = "sequentia")]
pub mod sequentia_stake_records;
// SEQUENTIA staking rewards: which coins a staker was PAID, and which of them to
// convert. Pure; the light wallets share this rather than each inventing one.
#[cfg(feature = "sequentia")]
pub mod staking_rewards;
// The wallet's staking key, tracked as part of the wallet.
pub mod staking_key;
// SEQUENTIA coinjoin: sign the coordinator's round transaction for our own inputs.
#[cfg(feature = "sequentia")]
mod coinjoin;
#[cfg(feature = "sequentia")]
mod seqdex_swap;
mod signing_scope;
// SEQUENTIA dual-chain: the Bitcoin parent-chain wallet + HTLC leg, so every
// standard Sequentia wallet is Bitcoin + Sequentia from one seed (shared address).
#[cfg(feature = "btc")]
pub mod btc;
mod tx_builder;
mod update;
mod util;
#[cfg(feature = "amp0")]
mod wamp;
mod wollet;

#[cfg(feature = "prices")]
pub mod prices;

#[cfg(feature = "adaptor")]
pub use crate::adaptor::{
    adaptor_complete, adaptor_extract, adaptor_sign, adaptor_verify, PRESIG_LEN, SIG_LEN,
};
pub use crate::clients::electrum_url::ElectrumUrl;
pub use crate::clients::{Capability, History};
pub use crate::contract::{asset_ids, issuance_ids, Contract, Entity};
pub use crate::descriptor::{Chain, WolletDescriptor};
pub use crate::error::{Error, UrlError};
pub use crate::liquidex::{AssetAmount, LiquidexProposal, Unvalidated, Validated};
pub use crate::model::{
    AddressResult, ExternalUtxo, IssuanceDetails, Recipient, UnvalidatedRecipient, WalletTx,
    WalletTxOut,
};
#[cfg(feature = "openamp")]
pub use crate::openamp::{
    compute_aid, decode_enclave_spend, enclave_sighash, prevouts_to_txouts, tagged_hash,
    DecodedInput, DecodedOutput, EnclaveAddress, EnclaveBalance, EnclavePrevout,
    EnclaveSpendEffects, OpenampClient, OpenampUser, ToSign, TransferDraft, TransferResult,
    TAG_CHALLENGE, TAG_DOCUMENT,
};
pub use crate::pegin::fed_peg_script;
#[cfg(feature = "registry")]
pub use crate::registry::RegistryAssetData;
pub use crate::tx_details::{TxDetails, TxOpt, TxOutDetails, TxsOpt};
pub use crate::wollet::DirectoryIdHash;

// Re-export store types from lwk_common
#[cfg(feature = "sequentia")]
pub use crate::coinjoin::{sign_coinjoin_inputs, CoinjoinInput};
#[cfg(feature = "sequentia")]
pub use crate::seqdex_htlc::{
    build_claim_tx, build_htlc_redeem_script, build_refund_tx, generate_swap_secret,
    pubkey_for_secret, secret_from_hex, SeqHtlcSpend, SwapSecret,
};
#[cfg(feature = "sequentia")]
pub use crate::seqdex_swap::{SeqdexSwapRequest, SeqdexSwapRequestOpts, SeqdexUnblindedInput};
#[cfg(feature = "sequentia")]
pub use crate::seqob_covenant::{
    build_covenant_fill_tx, build_covenant_refund_tx, covenant_secret_from_hex,
    maker_payout_program, CovenantFillPlan, CovenantInput, CovenantRefundInput, CovenantRefundPlan,
    FillCredit, FillRemainder, TakerFundingInput,
};
#[cfg(feature = "sequentia")]
pub use crate::sequentia_delegation::{
    build_delegation_create_tx, build_delegation_spend_tx, parse_delegation_script,
    sequentia_delegation_script, DelegationCreatePlan, DelegationSpendPlan,
};
#[cfg(feature = "sequentia")]
pub use crate::sequentia_stake_records::{
    build_record_create_tx, build_unbond_claim_tx, build_unbond_tx, check_statement_genesis,
    parse_record_statement, parse_stake_script, parse_unbond_script, pos_records_v2_height,
    record_statement_expiry, record_statement_hash, sequentia_unbond_script, sign_key_coin_input,
    sign_stake_record_input, stake_record_sighash, ParsedStakeScript, RecordCreatePlan,
    StakeOutput, StakeRecordSigning, UnbondClaimPlan, UnbondPlan, UnbondingOutput,
    RECORD_STATEMENT_EXPIRY_BLOCKS, RECORD_STATEMENT_MAX_EXPIRY,
    RECORD_STATEMENT_MAX_EXPIRY_BLOCKS, RECORD_STATEMENT_MAX_VOUT,
    RECORD_STATEMENT_THIRD_PARTY_EXPIRY_BLOCKS, SEQUENTIA_TESTNET_POS_RECORDS_V2_HEIGHT,
};
pub use crate::signing_scope::{
    strip_key_origins, RelativeLock, ScopeIssuance, ScopeOutput, ScopeRefusal, SignedCoin,
    SigningScope,
};
pub use crate::staking_key::{StakingKeyCoin, STAKING_KEY_PATH, STAKING_KEY_WILDCARD_INDEX};
#[cfg(feature = "sequentia")]
pub use crate::staking_rewards::{
    attribute_rewards, batches, decide, AutoConvertSettings, ConvertTarget, Decision, OwnedOutput,
    Quote, RewardBatch, RewardSource, SignerRelation, StakingReward, StakingScripts, TxFacts,
    SEQUENTIA_COINBASE_MATURITY,
};
#[cfg(feature = "sequentia")]
pub use crate::tx_builder::sequentia_stake_script;
pub use crate::tx_builder::{
    data_output_script, BuiltTx, TxBuilder, WolletTxBuilder, MAX_DATA_OUTPUT_BYTES,
};
pub use crate::update::{DownloadTxResult, Update};
pub use crate::util::EC;
pub use crate::wollet::{Tip, Wollet, WolletBuilder};
pub use lwk_common::{
    BoxError, DynStore, EncryptedStore, EncryptedStoreError, FakeStore, FileStore, MemoryStore,
    Store,
};

pub use lwk_common::Network;

#[cfg(feature = "prices")]
pub use crate::prices::{
    CurrencyCode, ExchangeRate, ExchangeRates, PricesFetcher, PricesFetcherBuilder,
};

#[cfg(feature = "prices")]
pub use crate::pos::PosConfig;

#[cfg(feature = "electrum")]
pub use crate::wollet::full_scan_to_index_with_electrum_client;
#[cfg(feature = "electrum")]
pub use crate::wollet::full_scan_with_electrum_client;
#[cfg(feature = "electrum")]
pub use clients::blocking::electrum_client::{ElectrumClient, ElectrumOptions};

#[cfg(feature = "esplora")]
pub use age;

pub use crate::clients::asyncr;

#[cfg(feature = "electrum")]
pub use crate::clients::blocking;

#[cfg(feature = "elements_rpc")]
pub use clients::blocking::ElementsRpcClient;

#[cfg(feature = "elements_rpc")]
pub use bitcoincore_rpc;

pub use elements_miniscript;
pub use elements_miniscript::elements;
pub use elements_miniscript::elements::bitcoin::{self, hashes, secp256k1};

/// The blinding public key used for confidential addresses.
pub type BlindingPublicKey = elements::secp256k1_zkp::PublicKey;

pub(crate) mod hex {
    use elements::{hashes::hex::DisplayHex, hex::Error, hex::FromHex};

    pub fn _encode(data: &[u8]) -> String {
        data.to_lower_hex_string()
    }

    pub fn _decode(data: &str) -> Result<Vec<u8>, Error> {
        Vec::<u8>::from_hex(data)
    }
}
