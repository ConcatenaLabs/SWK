//! Bitcoin parent-chain wallet, wasm binding. The chain is testnet4 by default, or
//! testnet5 through `BtcWallet.withParentChain`.
//!
//! Every standard Sequentia wallet is Bitcoin + Sequentia from one seed; this
//! exposes the kit's async BTC wallet ([`lwk_wollet::btc`]) to the web wallet so
//! `btc.js` can be retired. The unconfidential receive address is shared with the
//! Sequentia side (same BIP84 keychain, same `tb` HRP), so a single address holds
//! on both chains.

use lwk_wollet::btc::{self, addr::ChainAddressParams, BtcPrepared as CoreBtcPrepared, BtcScan as CoreBtcScan};
use lwk_wollet::btc::parent::ParentChain;
use wasm_bindgen::prelude::*;

use crate::Error;

fn to_err(e: lwk_wollet::Error) -> Error {
    Error::Generic(e.to_string())
}

/// Checks that `origin` is `http(s)://host[:port]`, with an optional trailing `/`.
fn check_origin(origin: &str) -> Result<(), Error> {
    let host = origin.strip_prefix("https://").or_else(|| origin.strip_prefix("http://"));
    if host.is_some_and(|h| !h.starts_with('/'))
        && !has_url_delimiter(origin)
        && reqwest::Url::parse(origin).is_ok_and(|url| {
            url.has_host()
                && url.username().is_empty()
                && url.password().is_none()
                && url.path() == "/"
                && url.query().is_none()
                && url.fragment().is_none()
        })
    {
        return Ok(());
    }
    Err(Error::Generic(format!("invalid origin '{origin}': expected http(s)://host[:port]")))
}

/// Checks that `path` is not blank and has no query or fragment. `/` is the root.
fn check_api_path(path: &str) -> Result<(), Error> {
    if path.is_empty() || has_url_delimiter(path) {
        return Err(Error::Generic(format!("invalid API path '{path}': expected a path such as /api")));
    }
    Ok(())
}

fn has_url_delimiter(s: &str) -> bool {
    s.contains(|c: char| c.is_whitespace() || c == '?' || c == '#')
}

/// The result of a gap-limit scan of the Bitcoin keychain.
#[wasm_bindgen]
pub struct BtcScan {
    inner: CoreBtcScan,
}

impl From<CoreBtcScan> for BtcScan {
    fn from(inner: CoreBtcScan) -> Self {
        Self { inner }
    }
}

#[wasm_bindgen]
impl BtcScan {
    /// Confirmed + mempool balance, in sats.
    #[wasm_bindgen(getter, js_name = balanceSats)]
    pub fn balance_sats(&self) -> u64 {
        self.inner.balance_sats
    }

    /// Next unused external index (receive normally reuses the shared address).
    #[wasm_bindgen(getter, js_name = externalNext)]
    pub fn external_next(&self) -> u32 {
        self.inner.external_next
    }

    /// Next change index to use for a new transaction.
    #[wasm_bindgen(getter, js_name = changeNext)]
    pub fn change_next(&self) -> u32 {
        self.inner.change_next
    }
}

/// A built, signed (but not yet broadcast) Bitcoin transaction.
#[wasm_bindgen]
pub struct BtcPrepared {
    inner: CoreBtcPrepared,
}

impl From<CoreBtcPrepared> for BtcPrepared {
    fn from(inner: CoreBtcPrepared) -> Self {
        Self { inner }
    }
}

#[wasm_bindgen]
impl BtcPrepared {
    /// Raw transaction hex, ready to broadcast.
    #[wasm_bindgen(getter)]
    pub fn hex(&self) -> String {
        self.inner.hex.clone()
    }

    /// The transaction id.
    #[wasm_bindgen(getter)]
    pub fn txid(&self) -> String {
        self.inner.txid.clone()
    }

    /// Fee paid, in sats.
    #[wasm_bindgen(getter, js_name = feeSats)]
    pub fn fee_sats(&self) -> u64 {
        self.inner.fee_sats
    }

    /// Virtual size (vbytes) of the signed transaction.
    #[wasm_bindgen(getter)]
    pub fn vsize(&self) -> u64 {
        self.inner.vsize
    }

    /// Number of inputs selected.
    #[wasm_bindgen(getter)]
    pub fn inputs(&self) -> u32 {
        self.inner.inputs
    }
}

/// A wallet on the configured Bitcoin parent chain (testnet4 by default, or testnet5
/// through `withParentChain`), served by an Esplora API. Holds no secret: the recovery
/// phrase is passed per signing call (the web wallet keeps it as it does for the
/// Sequentia signer).
#[wasm_bindgen]
pub struct BtcWallet {
    params: ChainAddressParams,
    t4_api: String,
}

#[wasm_bindgen]
impl BtcWallet {
    /// A BTC wallet on the default parent chain, testnet4, served by the Esplora at
    /// `t4_api`. This must be an absolute URL such as `https://host/testnet4/api`, not
    /// a relative path, and is not checked here. For testnet5 use `withParentChain`.
    #[wasm_bindgen(constructor)]
    pub fn new(t4_api: String) -> BtcWallet {
        BtcWallet { params: ChainAddressParams::testnet(), t4_api }
    }

    /// A wallet on the parent chain named `chain` (`testnet4` or `testnet5`), served
    /// by the Esplora at `origin`. `api_path` replaces the chain's usual path
    /// (`/testnet4/api` or `/testnet5/api`). Addresses are the same on both chains.
    ///
    /// `origin` must be an `http(s)://host` URL, not a relative path. `api_path` must
    /// not be blank; `/` selects an Esplora at the root of `origin`. Neither may
    /// contain whitespace, a query or a fragment.
    #[wasm_bindgen(js_name = withParentChain)]
    pub fn with_parent_chain(
        chain: &str,
        origin: &str,
        api_path: Option<String>,
    ) -> Result<BtcWallet, Error> {
        let chain: ParentChain = chain.parse().map_err(to_err)?;
        check_origin(origin)?;
        if let Some(path) = &api_path {
            check_api_path(path)?;
        }
        Ok(BtcWallet {
            params: chain.address_params(),
            t4_api: chain.esplora_url(origin, api_path.as_deref()),
        })
    }

    /// The `tb1` address at `index` (external/internal). Normal receive reuses the
    /// shared Sequentia address; this is for BTC-specific flows + alignment checks.
    pub fn address(&self, mnemonic: &str, internal: bool, index: u32) -> Result<String, Error> {
        btc::address(&self.params, mnemonic, internal, index).map_err(to_err)
    }

    /// Gap-scan the keychain; returns the parent chain balance + next indices.
    pub async fn scan(&self, mnemonic: String) -> Result<BtcScan, Error> {
        let params = self.params;
        let base = self.t4_api.clone();
        let s = btc::wallet_async::scan(&params, &mnemonic, &base).await.map_err(to_err)?;
        Ok(s.into())
    }

    /// Build + sign a P2WPKH send (NOT broadcast). `amount` is sats, `feeRate` is
    /// sat/vB; the wallet rescans so the UTXO set + change index are current.
    pub async fn prepare(
        &self,
        mnemonic: String,
        dest: String,
        amount: u64,
        fee_rate: f64,
    ) -> Result<BtcPrepared, Error> {
        let params = self.params;
        let base = self.t4_api.clone();
        let p = btc::wallet_async::prepare(&params, &mnemonic, &base, &dest, amount, fee_rate).await.map_err(to_err)?;
        Ok(p.into())
    }

    /// Broadcast a signed transaction hex to the parent chain; returns the txid.
    pub async fn broadcast(&self, tx_hex: String) -> Result<String, Error> {
        let base = self.t4_api.clone();
        btc::wallet_async::broadcast(&base, &tx_hex).await.map_err(to_err)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MNEMONIC: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

    #[test]
    fn parent_chain_selects_only_the_endpoint() {
        let default = BtcWallet::new("https://h/testnet4/api".into());
        let t4 = BtcWallet::with_parent_chain("testnet4", "https://h", None).unwrap();
        assert_eq!(t4.t4_api, default.t4_api);
        let t5 = BtcWallet::with_parent_chain("testnet5", "https://h/", None).unwrap();
        assert_eq!(t5.t4_api, "https://h/testnet5/api");
        let custom = BtcWallet::with_parent_chain("testnet5", "https://h", Some("/btc".into()));
        assert_eq!(custom.unwrap().t4_api, "https://h/btc");
        assert!(BtcWallet::with_parent_chain("testnet3", "https://h", None).is_err());

        let address = |w: &BtcWallet| w.address(MNEMONIC, false, 0).unwrap();
        assert!(address(&default).starts_with("tb1q"));
        assert_eq!(address(&t4), address(&default));
        assert_eq!(address(&t5), address(&default));
    }

    #[test]
    fn parent_chain_rejects_bad_endpoints() {
        let api = |origin: &str, path: Option<&str>| {
            BtcWallet::with_parent_chain("testnet5", origin, path.map(Into::into)).map(|w| w.t4_api)
        };
        assert_eq!(api("https://h", Some("/")).unwrap(), "https://h");
        assert_eq!(api("http://127.0.0.1:3000/", None).unwrap(), "http://127.0.0.1:3000/testnet5/api");
        assert_eq!(api("https://h:8443/", None).unwrap(), "https://h:8443/testnet5/api");

        for path in ["", "   ", " /api", "/a pi", "/api?x=1", "/api#x"] {
            assert!(api("https://h", Some(path)).is_err(), "{path:?}");
        }
        for origin in [
            "",
            "/",
            "   ",
            "sequentiatestnet.com",
            "/testnet5/api",
            "ftp://h",
            "https://",
            "https:///h",
            " https://h ",
            "https://h\n",
            "https://h h",
            "https://h?x=1",
            "https://h#x",
            "https://h/prefix",
            "https://h/prefix/",
            "https://user:pass@h",
        ] {
            assert!(api(origin, None).is_err(), "{origin:?}");
        }
    }
}
