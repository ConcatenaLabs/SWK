//! The Bitcoin parent chain a Sequentia network anchors to.
//!
//! [`ParentChain::Testnet4`] (BIP 94) is the default and is what the live testnet
//! uses. [`ParentChain::Testnet5`] (BIP 95) is opt-in. Both share one address space
//! (`m/84'/1'/0'`, HRP `tb`), so an address does not tell them apart: the chain a
//! wallet reads is decided by the Esplora endpoint it is given.

use std::str::FromStr;

use super::addr::ChainAddressParams;
use crate::bitcoin::constants::genesis_block;
use crate::bitcoin::hashes::Hash;
use crate::bitcoin::p2p::Magic;
use crate::bitcoin::{BlockHash, CompactTarget, Network, Target};
use crate::error::Error;

/// Genesis block hash of Testnet 5, in internal byte order.
const TESTNET5_GENESIS: [u8; 32] = [
    0x97, 0xd4, 0x91, 0x4a, 0x67, 0x0d, 0x20, 0x4b, 0x47, 0x6a, 0xff, 0x6f, 0xfd, 0x46, 0x45, 0x3d,
    0x33, 0x1c, 0xdc, 0x52, 0x32, 0x7d, 0x7e, 0x63, 0xc1, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// A Bitcoin test network that can serve as the parent chain.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub enum ParentChain {
    /// Bitcoin Testnet 4 (BIP 94), the default.
    #[default]
    Testnet4,
    /// Bitcoin Testnet 5 (BIP 95).
    Testnet5,
}

impl ParentChain {
    /// The name Bitcoin Core gives the chain, which [`FromStr`] parses.
    pub fn name(self) -> &'static str {
        match self {
            Self::Testnet4 => "testnet4",
            Self::Testnet5 => "testnet5",
        }
    }

    /// Message start bytes, in wire order.
    pub fn magic(self) -> Magic {
        match self {
            Self::Testnet4 => Magic::TESTNET4,
            Self::Testnet5 => Magic::from_bytes([0x46, 0x49, 0x56, 0x45]), // "FIVE"
        }
    }

    /// Default P2P port.
    pub fn p2p_port(self) -> u16 {
        match self {
            Self::Testnet4 => 48333,
            Self::Testnet5 => 18353,
        }
    }

    /// The proof of work limit as it appears in a header's `nBits`.
    pub fn pow_limit_bits(self) -> CompactTarget {
        CompactTarget::from_consensus(match self {
            Self::Testnet4 => 0x1d00_ffff,
            Self::Testnet5 => 0x1a0f_ffff,
        })
    }

    /// The proof of work limit, expanded from [`Self::pow_limit_bits`].
    pub fn pow_limit(self) -> Target {
        Target::from_compact(self.pow_limit_bits())
    }

    /// Hash of the genesis block.
    pub fn genesis_hash(self) -> BlockHash {
        match self {
            Self::Testnet4 => genesis_block(Network::Testnet4).block_hash(),
            Self::Testnet5 => BlockHash::from_byte_array(TESTNET5_GENESIS),
        }
    }

    /// Path under which a deployment serves this chain's Esplora API.
    pub fn esplora_path(self) -> &'static str {
        match self {
            Self::Testnet4 => "/testnet4/api",
            Self::Testnet5 => "/testnet5/api",
        }
    }

    /// Esplora base URL on `origin`, at `path` or else at [`Self::esplora_path`].
    /// The path `/` selects the root of `origin`. The URL never ends with a slash.
    pub fn esplora_url(self, origin: &str, path: Option<&str>) -> String {
        let origin = origin.trim_end_matches('/');
        let path = path.unwrap_or(self.esplora_path()).trim_matches('/');
        if path.is_empty() {
            return origin.to_string();
        }
        format!("{origin}/{path}")
    }

    /// The shared `tb1...` address parameters, the same for both chains.
    pub fn address_params(self) -> ChainAddressParams {
        ChainAddressParams::testnet()
    }
}

impl std::fmt::Display for ParentChain {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}

impl FromStr for ParentChain {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self, Error> {
        [Self::Testnet4, Self::Testnet5]
            .into_iter()
            .find(|c| c.name() == s)
            .ok_or_else(|| {
                Error::Generic(format!(
                    "unknown parent chain '{s}': expected testnet4 or testnet5"
                ))
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn testnet4_stays_the_default() {
        let c = ParentChain::default();
        assert_eq!(c, ParentChain::Testnet4);
        assert_eq!(c.magic(), Network::Testnet4.magic());
        assert_eq!(c.p2p_port(), 48333);
        assert_eq!(c.pow_limit(), Target::MAX_ATTAINABLE_TESTNET);
        assert_eq!(
            c.genesis_hash().to_string(),
            "00000000da84f2bafbbc53dee25a72ae507ff4914b867c565be350b0da8bf043"
        );
        assert_eq!(
            c.esplora_url("https://sequentiatestnet.com", None),
            "https://sequentiatestnet.com/testnet4/api"
        );
    }

    #[test]
    fn testnet5_follows_bip95() {
        let c: ParentChain = "testnet5".parse().unwrap();
        assert_eq!(c.to_string(), "testnet5");
        assert_eq!(c.magic().to_bytes(), 0x4649_5645u32.to_be_bytes());
        assert_eq!(c.p2p_port(), 18353);
        assert_eq!(c.pow_limit_bits().to_consensus(), 0x1a0f_ffff);
        assert_eq!(
            format!("{:x}", c.pow_limit()),
            "0000000000000fffff0000000000000000000000000000000000000000000000"
        );
        assert_eq!(
            c.genesis_hash().to_string(),
            "00000000000008c1637e7d3252dc1c333d4546fd6fff6a474b200d674a91d497"
        );
        // The published genesis block meets the limit, which fixes its expansion.
        assert!(c.pow_limit().is_met_by(c.genesis_hash()));
        assert_eq!(c.esplora_url("http://h/", None), "http://h/testnet5/api");
        assert_eq!(
            c.esplora_url("http://h", Some("/btc/api/")),
            "http://h/btc/api"
        );
        assert_eq!(c.esplora_url("http://h", Some("/")), "http://h");
        assert_eq!(c.esplora_url("http://h/", Some("/")), "http://h");
        for s in ["", "Testnet5", "testnet", "main"] {
            assert!(s.parse::<ParentChain>().is_err());
        }
    }

    #[test]
    fn both_chains_share_one_address_space() {
        let want = ChainAddressParams::testnet();
        for c in [ParentChain::Testnet4, ParentChain::Testnet5] {
            let got = c.address_params();
            assert_eq!(
                (got.coin_type, got.hrp, got.network),
                (want.coin_type, want.hrp, want.network)
            );
        }
    }
}
