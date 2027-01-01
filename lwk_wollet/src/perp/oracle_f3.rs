//! Format 3 root signatures and depth-eight market openings (sections 3.1 and 3.2).
//! The caller authenticates the committee, catalog, clock and live beacon spends.

use crate::bitcoin::{
    hashes::{sha256, Hash, HashEngine},
    secp256k1::{schnorr::Signature, Message, Secp256k1, Verification, XOnlyPublicKey},
};

use super::{price, PerpError};

const MAX_FUNDING: u128 = 100_000_000_000_000_000_000 << 32;
const SESSION_OPEN: u8 = 1;
const FEED_HALTED: u8 = 2;

fn take<const N: usize>(bytes: &mut &[u8]) -> Result<[u8; N], PerpError> {
    let (field, rest) = bytes
        .split_first_chunk()
        .ok_or(PerpError::Invalid("oracle length"))?;
    *bytes = rest;
    Ok(*field)
}

/// One signer's fixed-width observation, before signing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Format3Message {
    /// BIP-340 signing key.
    pub key: XOnlyPublicKey,
    /// Unix timestamp in seconds.
    pub time: u32,
    /// Root of the 256 market slots.
    pub markets_root: [u8; 32],
    /// Signer observation counter.
    pub seq_no: u64,
    /// Current beacon witness program.
    pub beacon: [u8; 32],
}

impl Format3Message {
    fn validate(&self) -> Result<(), PerpError> {
        if self.time < 500_000_000 || self.beacon == [0; 32] {
            return Err(PerpError::Invalid("oracle timestamp or beacon"));
        }
        Ok(())
    }

    /// Encode the exact signing preimage.
    pub fn encode(&self) -> Result<[u8; 110], PerpError> {
        self.validate()?;
        let mut bytes = [0; 110];
        bytes[0] = 3;
        bytes[1..33].copy_from_slice(&self.key.serialize());
        bytes[33..37].copy_from_slice(&self.time.to_le_bytes());
        bytes[37] = 8;
        bytes[38..70].copy_from_slice(&self.markets_root);
        bytes[70..78].copy_from_slice(&self.seq_no.to_le_bytes());
        bytes[78..].copy_from_slice(&self.beacon);
        Ok(bytes)
    }

    /// Parse one canonical message, rejecting trailing bytes.
    pub fn decode(mut bytes: &[u8]) -> Result<Self, PerpError> {
        if bytes.len() != 110 || take::<1>(&mut bytes)? != [3] {
            return Err(PerpError::Invalid("oracle format"));
        }
        let key = XOnlyPublicKey::from_slice(&take::<32>(&mut bytes)?)
            .map_err(|_| PerpError::Invalid("oracle key"))?;
        let time = u32::from_le_bytes(take(&mut bytes)?);
        if take::<1>(&mut bytes)? != [8] {
            return Err(PerpError::Invalid("oracle tree depth"));
        }
        let msg = Self {
            key,
            time,
            markets_root: take(&mut bytes)?,
            seq_no: u64::from_le_bytes(take(&mut bytes)?),
            beacon: take(&mut bytes)?,
        };
        msg.validate()?;
        Ok(msg)
    }

    /// Tagged SHA256 digest for BIP-340 signing.
    pub fn digest(&self) -> Result<[u8; 32], PerpError> {
        let tag = sha256::Hash::hash(b"Sequentia/oracle/perp-root");
        let mut engine = sha256::Hash::engine();
        engine.input(tag.as_byte_array());
        engine.input(tag.as_byte_array());
        engine.input(&self.encode()?);
        Ok(sha256::Hash::from_engine(engine).to_byte_array())
    }

    /// Verify the signature under the embedded key. Committee membership is
    /// checked separately by [`verify_quorum`].
    pub fn verify(
        &self,
        secp: &Secp256k1<impl Verification>,
        sig: &Signature,
    ) -> Result<(), PerpError> {
        secp.verify_schnorr(sig, &Message::from_digest(self.digest()?), &self.key)
            .map_err(|_| PerpError::Invalid("oracle signature"))
    }
}

/// Static fields shared with the vault's authenticated market catalog.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MarketId {
    /// Slot in 0..256, encoded as a little-endian u16.
    pub market_id: u8,
    /// Base identifier in wire order.
    pub base: [u8; 32],
    /// Quote identifier in wire order.
    pub quote: [u8; 32],
    /// Decimal exponent of the base unit.
    pub decimals: u8,
}

/// Market observation or the component-wise quorum result in the same units.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MarketLeaf {
    /// Catalog identity.
    pub market: MarketId,
    /// Mark in USD reference atoms per whole unit.
    pub mark: u64,
    /// Sixty-second time-weighted average in the same units.
    pub twap60: u64,
    /// Signed cumulative funding in units of 2^-32 USD reference atoms.
    pub funding: i128,
    /// Bit zero indicates an open session, bit one a halted feed.
    pub flags: u8,
}

impl MarketLeaf {
    pub(super) fn validate(&self) -> Result<(), PerpError> {
        price(self.mark)?;
        price(self.twap60)?;
        if self.funding.unsigned_abs() > MAX_FUNDING
            || self.market.decimals > 12
            || self.flags & !(SESSION_OPEN | FEED_HALTED) != 0
        {
            return Err(PerpError::Invalid("market leaf"));
        }
        Ok(())
    }

    /// Whether the reference session is open.
    pub fn session_open(&self) -> bool {
        self.flags & SESSION_OPEN != 0
    }

    /// Whether the feed is frozen due to a halt.
    pub fn feed_halted(&self) -> bool {
        self.flags & FEED_HALTED != 0
    }

    /// Canonical leaf preimage including the zero domain byte.
    pub fn encode(&self) -> Result<[u8; 101], PerpError> {
        self.validate()?;
        let mut bytes = [0; 101];
        bytes[1..3].copy_from_slice(&u16::from(self.market.market_id).to_le_bytes());
        bytes[3..35].copy_from_slice(&self.market.base);
        bytes[35..67].copy_from_slice(&self.market.quote);
        bytes[67..75].copy_from_slice(&self.mark.to_le_bytes());
        bytes[75..83].copy_from_slice(&self.twap60.to_le_bytes());
        bytes[83..99].copy_from_slice(&self.funding.to_le_bytes());
        bytes[99] = self.market.decimals;
        bytes[100] = self.flags;
        Ok(bytes)
    }

    /// Decode exactly one allocated slot. Reject indices outside the tree.
    pub fn decode(mut bytes: &[u8]) -> Result<Self, PerpError> {
        if bytes.len() != 101 || take::<1>(&mut bytes)? != [0] {
            return Err(PerpError::Invalid("market encoding"));
        }
        let market_id = u8::try_from(u16::from_le_bytes(take(&mut bytes)?))
            .map_err(|_| PerpError::Invalid("market index"))?;
        let base = take(&mut bytes)?;
        let quote = take(&mut bytes)?;
        let leaf = Self {
            mark: u64::from_le_bytes(take(&mut bytes)?),
            twap60: u64::from_le_bytes(take(&mut bytes)?),
            funding: i128::from_le_bytes(take(&mut bytes)?),
            market: MarketId {
                market_id,
                base,
                quote,
                decimals: take::<1>(&mut bytes)?[0],
            },
            flags: take::<1>(&mut bytes)?[0],
        };
        leaf.validate()?;
        Ok(leaf)
    }
}

/// A single signer's market leaf and siblings from leaf level to root.
#[derive(Clone, Copy, Debug)]
pub struct MarketProof {
    /// Observation committed at the catalog slot.
    pub leaf: MarketLeaf,
    /// Siblings ordered by increasing bit number of the slot.
    pub siblings: [[u8; 32]; 8],
}

impl MarketProof {
    /// Reconstruct the signed root, consuming the index least significant bit first.
    pub fn root(&self) -> Result<[u8; 32], PerpError> {
        let mut node = sha256::Hash::hash(&self.leaf.encode()?).to_byte_array();
        for (bit, sibling) in self.siblings.iter().enumerate() {
            let (left, right) = if self.leaf.market.market_id & (1 << bit) == 0 {
                (&node, sibling)
            } else {
                (sibling, &node)
            };
            let mut engine = sha256::Hash::engine();
            engine.input(&[1]);
            engine.input(left);
            engine.input(right);
            node = sha256::Hash::from_engine(engine).to_byte_array();
        }
        Ok(node)
    }

    /// Check both the authenticated catalog identity and the Merkle opening.
    pub fn verify(&self, expected: &MarketId, root: &[u8; 32]) -> Result<(), PerpError> {
        if self.leaf.market != *expected || self.root()? != *root {
            return Err(PerpError::Invalid("market proof"));
        }
        Ok(())
    }
}

/// Root signature with a zero-based committee index.
#[derive(Clone, Copy, Debug)]
pub struct Attestation {
    /// Index in 0..7.
    pub signer: u8,
    /// Signed root and beacon.
    pub message: Format3Message,
    /// BIP-340 signature over the tagged message digest.
    pub signature: Signature,
}

/// Five synchronized, verified roots reusable across all requested markets.
#[derive(Debug)]
pub struct VerifiedRoots([[u8; 32]; 5]);

/// Verify the five signatures once and enforce committee order and clock bounds.
pub fn verify_quorum(
    committee: &[[u8; 32]; 7],
    attestations: &[Attestation; 5],
    time_floor: u32,
) -> Result<VerifiedRoots, PerpError> {
    for (i, key) in committee.iter().enumerate() {
        if committee[..i].contains(key) || XOnlyPublicKey::from_slice(key).is_err() {
            return Err(PerpError::Invalid("oracle committee"));
        }
    }
    let secp = Secp256k1::verification_only();
    let mut previous = None;
    let (mut earliest, mut latest) = (u32::MAX, 0);
    for a in attestations {
        let msg = &a.message;
        if previous.is_some_and(|i| i >= a.signer)
            || committee.get(usize::from(a.signer)) != Some(&msg.key.serialize())
        {
            return Err(PerpError::Invalid("oracle signer"));
        }
        previous = Some(a.signer);
        earliest = earliest.min(msg.time);
        latest = latest.max(msg.time);
        if earliest < time_floor || latest - earliest > 120 {
            return Err(PerpError::Invalid("oracle synchronization"));
        }
        msg.verify(&secp, &a.signature)?;
    }
    Ok(VerifiedRoots(
        attestations.each_ref().map(|a| a.message.markets_root),
    ))
}

impl VerifiedRoots {
    /// Verify openings in signer order and aggregate each field independently.
    pub fn verify_market(
        &self,
        expected: &MarketId,
        proofs: &[MarketProof; 5],
    ) -> Result<MarketLeaf, PerpError> {
        fn median<T: Ord + Copy>(mut samples: [T; 5]) -> T {
            samples.sort_unstable();
            samples[2]
        }
        for (proof, root) in proofs.iter().zip(&self.0) {
            proof.verify(expected, root)?;
        }
        let leaves = proofs.each_ref().map(|p| p.leaf);
        let majority = |bit| leaves.iter().filter(|l| l.flags & bit != 0).count() >= 3;
        Ok(MarketLeaf {
            market: *expected,
            mark: median(leaves.map(|l| l.mark)),
            twap60: median(leaves.map(|l| l.twap60)),
            funding: median(leaves.map(|l| l.funding)),
            flags: u8::from(majority(SESSION_OPEN)) | (u8::from(majority(FEED_HALTED)) << 1),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bitcoin::{
        hashes::hex::DisplayHex,
        secp256k1::{Keypair, SecretKey},
    };
    use crate::perp::LIMIT;

    const TIME: u32 = 1_798_000_000;

    fn message() -> Format3Message {
        Format3Message {
            key: XOnlyPublicKey::from_slice(&[0xaa; 32]).unwrap(),
            time: TIME,
            markets_root: [0xbb; 32],
            seq_no: 42,
            beacon: [0xcc; 32],
        }
    }

    fn proof() -> MarketProof {
        MarketProof {
            leaf: MarketLeaf {
                market: MarketId {
                    market_id: 8,
                    base: [0x11; 32],
                    quote: [0x22; 32],
                    decimals: 6,
                },
                mark: 10_000_000_000,
                twap60: 10_000_000_000,
                funding: -123456789,
                flags: 1,
            },
            siblings: std::array::from_fn(|i| [i as u8; 32]),
        }
    }

    #[test]
    fn reference_preimages_and_lsb_path() {
        // verify_perp_math.py check_byte_widths, with sibling i = [i; 32].
        let msg = message();
        assert_eq!(Format3Message::decode(&msg.encode().unwrap()), Ok(msg));
        assert_eq!(
            msg.digest().unwrap().to_lower_hex_string(),
            "71bfd7db4d39d58e96acedc7353b34a22c9693b9be5afb77d9de8d47eab2e0ff"
        );
        let p = proof();
        let bytes = p.leaf.encode().unwrap();
        assert_eq!(MarketLeaf::decode(&bytes), Ok(p.leaf));
        assert_eq!(
            sha256::Hash::hash(&bytes).to_string(),
            "5300b5b471dbb178ab6e80b0ce5d9cea11ae38dae484094b29ab2a51c50b43c6"
        );
        assert_eq!(
            p.root().unwrap().to_lower_hex_string(),
            "a040bc78c1bdb80b288627e93b3a36a6f60350d72d6099440021e8107f6f8cf8"
        );
    }

    #[test]
    fn reject_noncanonical_encodings() {
        let bytes = message().encode().unwrap();
        for range in [0..1, 1..33, 33..37, 37..38, 78..110] {
            let mut bad = bytes;
            bad[range].fill(0);
            assert!(Format3Message::decode(&bad).is_err());
        }
        assert!(Format3Message::decode(&bytes[..109]).is_err());
        assert!(Format3Message::decode(&[&bytes[..], &[0]].concat()).is_err());
        let bytes = proof().leaf.encode().unwrap();
        for (i, b) in [(0, 1), (2, 1), (99, 13), (100, 4), (100, 128)] {
            let mut bad = bytes;
            bad[i] = b;
            assert!(MarketLeaf::decode(&bad).is_err());
        }
        assert!(MarketLeaf::decode(&bytes[..100]).is_err());
        assert!(MarketLeaf::decode(&[&bytes[..], &[0]].concat()).is_err());
    }

    #[test]
    fn domain_endpoints() {
        let mut l = proof().leaf;
        l.market.market_id = 255;
        l.market.decimals = 12;
        l.mark = 1;
        l.twap60 = LIMIT;
        for value in [MAX_FUNDING as i128, -(MAX_FUNDING as i128)] {
            l.funding = value;
            assert_eq!(MarketLeaf::decode(&l.encode().unwrap()), Ok(l));
            l.funding += value.signum();
            assert!(l.encode().is_err());
        }
        l.funding = i128::MIN;
        assert!(l.encode().is_err());
        l.funding = 0;
        for bad in [0, LIMIT + 1] {
            assert!(MarketLeaf { mark: bad, ..l }.encode().is_err());
            assert!(MarketLeaf { twap60: bad, ..l }.encode().is_err());
        }
        for (time, valid) in [(499_999_999, false), (500_000_000, true), (u32::MAX, true)] {
            assert_eq!(Format3Message { time, ..message() }.encode().is_ok(), valid);
        }
    }

    fn bundle(times: [u32; 5]) -> ([[u8; 32]; 7], [Attestation; 5], [MarketProof; 5]) {
        let secp = Secp256k1::new();
        let keys: [Keypair; 7] = std::array::from_fn(|i| {
            Keypair::from_secret_key(&secp, &SecretKey::from_slice(&[i as u8 + 1; 32]).unwrap())
        });
        let mut proofs = [proof(); 5];
        let attestations = std::array::from_fn(|i| {
            let signer = [0, 1, 3, 4, 6][i];
            let key = keys[signer];
            let p = &mut proofs[i];
            p.leaf.mark = [1, 10010, 10020, 10030, LIMIT][i];
            p.leaf.twap60 = [55, 22, 44, 11, 33][i];
            p.leaf.funding = [-2, 0, -3, 9, -1][i];
            p.leaf.flags = [1, 3, 0, 2, 2][i];
            let msg = Format3Message {
                key: key.x_only_public_key().0,
                time: times[i],
                markets_root: p.root().unwrap(),
                ..message()
            };
            let signature =
                secp.sign_schnorr_no_aux_rand(&Message::from_digest(msg.digest().unwrap()), &key);
            Attestation {
                signer: signer as u8,
                message: msg,
                signature,
            }
        });
        (
            keys.map(|k| k.x_only_public_key().0.serialize()),
            attestations,
            proofs,
        )
    }

    #[test]
    fn distinct_signed_roots_and_independent_medians() {
        let (keys, a, mut proofs) = bundle([TIME, TIME + 60, TIME + 120, TIME, TIME + 30]);
        let roots = verify_quorum(&keys, &a, TIME).unwrap();
        let market = proofs[0].leaf.market;
        let v = roots.verify_market(&market, &proofs).unwrap();
        assert_eq!((v.mark, v.twap60, v.funding, v.flags), (10020, 33, -1, 2));
        for wrong in [
            MarketId {
                market_id: 9,
                ..market
            },
            MarketId {
                base: [0; 32],
                ..market
            },
            MarketId {
                quote: [0; 32],
                ..market
            },
            MarketId {
                decimals: 8,
                ..market
            },
        ] {
            assert!(roots.verify_market(&wrong, &proofs).is_err());
        }
        proofs[4].siblings[7][0] ^= 1;
        assert!(roots.verify_market(&market, &proofs).is_err());
        proofs.swap(0, 1);
        assert!(roots.verify_market(&market, &proofs).is_err());
    }

    #[test]
    fn reject_bad_quorums_and_replayed_signatures() {
        let (mut keys, a, _) = bundle([TIME + 60, TIME + 121, TIME, TIME + 60, TIME + 60]);
        assert!(verify_quorum(&keys, &a, TIME).is_err());
        let (_, a, _) = bundle([TIME; 5]);
        assert!(verify_quorum(&keys, &a, TIME + 1).is_err());
        let reject = |bad| assert!(verify_quorum(&keys, &bad, TIME).is_err());
        let mut bad = a;
        bad.swap(0, 1);
        reject(bad);
        let mut bad = a;
        bad[1] = a[0];
        reject(bad);
        let mut bad = a;
        bad[4].signer = 7;
        reject(bad);
        bad[4].signer = 5;
        reject(bad);
        let mut bad = a;
        bad[3].message.seq_no += 1;
        reject(bad);
        keys[2] = keys[0];
        assert!(verify_quorum(&keys, &a, TIME).is_err());
    }
}
