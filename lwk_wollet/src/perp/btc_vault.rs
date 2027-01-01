//! Bitcoin script paths, registered pledge commitments and certified liquidation digests.
//! All 32-byte identifiers use wire order. Chain finality and the unique one-atom
//! issuance must be verified by the caller before accepting a receipt.

use std::io::Read;

use elements::{AssetId, ContractHash};

use crate::bitcoin::{
    consensus::serialize,
    hashes::{sha256, Hash, HashEngine},
    opcodes::all::*,
    script::Builder,
    secp256k1::{Secp256k1, XOnlyPublicKey},
    sighash::TapSighash,
    taproot::{LeafVersion, TapLeafHash, TaprootBuilder, TaprootSpendInfo},
    Amount, OutPoint, ScriptBuf, TxOut, Txid,
};

use super::{price, settlement_scale, PerpError, SATS};

/// BIP341 unspendable internal key shared by both script trees.
pub const NUMS: [u8; 32] = [
    0x50, 0x92, 0x9b, 0x74, 0xc1, 0xa0, 0x49, 0x54, 0xb7, 0x8b, 0x4b, 0x60, 0x35, 0xe9, 0x7a, 0x5e,
    0x07, 0x8a, 0x5a, 0x0f, 0x28, 0xec, 0x96, 0xd5, 0x47, 0xbf, 0xee, 0x9a, 0xce, 0x80, 0x3a, 0xc0,
];

/// Minimum seizure or surplus output in satoshis.
pub const P2TR_DUST: u64 = 330;

/// Derive the issued asset in internal byte order from the registration input.
pub fn pledge_token_asset(reg_outpoint: elements::OutPoint) -> [u8; 32] {
    AssetId::new_issuance(reg_outpoint, ContractHash::all_zeros())
        .into_inner()
        .to_byte_array()
}

fn sha(data: &[u8]) -> [u8; 32] {
    sha256::Hash::hash(data).to_byte_array()
}

fn key(bytes: [u8; 32]) -> Result<XOnlyPublicKey, PerpError> {
    XOnlyPublicKey::from_slice(&bytes).map_err(|_| PerpError::Invalid("x-only key"))
}

fn tree(leaves: impl IntoIterator<Item = (u8, ScriptBuf)>) -> Result<TaprootSpendInfo, PerpError> {
    let mut builder = TaprootBuilder::new();
    for (depth, script) in leaves {
        builder = builder
            .add_leaf(depth, script)
            .map_err(|_| PerpError::Invalid("taproot leaf"))?;
    }
    builder
        .finalize(&Secp256k1::verification_only(), key(NUMS)?)
        .map_err(|_| PerpError::Invalid("taproot tree"))
}

fn timelock(n: u32, op: crate::bitcoin::opcodes::Opcode, trader: [u8; 32]) -> ScriptBuf {
    Builder::new()
        .push_int(n.into())
        .push_opcode(op)
        .push_opcode(OP_DROP)
        .push_slice(trader)
        .push_opcode(OP_CHECKSIG)
        .into_script()
}

/// Single-leaf NUMS tree for the trader's delayed surplus, including control block data.
pub fn p2tr_csv144(trader: [u8; 32]) -> Result<TaprootSpendInfo, PerpError> {
    key(trader)?;
    tree([(0, timelock(144, OP_CSV, trader))])
}

/// Parameters known before funding the Bitcoin vault.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct L1BtcMarginVault {
    /// Immutable vault identifier.
    pub vault_id: [u8; 32],
    /// Registration input that will issue the receipt asset.
    pub reg_outpoint: elements::OutPoint,
    /// Trader x-only key.
    pub trader: [u8; 32],
    /// Clearing maker x-only key.
    pub clearing: [u8; 32],
    /// Ordered oracle x-only keys, K1 through K7.
    pub oracles: [[u8; 32]; 7],
    /// SHA256 of the release preimage.
    pub h_rel: [u8; 32],
    /// Absolute Bitcoin height for unilateral recovery.
    pub h_btc_longstop: u32,
}

fn size64(b: Builder) -> Builder {
    b.push_opcode(OP_SIZE)
        .push_int(64)
        .push_opcode(OP_EQUALVERIFY)
}

impl L1BtcMarginVault {
    /// Trader reclaim after disclosure of the release preimage.
    pub fn l_reclaim(&self) -> ScriptBuf {
        Builder::new()
            .push_opcode(OP_SHA256)
            .push_slice(self.h_rel)
            .push_opcode(OP_EQUALVERIFY)
            .push_slice(self.trader)
            .push_opcode(OP_CHECKSIG)
            .into_script()
    }

    /// Unilateral trader recovery at the absolute longstop height.
    pub fn l_longstop(&self) -> ScriptBuf {
        timelock(self.h_btc_longstop, OP_CLTV, self.trader)
    }

    /// The 414-byte script consumes sig7 through sig1, then sigL on top.
    /// Empty oracle slots count as zero. Each present signature must be 64 bytes.
    pub fn l_liquidate(&self) -> ScriptBuf {
        self.liquidate_script(pledge_token_asset(self.reg_outpoint))
    }

    fn liquidate_script(&self, asset: [u8; 32]) -> ScriptBuf {
        let prefix = Builder::new()
            .push_slice(self.vault_id)
            .push_opcode(OP_DROP)
            .push_slice(asset)
            .push_opcode(OP_DROP);
        let mut b = size64(prefix)
            .push_slice(self.clearing)
            .push_opcode(OP_CHECKSIGVERIFY);
        for (i, k) in self.oracles.iter().enumerate() {
            if i != 0 {
                b = b.push_opcode(OP_SWAP);
            }
            b = size64(
                b.push_opcode(OP_SIZE)
                    .push_opcode(OP_0NOTEQUAL)
                    .push_opcode(OP_IF),
            )
            .push_opcode(OP_ENDIF);
            b = if i == 0 {
                b.push_slice(k).push_opcode(OP_CHECKSIG)
            } else {
                b.push_opcode(OP_SWAP)
                    .push_slice(k)
                    .push_opcode(OP_CHECKSIGADD)
            };
        }
        b.push_int(5)
            .push_opcode(OP_GREATERTHANOREQUAL)
            .into_script()
    }

    /// Build the funding tree and retain each script's Merkle proof.
    pub fn spend_info(&self) -> Result<TaprootSpendInfo, PerpError> {
        if !(4320..500_000_000).contains(&self.h_btc_longstop) {
            return Err(PerpError::Invalid("longstop"));
        }
        key(self.trader)?;
        key(self.clearing)?;
        for (i, oracle) in self.oracles.iter().enumerate() {
            key(*oracle)?;
            if self.oracles[..i].contains(oracle) {
                return Err(PerpError::Invalid("duplicate oracle"));
            }
        }
        tree([
            (1, self.l_reclaim()),
            (2, self.l_liquidate()),
            (2, self.l_longstop()),
        ])
    }

    /// Last admissible transaction lock height for a certified seizure.
    pub fn seizure_cutoff(&self) -> Result<u32, PerpError> {
        self.h_btc_longstop
            .checked_sub(288)
            .ok_or(PerpError::Invalid("longstop"))
    }

    /// Tweaked x-only funding output key.
    pub fn q_vault_btc(&self) -> Result<[u8; 32], PerpError> {
        Ok(self.spend_info()?.output_key().serialize())
    }

    /// Build the registered pledge from the verified funding output and initial
    /// BTC median. Reject a coin paying any other tree.
    pub fn register(
        self,
        btc_outpoint: OutPoint,
        coin: &TxOut,
        clearing_btc_spk: ScriptBuf,
        h_fund: u32,
        initial_price: u64,
        settle_scale: u64,
    ) -> Result<PledgeStatic, PerpError> {
        let output_key = self.spend_info()?.output_key();
        if coin.script_pubkey != ScriptBuf::new_p2tr_tweaked(output_key) {
            return Err(PerpError::Invalid("funding script"));
        }
        let v_btc_sat = coin.value.to_sat();
        let pledge = PledgeStatic {
            token_asset: pledge_token_asset(self.reg_outpoint),
            vault: self,
            v_btc_sat,
            btc_outpoint,
            clearing_btc_spk,
            h_fund,
            b_rel_min_atoms: minimum_release_bond(v_btc_sat, initial_price, settle_scale)?,
            q_vault_btc: output_key.serialize(),
        };
        pledge.validate()?;
        Ok(pledge)
    }
}

/// Minimum release bond in settlement atoms at registration.
pub fn minimum_release_bond(sats: u64, initial_price: u64, scale: u64) -> Result<u64, PerpError> {
    price(initial_price)?;
    let usd = u128::from(sats) * u128::from(initial_price) / SATS;
    let bond = (100 * SATS)
        .max(usd.div_ceil(10))
        .div_ceil(settlement_scale(scale)?);
    bond.try_into().map_err(|_| PerpError::Overflow)
}

/// Registered receipt preimage. The state tuple ends at Q, while the
/// receipt also binds the vault ID and the seven committee keys.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PledgeStatic {
    /// Bitcoin script parameters.
    pub vault: L1BtcMarginVault,
    /// Issued receipt asset in internal byte order.
    pub token_asset: [u8; 32],
    /// Value of the pledged coin.
    pub v_btc_sat: u64,
    /// Bitcoin funding outpoint.
    pub btc_outpoint: OutPoint,
    /// Clearing payout script, at most 34 bytes.
    pub clearing_btc_spk: ScriptBuf,
    /// Bitcoin funding height.
    pub h_fund: u32,
    /// Minimum release bond in settlement atoms.
    pub b_rel_min_atoms: u64,
    /// Tweaked funding output key.
    pub q_vault_btc: [u8; 32],
}

fn take<const N: usize>(data: &mut &[u8]) -> Result<[u8; N], PerpError> {
    let mut bytes = [0; N];
    data.read_exact(&mut bytes)
        .map_err(|_| PerpError::Encoding)?;
    Ok(bytes)
}

impl PledgeStatic {
    /// Check registration bounds and reproduce both derived commitments.
    /// Check the bond against the initial median separately with [`minimum_release_bond`].
    pub fn validate(&self) -> Result<(), PerpError> {
        if !(50_000..=Amount::MAX_MONEY.to_sat()).contains(&self.v_btc_sat)
            || self.clearing_btc_spk.len() > 34
            || self.clearing_btc_spk.is_empty()
            || self.b_rel_min_atoms == 0
            || !matches!(
                self.vault.h_btc_longstop.checked_sub(self.h_fund),
                Some(4320..=4608)
            )
            || self.token_asset != pledge_token_asset(self.vault.reg_outpoint)
            || self.q_vault_btc != self.vault.q_vault_btc()?
        {
            return Err(PerpError::Invalid("pledge"));
        }
        Ok(())
    }

    pub(super) fn state_tuple(&self) -> Result<Vec<u8>, PerpError> {
        if self.clearing_btc_spk.len() > 34 {
            return Err(PerpError::Encoding);
        }
        let v = &self.vault;
        let mut bytes = vec![1];
        bytes.extend(self.token_asset);
        bytes.extend(elements::encode::serialize(&v.reg_outpoint));
        bytes.extend(self.v_btc_sat.to_le_bytes());
        bytes.extend(serialize(&self.btc_outpoint));
        bytes.extend(v.trader);
        bytes.extend(v.clearing);
        bytes.extend(serialize(&self.clearing_btc_spk));
        bytes.extend(v.h_rel);
        bytes.extend(self.h_fund.to_le_bytes());
        bytes.extend(v.h_btc_longstop.to_le_bytes());
        bytes.extend(self.b_rel_min_atoms.to_le_bytes());
        bytes.extend(self.q_vault_btc);
        Ok(bytes)
    }

    /// Serialize the registered receipt preimage, including the committee suffix.
    pub fn encode(&self) -> Result<Vec<u8>, PerpError> {
        let mut data = self.state_tuple()?;
        data.extend(self.vault.vault_id);
        data.extend(self.vault.oracles.as_flattened());
        Ok(data)
    }

    /// Parse the wire format exactly. Call [`Self::validate`] before registration.
    pub fn decode(mut data: &[u8]) -> Result<Self, PerpError> {
        if take::<1>(&mut data)? != [1] {
            return Err(PerpError::Encoding);
        }
        let token_asset = take(&mut data)?;
        let reg_outpoint = elements::encode::deserialize(&take::<36>(&mut data)?)
            .map_err(|_| PerpError::Encoding)?;
        let v_btc_sat = u64::from_le_bytes(take(&mut data)?);
        let btc_outpoint = OutPoint::new(
            Txid::from_byte_array(take(&mut data)?),
            u32::from_le_bytes(take(&mut data)?),
        );
        let trader = take(&mut data)?;
        let clearing = take(&mut data)?;
        let [len] = take(&mut data)?;
        if len > 34 {
            return Err(PerpError::Encoding);
        }
        let mut script = vec![0; usize::from(len)];
        data.read_exact(&mut script)
            .map_err(|_| PerpError::Encoding)?;
        let h_rel = take(&mut data)?;
        let h_fund = u32::from_le_bytes(take(&mut data)?);
        let h_btc_longstop = u32::from_le_bytes(take(&mut data)?);
        let b_rel_min_atoms = u64::from_le_bytes(take(&mut data)?);
        let q_vault_btc = take(&mut data)?;
        let vault_id = take(&mut data)?;
        let mut oracles = [[0; 32]; 7];
        for oracle in &mut oracles {
            *oracle = take(&mut data)?;
        }
        if !data.is_empty() {
            return Err(PerpError::Encoding);
        }
        Ok(Self {
            vault: L1BtcMarginVault {
                vault_id,
                reg_outpoint,
                trader,
                clearing,
                oracles,
                h_rel,
                h_btc_longstop,
            },
            token_asset,
            v_btc_sat,
            btc_outpoint,
            clearing_btc_spk: ScriptBuf::from_bytes(script),
            h_fund,
            b_rel_min_atoms,
            q_vault_btc,
        })
    }

    /// Plain SHA256 committed by the receipt.
    pub fn hash(&self) -> Result<[u8; 32], PerpError> {
        Ok(sha(&self.encode()?))
    }

    /// Registration output script committing to this validated pledge.
    pub fn sqp1(&self) -> Result<ScriptBuf, PerpError> {
        self.validate()?;

        let mut data = [0u8; 36];
        data[..4].copy_from_slice(b"SQP1");
        data[4..].copy_from_slice(&self.hash()?);
        Ok(ScriptBuf::new_op_return(data))
    }

    /// Normalize dust and return the zero-fee parent outputs in consensus order.
    /// Return an empty vector for the release branch.
    pub fn liquidation_outputs(
        &self,
        raw_sat: u64,
        seize_expired: bool,
    ) -> Result<Vec<TxOut>, PerpError> {
        self.validate()?;
        if raw_sat > self.v_btc_sat {
            return Err(PerpError::Invalid("seizure amount"));
        }
        if raw_sat < P2TR_DUST || seize_expired {
            return Ok(Vec::new());
        }
        let surplus = self.v_btc_sat - raw_sat;
        let mut outputs = vec![TxOut {
            value: Amount::from_sat(if surplus < P2TR_DUST {
                self.v_btc_sat
            } else {
                raw_sat
            }),
            script_pubkey: self.clearing_btc_spk.clone(),
        }];
        if surplus >= P2TR_DUST {
            let info = p2tr_csv144(self.vault.trader)?;
            outputs.push(TxOut {
                value: Amount::from_sat(surplus),
                script_pubkey: ScriptBuf::new_p2tr_tweaked(info.output_key()),
            });
        }
        Ok(outputs)
    }
}

/// SHA256 of the concatenated Bitcoin output encodings, without a count.
pub fn sha_outputs(outputs: &[TxOut]) -> [u8; 32] {
    let mut engine = sha256::Hash::engine();
    for output in outputs {
        engine.input(&serialize(output));
    }
    sha256::Hash::from_engine(engine).to_byte_array()
}

/// Fields read from the finalized pledge receipt for a signing decision.
#[derive(Clone, Debug)]
pub struct Receipt {
    /// Plain SHA256 of the complete registered pledge.
    pub pledge_static_hash: [u8; 32],
    /// Receipt state, 0 active, 1 released or 2 certified.
    pub status: u8,
    /// SHA256 of all certified transaction outputs.
    pub expected_sha_outputs: [u8; 32],
}

/// BIP341 fields for an annex-free liquidation through the script path.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TapSighashFields {
    /// Must be SIGHASH_DEFAULT.
    pub hash_type: u8,
    /// TRUC version.
    pub version: i32,
    /// Consensus height lock.
    pub lock_time: u32,
    /// Hash of the single Bitcoin outpoint.
    pub sha_prevouts: [u8; 32],
    /// Hash of the pledged amount.
    pub sha_amounts: [u8; 32],
    /// Hash of the serialized funding script including its length.
    pub sha_scriptpubkeys: [u8; 32],
    /// Hash of the single sequence.
    pub sha_sequences: [u8; 32],
    /// Twice the tapscript extension flag, with no annex.
    pub spend_type: u8,
    /// Must be zero.
    pub input_index: u32,
    /// Only the all-outputs commitment is admissible.
    pub sha_outputs_or_single: [u8; 32],
}

impl TapSighashFields {
    fn canonical(p: &PledgeStatic, lock_time: u32, outputs: [u8; 32]) -> Self {
        let mut spk = vec![0x22, 0x51, 0x20];
        spk.extend(p.q_vault_btc);
        Self {
            hash_type: 0,
            version: 3,
            lock_time,
            sha_prevouts: sha(&serialize(&p.btc_outpoint)),
            sha_amounts: sha(&p.v_btc_sat.to_le_bytes()),
            sha_scriptpubkeys: sha(&spk),
            sha_sequences: sha(&0xffff_fffdu32.to_le_bytes()),
            spend_type: 2,
            input_index: 0,
            sha_outputs_or_single: outputs,
        }
    }

    /// Check the unsigned parent transaction against the pledge and collect its commitments.
    pub fn from_transaction(
        p: &PledgeStatic,
        tx: &crate::bitcoin::Transaction,
    ) -> Result<Self, PerpError> {
        let [input] = tx.input.as_slice() else {
            return Err(PerpError::Uncertified);
        };
        let first = tx.output.first().ok_or(PerpError::Uncertified)?;
        if input.previous_output != p.btc_outpoint
            || !input.witness.is_empty()
            || !input.script_sig.is_empty()
            || input.sequence.0 != 0xffff_fffd
            || tx.version.0 != 3
            || tx.output != p.liquidation_outputs(first.value.to_sat(), false)?
            || tx.lock_time.to_consensus_u32() > p.vault.seizure_cutoff()?
        {
            return Err(PerpError::Uncertified);
        }
        Ok(Self::canonical(
            p,
            tx.lock_time.to_consensus_u32(),
            sha_outputs(&tx.output),
        ))
    }

    /// Verify every certified field before computing the signing digest.
    /// The caller supplies the authenticated receipt from the finalized chain.
    pub fn digest(&self, p: &PledgeStatic, receipt: &Receipt) -> Result<TapSighash, PerpError> {
        p.validate()?;
        if receipt.status != 2
            || receipt.pledge_static_hash != p.hash()?
            || self.lock_time > p.vault.seizure_cutoff()?
            || *self != Self::canonical(p, self.lock_time, receipt.expected_sha_outputs)
        {
            return Err(PerpError::Uncertified);
        }
        Ok(self.sighash(&p.vault.l_liquidate()))
    }

    fn sighash(&self, script: &ScriptBuf) -> TapSighash {
        let leaf = TapLeafHash::from_script(script, LeafVersion::TapScript);
        let mut engine = TapSighash::engine();
        engine.input(&[0, self.hash_type]);
        engine.input(&self.version.to_le_bytes());
        engine.input(&self.lock_time.to_le_bytes());
        engine.input(&self.sha_prevouts);
        engine.input(&self.sha_amounts);
        engine.input(&self.sha_scriptpubkeys);
        engine.input(&self.sha_sequences);
        engine.input(&self.sha_outputs_or_single);
        engine.input(&[self.spend_type]);
        engine.input(&self.input_index.to_le_bytes());
        engine.input(leaf.as_byte_array());
        engine.input(&[0]);
        engine.input(&u32::MAX.to_le_bytes());
        TapSighash::from_engine(engine)
    }
}

#[cfg(test)]
#[path = "vault_tests.rs"]
mod tests;
