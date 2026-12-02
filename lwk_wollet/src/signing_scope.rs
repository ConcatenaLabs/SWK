//! What this wallet's signatures on a PSET someone else built would commit it to.
//!
//! A site (a DEX, a lending page) builds a transaction and asks the wallet to sign its own coins in
//! it. What the wallet shows its user before signing must be what the signature binds, and the
//! signature binds the transaction the signer extracts from the PSET ([`PartiallySignedTransaction::extract_tx`]),
//! not the fields a site wrote beside it. So [`Wollet::signing_scope`] reads only:
//!
//! - the extracted transaction: its inputs' outpoints and issuances, its outputs (a commitment
//!   whenever the PSET carries one, whatever explicit amount sits beside it), its fee output, its
//!   lock time;
//! - the wallet's own records: the coin each signed input spends, looked up by outpoint (its
//!   asset and amount; a segwit v0 signature commits to a coin's value but not its asset, so the
//!   PSET's word for the asset is never taken), and the wallet's own scripts and blinding keys (an
//!   output counts as the wallet's only when its script is the wallet's and, if it is blinded, the
//!   wallet opens it itself).
//!
//! The wallet signs exactly the inputs that spend its own unspent coins, each with the hash type
//! its input asks for, under the rule of [`lwk_common::sighash_refusal`]: `all` (or `default`),
//! and `single`, `all|anyonecanpay`, `single|anyonecanpay` only when the caller allows them.
//!
//! Refused, with nothing signed: a coin whose witness utxo is not the wallet's stored output, a
//! coin the wallet does not hold unspent, a coin that carries an issuance or claims to be a
//! peg-in, a hash type outside the rule, a transaction that cannot be extracted. Anything else the
//! wallet cannot establish (the amount of a blinded output that is not its own) is reported as
//! unknown, never guessed.

use std::collections::{BTreeMap, HashMap};

use elements::{
    confidential::{Asset, Value},
    hashes::{sha256, Hash, HashEngine},
    pset::PartiallySignedTransaction,
    AssetId, OutPoint, Script, Txid,
};
use serde::Serialize;

use crate::{Wollet, EC};

/// Why the wallet refuses to sign a PSET someone else built; nothing is signed.
#[derive(thiserror::Error, Debug, PartialEq, Eq)]
pub enum ScopeRefusal {
    /// The PSET does not give a transaction
    #[error("this wallet cannot read that transaction, so it signs nothing")]
    Unreadable,

    /// None of the inputs spends a coin the wallet holds
    #[error("this wallet holds none of the inputs in that transaction")]
    NothingOfYours,

    /// An input names a coin of the wallet the wallet does not hold unspent
    #[error("input {0} spends a coin of this wallet that it does not hold unspent; it signs only coins it holds")]
    NotHeld(usize),

    /// An input's witness utxo is not the wallet's stored output
    #[error("input {0} describes this wallet's coin differently from the coin the wallet holds; it signs nothing")]
    WitnessUtxoMismatch(usize),

    /// A signed coin carries an issuance
    #[error("input {0} would issue an asset with this wallet's coin; this wallet does not sign that for a site")]
    Issuance(usize),

    /// A signed coin claims to be a peg-in
    #[error("input {0} claims this wallet's coin is a peg-in; it signs nothing")]
    Pegin(usize),

    /// A signature hash type outside the rule
    #[error("{0}")]
    Sighash(String),
}

/// What one of the wallet's signatures covers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SignedCoin {
    /// The input's index
    pub index: usize,
    /// The coin it spends
    pub outpoint: OutPoint,
    /// The coin's asset, from the wallet's records
    pub asset: AssetId,
    /// The coin's amount in atoms, from the wallet's records
    pub value: u64,
    /// The signature hash type
    pub sighash: u32,
    /// The kit's name of that type
    pub sighash_name: String,
    /// The one output the signature covers, or `None` when it covers every output
    pub output: Option<usize>,
    /// The signature covers only this input (anyonecanpay)
    pub this_input_only: bool,
}

/// One output of the transaction as signed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ScopeOutput {
    /// The output's index
    pub index: usize,
    /// Its script, hex
    pub script: String,
    /// The script is the wallet's and the wallet can read the amount
    pub mine: bool,
    /// The script is the wallet's but the output is blinded to a key the wallet does not hold
    pub mine_unopened: bool,
    /// The fee output
    pub fee: bool,
    /// Its asset, when the wallet can establish it
    pub asset: Option<AssetId>,
    /// Its amount in atoms, when the wallet can establish it
    pub value: Option<u64>,
}

/// What the wallet's signatures over a PSET would commit it to.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SigningScope {
    /// The transaction's id (it does not depend on signatures)
    pub txid: Txid,
    /// Its lock time, as a consensus number (0: none)
    pub lock_time: u32,
    /// The wallet's coins it spends, one signature each
    pub signed: Vec<SignedCoin>,
    /// Every output of the transaction
    pub outputs: Vec<ScopeOutput>,
    /// The outputs every one of the wallet's signatures covers
    pub covered: Vec<usize>,
    /// What the wallet gains (positive) or gives (negative), per asset, in atoms: every signed coin
    /// given, and the wallet's own readable outputs among `covered` received. The fee is in it
    /// when the wallet's coins pay it.
    pub balance: BTreeMap<AssetId, i64>,
    /// The fee output's asset and amount, when every signature covers it and it is explicit
    pub fee: Option<(AssetId, u64)>,
    /// Every signature covers the fee output
    pub fee_covered: bool,
    /// Inputs that are not the wallet's and issue an asset
    pub other_issuances: Vec<usize>,
    /// What the approval shows, as one string: [`SigningScope::digest`]
    pub digest: String,
}

impl SigningScope {
    fn compute_digest(txid: &Txid, signed: &[SignedCoin]) -> String {
        let mut e = sha256::Hash::engine();
        e.input(b"lwk/signing-scope/v1");
        e.input(&txid.to_byte_array());
        for s in signed {
            e.input(&(s.index as u32).to_le_bytes());
            e.input(&s.sighash.to_le_bytes());
            e.input(&s.asset.into_inner().to_byte_array());
            e.input(&s.value.to_le_bytes());
        }
        sha256::Hash::from_engine(e).to_string()
    }
}

impl Wollet {
    /// What this wallet's signatures over `pset` would commit it to (module documentation), or why
    /// it signs nothing. `allowed` lists the hash types besides `default` and `all` the caller
    /// accepts (0x03, 0x81, 0x83).
    pub fn signing_scope(
        &self,
        pset: &PartiallySignedTransaction,
        allowed: &[u32],
    ) -> Result<SigningScope, ScopeRefusal> {
        let tx = pset.extract_tx().map_err(|_| ScopeRefusal::Unreadable)?;
        let utxos: HashMap<OutPoint, crate::WalletTxOut> = self
            .utxos()
            .map_err(|_| ScopeRefusal::Unreadable)?
            .into_iter()
            .map(|u| (u.outpoint, u))
            .collect();
        let mine_script = |s: &Script| self.cache.paths.contains_key(s);
        let n_out = tx.output.len();

        let mut signed = vec![];
        let mut other_issuances = vec![];
        for (i, txin) in tx.input.iter().enumerate() {
            let psetin = &pset.inputs()[i];
            let Some(utxo) = utxos.get(&txin.previous_output) else {
                // Not a coin the wallet holds unspent. One that says it pays the wallet (its
                // witness utxo's script, or a known spent coin) is refused rather than skipped.
                let claims_mine = psetin
                    .witness_utxo
                    .as_ref()
                    .map(|o| mine_script(&o.script_pubkey))
                    .unwrap_or(false);
                if claims_mine {
                    return Err(ScopeRefusal::NotHeld(i));
                }
                if txin.has_issuance() {
                    other_issuances.push(i);
                }
                continue;
            };
            if txin.is_pegin {
                return Err(ScopeRefusal::Pegin(i));
            }
            if txin.has_issuance() {
                return Err(ScopeRefusal::Issuance(i));
            }
            // The witness utxo is what the signature hashes (script code, value): it must be the
            // wallet's stored output, asset and nonce included.
            let stored = self
                .cache
                .tx(&txin.previous_output.txid)
                .and_then(|t| t.output.get(txin.previous_output.vout as usize).cloned());
            let same = match (psetin.witness_utxo.as_ref(), stored.as_ref()) {
                (Some(w), Some(s)) => {
                    w.asset == s.asset
                        && w.value == s.value
                        && w.nonce == s.nonce
                        && w.script_pubkey == s.script_pubkey
                }
                _ => false,
            };
            if !same {
                return Err(ScopeRefusal::WitnessUtxoMismatch(i));
            }
            let t = psetin.sighash_type.map(|h| h.to_u32()).unwrap_or(0x01);
            if let Some(why) = lwk_common::sighash_refusal(i, t, n_out, Some(allowed)) {
                return Err(ScopeRefusal::Sighash(why));
            }
            if t == 0x00 {
                // `default` is a taproot type; this wallet's coins are segwit v0
                return Err(ScopeRefusal::Sighash(format!(
                    "input {i} asks for a signature with hash type {}, which this wallet does not sign with",
                    lwk_common::sighash_type_name(t)
                )));
            }
            signed.push(SignedCoin {
                index: i,
                outpoint: txin.previous_output,
                asset: utxo.unblinded.asset,
                value: utxo.unblinded.value,
                sighash: t,
                sighash_name: lwk_common::sighash_type_name(t),
                output: ((t & 0x1f) == 0x03).then_some(i),
                this_input_only: t & 0x80 != 0,
            });
        }
        if signed.is_empty() {
            return Err(ScopeRefusal::NothingOfYours);
        }

        let descriptor = self.descriptor().map_err(|_| ScopeRefusal::Unreadable)?;
        let mut outputs = vec![];
        for (n, o) in tx.output.iter().enumerate() {
            let fee = o.is_fee();
            let ours = !fee && mine_script(&o.script_pubkey);
            let (mut asset, mut value) = match (o.asset, o.value) {
                (Asset::Explicit(a), Value::Explicit(v)) => (Some(a), Some(v)),
                _ => (None, None),
            };
            let mut mine_unopened = false;
            if ours && asset.is_none() {
                // Blinded to the wallet: it counts only if the wallet opens it with its own key.
                let opened = lwk_common::derive_blinding_key(descriptor, &o.script_pubkey)
                    .and_then(|sk| o.unblind(&EC, sk).ok());
                match opened {
                    Some(secrets) => {
                        asset = Some(secrets.asset);
                        value = Some(secrets.value);
                    }
                    None => mine_unopened = true,
                }
            }
            outputs.push(ScopeOutput {
                index: n,
                script: elements::hex::ToHex::to_hex(o.script_pubkey.as_bytes()),
                mine: ours && !mine_unopened,
                mine_unopened,
                fee,
                asset,
                value,
            });
        }

        let mut covered: Vec<usize> = (0..n_out).collect();
        for s in &signed {
            if let Some(one) = s.output {
                covered.retain(|n| *n == one);
            }
        }
        let mut balance: BTreeMap<AssetId, i64> = BTreeMap::new();
        for s in &signed {
            *balance.entry(s.asset).or_default() -= s.value as i64;
        }
        for &n in &covered {
            let o = &outputs[n];
            if let (true, Some(a), Some(v)) = (o.mine, o.asset, o.value) {
                *balance.entry(a).or_default() += v as i64;
            }
        }
        balance.retain(|_, v| *v != 0);
        let fee_at = outputs.iter().position(|o| o.fee);
        let fee_covered = fee_at.map(|f| covered.contains(&f)).unwrap_or(false);
        let fee = match fee_at {
            Some(f) if fee_covered => match (outputs[f].asset, outputs[f].value) {
                (Some(a), Some(v)) => Some((a, v)),
                _ => None,
            },
            _ => None,
        };
        let txid = tx.txid();
        let digest = SigningScope::compute_digest(&txid, &signed);
        Ok(SigningScope {
            txid,
            lock_time: tx.lock_time.to_consensus_u32(),
            signed,
            outputs,
            covered,
            balance,
            fee,
            fee_covered,
            other_issuances,
            digest,
        })
    }

    /// The inputs of `pset` that spend this wallet's unspent coins, each checked as
    /// [`Wollet::signing_scope`] checks a signed coin, except that an issuance is allowed: the
    /// wallet built the transaction itself. For signing a PSET of the wallet's own making.
    pub fn own_inputs(
        &self,
        pset: &PartiallySignedTransaction,
    ) -> Result<Vec<usize>, ScopeRefusal> {
        let tx = pset.extract_tx().map_err(|_| ScopeRefusal::Unreadable)?;
        let utxos: HashMap<OutPoint, crate::WalletTxOut> = self
            .utxos()
            .map_err(|_| ScopeRefusal::Unreadable)?
            .into_iter()
            .map(|u| (u.outpoint, u))
            .collect();
        let mut own = vec![];
        for (i, txin) in tx.input.iter().enumerate() {
            if !utxos.contains_key(&txin.previous_output) {
                continue;
            }
            if txin.is_pegin {
                return Err(ScopeRefusal::Pegin(i));
            }
            let stored = self
                .cache
                .tx(&txin.previous_output.txid)
                .and_then(|t| t.output.get(txin.previous_output.vout as usize).cloned());
            let same = match (pset.inputs()[i].witness_utxo.as_ref(), stored.as_ref()) {
                (Some(w), Some(s)) => {
                    w.asset == s.asset
                        && w.value == s.value
                        && w.nonce == s.nonce
                        && w.script_pubkey == s.script_pubkey
                }
                _ => false,
            };
            if !same {
                return Err(ScopeRefusal::WitnessUtxoMismatch(i));
            }
            own.push(i);
        }
        if own.is_empty() {
            return Err(ScopeRefusal::NothingOfYours);
        }
        Ok(own)
    }
}

/// Every key origin on a PSET taken off (inputs' and outputs' BIP32 and taproot origins, the
/// global xpubs): before the wallet adds its own, so that the signer's choice of inputs rests on the
/// wallet's records, and before the PSET goes back, since they are nobody else's business.
pub fn strip_key_origins(pset: &mut PartiallySignedTransaction) {
    pset.global.xpub.clear();
    for i in pset.inputs_mut() {
        i.bip32_derivation.clear();
        i.tap_key_origins.clear();
    }
    for o in pset.outputs_mut() {
        o.bip32_derivation.clear();
        o.tap_key_origins.clear();
    }
}
