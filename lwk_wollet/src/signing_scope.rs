//! What this wallet's signatures on a PSET someone else built would commit it to.
//!
//! Before a wallet signs a transaction someone else built, it shows what the signatures commit it
//! to. That must be what the signatures bind, and a signature binds what its hash covers: the
//! transaction the signer extracts from the PSET ([`PartiallySignedTransaction::extract_tx`])
//! without any witness (no input's script witness, no output's range or surjection proof: a
//! signature without the rangeproof flag does not hash them) and without the other inputs'
//! script_sig. So [`Wollet::signing_scope`] reads only:
//!
//! - the extracted transaction, witnesses and script_sigs aside: its inputs' outpoints and
//!   issuances, its outputs (a commitment whenever the PSET carries one, whatever explicit amount
//!   sits beside it), its fee output, its lock time;
//! - the wallet's own records: the coin each signed input spends, looked up by outpoint (its
//!   asset and amount; a segwit v0 signature commits to a coin's value but not its asset, so the
//!   PSET's word for the asset is never taken), and the wallet's own scripts.
//!
//! An output counts as received only when its script is the wallet's and its asset and amount are
//! explicit. A blinded output to the wallet's script is reported as hidden and not counted: opening
//! it takes its range proof, which no signature covers, so whoever completes the transaction can
//! replace the proof with one the wallet cannot open. (A transaction the wallet builds itself
//! blinds its own outputs and is not read here.) [`SigningScope`] is therefore the same with every
//! witness and every PSET field outside the signature hash removed or replaced; the tests below
//! hold it to that.
//!
//! The wallet signs exactly the inputs that spend its own unspent coins, each with the hash type
//! its input asks for, under the rule of [`lwk_common::sighash_refusal`]: `all`, and `single`,
//! `all|anyonecanpay`, `single|anyonecanpay` only when the caller allows them.
//!
//! Refused, with nothing signed ([`ScopeRefusal`], each with a stable code): a PSET that gives no
//! transaction, none of the wallet's coins, a coin whose witness utxo is not the wallet's stored
//! output, a coin the wallet does not hold unspent, a coin that carries an issuance or claims to be
//! a peg-in, a hash type outside the rule. Anything else the wallet cannot establish (the amount of
//! a blinded output) is reported as unknown, never guessed.

use std::collections::{BTreeMap, HashMap};

use elements::{
    confidential::{Asset, Value},
    hashes::{sha256, Hash, HashEngine},
    pset::PartiallySignedTransaction,
    AssetId, OutPoint, Script, Transaction, Txid,
};
use serde::Serialize;

use crate::Wollet;

/// Why the wallet signs nothing over a PSET someone else built.
#[derive(thiserror::Error, Debug, PartialEq, Eq)]
pub enum ScopeRefusal {
    /// The PSET does not give a transaction
    #[error("the PSET gives no transaction")]
    Unreadable,

    /// None of the inputs spends a coin the wallet holds
    #[error("no input spends a coin of this wallet")]
    NoOwnInput,

    /// An input names a coin of the wallet the wallet does not hold unspent
    #[error("input {0} names a coin of this wallet that it does not hold unspent")]
    NotHeld(usize),

    /// An input's witness utxo is not the wallet's stored output
    #[error("input {0} describes the wallet's coin differently from the wallet's records")]
    WitnessUtxoMismatch(usize),

    /// A signed coin carries an issuance
    #[error("input {0} would issue an asset with the wallet's coin")]
    Issuance(usize),

    /// A signed coin claims to be a peg-in
    #[error("input {0} claims the wallet's coin is a peg-in")]
    Pegin(usize),

    /// A signature hash type outside the rule
    #[error("{0}")]
    Sighash(lwk_common::SighashRefusal),
}

impl ScopeRefusal {
    /// A stable code for the refusal, for an application to word it.
    pub fn code(&self) -> &'static str {
        match self {
            Self::Unreadable => "unreadable",
            Self::NoOwnInput => "no-own-input",
            Self::NotHeld(_) => "coin-not-held",
            Self::WitnessUtxoMismatch(_) => "witness-utxo-mismatch",
            Self::Issuance(_) => "issuance-on-own-coin",
            Self::Pegin(_) => "pegin-on-own-coin",
            Self::Sighash(r) => r.code(),
        }
    }
    /// The input the refusal is about, if one.
    pub fn input(&self) -> Option<usize> {
        match self {
            Self::NotHeld(i)
            | Self::WitnessUtxoMismatch(i)
            | Self::Issuance(i)
            | Self::Pegin(i) => Some(*i),
            Self::Sighash(r) => Some(r.input()),
            Self::Unreadable | Self::NoOwnInput => None,
        }
    }
    /// The hash type the refusal is about, if one.
    pub fn sighash(&self) -> Option<u32> {
        match self {
            Self::Sighash(r) => Some(r.sighash()),
            _ => None,
        }
    }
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
    /// The script is the wallet's and its asset and amount are explicit: counted as received
    pub mine: bool,
    /// The script is the wallet's but the output is blinded: not counted (module documentation)
    pub hidden_to_wallet: bool,
    /// The fee output
    pub fee: bool,
    /// Its asset, when explicit
    pub asset: Option<AssetId>,
    /// Its amount in atoms, when explicit
    pub value: Option<u64>,
}

/// What the wallet's signatures over a PSET would commit it to.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SigningScope {
    /// The id of the transaction as its signatures cover it: every input's script_sig and every
    /// witness left out
    pub signed_txid: Txid,
    /// Its lock time, as a consensus number (0: none)
    pub lock_time: u32,
    /// The wallet's coins it spends, one signature each
    pub signed: Vec<SignedCoin>,
    /// Every output of the transaction
    pub outputs: Vec<ScopeOutput>,
    /// The outputs every one of the wallet's signatures covers
    pub covered: Vec<usize>,
    /// What the wallet gains (positive) or gives (negative), per asset, in atoms: every signed coin
    /// given, and the wallet's own explicit outputs among `covered` received. Whatever the wallet's
    /// coins pay of the fee is in it.
    pub balance: BTreeMap<AssetId, i64>,
    /// The fee output's asset and amount, when every signature covers it and it is explicit
    pub fee: Option<(AssetId, u64)>,
    /// Every signature covers the fee output
    pub fee_covered: bool,
    /// Inputs that are not the wallet's and issue an asset
    pub other_issuances: Vec<usize>,
    /// The reading as one string: [`SigningScope::signed_txid`] and each signed coin
    pub digest: String,
}

impl SigningScope {
    fn compute_digest(txid: &Txid, signed: &[SignedCoin]) -> String {
        let mut e = sha256::Hash::engine();
        e.input(b"lwk/signing-scope/v2");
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

/// The id of `tx` with every input's script_sig and every witness left out: the part of the
/// transaction a segwit signature can cover.
fn signed_txid(tx: &Transaction) -> Txid {
    let mut t = tx.clone();
    for i in t.input.iter_mut() {
        i.script_sig = Script::new();
        i.witness = Default::default();
    }
    for o in t.output.iter_mut() {
        o.witness = Default::default();
    }
    t.txid()
}

impl Wollet {
    /// What this wallet's signatures over `pset` would commit it to (module documentation), or why
    /// it signs nothing. `allowed` lists the hash types besides `all` the caller accepts (0x03,
    /// 0x81, 0x83).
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
                // witness utxo's script) is refused rather than skipped.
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
            if !self.witness_utxo_is_stored(pset, i, &txin.previous_output) {
                return Err(ScopeRefusal::WitnessUtxoMismatch(i));
            }
            let t = psetin.sighash_type.map(|h| h.to_u32()).unwrap_or(0x01);
            if let Some(r) = lwk_common::sighash_refusal(i, t, n_out, Some(allowed)) {
                return Err(ScopeRefusal::Sighash(r));
            }
            if t == 0x00 {
                // `default` is a taproot type; this wallet's coins are segwit v0
                return Err(ScopeRefusal::Sighash(
                    lwk_common::SighashRefusal::Unsupported {
                        input: i,
                        sighash: t,
                    },
                ));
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
            return Err(ScopeRefusal::NoOwnInput);
        }

        let mut outputs = vec![];
        for (n, o) in tx.output.iter().enumerate() {
            let fee = o.is_fee();
            let ours = !fee && mine_script(&o.script_pubkey);
            let (asset, value) = match (o.asset, o.value) {
                (Asset::Explicit(a), Value::Explicit(v)) => (Some(a), Some(v)),
                _ => (None, None),
            };
            outputs.push(ScopeOutput {
                index: n,
                script: elements::hex::ToHex::to_hex(o.script_pubkey.as_bytes()),
                mine: ours && value.is_some(),
                hidden_to_wallet: ours && value.is_none(),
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
        let signed_txid = signed_txid(&tx);
        let digest = SigningScope::compute_digest(&signed_txid, &signed);
        Ok(SigningScope {
            signed_txid,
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
            if !self.witness_utxo_is_stored(pset, i, &txin.previous_output) {
                return Err(ScopeRefusal::WitnessUtxoMismatch(i));
            }
            own.push(i);
        }
        if own.is_empty() {
            return Err(ScopeRefusal::NoOwnInput);
        }
        Ok(own)
    }

    fn witness_utxo_is_stored(
        &self,
        pset: &PartiallySignedTransaction,
        i: usize,
        outpoint: &OutPoint,
    ) -> bool {
        let stored = self
            .cache
            .tx(&outpoint.txid)
            .and_then(|t| t.output.get(outpoint.vout as usize).cloned());
        match (pset.inputs()[i].witness_utxo.as_ref(), stored.as_ref()) {
            (Some(w), Some(s)) => {
                w.asset == s.asset
                    && w.value == s.value
                    && w.nonce == s.nonce
                    && w.script_pubkey == s.script_pubkey
            }
            _ => false,
        }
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

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use elements::bitcoin::bip32::ChildNumber;
    use elements::confidential::{self, AssetBlindingFactor, ValueBlindingFactor};
    use elements::hashes::Hash;
    use elements::pset::PartiallySignedTransaction;
    use elements::secp256k1_zkp::{Generator, PedersenCommitment, RangeProof, SurjectionProof};
    use elements::{AssetId, OutPoint, Script, Transaction, TxIn, TxOut, TxOutSecrets, Txid};

    use super::ScopeRefusal;
    use crate::clients::LastUnused;
    use crate::descriptor::Chain;
    use crate::update::{default_blockheader, DownloadTxResult, Update};
    use crate::{Wollet, WolletBuilder, WolletDescriptor, EC};

    // A slip77 descriptor, so outputs can be blinded to the wallet's own key.
    const DESC: &str = "ct(slip77(ac53739ddde9fdf6bba3dbc51e989b09aa8c9cdce7b7d7eddd49cec86ddf71f7),elwpkh([93970d14/84'/1'/0']tpubDC3BrFCCjXq4jAceV8k6UACxDDJCFb1eb7R7BiKYUGZdNagEhNfJoYtUrRdci9JFs1meiGGModvmNm8PrqkrEjJ6mpt6gA1DRNU8vu7GqXH/<0;1>/*))#u0y4axgs";
    const GOLD: [u8; 32] = [0x11; 32];

    /// A wallet that knows its first receive and change scripts and holds one explicit coin of
    /// 10 GOLD at its address 0.
    fn funded() -> (Wollet, OutPoint, TxOut) {
        let desc: WolletDescriptor = DESC.parse().unwrap();
        let mut w = WolletBuilder::new(crate::Network::default_regtest(), desc)
            .with_stores(Arc::new(lwk_common::MemoryStore::default()))
            .unwrap()
            .build()
            .unwrap();
        let mut scripts = vec![];
        for i in 0..2 {
            let child = ChildNumber::from_normal_idx(i).unwrap();
            scripts.push((
                Chain::External,
                child,
                w.address(Some(i)).unwrap().address().script_pubkey(),
                None,
            ));
            scripts.push((
                Chain::Internal,
                child,
                w.change(Some(i)).unwrap().address().script_pubkey(),
                None,
            ));
        }
        w.apply_update(Update {
            version: 4,
            wollet_status: w.status(),
            new_txs: DownloadTxResult::default(),
            txid_height_new: vec![],
            txid_height_delete: vec![],
            timestamps: vec![],
            scripts_with_blinding_pubkey: scripts,
            tip: default_blockheader(),
            unspent: vec![],
            last_unused: LastUnused::default(),
        })
        .unwrap();
        let coin = TxOut {
            asset: confidential::Asset::Explicit(AssetId::from_slice(&GOLD).unwrap()),
            value: confidential::Value::Explicit(1_000_000_000),
            nonce: confidential::Nonce::Null,
            script_pubkey: w.address(Some(0)).unwrap().address().script_pubkey(),
            witness: Default::default(),
        };
        let tx = Transaction {
            version: 2,
            lock_time: elements::LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint::new(Txid::from_byte_array([7; 32]), 0),
                ..Default::default()
            }],
            output: vec![coin.clone()],
        };
        let op = OutPoint::new(tx.txid(), 0);
        w.apply_transaction(tx).unwrap();
        (w, op, coin)
    }

    /// The wallet's coin at input 0, another wallet's coin at input 1; out 0 explicit to another
    /// wallet, out 1 blinded to the wallet's own address 1 (its change), out 2 blinded to another
    /// wallet, out 3 explicit to the wallet, out 4 the fee.
    fn site_pset(w: &Wollet, op: OutPoint, coin: &TxOut) -> PartiallySignedTransaction {
        let gold = AssetId::from_slice(&GOLD).unwrap();
        let other = Script::from(vec![
            0x00, 0x14, 0x77, 0x77, 0x77, 0x77, 0x77, 0x77, 0x77, 0x77, 0x77, 0x77, 0x77, 0x77,
            0x77, 0x77, 0x77, 0x77, 0x77, 0x77, 0x77, 0x77,
        ]);
        let explicit = |script: Script, value: u64| TxOut {
            asset: confidential::Asset::Explicit(gold),
            value: confidential::Value::Explicit(value),
            nonce: confidential::Nonce::Null,
            script_pubkey: script,
            witness: Default::default(),
        };
        let spent = [TxOutSecrets::new(
            gold,
            AssetBlindingFactor::zero(),
            1_000_000_000,
            ValueBlindingFactor::zero(),
        )];
        let mine = w.address(Some(1)).unwrap().address().clone();
        let change = TxOut::new_not_last_confidential(
            &mut rand::thread_rng(),
            &EC,
            600_000_000,
            mine,
            gold,
            &spent,
        )
        .unwrap()
        .0;
        let theirs = w.address(Some(1)).unwrap().address().clone();
        let mut theirs_blinded = TxOut::new_not_last_confidential(
            &mut rand::thread_rng(),
            &EC,
            99_900_000,
            theirs,
            gold,
            &spent,
        )
        .unwrap()
        .0;
        theirs_blinded.script_pubkey = other.clone();
        let tx = Transaction {
            version: 2,
            lock_time: elements::LockTime::ZERO,
            input: vec![
                TxIn {
                    previous_output: op,
                    ..Default::default()
                },
                TxIn {
                    previous_output: OutPoint::new(Txid::from_byte_array([9; 32]), 3),
                    ..Default::default()
                },
            ],
            output: vec![
                explicit(other.clone(), 300_000_000),
                change,
                theirs_blinded,
                explicit(w.address(Some(0)).unwrap().address().script_pubkey(), 100),
                TxOut::new_fee(99_900, gold),
            ],
        };
        let mut pset = PartiallySignedTransaction::from_tx(tx);
        pset.inputs_mut()[0].witness_utxo = Some(coin.clone());
        pset.inputs_mut()[1].witness_utxo = Some(explicit(other, 5));
        pset
    }

    /// Every witness of `pset`, and every PSET field the signature hash does not reach, set by `f`.
    fn mutate(
        pset: &PartiallySignedTransaction,
        f: impl Fn(&mut Vec<u8>),
    ) -> PartiallySignedTransaction {
        let mut p = pset.clone();
        for i in p.inputs_mut() {
            let mut b = i
                .final_script_sig
                .clone()
                .map(|s| s.to_bytes())
                .unwrap_or_default();
            f(&mut b);
            i.final_script_sig = Some(Script::from(b));
            i.final_script_witness = Some(vec![{
                let mut v = vec![1, 2, 3];
                f(&mut v);
                v
            }]);
            i.issuance_value_rangeproof = None;
            i.issuance_keys_rangeproof = None;
            i.partial_sigs.clear();
        }
        for o in p.outputs_mut() {
            if o.amount_comm.is_some() {
                // An explicit amount beside a commitment, and proofs that open nothing or another way.
                o.amount = Some(123_456);
                o.asset = Some(AssetId::from_slice(&[0x99; 32]).unwrap());
                o.blind_value_proof = None;
                o.blind_asset_proof = None;
                let mut rp = o
                    .value_rangeproof
                    .as_ref()
                    .map(|r| r.serialize())
                    .unwrap_or_default();
                f(&mut rp);
                o.value_rangeproof = RangeProof::from_slice(&rp).ok().map(Box::new);
                let mut sp = o
                    .asset_surjection_proof
                    .as_ref()
                    .map(|s| s.serialize())
                    .unwrap_or_default();
                f(&mut sp);
                o.asset_surjection_proof = SurjectionProof::from_slice(&sp).ok().map(Box::new);
            }
        }
        p
    }

    /// The reading is the same with every witness removed or replaced, and with every PSET field
    /// outside the signature hash changed: nothing in it, its digest included, comes from them.
    #[test]
    fn the_reading_is_the_same_whatever_the_witnesses() {
        let (w, op, coin) = funded();
        let pset = site_pset(&w, op, &coin);
        let reading = w.signing_scope(&pset, &[]).unwrap();
        // What it reads: the wallet's coin given, its explicit 100 received, its blinded change
        // hidden and not counted.
        let gold = AssetId::from_slice(&GOLD).unwrap();
        assert_eq!(reading.balance.get(&gold), Some(&(100 - 1_000_000_000)));
        assert!(reading.outputs[1].hidden_to_wallet && !reading.outputs[1].mine);
        assert!(!reading.outputs[2].hidden_to_wallet && !reading.outputs[2].mine);
        assert!(reading.outputs[3].mine);
        assert_eq!(reading.fee, Some((gold, 99_900)));
        for (what, f) in [
            (
                "removed",
                Box::new(|b: &mut Vec<u8>| b.clear()) as Box<dyn Fn(&mut Vec<u8>)>,
            ),
            (
                "replaced",
                Box::new(|b: &mut Vec<u8>| {
                    b.iter_mut().for_each(|x| *x ^= 0x5a);
                    b.push(0x51)
                }),
            ),
        ] {
            assert_eq!(
                w.signing_scope(&mutate(&pset, f), &[]).unwrap(),
                reading,
                "witnesses {what}"
            );
        }
        // A changed commitment is a changed transaction: the reading sees it.
        let mut other = pset.clone();
        other.outputs_mut()[1].amount_comm = Some(PedersenCommitment::new_unblinded(
            &EC,
            1,
            Generator::new_unblinded(&EC, gold.into_tag()),
        ));
        assert_ne!(w.signing_scope(&other, &[]).unwrap().digest, reading.digest);
    }

    #[test]
    fn refusals_carry_codes() {
        let (w, op, coin) = funded();
        let mut pset = site_pset(&w, op, &coin);
        let mut c = coin.clone();
        c.asset = confidential::Asset::Explicit(AssetId::from_slice(&[0x22; 32]).unwrap());
        pset.inputs_mut()[0].witness_utxo = Some(c);
        let r = w.signing_scope(&pset, &[]).unwrap_err();
        assert_eq!((r.code(), r.input()), ("witness-utxo-mismatch", Some(0)));
        let mut pset = site_pset(&w, op, &coin);
        pset.inputs_mut()[0].sighash_type = Some(elements::pset::PsbtSighashType::from_u32(0x83));
        let r = w.signing_scope(&pset, &[]).unwrap_err();
        assert_eq!((r.code(), r.sighash()), ("sighash-not-allowed", Some(0x83)));
        assert_eq!(
            r,
            ScopeRefusal::Sighash(lwk_common::SighashRefusal::NotAllowed {
                input: 0,
                sighash: 0x83
            })
        );
    }
}
