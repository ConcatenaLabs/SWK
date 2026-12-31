use std::collections::{BTreeMap, HashMap, HashSet};

use crate::{
    hashes::Hash,
    liquidex::{self, LiquidexError, Validated},
    model::{ExternalUtxo, IssuanceDetails, Recipient, WalletTxOut},
    pset_create::{
        validate_issuance_receiver, IssuanceRequest, SECP256K1_SURJECTIONPROOF_MAX_N_INPUTS,
    },
    Contract, DownloadTxResult, Error, LiquidexProposal, Network, UnvalidatedRecipient, Update,
    Wollet, EC,
};
use elements::{
    confidential::{AssetBlindingFactor, Nonce, Value, ValueBlindingFactor},
    issuance::ContractHash,
    pset::{Output, PartiallySignedTransaction, PsbtSighashType},
    secp256k1_zkp::{self, RangeProof, SurjectionProof, ZERO_TWEAK},
    Address, AssetId, BlindAssetProofs, BlindValueProofs, EcdsaSighashType, OutPoint, Script,
    Transaction, TxOut, TxOutSecrets,
};
use lwk_common::{calculate_fee, set_genesis_hash};
use rand::thread_rng;

pub fn extract_issuances(tx: &Transaction) -> Vec<IssuanceDetails> {
    let mut r = vec![];
    for (vin, txin) in tx.input.iter().enumerate() {
        if txin.has_issuance() {
            let contract_hash = ContractHash::from_byte_array(txin.asset_issuance.asset_entropy);
            let entropy = AssetId::generate_asset_entropy(txin.previous_output, contract_hash)
                .to_byte_array();
            let (asset, token) = txin.issuance_ids();
            let is_reissuance = txin.asset_issuance.asset_blinding_nonce != ZERO_TWEAK;
            // FIXME: attempt to unblind if blinded
            let asset_amount = match txin.asset_issuance.amount {
                Value::Explicit(a) => Some(a),
                _ => None,
            };
            let token_amount = match txin.asset_issuance.inflation_keys {
                Value::Explicit(a) => Some(a),
                _ => None,
            };
            // FIXME: comment if the issuance is blinded
            r.push(IssuanceDetails {
                txid: tx.txid(),
                vin: vin as u32,
                entropy,
                asset,
                token,
                is_reissuance,
                asset_amount,
                token_amount,
            });
        }
    }
    r
}

/// "Clone" of Wollet.add_input
fn add_external_input(
    pset: &mut PartiallySignedTransaction,
    inp_txout_sec: &mut HashMap<usize, elements::TxOutSecrets>,
    inp_weight: &mut usize,
    utxo: &ExternalUtxo,
    add_input_rangeproofs: bool,
) -> Result<usize, Error> {
    add_input_inner(
        pset,
        inp_txout_sec,
        inp_weight,
        utxo.outpoint,
        utxo.txout.clone(),
        utxo.tx.clone(),
        utxo.unblinded,
        utxo.max_weight_to_satisfy,
        true, // external inputs can be explicit
        add_input_rangeproofs,
    )
}

/// The canonical Sequentia stake script:
/// `<csv> OP_CHECKSEQUENCEVERIFY OP_DROP <staker_pubkey> OP_CHECKSIG`
/// (a byte-for-byte mirror of the node's `BuildStakeScript`). Bonding sends the
/// policy asset to this bare scriptPubKey; spending it (unbonding) requires the
/// staker key and `csv` relative-timelock maturity.
#[cfg(feature = "sequentia")]
pub fn sequentia_stake_script(staker_pubkey: &[u8], csv: u32) -> Script {
    use elements::opcodes::all::{OP_CHECKSIG, OP_CSV, OP_DROP};
    elements::script::Builder::new()
        .push_int(csv as i64)
        .push_opcode(OP_CSV) // OP_CHECKSEQUENCEVERIFY (0xb2)
        .push_opcode(OP_DROP)
        .push_slice(staker_pubkey)
        .push_opcode(OP_CHECKSIG)
        .into_script()
}

/// The weight of the witness fields a signed transaction carries for each of
/// its inputs and outputs, when the unsigned `tx` has no witness to count them.
///
/// A transaction whose outputs are all explicit is not blinded, so before it
/// is signed it has no witness at all, and its weight leaves the witness
/// section out. Signing gives it one, and then every input carries two empty
/// rangeproof lengths and an empty peg-in witness count, and every output two
/// empty proof lengths: one byte each. The input's satisfaction weight covers
/// its script witness and nothing else, so these are added here. A blinded
/// transaction counts them already.
#[cfg(feature = "sequentia")]
fn empty_witness_weight(tx: &Transaction) -> usize {
    if tx.has_witness() {
        0
    } else {
        3 * tx.input.len() + 2 * tx.output.len()
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn add_input_inner(
    pset: &mut PartiallySignedTransaction,
    inp_txout_sec: &mut HashMap<usize, TxOutSecrets>,
    inp_weight: &mut usize,
    outpoint: OutPoint,
    mut txout: TxOut,
    tx: Option<Transaction>,
    unblinded: TxOutSecrets,
    max_weight_to_satisfy: usize,
    allow_explicit_input: bool,
    add_input_rangeproofs: bool,
) -> Result<usize, Error> {
    if pset.inputs().len() >= SECP256K1_SURJECTIONPROOF_MAX_N_INPUTS {
        return Err(Error::TooManyInputs(pset.inputs().len()));
    }

    let mut input = elements::pset::Input::from_prevout(outpoint);

    if let (Some(value_comm), Some(asset_gen)) =
        (txout.value.commitment(), txout.asset.commitment())
    {
        // The asset and amount fields of a confidential input, with the proofs that tie them to
        // its commitments. An explicit input carries neither: its asset and value are in the
        // clear in witness_utxo, and Elements refuses a PSET that states an input amount
        // without a proof ("Input explicit value and value proof must be provided together"),
        // which is how a node checking a channel funding PSET (decodepsbt) refused every one
        // a wallet built from explicit coins.
        input.asset = Some(unblinded.asset);
        input.amount = Some(unblinded.value);
        // Add the blind proofs
        // These are used to prove that the asset and amount field commit to
        // the asset and value/amount commitment of the output that is being
        // spent.
        let mut rng = rand::thread_rng();
        input.blind_asset_proof = Some(Box::new(SurjectionProof::blind_asset_proof(
            &mut rng,
            &EC,
            unblinded.asset,
            unblinded.asset_bf,
        )?));
        input.blind_value_proof = Some(Box::new(RangeProof::blind_value_proof(
            &mut rng,
            &EC,
            unblinded.value,
            value_comm,
            asset_gen,
            unblinded.value_bf,
        )?));
    } else if !allow_explicit_input {
        return Err(Error::NotConfidentialInput);
    }

    // Note that we explicitly remove the txout rangeproof to avoid
    // relying on its presence.
    let rangeproof = txout.witness.rangeproof.take();
    if add_input_rangeproofs {
        // This field is used by _some_ stateless blinders or signers to
        // learn the blinding factors and unblinded values of this input.
        // We need this since the output witness, which includes the
        // rangeproof, is not serialized.
        input.in_utxo_rangeproof = rangeproof;
    }
    input.witness_utxo = Some(txout.clone());

    if let Some(mut tx) = tx {
        // For pre-segwit add non_witness_utxo
        // Remove the rangeproof to match the witness utxo,
        // to pass the checks done by elements-miniscript
        let _ = tx
            .output
            .get_mut(outpoint.vout as usize)
            .expect("got txout above")
            .witness
            .rangeproof
            .take();
        input.non_witness_utxo = Some(tx);
    }

    pset.add_input(input);
    let idx = pset.inputs().len() - 1;
    inp_txout_sec.insert(idx, unblinded);
    *inp_weight += max_weight_to_satisfy;
    Ok(idx)
}

/// The dust relay fee a node applies by default (`DUST_RELAY_TX_FEE` in the node's
/// `policy/policy.h`), in atoms of the policy asset per 1,000 bytes.
const DUST_RELAY_FEE: u64 = 100;

/// Whether `script` is a witness program, as the node's `CScript::IsWitnessProgram` reads it: a
/// version opcode (`OP_0`, `OP_1`..`OP_16`) and one push of 2 to 40 bytes making up the rest.
fn is_witness_program(script: &Script) -> bool {
    let b = script.as_bytes();
    if b.len() < 4 || b.len() > 42 {
        return false;
    }
    let version_ok = b[0] == 0x00 || (0x51..=0x60).contains(&b[0]);
    version_ok && b[1] as usize + 2 == b.len()
}

/// The smallest explicit value an output to `script` may carry in the asset that pays the fee
/// before a node refuses the transaction as `dust`, at the node's default dust relay fee: the
/// node's `GetDustThreshold` (the output's serialized size, plus the size of the input that
/// would spend it, priced at that fee and rounded up), converted into the fee asset at `rate`
/// as the node's `ConvertValueToAmount` does when the fee is paid in another asset. The node
/// checks only explicit outputs of the fee's asset; a confidential value and an output of any
/// other asset are never dust to it.
pub(crate) fn dust_threshold(script: &Script, rate: Option<u64>) -> u64 {
    let out = TxOut {
        asset: elements::confidential::Asset::Explicit(AssetId::default()),
        value: Value::Explicit(0),
        nonce: Nonce::Null,
        script_pubkey: script.clone(),
        witness: Default::default(),
    };
    let spend = if is_witness_program(script) {
        32 + 4 + 1 + 107 / 4 + 4
    } else {
        32 + 4 + 1 + 107 + 4
    };
    let size = (elements::encode::serialize(&out).len() + spend) as u64;
    let value = (size * DUST_RELAY_FEE).div_ceil(1000).max(1);
    match rate {
        Some(r) => (value as u128 * 100_000_000).div_ceil(r as u128) as u64,
        None => value,
    }
}

fn is_confidential(s: &TxOutSecrets) -> bool {
    s.asset_bf != AssetBlindingFactor::zero() || s.value_bf != ValueBlindingFactor::zero()
}

/// The wallet's coins of `asset` in the order a send takes them: explicit coins before
/// confidential ones, so a wallet that is transparent stays so, and within each the larger
/// first, so a send spends as few coins as it can.
fn coins_in_spending_order(
    utxos: &HashMap<OutPoint, WalletTxOut>,
    asset: AssetId,
) -> Vec<&WalletTxOut> {
    let mut coins: Vec<_> = utxos
        .values()
        .filter(|u| u.unblinded.asset == asset)
        .collect();
    coins.sort_by(|a, b| {
        is_confidential(&a.unblinded)
            .cmp(&is_confidential(&b.unblinded))
            .then(b.unblinded.value.cmp(&a.unblinded.value))
            .then(a.outpoint.cmp(&b.outpoint))
    });
    coins
}

/// Whether the inputs' blinding, `sum(value*abf + vbf)`, is zero: explicit outputs balance their
/// commitments on their own only then.
#[cfg(feature = "sequentia")]
fn blinding_cancels(inp_txout_sec: &HashMap<usize, TxOutSecrets>) -> bool {
    let inputs: Vec<_> = inp_txout_sec
        .values()
        .map(|s| (s.value, s.asset_bf, s.value_bf))
        .collect();
    ValueBlindingFactor::last(&EC, 0, AssetBlindingFactor::zero(), &inputs, &[])
        == ValueBlindingFactor::zero()
}

/// The output that carries the inputs' blinding when no other output is blinded: a bare
/// `OP_RETURN` of value 0 in `asset`, its value and asset committed, as the Elements wallet
/// makes it. Its value commitment takes the whole of the inputs' blinding, so the transaction
/// balances. The range proof states the value openly (it proves exactly 0, the smallest proof
/// there is), which the node accepts on an unspendable output and on no other. It has no
/// nonce, so the node does not count it as a data output. Nothing is burned, and an observer
/// learns nothing from it that the explicit outputs do not already show.
#[cfg(feature = "sequentia")]
fn carrier_output(
    pset: &PartiallySignedTransaction,
    asset: AssetId,
    inp_txout_sec: &HashMap<usize, TxOutSecrets>,
) -> Result<Output, Error> {
    let mut rng = thread_rng();
    let script = lwk_common::burn_script();
    let surject_inputs = pset
        .surjection_inputs(inp_txout_sec)
        .map_err(|e| Error::Generic(format!("carrier output: {e}")))?;
    let abf = AssetBlindingFactor::new(&mut rng);
    let (asset_comm, surjection_proof) = elements::confidential::Asset::Explicit(asset)
        .blind(&mut rng, &EC, abf, &surject_inputs)
        .map_err(|e| Error::Generic(format!("carrier output: {e}")))?;
    let generator = asset_comm
        .commitment()
        .ok_or_else(|| Error::Generic("carrier output: no asset commitment".into()))?;
    let vbf = ValueBlindingFactor::last(
        &EC,
        0,
        abf,
        &inp_txout_sec
            .values()
            .map(|s| (s.value, s.asset_bf, s.value_bf))
            .collect::<Vec<_>>(),
        &[],
    );
    let value_comm = secp256k1_zkp::PedersenCommitment::new(&EC, 0, vbf.into_inner(), generator);
    let rangeproof = RangeProof::new(
        &EC,
        0,
        value_comm,
        0,
        vbf.into_inner(),
        &[],
        script.as_bytes(),
        secp256k1_zkp::SecretKey::new(&mut rng),
        -1,
        0,
        generator,
    )?;
    Ok(Output {
        script_pubkey: script,
        amount_comm: Some(value_comm),
        asset_comm: Some(generator),
        value_rangeproof: Some(Box::new(rangeproof)),
        asset_surjection_proof: Some(Box::new(surjection_proof)),
        ..Default::default()
    })
}

/// The fee, priced in the policy asset, in atoms of fee asset `fa` at exchange rate `rate`,
/// mirroring the consensus' ConvertValueToAmount: ceil(fee * 1e8 / rate). +1 atom of margin
/// covers the floor the node applies when valuing the fee back.
fn fee_in_asset_units(fee: u64, fa: AssetId, rate: u64) -> Result<u64, Error> {
    let scale: u128 = 100_000_000;
    let rate128 = rate as u128; // rate > 0 checked by the caller
    let q = (fee as u128 * scale).div_ceil(rate128);
    if q >= u64::MAX as u128 {
        return Err(Error::Generic(format!(
            "fee in asset {fa} overflows u64 (exchange rate too small)"
        )));
    }
    Ok(q as u64 + 1)
}

/// The weight of `pset` once blinded, inputs' satisfaction included.
fn weigh(
    pset: &PartiallySignedTransaction,
    inp_txout_sec: &HashMap<usize, TxOutSecrets>,
    inp_weight: usize,
    ct_discount: bool,
) -> Result<usize, Error> {
    let mut rng = thread_rng();
    let mut temp_pset = pset.clone();
    // Sequentia: a fully-explicit tx (no confidential outputs) has nothing to
    // blind — calling blind_last would error with AtleastOneOutputBlind.
    #[cfg(feature = "sequentia")]
    let do_blind = temp_pset.outputs().iter().any(|o| o.blinding_key.is_some());
    #[cfg(not(feature = "sequentia"))]
    let do_blind = true;
    if do_blind {
        temp_pset.blind_last(&mut rng, &EC, inp_txout_sec)?;
    }
    let tx = temp_pset.extract_tx()?;
    let weight = if ct_discount {
        tx.discount_weight()
    } else {
        tx.weight()
    };
    #[cfg(feature = "sequentia")]
    let weight = weight + empty_witness_weight(&tx);
    Ok(inp_weight + weight)
}

/// What [`ChangeRule::settle`] makes of a set of inputs.
enum Settled {
    /// The inputs do not cover the outputs and the fee: this many atoms of the paying asset
    /// are missing, measured on the transaction without a change.
    Short(u64),
    /// The finished transaction, its amounts set.
    Built {
        pset: PartiallySignedTransaction,
        /// What is left of the paying asset in the transaction without a change, after its
        /// fee `F0`: the change it may keep, or what goes to the fee. Exactly 0 for a send of
        /// the balance less the shortfall reported.
        remainder: u64,
    },
}

/// The change of the asset that pays the fee. Its rule, whole:
///
/// 1. The transaction is weighed without that change first (with the carrier when no output
///    is blinded and the inputs' blinding does not cancel); its fee is `F0`.
/// 2. When the inputs do not cover the outputs and `F0`, the shortfall reported is measured
///    on that shape, so the balance less the shortfall builds with nothing left over.
/// 3. Otherwise the transaction is weighed with the change; its fee is `F1`. The change is
///    kept only when what it would hold is at least the node's dust figure for its script, at
///    the paying asset's rate, whether it is in the clear or blinded: the builder never makes a
///    coin worth less than it costs to spend. Otherwise there is no change and what is left
///    goes to the fee, so a send pays at most what a change costs plus the dust figure above
///    `F0`.
///
/// A change of any other asset is kept as built: it cannot go to a fee paid in another asset,
/// and the node never counts it as dust.
struct ChangeRule<'a> {
    #[cfg(feature = "sequentia")]
    change_spks: &'a HashSet<Script>,
    #[cfg(feature = "sequentia")]
    change_keys: &'a [Option<elements::bitcoin::PublicKey>],
    #[cfg(not(feature = "sequentia"))]
    _lifetime: std::marker::PhantomData<&'a ()>,
    /// The asset that pays the fee, and its exchange rate when one was given.
    pay_asset: AssetId,
    pay_rate: Option<u64>,
    /// What the outputs send of the paying asset.
    pay_out: u64,
    /// The paying asset's change output, when there is one to settle.
    change_idx: Option<usize>,
    /// A drain's output, which takes what is left and must be left something.
    drain_idx: Option<usize>,
    /// Outputs whose amounts are already known (the policy asset's residual when the fee is
    /// paid in another asset).
    fixed: Vec<(usize, u64)>,
    fee_rate: f32,
    ct_discount: bool,
}

impl ChangeRule<'_> {
    fn fee_in_paying_asset(&self, weight: usize) -> Result<u64, Error> {
        let fee = calculate_fee(weight, self.fee_rate);
        match self.pay_rate {
            Some(rate) => fee_in_asset_units(fee, self.pay_asset, rate),
            None => Ok(fee),
        }
    }

    /// `base` with the known amounts, without the change when `with_change` is false, and with
    /// the carrier when it needs one.
    #[cfg_attr(not(feature = "sequentia"), allow(unused_variables))]
    fn shape(
        &self,
        base: &PartiallySignedTransaction,
        inp_txout_sec: &HashMap<usize, TxOutSecrets>,
        with_change: Option<u64>,
        drain_amount: u64,
    ) -> Result<PartiallySignedTransaction, Error> {
        let mut p = base.clone();
        for (i, v) in &self.fixed {
            p.outputs_mut()[*i].amount = Some(*v);
        }
        if let Some(d) = self.drain_idx {
            p.outputs_mut()[d].amount = Some(drain_amount);
        }
        if let Some(ci) = self.change_idx {
            match with_change {
                Some(v) => p.outputs_mut()[ci].amount = Some(v),
                None => {
                    p.remove_output(ci);
                }
            }
        }
        #[cfg(feature = "sequentia")]
        if !p.outputs().iter().any(|o| o.blinding_key.is_some()) && !blinding_cancels(inp_txout_sec)
        {
            let at = p.n_outputs() - 1; // before the fee output, which is last
            p.insert_output(carrier_output(&p, self.pay_asset, inp_txout_sec)?, at);
        }
        Ok(p)
    }

    fn settle(
        &self,
        base: &PartiallySignedTransaction,
        inp_txout_sec: &HashMap<usize, TxOutSecrets>,
        inp_weight: usize,
        pay_in: u64,
    ) -> Result<Settled, Error> {
        let base = base.clone();
        #[cfg(feature = "sequentia")]
        let mut base = base;
        // Change goes back in the clear when nothing this transaction spends is confidential.
        // addressee_change blinds it as soon as the wallet holds any confidential coin, of any
        // asset, because it runs before coin selection: one blinded coin received made every
        // later change confidential, and an on-chain covenant fill cannot spend a confidential
        // coin. A change output to this wallet's own internal address is made explicit when
        // every input is explicit; a recipient the caller asked to blind is left alone, and
        // Elements needs no blinded output when no input is blinded.
        #[cfg(feature = "sequentia")]
        {
            let any_confidential_input = inp_txout_sec.values().any(is_confidential);
            for (out, key) in base.outputs_mut().iter_mut().zip(self.change_keys) {
                if key.is_some() && self.change_spks.contains(&out.script_pubkey) {
                    out.blinding_key = if any_confidential_input { *key } else { None };
                    out.blinder_index = out.blinding_key.map(|_| 0);
                }
            }
        }
        // A drain needs something left to send.
        let strict = u64::from(self.drain_idx.is_some());
        let left = pay_in.saturating_sub(self.pay_out);

        // 1. Without the change.
        let mut a = self.shape(&base, inp_txout_sec, None, left.saturating_sub(1).max(1))?;
        let f0 =
            self.fee_in_paying_asset(weigh(&a, inp_txout_sec, inp_weight, self.ct_discount)?)?;
        // 2. Short of it: the shortfall of this shape.
        let need = self.pay_out + f0 + strict;
        if pay_in < need {
            return Ok(Settled::Short(need - pay_in));
        }
        let r = pay_in - self.pay_out - f0;
        // 3. With the change, kept only when worth at least the dust figure.
        if let Some(ci) = self.change_idx {
            let mut b = self.shape(&base, inp_txout_sec, Some(r.max(1)), 0)?;
            let f1 =
                self.fee_in_paying_asset(weigh(&b, inp_txout_sec, inp_weight, self.ct_discount)?)?;
            if pay_in >= self.pay_out + f1 {
                let c = pay_in - self.pay_out - f1;
                let script = &base.outputs()[ci].script_pubkey;
                if c >= dust_threshold(script, self.pay_rate) {
                    b.outputs_mut()[ci].amount = Some(c);
                    let n = b.n_outputs();
                    b.outputs_mut()[n - 1].amount = Some(f1);
                    return Ok(Settled::Built {
                        pset: b,
                        remainder: r,
                    });
                }
            }
        }
        let n = a.n_outputs();
        if let Some(d) = self.drain_idx {
            a.outputs_mut()[d].amount = Some(r);
            a.outputs_mut()[n - 1].amount = Some(f0);
        } else {
            a.outputs_mut()[n - 1].amount = Some(f0 + r);
        }
        Ok(Settled::Built {
            pset: a,
            remainder: r,
        })
    }
}

/// The most bytes [`TxBuilder::add_data_output`] carries: `OP_RETURN OP_PUSHDATA1 <len> <80 bytes>`
/// is 83 bytes, a node's default data-carrier limit.
pub const MAX_DATA_OUTPUT_BYTES: usize = 80;

/// The script of a data output: `OP_RETURN` and one push of `data`.
pub fn data_output_script(data: &[u8]) -> Result<Script, Error> {
    if data.len() > MAX_DATA_OUTPUT_BYTES {
        return Err(Error::Generic(format!(
            "a data output carries at most {MAX_DATA_OUTPUT_BYTES} bytes, not {}",
            data.len()
        )));
    }
    Ok(elements::script::Builder::new()
        .push_opcode(elements::opcodes::all::OP_RETURN)
        .push_slice(data)
        .into_script())
}

/// A transaction builder
///
/// See [`WolletTxBuilder`] for usage from rust.
///
/// Design decisions:
///
/// * We are not holding a reference of the wallet in the struct and we instead pass a reference
///   of the wallet in the finish methods because this it more friendly for bindings implementation.
///   Moreover, we could have an alternative finish which don't use a wallet at all.
/// * We are consuming and returning self to build the tx with method chaining
#[derive(Debug)]
pub struct TxBuilder {
    network: Network,
    recipients: Vec<Recipient>,
    fee_rate: f32,
    ct_discount: bool,
    issuance_request: IssuanceRequest,
    drain_lbtc: bool,
    drain_to: Option<Address>,
    external_utxos: Vec<ExternalUtxo>,

    selected_utxos: Option<Vec<OutPoint>>,

    add_input_rangeproofs: bool,

    /// Sequentia: the asset that pays the fee, any accepted asset, the policy asset included,
    /// and its rate as the node publishes it (atoms-of-asset per reference unit, scaled by
    /// 1e8). None = the policy asset at 1:1.
    #[cfg(feature = "sequentia")]
    fee_asset: Option<(AssetId, u64)>,

    /// Sequentia: signal opt-in RBF (BIP125) on every input so a stuck transaction
    /// can later be replaced — to bump the fee, or to rescue an any-asset-fee tx by
    /// re-paying the fee in the policy asset. Defaults to true. See [`TxBuilder::enable_rbf`].
    #[cfg(feature = "sequentia")]
    enable_rbf: bool,

    /// Sequentia: wallet outpoints to keep OUT of automatic coin selection. Used by the RBF
    /// bump/replace builders to exclude the replaced transaction's own outputs — spending one would
    /// make the replacement a descendant of the tx it replaces (BIP125 Rule 2: "replacement-adds /
    /// spends-conflicting-tx") and the node would reject it.
    #[cfg(feature = "sequentia")]
    avoid_utxos: Vec<OutPoint>,

    /// Sequentia: the transaction pays a key for a record
    /// ([`TxBuilder::add_record_authorization`]), whose statement must be signed
    /// for this network's genesis.
    #[cfg(feature = "sequentia")]
    record_authorization: bool,

    // LiquiDEX fields
    is_liquidex_make: bool,
    liquidex_proposals: Vec<LiquidexProposal<Validated>>,
}

impl TxBuilder {
    /// Creates a transaction builder for bindings code. From rust use [`WolletTxBuilder`]
    pub fn new(network: Network) -> Self {
        TxBuilder {
            network,
            recipients: vec![],
            fee_rate: 100.0,
            // Only the Liquid chains' nodes accept the discount for confidential transactions
            // (`accept_discount_ct`). Every other network's node, Sequentia's, a regtest's or a
            // custom chain's, counts every byte of a confidential output's proofs.
            ct_discount: matches!(network, Network::Liquid | Network::TestnetLiquid),
            issuance_request: IssuanceRequest::None,
            drain_lbtc: false,
            drain_to: None,
            external_utxos: vec![],
            selected_utxos: None,
            add_input_rangeproofs: true,
            #[cfg(feature = "sequentia")]
            fee_asset: None,
            #[cfg(feature = "sequentia")]
            enable_rbf: true,
            #[cfg(feature = "sequentia")]
            avoid_utxos: vec![],
            #[cfg(feature = "sequentia")]
            record_authorization: false,
            is_liquidex_make: false,
            liquidex_proposals: vec![],
        }
    }

    fn network(&self) -> Network {
        self.network
    }

    /// Add recipient to the internal list
    pub fn add_recipient(
        self,
        address: &Address,
        satoshi: u64,
        asset_id: AssetId,
    ) -> Result<Self, Error> {
        let rec = UnvalidatedRecipient {
            satoshi,
            address: address.to_string(),
            asset: asset_id.to_string(),
        };
        self.add_unvalidated_recipient(&rec)
    }

    /// Add unvalidated recipient to the internal list
    pub fn add_unvalidated_recipient(
        mut self,
        recipient: &UnvalidatedRecipient,
    ) -> Result<Self, Error> {
        let addr: Recipient = recipient.validate(self.network())?;
        self.recipients.push(addr);
        Ok(self)
    }

    /// Add validated recipient to the internal list
    pub fn add_validated_recipient(mut self, recipient: Recipient) -> Self {
        self.recipients.push(recipient);
        self
    }

    /// Replace current recipients with the given list
    pub fn set_unvalidated_recipients(
        mut self,
        recipients: &[UnvalidatedRecipient],
    ) -> Result<Self, Error> {
        self.recipients.clear();
        for recipient in recipients {
            self = self.add_unvalidated_recipient(recipient)?;
        }
        Ok(self)
    }

    /// Add L-BTC recipient to the internal list
    pub fn add_lbtc_recipient(self, address: &Address, satoshi: u64) -> Result<Self, Error> {
        let rec = UnvalidatedRecipient::lbtc(address.to_string(), satoshi);
        self.add_unvalidated_recipient(&rec)
    }

    /// Add burn output the internal list
    pub fn add_burn(self, satoshi: u64, asset_id: AssetId) -> Result<Self, Error> {
        let rec = UnvalidatedRecipient::burn(asset_id.to_string(), satoshi);
        self.add_unvalidated_recipient(&rec)
    }

    /// Add a data output: `OP_RETURN <data>`, value 0, explicit, in `asset`.
    ///
    /// The builder gives the bytes no meaning; they are the caller's. `data` holds at most
    /// [`MAX_DATA_OUTPUT_BYTES`] bytes, which keeps the script within a node's default
    /// data-carrier limit of 83 bytes. A node's default policy relays at most one data output
    /// per transaction.
    ///
    /// The output asks for no coin of `asset`: coin selection counts it as a recipient of 0, so
    /// an asset the transaction already moves (the asset sent, or the fee asset) gains no input
    /// and no change from it. Consensus accepts a zero-value output only when its script is
    /// provably unspendable, which an `OP_RETURN` script is.
    pub fn add_data_output(mut self, data: &[u8], asset: AssetId) -> Result<Self, Error> {
        self.recipients.push(Recipient {
            satoshi: 0,
            script_pubkey: data_output_script(data)?,
            blinding_pubkey: None,
            asset,
        });
        Ok(self)
    }

    /// Add explicit output
    pub fn add_explicit_recipient(
        mut self,
        address: &Address,
        satoshi: u64,
        asset: AssetId,
    ) -> Result<Self, Error> {
        if address.blinding_pubkey.is_some() {
            return Err(Error::NotExplicitAddress);
        }
        // Consensus refuses an explicit 0 on any script that can be spent; an address's script
        // always can. A zero-value output belongs on an unspendable script, which a data output
        // (`add_data_output`) makes.
        if satoshi == 0 && !address.script_pubkey().is_provably_unspendable() {
            return Err(Error::InvalidAmount);
        }
        self.recipients.push(Recipient {
            satoshi,
            script_pubkey: address.script_pubkey(),
            blinding_pubkey: None,
            asset,
        });
        Ok(self)
    }

    /// Add a Sequentia staking output (bond): sends `satoshi` of the policy
    /// asset to the canonical stake script for `staker_pubkey` (33-byte
    /// compressed secp key) with a `csv` BIP68 relative timelock. Spending it
    /// (unbonding) requires the staker key and csv maturity.
    #[cfg(feature = "sequentia")]
    pub fn add_stake_output(mut self, staker_pubkey: &[u8], csv: u32, satoshi: u64) -> Self {
        let asset = *self.network().policy_asset();
        self.recipients.push(Recipient {
            satoshi,
            script_pubkey: sequentia_stake_script(staker_pubkey, csv),
            blinding_pubkey: None,
            asset,
        });
        self
    }

    /// Add a Sequentia delegation record: lends this wallet's stake weight to
    /// `signer_pubkey` while the output stays unspent, WITHOUT moving the staked
    /// coins. `satoshi` is the record's own small value, recoverable by spending
    /// it (which only the controller can do, and which needs nobody's
    /// cooperation - that is what makes leaving a pool unilateral).
    ///
    /// This creates a FIRST delegation. Re-pointing an existing one must spend
    /// the old record and create the new one in the same transaction, because
    /// consensus permits at most one unspent record per controller; use
    /// [`crate::build_delegation_spend_tx`] for that.
    ///
    /// The network accepts a record only from a transaction that spends a coin
    /// of its controller (from `pos_hardening_height`: 163,000 on the testnet,
    /// block 1 on every other chain) and, from the stake-authorization height,
    /// carries the controller's signed statement over the record. The wallet's
    /// descriptor coins are not the staking key's, and this output carries no
    /// statement. A wallet creates the record with
    /// [`Self::add_record_authorization`] and
    /// [`crate::build_delegation_create_tx`] instead; this output alone is valid
    /// only below both heights.
    #[cfg(feature = "sequentia")]
    pub fn add_delegation_output(
        mut self,
        controller_pubkey: &[u8],
        signer_pubkey: &[u8],
        satoshi: u64,
    ) -> Self {
        let asset = *self.network().policy_asset();
        self.recipients.push(Recipient {
            satoshi,
            script_pubkey: crate::sequentia_delegation::sequentia_delegation_script(
                controller_pubkey,
                signer_pubkey,
            ),
            blinding_pubkey: None,
            asset,
        });
        self
    }

    /// Pay `satoshi` of the Sequence token (SEQ), unblinded, to the `P2WPKH` of
    /// `pubkey` (33-byte compressed): a coin of that key, which the transaction
    /// creating a delegation record spends to show the key authorised it
    /// ([`crate::build_delegation_create_tx`]). Pay the record's value plus
    /// the fee of that transaction, and spend the coin straight away; the two
    /// transactions are mined together.
    ///
    /// The record needs the key's statement, signed for this network's genesis,
    /// so the transaction is refused when it is built on a network with a
    /// Liquid genesis ([`crate::check_statement_genesis`]): the payment would
    /// go out and the record could never follow it. The check covers payments
    /// made through this method, not an ordinary payment to the same address.
    #[cfg(feature = "sequentia")]
    pub fn add_record_authorization(mut self, pubkey: &[u8], satoshi: u64) -> Self {
        self.record_authorization = true;
        let asset = *self.network().policy_asset();
        self.recipients.push(Recipient {
            satoshi,
            script_pubkey: crate::sequentia_stake_records::key_coin_script(pubkey),
            blinding_pubkey: None,
            asset,
        });
        self
    }

    /// Fee rate in sats/kvb
    /// Multiply sats/vb value by 1000 i.e. 1.0 sat/byte = 1000.0 sat/kvb
    pub fn fee_rate(mut self, fee_rate: Option<f32>) -> Self {
        if let Some(fee_rate) = fee_rate {
            self.fee_rate = fee_rate
        }
        self
    }

    /// Sequentia: pay the transaction fee in `asset`, at `rate`, the node's published
    /// exchange rate for that asset (atoms-of-asset per reference unit, scaled by 1e8) — the
    /// same rate the consensus uses, so the built fee matches what the node requires. The fee
    /// rate (`fee_rate`) is then in the reference unit and converted at `rate`, as is the
    /// dust figure of the asset's change. Any asset, the policy asset included: without this
    /// call the policy asset pays at 1:1, which is wrong on a chain whose fee list prices it
    /// otherwise. The wallet must hold enough of `asset` to cover the converted fee.
    #[cfg(feature = "sequentia")]
    pub fn fee_asset(mut self, asset: AssetId, rate: u64) -> Self {
        self.fee_asset = Some((asset, rate));
        self
    }

    /// Sequentia: keep these wallet outpoints out of automatic coin selection. The RBF bump/replace
    /// builders pass the replaced transaction's own outputs, so the replacement can't end up spending
    /// one of them — which would make it a descendant of the tx it replaces and be rejected under
    /// BIP125 Rule 2.
    #[cfg(feature = "sequentia")]
    pub fn avoid_utxos(mut self, outpoints: Vec<OutPoint>) -> Self {
        self.avoid_utxos = outpoints;
        self
    }

    /// Sequentia: enable or disable opt-in RBF (BIP125) signalling on the built
    /// transaction's inputs. When enabled (the default) every input is given sequence
    /// `0xFFFFFFFD`, so the transaction can later be fee-bumped or rescued (for an
    /// any-asset-fee tx, by re-paying the fee in the policy asset). Disable to produce
    /// a final, non-replaceable transaction.
    #[cfg(feature = "sequentia")]
    pub fn enable_rbf(mut self, enabled: bool) -> Self {
        self.enable_rbf = enabled;
        self
    }

    /// Use ELIP200 discounted fees for Confidential Transactions
    ///
    /// The discount is the default on Liquid and Liquid testnet, whose nodes accept it
    /// (`accept_discount_ct`). On any other network (Sequentia's, a regtest, a custom chain) the
    /// default is the full size: a confidential transaction sized with the discount pays the rate
    /// on a smaller size than the node counts, and is refused (`min relay fee not met`) when that
    /// fee falls under the node's minimum relay fee, as at the floor rate.
    pub fn enable_ct_discount(mut self) -> Self {
        self.ct_discount = true;
        self
    }

    /// Do not use ELIP200 discounted fees for Confidential Transactions: weigh the full size,
    /// as a node that does not accept the discount counts it. The default on every network but
    /// Liquid and Liquid testnet.
    pub fn disable_ct_discount(mut self) -> Self {
        self.ct_discount = false;
        self
    }

    /// Construct the PSET adding the input rangeproofs
    ///
    /// Default: `true`.
    ///
    /// To verify the asset and amount/value of an input, you can use either
    /// the blind proofs or the rangeproof.
    ///
    /// LWK now always adds the blind proofs, so the rangeproofs are technically
    /// redudant. However old versions of LWK did not add the blind proofs and
    /// only added only the input rangeproofs.
    /// Consistently, the old LWK verification code ignored the blind proofs
    /// and only looked at the input rangeproofs.
    ///
    /// So for backward compatibility purposes, now LWK verification code looks
    /// for both blind proofs and rangeproofs, and when constructing a PSET LWK
    /// adds both blind proofs and rangeproofs.
    ///
    /// This is not ideal since rangeproofs are large and redundant, but you can
    /// skip adding the input rangeproofs passing `false` to this function.
    ///
    /// By passing `true` you can preserve the addition of input rangeproofs.
    ///
    /// After a grace period, we plan to switch the default to `false`.
    pub fn add_input_rangeproofs(mut self, add_rangeproofs: bool) -> Self {
        self.add_input_rangeproofs = add_rangeproofs;
        self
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
    /// On Sequentia a receiver may be an explicit address, and its output is then explicit;
    /// elsewhere it must be confidential.
    ///
    /// Can't be used if `reissue_asset` has been called
    pub fn issue_asset(
        mut self,
        asset_sats: u64,
        asset_receiver: Option<Address>,
        token_sats: u64,
        token_receiver: Option<Address>,
        contract: Option<Contract>,
    ) -> Result<Self, Error> {
        if !matches!(self.issuance_request, IssuanceRequest::None) {
            return Err(Error::IssuanceAlreadySet);
        }
        if let Some(addr) = asset_receiver.as_ref() {
            validate_issuance_receiver(addr, self.network())?;
        }
        if let Some(addr) = token_receiver.as_ref() {
            validate_issuance_receiver(addr, self.network())?;
        }
        if asset_sats == 0 && token_sats == 0 {
            return Err(Error::InvalidAmount);
        }
        self.issuance_request = IssuanceRequest::Issuance(
            asset_sats,
            asset_receiver,
            token_sats,
            token_receiver,
            contract,
        );
        Ok(self)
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
    pub fn reissue_asset(
        mut self,
        asset_to_reissue: AssetId,
        satoshi_to_reissue: u64,
        asset_receiver: Option<Address>,
        issuance_tx: Option<Transaction>,
    ) -> Result<Self, Error> {
        if !matches!(self.issuance_request, IssuanceRequest::None) {
            return Err(Error::IssuanceAlreadySet);
        }
        if let Some(addr) = asset_receiver.as_ref() {
            validate_issuance_receiver(addr, self.network())?;
        }
        if satoshi_to_reissue == 0 {
            return Err(Error::InvalidAmount);
        }
        self.issuance_request = IssuanceRequest::Reissuance(
            asset_to_reissue,
            satoshi_to_reissue,
            asset_receiver,
            issuance_tx,
        );
        Ok(self)
    }

    /// Select all available L-BTC inputs
    ///
    /// Without it the builder takes only the policy coins a send needs.
    pub fn drain_lbtc_wallet(mut self) -> Self {
        self.drain_lbtc = true;
        self
    }

    /// Sets the address to drain excess L-BTC to
    pub fn drain_lbtc_to(mut self, address: Address) -> Self {
        self.drain_to = Some(address);
        self
    }

    /// Adds external UTXOs
    ///
    /// Note: unblinded UTXOs with the same scriptpubkeys as the wallet, are considered external.
    pub fn add_external_utxos(mut self, utxos: Vec<ExternalUtxo>) -> Result<Self, Error> {
        self.external_utxos.extend(utxos);
        Ok(self)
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
    pub fn set_wallet_utxos(mut self, utxos: Vec<OutPoint>) -> Self {
        self.selected_utxos = Some(utxos);
        self
    }

    /// Set data to create a PSET from which you
    /// can create a LiquiDEX proposal
    ///
    /// The PSET asks for a `single|anyonecanpay` signature, which a software signer signs only when the caller
    /// lists that type: `SwSigner::sign_filtered` or `AnySigner::sign_allowing`.
    pub fn liquidex_make(
        mut self,
        utxo: OutPoint,
        address: &Address,
        satoshi: u64,
        asset_id: AssetId,
    ) -> Result<Self, Error> {
        self = self.set_wallet_utxos(vec![utxo]);
        self = self.add_recipient(address, satoshi, asset_id)?;
        self.is_liquidex_make = true;
        Ok(self)
    }

    /// Set data to take LiquiDEX proposals
    pub fn liquidex_take(
        mut self,
        proposals: Vec<LiquidexProposal<Validated>>,
    ) -> Result<Self, Error> {
        self.liquidex_proposals = proposals;
        Ok(self)
    }

    /// Finish building a transaction that can be converted to a LiquiDEX proposal
    fn finish_liquidex_make(self, wollet: &Wollet) -> Result<BuiltTx, Error> {
        // Create PSET
        let mut pset = PartiallySignedTransaction::new_v2();
        let mut inp_txout_sec = HashMap::new();
        let mut inp_weight = 0;

        // Get input outpoint
        let selected_utxos = self
            .selected_utxos
            .ok_or(LiquidexError::MakerInvalidParams)?;
        let &[outpoint] = selected_utxos.as_slice() else {
            return Err(Error::LiquidexError(LiquidexError::MakerInvalidParams));
        };
        // Get output recipient
        let [recipient] = self.recipients.as_slice() else {
            return Err(Error::LiquidexError(LiquidexError::MakerInvalidParams));
        };

        // Add input
        let utxos = wollet.utxos_map()?;
        let utxo = utxos
            .get(&outpoint)
            .ok_or(Error::MissingWalletUtxo(outpoint))?;
        wollet.add_input(
            &mut pset,
            &mut inp_txout_sec,
            &mut inp_weight,
            utxo,
            self.add_input_rangeproofs,
        )?;

        let input = &mut pset.inputs_mut()[0];
        // Set asset blinding factor
        let txoutsecrets = inp_txout_sec.get(&0).expect("just added");
        input.set_abf(txoutsecrets.asset_bf);
        // Set blind value proof
        let input_scalar_offset = liquidex::scalar_offset(txoutsecrets);
        let blind_value_proof = liquidex::blind_value_proof(txoutsecrets)?;
        input.blind_value_proof = Some(Box::new(blind_value_proof));

        // Set sighash
        input.sighash_type = Some(PsbtSighashType::from_u32(
            EcdsaSighashType::SinglePlusAnyoneCanPay.as_u32(),
        ));

        // Add output
        wollet.add_output(&mut pset, recipient)?;

        // Blind
        let asset = recipient.asset;
        let value = recipient.satoshi;
        let receiver_blinding_pk = recipient
            .blinding_pubkey
            .ok_or(LiquidexError::MakerInvalidParams)?;
        let script_pubkey = &recipient.script_pubkey;
        let mut rng = rand::thread_rng();
        let abf = AssetBlindingFactor::new(&mut rng);
        let vbf = ValueBlindingFactor::new(&mut rng);
        let (nonce, shared_secret) = Nonce::new_confidential(&mut rng, &EC, &receiver_blinding_pk);
        let ecdh_pubkey =
            elements::bitcoin::PublicKey::new(nonce.commitment().expect("confidential"));
        let asset_tag = secp256k1_zkp::Tag::from(asset.into_inner().to_byte_array());
        let asset_generator =
            secp256k1_zkp::Generator::new_blinded(&EC, asset_tag, abf.into_inner());
        let value_commitment =
            secp256k1_zkp::PedersenCommitment::new(&EC, value, vbf.into_inner(), asset_generator);
        let min_value = if script_pubkey.is_provably_unspendable() {
            0
        } else {
            1
        };

        fn make_rangeproof_message(asset: AssetId, bf: secp256k1_zkp::Tweak) -> [u8; 64] {
            let mut message = [0u8; 64];

            message[..32].copy_from_slice(&asset.into_inner().to_byte_array());
            message[32..].copy_from_slice(bf.as_ref());

            message
        }

        let message = make_rangeproof_message(asset, abf.into_inner());

        let rangeproof = secp256k1_zkp::RangeProof::new(
            &EC,
            min_value,
            value_commitment,
            value,
            vbf.into_inner(),
            &message,
            script_pubkey.as_bytes(),
            shared_secret,
            0,
            52,
            asset_generator,
        )?;

        let output = &mut pset.outputs_mut()[0];
        output.asset_comm = Some(asset_generator);
        output.amount_comm = Some(value_commitment);
        output.ecdh_pubkey = Some(ecdh_pubkey);
        output.value_rangeproof = Some(Box::new(rangeproof));
        // We need to set an asset surjection proof, otherwise rust-elements does not serialize the PSET
        // https://github.com/ElementsProject/rust-elements/blob/master/src/pset/map/output.rs#L581
        let bytes = [
            1, 0, 1, 69, 162, 31, 81, 9, 102, 83, 180, 22, 237, 171, 76, 161, 122, 220, 124, 208,
            90, 74, 148, 162, 247, 161, 89, 3, 139, 112, 101, 185, 126, 78, 3, 188, 6, 32, 154,
            164, 175, 175, 158, 239, 225, 188, 83, 222, 42, 159, 10, 155, 216, 114, 78, 89, 163,
            124, 134, 74, 83, 104, 116, 254, 137, 218, 19,
        ];
        let fake_surjectionproof =
            secp256k1_zkp::SurjectionProof::from_slice(&bytes).expect("hardcoded");
        output.asset_surjection_proof = Some(Box::new(fake_surjectionproof));
        output.set_abf(abf);
        let txoutsecrets = elements::TxOutSecrets {
            asset,
            asset_bf: abf,
            value,
            value_bf: vbf,
        };
        let output_scalar_offset = liquidex::scalar_offset(&txoutsecrets);
        let blind_value_proof = liquidex::blind_value_proof(&txoutsecrets)?;
        output.blind_value_proof = Some(Box::new(blind_value_proof));
        // Add blind asset proof
        // Note: this is technically redundant since one could use the asset and abf,
        // but we add it to make things easier for verifiers,
        // so they don't have to handle the liquidex special case.
        let blind_asset_proof =
            secp256k1_zkp::SurjectionProof::blind_asset_proof(&mut rng, &EC, asset, abf)?;
        output.blind_asset_proof = Some(Box::new(blind_asset_proof));

        // Add scalar
        // Compute the scalar offset to be added to the last vbf by the Taker to balance the transaction:
        // abf_i * value_i + vbf_i - (abf_o * value_o + vbf_o)
        let mut tweak = ValueBlindingFactor::from_slice(input_scalar_offset.as_ref())?;
        tweak += -ValueBlindingFactor::from_slice(output_scalar_offset.as_ref())?;
        pset.global.scalars = vec![tweak.into_inner()];

        // Add details to the pset from our descriptor, like bip32derivation and keyorigin
        wollet.add_details(&mut pset)?;

        // TODO: blinding nonces
        Ok(BuiltTx {
            pset,
            blind_secrets: BTreeMap::new(),
        })
    }

    /// Finish building a transaction that takes LiquiDEX proposals
    fn finish_liquidex_take(self, wollet: &Wollet) -> Result<BuiltTx, Error> {
        let [proposal] = self.liquidex_proposals.as_slice() else {
            return Err(Error::LiquidexError(LiquidexError::TakerInvalidParams));
        };

        // Create PSET
        let mut pset = proposal.to_pset()?;
        let mut inp_txout_sec = HashMap::new();
        let mut inp_weight = 0;
        let mut input_domain = vec![];
        let mut last_unused_internal = wollet.change(None)?.index();
        let mut last_unused_external = wollet.address(None)?.index();
        let mut rng = thread_rng();

        let utxos = wollet.utxos_map()?;

        let [input] = pset.inputs() else {
            return Err(Error::LiquidexError(LiquidexError::TakerInvalidParams));
        };
        let maker_input_asset = input.asset.ok_or(LiquidexError::TakerInvalidParams)?;
        let maker_input_satoshi = input.amount.ok_or(LiquidexError::TakerInvalidParams)?;
        let maker_input_abf = input.get_abf().ok_or(LiquidexError::TakerInvalidParams)??;
        let [output] = pset.outputs() else {
            return Err(Error::LiquidexError(LiquidexError::TakerInvalidParams));
        };
        let maker_output_asset = output.asset.ok_or(LiquidexError::TakerInvalidParams)?;
        let maker_output_satoshi = output.amount.ok_or(LiquidexError::TakerInvalidParams)?;
        let maker_output_abf = output
            .get_abf()
            .ok_or(LiquidexError::TakerInvalidParams)??;

        // Maker input
        let surj_input = elements::SurjectionInput::Known {
            asset: maker_input_asset,
            asset_bf: maker_input_abf,
        };
        input_domain.push(surj_input.surjection_target(&EC).expect("known"));
        // In general the maker input is the only input with its asset, thus so need to pass its
        // asset and abf to "blind_last" so that it can create the surjection proof for the outputs
        // with its asset.
        // However the only way to pass these data to "blind_last" is through a TxOutSecrets in the
        // inp_txout_sec map, but we don't have the maker input value blinding factor (vbf).
        // Therefore we choose a vbf that has a *zero* scalar offset, so that is does not affect the
        // last vbf computation and rangeproof creation (its contribution to the last vbf is
        // already in the scalars field). Nevertheless when creating the surjection proofs for
        // outputs which asset is the same as the maker input, it can access the asset and abf from
        // inp_txout_sec.
        // vbf = - abf * v;
        let value_bf =
            ValueBlindingFactor::last(&EC, maker_input_satoshi, maker_input_abf, &[], &[]);
        let maker_input_txout_sec = elements::TxOutSecrets {
            asset: maker_input_asset,
            asset_bf: maker_input_abf,
            value: maker_input_satoshi,
            value_bf,
        };
        let idx = 0;
        inp_txout_sec.insert(idx, maker_input_txout_sec);

        // Add taker output (from proposal)
        let addressee = wollet.addressee_external(
            maker_input_satoshi,
            maker_input_asset,
            &mut last_unused_external,
        )?;
        wollet.add_output(&mut pset, &addressee)?;

        // Add inputs and change for maker output (if not L-BTC)
        // FIXME: If the wallet is taking a proposal made by the wallet itself, do not add the "maker" input again.
        if maker_output_asset != wollet.policy_asset() {
            let satoshi_out = maker_output_satoshi;
            let mut satoshi_in = 0;
            for utxo in utxos
                .values()
                .filter(|u| u.unblinded.asset == maker_output_asset)
            {
                wollet.add_input(
                    &mut pset,
                    &mut inp_txout_sec,
                    &mut inp_weight,
                    utxo,
                    self.add_input_rangeproofs,
                )?;
                let surj_input = elements::SurjectionInput::from_txout_secrets(utxo.unblinded);
                input_domain.push(surj_input.surjection_target(&EC).expect("from secrets"));
                satoshi_in += utxo.unblinded.value;
                if satoshi_in >= satoshi_out {
                    if satoshi_in > satoshi_out {
                        let satoshi_change = satoshi_in - satoshi_out;
                        let addressee = wollet.addressee_change(
                            satoshi_change,
                            maker_output_asset,
                            &mut last_unused_internal,
                        )?;
                        wollet.add_output(&mut pset, &addressee)?;
                    }
                    break;
                }
            }
            if satoshi_in < satoshi_out {
                return Err(Error::InsufficientFunds {
                    missing_sats: satoshi_out - satoshi_in,
                    asset_id: maker_output_asset,
                    is_token: false,
                });
            }
        }

        // Add inputs, change and fees for L-BTC
        let mut satoshi_out = 0;
        let mut satoshi_in = 0;
        if maker_output_asset == wollet.policy_asset() {
            satoshi_out += maker_output_satoshi;
        }
        if maker_input_asset == wollet.policy_asset() {
            satoshi_in += maker_input_satoshi;
            // We added the taker output above
            satoshi_out += maker_input_satoshi;
        }

        // FIXME: For implementation simplicity now we always add all L-BTC inputs
        for utxo in utxos
            .values()
            .filter(|u| u.unblinded.asset == wollet.policy_asset())
        {
            wollet.add_input(
                &mut pset,
                &mut inp_txout_sec,
                &mut inp_weight,
                utxo,
                self.add_input_rangeproofs,
            )?;
            let surj_input = elements::SurjectionInput::from_txout_secrets(utxo.unblinded);
            input_domain.push(surj_input.surjection_target(&EC).expect("from secrets"));
            satoshi_in += utxo.unblinded.value;
        }

        // Add a temporary fee, and always add a change or drain output,
        // then we'll tweak those values to match the given fee rate.
        let temp_fee = 1;
        if satoshi_in <= (satoshi_out + temp_fee) {
            return Err(Error::InsufficientFunds {
                missing_sats: (satoshi_out + temp_fee + 1) - satoshi_in, // +1 to ensure we have more than just equal
                asset_id: wollet.policy_asset(),
                is_token: false,
            });
        }
        let satoshi_change = satoshi_in - satoshi_out - temp_fee;
        let addressee = wollet.addressee_change(
            satoshi_change,
            wollet.policy_asset(),
            &mut last_unused_internal,
        )?;
        wollet.add_output(&mut pset, &addressee)?;
        let fee_output =
            Output::new_explicit(Script::default(), temp_fee, wollet.policy_asset(), None);
        pset.add_output(fee_output);

        for (vout, output) in pset.outputs_mut().iter_mut().enumerate() {
            // For the maker output, create the surjection proof
            if vout == 0 {
                let asset_tag =
                    secp256k1_zkp::Tag::from(maker_output_asset.into_inner().to_byte_array());

                let surjectionproof = secp256k1_zkp::SurjectionProof::new(
                    &EC,
                    &mut rng,
                    asset_tag,
                    maker_output_abf.into_inner(),
                    &input_domain,
                )?;

                output.asset_surjection_proof = Some(Box::new(surjectionproof));
                output.blinder_index = None;
            }
            // Set all blinder index to 1 except for the maker output (1st) and the fee
            if (vout > 0) && !output.script_pubkey.is_empty() {
                output.blinder_index = Some(1);
            }
        }

        let weight = {
            let mut temp_pset = pset.clone();
            temp_pset.blind_last(&mut rng, &EC, &inp_txout_sec)?;
            let tx_weight = {
                let tx = temp_pset.extract_tx()?;
                if self.ct_discount {
                    tx.discount_weight()
                } else {
                    tx.weight()
                }
            };
            inp_weight + tx_weight
        };

        let fee = calculate_fee(weight, self.fee_rate);
        if satoshi_in <= (satoshi_out + fee) {
            return Err(Error::InsufficientFunds {
                missing_sats: (satoshi_out + fee + 1) - satoshi_in, // +1 to ensure we have more than just equal
                asset_id: wollet.policy_asset(),
                is_token: false,
            });
        }
        let satoshi_change = satoshi_in - satoshi_out - fee;
        // Replace change and fee outputs
        let n_outputs = pset.n_outputs();
        let outputs = pset.outputs_mut();
        let change_output = &mut outputs[n_outputs - 2]; // index check: we always have the lbtc change and the fee output at least
        change_output.amount = Some(satoshi_change);
        let fee_output = &mut outputs[n_outputs - 1];
        fee_output.amount = Some(fee);

        // Blind the transaction
        pset.blind_last(&mut rng, &EC, &inp_txout_sec)?;

        // Add details to the pset from our descriptor, like bip32derivation and keyorigin
        wollet.add_details(&mut pset)?;

        // TODO: blinding nonces
        Ok(BuiltTx {
            pset,
            blind_secrets: BTreeMap::new(),
        })
    }

    /// Finish building the transaction for AMP0
    #[cfg(feature = "amp0")]
    pub fn finish_for_amp0(self, wollet: &Wollet) -> Result<crate::amp0::Amp0Pset, Error> {
        let built_tx = self.finish_inner(wollet)?;
        built_tx.to_amp0()
    }

    /// Finish building the transaction
    pub fn finish(self, wollet: &Wollet) -> Result<PartiallySignedTransaction, Error> {
        let BuiltTx { pset, .. } = self.finish_inner(wollet)?;
        Ok(pset)
    }

    /// Build the transaction
    ///
    /// **Experimental**: this API might change without notice.
    ///
    /// Alternative to `finish()` that returns more than a PSET.
    pub fn build(self, wollet: &Wollet) -> Result<BuiltTx, Error> {
        self.finish_inner(wollet)
    }

    fn finish_inner(self, wollet: &Wollet) -> Result<BuiltTx, Error> {
        #[cfg(feature = "sequentia")]
        if self.record_authorization {
            crate::sequentia_stake_records::check_statement_genesis(self.network().genesis_hash())?;
        }
        if self.is_liquidex_make {
            return self.finish_liquidex_make(wollet);
        } else if !self.liquidex_proposals.is_empty() {
            return self.finish_liquidex_take(wollet);
        }
        // Init PSET
        let mut pset = PartiallySignedTransaction::new_v2();

        set_genesis_hash(&mut pset, &self.network());
        let mut inp_txout_sec = HashMap::new();
        let mut last_unused_internal = wollet.last_unused_internal();
        #[cfg(feature = "sequentia")]
        let first_unused_internal = last_unused_internal;
        let mut last_unused_external = wollet.last_unused_external();

        let mut inp_weight = 0;

        let mut utxos = wollet.utxos_map()?;
        // An explicitly-added external utxo may also be one of the wallet's own utxos — e.g. a CPFP
        // child pinning the parent's unconfirmed change (Wollet::cpfp_of). Drop those outpoints from
        // the auto-selection candidates so they aren't spent a second time (bad-txns-inputs-duplicate).
        for ext in &self.external_utxos {
            utxos.remove(&ext.outpoint);
        }
        // And any outpoints the caller asked to avoid — the RBF bump/replace builders list the
        // replaced tx's own outputs here, so the replacement can't spend one and become a descendant
        // of the tx it replaces (BIP125 Rule 2 → bad-txns-spends-conflicting-tx).
        #[cfg(feature = "sequentia")]
        for op in &self.avoid_utxos {
            utxos.remove(op);
        }

        let policy_asset = *self.network().policy_asset();
        let (addressees_lbtc, addressees_asset): (Vec<_>, Vec<_>) = self
            .recipients
            .into_iter()
            .partition(|a| a.asset == policy_asset);

        // Get selected utxos (manual coin selection)
        let mut selected_utxos = vec![];
        if let Some(ref coins) = self.selected_utxos {
            for coin in coins {
                let utxo = utxos.get(coin).ok_or(Error::MissingWalletUtxo(*coin))?;
                selected_utxos.push(utxo);
            }
        }

        // Assets that belongs to this transaction
        // all the ones with a recipient
        let mut assets: HashSet<_> = addressees_asset.iter().map(|a| a.asset).collect();
        // and all the ones of utxos that are being added
        for utxo in &self.external_utxos {
            assets.insert(utxo.unblinded.asset);
        }
        for utxo in &selected_utxos {
            assets.insert(utxo.unblinded.asset);
        }
        // Policy asset is handled separately below
        assets.remove(&policy_asset);

        // Sequentia: when the fee is paid in a non-policy asset, make sure that asset is
        // coin-selected even if it isn't otherwise being sent. Its change + the fee output
        // are deferred to the fee-finalization step (the fee isn't known until weighed).
        #[cfg(feature = "sequentia")]
        let fee_in_asset = self.fee_asset.filter(|(fa, _)| *fa != policy_asset);
        #[cfg(not(feature = "sequentia"))]
        let fee_in_asset: Option<(AssetId, u64)> = None;
        if let Some((fa, rate)) = fee_in_asset {
            // A zero rate means the node won't accept this asset for fees; guard before
            // it reaches the division below (which would otherwise divide by zero).
            if rate == 0 {
                return Err(Error::Generic(format!(
                    "fee asset {fa} has a zero exchange rate (not accepted for fees)"
                )));
            }
            assets.insert(fa);
        }
        // The policy asset has an exchange rate too: given with `fee_asset(policy, rate)`, it
        // prices the fee and the dust figure of the policy path exactly as another asset's rate
        // does for its own. Without one, 1:1 is assumed.
        #[cfg(feature = "sequentia")]
        let policy_rate = match self.fee_asset {
            Some((fa, 0)) if fa == policy_asset => {
                return Err(Error::Generic(format!(
                    "fee asset {fa} has a zero exchange rate (not accepted for fees)"
                )));
            }
            Some((fa, rate)) if fa == policy_asset => Some(rate),
            _ => None,
        };
        #[cfg(not(feature = "sequentia"))]
        let policy_rate: Option<u64> = None;
        let mut fee_asset_in: u64 = 0;
        let mut fee_asset_out: u64 = 0;
        // Coins of the asset that pays the fee, not yet in the transaction, in spending order:
        // the fee step below takes the next one while the fee is not covered.
        let mut fee_spare: Vec<&WalletTxOut> = vec![];

        for asset in assets {
            let mut satoshi_out = 0;
            let mut satoshi_in = 0;
            for addressee in addressees_asset.iter().filter(|a| a.asset == asset) {
                wollet.add_output(&mut pset, addressee)?;
                satoshi_out += addressee.satoshi;
            }

            // Add all external asset utxos
            for utxo in &self.external_utxos {
                if utxo.unblinded.asset != asset {
                    continue;
                }
                add_external_input(
                    &mut pset,
                    &mut inp_txout_sec,
                    &mut inp_weight,
                    utxo,
                    self.add_input_rangeproofs,
                )?;
                satoshi_in += utxo.unblinded.value;
            }

            if self.selected_utxos.is_some() {
                // Add only selected asset utxos
                for utxo in &selected_utxos {
                    if utxo.unblinded.asset != asset {
                        continue;
                    }
                    wollet.add_input(
                        &mut pset,
                        &mut inp_txout_sec,
                        &mut inp_weight,
                        utxo,
                        self.add_input_rangeproofs,
                    )?;
                    satoshi_in += utxo.unblinded.value;
                }
            } else {
                // Add coins until the amount is covered. The fee asset also needs the fee,
                // which is not known until the transaction is weighed: take one atom more
                // here, and let the fee step take further coins while the fee is not covered.
                let pays_fee = fee_in_asset.is_some_and(|(fa, _)| fa == asset);
                let target = if pays_fee {
                    satoshi_out + 1
                } else {
                    satoshi_out
                };
                let coins = coins_in_spending_order(&utxos, asset);
                let mut taken = 0;
                while taken < coins.len() && satoshi_in < target {
                    wollet.add_input(
                        &mut pset,
                        &mut inp_txout_sec,
                        &mut inp_weight,
                        coins[taken],
                        self.add_input_rangeproofs,
                    )?;
                    satoshi_in += coins[taken].unblinded.value;
                    taken += 1;
                }
                if pays_fee {
                    fee_spare = coins[taken..].to_vec();
                }
            }

            // Sequentia: defer the fee asset's change + insufficiency check to the fee
            // step below (we don't yet know the fee); just record what we hold and spend.
            if fee_in_asset.map_or(false, |(fa, _)| fa == asset) {
                fee_asset_in = satoshi_in;
                fee_asset_out = satoshi_out;
                continue;
            }

            // Add change
            if satoshi_in > satoshi_out {
                let satoshi_change = satoshi_in - satoshi_out;
                let addressee =
                    wollet.addressee_change(satoshi_change, asset, &mut last_unused_internal)?;
                wollet.add_output(&mut pset, &addressee)?;
            }

            // Insufficient funds
            if satoshi_in < satoshi_out {
                return Err(Error::InsufficientFunds {
                    missing_sats: satoshi_out - satoshi_in,
                    asset_id: asset,
                    is_token: false,
                });
            }
        }

        // L-BTC inputs and outputs
        // Fee and L-BTC change after (re)issuance
        let mut satoshi_out = 0;
        let mut satoshi_in = 0;
        for addressee in addressees_lbtc {
            wollet.add_output(&mut pset, &addressee)?;
            satoshi_out += addressee.satoshi;
        }

        // Add all external L-BTC utxos
        for utxo in &self.external_utxos {
            if utxo.unblinded.asset != policy_asset {
                continue;
            }
            add_external_input(
                &mut pset,
                &mut inp_txout_sec,
                &mut inp_weight,
                utxo,
                self.add_input_rangeproofs,
            )?;
            satoshi_in += utxo.unblinded.value;
        }

        if self.selected_utxos.is_some() {
            for utxo in &selected_utxos {
                if utxo.unblinded.asset != policy_asset {
                    continue;
                }
                wollet.add_input(
                    &mut pset,
                    &mut inp_txout_sec,
                    &mut inp_weight,
                    utxo,
                    self.add_input_rangeproofs,
                )?;
                satoshi_in += utxo.unblinded.value;
            }
        } else {
            // A drain spends every coin of the policy asset. Otherwise take coins only until
            // the amount is covered: with the fee in the policy asset, two atoms more, room for
            // the temporary fee and a change output, and the fee step below takes further
            // coins while the weighed fee is not covered. Spending every coin in every send
            // linked them all, made the transaction larger and its fee higher, left the whole
            // balance in one unconfirmed change, and, when one coin was confidential, made
            // that change confidential too. A transaction with no input yet (an issuance, a
            // send of nothing but the fee) needs one; an issuance is carried by whichever
            // input comes first, so with the fee in another asset no policy coin joins it.
            let target = if fee_in_asset.is_some() {
                satoshi_out
            } else {
                satoshi_out + 2
            };
            let needs_input = pset.n_inputs() == 0;
            let coins = coins_in_spending_order(&utxos, policy_asset);
            let mut taken = 0;
            while taken < coins.len()
                && (self.drain_lbtc || satoshi_in < target || (needs_input && taken == 0))
            {
                wollet.add_input(
                    &mut pset,
                    &mut inp_txout_sec,
                    &mut inp_weight,
                    coins[taken],
                    self.add_input_rangeproofs,
                )?;
                satoshi_in += coins[taken].unblinded.value;
                taken += 1;
            }
            if fee_in_asset.is_none() {
                fee_spare = coins[taken..].to_vec();
            }
        }

        // Set (re)issuance data
        match self.issuance_request {
            IssuanceRequest::None => {}
            IssuanceRequest::Issuance(
                satoshi_asset,
                address_asset,
                satoshi_token,
                address_token,
                contract,
            ) => {
                // At least a L-BTC input for the fee was added.
                let idx = 0;
                let (asset, token) =
                    wollet.set_issuance(&mut pset, idx, satoshi_asset, satoshi_token, contract)?;

                if satoshi_asset > 0 {
                    let addressee = match address_asset {
                        Some(address) => Recipient::from_address(satoshi_asset, &address, asset),
                        None => wollet.addressee_external(
                            satoshi_asset,
                            asset,
                            &mut last_unused_external,
                        )?,
                    };
                    wollet.add_output(&mut pset, &addressee)?;
                }

                if satoshi_token > 0 {
                    let addressee = match address_token {
                        Some(address) => Recipient::from_address(satoshi_token, &address, token),
                        None => wollet.addressee_external(
                            satoshi_token,
                            token,
                            &mut last_unused_external,
                        )?,
                    };
                    wollet.add_output(&mut pset, &addressee)?;
                }
            }
            IssuanceRequest::Reissuance(asset, satoshi_asset, address_asset, issuance_tx) => {
                let issuance = if let Some(issuance_tx) = issuance_tx {
                    extract_issuances(&issuance_tx)
                        .iter()
                        .find(|i| i.asset == asset)
                        .ok_or_else(|| Error::MissingIssuance)?
                        .clone()
                } else {
                    wollet.issuance(&asset)?
                };
                let token = issuance.token;
                // Find or add input for the token
                let (idx, token_asset_bf) =
                    match inp_txout_sec.iter().find(|(_, u)| u.asset == token) {
                        Some((idx, u)) => (*idx, u.asset_bf),
                        None => {
                            // Add an input sending the token,
                            let utxos_token: Vec<_> = utxos
                                .values()
                                .filter(|u| u.unblinded.asset == token)
                                .collect();
                            let utxo_token =
                                utxos_token
                                    .first()
                                    .ok_or_else(|| Error::InsufficientFunds {
                                        missing_sats: 1, // We need at least one token
                                        asset_id: token,
                                        is_token: true,
                                    })?;
                            let idx = wollet.add_input(
                                &mut pset,
                                &mut inp_txout_sec,
                                &mut inp_weight,
                                utxo_token,
                                self.add_input_rangeproofs,
                            )?;

                            // and an outpout receiving the token
                            let satoshi_token = utxo_token.unblinded.value;
                            let addressee = wollet.addressee_change(
                                satoshi_token,
                                token,
                                &mut last_unused_internal,
                            )?;
                            wollet.add_output(&mut pset, &addressee)?;

                            (idx, utxo_token.unblinded.asset_bf)
                        }
                    };

                // Set reissuance data
                wollet.set_reissuance(
                    &mut pset,
                    idx,
                    satoshi_asset,
                    &token_asset_bf,
                    &issuance.entropy,
                )?;

                let addressee = match address_asset {
                    Some(address) => Recipient::from_address(satoshi_asset, &address, asset),
                    None => wollet.addressee_external(
                        satoshi_asset,
                        asset,
                        &mut last_unused_external,
                    )?,
                };
                wollet.add_output(&mut pset, &addressee)?;
            }
        }

        // Add a temporary fee, and always add a change or drain output,
        // then we'll tweak those values to match the given fee rate.
        let temp_fee = 1;
        let policy_asset_id = wollet.policy_asset();
        // The policy asset only absorbs the fee when the fee is paid in it. With a
        // non-policy fee asset, the policy side just returns its full residual and the
        // fee comes out of the fee asset's deferred change (handled after weighing).
        // With the fee in the policy asset, a send of more than the wallet holds is still weighed,
        // so the shortfall it reports includes the fee: a send of the amount less that shortfall
        // is then the largest one the wallet can make.
        let policy_fee = if fee_in_asset.is_some() { 0 } else { temp_fee };
        if fee_in_asset.is_some() && satoshi_in < satoshi_out {
            return Err(Error::InsufficientFunds {
                missing_sats: satoshi_out - satoshi_in,
                asset_id: policy_asset_id,
                is_token: false,
            });
        }
        let policy_change = satoshi_in
            .saturating_sub(satoshi_out + policy_fee)
            .max(if fee_in_asset.is_some() { 0 } else { 1 });
        // Add the policy change/drain output (skip a pointless zero-value one when the
        // fee is in another asset and there is no policy residual).
        let mut policy_change_idx: Option<usize> = None;
        if policy_change > 0 || fee_in_asset.is_none() {
            let addressee = if let Some(address) = self.drain_to.clone() {
                Recipient::from_address(policy_change, &address, policy_asset_id)
            } else {
                wollet.addressee_change(
                    policy_change,
                    policy_asset_id,
                    &mut last_unused_internal,
                )?
            };
            wollet.add_output(&mut pset, &addressee)?;
            policy_change_idx = Some(pset.n_outputs() - 1);
        }
        // Fee-asset change (deferred from the per-asset loop), then the fee output. The
        // fee output's asset is what the consensus reads as the tx's fee asset.
        let mut fee_change_idx: Option<usize> = None;
        let fee_output_asset = if let Some((fa, _)) = fee_in_asset {
            // The fee asset's change is always weighed, as the policy asset's is when it
            // pays the fee, even when the amount is more than the wallet holds: the shortfall
            // reported then includes the fee, so the balance less that shortfall is the largest
            // send the wallet can make, whatever asset pays the fee. Its amount is set once the
            // fee is known, and the output dropped when nothing is left.
            let x_change_temp = fee_asset_in.saturating_sub(fee_asset_out).max(1);
            let addressee =
                wollet.addressee_change(x_change_temp, fa, &mut last_unused_internal)?;
            wollet.add_output(&mut pset, &addressee)?;
            fee_change_idx = Some(pset.n_outputs() - 1);
            fa
        } else {
            policy_asset_id
        };
        let fee_output = Output::new_explicit(Script::default(), temp_fee, fee_output_asset, None);
        pset.add_output(fee_output);
        let fee_output_idx = pset.n_outputs() - 1;

        // Change outputs to this wallet's own internal addresses, with the blinding key each was
        // given, which ChangeRule::settle takes away and gives back.
        #[cfg(feature = "sequentia")]
        let (change_spks, change_keys) = {
            let mut spks = HashSet::new();
            for i in first_unused_internal..last_unused_internal {
                if let Ok(a) = wollet.change(Some(i)) {
                    spks.insert(a.address().script_pubkey());
                }
            }
            let keys: Vec<_> = pset.outputs().iter().map(|o| o.blinding_key).collect();
            (spks, keys)
        };
        let _ = fee_output_idx;
        let fee_in_policy = fee_in_asset.is_none();
        let drain_idx = if fee_in_policy && self.drain_to.is_some() {
            policy_change_idx
        } else {
            None
        };
        let rule = ChangeRule {
            #[cfg(feature = "sequentia")]
            change_spks: &change_spks,
            #[cfg(feature = "sequentia")]
            change_keys: &change_keys,
            #[cfg(not(feature = "sequentia"))]
            _lifetime: std::marker::PhantomData,
            pay_asset: fee_output_asset,
            pay_rate: fee_in_asset.map(|(_, r)| r).or(policy_rate),
            pay_out: if fee_in_policy {
                satoshi_out
            } else {
                fee_asset_out
            },
            change_idx: if fee_in_policy {
                drain_idx.xor(policy_change_idx)
            } else {
                fee_change_idx
            },
            drain_idx,
            // The policy side returns its full residual when the fee is in another asset.
            fixed: match (fee_in_policy, policy_change_idx) {
                (false, Some(i)) => vec![(i, satoshi_in - satoshi_out)],
                _ => vec![],
            },
            fee_rate: self.fee_rate,
            ct_discount: self.ct_discount,
        };
        let mut pay_in = if fee_in_policy {
            satoshi_in
        } else {
            fee_asset_in
        };

        // Settle the change; while the inputs fall short, take the next coin of the asset that
        // pays the fee.
        let mut settled = loop {
            match rule.settle(&pset, &inp_txout_sec, inp_weight, pay_in)? {
                Settled::Short(missing) if fee_spare.is_empty() => {
                    return Err(Error::InsufficientFunds {
                        missing_sats: missing,
                        asset_id: rule.pay_asset,
                        is_token: false,
                    });
                }
                Settled::Short(_) => {
                    let coin = fee_spare.remove(0);
                    wollet.add_input(
                        &mut pset,
                        &mut inp_txout_sec,
                        &mut inp_weight,
                        coin,
                        self.add_input_rangeproofs,
                    )?;
                    pay_in += coin.unblinded.value;
                }
                Settled::Built { pset: p, .. } => break p,
            }
        };

        // A send of the balance less the shortfall reported (a Max) spends every coin of the
        // paying asset: with all of them it leaves exactly nothing, and a coin it left behind
        // would be worth less than adding it costs. Only that send qualifies, and only a send of
        // the paying asset can be it: with nothing of that asset sent, coins that happen to add
        // up to the fee are not a Max. Any other send keeps the coins it chose: a remainder it
        // would give to the fee or return as change never pays for a coin the payment does not
        // need, nor reveals one. Coins worth more than a whole transaction's fee are never
        // considered.
        if !fee_spare.is_empty() && rule.pay_out > 0 {
            let spare: u64 = fee_spare.iter().map(|u| u.unblinded.value).sum();
            let cap_weight = 4 * (1000 * fee_spare.len() + 2000);
            if spare <= rule.fee_in_paying_asset(cap_weight)? {
                let mut all = pset.clone();
                let mut all_sec = inp_txout_sec.clone();
                let mut all_weight = inp_weight;
                for coin in &fee_spare {
                    wollet.add_input(
                        &mut all,
                        &mut all_sec,
                        &mut all_weight,
                        coin,
                        self.add_input_rangeproofs,
                    )?;
                }
                if let Settled::Built {
                    pset: p,
                    remainder: 0,
                } = rule.settle(&all, &all_sec, all_weight, pay_in + spare)?
                {
                    settled = p;
                    inp_txout_sec = all_sec;
                }
            }
        }
        pset = settled;

        // Guard against a value-less transaction — e.g. a CPFP child whose change is entirely
        // consumed by the fee. Refuse rather than silently burning the rescued amount to fee.
        if !pset
            .outputs()
            .iter()
            .any(|o| !o.script_pubkey.is_empty() && !lwk_common::is_blinding_carrier_output(o))
        {
            return Err(Error::Generic(
                "change too small to rescue at this fee rate — it would all go to fee; use Bump fee (RBF) instead".into(),
            ));
        }

        // TODO inputs/outputs(except fee) randomization, not trivial because of blinder_index on inputs

        // Blind the transaction
        let mut rng = thread_rng();

        // TODO: use the next line once we can use elements26 only
        // let blind_secrets = pset.blind_last(&mut rng, &EC, &inp_txout_sec)?;
        use elements26::confidential::{
            AssetBlindingFactor as Abf26, ValueBlindingFactor as Vbf26,
        };
        use elements26::pset::PartiallySignedTransaction as Pset26;
        use std::str::FromStr;
        let mut pset26 = Pset26::from_str(&pset.to_string()).expect("from elements25");
        let inp_txout_sec: HashMap<usize, elements26::TxOutSecrets> = inp_txout_sec
            .iter()
            .map(|(i, s)| {
                let asset = elements26::AssetId::from_slice(s.asset.into_inner().as_ref())
                    .expect("from elements25");
                let abf =
                    Abf26::from_slice(s.asset_bf.into_inner().as_ref()).expect("from elements25");
                let vbf =
                    Vbf26::from_slice(s.value_bf.into_inner().as_ref()).expect("from elements25");
                let value = s.value;
                let s = elements26::TxOutSecrets::new(asset, abf, value, vbf);
                (*i, s)
            })
            .collect();
        // Sequentia: skip blinding (and emit no blinding secrets) for a fully-explicit tx.
        #[cfg(feature = "sequentia")]
        let do_blind = pset26.outputs().iter().any(|o| o.blinding_key.is_some());
        #[cfg(not(feature = "sequentia"))]
        let do_blind = true;
        let blind_secrets = if do_blind {
            pset26
                .blind_last(&mut rng, &EC, &inp_txout_sec)
                .map_err(|e| Error::Generic(format!("elements26 blind error: {e}")))?
        } else {
            BTreeMap::new()
        };
        // erase all non witness utxo surjection and range proofs
        // this appears to be necessary for pre-segwit inputs
        for input in pset26.inputs_mut() {
            if let Some(ref mut tx) = &mut input.non_witness_utxo {
                for output in &mut tx.output {
                    output.witness = Default::default();
                }
            }
        }
        let pset25 = elements::pset::PartiallySignedTransaction::from_str(&pset26.to_string())
            .expect("from elements25");
        let mut built_tx = BuiltTx {
            pset: pset25,
            blind_secrets,
        };

        // Add details to the pset from our descriptor, like bip32derivation and keyorigin
        wollet.add_details(&mut built_tx.pset)?;

        // Sequentia: signal opt-in RBF (BIP125) so the tx can be fee-bumped or rescued
        // later (e.g. switching an unpriced fee asset back to the policy asset).
        #[cfg(feature = "sequentia")]
        if self.enable_rbf {
            for input in built_tx.pset.inputs_mut() {
                input.sequence = Some(elements::Sequence::ENABLE_RBF_NO_LOCKTIME);
            }
        }

        Ok(built_tx)
    }
}

/// Transaction with metadata
///
/// **Experimental**: this API might change without notice.
///
/// A PSET and other data that cannot be in the PSET
pub struct BuiltTx {
    pset: PartiallySignedTransaction,
    // type is what PartiallySignedTransaction.blind_last() returns
    blind_secrets: BTreeMap<
        elements26::CtLocation,
        (
            elements26::confidential::AssetBlindingFactor,
            elements26::confidential::ValueBlindingFactor,
            elements::secp256k1_zkp::SecretKey,
        ),
    >,
}

impl BuiltTx {
    /// Pset
    pub fn pset(&self) -> &PartiallySignedTransaction {
        &self.pset
    }

    /// Blinding nonces
    pub fn blinding_nonces(&self) -> Result<Vec<String>, Error> {
        let mut m = HashMap::new();
        for (ct_location, (_abf, _vbf, eph_sk)) in self.blind_secrets.iter() {
            // these are outputs not inputs...
            if let elements26::CtLocation {
                input_index,
                ty: elements26::CtLocationType::Input,
            } = ct_location
            {
                m.insert(input_index, eph_sk);
            }
        }

        let mut blinding_nonces = vec![];
        for idx in 0..self.pset.n_outputs() {
            let bn = if let Some(eph_sk) = m.get(&idx) {
                let blinding_pubkey = self.pset.outputs()[idx]
                    .blinding_key
                    .ok_or_else(|| Error::Generic("Missing blinding key".into()))?;
                let (_nonce, shared_secret) = elements::confidential::Nonce::with_ephemeral_sk(
                    &EC,
                    **eph_sk,
                    &blinding_pubkey.inner,
                );
                shared_secret.display_secret().to_string()
            } else {
                "".to_string()
            };
            blinding_nonces.push(bn);
        }
        Ok(blinding_nonces)
    }

    /// Convert to `Amp0Pset`
    #[cfg(feature = "amp0")]
    pub fn to_amp0(self) -> Result<crate::amp0::Amp0Pset, Error> {
        let blinding_nonces = self.blinding_nonces()?;
        let BuiltTx { pset, .. } = self;
        crate::amp0::Amp0Pset::new(pset, blinding_nonces)
    }

    fn unblinded(&self) -> Result<Vec<(OutPoint, TxOutSecrets)>, Error> {
        // consider getting txid from global.unsigned_tx if extract_tx errors
        let txid = self.pset.extract_tx()?.txid();
        let mut unblinded = vec![];
        for (ct_location, (abf, vbf, _eph_sk)) in self.blind_secrets.iter() {
            // these are outputs not inputs...
            if let elements26::CtLocation {
                input_index: vout,
                ty: elements26::CtLocationType::Input,
            } = ct_location
            {
                let abf = AssetBlindingFactor::from_slice(abf.into_inner().as_ref())
                    .expect("from elements26");
                let vbf = ValueBlindingFactor::from_slice(vbf.into_inner().as_ref())
                    .expect("from elements26");
                let outpoint = OutPoint::new(txid, *vout as u32);
                let output = self
                    .pset
                    .outputs()
                    .get(*vout)
                    .ok_or_else(|| Error::Generic("Missing output".into()))?;
                let asset = output
                    .asset
                    .ok_or_else(|| Error::Generic("Missing asset".into()))?;
                let value = output
                    .amount
                    .ok_or_else(|| Error::Generic("Missing amount".into()))?;
                let txoutsecrets = TxOutSecrets::new(asset, abf, value, vbf);
                unblinded.push((outpoint, txoutsecrets));
            }
        }
        Ok(unblinded)
    }

    /// Update to persist the blinder
    pub fn update(&self, wollet: &Wollet) -> Result<Update, Error> {
        let unblinds = self.unblinded()?;
        let update = Update {
            version: 4,
            wollet_status: wollet.status(),
            new_txs: DownloadTxResult {
                txs: vec![],
                unblinds,
            },
            txid_height_new: vec![],
            txid_height_delete: vec![],
            timestamps: vec![],
            scripts_with_blinding_pubkey: vec![],
            tip: crate::update::default_blockheader(),
            unspent: vec![],
            last_unused: crate::wollet::WolletState::last_unused(wollet),
        };
        Ok(update)
    }
}

/// A transaction builder.
#[derive(Debug)]
pub struct WolletTxBuilder<'a> {
    wollet: &'a Wollet,
    inner: TxBuilder,
}

impl<'a> WolletTxBuilder<'a> {
    /// Creates a transaction builder. Could be conveniently created with [`Wollet::tx_builder()`]
    pub fn new(wollet: &'a Wollet) -> Self {
        WolletTxBuilder {
            wollet,
            inner: TxBuilder::new(wollet.network()),
        }
    }

    /// Consume this builder and create a transaction
    pub fn finish(self) -> Result<PartiallySignedTransaction, Error> {
        self.inner.finish(self.wollet)
    }

    /// Consume this builder and create a transaction for AMP0
    #[cfg(feature = "amp0")]
    pub fn finish_for_amp0(self) -> Result<crate::amp0::Amp0Pset, Error> {
        self.inner.finish_for_amp0(self.wollet)
    }

    /// Build the transaction
    ///
    /// **Experimental**: this API might change without notice.
    ///
    /// Alternative to `finish()` that returns more than a PSET.
    pub fn build(self) -> Result<BuiltTx, Error> {
        self.inner.build(self.wollet)
    }

    /// Wrapper of [`TxBuilder::add_recipient()`]
    pub fn add_recipient(
        self,
        address: &Address,
        satoshi: u64,
        asset_id: AssetId,
    ) -> Result<Self, Error> {
        Ok(Self {
            wollet: self.wollet,
            inner: self.inner.add_recipient(address, satoshi, asset_id)?,
        })
    }

    /// Wrapper of [`TxBuilder::add_unvalidated_recipient()`]
    pub fn add_unvalidated_recipient(
        self,
        recipient: &UnvalidatedRecipient,
    ) -> Result<Self, Error> {
        Ok(Self {
            wollet: self.wollet,
            inner: self.inner.add_unvalidated_recipient(recipient)?,
        })
    }

    /// Wrapper of [`TxBuilder::add_validated_recipient()`]
    pub fn add_validated_recipient(self, recipient: Recipient) -> Self {
        Self {
            wollet: self.wollet,
            inner: self.inner.add_validated_recipient(recipient),
        }
    }

    /// Wrapper of [`TxBuilder::set_unvalidated_recipients()`]
    pub fn set_unvalidated_recipients(
        self,
        recipients: &[UnvalidatedRecipient],
    ) -> Result<Self, Error> {
        Ok(Self {
            wollet: self.wollet,
            inner: self.inner.set_unvalidated_recipients(recipients)?,
        })
    }

    /// Wrapper of [`TxBuilder::add_lbtc_recipient()`]
    pub fn add_lbtc_recipient(self, address: &Address, satoshi: u64) -> Result<Self, Error> {
        Ok(Self {
            wollet: self.wollet,
            inner: self.inner.add_lbtc_recipient(address, satoshi)?,
        })
    }

    /// Wrapper of [`TxBuilder::add_burn()`]
    pub fn add_burn(self, satoshi: u64, asset_id: AssetId) -> Result<Self, Error> {
        Ok(Self {
            wollet: self.wollet,
            inner: self.inner.add_burn(satoshi, asset_id)?,
        })
    }

    /// Wrapper of [`TxBuilder::add_data_output()`]
    pub fn add_data_output(self, data: &[u8], asset: AssetId) -> Result<Self, Error> {
        Ok(Self {
            wollet: self.wollet,
            inner: self.inner.add_data_output(data, asset)?,
        })
    }

    /// Wrapper of [`TxBuilder::add_explicit_recipient()`]
    pub fn add_explicit_recipient(
        self,
        address: &Address,
        satoshi: u64,
        asset_id: AssetId,
    ) -> Result<Self, Error> {
        Ok(Self {
            wollet: self.wollet,
            inner: self
                .inner
                .add_explicit_recipient(address, satoshi, asset_id)?,
        })
    }

    /// Wrapper of [`TxBuilder::fee_rate()`]
    pub fn fee_rate(self, fee_rate: Option<f32>) -> Self {
        Self {
            wollet: self.wollet,
            inner: self.inner.fee_rate(fee_rate),
        }
    }

    /// Wrapper of [`TxBuilder::enable_ct_discount()`]
    pub fn enable_ct_discount(self) -> Self {
        Self {
            wollet: self.wollet,
            inner: self.inner.enable_ct_discount(),
        }
    }

    /// Wrapper of [`TxBuilder::disable_ct_discount()`]
    pub fn disable_ct_discount(self) -> Self {
        Self {
            wollet: self.wollet,
            inner: self.inner.disable_ct_discount(),
        }
    }

    /// Wrapper of [`TxBuilder::add_input_rangeproofs()`]
    pub fn add_input_rangeproofs(self, add_rangeproofs: bool) -> Self {
        Self {
            wollet: self.wollet,
            inner: self.inner.add_input_rangeproofs(add_rangeproofs),
        }
    }

    /// Wrapper of [`TxBuilder::issue_asset()`]
    pub fn issue_asset(
        self,
        asset_sats: u64,
        asset_receiver: Option<Address>,
        token_sats: u64,
        token_receiver: Option<Address>,
        contract: Option<Contract>,
    ) -> Result<Self, Error> {
        Ok(Self {
            wollet: self.wollet,
            inner: self.inner.issue_asset(
                asset_sats,
                asset_receiver,
                token_sats,
                token_receiver,
                contract,
            )?,
        })
    }

    /// Wrapper of [`TxBuilder::reissue_asset()`]
    pub fn reissue_asset(
        self,
        asset_to_reissue: AssetId,
        satoshi_to_reissue: u64,
        asset_receiver: Option<Address>,
        issuance_tx: Option<Transaction>,
    ) -> Result<Self, Error> {
        Ok(Self {
            wollet: self.wollet,
            inner: self.inner.reissue_asset(
                asset_to_reissue,
                satoshi_to_reissue,
                asset_receiver,
                issuance_tx,
            )?,
        })
    }

    /// Wrapper of [`TxBuilder::drain_lbtc_wallet()`]
    pub fn drain_lbtc_wallet(self) -> Self {
        Self {
            wollet: self.wollet,
            inner: self.inner.drain_lbtc_wallet(),
        }
    }

    /// Wrapper of [`TxBuilder::drain_lbtc_to()`]
    pub fn drain_lbtc_to(self, address: Address) -> Self {
        Self {
            wollet: self.wollet,
            inner: self.inner.drain_lbtc_to(address),
        }
    }

    /// Wrapper of [`TxBuilder::add_external_utxos()`]
    pub fn add_external_utxos(self, utxos: Vec<ExternalUtxo>) -> Result<Self, Error> {
        Ok(Self {
            wollet: self.wollet,
            inner: self.inner.add_external_utxos(utxos)?,
        })
    }

    /// Wrapper of [`TxBuilder::set_wallet_utxos()`]
    pub fn set_wallet_utxos(self, utxos: Vec<OutPoint>) -> Self {
        Self {
            wollet: self.wollet,
            inner: self.inner.set_wallet_utxos(utxos),
        }
    }

    /// Wrapper of [`TxBuilder::liquidex_make()`]
    pub fn liquidex_make(
        self,
        utxo: OutPoint,
        address: &Address,
        satoshi: u64,
        asset_id: AssetId,
    ) -> Result<Self, Error> {
        Ok(Self {
            wollet: self.wollet,
            inner: self.inner.liquidex_make(utxo, address, satoshi, asset_id)?,
        })
    }

    /// Wrapper of [`TxBuilder::liquidex_take()`]
    pub fn liquidex_take(self, proposals: Vec<LiquidexProposal<Validated>>) -> Result<Self, Error> {
        Ok(Self {
            wollet: self.wollet,
            inner: self.inner.liquidex_take(proposals)?,
        })
    }
}

#[cfg(test)]
mod tests {
    use elements::encode::Decodable;

    use super::*;

    /// The default sizing follows the network: the discount only where the nodes accept it.
    #[test]
    fn sizing_follows_the_network() {
        use crate::Network;
        let discount =
            |n: Network| format!("{:?}", TxBuilder::new(n)).contains("ct_discount: true");
        assert!(discount(Network::Liquid));
        assert!(discount(Network::TestnetLiquid));
        assert!(!discount(Network::sequentia_testnet()));
        assert!(!discount(Network::default_regtest()));
        // The caller's switch overrides it either way.
        let b = TxBuilder::new(Network::sequentia_testnet()).enable_ct_discount();
        assert!(format!("{b:?}").contains("ct_discount: true"));
        let b = TxBuilder::new(Network::Liquid).disable_ct_discount();
        assert!(format!("{b:?}").contains("ct_discount: false"));
    }
    use crate::{
        clients::LastUnused, update::default_blockheader, DownloadTxResult, WolletBuilder,
    };

    /// The weight of a transaction with an issuance counts every byte the
    /// transaction serializes to, the issuance's denomination included: the
    /// fee the builder sizes from it is the fee the node asks for.
    #[test]
    fn issuance_weight_counts_every_serialized_byte() {
        use elements::encode::serialize;
        use elements::{AssetIssuance, LockTime, Sequence, TxIn, TxInWitness};
        let issuing = |amount: u64, keys: u64| TxIn {
            previous_output: OutPoint::default(),
            is_pegin: false,
            script_sig: Script::new(),
            sequence: Sequence::MAX,
            asset_issuance: AssetIssuance {
                asset_entropy: [1; 32],
                amount: Value::Explicit(amount),
                inflation_keys: if keys > 0 {
                    Value::Explicit(keys)
                } else {
                    Value::Null
                },
                ..Default::default()
            },
            witness: TxInWitness::default(),
        };
        let mut tx = Transaction {
            version: 2,
            lock_time: LockTime::ZERO,
            input: vec![issuing(1_000, 1), issuing(250, 0)],
            output: vec![TxOut::new_fee(100, AssetId::default())],
        };
        assert!(tx.input.iter().all(|i| i.has_issuance()));
        // Without a witness, every byte weighs four.
        assert_eq!(tx.weight(), 4 * serialize(&tx).len());
        // With one, the base bytes weigh four and the witness bytes one.
        for input in tx.input.iter_mut() {
            input.witness.script_witness = vec![vec![0x30; 72], vec![0x02; 33]];
        }
        let total = serialize(&tx).len();
        let mut stripped = tx.clone();
        for input in stripped.input.iter_mut() {
            input.witness = TxInWitness::default();
        }
        let base = serialize(&stripped).len();
        assert_eq!(tx.weight(), 3 * base + total);
        assert_eq!(tx.vsize(), (3 * base + total).div_ceil(4));
    }

    #[test]
    fn test_extract_issuances() {
        let tx_bytes = include_bytes!(
            "../tests/data/62ea5d0aa7c9f4339b16a6d8e6ff4437ffb244de658222841c74d335324e4219"
        );
        let tx = Transaction::consensus_decode(&tx_bytes[..]).unwrap();
        let issuances = extract_issuances(&tx);
        assert_eq!(issuances.len(), 1);
        let issuance = &issuances[0];
        assert_eq!(
            issuance.txid.to_string(),
            // the file is named by the transaction's Liquid txid: Sequentia's
            // issuance carries a denomination byte, which the txid commits to
            "e8ca4a91cbd392d5a2d4308b21e52c5b278686655608939f6d8c6e55c2947f63"
        );
        assert_eq!(issuance.vin, 0);
        assert_eq!(
            issuance.asset.to_string(),
            "71aba14535beded7753ba1f3a0ff3d47a166363fa06a27eb65559abc92b4bc09"
        );
        assert_eq!(
            issuance.token.to_string(),
            "82cd33501102795d04a9eb093bcfd5434da9d993e40cef5ba7c5a8fa1750bf8f"
        );
        assert!(!issuance.is_reissuance);
        assert_eq!(issuance.asset_amount, Some(1000000000));
        assert_eq!(issuance.token_amount, Some(1));
    }

    #[test]
    fn test_serialize_proprietary_key() {
        use elements::encode::Encodable;
        use elements::hex::ToHex;
        let key = elements::pset::raw::ProprietaryKey::from_pset_pair(0x02, vec![]);
        let mut buf = vec![];
        key.consensus_encode(&mut buf).unwrap();
        assert_eq!(buf, vec![4, 112, 115, 101, 116, 2]);
        let pair = elements::pset::raw::Pair {
            key: key.to_key(),
            value: Network::Liquid.genesis_hash().to_byte_array().to_vec(),
        };
        let mut buf = vec![];
        pair.consensus_encode(&mut buf).unwrap();
        assert_eq!(
            buf.to_hex(),
            "07fc047073657402200360208a889692372c8d68b084a62efdf60ea1a359a04c94b20d223658276614",
        );
    }

    #[test]
    fn test_builttx_update_keeps_wollet_last_unused() {
        let desc: crate::WolletDescriptor =
            lwk_test_util::wollet_descriptor_string().parse().unwrap();
        let mut wollet = WolletBuilder::new(Network::default_regtest(), desc)
            .build()
            .unwrap();

        wollet
            .apply_update(Update {
                version: 4,
                wollet_status: wollet.status(),
                new_txs: DownloadTxResult::default(),
                txid_height_new: vec![],
                txid_height_delete: vec![],
                timestamps: vec![],
                scripts_with_blinding_pubkey: vec![],
                tip: default_blockheader(),
                unspent: vec![],
                last_unused: LastUnused {
                    external: 7,
                    internal: 11,
                },
            })
            .unwrap();

        let built = BuiltTx {
            pset: PartiallySignedTransaction::new_v2(),
            blind_secrets: BTreeMap::new(),
        };

        let update = built.update(&wollet).unwrap();

        assert_eq!(update.last_unused.external, 7);
        assert_eq!(update.last_unused.internal, 11);
    }
}

#[cfg(all(test, feature = "sequentia"))]
mod data_output_tests {
    use std::sync::Arc;

    use elements::bitcoin::bip32::ChildNumber;
    use elements::confidential;
    use elements::hashes::Hash;
    use elements::{AssetId, OutPoint, Script, Transaction, TxIn, TxOut, Txid};

    use std::collections::HashMap;

    use super::{data_output_script, TxBuilder, MAX_DATA_OUTPUT_BYTES};
    use crate::clients::LastUnused;
    use crate::descriptor::Chain;
    use crate::update::{default_blockheader, DownloadTxResult, Update};
    use crate::Error;
    use crate::{Wollet, WolletBuilder, WolletDescriptor};

    const DESC: &str = "ct(slip77(ac53739ddde9fdf6bba3dbc51e989b09aa8c9cdce7b7d7eddd49cec86ddf71f7),elwpkh([93970d14/84'/1'/0']tpubDC3BrFCCjXq4jAceV8k6UACxDDJCFb1eb7R7BiKYUGZdNagEhNfJoYtUrRdci9JFs1meiGGModvmNm8PrqkrEjJ6mpt6gA1DRNU8vu7GqXH/<0;1>/*))#u0y4axgs";

    fn asset(b: u8) -> AssetId {
        AssetId::from_slice(&[b; 32]).unwrap()
    }
    const SENT: u8 = 0x11; // the asset the transaction sends
    const FEE: u8 = 0x22; // the asset that pays the fee
    const ELSE: u8 = 0x33; // an asset the wallet does not hold

    fn wollet() -> Wollet {
        let desc: WolletDescriptor = DESC.parse().unwrap();
        let mut w = WolletBuilder::new(crate::Network::default_regtest(), desc)
            .with_stores(Arc::new(lwk_common::MemoryStore::default()))
            .unwrap()
            .build()
            .unwrap();
        let mut scripts = vec![];
        for i in 0..3 {
            let child = ChildNumber::from_normal_idx(i).unwrap();
            let r = w.address(Some(i)).unwrap().address().script_pubkey();
            let c = w.change(Some(i)).unwrap().address().script_pubkey();
            scripts.push((Chain::External, child, r, None));
            scripts.push((Chain::Internal, child, c, None));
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
        // Explicit coins of the sent asset and of the fee asset; none of the policy asset.
        for (i, a, salt) in [(0u32, SENT, 1u8), (1, FEE, 2)] {
            let addr = w.address(Some(i)).unwrap().address().clone();
            let tx = Transaction {
                version: 2,
                lock_time: elements::LockTime::ZERO,
                input: vec![TxIn {
                    previous_output: OutPoint::new(Txid::from_byte_array([salt; 32]), 0),
                    ..Default::default()
                }],
                output: vec![TxOut {
                    asset: confidential::Asset::Explicit(asset(a)),
                    value: confidential::Value::Explicit(100_000),
                    nonce: confidential::Nonce::Null,
                    script_pubkey: addr.script_pubkey(),
                    witness: Default::default(),
                }],
            };
            w.apply_transaction(tx).unwrap();
        }
        w
    }

    /// A send of 1,000 of the sent asset, the fee in the fee asset, plus a data output.
    fn build(
        w: &Wollet,
        data: &[u8],
        data_asset: AssetId,
    ) -> elements::pset::PartiallySignedTransaction {
        let to = w.address(Some(2)).unwrap().address().to_unconfidential();
        TxBuilder::new(w.network())
            .add_explicit_recipient(&to, 1_000, asset(SENT))
            .unwrap()
            .add_data_output(data, data_asset)
            .unwrap()
            .fee_asset(asset(FEE), 100_000_000)
            .fee_rate(Some(100.0))
            .finish(w)
            .unwrap()
    }

    fn data_outputs(
        pset: &elements::pset::PartiallySignedTransaction,
    ) -> Vec<&elements::pset::Output> {
        pset.outputs()
            .iter()
            .filter(|o| o.script_pubkey.as_bytes().first() == Some(&0x6a))
            .collect()
    }

    fn input_assets(w: &Wollet, pset: &elements::pset::PartiallySignedTransaction) -> Vec<AssetId> {
        let utxos = w.utxos_map().unwrap();
        pset.inputs()
            .iter()
            .map(|i| {
                utxos[&OutPoint::new(i.previous_txid, i.previous_output_index)]
                    .unblinded
                    .asset
            })
            .collect()
    }

    #[test]
    fn data_output_script_bounds() {
        let s = data_output_script(&[7u8; 59]).unwrap();
        assert_eq!(s.len(), 61);
        assert_eq!(&s.as_bytes()[..2], &[0x6a, 59]);
        assert!(s.is_provably_unspendable());
        // 80 bytes is the most: OP_RETURN OP_PUSHDATA1 80 <80 bytes> = 83 bytes.
        let s = data_output_script(&[7u8; MAX_DATA_OUTPUT_BYTES]).unwrap();
        assert_eq!(s.len(), 83);
        assert_eq!(&s.as_bytes()[..3], &[0x6a, 0x4c, 80]);
        let e = data_output_script(&[7u8; MAX_DATA_OUTPUT_BYTES + 1]).unwrap_err();
        assert!(e.to_string().contains("at most 80 bytes, not 81"), "{e}");
        assert_eq!(
            data_output_script(&[]).unwrap(),
            Script::from(vec![0x6a, 0x00])
        );
    }

    #[test]
    fn data_output_in_the_fee_asset() {
        let w = wollet();
        let note = [0xabu8; 59];
        let pset = build(&w, &note, asset(FEE));
        let data = data_outputs(&pset);
        assert_eq!(data.len(), 1);
        let o = data[0];
        assert_eq!(o.script_pubkey, data_output_script(&note).unwrap());
        assert_eq!(o.amount, Some(0));
        assert_eq!(o.asset, Some(asset(FEE)));
        assert!(o.blinding_key.is_none());
        // One coin of each asset the transaction moves; the policy asset is not touched.
        let mut ins = input_assets(&w, &pset);
        ins.sort();
        assert_eq!(ins, vec![asset(SENT), asset(FEE)]);
        let policy = *w.network().policy_asset();
        assert!(pset.outputs().iter().all(|o| o.asset != Some(policy)));
    }

    #[test]
    fn data_output_asks_for_no_coin_of_its_asset() {
        let w = wollet();
        // In the sent asset: the same inputs, and the sent asset's change is unchanged.
        let with = build(&w, &[1u8; 59], asset(SENT));
        let without = {
            let to = w.address(Some(2)).unwrap().address().to_unconfidential();
            TxBuilder::new(w.network())
                .add_explicit_recipient(&to, 1_000, asset(SENT))
                .unwrap()
                .fee_asset(asset(FEE), 100_000_000)
                .fee_rate(Some(100.0))
                .finish(&w)
                .unwrap()
        };
        assert_eq!(with.inputs().len(), without.inputs().len());
        let change = |p: &elements::pset::PartiallySignedTransaction| -> Vec<u64> {
            p.outputs()
                .iter()
                .filter(|o| {
                    o.asset == Some(asset(SENT)) && !o.script_pubkey.is_provably_unspendable()
                })
                .map(|o| o.amount.unwrap())
                .collect()
        };
        assert_eq!(change(&with), change(&without));
        assert_eq!(data_outputs(&with)[0].asset, Some(asset(SENT)));
        // In an asset the wallet does not hold: still no input of it, and no change of it.
        let other = build(&w, &[2u8; 59], asset(ELSE));
        assert!(!input_assets(&w, &other).contains(&asset(ELSE)));
        let of_else: Vec<_> = other
            .outputs()
            .iter()
            .filter(|o| o.asset == Some(asset(ELSE)))
            .collect();
        assert_eq!(of_else.len(), 1);
        assert_eq!(of_else[0].amount, Some(0));
    }

    #[test]
    fn data_output_refuses_more_than_80_bytes() {
        let w = wollet();
        let e = TxBuilder::new(w.network())
            .add_data_output(&[0u8; 81], asset(FEE))
            .unwrap_err();
        assert!(e.to_string().contains("at most 80 bytes"), "{e}");
    }

    #[test]
    fn record_authorization_refuses_a_liquid_genesis() {
        let w = wollet();
        let key = [2u8; 33];
        // A network built with no genesis of its own carries Liquid's regtest
        // one, which no Sequentia node runs: the payment is refused before
        // anything is signed, since its record's statement could never be.
        let e = TxBuilder::new(crate::Network::default_regtest())
            .add_record_authorization(&key, 101_000)
            .finish(&w)
            .unwrap_err()
            .to_string();
        assert!(e.contains("is the genesis of liquid-regtest"), "{e}");
        // With the chain's own genesis the same payment gets past that check
        // (and stops only because this wallet holds no Sequence token).
        let own = crate::Network::CustomElements(
            lwk_common::ElementsParamsBuilder::new()
                .with_genesis_hash(elements::BlockHash::from_byte_array([7u8; 32]))
                .build()
                .unwrap(),
        );
        let e = TxBuilder::new(own)
            .add_record_authorization(&key, 101_000)
            .finish(&w)
            .unwrap_err()
            .to_string();
        assert!(!e.contains("genesis"), "{e}");
        // A payment with no record is not concerned.
        let e = TxBuilder::new(crate::Network::default_regtest())
            .add_data_output(&[1u8; 4], asset(FEE))
            .unwrap()
            .finish(&w)
            .map(|_| String::new())
            .unwrap_or_else(|e| e.to_string());
        assert!(!e.contains("genesis"), "{e}");
    }

    /// The dust figure for each kind of change script, as a node at its default dust relay fee
    /// refuses one atom under it (measured against `sequentiad` in `tests/sequentia_drain.rs`).
    #[test]
    fn dust_threshold_matches_the_node() {
        use elements::hex::FromHex;
        let script = |h: &str| Script::from(Vec::<u8>::from_hex(h).unwrap());
        let p2wpkh = script(&format!("0014{}", "11".repeat(20)));
        let p2sh = script(&format!("a914{}87", "11".repeat(20)));
        let p2tr = script(&format!("5120{}", "11".repeat(32)));
        assert_eq!(super::dust_threshold(&p2wpkh, None), 14);
        assert_eq!(super::dust_threshold(&p2sh, None), 22);
        assert_eq!(super::dust_threshold(&p2tr, None), 15);
        // In a fee asset worth 0.37 of the policy asset: ceil(14 / 0.37).
        assert_eq!(super::dust_threshold(&p2wpkh, Some(37_000_000)), 38);
        assert_eq!(super::dust_threshold(&p2sh, Some(37_000_000)), 60);
        assert_eq!(super::dust_threshold(&p2tr, Some(37_000_000)), 41);
    }

    /// Explicit coins of `a`, one per value, to the wallet's first address.
    fn fund(w: &mut Wollet, a: AssetId, values: &[u64], salt: u8) {
        let addr = w.address(Some(0)).unwrap().address().clone();
        for (k, v) in values.iter().enumerate() {
            let tx = Transaction {
                version: 2,
                lock_time: elements::LockTime::ZERO,
                input: vec![TxIn {
                    previous_output: OutPoint::new(Txid::from_byte_array([salt; 32]), k as u32),
                    ..Default::default()
                }],
                output: vec![TxOut {
                    asset: confidential::Asset::Explicit(a),
                    value: confidential::Value::Explicit(*v),
                    nonce: confidential::Nonce::Null,
                    script_pubkey: addr.script_pubkey(),
                    witness: Default::default(),
                }],
            };
            w.apply_transaction(tx).unwrap();
        }
    }

    fn count_inputs_of(
        w: &Wollet,
        pset: &elements::pset::PartiallySignedTransaction,
        a: AssetId,
    ) -> usize {
        input_assets(w, pset).iter().filter(|x| **x == a).count()
    }

    fn fee_paid(pset: &elements::pset::PartiallySignedTransaction) -> u64 {
        pset.outputs()
            .iter()
            .filter(|o| o.script_pubkey.is_empty())
            .map(|o| o.amount.unwrap())
            .sum()
    }

    /// Value in and out of a fully explicit pset, per asset, balance.
    fn assert_balanced(w: &Wollet, pset: &elements::pset::PartiallySignedTransaction) {
        let utxos = w.utxos_map().unwrap();
        let mut sums: HashMap<AssetId, i128> = HashMap::new();
        for i in pset.inputs() {
            let u = &utxos[&OutPoint::new(i.previous_txid, i.previous_output_index)].unblinded;
            *sums.entry(u.asset).or_default() += u.value as i128;
        }
        for o in pset.outputs() {
            *sums.entry(o.asset.unwrap()).or_default() -= o.amount.unwrap() as i128;
        }
        assert!(sums.values().all(|v| *v == 0), "unbalanced: {sums:?}");
    }

    /// With the fee in another asset, a send takes coins of the fee asset only until the fee is
    /// covered, not every coin of it.
    #[test]
    fn fee_asset_coins_only_as_needed() {
        let mut w = wollet();
        fund(&mut w, asset(FEE), &[100_000, 100_000, 100_000, 100_000], 9);
        let to = w.address(Some(2)).unwrap().address().to_unconfidential();
        let pset = TxBuilder::new(w.network())
            .add_explicit_recipient(&to, 1_000, asset(SENT))
            .unwrap()
            .fee_asset(asset(FEE), 100_000_000)
            .fee_rate(Some(100.0))
            .finish(&w)
            .unwrap();
        assert_eq!(count_inputs_of(&w, &pset, asset(FEE)), 1);
        assert_eq!(count_inputs_of(&w, &pset, asset(SENT)), 1);
        assert_balanced(&w, &pset);

        // Coins worth little more than what each adds to the fee: the builder takes one after
        // another until the fee is covered, and stops there.
        let mut w = wollet();
        let small = asset(0x44);
        fund(&mut w, small, &[20; 200], 10);
        let pset = TxBuilder::new(w.network())
            .add_explicit_recipient(&to, 1_000, asset(SENT))
            .unwrap()
            .fee_asset(small, 100_000_000)
            .fee_rate(Some(100.0))
            .finish(&w)
            .unwrap();
        let n = count_inputs_of(&w, &pset, small);
        assert!(n > 1 && n < 200, "{n} coins of the fee asset");
        assert_balanced(&w, &pset);
        let fee = fee_paid(&pset);
        assert!(fee <= 20 * n as u64, "fee {fee} from {n} coins");
    }

    /// With the fee in the policy asset, a send takes the coins it needs, the larger first, and
    /// more only while the fee is not covered.
    #[test]
    fn policy_coins_only_as_needed() {
        let policy = *crate::Network::default_regtest().policy_asset();
        let mut w = wollet();
        fund(
            &mut w,
            policy,
            &[10_000, 50_000, 30_000, 20_000, 40_000, 60_000],
            11,
        );
        let to = w.address(Some(2)).unwrap().address().to_unconfidential();
        let pset = TxBuilder::new(w.network())
            .add_explicit_recipient(&to, 55_000, policy)
            .unwrap()
            .fee_rate(Some(100.0))
            .finish(&w)
            .unwrap();
        assert_eq!(count_inputs_of(&w, &pset, policy), 1);
        assert_balanced(&w, &pset);
        // Larger than the largest coin: the two largest.
        let pset = TxBuilder::new(w.network())
            .add_explicit_recipient(&to, 100_000, policy)
            .unwrap()
            .fee_rate(Some(100.0))
            .finish(&w)
            .unwrap();
        assert_eq!(count_inputs_of(&w, &pset, policy), 2);
        assert_balanced(&w, &pset);
        // A drain still spends every coin.
        let pset = TxBuilder::new(w.network())
            .drain_lbtc_wallet()
            .drain_lbtc_to(to.clone())
            .fee_rate(Some(100.0))
            .finish(&w)
            .unwrap();
        assert_eq!(count_inputs_of(&w, &pset, policy), 6);
        assert_balanced(&w, &pset);
    }

    /// The whole balance less the shortfall the builder reports leaves one atom: it goes to the
    /// fee, and no change output is made.
    #[test]
    fn max_send_pays_the_remainder_as_fee() {
        let policy = *crate::Network::default_regtest().policy_asset();
        let mut w = wollet();
        fund(&mut w, policy, &[100_000_000, 200_000_000], 12);
        let to = w.address(Some(2)).unwrap().address().to_unconfidential();
        let send = |amount: u64| {
            TxBuilder::new(w.network())
                .add_explicit_recipient(&to, amount, policy)
                .unwrap()
                .fee_rate(Some(100.0))
                .finish(&w)
        };
        let missing = match send(300_000_000) {
            Err(Error::InsufficientFunds { missing_sats, .. }) => missing_sats,
            other => panic!("expected a shortfall, got {other:?}"),
        };
        let pset = send(300_000_000 - missing).unwrap();
        assert_eq!(
            pset.outputs().len(),
            2,
            "the payment and the fee, no change"
        );
        assert_eq!(
            fee_paid(&pset),
            missing,
            "the fee paid is the shortfall reported"
        );
        assert_balanced(&w, &pset);
    }
}
