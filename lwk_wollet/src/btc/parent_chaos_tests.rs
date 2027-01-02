//! Parent chain storms, replayed against the verifiers this crate ships.
//!
//! [`Chain`] is a small deterministic Bitcoin: linked headers, merkle roots, the
//! median time rule and the most work rule with first seen on a tie. Blocks are not
//! mined, because nothing here checks proof of work: the Sequentia node does. What the
//! simulator observes goes to the production functions unchanged.
//!
//! Those functions are pure and read heights, never times. A caller therefore
//! re-reads the chain before each decision. The tests show which answer changes when
//! it does, and which stale input would be accepted when it does not.

use super::core::{parse_htlc_funding, HtlcFunding};
use super::htlc;
use super::parent::ParentChain;
use super::paylock::{
    attach_proof, cancel_due, check_lock, deadline_for, lock_txout, paying_outputs, payment_state,
    sign_claim, verify_claim, LockFacts, PayLockTerms, PaymentProof, PaymentState, ProofSource,
    DEFAULT_DEADLINE_MARGIN,
};
use super::xchain::evaluate_gate;
use crate::bitcoin::absolute::LockTime;
use crate::bitcoin::block::{Header, Version as BlockVersion};
use crate::bitcoin::consensus::serialize;
use crate::bitcoin::hashes::{sha256, Hash};
use crate::bitcoin::secp256k1::{Keypair, PublicKey, Secp256k1, SecretKey, XOnlyPublicKey};
use crate::bitcoin::transaction::Version;
use crate::bitcoin::{
    merkle_tree, Amount, BlockHash, CompactTarget, OutPoint, ScriptBuf, Sequence, Transaction,
    TxIn, TxOut, Txid, Work,
};
use crate::confbook::{
    ConfbookError, CovenantCoin, FeeMode, PayLockCovenantTerms, PayLockOrder, PayLockPolicy,
    PayLockReservation, ReservedLock, PAYLOCK_COVENANT_CMR, PAYLOCK_CREDIT_VAULT_CMR,
};
use crate::elements::{self, AssetId};
use crate::perp::{sha_outputs, L1BtcMarginVault, PerpError, PledgeStatic, Receipt};
use crate::perp::{TapSighashFields, P2TR_DUST};

const PARENTS: [ParentChain; 2] = [ParentChain::Testnet4, ParentChain::Testnet5];

/// Height of the tip every scenario starts from.
const TIP: u32 = 900_000;
const HISTORY: u32 = 30;
const SPACING: u32 = 600;

/// Default burial of the Bitcoin payment behind a `BtcFeeCredit` mint. This crate has
/// no minter: the covenant that enforces the depth is in `sequentia-contracts`.
const D_CREDIT_BURY: i64 = 6;

// ------------------------------------------------------------- the simulator

#[derive(Clone)]
struct Block {
    header: Header,
    txs: Vec<Transaction>,
}

#[derive(Clone)]
struct Chain {
    bits: CompactTarget,
    /// Height of `blocks[0]`.
    base: u32,
    blocks: Vec<Block>,
}

impl Chain {
    /// A chain of evenly spaced blocks whose tip is at [`TIP`].
    fn new(parent: ParentChain) -> Self {
        let mut c = Chain {
            bits: parent.pow_limit_bits(),
            base: TIP - HISTORY,
            blocks: vec![],
        };
        for i in 0..=HISTORY {
            c.mine_at(1_800_000_000 + i * SPACING, "history", vec![]);
        }
        assert_eq!(c.tip(), TIP);
        c
    }

    fn tip(&self) -> u32 {
        self.base + self.blocks.len() as u32 - 1
    }

    fn header(&self, height: u32) -> &Header {
        &self.blocks[(height - self.base) as usize].header
    }

    /// Median time of the last 11 blocks.
    fn mtp(&self) -> u32 {
        let mut times: Vec<u32> = self
            .blocks
            .iter()
            .rev()
            .take(11)
            .map(|b| b.header.time)
            .collect();
        times.sort_unstable();
        times.get(times.len() / 2).copied().unwrap_or(0)
    }

    fn mine_at(&mut self, time: u32, branch: &str, txs: Vec<Transaction>) {
        assert!(
            time > self.mtp(),
            "consensus: a block is later than the median"
        );
        // The coinbase names the branch, so rival blocks differ at equal heights.
        let mut tag = (self.blocks.len() as u32).to_le_bytes().to_vec();
        tag.extend(branch.as_bytes());
        let mut block = vec![Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint::null(),
                script_sig: ScriptBuf::from(tag),
                ..Default::default()
            }],
            output: vec![out(ScriptBuf::new(), 5_000_000_000)],
        }];
        block.extend(txs);
        // A proof needs a merkle branch, so no block holds its coinbase alone.
        block.push(pay(0xee, ScriptBuf::new(), 1_000));
        let root = merkle_tree::calculate_root(block.iter().map(|t| t.compute_txid())).unwrap();
        self.blocks.push(Block {
            header: Header {
                version: BlockVersion::TWO,
                prev_blockhash: self
                    .blocks
                    .last()
                    .map_or(BlockHash::all_zeros(), |b| b.header.block_hash()),
                merkle_root: root.to_raw_hash().into(),
                time,
                bits: self.bits,
                nonce: 0,
            },
            txs: block,
        });
    }

    /// `n` blocks at the usual spacing.
    fn mine(&mut self, n: u32, branch: &str) {
        for _ in 0..n {
            self.confirm(branch, vec![]);
        }
    }

    /// One block at the usual spacing that confirms `txs`.
    fn confirm(&mut self, branch: &str, txs: Vec<Transaction>) {
        let time = self.header(self.tip()).time.max(self.mtp()) + SPACING;
        self.mine_at(time, branch, txs);
    }

    /// `n` blocks as early as the median time rule allows.
    fn burst(&mut self, n: u32) {
        for _ in 0..n {
            self.mine_at(self.mtp() + 1, "burst", vec![]);
        }
    }

    /// The chain without its last `depth` blocks.
    fn fork(&self, depth: u32) -> Self {
        let mut c = self.clone();
        c.blocks.truncate(c.blocks.len() - depth as usize);
        c
    }

    fn work(&self) -> Work {
        let mut blocks = self.blocks.iter().map(|b| b.header.work());
        let first = blocks.next().unwrap();
        blocks.fold(first, |a, b| a + b)
    }

    /// Most work wins, and on a tie the chain seen first stays.
    fn offer(&mut self, rival: Chain) -> bool {
        let wins = rival.work() > self.work();
        if wins {
            *self = rival;
        }
        wins
    }

    fn mined_at(&self, txid: Txid) -> Option<u32> {
        let i = self
            .blocks
            .iter()
            .position(|b| b.txs.iter().any(|t| t.compute_txid() == txid))?;
        Some(self.base + i as u32)
    }

    /// A transaction as Esplora reports it, read by the production parser.
    fn funding(&self, tx: &Transaction) -> HtlcFunding {
        let status = match self.mined_at(tx.compute_txid()) {
            Some(h) => serde_json::json!({ "confirmed": true, "block_height": h }),
            None => serde_json::json!({ "confirmed": false }),
        };
        let spk = tx.output[0].script_pubkey.to_hex_string();
        let json = serde_json::json!({
            "vout": [{ "scriptpubkey": spk, "value": tx.output[0].value.to_sat() }],
            "status": status,
        });
        parse_htlc_funding(&json, &spk, self.tip().into()).unwrap()
    }

    /// The production proof of a mined payment, linked up to block `to`.
    fn proof(&self, tx: &Transaction, coin_anchor: u32, to: u32) -> PaymentProof {
        let height = self.mined_at(tx.compute_txid()).unwrap();
        let block = &self.blocks[(height - self.base) as usize];
        let source = ProofSource {
            height,
            header: raw(&block.header),
            txids: block
                .txs
                .iter()
                .map(|t| t.compute_txid().to_byte_array())
                .collect(),
            coinbase: serialize(&block.txs[0]),
            payment: serialize(tx),
            links: (height + 1..=to).map(|h| raw(self.header(h))).collect(),
        };
        PaymentProof::build(&source, coin_anchor).unwrap()
    }

    /// Whether the block a proof links to is in this chain, as a node would ask.
    fn holds_anchor(&self, proof: &PaymentProof) -> bool {
        let (height, hash) = proof.linked_anchor();
        height <= self.tip() && self.header(height).block_hash().to_byte_array() == hash
    }
}

fn raw(h: &Header) -> [u8; 80] {
    serialize(h).try_into().unwrap()
}

fn out(script_pubkey: ScriptBuf, sats: u64) -> TxOut {
    TxOut {
        value: Amount::from_sat(sats),
        script_pubkey,
    }
}

fn sha(data: &[u8]) -> [u8; 32] {
    sha256::Hash::hash(data).to_byte_array()
}

/// A transaction that spends coin `n` and pays `sats` to `spk`.
fn pay(n: u8, spk: ScriptBuf, sats: u64) -> Transaction {
    Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint::new(Txid::from_byte_array([n; 32]), 0),
            ..Default::default()
        }],
        output: vec![out(spk, sats)],
    }
}

fn secret(n: u8) -> SecretKey {
    SecretKey::from_slice(&[n; 32]).unwrap()
}

fn public(n: u8) -> PublicKey {
    secret(n).public_key(&Secp256k1::new())
}

fn xonly(n: u8) -> XOnlyPublicKey {
    Keypair::from_secret_key(&Secp256k1::new(), &secret(n))
        .x_only_public_key()
        .0
}

// ------------------------------------------------------------------ fixtures

fn asset(n: u8) -> AssetId {
    AssetId::from_slice(&[n; 32]).unwrap()
}

fn terms(floor: u32, deadline: u32) -> PayLockTerms {
    PayLockTerms::new(
        asset(0xa1),
        1_000_000,
        50_000,
        xonly(1),
        xonly(2),
        crate::bitcoin::PublicKey::new(public(3)),
        floor,
        deadline,
    )
    .unwrap()
}

/// Every reason the production check gives against a lock whose block anchors at `anchor`.
fn refusals(terms: &PayLockTerms, anchor: u32, tip: u32) -> Vec<String> {
    let lock_tx = elements::Transaction {
        version: 2,
        lock_time: elements::LockTime::ZERO,
        input: vec![],
        output: vec![lock_txout(terms).unwrap()],
    };
    check_lock(
        terms,
        &LockFacts {
            lock_tx: &lock_tx,
            vout: 0,
            lock_anchor: anchor,
            btc_tip: tip,
        },
    )
}

fn covenant_coin(
    cmr: [u8; 32],
    data: Vec<u8>,
    a: [u8; 32],
    n: u64,
    spk: elements::Script,
) -> CovenantCoin {
    CovenantCoin {
        cmr,
        tap_data: data,
        out: elements::TxOut {
            asset: elements::confidential::Asset::Explicit(AssetId::from_slice(&a).unwrap()),
            value: elements::confidential::Value::Explicit(n),
            nonce: elements::confidential::Nonce::Null,
            script_pubkey: spk,
            witness: Default::default(),
        },
    }
}

/// A passive order whose commission is prepaid in `BtcFeeCredit`, checked with its
/// credit vault, and a reservation of it at Bitcoin height `f_res`.
fn prepaid_lock(f_res: u32) -> ReservedLock {
    let maker = xonly(5).serialize();
    let credit = [0xc1; 32];
    let mut t = PayLockCovenantTerms {
        asset_a: [0xa1; 32],
        price_sat_num: 2,
        price_sat_den: 1,
        min_lot: 1_000,
        bond_asset: [0xb0; 32],
        b_min_res: 1,
        maker_spk_hash: sha(b"maker"),
        p_seller_parity: 2,
        p_seller_x: maker,
        maker_key: maker,
        fee_mode: FeeMode::PrepaidCredit,
        b_min: 5,
        fee_script_hash: sha(b"fee"),
        credit_asset: credit,
        btc_genesis_height: TIP - 1_000,
        pair_salt: sha(b"salt"),
        expected_n_total: 100_000,
        credit_cov_hash: [0; 32],
    };
    let vault = t.vault();
    let vault_spk = vault.script_pubkey().unwrap();
    t.credit_cov_hash = sha(vault_spk.as_bytes());
    let order = PayLockOrder::verify(
        &PayLockPolicy {
            btc_fee_credit: credit,
            fee_script_hash: t.fee_script_hash,
            b_min: 5,
            btc_genesis_height: t.btc_genesis_height,
        },
        &covenant_coin(
            PAYLOCK_COVENANT_CMR,
            t.encode(),
            t.asset_a,
            t.expected_n_total,
            t.script_pubkey().unwrap(),
        ),
        Some(&covenant_coin(
            PAYLOCK_CREDIT_VAULT_CMR,
            vault.encode(),
            credit,
            200_000,
            vault_spk,
        )),
    )
    .unwrap();
    order
        .reserve(&PayLockReservation {
            u_btc: OutPoint::new(Txid::from_byte_array([9; 32]), 0),
            order_outpoint: elements::OutPoint::default(),
            fill: 100_000,
            p_sat: 200_000,
            f_res,
        })
        .unwrap()
}

fn margin_vault(longstop: u32) -> L1BtcMarginVault {
    L1BtcMarginVault {
        vault_id: sha(b"vault"),
        reg_outpoint: elements::OutPoint::default(),
        trader: xonly(11).serialize(),
        clearing: xonly(12).serialize(),
        oracles: std::array::from_fn(|i| xonly(20 + i as u8).serialize()),
        h_rel: sha(b"release"),
        h_btc_longstop: longstop,
    }
}

const PLEDGE_SATS: u64 = 250_000;

fn vault_spk(v: &L1BtcMarginVault) -> ScriptBuf {
    ScriptBuf::new_p2tr_tweaked(v.spend_info().unwrap().output_key())
}

/// Registers the pledge that `tx` funds at the height `chain` holds it.
fn register(
    chain: &Chain,
    v: &L1BtcMarginVault,
    tx: &Transaction,
) -> Result<PledgeStatic, PerpError> {
    let height = chain.funding(tx).height.try_into().unwrap();
    v.clone().register(
        OutPoint::new(tx.compute_txid(), 0),
        &tx.output[0],
        ScriptBuf::from(vec![0x51]),
        height,
        1_000_000_000_000,
        1,
    )
}

fn liquidation(p: &PledgeStatic, lock_height: u32) -> Transaction {
    Transaction {
        version: Version(3),
        lock_time: LockTime::from_consensus(lock_height),
        input: vec![TxIn {
            previous_output: p.btc_outpoint,
            sequence: Sequence(0xffff_fffd),
            ..Default::default()
        }],
        output: p.liquidation_outputs(200_000, false).unwrap(),
    }
}

// -------------------------------------------------------------------- bursts

/// Once the last 11 blocks are five far ahead and then six at the median, five more
/// blocks can be mined with the median unchanged: the heights move, the clock does not.
#[test]
fn a_burst_moves_every_height_gate_while_the_median_time_stands() {
    for parent in PARENTS {
        let mut c = Chain::new(parent);
        // Five blocks far ahead of the median, then six right behind it.
        for _ in 0..5 {
            let time = c.header(c.tip()).time + 1_200;
            c.mine_at(time, "ahead", vec![]);
        }
        c.burst(6);

        let (tip, mtp) = (c.tip(), c.mtp());
        let t = terms(tip, deadline_for(tip, DEFAULT_DEADLINE_MARGIN));
        let lock = prepaid_lock(tip);
        let gate = |c: &Chain, d| evaluate_gate(tip.into(), "ok", c.tip().into(), tip.into(), d);
        assert!(refusals(&t, tip, c.tip()).is_empty());
        assert!(!cancel_due(&t, c.tip(), false));
        assert_eq!(lock.check_window(c.tip(), 6), Ok(()));
        assert!(!gate(&c, 6).ok);

        c.burst(5);
        assert_eq!((c.tip() - tip, c.mtp() - mtp), (5, 0));
        // No seconds passed, and the lock is no longer payable, the cancel is due,
        // the covenant's window is too short, and depth 6 is reached.
        let why = refusals(&t, tip, c.tip());
        assert!(
            why.len() == 1 && why[0].contains("leaves no time"),
            "{why:?}"
        );
        assert!(cancel_due(&t, c.tip(), false));
        assert!(!cancel_due(&t, c.tip(), true));
        assert_eq!(lock.check_window(c.tip(), 6), Err(ConfbookError::Expired));
        assert!(gate(&c, 6).ok && !gate(&c, 7).ok);

        // Twenty blocks in twenty seconds carry the height past every deadline.
        c.burst(15);
        assert_eq!(c.tip() - tip, 20);
        assert!(c.mtp() - mtp <= 20);
        assert_eq!(
            payment_state(&t, Some(t.deadline)),
            PaymentState::InWindow(t.deadline)
        );
        assert_eq!(
            payment_state(&t, Some(c.tip())),
            PaymentState::Late(c.tip())
        );
        assert_eq!(lock.check_window(c.tip(), 1), Err(ConfbookError::Expired));
    }
}

/// A burst between signing and funding shortens a vault's life below its bound, and one
/// at the end of its life passes the last height a seizure may use.
#[test]
fn a_burst_closes_the_margin_vault_windows() {
    for parent in PARENTS {
        let mut c = Chain::new(parent);
        let v = margin_vault(TIP + 4_320 + 5);
        let tx = pay(1, vault_spk(&v), PLEDGE_SATS);
        let mut late = c.clone();

        c.burst(4);
        c.confirm("burst", vec![tx.clone()]);
        let p = register(&c, &v, &tx).unwrap();
        assert_eq!(v.h_btc_longstop - p.h_fund, 4_320);

        late.burst(5);
        late.confirm("burst", vec![tx.clone()]);
        assert_eq!(register(&late, &v, &tx), Err(PerpError::Invalid("pledge")));

        let cutoff = v.seizure_cutoff().unwrap();
        c.burst(cutoff - c.tip());
        assert!(TapSighashFields::from_transaction(&p, &liquidation(&p, c.tip())).is_ok());
        c.burst(1);
        assert_eq!(
            TapSighashFields::from_transaction(&p, &liquidation(&p, c.tip())),
            Err(PerpError::Uncertified)
        );
        let expired = c.tip() > cutoff;
        assert!(p
            .liquidation_outputs(P2TR_DUST, expired)
            .unwrap()
            .is_empty());
    }
}

// ---------------------------------------------------------------- rival tips

#[test]
fn rival_tips_at_one_height_are_told_apart_by_hash_only() {
    for parent in PARENTS {
        let base = Chain::new(parent);
        let t = terms(TIP, TIP + 12);
        let tx = pay(1, t.receive_script_pubkey(), t.price_sat);

        // Both branches mine the payment at one height and reach one tip height.
        let (mut a, mut b) = (base.clone(), base);
        for (c, name) in [(&mut a, "a"), (&mut b, "b")] {
            c.confirm(name, vec![tx.clone()]);
            c.mine(2, name);
        }
        assert_eq!((a.tip(), a.work()), (b.tip(), b.work()));
        assert_ne!(raw(a.header(a.tip())), raw(b.header(b.tip())));
        let mut node = a.clone();
        assert!(!node.offer(b.clone()), "on a tie the first seen tip stays");

        // Each proof is sound by itself: only the anchor's hash says whose it is.
        let (pa, pb) = (a.proof(&tx, TIP, a.tip()), b.proof(&tx, TIP, b.tip()));
        assert_eq!(pa.linked_anchor().0, pb.linked_anchor().0);
        assert!(a.holds_anchor(&pa) && b.holds_anchor(&pb));
        assert!(!a.holds_anchor(&pb) && !b.holds_anchor(&pa));
        for i in 0..2 {
            let mut spliced = pa.clone();
            spliced.links[i] = pb.links[i];
            assert!(
                spliced.check().is_err(),
                "a link of the rival does not attach"
            );
        }

        // The reveal gate reads heights and one status, so the rivals look the same to
        // it. The node's status is what refuses an anchor that is not on its chain.
        let gate = |c: &Chain, status: &str| {
            let h = c.funding(&tx).height;
            evaluate_gate(h, status, c.tip().into(), h, 1).ok
        };
        assert!(gate(&a, "ok") && gate(&b, "ok"));
        for status in [
            "stale",
            "not_found",
            "height_mismatch",
            "no_connection",
            "not_validated",
            "unknown",
        ] {
            assert!(!gate(&a, status), "{status}");
        }

        // The next block settles it, and the proof moves to the other branch.
        b.mine(1, "b");
        assert!(node.offer(b));
        assert!(!node.holds_anchor(&pa) && node.holds_anchor(&pb));
    }
}

// --------------------------------------------------------------- deep reorgs

/// The payment of a lock is reorganized away at every depth from 6 to 20, then stays
/// unpaid, is mined again in time, or is mined again too late.
#[test]
fn deep_reorgs_under_a_paylock_payment() {
    let genesis = elements::BlockHash::all_zeros();
    let lock = elements::OutPoint::new(elements::Txid::from_byte_array([7; 32]), 0);
    let mut no_coin = |_: &elements::OutPoint| Ok(None);
    for (parent, depth) in PARENTS
        .into_iter()
        .flat_map(|p| (6..=20).map(move |d| (p, d)))
    {
        let mut node = Chain::new(parent);
        let t = terms(TIP, TIP + depth + 3);
        let tx = pay(1, t.receive_script_pubkey(), t.price_sat);
        assert_eq!(paying_outputs(&t, &serialize(&tx)).unwrap(), [0]);
        let state = |c: &Chain| payment_state(&t, c.mined_at(tx.compute_txid()));
        let to = elements::Script::from(vec![0x51]);
        let claim = sign_claim(&t, lock, to, 1_000, genesis, &secret(1)).unwrap();

        node.confirm("a", vec![tx.clone()]);
        node.mine(depth - 1, "a");
        assert_eq!(node.funding(&tx).confirmations, i64::from(depth));
        assert_eq!(state(&node), PaymentState::InWindow(TIP + 1));
        assert!(!cancel_due(&t, node.tip(), true));
        let before = node.proof(&tx, TIP, TIP + 2);
        assert!(node.holds_anchor(&before));

        // Unpaid: the cancel, not due while the payment was mined, becomes due.
        let fork = node.fork(depth);
        let mut unpaid = fork.clone();
        unpaid.mine(depth + 1, "b");
        let mut after = node.clone();
        assert!(after.offer(unpaid.clone()));
        assert_eq!(state(&after), PaymentState::NotMined);
        assert_eq!(after.funding(&tx).confirmations, 0);
        assert!(!after.holds_anchor(&before));
        assert!(cancel_due(&t, after.tip(), false));

        // Mined again by the deadline: a new proof completes the same signed claim.
        let mut again = fork.clone();
        again.mine(depth, "b");
        again.confirm("b", vec![tx.clone()]);
        assert!(node.offer(again));
        assert_eq!(state(&node), PaymentState::InWindow(TIP + depth + 1));
        assert!(!node.holds_anchor(&before));
        let proof = node.proof(&tx, TIP, node.tip());
        assert!(node.holds_anchor(&proof));
        assert_eq!(proof.payment_txid(), before.payment_txid());
        let old = attach_proof(&claim, &before, 0).unwrap();
        let new = attach_proof(&claim, &proof, 0).unwrap();
        assert_eq!((old.txid(), new.txid()), (claim.txid(), claim.txid()));
        assert_ne!(old.wtxid(), new.wtxid());
        verify_claim(&t, lock, &new, genesis, &mut no_coin).unwrap();

        // Mined again after the deadline: it opens nothing, and the refund is open.
        let mut late = unpaid;
        late.mine(t.deadline - late.tip(), "b");
        late.confirm("b", vec![tx.clone()]);
        assert!(node.offer(late));
        assert_eq!(state(&node), PaymentState::Late(t.deadline + 1));
        assert!(node.tip() > t.refund_at);

        // A lock whose own block had to anchor again below its floor is not payable.
        assert!(refusals(&t, TIP, TIP).is_empty());
        let why = refusals(&t, TIP - depth, TIP);
        assert!(
            why.len() == 1 && why[0].contains("above the anchor"),
            "{why:?}"
        );
    }
}

/// The Bitcoin leg of a hash locked swap is reorganized after the gate opened and
/// before the preimage is revealed.
#[test]
fn deep_reorgs_under_the_reveal_gate() {
    let redeem = htlc::build_htlc_redeem_script(
        &sha(b"preimage"),
        &public(1).serialize(),
        &public(2).serialize(),
        TIP + 100,
    )
    .unwrap();
    let tx = pay(1, htlc::htlc_p2sh(&redeem).unwrap().1, 100_000);
    for (parent, depth) in PARENTS
        .into_iter()
        .flat_map(|p| (6..=20).map(move |d| (p, d)))
    {
        let mut node = Chain::new(parent);
        node.confirm("a", vec![tx.clone()]);
        node.mine(depth - 1, "a");
        let anchor = i64::from(TIP + 1);
        let stale = node.funding(&tx).height;
        let gate = |c: &Chain, anchor, leg, status| {
            evaluate_gate(anchor, status, c.tip().into(), leg, depth.into()).ok
        };
        assert!(gate(&node, anchor, stale, "ok"));

        let mut b = node.fork(depth);
        b.mine(depth + 1, "b");
        assert!(node.offer(b));
        // The anchor is gone. Until the node follows, its status closes the gate.
        assert!(!gate(&node, anchor, stale, "stale"));
        // The asset leg is mined again, anchored at the same height of the new branch,
        // and the Bitcoin leg is not. Its height is then -1, which no anchor is below:
        // the caller must ask for a confirmation besides the gate.
        let leg = node.funding(&tx);
        assert_eq!((leg.height, leg.confirmations), (-1, 0));
        assert!(gate(&node, anchor, leg.height, "ok"));

        // Mined again above the new anchor, the leg closes the gate once its height is
        // read again. The height remembered from before the storm would open it.
        node.confirm("b", vec![tx.clone()]);
        node.mine(depth - 1, "b");
        let leg = node.funding(&tx);
        assert_eq!(leg.height, i64::from(TIP + depth + 2));
        assert!(gate(&node, anchor, stale, "ok"));
        assert!(!gate(&node, anchor, leg.height, "ok"));
        // An asset leg anchored at or above the new height opens it.
        assert!(gate(&node, leg.height, leg.height, "ok"));
    }
}

/// The Bitcoin payment behind a fee credit at the default burial of 6, and the prepaid
/// order that spends the credit.
#[test]
fn deep_reorgs_under_a_fee_credit_burial_of_six() {
    for (parent, depth) in PARENTS
        .into_iter()
        .flat_map(|p| (6..=20).map(move |d| (p, d)))
    {
        let mut node = Chain::new(parent);
        let batch = pay(1, ScriptBuf::new_op_return([0x20; 32]), 5_000);
        let buried = |c: &Chain| c.funding(&batch).confirmations >= D_CREDIT_BURY;

        node.confirm("a", vec![batch.clone()]);
        for confirmations in 1..=i64::from(depth) {
            assert_eq!(node.funding(&batch).confirmations, confirmations);
            assert_eq!(buried(&node), confirmations >= 6);
            if confirmations < i64::from(depth) {
                node.mine(1, "a");
            }
        }

        // One block short of the batch, a reorganization leaves it buried in place.
        let mut above = node.clone();
        let mut b = node.fork(depth - 1);
        b.mine(depth, "b");
        assert!(above.offer(b));
        assert_eq!(above.funding(&batch).height, i64::from(TIP + 1));
        assert!(buried(&above));

        // At full depth the burial is lost, and the batch earns all of it again.
        let lock = prepaid_lock(node.tip());
        assert_eq!(lock.check_window(node.tip(), 1), Ok(()));
        let mut b = node.fork(depth);
        b.mine(depth, "b");
        b.confirm("b", vec![batch.clone()]);
        assert!(node.offer(b));
        assert_eq!(node.funding(&batch).confirmations, 1);
        assert!(!buried(&node));
        node.mine(4, "b");
        assert!(!buried(&node));
        node.mine(1, "b");
        assert!(buried(&node));

        // The reservation reads only the tip: it follows the new one to its deadline.
        assert_eq!(lock.check_window(node.tip(), 1), Ok(()));
        node.mine(lock.deadline - node.tip(), "b");
        assert_eq!(
            lock.check_window(node.tip(), 1),
            Err(ConfbookError::Expired)
        );
    }
}

/// The coin of a margin vault is reorganized after its pledge was certified for seizure.
#[test]
fn deep_reorgs_under_a_margin_vault_pledge() {
    for (parent, depth) in PARENTS
        .into_iter()
        .flat_map(|p| (6..=20).map(move |d| (p, d)))
    {
        let mut node = Chain::new(parent);
        let v = margin_vault(TIP + 1 + 4_320 + depth);
        let tx = pay(1, vault_spk(&v), PLEDGE_SATS);
        node.confirm("a", vec![tx.clone()]);
        node.mine(depth - 1, "a");

        let pledge = register(&node, &v, &tx).unwrap();
        let spend = liquidation(&pledge, v.seizure_cutoff().unwrap());
        let receipt = Receipt {
            pledge_static_hash: pledge.hash().unwrap(),
            status: 2,
            expected_sha_outputs: sha_outputs(&spend.output),
        };
        let digest = |p: &PledgeStatic| {
            TapSighashFields::from_transaction(p, &spend).and_then(|f| f.digest(p, &receipt))
        };
        assert!(digest(&pledge).is_ok());

        // Mined again at the same height, the coin gives the same pledge.
        let fork = node.fork(depth);
        let mut same = fork.clone();
        same.confirm("b", vec![tx.clone()]);
        same.mine(depth, "b");
        let mut after = node.clone();
        assert!(after.offer(same));
        assert_eq!(register(&after, &v, &tx).unwrap(), pledge);

        // Mined again higher, it gives another one, which the old receipt and the old
        // commitment do not cover. `depth` blocks later is the last height allowed.
        let mut moved = fork.clone();
        moved.mine(depth, "b");
        moved.confirm("b", vec![tx.clone()]);
        let mut after = node.clone();
        assert!(after.offer(moved));
        let again = register(&after, &v, &tx).unwrap();
        assert_eq!(again.h_fund, pledge.h_fund + depth);
        assert_ne!(again.sqp1().unwrap(), pledge.sqp1().unwrap());
        assert_eq!(digest(&again), Err(PerpError::Uncertified));
        // The old pledge still validates: it holds no chain state, so whoever signs
        // must look the coin up again.
        assert!(pledge.validate().is_ok() && digest(&pledge).is_ok());

        // One block more, and the vault cannot be registered at all.
        let mut late = fork.clone();
        late.mine(depth + 1, "b");
        late.confirm("b", vec![tx.clone()]);
        let mut after = node.clone();
        assert!(after.offer(late));
        assert_eq!(register(&after, &v, &tx), Err(PerpError::Invalid("pledge")));

        // Replaced by another funding at the same height: another outpoint and pledge.
        let other = pay(2, vault_spk(&v), PLEDGE_SATS);
        let mut replaced = fork;
        replaced.confirm("b", vec![other.clone()]);
        replaced.mine(depth, "b");
        assert!(node.offer(replaced));
        assert_eq!(node.funding(&tx).confirmations, 0);
        let other = register(&node, &v, &other).unwrap();
        assert_eq!(digest(&other), Err(PerpError::Uncertified));
    }
}

/// On Testnet 4 one block of real difficulty outweighs a burst at the minimum, so the
/// best chain can get shorter. Testnet 5 has no such blocks, and there only a longer
/// branch wins within a difficulty period.
#[test]
fn a_heavier_branch_can_lower_the_tip() {
    let tx = pay(1, ScriptBuf::from(vec![0x51]), 50_000);
    for depth in 6..=20 {
        let mut node = Chain::new(ParentChain::Testnet4);
        node.confirm("a", vec![tx.clone()]);
        node.mine(depth - 1, "a");
        let (old_tip, leg) = (node.tip(), node.funding(&tx).height);
        let lock = prepaid_lock(old_tip);
        assert_eq!(lock.check_window(node.tip(), 1), Ok(()));

        let mut heavy = node.fork(depth);
        heavy.bits = CompactTarget::from_consensus(0x1b00_ffff); // difficulty 65,536
        heavy.mine(1, "b");
        assert!(node.offer(heavy));
        assert_eq!(node.tip(), old_tip - (depth - 1));

        assert_eq!(
            lock.check_window(node.tip(), 1),
            Err(ConfbookError::Bounds(
                "reservation height above the Bitcoin tip"
            ))
        );
        // A source that still reports the old height gets no depth from the new tip.
        let gate = evaluate_gate(old_tip.into(), "ok", node.tip().into(), leg, 1);
        assert!(!gate.ok && gate.depth <= 0);
        let spk = tx.output[0].script_pubkey.to_hex_string();
        let lagging = serde_json::json!({
            "vout": [{ "scriptpubkey": spk, "value": 50_000 }],
            "status": { "confirmed": true, "block_height": old_tip },
        });
        let lagging = parse_htlc_funding(&lagging, &spk, node.tip().into()).unwrap();
        assert_eq!(lagging.confirmations, 0);

        let mut five = Chain::new(ParentChain::Testnet5);
        five.mine(depth, "a");
        let mut rival = five.fork(depth);
        rival.mine(depth, "b");
        assert!(!five.offer(rival.clone()));
        rival.mine(1, "b");
        assert!(five.offer(rival));
    }
}
