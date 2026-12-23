//! A transaction the wallet applied itself when it sent it (its height not yet
//! known) reads as confirmed, at its block's height, after the first scan that
//! follows its block, and so do the coins it made: change at the wallet's own
//! address and a payment to its staking key. Against a backend held in memory.
//!
//! ```text
//! cargo test -p lwk_wollet --features sequentia,esplora --test sequentia_own_send_offline
//! ```

use std::collections::HashMap;
use std::str::FromStr;

use elements::bitcoin::bip32::DerivationPath;
use elements::hashes::Hash as _;
use elements::{
    BlockExtData, BlockHash, BlockHeader, OutPoint, Script, Transaction, TxIn, TxMerkleNode, TxOut,
    TxOutWitness, Txid,
};
use lwk_common::{Network, Signer as _};
use lwk_signer::SwSigner;
use lwk_wollet::clients::blocking::BlockchainBackend;
use lwk_wollet::clients::History;
use lwk_wollet::{Error, Wollet, WolletBuilder, WolletDescriptor};

const MNEMONIC: &str =
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

fn header(height: u32) -> BlockHeader {
    BlockHeader {
        version: 1,
        prev_blockhash: BlockHash::all_zeros(),
        merkle_root: TxMerkleNode::all_zeros(),
        time: height,
        height,
        ext: BlockExtData::default(),
        bitcoin_anchor: Some((0, BlockHash::all_zeros())),
        pos_witness: None,
    }
}

/// A chain held in memory: each script's history, the transactions, the tip.
struct Mock {
    history: HashMap<Script, Vec<History>>,
    txs: HashMap<Txid, Transaction>,
    tip: BlockHeader,
}

impl Mock {
    /// `tx` enters the chain at `height`, or the mempool (`None`), in the
    /// history of every script it pays or spends from. A transaction seen
    /// before is moved, not listed twice.
    fn add(&mut self, tx: &Transaction, height: Option<u32>) {
        let txid = tx.txid();
        let mut scripts: Vec<Script> = tx.output.iter().map(|o| o.script_pubkey.clone()).collect();
        for i in &tx.input {
            if let Some(prev) = self.txs.get(&i.previous_output.txid) {
                scripts.push(
                    prev.output[i.previous_output.vout as usize]
                        .script_pubkey
                        .clone(),
                );
            }
        }
        scripts.sort();
        scripts.dedup();
        for s in scripts {
            let h = self.history.entry(s).or_default();
            h.retain(|e| e.txid != txid);
            h.push(History {
                txid,
                height: height.map(|x| x as i32).unwrap_or(0),
                block_hash: None,
                block_timestamp: None,
                v: 0,
            });
        }
        self.txs.insert(txid, tx.clone());
        if let Some(height) = height {
            if height > self.tip.height {
                self.tip = header(height);
            }
        }
    }
}

impl BlockchainBackend for Mock {
    fn tip(&mut self) -> Result<BlockHeader, Error> {
        Ok(self.tip.clone())
    }
    fn broadcast(&self, _tx: &Transaction) -> Result<Txid, Error> {
        unreachable!()
    }
    fn get_transactions(&self, txids: &[Txid]) -> Result<Vec<Transaction>, Error> {
        Ok(txids
            .iter()
            .filter_map(|id| self.txs.get(id).cloned())
            .collect())
    }
    fn get_headers(
        &self,
        heights: &[u32],
        _known: &HashMap<u32, BlockHash>,
    ) -> Result<Vec<BlockHeader>, Error> {
        Ok(heights.iter().map(|h| header(*h)).collect())
    }
    fn get_scripts_history(&self, scripts: &[&Script]) -> Result<Vec<Vec<History>>, Error> {
        Ok(scripts
            .iter()
            .map(|s| self.history.get(*s).cloned().unwrap_or_default())
            .collect())
    }
}

fn explicit(value: u64, script: Script) -> TxOut {
    TxOut {
        asset: elements::confidential::Asset::Explicit(*Network::default_regtest().policy_asset()),
        value: elements::confidential::Value::Explicit(value),
        nonce: elements::confidential::Nonce::Null,
        script_pubkey: script,
        witness: TxOutWitness::default(),
    }
}

fn tx(input: OutPoint, outputs: Vec<TxOut>) -> Transaction {
    Transaction {
        version: 2,
        lock_time: elements::LockTime::ZERO,
        input: vec![TxIn {
            previous_output: input,
            ..Default::default()
        }],
        output: outputs,
    }
}

fn scan(wollet: &mut Wollet, chain: &mut Mock) {
    if let Some(update) = chain.full_scan(wollet).unwrap() {
        wollet.apply_update(update).unwrap();
    }
}

fn height_of(wollet: &Wollet, txid: Txid) -> Option<u32> {
    wollet
        .transactions()
        .unwrap()
        .into_iter()
        .find(|t| t.txid == txid)
        .expect("the wallet holds it")
        .height
}

/// The wallet's own send, applied when sent, seen waiting by one scan, then
/// mined: the next scan gives it and its coins the block's height. Built with
/// the staking key where the kit has one; the send pays the key too.
#[test]
fn an_own_send_reads_confirmed_after_its_block() {
    let signer = SwSigner::new(MNEMONIC, false).unwrap();
    let desc = WolletDescriptor::from_str(&signer.wpkh_slip77_descriptor().unwrap()).unwrap();
    let key = signer
        .derive_xpub(&DerivationPath::from_str("m/2/0").unwrap())
        .unwrap()
        .public_key;
    let mut wollet = WolletBuilder::new(Network::default_regtest(), desc)
        .with_staking_key(&key.to_string())
        .build()
        .unwrap();
    let key_script = wollet.staking_key_script().unwrap();
    let mut chain = Mock {
        history: HashMap::new(),
        txs: HashMap::new(),
        tip: header(1),
    };
    let a0 = wollet.address(Some(0)).unwrap().address().script_pubkey();
    let c0 = wollet.change(Some(0)).unwrap().address().script_pubkey();
    let funding = tx(
        OutPoint::new(Txid::from_byte_array([1; 32]), 0),
        vec![explicit(1_000_000, a0)],
    );
    chain.add(&funding, Some(2));
    scan(&mut wollet, &mut chain);

    // The send: to someone else, to the staking key, change back.
    let send = tx(
        OutPoint::new(funding.txid(), 0),
        vec![
            explicit(300_000, Script::from(vec![0x51])),
            explicit(200_000, key_script.clone()),
            explicit(499_000, c0.clone()),
        ],
    );
    wollet.apply_transaction(send.clone()).unwrap();
    assert_eq!(
        height_of(&wollet, send.txid()),
        None,
        "applied: height not known"
    );
    // A scan while it waits in the mempool.
    chain.add(&send, None);
    scan(&mut wollet, &mut chain);
    assert_eq!(height_of(&wollet, send.txid()), None);
    // Mined in block 3: the first scan after it gives it its height.
    chain.add(&send, Some(3));
    scan(&mut wollet, &mut chain);
    assert_eq!(
        height_of(&wollet, send.txid()),
        Some(3),
        "confirmed at its block"
    );
    let coins: HashMap<OutPoint, Option<u32>> = wollet
        .utxos()
        .unwrap()
        .into_iter()
        .chain(wollet.spendable_utxos().unwrap())
        .map(|u| (u.outpoint, u.height))
        .collect();
    assert_eq!(
        coins.get(&OutPoint::new(send.txid(), 2)),
        Some(&Some(3)),
        "change confirmed"
    );
    assert_eq!(
        coins.get(&OutPoint::new(send.txid(), 1)),
        Some(&Some(3)),
        "key coin confirmed"
    );
}

/// The same with no scan while it waited: applied, mined, then one scan.
#[test]
fn an_own_send_reads_confirmed_with_no_scan_while_it_waited() {
    let signer = SwSigner::new(MNEMONIC, false).unwrap();
    let desc = WolletDescriptor::from_str(&signer.wpkh_slip77_descriptor().unwrap()).unwrap();
    let mut wollet = WolletBuilder::new(Network::default_regtest(), desc)
        .build()
        .unwrap();
    let mut chain = Mock {
        history: HashMap::new(),
        txs: HashMap::new(),
        tip: header(1),
    };
    let a0 = wollet.address(Some(0)).unwrap().address().script_pubkey();
    let c0 = wollet.change(Some(0)).unwrap().address().script_pubkey();
    let funding = tx(
        OutPoint::new(Txid::from_byte_array([2; 32]), 0),
        vec![explicit(1_000_000, a0)],
    );
    chain.add(&funding, Some(2));
    scan(&mut wollet, &mut chain);
    let send = tx(
        OutPoint::new(funding.txid(), 0),
        vec![
            explicit(300_000, Script::from(vec![0x51])),
            explicit(699_000, c0),
        ],
    );
    wollet.apply_transaction(send.clone()).unwrap();
    chain.add(&send, Some(3));
    scan(&mut wollet, &mut chain);
    assert_eq!(height_of(&wollet, send.txid()), Some(3));
    let change = wollet
        .utxos()
        .unwrap()
        .into_iter()
        .find(|u| u.outpoint == OutPoint::new(send.txid(), 1))
        .unwrap();
    assert_eq!(change.height, Some(3));
}

/// The explorer showed the new block before it had indexed the send in its
/// address history: one scan reads the new tip with the send still waiting.
/// The next scan, at the same tip, finds it confirmed: the send and its change
/// take the block's height with no further block.
#[test]
fn an_own_send_reads_confirmed_when_its_block_was_already_the_tip() {
    let signer = SwSigner::new(MNEMONIC, false).unwrap();
    let desc = WolletDescriptor::from_str(&signer.wpkh_slip77_descriptor().unwrap()).unwrap();
    let mut wollet = WolletBuilder::new(Network::default_regtest(), desc)
        .build()
        .unwrap();
    let mut chain = Mock {
        history: HashMap::new(),
        txs: HashMap::new(),
        tip: header(1),
    };
    let a0 = wollet.address(Some(0)).unwrap().address().script_pubkey();
    let c0 = wollet.change(Some(0)).unwrap().address().script_pubkey();
    let funding = tx(
        OutPoint::new(Txid::from_byte_array([3; 32]), 0),
        vec![explicit(1_000_000, a0)],
    );
    chain.add(&funding, Some(2));
    scan(&mut wollet, &mut chain);
    let send = tx(
        OutPoint::new(funding.txid(), 0),
        vec![
            explicit(300_000, Script::from(vec![0x51])),
            explicit(699_000, c0),
        ],
    );
    wollet.apply_transaction(send.clone()).unwrap();
    // Block 3 holds the send, and a payment in that the explorer has already
    // indexed; the address history still lists the send waiting.
    let a1 = wollet.address(Some(1)).unwrap().address().script_pubkey();
    let incoming = tx(
        OutPoint::new(Txid::from_byte_array([4; 32]), 0),
        vec![explicit(10_000, a1)],
    );
    chain.add(&incoming, Some(3));
    chain.add(&send, None);
    chain.tip = header(3);
    scan(&mut wollet, &mut chain);
    assert_eq!(height_of(&wollet, send.txid()), None);
    // Indexed now; the tip has not moved.
    chain.add(&send, Some(3));
    assert_eq!(chain.tip.height, 3);
    scan(&mut wollet, &mut chain);
    assert_eq!(
        height_of(&wollet, send.txid()),
        Some(3),
        "confirmed with no further block"
    );
    let change = wollet
        .utxos()
        .unwrap()
        .into_iter()
        .find(|u| u.outpoint == OutPoint::new(send.txid(), 1))
        .unwrap();
    assert_eq!(change.height, Some(3));
}
