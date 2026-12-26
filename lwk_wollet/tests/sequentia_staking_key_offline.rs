//! The staking key's coins as part of a kit wallet, against a backend held in
//! memory: what a scan, a saved store, an update and a PSET reading do with
//! them. The chain behaviour is proven against a node in
//! `sequentia_staking_key.rs`; these cases need no node.
//!
//! ```text
//! cargo test -p lwk_wollet --features sequentia,esplora --test sequentia_staking_key_offline
//! ```

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::str::FromStr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use elements::bitcoin::bip32::{ChildNumber, DerivationPath};
use elements::encode::serialize;
use elements::hashes::Hash as _;
use elements::pset::{Input, Output, PartiallySignedTransaction};
use elements::{
    Address, BlockExtData, BlockHash, BlockHeader, OutPoint, Script, Transaction, TxIn,
    TxMerkleNode, TxOut, TxOutWitness, Txid,
};
use lwk_common::{MemoryStore, Network, Signer as _};
use lwk_signer::SwSigner;
use lwk_wollet::asyncr::EsploraClientBuilder;
use lwk_wollet::clients::blocking::BlockchainBackend;
use lwk_wollet::clients::{History, LastUnused};
use lwk_wollet::{
    staking_key::staking_public_key, Chain, DownloadTxResult, Error, Update, Wollet, WolletBuilder,
    WolletDescriptor,
};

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
    fn at(height: u32) -> Mock {
        Mock {
            history: HashMap::new(),
            txs: HashMap::new(),
            tip: header(height),
        }
    }

    /// Confirm `tx` at `height`, in the history of every script it pays or
    /// spends from.
    fn confirm(&mut self, tx: &Transaction, height: u32) {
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
            self.history.entry(s).or_default().push(History {
                txid,
                height: height as i32,
                block_hash: None,
                block_timestamp: None,
                v: 0,
            });
        }
        self.txs.insert(txid, tx.clone());
        if height > self.tip.height {
            self.tip = header(height);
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

fn parts() -> (SwSigner, WolletDescriptor, String) {
    let signer = SwSigner::new(MNEMONIC, false).unwrap();
    let desc = WolletDescriptor::from_str(&signer.wpkh_slip77_descriptor().unwrap()).unwrap();
    let key = staking_public_key(&signer).unwrap();
    (signer, desc, key)
}

fn keyed(desc: &WolletDescriptor, key: &str) -> Wollet {
    WolletBuilder::new(Network::default_regtest(), desc.clone())
        .with_staking_key(key)
        .build()
        .unwrap()
}

fn asset() -> elements::AssetId {
    *Network::default_regtest().policy_asset()
}

fn explicit(value: u64, script: Script) -> TxOut {
    TxOut {
        asset: elements::confidential::Asset::Explicit(asset()),
        value: elements::confidential::Value::Explicit(value),
        nonce: elements::confidential::Nonce::Null,
        script_pubkey: script,
        witness: TxOutWitness::default(),
    }
}

fn tx(inputs: Vec<OutPoint>, outputs: Vec<TxOut>) -> Transaction {
    Transaction {
        version: 2,
        lock_time: elements::LockTime::ZERO,
        input: inputs
            .into_iter()
            .map(|o| TxIn {
                previous_output: o,
                ..Default::default()
            })
            .collect(),
        output: outputs,
    }
}

fn foreign(marker: u8) -> OutPoint {
    OutPoint::new(Txid::from_byte_array([marker; 32]), 0)
}

fn key_script(key: &str) -> Script {
    let pk = elements::bitcoin::PublicKey::from_str(key).unwrap();
    lwk_wollet::sequentia_stake_records::key_coin_script(&pk.to_bytes())
}

fn balance(w: &Wollet) -> u64 {
    *w.balance().unwrap().get(&asset()).unwrap_or(&0)
}

fn holds(w: &Wollet, txid: Txid) -> bool {
    w.transactions().unwrap().iter().any(|t| t.txid == txid)
}

/// A store saved by a wallet built without the key (as an app saved it before
/// it tracked the key) replays, update by update, into a wallet built with it.
/// The updates: a payment in, the wallet paying its own staking address, a
/// payment in. Then one more scan fetches nothing again.
#[test]
fn a_store_saved_without_the_key_replays_with_it() {
    let (_, desc, key) = parts();
    let store = Arc::new(MemoryStore::default());
    // Updates only, unmerged, as Ambra's store keeps them.
    let mut plain = WolletBuilder::new(Network::default_regtest(), desc.clone())
        .with_updates_store(store.clone())
        .build()
        .unwrap();
    let mut chain = Mock::at(1);
    let a0 = plain.address(Some(0)).unwrap().address().script_pubkey();
    let c0 = plain.change(Some(0)).unwrap().address().script_pubkey();
    let a1 = plain.address(Some(1)).unwrap().address().script_pubkey();

    let pay_in = tx(vec![foreign(1)], vec![explicit(100_000, a0)]);
    chain.confirm(&pay_in, 2);
    plain
        .apply_update(chain.full_scan(&plain).unwrap().unwrap())
        .unwrap();

    let to_key = tx(
        vec![OutPoint::new(pay_in.txid(), 0)],
        vec![explicit(30_000, key_script(&key)), explicit(69_000, c0)],
    );
    chain.confirm(&to_key, 3);
    plain
        .apply_update(chain.full_scan(&plain).unwrap().unwrap())
        .unwrap();

    let pay_in_2 = tx(vec![foreign(2)], vec![explicit(50_000, a1)]);
    chain.confirm(&pay_in_2, 4);
    plain
        .apply_update(chain.full_scan(&plain).unwrap().unwrap())
        .unwrap();
    assert_eq!(
        balance(&plain),
        119_000,
        "without the key, the key's coin is not counted"
    );
    assert_eq!(plain.updates().unwrap().len(), 3, "three updates saved");

    // The same store, opened with the key: every saved update applies.
    let mut upgraded = WolletBuilder::new(Network::default_regtest(), desc)
        .with_updates_store(store)
        .with_staking_key(&key)
        .build()
        .expect("the saved updates replay into the keyed wallet");
    assert_eq!(
        balance(&upgraded),
        149_000,
        "the key's coin is counted on replay"
    );
    assert_eq!(upgraded.staking_key_coins().unwrap().len(), 1);
    // A scan now fetches no transaction again.
    let next = chain.full_scan(&upgraded).unwrap();
    if let Some(update) = next {
        assert!(update.new_txs.txs.is_empty(), "nothing fetched again");
        assert!(update.txid_height_delete.is_empty());
        upgraded.apply_update(update).unwrap();
    }
    assert_eq!(balance(&upgraded), 149_000);
}

/// A transaction that left the chain and the mempool leaves the wallet at the
/// next scan, and the coin it spent is spendable again, with no new block.
#[test]
fn a_dropped_transaction_leaves_with_the_tip_unchanged() {
    let (_, desc, key) = parts();
    let mut wollet = keyed(&desc, &key);
    let mut chain = Mock::at(1);
    let funding = tx(vec![foreign(3)], vec![explicit(10_000, key_script(&key))]);
    chain.confirm(&funding, 2);
    wollet
        .apply_update(chain.full_scan(&wollet).unwrap().unwrap())
        .unwrap();
    let coin = OutPoint::new(funding.txid(), 0);
    // A spend of the key's coin, seen unconfirmed and then dropped.
    let spending = tx(vec![coin], vec![explicit(9_900, Script::from(vec![0x51]))]);
    wollet.apply_transaction(spending.clone()).unwrap();
    assert!(!wollet
        .spendable_utxos()
        .unwrap()
        .iter()
        .any(|u| u.outpoint == coin));

    let tip_before = chain.tip.height;
    let update = chain
        .full_scan(&wollet)
        .unwrap()
        .expect("a scan that finds a transaction gone is a change");
    assert_eq!(chain.tip.height, tip_before);
    assert_eq!(update.txid_height_delete, vec![spending.txid()]);
    wollet.apply_update(update).unwrap();
    assert!(!holds(&wollet, spending.txid()));
    assert!(wollet
        .spendable_utxos()
        .unwrap()
        .iter()
        .any(|u| u.outpoint == coin));
}

/// An update may not set the slot the wallet keeps for its staking key, under
/// a hardened index or the key's own script.
#[test]
fn an_update_cannot_set_the_staking_slot() {
    let (_, desc, key) = parts();
    let mut wollet = keyed(&desc, &key);
    let blinding = wollet.address(Some(0)).unwrap().address().blinding_pubkey;
    let with = |chain: Chain, child: ChildNumber, script: Script| Update {
        version: 4,
        wollet_status: 0,
        new_txs: DownloadTxResult::default(),
        txid_height_new: vec![],
        txid_height_delete: vec![],
        timestamps: vec![],
        scripts_with_blinding_pubkey: vec![(chain, child, script, blinding)],
        tip: header(0),
        unspent: vec![],
        last_unused: LastUnused::default(),
    };
    let status = wollet.status();
    let hardened = with(
        Chain::External,
        ChildNumber::Hardened { index: 0 },
        Script::from(vec![0x51]),
    );
    let err = wollet.apply_update(hardened).unwrap_err().to_string();
    assert!(err.contains("staking key"), "{err}");
    let keys = with(
        Chain::External,
        ChildNumber::Normal { index: 7 },
        key_script(&key),
    );
    let err = wollet.apply_update(keys).unwrap_err().to_string();
    assert!(err.contains("staking key"), "{err}");
    assert_eq!(wollet.status(), status, "nothing applied");
    assert_eq!(wollet.staking_key_script().unwrap(), key_script(&key));
}

/// A descriptor that derives the staking key itself is refused a staking key:
/// its coins would be held twice.
#[test]
fn a_descriptor_deriving_the_key_is_refused_it() {
    let (signer, desc, key) = parts();
    let text = desc.to_string();
    let text = text.split('#').next().unwrap();
    let prefix = text.split("elwpkh(").next().unwrap();
    let origin = text.split('[').nth(1).unwrap().split('/').next().unwrap();
    let single =
        WolletDescriptor::from_str(&format!("{prefix}elwpkh([{origin}/2/0]{key}))")).unwrap();
    let err = WolletBuilder::new(Network::default_regtest(), single)
        .with_staking_key(&key)
        .build()
        .unwrap_err()
        .to_string();
    assert!(err.contains("derives the staking key"), "{err}");
    // The master key's chain 2 holds m/2/0 at index 0.
    let master = signer.xpub();
    let chain2 =
        WolletDescriptor::from_str(&format!("{prefix}elwpkh([{origin}]{master}/2/*))")).unwrap();
    let err = WolletBuilder::new(Network::default_regtest(), chain2)
        .with_staking_key(&key)
        .build()
        .unwrap_err()
        .to_string();
    assert!(err.contains("derives the staking key"), "{err}");
}

/// A PSET built outside the wallet that spends a coin at the staking key: the
/// wallet's reading shows the debit, with or without the key origins the PSET
/// carries, and the signer signs it only once the wallet has given it the
/// key's origin. A wallet built without the key neither shows nor signs it.
#[test]
fn a_site_pset_spending_a_key_coin_shows_the_debit() {
    let (signer, desc, key) = parts();
    let mut wollet = keyed(&desc, &key);
    let funding = tx(vec![foreign(4)], vec![explicit(1_000, key_script(&key))]);
    wollet.apply_transaction(funding.clone()).unwrap();
    let plain = WolletBuilder::new(Network::default_regtest(), desc)
        .build()
        .unwrap();

    let mut pset = PartiallySignedTransaction::new_v2();
    let mut input = Input::from_prevout(OutPoint::new(funding.txid(), 0));
    input.witness_utxo = Some(funding.output[0].clone());
    pset.add_input(input);
    pset.add_output(Output::new_explicit(
        Script::from(vec![0x51]),
        900,
        asset(),
        None,
    ));
    pset.add_output(Output::new_explicit(Script::new(), 100, asset(), None));

    let as_given = wollet.get_details(&pset).unwrap();
    assert_eq!(as_given.balance.balances.get(&asset()), Some(&-1_000));
    assert_eq!(as_given.balance.fees.get(&asset()), Some(&100));
    assert_eq!(as_given.balance.recipients.len(), 1);

    let mut unsigned = pset.clone();
    plain.add_details(&mut unsigned).unwrap();
    assert_eq!(
        signer.sign(&mut unsigned).unwrap(),
        0,
        "a key-less wallet signs nothing"
    );

    wollet.add_details(&mut pset).unwrap();
    let detailed = wollet.get_details(&pset).unwrap();
    assert_eq!(detailed.balance.balances.get(&asset()), Some(&-1_000));
    assert_eq!(signer.sign(&mut pset).unwrap(), 1);
}

/// A coin on the wallet's own script that the wallet has not scanned yet: a
/// PSET spending it under another asset is refused, never read at the PSET's
/// word, and read at the wallet's record once it has scanned. At a descriptor
/// address and at the staking address.
#[test]
fn a_coin_not_yet_scanned_is_refused_not_read() {
    let (_, desc, key) = parts();
    let mut wollet = keyed(&desc, &key);
    let mut chain = Mock::at(1);
    // A first scan: the wallet learns its scripts, and holds nothing.
    wollet
        .apply_update(chain.full_scan(&wollet).unwrap().unwrap())
        .unwrap();
    let junk = elements::AssetId::from_slice(&[7u8; 32]).unwrap();
    let address = wollet.address(Some(0)).unwrap().address().script_pubkey();
    for (marker, script) in [(6u8, address), (7u8, key_script(&key))] {
        let payment = tx(vec![foreign(marker)], vec![explicit(100_000_000, script)]);
        chain.confirm(&payment, 1 + marker as u32);
        let coin = OutPoint::new(payment.txid(), 0);
        // The PSET's word for the coin: the right amount, a junk asset.
        let mut stated = payment.output[0].clone();
        stated.asset = elements::confidential::Asset::Explicit(junk);
        let mut pset = PartiallySignedTransaction::new_v2();
        let mut input = Input::from_prevout(coin);
        input.witness_utxo = Some(stated);
        pset.add_input(input);
        pset.add_output(Output::new_explicit(
            Script::from(vec![0x51]),
            99_999_000,
            asset(),
            None,
        ));
        pset.add_output(Output::new_explicit(Script::new(), 1_000, asset(), None));

        let err = wollet.get_details(&pset).unwrap_err().to_string();
        assert!(
            err.contains("is not in this wallet's records yet"),
            "refused, not read at the PSET's word: {err}"
        );
        wollet
            .apply_update(chain.full_scan(&wollet).unwrap().unwrap())
            .unwrap();
        // Now held: the junk asset differs from the record, and is refused.
        let err = wollet.get_details(&pset).unwrap_err().to_string();
        assert!(
            err.contains("differently from the wallet's records"),
            "{err}"
        );
        // Presented as stored, it is read at the record.
        pset.inputs_mut()[0].witness_utxo = Some(payment.output[0].clone());
        let read = wollet.get_details(&pset).unwrap();
        assert_eq!(read.balance.balances.get(&asset()), Some(&-100_000_000));
        assert_eq!(read.balance.balances.get(&junk), None);
    }
}

/// One way of presenting a coin otherwise than the wallet stored it.
type Change = Box<dyn Fn(&mut TxOut)>;

/// The wallet's records decide, not the transaction: a coin the wallet holds,
/// presented with another script (after the key origins were added), another
/// asset or another amount, is refused. At a descriptor address and at the
/// staking address.
#[test]
fn a_held_coin_presented_otherwise_is_refused() {
    let (_, desc, key) = parts();
    let mut wollet = keyed(&desc, &key);
    let mut chain = Mock::at(1);
    let address = wollet.address(Some(0)).unwrap().address().script_pubkey();
    let mut coins = vec![];
    for (marker, script) in [(11u8, address), (12u8, key_script(&key))] {
        let payment = tx(vec![foreign(marker)], vec![explicit(30_000, script)]);
        chain.confirm(&payment, 1 + marker as u32);
        coins.push(payment);
    }
    wollet
        .apply_update(chain.full_scan(&wollet).unwrap().unwrap())
        .unwrap();
    let junk = elements::AssetId::from_slice(&[7u8; 32]).unwrap();
    for payment in coins {
        let mut pset = PartiallySignedTransaction::new_v2();
        let mut input = Input::from_prevout(OutPoint::new(payment.txid(), 0));
        input.witness_utxo = Some(payment.output[0].clone());
        pset.add_input(input);
        pset.add_output(Output::new_explicit(
            Script::from(vec![0x52]),
            29_900,
            asset(),
            None,
        ));
        pset.add_output(Output::new_explicit(Script::new(), 100, asset(), None));
        wollet.add_details(&mut pset).unwrap();
        // As stored: the debit is shown.
        let read = wollet.get_details(&pset).unwrap();
        assert_eq!(read.balance.balances.get(&asset()), Some(&-30_000));
        let changes: [Change; 3] = [
            Box::new(|o: &mut TxOut| o.script_pubkey = Script::from(vec![0x51])),
            Box::new(move |o: &mut TxOut| o.asset = elements::confidential::Asset::Explicit(junk)),
            Box::new(|o: &mut TxOut| o.value = elements::confidential::Value::Explicit(1)),
        ];
        for change in changes.iter() {
            let mut other = pset.clone();
            change(other.inputs_mut()[0].witness_utxo.as_mut().unwrap());
            let err = wollet.get_details(&other).unwrap_err().to_string();
            assert!(
                err.contains("differently from the wallet's records"),
                "{err}"
            );
        }
    }
}

/// A store written partly by a wallet built with the staking key and partly
/// by one built without it replays in either, whatever the order: the key's
/// secrets stay out of the state hash in every update, whichever wallet
/// applies it.
#[test]
fn a_store_written_with_and_without_the_key_replays_in_either() {
    let (_, desc, key) = parts();
    let store = Arc::new(MemoryStore::default());
    let open = |with_key: bool| {
        let builder = WolletBuilder::new(Network::default_regtest(), desc.clone())
            .with_updates_store(store.clone());
        let builder = if with_key {
            builder.with_staking_key(&key)
        } else {
            builder
        };
        builder.build().expect("the store replays")
    };
    let mut chain = Mock::at(1);
    let probe = keyed(&desc, &key);
    let a0 = probe.address(Some(0)).unwrap().address().script_pubkey();
    let c0 = probe.change(Some(0)).unwrap().address().script_pubkey();
    let a1 = probe.address(Some(1)).unwrap().address().script_pubkey();

    // Launch 1, without the key: a payment in.
    let mut w = open(false);
    let pay_in = tx(vec![foreign(21)], vec![explicit(100_000, a0)]);
    chain.confirm(&pay_in, 2);
    w.apply_update(chain.full_scan(&w).unwrap().unwrap())
        .unwrap();
    // Launch 2, with the key: the wallet pays its staking address; this
    // update carries the key's secret.
    let mut w = open(true);
    let to_key = tx(
        vec![OutPoint::new(pay_in.txid(), 0)],
        vec![explicit(30_000, key_script(&key)), explicit(69_000, c0)],
    );
    chain.confirm(&to_key, 3);
    w.apply_update(chain.full_scan(&w).unwrap().unwrap())
        .unwrap();
    assert_eq!(balance(&w), 99_000);
    // Launch 3, without the key: a payment in.
    let mut w = open(false);
    assert_eq!(
        balance(&w),
        69_000,
        "without the key, its coin is not counted"
    );
    let pay_in_2 = tx(vec![foreign(22)], vec![explicit(50_000, a1)]);
    chain.confirm(&pay_in_2, 4);
    w.apply_update(chain.full_scan(&w).unwrap().unwrap())
        .unwrap();
    // Launch 4 with the key, launch 5 without: every update replays in both.
    let keyed_again = open(true);
    let plain_again = open(false);
    assert_eq!(balance(&keyed_again), 149_000);
    assert_eq!(balance(&plain_again), 119_000);
    assert_eq!(keyed_again.status(), plain_again.status());
}

/// Interleaved updates: one with the key's secret, one
/// without, applied to a wallet with the key and to one without, then a
/// further update made at either: every wallet takes it.
#[test]
fn updates_with_and_without_the_keys_secret_compose() {
    let (_, desc, key) = parts();
    let funding = tx(vec![foreign(23)], vec![explicit(30_000, key_script(&key))]);
    let made = |with_secret: bool| Update {
        version: 4,
        wollet_status: 0,
        new_txs: DownloadTxResult {
            txs: vec![(funding.txid(), funding.clone())],
            unblinds: if with_secret {
                vec![(
                    OutPoint::new(funding.txid(), 0),
                    elements::TxOutSecrets::new(
                        asset(),
                        elements::confidential::AssetBlindingFactor::zero(),
                        30_000,
                        elements::confidential::ValueBlindingFactor::zero(),
                    ),
                )]
            } else {
                vec![]
            },
        },
        txid_height_new: vec![(funding.txid(), None)],
        txid_height_delete: vec![],
        timestamps: vec![],
        scripts_with_blinding_pubkey: vec![],
        tip: header(0),
        unspent: vec![],
        last_unused: LastUnused::default(),
    };
    let plain = || {
        WolletBuilder::new(Network::default_regtest(), desc.clone())
            .build()
            .unwrap()
    };
    let mut wallets = vec![];
    for (with_key, with_secret) in [(true, false), (true, true), (false, true), (false, false)] {
        let mut w = if with_key {
            keyed(&desc, &key)
        } else {
            plain()
        };
        w.apply_update(made(with_secret)).unwrap();
        assert_eq!(balance(&w), if with_key { 30_000 } else { 0 });
        wallets.push(w);
    }
    let status = wallets[0].status();
    assert!(
        wallets.iter().all(|w| w.status() == status),
        "one state for all four"
    );
    let next = Update {
        wollet_status: status,
        new_txs: DownloadTxResult::default(),
        txid_height_new: vec![],
        ..made(false)
    };
    for w in wallets.iter_mut() {
        w.apply_update(next.clone()).unwrap();
    }
}

/// The key given is checked against the signer's own m/2/0.
#[test]
fn the_staking_key_is_checked_against_the_signer() {
    let (signer, desc, key) = parts();
    let wollet = keyed(&desc, &key);
    wollet.check_staking_key(&signer).unwrap();
    let other = SwSigner::new(
        "legal winner thank year wave sausage worth useful legal winner thank yellow",
        false,
    )
    .unwrap();
    let err = wollet.check_staking_key(&other).unwrap_err().to_string();
    assert!(err.contains("not this signer's"), "{err}");
    let wrong = staking_public_key(&other).unwrap();
    let mismatched = keyed(&desc, &wrong);
    assert!(mismatched.check_staking_key(&signer).is_err());
    let none = WolletBuilder::new(Network::default_regtest(), desc)
        .build()
        .unwrap();
    assert!(none.check_staking_key(&signer).is_err());
    let _ = DerivationPath::from_str("m/2/0").unwrap();
}

fn reply(stream: &mut TcpStream, body: Vec<u8>) {
    let head = format!(
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(head.as_bytes()).unwrap();
    stream.write_all(&body).unwrap();
}

/// A waterfalls server that answers the key's history in two pages, the
/// payment on the second. Returns its address, a stop flag, the paths asked
/// for and the thread.
#[allow(clippy::type_complexity)]
fn waterfalls_server(
    address: String,
    tip: BlockHeader,
    earlier: Transaction,
    payment: Transaction,
) -> (
    String,
    Arc<AtomicBool>,
    Arc<Mutex<Vec<String>>>,
    std::thread::JoinHandle<()>,
) {
    let tip_hash = tip.block_hash();
    let tip_hex = elements::hex::ToHex::to_hex(serialize(&tip).as_slice());
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let port = listener.local_addr().unwrap().port();
    let stop = Arc::new(AtomicBool::new(false));
    let seen = Arc::new(Mutex::new(Vec::<String>::new()));
    let (stop2, seen2) = (stop.clone(), seen.clone());
    let txid = payment.txid().to_string();
    let earlier_txid = earlier.txid().to_string();
    let server = std::thread::spawn(move || {
        while !stop2.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((mut s, _)) => {
                    s.set_nonblocking(false).unwrap();
                    let mut buf = [0u8; 16384];
                    let n = s.read(&mut buf).unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]).to_string();
                    let path = req.split_whitespace().nth(1).unwrap_or("").to_string();
                    seen2.lock().unwrap().push(path.clone());
                    let page = |n: u16, txs: serde_json::Value, more: bool| {
                        serde_json::to_vec(&serde_json::json!({
                            "txs_seen": {"addresses": [txs]},
                            "page": n, "tip": null,
                            "has_more": if more { serde_json::json!([address.clone()]) } else { serde_json::Value::Null },
                        }))
                        .unwrap()
                    };
                    if path.starts_with("/v2/waterfalls?descriptor=") {
                        reply(
                            &mut s,
                            br#"{"txs_seen":{},"page":0,"tip":null,"has_more":null}"#.to_vec(),
                        );
                    } else if path == format!("/v2/waterfalls?addresses={address}&page=0")
                        || path == format!("/v2/waterfalls?addresses={address}")
                    {
                        let tx = serde_json::json!([{
                            "txid": earlier_txid, "height": 1, "block_hash": tip_hash.to_string(),
                            "block_timestamp": 1, "v": 0
                        }]);
                        reply(&mut s, page(0, tx, true));
                    } else if path == format!("/v2/waterfalls?addresses={address}&page=1") {
                        let tx = serde_json::json!([{
                            "txid": txid, "height": 1, "block_hash": tip_hash.to_string(),
                            "block_timestamp": 1, "v": 0
                        }]);
                        reply(&mut s, page(1, tx, false));
                    } else if path == "/blocks/tip/hash" || path == "/block-height/1" {
                        reply(&mut s, tip_hash.to_string().into_bytes());
                    } else if path == format!("/block/{tip_hash}/header") {
                        reply(&mut s, tip_hex.clone().into_bytes());
                    } else if path == format!("/tx/{txid}/raw") {
                        reply(&mut s, serialize(&payment));
                    } else if path == format!("/tx/{earlier_txid}/raw") {
                        reply(&mut s, serialize(&earlier));
                    } else {
                        let head = "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                        s.write_all(head.as_bytes()).unwrap();
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err(e) => panic!("accept: {e}"),
            }
        }
    });
    (format!("http://127.0.0.1:{port}"), stop, seen, server)
}

fn waterfalls_case() -> (Wollet, String, Transaction, Transaction) {
    let (_, desc, key) = parts();
    let wollet = keyed(&desc, &key);
    let script = wollet.staking_key_script().unwrap();
    let address = Address::from_script(&script, None, Network::default_regtest().address_params())
        .unwrap()
        .to_string();
    let earlier = tx(vec![foreign(8)], vec![explicit(20_000, script.clone())]);
    let payment = tx(vec![foreign(5)], vec![explicit(50_000, script)]);
    (wollet, address, earlier, payment)
}

fn stop_server(port_url: &str, stop: Arc<AtomicBool>, server: std::thread::JoinHandle<()>) {
    stop.store(true, Ordering::Relaxed);
    let _ = TcpStream::connect(port_url.trim_start_matches("http://"));
    server.join().unwrap();
}

/// The async client (the browser wallets'): a waterfalls server answers the
/// key's history in two pages, the payment on the second; a scan reads both.
#[tokio::test]
async fn a_waterfalls_scan_reads_the_keys_second_page() {
    let (mut wollet, address, earlier, payment) = waterfalls_case();
    let (url, stop, seen, server) = waterfalls_server(address.clone(), header(1), earlier, payment);
    let mut client = EsploraClientBuilder::new(&url, Network::default_regtest())
        .waterfalls(true)
        .build()
        .unwrap();
    client.avoid_encryption();
    let update = client.full_scan(&wollet).await.unwrap().expect("a change");
    wollet.apply_update(update).unwrap();
    let calls = seen.lock().unwrap().clone();
    stop_server(&url, stop, server);
    assert!(
        calls
            .iter()
            .any(|p| p == &format!("/v2/waterfalls?addresses={address}&page=1")),
        "{calls:?}"
    );
    assert_eq!(
        balance(&wollet),
        70_000,
        "the payment on the second page is counted"
    );
    assert_eq!(wollet.staking_key_coins().unwrap().len(), 2);
}

/// The blocking client (Ambra's), on the same server.
#[test]
fn a_blocking_waterfalls_scan_reads_the_keys_second_page() {
    let (mut wollet, address, earlier, payment) = waterfalls_case();
    let (url, stop, seen, server) = waterfalls_server(address.clone(), header(1), earlier, payment);
    let mut client = EsploraClientBuilder::new(&url, Network::default_regtest())
        .waterfalls(true)
        .build_blocking()
        .unwrap();
    client.avoid_encryption();
    let update = client.full_scan(&wollet).unwrap().expect("a change");
    wollet.apply_update(update).unwrap();
    let calls = seen.lock().unwrap().clone();
    stop_server(&url, stop, server);
    assert!(
        calls
            .iter()
            .any(|p| p == &format!("/v2/waterfalls?addresses={address}&page=1")),
        "{calls:?}"
    );
    assert_eq!(
        balance(&wollet),
        70_000,
        "the payment on the second page is counted"
    );
}

/// A waterfalls server that answers the descriptor's scan with another page
/// than the one asked for is not read: the child indexes are counted from the
/// page number.
#[tokio::test]
async fn a_waterfalls_server_answering_another_page_is_refused() {
    let (wollet, _, _, _) = waterfalls_case();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let port = listener.local_addr().unwrap().port();
    let stop = Arc::new(AtomicBool::new(false));
    let stop2 = stop.clone();
    let server = std::thread::spawn(move || {
        while !stop2.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((mut s, _)) => {
                    s.set_nonblocking(false).unwrap();
                    let mut buf = [0u8; 16384];
                    let _ = s.read(&mut buf).unwrap_or(0);
                    reply(
                        &mut s,
                        br#"{"txs_seen":{},"page":3,"tip":null,"has_more":null}"#.to_vec(),
                    );
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err(e) => panic!("accept: {e}"),
            }
        }
    });
    let url = format!("http://127.0.0.1:{port}");
    let mut client = EsploraClientBuilder::new(&url, Network::default_regtest())
        .waterfalls(true)
        .build()
        .unwrap();
    client.avoid_encryption();
    let err = client.full_scan(&wollet).await.unwrap_err().to_string();
    stop_server(&url, stop, server);
    assert!(
        err.contains("answered page 3 when page 0 was asked for"),
        "{err}"
    );
}

/// An output to the wallet's own script blinded to someone else's key (the
/// wallet cannot open it): this reading refuses the transaction rather than
/// count the output as received.
#[test]
fn an_output_to_the_wallet_blinded_by_someone_else_is_refused() {
    let (_, desc, key) = parts();
    let mut wollet = keyed(&desc, &key);
    let mut chain = Mock::at(1);
    let a0 = wollet.address(Some(0)).unwrap().address().script_pubkey();
    let funding = tx(vec![foreign(9)], vec![explicit(1_000_000, a0)]);
    chain.confirm(&funding, 2);
    wollet
        .apply_update(chain.full_scan(&wollet).unwrap().unwrap())
        .unwrap();
    // The wallet's own address 1, blinded to a key that is not the wallet's.
    let own = wollet.address(Some(1)).unwrap().address().script_pubkey();
    let other = elements::secp256k1_zkp::SecretKey::from_slice(&[9u8; 32])
        .unwrap()
        .public_key(&elements::secp256k1_zkp::Secp256k1::new());
    let foreign_blinded = Address::from_script(
        &own,
        Some(other),
        Network::default_regtest().address_params(),
    )
    .unwrap();
    let pset = lwk_wollet::TxBuilder::new(Network::default_regtest())
        .add_recipient(&foreign_blinded, 100_000, asset())
        .unwrap()
        .finish(&wollet)
        .unwrap();
    let err = wollet.get_details(&pset).unwrap_err().to_string();
    assert!(
        err.contains("cannot be unblinded"),
        "refused, not counted: {err}"
    );
}

/// An input the wallet's records do not hold, presented under a foreign
/// script but carrying the wallet's own key origin (a descriptor path, or the
/// staking key's m/2/0): the signer would sign it, so the reading refuses it
/// rather than read it as someone else's.
#[test]
fn an_unheld_input_with_the_wallets_own_origin_is_refused() {
    let (signer, desc, key) = parts();
    let mut wollet = keyed(&desc, &key);
    let mut chain = Mock::at(1);
    wollet
        .apply_update(chain.full_scan(&wollet).unwrap().unwrap())
        .unwrap();
    let fingerprint = signer.fingerprint();
    let mut read_as_foreign = vec![];
    for (marker, at) in [(31u8, "m/84'/1'/0'/0/0"), (32u8, "m/2/0")] {
        let path = DerivationPath::from_str(at).unwrap();
        let pubkey = signer.derive_xpub(&path).unwrap().public_key;
        let pubkey = elements::bitcoin::PublicKey::new(pubkey);
        // Paid to the wallet, not scanned yet; presented under OP_TRUE.
        let paid = tx(
            vec![foreign(marker)],
            vec![explicit(
                100_000,
                lwk_wollet::sequentia_stake_records::key_coin_script(&pubkey.to_bytes()),
            )],
        );
        let mut presented = paid.output[0].clone();
        presented.script_pubkey = Script::from(vec![0x51]);
        let mut pset = PartiallySignedTransaction::new_v2();
        let mut input = Input::from_prevout(OutPoint::new(paid.txid(), 0));
        input.witness_utxo = Some(presented);
        input.bip32_derivation.insert(pubkey, (fingerprint, path));
        pset.add_input(input);
        pset.add_output(Output::new_explicit(
            Script::from(vec![0x52]),
            99_900,
            asset(),
            None,
        ));
        pset.add_output(Output::new_explicit(Script::new(), 100, asset(), None));
        match wollet.get_details(&pset) {
            Err(e) => assert!(
                e.to_string()
                    .contains("is not in this wallet's records yet"),
                "{e}"
            ),
            Ok(read) => read_as_foreign.push(format!("{at}: {:?}", read.balance.balances)),
        }
        // Why it must be refused: the signer signs it.
        let mut signed = pset.clone();
        assert_eq!(signer.sign(&mut signed).unwrap(), 1);
    }
    assert!(read_as_foreign.is_empty(), "read: {read_as_foreign:?}");
}

/// No transaction the wallet builds itself is refused by the reading, though
/// every input it builds carries the wallet's own key origin: a send from a
/// coin just scanned; a two-transaction step, whose second send spends the
/// unconfirmed change of the first, applied when sent; a payment to the
/// staking address, then a drain that spends that unconfirmed key coin.
#[test]
fn the_wallets_own_builds_are_read() {
    let (signer, desc, key) = parts();
    let mut wollet = keyed(&desc, &key);
    let mut chain = Mock::at(1);
    let a0 = wollet.address(Some(0)).unwrap().address().script_pubkey();
    let funding = tx(vec![foreign(33)], vec![explicit(10_000_000, a0)]);
    chain.confirm(&funding, 2);
    wollet
        .apply_update(chain.full_scan(&wollet).unwrap().unwrap())
        .unwrap();
    let params = Network::default_regtest().address_params();
    let someone = [0x00u8, 0x14]
        .into_iter()
        .chain([9u8; 20])
        .collect::<Vec<u8>>();
    let out = Address::from_script(&Script::from(someone), None, params).unwrap();
    let key_address = Address::from_script(&key_script(&key), None, params).unwrap();
    let steps: [(&str, &Address, u64); 3] = [
        ("a coin just scanned", &out, 1_000_000),
        ("the first send's unconfirmed change", &out, 2_000_000),
        ("a payment to the staking address", &key_address, 3_000_000),
    ];
    for (what, to, amount) in steps {
        let mut pset = lwk_wollet::TxBuilder::new(Network::default_regtest())
            .add_explicit_recipient(to, amount, asset())
            .unwrap()
            .finish(&wollet)
            .unwrap();
        let read = wollet
            .get_details(&pset)
            .unwrap_or_else(|e| panic!("{what}: {e}"));
        assert!(read.balance.balances.get(&asset()).unwrap() < &0, "{what}");
        assert!(
            pset.inputs().iter().all(|i| !i.bip32_derivation.is_empty()),
            "{what}: built with the wallet's origins"
        );
        assert!(signer.sign(&mut pset).unwrap() > 0, "{what}");
        let sent = wollet.finalize(&mut pset).unwrap();
        wollet.apply_transaction(sent).unwrap();
    }
    // Everything, the unconfirmed key coin included.
    let mut drain = lwk_wollet::TxBuilder::new(Network::default_regtest())
        .drain_lbtc_wallet()
        .drain_lbtc_to(out.clone())
        .finish(&wollet)
        .unwrap();
    let key_coin = wollet
        .staking_key_coins()
        .unwrap()
        .into_iter()
        .map(|u| u.outpoint)
        .next()
        .expect("the payment's key coin");
    assert!(drain
        .inputs()
        .iter()
        .any(|i| i.previous_outpoint() == key_coin));
    wollet
        .get_details(&drain)
        .unwrap_or_else(|e| panic!("the drain: {e}"));
    assert!(signer.sign(&mut drain).unwrap() > 0);
}

/// Every refusal the reading makes for an input whose coin the wallet does not
/// hold holds for one whose coin it does: a peg-in, and an issuance or
/// reissuance whose amount or token amount is hidden (a signature commits to
/// them while the reading cannot say what they are). At a held descriptor coin
/// and a held staking-key coin (refused, by the same refusal, and refused by
/// the signing-approval reading too), and at a coin paid to the wallet's
/// address but not scanned yet (refused); each with the key origins the wallet
/// adds and without.
#[test]
fn every_refusal_holds_for_a_held_coin_as_for_an_unheld_one() {
    use elements::confidential::{Value, ValueBlindingFactor};
    use elements::secp256k1_zkp::{Generator, Secp256k1, Tweak, ZERO_TWEAK};

    let (_, desc, key) = parts();
    let mut wollet = keyed(&desc, &key);
    let mut chain = Mock::at(1);
    let a0 = wollet.address(Some(0)).unwrap().address().script_pubkey();
    let a1 = wollet.address(Some(1)).unwrap().address().script_pubkey();
    let held_desc = tx(vec![foreign(51)], vec![explicit(100_000, a0)]);
    let held_key = tx(vec![foreign(52)], vec![explicit(100_000, key_script(&key))]);
    chain.confirm(&held_desc, 2);
    chain.confirm(&held_key, 3);
    wollet
        .apply_update(chain.full_scan(&wollet).unwrap().unwrap())
        .unwrap();
    let unheld = tx(vec![foreign(53)], vec![explicit(100_000, a1)]);

    let secp = Secp256k1::new();
    let hidden = Value::new_confidential(
        &secp,
        1_000_000,
        Generator::new_unblinded(&secp, asset().into_tag()),
        ValueBlindingFactor::from_slice(&[3; 32]).unwrap(),
    )
    .commitment()
    .unwrap();
    let issue = |i: &mut Input| {
        i.issuance_asset_entropy = Some([0; 32]);
        i.issuance_blinding_nonce = Some(ZERO_TWEAK);
        i.issuance_value_amount = Some(1_000_000);
    };
    type Defect = Box<dyn Fn(&mut Input)>;
    let defects: Vec<(&str, Defect, &str)> = vec![
        (
            "a peg-in",
            Box::new(|i: &mut Input| i.previous_output_index |= 1 << 30),
            "pegin",
        ),
        (
            "an issuance with a hidden amount",
            Box::new(move |i: &mut Input| {
                issue(i);
                i.issuance_value_comm = Some(hidden);
            }),
            "blinded issuance",
        ),
        (
            "an issuance with a hidden token amount",
            Box::new(move |i: &mut Input| {
                issue(i);
                i.issuance_inflation_keys = Some(1);
                i.issuance_inflation_keys_comm = Some(hidden);
            }),
            "blinded issuance",
        ),
        (
            "a reissuance with a hidden amount",
            Box::new(move |i: &mut Input| {
                issue(i);
                i.issuance_blinding_nonce = Some(Tweak::from_slice(&[1; 32]).unwrap());
                i.issuance_value_comm = Some(hidden);
            }),
            "blinded issuance",
        ),
    ];
    let coins = [
        ("a held descriptor coin", &held_desc, true),
        ("a held staking-key coin", &held_key, true),
        ("a coin paid to the wallet, not scanned yet", &unheld, false),
    ];
    let mut broken = vec![];
    for (coin_name, paying, held) in coins {
        for (defect_name, defect, words) in &defects {
            for with_origins in [false, true] {
                let mut pset = PartiallySignedTransaction::new_v2();
                let mut input = Input::from_prevout(OutPoint::new(paying.txid(), 0));
                input.witness_utxo = Some(paying.output[0].clone());
                pset.add_input(input);
                pset.add_output(Output::new_explicit(
                    Script::from(vec![0x51]),
                    99_000,
                    asset(),
                    None,
                ));
                pset.add_output(Output::new_explicit(Script::new(), 1_000, asset(), None));
                if with_origins {
                    wollet.add_details(&mut pset).unwrap();
                }
                defect(&mut pset.inputs_mut()[0]);
                let what = format!("{coin_name}, {defect_name}, origins {with_origins}");
                match wollet.get_details(&pset) {
                    Ok(d) => broken.push(format!("{what}: read {:?}", d.balance.balances)),
                    Err(e) if held && !e.to_string().contains(words) => {
                        broken.push(format!("{what}: refused otherwise: {e}"))
                    }
                    Err(_) => {}
                }
                if held && wollet.signing_scope(&pset, &[]).is_ok() {
                    broken.push(format!("{what}: the signing-approval reading took it"));
                }
            }
        }
    }
    assert!(broken.is_empty(), "{broken:#?}");
}

/// A site's PSET spending a coin at the staking key is in the scope of the
/// signing-approval reading: the coin is the wallet's, read at its record,
/// and `own_inputs` names it. A wallet built without the key has no input of
/// its own in that PSET.
#[test]
fn a_site_pset_spending_a_staking_key_coin_is_in_scope() {
    let (_, desc, key) = parts();
    let mut wollet = keyed(&desc, &key);
    let funding = tx(vec![foreign(54)], vec![explicit(1_000, key_script(&key))]);
    wollet.apply_transaction(funding.clone()).unwrap();
    let coin = OutPoint::new(funding.txid(), 0);
    let mut pset = PartiallySignedTransaction::new_v2();
    let mut input = Input::from_prevout(coin);
    input.witness_utxo = Some(funding.output[0].clone());
    pset.add_input(input);
    pset.add_output(Output::new_explicit(
        Script::from(vec![0x51]),
        900,
        asset(),
        None,
    ));
    pset.add_output(Output::new_explicit(Script::new(), 100, asset(), None));

    let scope = wollet
        .signing_scope(&pset, &[])
        .expect("the key's coin is the wallet's own");
    assert_eq!(scope.signed.len(), 1);
    assert_eq!(scope.signed[0].outpoint, coin);
    assert_eq!(scope.signed[0].value, 1_000);
    assert_eq!(scope.balance.get(&asset()), Some(&-1_000));
    assert_eq!(wollet.own_inputs(&pset).unwrap(), vec![0]);
    let plain = WolletBuilder::new(Network::default_regtest(), desc)
        .build()
        .unwrap();
    assert_eq!(
        plain.signing_scope(&pset, &[]).unwrap_err(),
        lwk_wollet::ScopeRefusal::NoOwnInput
    );
}

/// What the reading shows as the wallet's is what the kit's signers sign, at
/// the staking key (`m/2/0`): the software signer, the raw-secret signer with
/// the key's secret, and the software signer limited to what `own_inputs`
/// and `signing_scope` name. The key is recognised by its fingerprint and by
/// itself (its script is the wallet's), so the key under a foreign
/// fingerprint in a script anyone can spend is refused, not shown as
/// nobody's; and nothing the reading shows as nobody's is signed.
#[test]
fn every_signer_signs_only_what_the_reading_covers_at_the_staking_key() {
    use elements::bitcoin::bip32::Fingerprint;
    use lwk_signer::sign_with_seckey;

    let (signer, desc, key) = parts();
    let mut wollet = keyed(&desc, &key);
    let held = tx(vec![foreign(55)], vec![explicit(30_000, key_script(&key))]);
    wollet.apply_transaction(held.clone()).unwrap();
    let at = DerivationPath::from_str("m/2/0").unwrap();
    let pk = elements::bitcoin::PublicKey::new(signer.derive_xpub(&at).unwrap().public_key);
    let secret = signer.derive_xprv(&at).unwrap().private_key;
    let fp = signer.fingerprint();
    let foreign_fp = Fingerprint::from_hex("42424242").unwrap();
    let anyone = Script::from(vec![0x51]);
    let checksig = elements::script::Builder::new()
        .push_key(&pk)
        .push_opcode(elements::opcodes::all::OP_CHECKSIG)
        .into_script();
    let params = &elements::AddressParams::ELEMENTS;
    let wsh = Address::p2wsh(&checksig, None, params).script_pubkey();

    let one = |outpoint: OutPoint, coin: TxOut, origin: Fingerprint, ws: Option<Script>| {
        let mut pset = PartiallySignedTransaction::new_v2();
        let mut input = Input::from_prevout(outpoint);
        input.witness_utxo = Some(coin);
        input.witness_script = ws;
        input.bip32_derivation.insert(pk, (origin, at.clone()));
        pset.add_input(input);
        pset.add_output(Output::new_explicit(
            Script::from(vec![0x52]),
            29_000,
            asset(),
            None,
        ));
        pset.add_output(Output::new_explicit(Script::new(), 1_000, asset(), None));
        pset
    };
    let unheld = OutPoint::new(Txid::from_byte_array([56; 32]), 0);
    #[rustfmt::skip]
    let cases = [
        ("the held key coin, as the wallet describes it", one(OutPoint::new(held.txid(), 0), held.output[0].clone(), fp, None), "mine", 1, 1),
        ("the key under its fingerprint, in a script anyone can spend", one(unheld, explicit(30_000, anyone.clone()), fp, None), "refused", 1, 0),
        ("the key at its path under a foreign fingerprint, in a script anyone can spend", one(unheld, explicit(30_000, anyone.clone()), foreign_fp, None), "refused", 0, 0),
        ("the key under a foreign fingerprint, in a P2WSH that checks it", one(unheld, explicit(30_000, wsh.clone()), foreign_fp, Some(checksig.clone())), "refused", 0, 1),
    ];
    let mut broken = vec![];
    for (what, pset, want, want_sw, want_raw) in cases {
        let reading = match wollet.get_details(&pset) {
            Err(_) => "refused",
            Ok(d) if d.balance.balances.is_empty() => "nobody's",
            Ok(_) => "mine",
        };
        let sw = signer.sign(&mut pset.clone()).unwrap();
        let raw = sign_with_seckey(secret, &mut pset.clone()).unwrap();
        let own = match wollet.own_inputs(&pset) {
            Ok(only) => signer
                .sign_filtered(&mut pset.clone(), Some(&only), None)
                .unwrap(),
            Err(_) => 0,
        };
        let scoped = match wollet.signing_scope(&pset, &[]) {
            Ok(scope) => {
                let only: Vec<usize> = scope.signed.iter().map(|c| c.index).collect();
                signer
                    .sign_filtered(&mut pset.clone(), Some(&only), None)
                    .unwrap()
            }
            Err(_) => 0,
        };
        if reading == "nobody's" && sw + raw + own + scoped > 0 {
            broken.push(format!(
                "{what}: nobody's, signed {sw}/{raw}/{own}/{scoped}"
            ));
        }
        if (reading, sw, raw) != (want, want_sw, want_raw) {
            broken.push(format!(
                "{what}: {:?}, expected {:?}",
                (reading, sw, raw),
                (want, want_sw, want_raw)
            ));
        }
    }
    assert!(broken.is_empty(), "{broken:#?}");
}

/// With a 2-of-2 descriptor over two accounts of the same seed, a stranger's
/// key paired with the wallet's fingerprint and one account's path reads as
/// nobody's (not refused with InputOwnKeyNotOwnScript) and adds 0 signatures,
/// while the wallet's own 2-of-2 input still reads as its own and is signed by
/// both accounts.
#[test]
fn two_accounts_of_one_seed_stranger_key_reads_as_nobodys() {
    use elements::bitcoin::secp256k1::{PublicKey, Secp256k1, SecretKey};

    let (signer, _, _) = parts();
    let fp = signer.fingerprint();
    let xpub0 = signer
        .derive_xpub(&DerivationPath::from_str("m/84'/1'/0'").unwrap())
        .unwrap();
    let xpub1 = signer
        .derive_xpub(&DerivationPath::from_str("m/84'/1'/1'").unwrap())
        .unwrap();
    let desc_str = format!(
        "ct(slip77(0000000000000000000000000000000000000000000000000000000000000001),elwsh(multi(2,[{fp}/84'/1'/0']{xpub0}/<0;1>/*,[{fp}/84'/1'/1']{xpub1}/<0;1>/*)))"
    );
    let desc = WolletDescriptor::from_str(&desc_str).unwrap();
    let mut wollet = WolletBuilder::new(Network::default_regtest(), desc)
        .build()
        .unwrap();

    let own_spk = wollet.address(Some(0)).unwrap().address().script_pubkey();
    let held = tx(vec![foreign(70)], vec![explicit(30_000, own_spk)]);
    let mut chain = Mock::at(1);
    chain.confirm(&held, 2);
    wollet
        .apply_update(chain.full_scan(&wollet).unwrap().unwrap())
        .unwrap();

    // 1. Stranger's input carrying a stranger's key beside our fingerprint and
    //    account 1's path under a signature-requiring P2WPKH script: account 1
    //    derives a different key, so account 0 must not claim it and SwSigner
    //    adds 0 signatures.
    let secp = Secp256k1::new();
    let params = &elements::AddressParams::ELEMENTS;
    let acct1_leaf_path = DerivationPath::from_str("m/84'/1'/1'/0/0").unwrap();
    let stranger_sk = SecretKey::from_slice(&[0x77; 32]).unwrap();
    let stranger_pk =
        elements::bitcoin::PublicKey::new(PublicKey::from_secret_key(&secp, &stranger_sk));
    let stranger_p2wpkh = Address::p2wpkh(&stranger_pk, None, params).script_pubkey();
    let mut stranger_pset = PartiallySignedTransaction::new_v2();
    let mut stranger_in = Input::from_prevout(OutPoint::new(Txid::from_byte_array([71; 32]), 0));
    stranger_in.witness_utxo = Some(explicit(30_000, stranger_p2wpkh));
    stranger_in
        .bip32_derivation
        .insert(stranger_pk, (fp, acct1_leaf_path.clone()));
    stranger_pset.add_input(stranger_in);
    stranger_pset.add_output(Output::new_explicit(
        Script::from(vec![0x52]),
        29_000,
        asset(),
        None,
    ));
    stranger_pset.add_output(Output::new_explicit(Script::new(), 1_000, asset(), None));

    let details = wollet.get_details(&stranger_pset).unwrap();
    assert!(
        details.balance.balances.is_empty(),
        "stranger's input should read as nobody's, got {:?}",
        details.balance.balances
    );
    assert_eq!(signer.sign(&mut stranger_pset.clone()).unwrap(), 0);

    // 1b. Positive security control: under an equivalent P2WPKH script with the
    //     seed's REAL account 1 key at the same path, SwSigner signs it (1 sig)
    //     and Wollet::get_details refuses it (InputOwnKeyNotOwnScript).
    let real_acct1_pk =
        elements::bitcoin::PublicKey::new(signer.derive_xpub(&acct1_leaf_path).unwrap().public_key);
    let real_acct1_p2wpkh = Address::p2wpkh(&real_acct1_pk, None, params).script_pubkey();
    let mut real_foreign_pset = PartiallySignedTransaction::new_v2();
    let mut real_foreign_in =
        Input::from_prevout(OutPoint::new(Txid::from_byte_array([72; 32]), 0));
    real_foreign_in.witness_utxo = Some(explicit(30_000, real_acct1_p2wpkh));
    real_foreign_in
        .bip32_derivation
        .insert(real_acct1_pk, (fp, acct1_leaf_path));
    real_foreign_pset.add_input(real_foreign_in);
    real_foreign_pset.add_output(Output::new_explicit(
        Script::from(vec![0x52]),
        29_000,
        asset(),
        None,
    ));
    real_foreign_pset.add_output(Output::new_explicit(Script::new(), 1_000, asset(), None));

    let err = wollet
        .get_details(&real_foreign_pset)
        .unwrap_err()
        .to_string();
    assert!(
        err.contains("not in this wallet's records")
            || err.contains("not one of this wallet's scripts"),
        "expected refusal for real account-1 key on foreign script, got: {err}"
    );
    assert!(matches!(
        lwk_common::pset_balance_with(
            &real_foreign_pset,
            wollet.wollet_descriptor().ct_descriptor().unwrap(),
            &elements::AddressParams::ELEMENTS,
            &|_| false,
            &|_| None,
            true,
            false,
        ),
        Err(lwk_common::Error::InputOwnKeyNotOwnScript { idx: 0 })
    ));
    assert_eq!(signer.sign(&mut real_foreign_pset.clone()).unwrap(), 1);

    // 2. The wallet's own 2-of-2 input still reads as its own and is signed by
    //    both accounts of the seed.
    let mut own_pset = PartiallySignedTransaction::new_v2();
    let mut own_in = Input::from_prevout(OutPoint::new(held.txid(), 0));
    own_in.witness_utxo = Some(held.output[0].clone());
    own_pset.add_input(own_in);
    own_pset.add_output(Output::new_explicit(
        Script::from(vec![0x52]),
        29_000,
        asset(),
        None,
    ));
    own_pset.add_output(Output::new_explicit(Script::new(), 1_000, asset(), None));
    wollet.add_details(&mut own_pset).unwrap();

    let own_details = wollet.get_details(&own_pset).unwrap();
    assert_eq!(own_details.balance.balances.get(&asset()), Some(&-30_000));
    assert_eq!(signer.sign(&mut own_pset).unwrap(), 2);
}
