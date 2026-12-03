//! Sends of a whole balance, and the coins a send spends, against a real
//! `sequentiad`.
//!
//! Each test starts a proof-of-stake `sequentiad` on a fresh `elementsregtest`
//! chain, funds two kit wallets from the genesis output, puts the node on its
//! default relay policy, and has the node accept and mine what the kit builds:
//!
//! - `drain_of_a_confidential_coin_balances`: a coin whose blinding factors do
//!   not cancel (the change of a send that spent a coin received in the kit's
//!   swap, and a coin received beside another blinded output) drained in full
//!   to an address in the clear. Every output of such a drain is explicit, so
//!   the transaction needs a blinded output to carry the inputs' blinding, or
//!   the node refuses it with `bad-txns-in-ne-out`.
//! - `max_send_leaves_no_dust`: the whole balance sent, paying the fee in the
//!   same asset, with the amount lowered by the shortfall the builder reports.
//!   The remainder of 1 atom is paid as fee; no change output is made.
//! - `send_spends_only_the_coins_it_needs`: a small send from a wallet holding
//!   several coins spends one, an explicit coin before a confidential one.
//!
//! Needs `SEQUENTIAD_EXEC` (or `ELEMENTSD_EXEC`) pointing at a `sequentiad`.
//! Ports come from `TEST_RUNNER_PORT_MIN` when it is set:
//!
//! ```text
//! SEQUENTIAD_EXEC=/path/to/sequentiad \
//!   cargo test -p lwk_wollet --features sequentia --test sequentia_drain -- --nocapture
//! ```

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::str::FromStr;
use std::time::{Duration, Instant};

use elements::bitcoin::bip32::ChildNumber;
use elements::confidential::{Asset, Nonce, Value};
use elements::encode::serialize;
use elements::hashes::Hash as _;
use elements::hex::ToHex;
use elements::secp256k1_zkp::Secp256k1;
use elements::{
    Address, AssetId, BlockExtData, BlockHash, BlockHeader, LockTime, OutPoint, Script, Sequence,
    Transaction, TxIn, TxInWitness, TxMerkleNode, TxOut, TxOutWitness, Txid,
};
use lwk_common::{DescriptorBlindingKey, ElementsParamsBuilder, Network, Signer as _, Singlesig};
use lwk_signer::SwSigner;
use lwk_wollet::clients::LastUnused;
use lwk_wollet::{
    Chain, DownloadTxResult, LiquidexProposal, TxBuilder, Update, WalletTxOut, Wollet,
    WolletBuilder, WolletDescriptor,
};
use serde_json::{json, Value as Json};

const COIN: u64 = 100_000_000;
/// The node's floor: its default minimum relay fee, atoms per 1000 vbytes.
const FLOOR_FEE_RATE: f32 = 100.0;
/// Published test mnemonics: the wallets hold nothing outside these tests.
const MNEMONIC_A: &str =
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
const MNEMONIC_B: &str =
    "legal winner thank year wave sausage worth useful legal winner thank yellow";

/// One `sequentiad` on a fresh proof-of-stake `elementsregtest` chain,
/// stopped and its data deleted on drop.
struct Node {
    exe: PathBuf,
    child: Child,
    port: u16,
    dir: PathBuf,
    chain_args: Vec<String>,
}

/// A free local port: from `TEST_RUNNER_PORT_MIN` upwards when it is set,
/// so test runs sharing a machine can keep to their own ranges.
fn free_port() -> u16 {
    use std::sync::atomic::{AtomicU16, Ordering};
    static NEXT: AtomicU16 = AtomicU16::new(0);
    let Some(min) = std::env::var("TEST_RUNNER_PORT_MIN")
        .ok()
        .and_then(|v| v.parse::<u16>().ok())
    else {
        return TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
    };
    let _ = NEXT.compare_exchange(0, min, Ordering::SeqCst, Ordering::SeqCst);
    loop {
        let port = NEXT.fetch_add(1, Ordering::SeqCst);
        assert!(port < min.saturating_add(2_000), "no free port above {min}");
        if TcpListener::bind(("127.0.0.1", port)).is_ok() {
            return port;
        }
    }
}

fn spawn(exe: &Path, dir: &Path, port: u16, args: &[String]) -> Child {
    Command::new(exe)
        .args([
            "-chain=elementsregtest".to_string(),
            format!("-datadir={}", dir.display()),
            format!("-rpcport={port}"),
            format!("-port={}", free_port()),
            "-listen=0".into(),
            "-server".into(),
            "-printtoconsole=0".into(),
            "-rpcuser=u".into(),
            "-rpcpassword=p".into(),
            "-txindex=1".into(),
            "-par=1".into(),
            "-persistmempool=0".into(),
        ])
        .args(args)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap()
}

impl Node {
    fn start(name: &str, chain_args: Vec<String>) -> Node {
        let exe = std::env::var("SEQUENTIAD_EXEC")
            .or_else(|_| std::env::var("ELEMENTSD_EXEC"))
            .expect("sequentia_drain needs SEQUENTIAD_EXEC set to a sequentiad binary");
        let exe = PathBuf::from(exe);
        let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(name);
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let port = free_port();
        let mut args = chain_args.clone();
        args.push("-acceptnonstdtxn=1".into());
        let child = spawn(&exe, &dir, port, &args);
        let node = Node {
            exe,
            child,
            port,
            dir,
            chain_args,
        };
        node.wait_ready();
        node
    }

    /// Restart on the same chain under the default relay policy.
    fn restart_with_default_policy(&mut self) {
        self.stop();
        self.port = free_port();
        self.child = spawn(&self.exe, &self.dir, self.port, &self.chain_args);
        self.wait_ready();
    }

    fn wait_ready(&self) {
        let t0 = Instant::now();
        while self.try_rpc("getblockcount", json!([])).is_err() {
            assert!(
                t0.elapsed() < Duration::from_secs(60),
                "sequentiad did not answer"
            );
            std::thread::sleep(Duration::from_millis(200));
        }
    }

    fn stop(&mut self) {
        let _ = self.try_rpc("stop", json!([]));
        let t0 = Instant::now();
        while t0.elapsed() < Duration::from_secs(60) {
            if let Ok(Some(_)) = self.child.try_wait() {
                return;
            }
            std::thread::sleep(Duration::from_millis(200));
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
    }

    fn try_rpc(&self, method: &str, params: Json) -> Result<Json, String> {
        let body =
            json!({"jsonrpc": "1.0", "id": 1, "method": method, "params": params}).to_string();
        let mut s = TcpStream::connect(("127.0.0.1", self.port)).map_err(|e| e.to_string())?;
        // "u:p", the test node's own credentials.
        let req = format!(
            "POST / HTTP/1.0\r\nHost: 127.0.0.1\r\nAuthorization: Basic dTpw\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
            body.len(),
            body
        );
        s.write_all(req.as_bytes()).map_err(|e| e.to_string())?;
        let mut resp = String::new();
        s.read_to_string(&mut resp).map_err(|e| e.to_string())?;
        let body = resp.split("\r\n\r\n").nth(1).ok_or("no body")?;
        let v: Json = serde_json::from_str(body).map_err(|e| format!("{e}: {resp}"))?;
        if !v["error"].is_null() {
            return Err(v["error"].to_string());
        }
        Ok(v["result"].clone())
    }

    fn rpc(&self, method: &str, params: Json) -> Json {
        self.try_rpc(method, params)
            .unwrap_or_else(|e| panic!("{method}: {e}"))
    }

    /// Mine one block from the mempool. Returns the ids of the transactions
    /// it carries.
    fn produce(&self) -> Vec<Txid> {
        let r = self.rpc("generatetodescriptor", json!([1, "raw(51)"]));
        let hash = r[0].as_str().unwrap().to_string();
        self.rpc("getblock", json!([hash, 1]))["tx"]
            .as_array()
            .unwrap()
            .iter()
            .map(|t| Txid::from_str(t.as_str().unwrap()).unwrap())
            .collect()
    }

    fn try_send(&self, tx: &Transaction) -> Result<Txid, String> {
        self.try_rpc("sendrawtransaction", json!([hex_of(tx)]))
            .map(|v| Txid::from_str(v.as_str().unwrap()).unwrap())
    }

    /// Mine `tx` by itself in a block, past the mempool's policy, and return
    /// the node's verdict on the block: `None` when it was connected.
    fn mine_directly(&self, tx: &Transaction) -> Option<String> {
        match self.try_rpc("generateblock", json!(["raw(51)", [hex_of(tx)]])) {
            Ok(_) => None,
            Err(e) => Some(e),
        }
    }

    /// The mempool's verdict on `tx` under the node's relay policy: `None`
    /// when it would be accepted.
    fn mempool_verdict(&self, tx: &Transaction) -> Option<String> {
        let v = self.rpc("testmempoolaccept", json!([[hex_of(tx)]]));
        if v[0]["allowed"] == json!(true) {
            None
        } else {
            Some(v[0]["reject-reason"].to_string())
        }
    }
}

impl Drop for Node {
    fn drop(&mut self) {
        self.stop();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn explicit(asset: AssetId, value: u64, spk: Script) -> TxOut {
    TxOut {
        asset: Asset::Explicit(asset),
        value: Value::Explicit(value),
        nonce: Nonce::Null,
        script_pubkey: spk,
        witness: TxOutWitness::default(),
    }
}

fn hex_of(tx: &Transaction) -> String {
    serialize(tx).to_hex()
}

/// The chain's options: blocks need no signature, the genesis output is
/// spendable, and addresses are in the clear by default, as on Sequentia.
fn chain_args() -> Vec<String> {
    [
        "-initialfreecoins=2100000000000000",
        "-anyonecanspendaremine=0",
        "-con_blocksubsidy=0",
        "-con_connect_genesis_outputs=1",
        "-validatepegin=0",
        "-con_default_blinded_addresses=0",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect()
}

/// A kit wallet on the node's chain.
struct Kit {
    network: Network,
    signer: SwSigner,
    wollet: Wollet,
}

impl Kit {
    fn new(node: &Node, mnemonic: &str) -> Kit {
        let asset = AssetId::from_str(
            node.rpc("getsidechaininfo", json!([]))["pegged_asset"]
                .as_str()
                .unwrap(),
        )
        .unwrap();
        let genesis =
            BlockHash::from_str(node.rpc("getblockhash", json!([0])).as_str().unwrap()).unwrap();
        let network = Network::CustomElements(
            ElementsParamsBuilder::new()
                .with_policy_asset(asset)
                .with_genesis_hash(genesis)
                .build()
                .unwrap(),
        );
        let signer = SwSigner::new(mnemonic, false).unwrap();
        let desc =
            lwk_common::singlesig_desc(&signer, Singlesig::Wpkh, DescriptorBlindingKey::Slip77)
                .unwrap();
        let mut wollet = WolletBuilder::new(network, WolletDescriptor::from_str(&desc).unwrap())
            .build()
            .unwrap();
        register_scripts(&mut wollet);
        Kit {
            network,
            signer,
            wollet,
        }
    }

    fn asset(&self) -> AssetId {
        *self.network.policy_asset()
    }

    /// The wallet's confidential receiving address at `index`.
    fn confidential(&self, index: u32) -> Address {
        self.wollet.address(Some(index)).unwrap().address().clone()
    }

    /// The same address in the clear.
    fn clear(&self, index: u32) -> Address {
        self.confidential(index).to_unconfidential()
    }

    /// A builder at the floor fee rate, sizing a transaction as a Sequentia
    /// node does: no chain of its accepts the discount for confidential
    /// transactions.
    fn builder(&self) -> TxBuilder {
        TxBuilder::new(self.network)
            .fee_rate(Some(FLOOR_FEE_RATE))
            .disable_ct_discount()
    }

    fn sign(&self, mut pset: elements::pset::PartiallySignedTransaction) -> Transaction {
        self.signer.sign(&mut pset).unwrap();
        self.wollet.finalize(&mut pset).unwrap()
    }

    /// Build, sign and finalize.
    fn tx(&self, builder: TxBuilder) -> Transaction {
        self.sign(builder.finish(&self.wollet).unwrap())
    }

    fn coins(&self, asset: AssetId) -> Vec<WalletTxOut> {
        self.wollet
            .utxos()
            .unwrap()
            .into_iter()
            .filter(|u| u.unblinded.asset == asset)
            .collect()
    }

    fn balance(&self, asset: AssetId) -> u64 {
        self.coins(asset).iter().map(|u| u.unblinded.value).sum()
    }
}

/// Whether a coin's commitment is its value in the clear: `value * abf + vbf`
/// is zero, so it balances explicit outputs on its own.
fn blinding_cancels(u: &WalletTxOut) -> bool {
    use elements::confidential::{AssetBlindingFactor, ValueBlindingFactor};
    let s = &u.unblinded;
    let excess = ValueBlindingFactor::last(
        &Secp256k1::new(),
        0,
        AssetBlindingFactor::zero(),
        &[(s.value, s.asset_bf, s.value_bf)],
        &[],
    );
    excess == ValueBlindingFactor::zero()
}

fn is_confidential(u: &WalletTxOut) -> bool {
    u.unblinded.asset_bf != elements::confidential::AssetBlindingFactor::zero()
        || u.unblinded.value_bf != elements::confidential::ValueBlindingFactor::zero()
}

/// Teach the wallet its first scripts, which a scan of a blockchain backend
/// would; the test then hands it each transaction it makes or receives.
fn register_scripts(wollet: &mut Wollet) {
    let mut scripts = vec![];
    for i in 0..40u32 {
        let n = ChildNumber::from_normal_idx(i).unwrap();
        let external = wollet.address(Some(i)).unwrap().address().script_pubkey();
        let internal = wollet.change(Some(i)).unwrap().address().script_pubkey();
        scripts.push((Chain::External, n, external, None));
        scripts.push((Chain::Internal, n, internal, None));
    }
    let update = Update {
        version: 4,
        wollet_status: wollet.status(),
        new_txs: DownloadTxResult::default(),
        txid_height_new: vec![],
        txid_height_delete: vec![],
        timestamps: vec![],
        scripts_with_blinding_pubkey: scripts,
        // The wallet's own placeholder, which leaves its tip alone.
        tip: BlockHeader {
            version: 0,
            prev_blockhash: BlockHash::all_zeros(),
            merkle_root: TxMerkleNode::all_zeros(),
            time: 0,
            height: 0,
            ext: BlockExtData::default(),
            bitcoin_anchor: Some((0, BlockHash::all_zeros())),
        },
        unspent: vec![],
        last_unused: LastUnused::default(),
    };
    wollet.apply_update(update).unwrap();
}

/// A node on a fresh chain under its default relay policy, and two kit
/// wallets: `a` funded with an explicit coin for each of `a_coins`, `b` with
/// one explicit coin of 200.
fn setup(name: &str, a_coins: &[u64]) -> (Node, Kit, Kit) {
    let mut node = Node::start(name, chain_args());
    let mut a = Kit::new(&node, MNEMONIC_A);
    let mut b = Kit::new(&node, MNEMONIC_B);
    node.produce();
    let genesis = node.rpc("getblock", json!([node.rpc("getblockhash", json!([0])), 2]));
    let (txid, vout, value) = genesis["tx"]
        .as_array()
        .unwrap()
        .iter()
        .flat_map(|tx| {
            tx["vout"].as_array().unwrap().iter().map(move |o| {
                (
                    tx["txid"].as_str().unwrap().to_string(),
                    o["n"].as_u64().unwrap() as u32,
                    o["scriptPubKey"]["hex"].as_str().unwrap().to_string(),
                    (o["value"].as_f64().unwrap_or(0.0) * COIN as f64).round() as u64,
                )
            })
        })
        .find(|(_, _, spk, v)| spk == "51" && *v > 0)
        .map(|(t, n, _, v)| (Txid::from_str(&t).unwrap(), n, v))
        .expect("an OP_TRUE genesis output");
    let asset = a.asset();
    let fee = 100_000;
    let mut output: Vec<TxOut> = a_coins
        .iter()
        .enumerate()
        .map(|(i, v)| explicit(asset, *v, a.clear(i as u32).script_pubkey()))
        .collect();
    output.push(explicit(asset, 200 * COIN, b.clear(0).script_pubkey()));
    let spent: u64 = output.iter().map(|o| o.value.explicit().unwrap()).sum();
    output.push(explicit(
        asset,
        value - spent - fee,
        Script::from(vec![0x51]),
    ));
    output.push(TxOut::new_fee(fee, asset));
    let tx = Transaction {
        version: 2,
        lock_time: LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint::new(txid, vout),
            is_pegin: false,
            script_sig: Script::new(),
            sequence: Sequence::from_consensus(0xffff_fffe),
            asset_issuance: Default::default(),
            witness: TxInWitness::default(),
        }],
        output,
    };
    let id = node.try_send(&tx).unwrap();
    assert!(node.produce().contains(&id));
    a.wollet.apply_transaction(tx.clone()).unwrap();
    b.wollet.apply_transaction(tx).unwrap();
    node.restart_with_default_policy();
    (node, a, b)
}

/// Send `tx` through the node's mempool, mine it, and hand it to `kits`.
fn mined(node: &Node, what: &str, tx: &Transaction, kits: &mut [&mut Kit]) {
    let id = node
        .try_send(tx)
        .unwrap_or_else(|e| panic!("{what}: refused: {e}"));
    assert!(node.produce().contains(&id), "{what} was not mined");
    for k in kits {
        k.wollet.apply_transaction(tx.clone()).unwrap();
    }
}

/// The node takes `tx` into its mempool under default relay policy, and into
/// a block of its own, which a consensus refusal could not hide behind relay
/// policy. The transaction is then in the chain, and handed to `kits`.
fn accepted(node: &Node, what: &str, tx: &Transaction, kits: &mut [&mut Kit]) {
    println!(
        "{what}: {} input(s), outputs {}",
        tx.input.len(),
        describe_outputs(tx)
    );
    if let Some(e) = node.mempool_verdict(tx) {
        panic!("{what}: refused by the mempool: {e}");
    }
    if let Some(e) = node.mine_directly(tx) {
        panic!("{what}: the block carrying it was refused: {e}");
    }
    println!("{what}: accepted by the mempool, and mined in a block of its own");
    for k in kits {
        k.wollet.apply_transaction(tx.clone()).unwrap();
    }
}

fn describe_outputs(tx: &Transaction) -> String {
    tx.output
        .iter()
        .map(|o| {
            let v = match o.value {
                Value::Explicit(v) => v.to_string(),
                _ => "confidential".into(),
            };
            let kind = if o.is_fee() {
                " (fee)"
            } else if o.script_pubkey.is_op_return() {
                " (OP_RETURN)"
            } else {
                ""
            };
            format!("{v}{kind}")
        })
        .collect::<Vec<_>>()
        .join(", ")
}

/// A drain of `coins` alone to `to`.
fn drain(kit: &Kit, coins: Vec<OutPoint>, to: &Address) -> Transaction {
    kit.tx(kit
        .builder()
        .set_wallet_utxos(coins)
        .drain_lbtc_wallet()
        .drain_lbtc_to(to.clone()))
}

/// A swap in the kit's own form: `maker` offers `amount` of a fresh asset it
/// issues to itself, for `price` of the policy asset paid to a confidential
/// address of its own, and `taker` takes the offer. Returns the maker's coin
/// of the policy asset that the swap paid.
fn swap(
    node: &Node,
    maker: &mut Kit,
    taker: &mut Kit,
    amount: u64,
    price: u64,
    index: u32,
) -> WalletTxOut {
    let policy = maker.asset();
    // The issuance spends an explicit coin of the maker's, and only that one,
    // so the coins of earlier cases stay unspent.
    let funding = maker
        .coins(policy)
        .into_iter()
        .find(|u| !is_confidential(u))
        .unwrap();
    let iss = maker.tx(maker
        .builder()
        .set_wallet_utxos(vec![funding.outpoint])
        .issue_asset(amount, Some(maker.confidential(index)), 0, None, None)
        .unwrap());
    mined(node, "issuance", &iss, &mut [&mut *maker]);
    let (asset, _) = iss.input[0].issuance_ids();
    let issued = maker.coins(asset).pop().unwrap();
    let mut make = maker
        .builder()
        .liquidex_make(
            issued.outpoint,
            &maker.confidential(index + 1),
            price,
            policy,
        )
        .unwrap()
        .finish(&maker.wollet)
        .unwrap();
    maker.signer.sign(&mut make).unwrap();
    let proposal = LiquidexProposal::from_pset(&make)
        .unwrap()
        .insecure_validate()
        .unwrap();
    let tx = taker.tx(taker.builder().liquidex_take(vec![proposal]).unwrap());
    mined(node, "swap", &tx, &mut [&mut *maker, &mut *taker]);
    let coin = maker
        .coins(policy)
        .into_iter()
        .find(|u| u.outpoint.txid == tx.txid())
        .unwrap();
    assert!(is_confidential(&coin));
    coin
}

#[test]
fn drain_of_a_confidential_coin_balances() {
    let (node, mut a, mut b) = setup("drain", &[50 * COIN]);
    let policy = a.asset();
    let mut cases: Vec<(&str, WalletTxOut)> = vec![];

    // The coin a swap paid to A.
    let s1 = swap(&node, &mut a, &mut b, 1000, 25_000_000, 6);
    cases.push(("the coin a swap paid", s1));

    // The confidential change of a send that spent such a coin: 0.01 to B in
    // the clear, the rest back to A.
    let s2 = swap(&node, &mut a, &mut b, 2000, 24_000_000, 8);
    let on_swap = a.tx(a
        .builder()
        .set_wallet_utxos(vec![s2.outpoint])
        .add_explicit_recipient(&b.clear(1), 1_000_000, policy)
        .unwrap());
    println!(
        "send on the swap's coin: outputs {}",
        describe_outputs(&on_swap)
    );
    mined(
        &node,
        "send on the swap's coin",
        &on_swap,
        &mut [&mut a, &mut b],
    );
    let change = a
        .coins(policy)
        .into_iter()
        .find(|u| u.outpoint.txid == on_swap.txid())
        .unwrap();
    assert!(is_confidential(&change));

    // An ordinary send from that change, leaving change, is accepted.
    let ordinary = a.tx(a
        .builder()
        .set_wallet_utxos(vec![change.outpoint])
        .add_explicit_recipient(&b.clear(2), 1_000_000, policy)
        .unwrap());
    let verdict = node.mempool_verdict(&ordinary);
    println!("an ordinary send from that change, with change: {verdict:?}");
    assert_eq!(verdict, None);
    cases.push(("the change of a send on a swap's coin", change));

    // Without a swap: a payment to A's confidential address made beside a
    // second blinded output, so A's coin is not the one that balanced it.
    let two = b.tx(b
        .builder()
        .add_recipient(&a.confidential(12), 30_000_000, policy)
        .unwrap()
        .add_recipient(&b.confidential(13), 20_000_000, policy)
        .unwrap());
    mined(
        &node,
        "payment beside a second blinded output",
        &two,
        &mut [&mut a, &mut b],
    );
    let paid = a
        .coins(policy)
        .into_iter()
        .find(|u| u.outpoint.txid == two.txid())
        .unwrap();
    assert!(is_confidential(&paid));
    cases.push(("a coin paid beside another blinded output", paid));

    // A payment to A's confidential address as the only blinded output.
    let one = b.tx(b
        .builder()
        .add_recipient(&a.confidential(14), 10_000_000, policy)
        .unwrap());
    mined(
        &node,
        "payment as the only blinded output",
        &one,
        &mut [&mut a, &mut b],
    );
    let alone = a
        .coins(policy)
        .into_iter()
        .find(|u| u.outpoint.txid == one.txid())
        .unwrap();
    assert!(is_confidential(&alone));
    cases.push(("a coin paid as the only blinded output", alone));

    // A control: A pays itself, from an explicit coin, to a confidential
    // address as the only blinded output. That output balanced the
    // transaction, so its blinding factors cancel and a drain of it needs no
    // blinded output.
    let explicit_coin = a
        .coins(policy)
        .into_iter()
        .find(|u| !is_confidential(u))
        .unwrap();
    let to_self = a.tx(a
        .builder()
        .set_wallet_utxos(vec![explicit_coin.outpoint])
        .add_recipient(&a.confidential(15), 5_000_000, policy)
        .unwrap());
    mined(
        &node,
        "payment to self as the only blinded output",
        &to_self,
        &mut [&mut a],
    );
    let balanced = a
        .coins(policy)
        .into_iter()
        .find(|u| u.outpoint.txid == to_self.txid() && is_confidential(u))
        .unwrap();
    cases.push(("a coin whose blinding factors cancel", balanced));

    // Each coin drained alone to an address of B's in the clear.
    let mut refused = vec![];
    for (i, (what, coin)) in cases.iter().enumerate() {
        let tx = drain(&a, vec![coin.outpoint], &b.clear(20 + i as u32));
        let mempool = node.mempool_verdict(&tx);
        let block = node.mine_directly(&tx);
        println!(
            "drain of {what} ({} atoms, blinding factors {}): outputs {}; mempool {mempool:?}; block {block:?}",
            coin.unblinded.value,
            if blinding_cancels(coin) { "cancel" } else { "do not cancel" },
            describe_outputs(&tx)
        );
        if mempool.is_some() || block.is_some() {
            refused.push(*what);
        } else {
            a.wollet.apply_transaction(tx.clone()).unwrap();
        }
    }
    assert!(refused.is_empty(), "drains refused: {refused:?}");

    // What is left, with one more coin whose blinding does not cancel, drained at once
    // through the mempool.
    let more = b.tx(b
        .builder()
        .add_recipient(&a.confidential(16), 30_000_000, policy)
        .unwrap()
        .add_recipient(&b.confidential(17), 20_000_000, policy)
        .unwrap());
    mined(
        &node,
        "a second payment beside another blinded output",
        &more,
        &mut [&mut a, &mut b],
    );
    assert!(a.coins(policy).iter().any(is_confidential));
    assert!(a.coins(policy).iter().any(|u| !is_confidential(u)));
    let all = a.tx(a.builder().drain_lbtc_wallet().drain_lbtc_to(b.clear(30)));
    assert_eq!(all.input.len(), a.coins(policy).len());
    accepted(
        &node,
        "drain of the whole wallet",
        &all,
        &mut [&mut a, &mut b],
    );
    assert_eq!(a.balance(policy), 0);
}

/// The largest send of the policy asset a wallet can make, found as a wallet's
/// Max finds it: ask for the whole balance and take off the shortfall the
/// builder reports, again while it reports one. Returns the transaction, the
/// number of shortfalls taken off, and whether the fee paid (plus the atom of
/// a blinded `OP_RETURN`, when the remainder carries the inputs' blinding) is
/// the shortfall taken off.
fn max_send(kit: &Kit, to: &Address) -> (Transaction, usize, bool) {
    let policy = kit.asset();
    let balance = kit.balance(policy);
    let build = |amount: u64| {
        kit.builder()
            .add_explicit_recipient(to, amount, policy)
            .unwrap()
            .finish(&kit.wollet)
    };
    let mut amount = balance;
    let mut tries = 0;
    let pset = loop {
        match build(amount) {
            Err(lwk_wollet::Error::InsufficientFunds { missing_sats, .. }) if tries < 4 => {
                amount -= missing_sats;
                tries += 1;
            }
            other => break other.unwrap(),
        }
    };
    let fee: u64 = pset
        .outputs()
        .iter()
        .filter(|o| o.script_pubkey.is_empty())
        .map(|o| o.amount.unwrap())
        .sum();
    let carrier: u64 = pset
        .outputs()
        .iter()
        .filter(|o| o.script_pubkey.is_op_return() && o.blinding_key.is_some())
        .map(|o| o.amount.unwrap())
        .sum();
    println!(
        "max: balance {balance}, shortfalls taken off {tries}, sent {amount}, fee {fee}, blinded OP_RETURN {carrier}"
    );
    (kit.sign(pset), tries, fee + carrier == balance - amount)
}

#[test]
fn max_send_leaves_no_dust() {
    for coins in [&[3 * COIN][..], &[COIN, 2 * COIN], &[COIN, COIN, COIN]] {
        let (node, mut a, mut b) = setup("max", coins);
        let (tx, tries, fee_is_shortfall) = max_send(&a, &b.clear(1));
        accepted(
            &node,
            &format!("max of {} coin(s)", coins.len()),
            &tx,
            &mut [&mut a, &mut b],
        );
        assert_eq!(tx.input.len(), coins.len());
        assert_eq!(
            tx.output.len(),
            2,
            "the payment and the fee: {}",
            describe_outputs(&tx)
        );
        assert_eq!(tries, 1, "one shortfall taken off is the Max");
        assert!(fee_is_shortfall, "the fee paid is the shortfall reported");
        assert_eq!(a.balance(a.asset()), 0);
    }

    // A balance holding a coin whose blinding does not cancel: the remainder that would have
    // been change carries that blinding instead.
    let (node, mut a, mut b) = setup("maxconf", &[COIN]);
    let policy = a.asset();
    let two = b.tx(b
        .builder()
        .add_recipient(&a.confidential(9), 30_000_000, policy)
        .unwrap()
        .add_recipient(&b.confidential(10), 20_000_000, policy)
        .unwrap());
    mined(
        &node,
        "payment beside a second blinded output",
        &two,
        &mut [&mut a, &mut b],
    );
    let (tx, tries, fee_is_shortfall) = max_send(&a, &b.clear(1));
    accepted(
        &node,
        "max of an explicit and a confidential coin",
        &tx,
        &mut [&mut a, &mut b],
    );
    assert_eq!(tx.input.len(), 2);
    assert_eq!(
        tx.output.len(),
        3,
        "payment, blinded OP_RETURN, fee: {}",
        describe_outputs(&tx)
    );
    assert_eq!(tries, 1);
    assert!(fee_is_shortfall);
    assert_eq!(a.balance(policy), 0);
}

#[test]
fn send_spends_only_the_coins_it_needs() {
    let (node, mut a, mut b) = setup(
        "select",
        &[COIN, 2 * COIN, 3 * COIN, 4 * COIN, 5 * COIN, 6 * COIN],
    );
    let policy = a.asset();
    let pay = |kit: &Kit, to: &Address, amount: u64| {
        kit.tx(kit
            .builder()
            .add_explicit_recipient(to, amount, policy)
            .unwrap())
    };

    // A small send from six coins spends one: the largest.
    let tx = pay(&a, &b.clear(1), COIN / 2);
    assert_eq!(tx.input.len(), 1);
    accepted(
        &node,
        "a small send from six coins",
        &tx,
        &mut [&mut a, &mut b],
    );
    assert_eq!(a.coins(policy).len(), 6, "five untouched and the change");

    // A confidential coin beside the explicit ones is left alone while explicit coins cover
    // the send, so the change stays in the clear.
    let two = b.tx(b
        .builder()
        .add_recipient(&a.confidential(9), 30 * COIN, policy)
        .unwrap()
        .add_recipient(&b.confidential(10), COIN, policy)
        .unwrap());
    mined(
        &node,
        "a confidential coin for A",
        &two,
        &mut [&mut a, &mut b],
    );
    let tx = pay(&a, &b.clear(2), COIN);
    assert_eq!(tx.input.len(), 1);
    assert!(
        tx.output.iter().all(|o| o.value.is_explicit()),
        "every output in the clear: {}",
        describe_outputs(&tx)
    );
    accepted(
        &node,
        "a send covered by an explicit coin",
        &tx,
        &mut [&mut a, &mut b],
    );

    // More than the explicit coins hold: the confidential coin joins, and the change is blinded.
    let explicit: u64 = a
        .coins(policy)
        .iter()
        .filter(|u| !is_confidential(u))
        .map(|u| u.unblinded.value)
        .sum();
    let tx = pay(&a, &b.clear(3), explicit + COIN);
    let n_explicit = a
        .coins(policy)
        .iter()
        .filter(|u| !is_confidential(u))
        .count();
    assert_eq!(tx.input.len(), n_explicit + 1);
    assert!(tx.output.iter().any(|o| !o.value.is_explicit()));
    accepted(
        &node,
        "a send needing the confidential coin",
        &tx,
        &mut [&mut a, &mut b],
    );
}
