//! Transaction sizes the kit computes, against the size a real `sequentiad`
//! gives the same transaction.
//!
//! A node takes a fee for a transaction's virtual size, the one
//! `decoderawtransaction` reports. The kit sizes the fees it builds from
//! `Transaction::weight`, so the two must agree byte for byte, or the fee comes
//! out short and the node refuses the transaction at the floor fee rate.
//!
//! `issuance_sizes_match_the_node` starts a proof-of-stake `sequentiad` on a
//! fresh `elementsregtest` chain, funds a kit wallet from the genesis output,
//! restarts the node on its default relay policy, and then, at the floor fee
//! rate (100 atoms per 1000 vbytes):
//!
//! - issues an asset with its reissuance token to explicit addresses;
//! - issues an asset with its reissuance token to confidential addresses;
//! - reissues the first asset;
//!
//! each built and signed by the kit, its weight and virtual size equal to the
//! node's, and mined in a block. It also has the node's own wallet issue an
//! asset with blinded amounts, and checks the kit's size of that one too.
//!
//! `explicit_transactions_pay_the_floor` builds explicit sends and issuances
//! of growing size at the floor fee rate, so their virtual sizes fall on every
//! side of the fee's rounding, and has the node accept and mine each one. A fee
//! sized from fewer bytes than the signed transaction has is refused there with
//! "min relay fee not met".
//!
//! Needs `SEQUENTIAD_EXEC` (or `ELEMENTSD_EXEC`) pointing at a `sequentiad`.
//! Ports come from `TEST_RUNNER_PORT_MIN` when it is set:
//!
//! ```text
//! SEQUENTIAD_EXEC=/path/to/sequentiad \
//!   cargo test -p lwk_wollet --features sequentia --test sequentia_sizes -- --nocapture
//! ```
//!
//! Without it the test fails and says what it needs.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::str::FromStr;
use std::time::{Duration, Instant};

use elements::bitcoin::bip32::ChildNumber;
use elements::confidential::{Asset, Nonce, Value};
use elements::encode::{deserialize, serialize};
use elements::hashes::Hash as _;
use elements::hex::{FromHex, ToHex};
use elements::secp256k1_zkp::{PublicKey, Secp256k1, SecretKey};
use elements::{
    Address, AssetId, BlockExtData, BlockHash, BlockHeader, LockTime, OutPoint, Script, Sequence,
    Transaction, TxIn, TxInWitness, TxMerkleNode, TxOut, TxOutWitness, Txid,
};
use lwk_common::{DescriptorBlindingKey, ElementsParamsBuilder, Network, Signer as _, Singlesig};
use lwk_signer::SwSigner;
use lwk_wollet::clients::LastUnused;
use lwk_wollet::{
    Chain, DownloadTxResult, TxBuilder, Update, Wollet, WolletBuilder, WolletDescriptor,
};
use serde_json::{json, Value as Json};

const COIN: u64 = 100_000_000;
/// The node's floor: its default minimum relay fee, atoms per 1000 vbytes.
const FLOOR_FEE_RATE: f32 = 100.0;
/// A published test mnemonic: the wallet holds nothing outside this test.
const MNEMONIC: &str =
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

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
    /// Start on a fresh chain whose consensus options are `chain_args`, with
    /// non-standard transactions accepted so the genesis output can be spent.
    fn start(name: &str, chain_args: Vec<String>) -> Node {
        let exe = std::env::var("SEQUENTIAD_EXEC")
            .or_else(|_| std::env::var("ELEMENTSD_EXEC"))
            .expect("sequentia_sizes needs SEQUENTIAD_EXEC set to a sequentiad binary");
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
        while self.try_rpc("getblockcount", json!([]), None).is_err() {
            assert!(
                t0.elapsed() < Duration::from_secs(60),
                "sequentiad did not answer"
            );
            std::thread::sleep(Duration::from_millis(200));
        }
    }

    fn stop(&mut self) {
        let _ = self.try_rpc("stop", json!([]), None);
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

    fn try_rpc(&self, method: &str, params: Json, wallet: Option<&str>) -> Result<Json, String> {
        let body =
            json!({"jsonrpc": "1.0", "id": 1, "method": method, "params": params}).to_string();
        let path = wallet.map(|w| format!("/wallet/{w}")).unwrap_or("/".into());
        let mut s = TcpStream::connect(("127.0.0.1", self.port)).map_err(|e| e.to_string())?;
        // "u:p", the test node's own credentials.
        let req = format!(
            "POST {path} HTTP/1.0\r\nHost: 127.0.0.1\r\nAuthorization: Basic dTpw\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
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
        self.try_rpc(method, params, None)
            .unwrap_or_else(|e| panic!("{method}: {e}"))
    }

    fn wallet_rpc(&self, method: &str, params: Json) -> Json {
        self.try_rpc(method, params, Some("w"))
            .unwrap_or_else(|e| panic!("{method}: {e}"))
    }

    /// Produce one block as the chain's staker, from the mempool. Returns the
    /// ids of the transactions it carries.
    fn produce(&self, staker_wif: &str) -> Vec<Txid> {
        let r = self.rpc("generateposblock", json!([staker_wif]));
        let hash = BlockHash::from_str(r["hash"].as_str().unwrap()).unwrap();
        self.rpc("getblock", json!([hash.to_string(), 1]))["tx"]
            .as_array()
            .unwrap()
            .iter()
            .map(|t| Txid::from_str(t.as_str().unwrap()).unwrap())
            .collect()
    }

    fn send(&self, tx_hex: &str) -> Txid {
        Txid::from_str(
            self.rpc("sendrawtransaction", json!([tx_hex]))
                .as_str()
                .unwrap(),
        )
        .unwrap()
    }

    /// The node's weight and virtual size of `tx`.
    fn size_of(&self, tx: &Transaction) -> (usize, usize) {
        let d = self.rpc("decoderawtransaction", json!([hex_of(tx)]));
        (
            d["weight"].as_u64().unwrap() as usize,
            d["vsize"].as_u64().unwrap() as usize,
        )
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

fn decode(raw: &str) -> Transaction {
    deserialize(&Vec::<u8>::from_hex(raw).unwrap()).unwrap()
}

fn random_key() -> (SecretKey, Vec<u8>) {
    let mut bytes = [0u8; 32];
    rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut bytes);
    let sk = SecretKey::from_slice(&bytes).unwrap();
    let pk = PublicKey::from_secret_key(&Secp256k1::new(), &sk);
    (sk, pk.serialize().to_vec())
}

fn wif(sk: &SecretKey) -> String {
    let inner = elements::bitcoin::secp256k1::SecretKey::from_slice(&sk.secret_bytes()).unwrap();
    elements::bitcoin::PrivateKey::new(inner, elements::bitcoin::NetworkKind::Test).to_wif()
}

/// The chain's consensus options: one staker producing every block.
fn chain_args(producer_pub: &[u8]) -> Vec<String> {
    let mut args: Vec<String> = [
        "-con_pos=1",
        "-posvrf=1",
        "-posslotinterval=1",
        "-signblockscript=51",
        "-initialfreecoins=2100000000000000",
        "-anyonecanspendaremine=0",
        "-con_blocksubsidy=0",
        "-con_connect_genesis_outputs=1",
        "-validatepegin=0",
        "-con_default_blinded_addresses=0",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    args.push(format!("-staker={}:{}", producer_pub.to_hex(), COIN));
    args
}

/// A kit wallet on the node's chain.
struct Kit {
    network: Network,
    signer: SwSigner,
    wollet: Wollet,
}

impl Kit {
    fn new(node: &Node) -> Kit {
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
        let signer = SwSigner::new(MNEMONIC, false).unwrap();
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

    fn address(&self, index: u32) -> Address {
        self.wollet.address(Some(index)).unwrap().address().clone()
    }

    /// Build at the floor fee rate, sign and finalize.
    fn tx(&self, builder: TxBuilder) -> Transaction {
        let mut pset = builder
            .fee_rate(Some(FLOOR_FEE_RATE))
            .finish(&self.wollet)
            .unwrap();
        self.signer.sign(&mut pset).unwrap();
        self.wollet.finalize(&mut pset).unwrap()
    }

    fn applied(&mut self, tx: &Transaction) {
        self.wollet.apply_transaction(tx.clone()).unwrap();
    }
}

/// Teach the wallet its first scripts, which a scan of a blockchain backend
/// would; the test then hands it each transaction it makes or receives.
fn register_scripts(wollet: &mut Wollet) {
    let mut scripts = vec![];
    for i in 0..20u32 {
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
            pos_witness: None,
        },
        unspent: vec![],
        last_unused: LastUnused::default(),
    };
    wollet.apply_update(update).unwrap();
}

/// Fund the kit wallet, and an address of the node's own wallet `to_node`,
/// from the genesis output, then put the node on its default relay policy.
fn fund(node: &mut Node, kit: &mut Kit, producer_wif: &str, to_node: &str) {
    node.produce(producer_wif);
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
    let asset = kit.asset();
    let fee = 100_000;
    let each = 200 * COIN;
    let node_spk = Address::from_str(to_node).unwrap().script_pubkey();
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
        output: vec![
            explicit(asset, each, kit.address(0).script_pubkey()),
            explicit(asset, each, kit.address(1).script_pubkey()),
            explicit(asset, each, node_spk),
            explicit(asset, value - 3 * each - fee, Script::from(vec![0x51])),
            TxOut::new_fee(fee, asset),
        ],
    };
    let id = node.send(&hex_of(&tx));
    assert!(node.produce(producer_wif).contains(&id));
    kit.applied(&tx);
    node.restart_with_default_policy();
    // The node's wallet, unless the restart loaded it already.
    let _ = node.try_rpc("loadwallet", json!(["w"]), None);
}

/// The kit's weight and virtual size of `tx` equal the node's.
fn assert_sizes_match(node: &Node, what: &str, tx: &Transaction) {
    let kit = (tx.weight(), tx.vsize());
    let theirs = node.size_of(tx);
    println!(
        "{what}: kit weight {} vsize {}; node weight {} vsize {}",
        kit.0, kit.1, theirs.0, theirs.1
    );
    assert_eq!(
        kit, theirs,
        "{what}: the kit's (weight, vsize) differs from the node's"
    );
}

/// Send `tx` and mine it in the next block.
fn mined(node: &Node, kit: &mut Kit, producer_wif: &str, what: &str, tx: &Transaction) {
    let id = node.send(&hex_of(tx));
    assert!(
        node.produce(producer_wif).contains(&id),
        "{what} was not mined"
    );
    kit.applied(tx);
}

/// A node on a fresh chain with a wallet of its own, and a funded kit wallet.
fn funded(name: &str) -> (Node, Kit, String) {
    let (producer_sk, producer_pub) = random_key();
    let producer = wif(&producer_sk);
    let mut node = Node::start(name, chain_args(&producer_pub));
    node.rpc("createwallet", json!(["w"]));
    let node_address = node.wallet_rpc("getnewaddress", json!(["", "bech32"]));
    let node_address = node.wallet_rpc("getaddressinfo", json!([node_address]))["unconfidential"]
        .as_str()
        .unwrap()
        .to_string();
    let mut kit = Kit::new(&node);
    fund(&mut node, &mut kit, &producer, &node_address);
    (node, kit, producer)
}

#[test]
fn issuance_sizes_match_the_node() {
    let (node, mut kit, producer) = funded("sizes");

    // An issuance to explicit addresses: no confidential output, so no
    // discount applies and the builder's default is the network's size.
    let explicit_to = kit.address(2).to_unconfidential();
    let token_to = kit.address(3).to_unconfidential();
    let tx = kit.tx(TxBuilder::new(kit.network)
        .issue_asset(1_000_000, Some(explicit_to), 1, Some(token_to), None)
        .unwrap());
    assert!(tx.input[0].has_issuance());
    assert_sizes_match(&node, "issuance to explicit addresses", &tx);
    mined(
        &node,
        &mut kit,
        &producer,
        "issuance to explicit addresses",
        &tx,
    );
    let (asset, _token) = tx.input[0].issuance_ids();

    // An issuance to confidential addresses. The network counts a
    // confidential output at its full size, so the fee is sized without the
    // discount.
    let tx = kit.tx(TxBuilder::new(kit.network)
        .disable_ct_discount()
        .issue_asset(500_000, Some(kit.address(4)), 1, Some(kit.address(5)), None)
        .unwrap());
    assert!(tx.output.iter().any(|o| o.value.is_confidential()));
    assert_sizes_match(&node, "issuance to confidential addresses", &tx);
    mined(
        &node,
        &mut kit,
        &producer,
        "issuance to confidential addresses",
        &tx,
    );

    // A reissuance of the first asset, to an explicit address.
    let tx = kit.tx(TxBuilder::new(kit.network)
        .reissue_asset(
            asset,
            250_000,
            Some(kit.address(6).to_unconfidential()),
            None,
        )
        .unwrap());
    assert!(tx.input.iter().any(|i| i.has_issuance()));
    assert_sizes_match(&node, "reissuance", &tx);
    mined(&node, &mut kit, &producer, "reissuance", &tx);

    // The node's own wallet issues with blinded amounts; the kit must size
    // that transaction as the node does too.
    let r = node.wallet_rpc(
        "issueasset",
        json!({"assetamount": 10, "tokenamount": 1, "blind": true,
               "fee_asset": kit.asset().to_string()}),
    );
    let raw = node.wallet_rpc("gettransaction", json!([r["txid"]]))["hex"]
        .as_str()
        .unwrap()
        .to_string();
    let tx = decode(&raw);
    assert!(tx
        .input
        .iter()
        .any(|i| i.has_issuance() && i.asset_issuance.amount.is_confidential()));
    assert_sizes_match(&node, "node wallet issuance with blinded amounts", &tx);
    assert!(node
        .produce(&producer)
        .contains(&Txid::from_str(r["txid"].as_str().unwrap()).unwrap()));
}

#[test]
fn explicit_transactions_pay_the_floor() {
    let (node, mut kit, producer) = funded("floor");
    let asset = kit.asset();
    // A script hash output, a different size from the wallet's own outputs.
    let wsh = Address::p2wsh(
        &Script::from(vec![0x51]),
        None,
        kit.network.address_params(),
    );
    let mut vsizes = vec![];
    for k in 1..=10u32 {
        let mut b = TxBuilder::new(kit.network);
        for i in 0..k {
            b = b
                .add_explicit_recipient(&kit.address(10 + i).to_unconfidential(), 1_000, asset)
                .unwrap();
        }
        let tx = kit.tx(b);
        assert!(tx.output.iter().all(|o| !o.value.is_confidential()));
        assert_sizes_match(&node, &format!("explicit send to {k}"), &tx);
        vsizes.push(tx.vsize());
        mined(
            &node,
            &mut kit,
            &producer,
            &format!("explicit send to {k}"),
            &tx,
        );
    }
    for j in 0..=4u32 {
        let mut b = TxBuilder::new(kit.network)
            .issue_asset(
                1_000_000,
                Some(kit.address(2).to_unconfidential()),
                1,
                Some(kit.address(3).to_unconfidential()),
                None,
            )
            .unwrap();
        for _ in 0..j {
            b = b.add_explicit_recipient(&wsh, 1_000, asset).unwrap();
        }
        let tx = kit.tx(b);
        assert_sizes_match(&node, &format!("issuance with {j} more outputs"), &tx);
        vsizes.push(tx.vsize());
        mined(
            &node,
            &mut kit,
            &producer,
            &format!("issuance with {j} more outputs"),
            &tx,
        );
    }
    // The sizes fall on every side of the fee's rounding: at the floor the
    // fee is one atom per started ten vbytes.
    let ends: std::collections::BTreeSet<_> = vsizes.iter().map(|v| v % 10).collect();
    assert!(
        ends.len() >= 5,
        "sizes too alike to test the rounding: {vsizes:?}"
    );
}
