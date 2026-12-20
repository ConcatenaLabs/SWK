//! The staking key's coins as part of a kit wallet, on chains a real
//! `sequentiad` produces.
//!
//! The wallet is built with its staking key (`WolletBuilder::with_staking_key`)
//! and scanned as the apps scan it: the kit's own `EsploraClient`, against a
//! small esplora answering from the node's RPC (`tests/node_esplora.py`). Every
//! transaction the kit builds is signed by the software signer from the phrase
//! and broadcast through that client.
//!
//! `pool_payouts_and_joins`, a split pool with the kit wallet as a member:
//!
//! - a store of updates saved by a wallet built without the key (a payment
//!   in, the wallet paying its own staking address, a payment in) replays,
//!   update by update, into a wallet built with it, and a scan then fetches
//!   nothing again;
//! - two joins' payments to the staking key, neither followed by its record:
//!   both coins are counted and a send may spend either, also when the scan
//!   that holds them was made by a wallet built without the key;
//! - a record spending one of them, with a send built on its change, that the
//!   network drops (at the statement's expiry on a node with the rule, by a
//!   restart without the mempool on one without it): after the next scan both
//!   are gone from the history and the coin is spendable again, through the
//!   native client and through the bindings;
//! - the join finished from the other coin, and the first coin spent by an
//!   ordinary send; the stake and the record are never selected, and forced
//!   into ordinary spends (signed as wallet coins, or the stake paid to an
//!   address) they are refused by the mempool and by a block;
//! - a split pool's claim pays the member at its staking key, in the Sequence
//!   token and in a second asset whose fees went into the pool's pots: the
//!   balance shows both after one scan, and ordinary sends spend them, the
//!   second asset's paying its own fee.
//!
//! `block_rewards_and_payments`, a chain where the kit's staking key is the
//! producer:
//!
//! - a coin someone else pays to the key is counted and spent; one sent
//!   confidentially to the key's `blech32` address is unblinded, counted and
//!   spent;
//! - a payment to the key whose block is taken back leaves the balance after
//!   the next scan;
//! - a key history longer than one page of the esplora's is counted whole,
//!   and the next scan deletes none of it;
//! - a send of a key coin that leaves the mempool with no block coming is
//!   gone at the next scan and its coin is spendable again;
//! - a block reward at the key is listed but neither counted nor selected
//!   until the next block may spend it: one block earlier, a block carrying a
//!   spend of it is refused `bad-txns-premature-spend-of-coinbase`; at maturity
//!   an ordinary send spends it.
//!
//! Needs `SEQUENTIAD_EXEC` pointing at a `sequentiad` built with its wallet, and
//! `python3`:
//!
//! ```text
//! SEQUENTIAD_EXEC=/path/to/sequentiad TEST_RUNNER_PORT_MIN=27100 \
//!   cargo test -p lwk_wollet --features sequentia,esplora --test sequentia_staking_key -- --nocapture
//! ```
//!
//! Without them the tests fail and say what they need.

use std::collections::{BTreeMap, HashSet};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::str::FromStr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use elements::bitcoin::bip32::DerivationPath;
use elements::encode::{deserialize, serialize};
use elements::hashes::{sha256d, Hash as _};
use elements::hex::{FromHex, ToHex};
use elements::secp256k1_zkp::{PublicKey, Secp256k1, SecretKey};
use elements::{
    Address, AssetId, BlockHash, LockTime, OutPoint, Script, Sequence, Transaction, TxIn,
    TxInWitness, TxMerkleNode, TxOut, Txid,
};
use lwk_common::{
    DescriptorBlindingKey, ElementsParamsBuilder, MemoryStore, Network, Signer as _, Singlesig,
};
use lwk_signer::SwSigner;
use lwk_wollet::blocking::BlockchainBackend;
use lwk_wollet::clients::blocking::EsploraClient;
use lwk_wollet::sequentia_stake_records::{find_key_coins, key_coin_script};
use lwk_wollet::{
    build_delegation_create_tx, record_statement_expiry, sequentia_stake_script,
    sign_key_coin_input, sign_stake_record_input, DelegationCreatePlan, StakeRecordSigning,
    TxBuilder, Wollet, WolletBuilder, WolletDescriptor, STAKING_KEY_WILDCARD_INDEX,
};
use serde_json::{json, Value as Json};

const COIN: u64 = 100_000_000;
/// A published test mnemonic: the wallet holds nothing outside these tests.
const MNEMONIC: &str =
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
/// The wallet's fee rate, atoms per 1000 vbytes.
const FEE_RATE: f32 = 2_000.0;
const UNBONDING: u32 = 5;
const NOTICE: u32 = 3;
/// Blocks per split epoch.
const EPOCH: u32 = 10;
/// The custom chain's coinbase maturity (the inherited figure).
const MATURITY: u32 = 100;
/// A record's value and the fee of its transaction.
const RECORD: u64 = 100_000;
const RECORD_FEE: u64 = 2_000;

// ---------------------------------------------------------------- the node

/// A port no one is listening on, from `TEST_RUNNER_PORT_MIN` upwards when it
/// is set, otherwise one the system picks.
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

/// One `sequentiad` with its wallet `w` on a fresh `elementsregtest` chain,
/// and the esplora answering from it. Both stopped, and the data deleted, on
/// drop.
struct Node {
    exe: PathBuf,
    child: Child,
    port: u16,
    dir: PathBuf,
    chain_args: Vec<String>,
    esplora: Option<Child>,
    esplora_url: String,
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
            "-fallbackfee=0.0001".into(),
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
            .expect("sequentia_staking_key needs SEQUENTIAD_EXEC set to a sequentiad binary");
        let exe = PathBuf::from(exe);
        let base = std::env::var("SA_DATA_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|_| PathBuf::from(env!("CARGO_TARGET_TMPDIR")));
        let dir = base.join(name);
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let port = free_port();
        let mut args = chain_args.clone();
        args.push("-acceptnonstdtxn=1".into());
        let child = spawn(&exe, &dir, port, &args);
        let mut node = Node {
            exe,
            child,
            port,
            dir,
            chain_args,
            esplora: None,
            esplora_url: String::new(),
        };
        node.wait_ready();
        node.rpc("createwallet", json!(["w"]));
        node.start_esplora();
        node
    }

    /// Restart on the same chain under the default relay policy, with `extra`
    /// options for this run only.
    fn restart(&mut self, extra: &[&str]) {
        self.stop_esplora();
        self.stop();
        self.port = free_port();
        let mut args = self.chain_args.clone();
        args.extend(extra.iter().map(|s| s.to_string()));
        args.push("-wallet=w".into());
        self.child = spawn(&self.exe, &self.dir, self.port, &args);
        self.wait_ready();
        self.start_esplora();
    }

    fn start_esplora(&mut self) {
        let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/node_esplora.py");
        let port = free_port();
        let mut child = Command::new("python3")
            .arg("-I")
            .arg(&script)
            .args([
                self.port.to_string(),
                port.to_string(),
                "u".into(),
                "p".into(),
            ])
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .expect("python3 runs");
        let mut line = String::new();
        BufReader::new(child.stdout.take().unwrap())
            .read_line(&mut line)
            .unwrap();
        assert_eq!(line.trim(), format!("ready {port}"), "the esplora started");
        self.esplora = Some(child);
        self.esplora_url = format!("http://127.0.0.1:{port}");
    }

    fn stop_esplora(&mut self) {
        if let Some(mut child) = self.esplora.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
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

    fn try_rpc_at(&self, path: &str, method: &str, params: Json) -> Result<Json, String> {
        let body =
            json!({"jsonrpc": "1.0", "id": 1, "method": method, "params": params}).to_string();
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

    fn try_rpc(&self, method: &str, params: Json) -> Result<Json, String> {
        self.try_rpc_at("/", method, params)
    }

    fn rpc(&self, method: &str, params: Json) -> Json {
        self.try_rpc(method, params)
            .unwrap_or_else(|e| panic!("{method}: {e}"))
    }

    /// A call to the node's wallet `w`.
    fn wallet(&self, method: &str, params: Json) -> Json {
        self.try_rpc_at("/wallet/w", method, params)
            .unwrap_or_else(|e| panic!("wallet {method}: {e}"))
    }

    fn tip(&self) -> u32 {
        self.rpc("getblockcount", json!([])).as_u64().unwrap() as u32
    }

    /// Produce one block as `staker`, from the mempool. Returns the ids of the
    /// transactions it carries.
    fn produce(&self, staker_wif: &str) -> Vec<Txid> {
        // After a block is taken back, the producer signs no other block at
        // its height for under a second: it is asked again until it does.
        let t0 = Instant::now();
        let r = loop {
            match self.try_rpc("generateposblock", json!([staker_wif])) {
                Ok(r) => break r,
                Err(e) if e.contains("signs no other block there") => {
                    assert!(t0.elapsed() < Duration::from_secs(30), "{e}");
                    std::thread::sleep(Duration::from_millis(250));
                }
                Err(e) => panic!("generateposblock: {e}"),
            }
        };
        let hash = r["hash"].as_str().unwrap().to_string();
        self.rpc("getblock", json!([hash, 1]))["tx"]
            .as_array()
            .unwrap()
            .iter()
            .map(|t| Txid::from_str(t.as_str().unwrap()).unwrap())
            .collect()
    }

    fn produce_n(&self, staker_wif: &str, n: u32) {
        for _ in 0..n {
            self.produce(staker_wif);
        }
    }

    /// The reason the mempool refuses `tx`; panics if it would accept it.
    fn refusal(&self, tx: &Transaction) -> String {
        let r = &self.rpc("testmempoolaccept", json!([[hex_of(tx)]]))[0];
        assert_eq!(
            r["allowed"],
            json!(false),
            "the node accepts what it should refuse: {r}"
        );
        r["reject-reason"].as_str().unwrap().to_string()
    }

    /// What a block at the next height makes of `txs`: the block this node
    /// produces next, taken back, with `txs` added and its merkle root and
    /// witness commitment recomputed, judged by `testproposedblock` (every
    /// check a block must pass but the leader's signature over its hash). The
    /// node then returns to its own block.
    fn block_verdict(&self, staker_wif: &str, extra: &[Transaction]) -> Result<(), String> {
        let r = self.rpc("generateposblock", json!([staker_wif]));
        let hash = r["hash"].as_str().unwrap().to_string();
        let block =
            Vec::<u8>::from_hex(self.rpc("getblock", json!([hash, 0])).as_str().unwrap()).unwrap();
        let header = Vec::<u8>::from_hex(
            self.rpc("getblockheader", json!([hash, false]))
                .as_str()
                .unwrap(),
        )
        .unwrap();
        assert_eq!(&block[..header.len()], header.as_slice());
        let txs: Vec<Transaction> = deserialize(&block[header.len()..]).unwrap();
        assert_eq!(txs.len(), 1, "the block carries only its coinbase");
        self.rpc("invalidateblock", json!([hash]));
        let mut all = txs.clone();
        all.extend(extra.iter().cloned());
        commit_witnesses(&mut all);
        let mut proposal = header.clone();
        proposal[36..68].copy_from_slice(&merkle_root(&all).to_byte_array());
        proposal.extend(serialize(&all));
        let verdict = self
            .try_rpc("testproposedblock", json!([proposal.to_hex()]))
            .map(|_| ());
        self.rpc("reconsiderblock", json!([hash]));
        assert_eq!(self.rpc("getbestblockhash", json!([])), json!(hash));
        verdict
    }

    /// The policy asset's id.
    fn policy_asset(&self) -> AssetId {
        AssetId::from_str(
            self.rpc("getsidechaininfo", json!([]))["pegged_asset"]
                .as_str()
                .unwrap(),
        )
        .unwrap()
    }
}

impl Drop for Node {
    fn drop(&mut self) {
        self.stop_esplora();
        self.stop();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// Rewrite the coinbase's witness commitment for the block's transactions, as
/// the node computes it in Elements mode.
fn commit_witnesses(txs: &mut [Transaction]) {
    fn hash<T: elements::encode::Encodable>(v: &T) -> [u8; 32] {
        sha256d::Hash::hash(&serialize(v)).to_byte_array()
    }
    fn root(leaves: &[[u8; 32]]) -> [u8; 32] {
        if leaves.is_empty() {
            return [0; 32];
        }
        elements::fast_merkle_root(leaves).to_byte_array()
    }
    let witness_only = |tx: &Transaction| {
        let ins: Vec<[u8; 32]> = tx
            .input
            .iter()
            .map(|i| {
                let w = if i.is_coinbase() {
                    TxInWitness::default()
                } else {
                    i.witness.clone()
                };
                root(&[
                    hash(&w.amount_rangeproof),
                    hash(&w.inflation_keys_rangeproof),
                    hash(&w.script_witness),
                    hash(&w.pegin_witness),
                ])
            })
            .collect();
        let outs: Vec<[u8; 32]> = tx
            .output
            .iter()
            .map(|o| {
                root(&[
                    hash(&o.witness.surjection_proof),
                    hash(&o.witness.rangeproof),
                ])
            })
            .collect();
        root(&[root(&ins), root(&outs)])
    };
    let leaves: Vec<[u8; 32]> = txs.iter().map(witness_only).collect();
    let mut committed = root(&leaves).to_vec();
    committed.extend_from_slice(&txs[0].input[0].witness.script_witness[0]);
    let commitment = sha256d::Hash::hash(&committed).to_byte_array();
    let index = txs[0]
        .output
        .iter()
        .rposition(|o| {
            let b = o.script_pubkey.as_bytes();
            b.len() >= 38 && b[..6] == [0x6a, 0x24, 0xaa, 0x21, 0xa9, 0xed]
        })
        .expect("the coinbase commits to the witnesses");
    let mut script = txs[0].output[index].script_pubkey.to_bytes();
    script[6..38].copy_from_slice(&commitment);
    txs[0].output[index].script_pubkey = Script::from(script);
}

fn merkle_root(txs: &[Transaction]) -> TxMerkleNode {
    let mut level: Vec<[u8; 32]> = txs.iter().map(|t| t.txid().to_byte_array()).collect();
    while level.len() > 1 {
        if level.len() % 2 == 1 {
            level.push(*level.last().unwrap());
        }
        level = level
            .chunks(2)
            .map(|pair| {
                let mut both = pair[0].to_vec();
                both.extend_from_slice(&pair[1]);
                sha256d::Hash::hash(&both).to_byte_array()
            })
            .collect();
    }
    TxMerkleNode::from_byte_array(level[0])
}

fn hex_of(tx: &Transaction) -> String {
    serialize(tx).to_hex()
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

/// The chain's consensus options: proof of stake with one configured staker,
/// short periods, any accepted asset as a fee, transparent addresses.
fn chain_args(staker_pub: &[u8], staker_atoms: u64) -> Vec<String> {
    let mut args: Vec<String> = [
        "-con_pos=1",
        "-poshardeningheight=0",
        "-posvrf=1",
        "-posslotinterval=1",
        "-signblockscript=51",
        "-initialfreecoins=2100000000000000",
        "-anyonecanspendaremine=1",
        "-con_blocksubsidy=0",
        "-con_connect_genesis_outputs=1",
        "-validatepegin=0",
        "-con_any_asset_fees=1",
        "-con_default_blinded_addresses=0",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    args.push(format!("-posunbonding={UNBONDING}"));
    args.push(format!("-pospayoutnotice={NOTICE}"));
    args.push(format!("-possplitepoch={EPOCH}"));
    args.push(format!("-staker={}:{}", staker_pub.to_hex(), staker_atoms));
    args
}

// ---------------------------------------------------------------- the kit

/// A kit wallet built with its staking key, and how it is scanned and signed.
struct Kit {
    network: Network,
    signer: SwSigner,
    wollet: Wollet,
    staker_secret: SecretKey,
    staker: Vec<u8>,
}

impl Kit {
    fn new(node: &Node) -> Kit {
        let genesis =
            BlockHash::from_str(node.rpc("getblockhash", json!([0])).as_str().unwrap()).unwrap();
        let network = Network::CustomElements(
            ElementsParamsBuilder::new()
                .with_policy_asset(node.policy_asset())
                .with_genesis_hash(genesis)
                .build()
                .unwrap(),
        );
        let signer = SwSigner::new(MNEMONIC, false).unwrap();
        let desc =
            lwk_common::singlesig_desc(&signer, Singlesig::Wpkh, DescriptorBlindingKey::Slip77)
                .unwrap();
        // The staking key, m/2/0, as `Signer.stakerPublicKey()` gives it.
        let xprv = signer
            .derive_xprv(&DerivationPath::from_str("m/2/0").unwrap())
            .unwrap();
        let staker_secret = SecretKey::from_slice(&xprv.private_key.secret_bytes()).unwrap();
        let staker = PublicKey::from_secret_key(&Secp256k1::new(), &staker_secret)
            .serialize()
            .to_vec();
        let wollet = WolletBuilder::new(network, WolletDescriptor::from_str(&desc).unwrap())
            .with_staking_key(&staker.to_hex())
            .build()
            .unwrap();
        Kit {
            network,
            signer,
            wollet,
            staker_secret,
            staker,
        }
    }

    fn client(&self, node: &Node) -> EsploraClient {
        EsploraClient::new(&node.esplora_url, self.network).unwrap()
    }

    /// A full scan, as the apps run one.
    fn scan(&mut self, node: &Node) {
        let mut client = self.client(node);
        if let Some(update) = client.full_scan(&self.wollet).unwrap() {
            self.wollet.apply_update(update).unwrap();
        }
    }

    fn balance_of(&self, asset: AssetId) -> u64 {
        *self.wollet.balance().unwrap().get(&asset).unwrap_or(&0)
    }

    fn address(&self, index: u32) -> Address {
        self.wollet
            .address(Some(index))
            .unwrap()
            .address()
            .to_unconfidential()
    }

    fn key_script(&self) -> Script {
        key_coin_script(&self.staker)
    }

    /// The staking key's own address, as anyone would pay it.
    fn key_address(&self) -> Address {
        Address::from_script(&self.key_script(), None, self.network.address_params()).unwrap()
    }

    /// Build with the wallet, sign with the phrase, finalize.
    fn signed(&self, builder: TxBuilder) -> Transaction {
        let mut pset = builder
            .fee_rate(Some(FEE_RATE))
            .finish(&self.wollet)
            .unwrap();
        self.signer.sign(&mut pset).unwrap();
        self.wollet.finalize(&mut pset).unwrap()
    }

    /// Broadcast through the kit's client, as the apps broadcast.
    fn broadcast(&self, node: &Node, tx: &Transaction) -> Txid {
        self.client(node).broadcast(tx).unwrap()
    }
}

/// The outpoints `tx` spends.
fn spent(tx: &Transaction) -> HashSet<OutPoint> {
    tx.input.iter().map(|i| i.previous_output).collect()
}

/// The atoms `tx` pays to `script`, per asset (explicit outputs).
fn paid_to(tx: &Transaction, script: &Script) -> BTreeMap<AssetId, u64> {
    let mut out = BTreeMap::new();
    for o in &tx.output {
        if &o.script_pubkey != script {
            continue;
        }
        if let (Some(a), Some(v)) = (o.asset.explicit(), o.value.explicit()) {
            *out.entry(a).or_default() += v;
        }
    }
    out
}

fn decode_hex(raw: &str) -> Transaction {
    deserialize(&Vec::<u8>::from_hex(raw).unwrap()).unwrap()
}

fn node_tx(node: &Node, txid: &Txid) -> Transaction {
    decode_hex(
        node.rpc("getrawtransaction", json!([txid.to_string()]))
            .as_str()
            .unwrap(),
    )
}

/// The confirmations of `txid` on the node's best chain (0 in the mempool).
fn confirmations(node: &Node, txid: &Txid) -> u64 {
    node.rpc("getrawtransaction", json!([txid.to_string(), true]))["confirmations"]
        .as_u64()
        .unwrap_or(0)
}

// ---------------------------------------------------------------- the tests

#[test]
fn pool_payouts_and_joins() {
    let (pool_sk, pool_pub) = random_key();
    let pool = wif(&pool_sk);
    let mut node = Node::start("staking_key_pool", chain_args(&pool_pub, 100 * COIN));
    node.produce(&pool);
    node.wallet("rescanblockchain", json!([]));
    let mut kit = Kit::new(&node);
    let seq = *kit.network.policy_asset();

    // --- The pool commits to split payouts -------------------------------
    // The policy binds once the wallet's setup is done, so the only round a
    // claim makes is the one of the fee blocks below.
    let activation = node.tip() + 60;
    let rec = node.rpc(
        "getpayoutscript",
        json!([pool_pub.to_hex(), activation, "split", null, 0]),
    );
    let record_script = rec["script"].as_str().unwrap().to_string();
    let unspent = node.wallet("listunspent", json!([]));
    let free = unspent
        .as_array()
        .unwrap()
        .iter()
        .find(|u| u["scriptPubKey"] == json!("51"))
        .expect("a genesis OP_TRUE coin the node's wallet holds");
    let (free_txid, free_vout) = (
        free["txid"].as_str().unwrap().to_string(),
        free["vout"].as_u64().unwrap() as u32,
    );
    let free_atoms = (free["amount"].as_f64().unwrap() * COIN as f64).round() as u64;
    // A node without the stake-authorization rule has no statement to make,
    // and its record needs none.
    let auth = match node.try_rpc(
        "getrecordauthorization",
        json!([pool, record_script, free_txid, free_vout, 0]),
    ) {
        Ok(a) => Some(a),
        Err(e) if e.contains("Method not found") => None,
        Err(e) => panic!("getrecordauthorization: {e}"),
    };
    let node_addr = node.wallet("getnewaddress", json!([]));
    let node_spk = Script::from_hex(
        node.wallet("getaddressinfo", json!([node_addr]))["scriptPubKey"]
            .as_str()
            .unwrap(),
    )
    .unwrap();
    let node_to = Address::from_str(node_addr.as_str().unwrap())
        .unwrap()
        .to_unconfidential();
    let fee = 100_000;
    let endowment = 50_000 * COIN;
    let mut fund = Transaction {
        version: 2,
        lock_time: LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint::new(Txid::from_str(&free_txid).unwrap(), free_vout),
            is_pegin: false,
            script_sig: Script::new(),
            sequence: Sequence::from_consensus(0xffff_fffe),
            asset_issuance: Default::default(),
            witness: TxInWitness::default(),
        }],
        output: vec![
            explicit(seq, 1_000_000, Script::from_hex(&record_script).unwrap()),
            explicit(seq, endowment, node_spk.clone()),
            explicit(
                seq,
                free_atoms - 1_000_000 - endowment - fee,
                Script::from(vec![0x51]),
            ),
            TxOut::new_fee(fee, seq),
        ],
    };
    if let Some(auth) = auth {
        let statement = Script::from_hex(auth["script"].as_str().unwrap()).unwrap();
        fund.output.insert(3, explicit(seq, 0, statement));
    }
    node.rpc("sendrawtransaction", json!([hex_of(&fund)]));
    node.produce(&pool);

    // --- A second asset, accepted for fees at 1:1 ---------------------------
    let issued = node.wallet(
        "issueasset",
        json!({"assetamount": 1000, "tokenamount": 0, "blind": false, "fee_asset": "bitcoin"}),
    );
    let gold = AssetId::from_str(issued["asset"].as_str().unwrap()).unwrap();
    node.produce(&pool);
    let rates = json!({"bitcoin": 100_000_000, gold.to_string(): 100_000_000});
    node.rpc("setfeeexchangerates", json!([rates]));

    // --- The kit wallet, funded, on the default relay policy ---------------
    for i in 0..2 {
        node.wallet(
            "sendtoaddress",
            json!({"address": kit.address(i).to_string(), "amount": 200, "fee_asset_label": "bitcoin"}),
        );
    }
    node.produce(&pool);
    node.restart(&[]);
    node.rpc("setfeeexchangerates", json!([rates]));
    kit.scan(&node);
    assert_eq!(kit.balance_of(seq), 400 * COIN, "the wallet's own coins");
    assert!(kit.wollet.staking_key_coins().unwrap().is_empty());

    // A wallet of the same phrase built without the key, saving every update
    // as Ambra's store does (updates only, unmerged): an app before it tracked
    // the key. Its first update: payments in.
    let desc = WolletDescriptor::from_str(
        &lwk_common::singlesig_desc(&kit.signer, Singlesig::Wpkh, DescriptorBlindingKey::Slip77)
            .unwrap(),
    )
    .unwrap();
    let store = Arc::new(MemoryStore::default());
    let mut stored = WolletBuilder::new(kit.network, desc.clone())
        .with_updates_store(store.clone())
        .build()
        .unwrap();
    let scan_stored = |w: &mut Wollet, client: EsploraClient| {
        let mut client = client;
        if let Some(u) = client.full_scan(w).unwrap() {
            w.apply_update(u).unwrap();
        }
    };
    scan_stored(&mut stored, kit.client(&node));

    // The member's stake, bonded to its staking key. Its odd atoms keep the
    // pool's shares from dividing exactly: the node wallet's claim builder
    // cannot take its fee from a closing round whose shares leave no crumb
    // (it falls one atom short), which is the node's to fix, not the kit's.
    let bond = kit.signed(TxBuilder::new(kit.network).add_stake_output(
        &kit.staker,
        UNBONDING,
        50 * COIN + 7,
    ));
    kit.broadcast(&node, &bond);
    node.produce(&pool);
    kit.scan(&node);

    // --- Two joins' payments, neither followed by its record ---------------
    let pay_a = kit.signed(
        TxBuilder::new(kit.network).add_record_authorization(&kit.staker, RECORD + RECORD_FEE),
    );
    let pay_a_id = kit.broadcast(&node, &pay_a);
    node.produce(&pool);
    kit.scan(&node);
    // Its second: the wallet paid its own staking address.
    scan_stored(&mut stored, kit.client(&node));
    // Its third: a payment in.
    node.wallet(
        "sendtoaddress",
        json!({"address": kit.address(10).to_string(), "amount": 1, "fee_asset_label": "bitcoin"}),
    );
    node.produce(&pool);
    kit.scan(&node);
    scan_stored(&mut stored, kit.client(&node));
    assert_eq!(stored.updates().unwrap().len(), 3, "three updates saved");
    // The same store opened with the key: every saved update replays, the
    // key's coin is counted, and a scan fetches nothing again.
    let mut reopened = WolletBuilder::new(kit.network, desc.clone())
        .with_updates_store(store)
        .with_staking_key(&kit.staker.to_hex())
        .build()
        .expect("the saved updates replay into the wallet built with the key");
    assert_eq!(
        *reopened.balance().unwrap().get(&seq).unwrap(),
        kit.balance_of(seq),
        "the replayed store counts what the wallet holds"
    );
    assert_eq!(reopened.staking_key_coins().unwrap().len(), 1);
    if let Some(u) = kit.client(&node).full_scan(&reopened).unwrap() {
        assert!(u.new_txs.txs.is_empty(), "nothing fetched again");
        assert!(u.txid_height_delete.is_empty());
        reopened.apply_update(u).unwrap();
    }
    println!(
        "a store of three updates saved without the key replays with it: balance {}",
        kit.balance_of(seq)
    );
    // Paid from the wallet's own coins: a payment to the key may otherwise
    // take coin A, which is the wallet's like any other.
    let (a_vout, a_value) = find_key_coins(&pay_a, &kit.staker, seq)[0];
    let coin_a = OutPoint::new(pay_a_id, a_vout);
    let pay_b = kit.signed(
        TxBuilder::new(kit.network)
            .add_record_authorization(&kit.staker, 3 * COIN)
            .avoid_utxos(vec![coin_a]),
    );
    let pay_b_id = kit.broadcast(&node, &pay_b);
    node.produce(&pool);
    let before = kit.balance_of(seq);
    kit.scan(&node);
    let (b_vout, _) = find_key_coins(&pay_b, &kit.staker, seq)[0];
    let coin_b = OutPoint::new(pay_b_id, b_vout);
    let coins = kit.wollet.staking_key_coins().unwrap();
    println!("staking key coins after two payments: {coins:?}");
    assert_eq!(coins.len(), 2, "both joins' coins are listed");
    assert!(coins
        .iter()
        .all(|c| c.spendable && !c.coinbase && !c.confidential));
    // Each payment cost the wallet only its fee: its coin is still the wallet's.
    let fees_paid = (fee_of(&pay_b, seq)) as i64;
    assert_eq!(kit.balance_of(seq) as i64, before as i64 - fees_paid);

    // A wallet that scanned without the key (an app before it tracked the
    // key, or a cached scan it made then) holds both payments but neither
    // coin. Its update, applied to a wallet built with the key, counts them
    // without another scan.
    let mut plain = WolletBuilder::new(kit.network, desc.clone())
        .build()
        .unwrap();
    let old_update = kit.client(&node).full_scan(&plain).unwrap().unwrap();
    plain.apply_update(old_update.clone()).unwrap();
    assert_eq!(
        *plain.balance().unwrap().get(&seq).unwrap(),
        kit.balance_of(seq) - a_value - 3 * COIN,
        "without the key, neither coin is counted"
    );
    let mut upgraded = WolletBuilder::new(kit.network, desc)
        .with_staking_key(&kit.staker.to_hex())
        .build()
        .unwrap();
    upgraded.apply_update(old_update).unwrap();
    assert_eq!(
        *upgraded.balance().unwrap().get(&seq).unwrap(),
        kit.balance_of(seq),
        "with the key, the same update counts both coins"
    );
    assert_eq!(upgraded.staking_key_coins().unwrap().len(), 2);
    let spendable: HashSet<OutPoint> = kit
        .wollet
        .spendable_utxos()
        .unwrap()
        .iter()
        .map(|u| u.outpoint)
        .collect();
    assert!(spendable.contains(&coin_a) && spendable.contains(&coin_b));
    assert!(
        !kit.wollet
            .utxos()
            .unwrap()
            .iter()
            .any(|u| u.outpoint == coin_a || u.outpoint == coin_b),
        "utxos() keeps to the descriptor's coins"
    );
    let listed = kit
        .wollet
        .spendable_utxos()
        .unwrap()
        .into_iter()
        .find(|u| u.outpoint == coin_a)
        .unwrap();
    assert!(listed.is_staking_key());
    assert_eq!(listed.wildcard_index, STAKING_KEY_WILDCARD_INDEX);

    // Any coin at the key is ordinary balance: a send of everything takes both.
    let drain_all = kit.signed(
        TxBuilder::new(kit.network)
            .drain_lbtc_wallet()
            .drain_lbtc_to(kit.address(5)),
    );
    assert!(
        spent(&drain_all).contains(&coin_a) && spent(&drain_all).contains(&coin_b),
        "a send may spend every coin at the key"
    );

    // --- A record the network drops, with what was built on it -------------
    // A record spending coin B, with change to the wallet, and a send built on
    // that change. Neither is mined: the producer is told to leave the record
    // out (prioritisetransaction), and the send cannot go without it. A node
    // with the rule drops both once the record's statement expires; a node
    // without it keeps them until it restarts without its mempool.
    let tip = node.tip();
    let expiry = tip + 2;
    let (drop_raw, drop_id) = build_delegation_create_tx(&DelegationCreatePlan {
        coin_txid: pay_b_id,
        coin_vout: b_vout,
        coin_value: 3 * COIN,
        asset: seq,
        controller_secret: kit.staker_secret,
        signer: pool_pub.clone(),
        record_value: RECORD,
        change_spk: kit.address(8).script_pubkey(),
        fee_atoms: RECORD_FEE,
        dust_floor: 1_000,
        locktime: tip,
        genesis_hash: kit.network.genesis_hash(),
        expiry_height: expiry,
    })
    .unwrap();
    let dropped = decode_hex(&drop_raw);
    let with_b = kit.balance_of(seq);
    assert_eq!(kit.broadcast(&node, &dropped), drop_id);
    node.rpc(
        "prioritisetransaction",
        json!([drop_id.to_string(), 0, -100_000_000]),
    );
    kit.scan(&node);
    let change = find_coin(&dropped, &kit.address(8).script_pubkey(), seq);
    let child = kit.signed(
        TxBuilder::new(kit.network)
            .set_wallet_utxos(vec![change])
            .add_explicit_recipient(&node_to, COIN, seq)
            .unwrap(),
    );
    let child_id = kit.broadcast(&node, &child);
    kit.scan(&node);
    assert!(
        !kit.wollet
            .spendable_utxos()
            .unwrap()
            .iter()
            .any(|u| u.outpoint == coin_b),
        "coin B is spent by the waiting record"
    );
    let waiting_balance = kit.balance_of(seq);
    assert!(waiting_balance < with_b);
    // The bindings' wallet sees the same, and keeps what it saw.
    let update_path = Path::new(env!("CARGO_TARGET_TMPDIR")).join("staking_key_dropped.update");
    let before_drop = json!({
            "phase": "dropped-before",
            "policy_asset": seq.to_string(),
            "genesis_hash": kit.network.genesis_hash().to_string(),
            "mnemonic": MNEMONIC,
            "staker": kit.staker.to_hex(),
            "esplora_url": node.esplora_url,
            "update_path": update_path.display().to_string(),
            "record": drop_id.to_string(),
            "child": child_id.to_string(),
            "coin": {"txid": coin_b.txid.to_string(), "vout": coin_b.vout},
            "balance": waiting_balance.to_string(),
    });
    wasm_half(&before_drop);
    let mut gone_at = None;
    for _ in 0..4 {
        node.produce(&pool);
        let pool_now: Vec<String> = node
            .rpc("getrawmempool", json!([]))
            .as_array()
            .unwrap()
            .iter()
            .map(|t| t.as_str().unwrap().to_string())
            .collect();
        if !pool_now.contains(&drop_id.to_string()) {
            assert!(
                !pool_now.contains(&child_id.to_string()),
                "dropped with the record"
            );
            gone_at = Some(node.tip());
            break;
        }
    }
    match gone_at {
        Some(h) => println!(
            "the record {drop_id} (expiry {expiry}) and the send on it were dropped by the node at block {h}"
        ),
        None => {
            println!("the node kept the record past its expiry {expiry}: dropped by a restart without its mempool");
            node.restart(&[]);
            node.rpc("setfeeexchangerates", json!([rates]));
        }
    }
    // The node no longer has it anywhere: not in a block, not waiting.
    assert!(node
        .try_rpc("getrawtransaction", json!([drop_id.to_string(), true]))
        .is_err());
    // The bindings first, then the native client: each checks on its own.
    let mut after_drop = before_drop.clone();
    after_drop["phase"] = json!("dropped-after");
    after_drop["esplora_url"] = json!(node.esplora_url);
    after_drop["balance"] = json!(with_b.to_string());
    wasm_half(&after_drop);
    kit.scan(&node);
    assert!(
        !kit.wollet
            .transactions()
            .unwrap()
            .iter()
            .any(|t| t.txid == drop_id || t.txid == child_id),
        "the dropped record and the send on it leave the history"
    );
    assert!(
        kit.wollet
            .spendable_utxos()
            .unwrap()
            .iter()
            .any(|u| u.outpoint == coin_b),
        "coin B is spendable again"
    );
    assert_eq!(kit.balance_of(seq), with_b, "and counted again");

    // --- The join, finished from coin A; coin B in an ordinary send --------
    let tip = node.tip();
    let (create_raw, create_id) = build_delegation_create_tx(&DelegationCreatePlan {
        coin_txid: pay_a_id,
        coin_vout: a_vout,
        coin_value: a_value,
        asset: seq,
        controller_secret: kit.staker_secret,
        signer: pool_pub.clone(),
        record_value: RECORD,
        change_spk: kit.address(7).script_pubkey(),
        fee_atoms: RECORD_FEE,
        dust_floor: 1_000,
        locktime: tip,
        genesis_hash: kit.network.genesis_hash(),
        expiry_height: record_statement_expiry(tip),
    })
    .unwrap();
    let create = decode_hex(&create_raw);
    assert_eq!(kit.broadcast(&node, &create), create_id);
    let send_b = kit.signed(
        TxBuilder::new(kit.network)
            .set_wallet_utxos(vec![coin_b])
            .add_explicit_recipient(&node_to, COIN, seq)
            .unwrap(),
    );
    assert_eq!(spent(&send_b), HashSet::from([coin_b]));
    let send_b_id = kit.broadcast(&node, &send_b);
    let block = node.produce(&pool);
    assert!(
        block.contains(&create_id) && block.contains(&send_b_id),
        "both mined"
    );
    kit.scan(&node);
    assert!(
        kit.wollet.staking_key_coins().unwrap().is_empty(),
        "both coins spent"
    );

    // The stake and the record are the key's too, but never coins of the
    // wallet: no selection takes them.
    let stake_coin = find_coin(&bond, &sequentia_stake_script(&kit.staker, UNBONDING), seq);
    assert_eq!(
        create.output[0].value.explicit(),
        Some(RECORD),
        "the record is output 0"
    );
    let record_coin = OutPoint::new(create_id, 0);
    let held: HashSet<OutPoint> = kit
        .wollet
        .spendable_utxos()
        .unwrap()
        .iter()
        .map(|u| u.outpoint)
        .collect();
    assert!(!held.contains(&stake_coin) && !held.contains(&record_coin));
    let drain_now = kit.signed(
        TxBuilder::new(kit.network)
            .drain_lbtc_wallet()
            .drain_lbtc_to(kit.address(9)),
    );
    assert!(
        !spent(&drain_now).contains(&stake_coin) && !spent(&drain_now).contains(&record_coin),
        "a send takes neither the stake nor the record"
    );

    // Forced: the stake's bond and the record's coin in ordinary spends, each
    // signed as the wallet signs a P2WPKH coin, and the stake also signed as
    // a stake but paid to an ordinary address. Each is refused by the mempool
    // and by a block.
    let stake_value = 50 * COIN + 7;
    let ordinary = |coin: OutPoint, value: u64, sequence: u32| Transaction {
        version: 2,
        lock_time: LockTime::ZERO,
        input: vec![TxIn {
            previous_output: coin,
            is_pegin: false,
            script_sig: Script::new(),
            sequence: Sequence::from_consensus(sequence),
            asset_issuance: Default::default(),
            witness: TxInWitness::default(),
        }],
        output: vec![
            explicit(seq, value - 1_000, node_to.script_pubkey()),
            TxOut::new_fee(1_000, seq),
        ],
    };
    let mut stake_as_coin = ordinary(stake_coin, stake_value, 0xffff_fffd);
    sign_key_coin_input(&mut stake_as_coin, 0, stake_value, &kit.staker_secret).unwrap();
    let mut record_as_coin = ordinary(record_coin, RECORD, 0xffff_fffd);
    sign_key_coin_input(&mut record_as_coin, 0, RECORD, &kit.staker_secret).unwrap();
    let mut stake_paid_out = ordinary(stake_coin, stake_value, UNBONDING);
    sign_stake_record_input(
        &mut stake_paid_out,
        0,
        &sequentia_stake_script(&kit.staker, UNBONDING),
        elements::confidential::Value::Explicit(stake_value),
        &kit.staker_secret,
        StakeRecordSigning::for_next_block(node.tip(), 1),
    )
    .unwrap();
    for (what, forced) in [
        ("the stake's bond signed as a wallet coin", &stake_as_coin),
        ("the record signed as a wallet coin", &record_as_coin),
        (
            "the stake signed as a stake, paid to an address",
            &stake_paid_out,
        ),
    ] {
        let by_mempool = node.refusal(forced);
        let by_block = node
            .block_verdict(&pool, &[forced.clone()])
            .expect_err("a block carrying it is invalid");
        println!("forced: {what}: mempool \"{by_mempool}\"; block {by_block}");
        let (mempool_reason, block_reason) = if std::ptr::eq(forced, &record_as_coin) {
            (
                "bad-witness-nonstandard",
                "mandatory-script-verify-flag-failed (Witness provided for non-witness script)",
            )
        } else {
            ("bad-unbond-required", "bad-unbond-required")
        };
        assert!(by_mempool.contains(mempool_reason), "{what}: {by_mempool}");
        assert!(by_block.contains(block_reason), "{what}: {by_block}");
    }
    assert_eq!(
        node.rpc("getdelegationinfo", json!([]))[kit.staker.to_hex()],
        json!(pool_pub.to_hex()),
        "the member is in the pool"
    );
    println!("join finished from coin A in {create_id}; coin B sent in {send_b_id}");

    // --- Forty more members, so a round has two buckets -------------------
    // A claim pays one bucket; with two, the round stays open and pays the
    // claim's fee from its own output, as the node's own split tests have it.
    for i in 0..40 {
        node.wallet("delegatestake", json!([pool_pub.to_hex(), 10]));
        if i % 10 == 9 {
            node.produce(&pool);
        }
    }
    assert!(
        node.tip() < activation,
        "every member joined before the policy binds"
    );

    // --- Fees into the pool's pots, in both assets, in a fresh epoch --------
    while node.tip() < activation {
        node.produce(&pool);
    }
    while (node.tip() + 1) % EPOCH != 0 {
        node.produce(&pool);
    }
    node.produce(&pool);
    let epoch = node.tip() / EPOCH;
    node.wallet("settxfee", json!([1]));
    for label in ["bitcoin", &gold.to_string(), "bitcoin", &gold.to_string()] {
        let to = node.wallet("getnewaddress", json!([]));
        node.wallet(
            "sendtoaddress",
            json!({"address": to, "amount": 1, "fee_asset_label": label}),
        );
        node.produce(&pool);
    }
    assert_eq!(node.tip() / EPOCH, epoch, "every fee block in one epoch");
    node.wallet("settxfee", json!([0]));
    node.produce_n(&pool, MATURITY + 1);

    // --- The claim pays the member at its staking key ---------------------
    kit.scan(&node);
    let before_seq = kit.balance_of(seq);
    let before_gold = kit.balance_of(gold);
    let claim = match node.try_rpc_at(
        "/wallet/w",
        "claimpoolrewards",
        json!([pool_pub.to_hex(), kit.staker.to_hex()]),
    ) {
        Ok(c) => c,
        Err(e) => {
            println!("listpools {}", node.rpc("listpools", json!([])));
            panic!("claimpoolrewards: {e}");
        }
    };
    println!("claim {claim}");
    let claim_id = Txid::from_str(claim["txid"].as_str().unwrap()).unwrap();
    assert!(node.produce(&pool).contains(&claim_id));
    let claim_tx = node_tx(&node, &claim_id);
    let paid = paid_to(&claim_tx, &kit.key_script());
    println!("the claim pays the member's key: {paid:?}");
    assert!(
        paid.get(&seq).copied().unwrap_or(0) > 0,
        "a Sequence token payout"
    );
    assert!(
        paid.get(&gold).copied().unwrap_or(0) > 0,
        "a payout in the second asset"
    );
    kit.scan(&node);
    assert_eq!(
        kit.balance_of(seq),
        before_seq + paid[&seq],
        "counted after one scan"
    );
    assert_eq!(
        kit.balance_of(gold),
        before_gold + paid[&gold],
        "counted after one scan"
    );
    assert_eq!(before_gold, 0, "the wallet held none of it before");
    let history = kit
        .wollet
        .transaction(&claim_id)
        .unwrap()
        .expect("in the history");
    assert_eq!(
        history.balance.get(&gold).copied().unwrap_or(0),
        paid[&gold] as i64,
        "the history shows it received"
    );

    // The browser wallets' calls, through the bindings: the same balance, the
    // join's coin held back, and a send of the Sequence token payout.
    let seq_coin = find_coin(&claim_tx, &kit.key_script(), seq);
    let gold_coin = find_coin(&claim_tx, &kit.key_script(), gold);
    let coin_json = |o: &OutPoint, asset: AssetId, value: u64| json!({"txid": o.txid.to_string(), "vout": o.vout, "asset": asset.to_string(), "value": value.to_string()});
    let fixture = json!({
        "policy_asset": seq.to_string(),
        "gold": gold.to_string(),
        "genesis_hash": kit.network.genesis_hash().to_string(),
        "mnemonic": MNEMONIC,
        "staker": kit.staker.to_hex(),
        "key_script": kit.key_script().as_bytes().to_hex(),
        "esplora_url": node.esplora_url,
        "pay_to": node_to.to_string(),
        "balance": {
            seq.to_string(): kit.balance_of(seq).to_string(),
            gold.to_string(): kit.balance_of(gold).to_string(),
        },
        "key_coins": [coin_json(&seq_coin, seq, paid[&seq]), coin_json(&gold_coin, gold, paid[&gold])],
    });
    let mut fixture = fixture;
    fixture["phase"] = json!("payout");
    let wasm_send = Txid::from_str(&wasm_half(&fixture)).unwrap();
    let wasm_tx = node_tx(&node, &wasm_send);
    assert_eq!(
        spent(&wasm_tx),
        HashSet::from([seq_coin]),
        "the bindings' send spends the payout"
    );
    assert!(node.produce(&pool).contains(&wasm_send));
    kit.scan(&node);
    println!("Sequence token payout sent by the bindings in {wasm_send}");

    // An ordinary send of the second asset, paying its fee in that asset.
    let gold_out = paid[&gold] / 2;
    let send_gold = kit.signed(
        TxBuilder::new(kit.network)
            .add_explicit_recipient(&node_to, gold_out, gold)
            .unwrap()
            .fee_asset(gold, 100_000_000),
    );
    assert!(
        spent(&send_gold).contains(&gold_coin),
        "the payout is spent"
    );
    assert_eq!(fee_of(&send_gold, seq), 0, "no Sequence token fee");
    assert!(
        fee_of(&send_gold, gold) > 0,
        "the fee is in the second asset"
    );
    let send_gold_id = kit.broadcast(&node, &send_gold);
    assert!(node.produce(&pool).contains(&send_gold_id));
    println!(
        "second asset sent in {send_gold_id}, fee {} in that asset",
        fee_of(&send_gold, gold)
    );

    // Everything left, the bindings' change included, in one send.
    let drain = kit.signed(
        TxBuilder::new(kit.network)
            .drain_lbtc_wallet()
            .drain_lbtc_to(node_to.clone()),
    );
    let drain_id = kit.broadcast(&node, &drain);
    assert!(node.produce(&pool).contains(&drain_id));
    assert!(confirmations(&node, &drain_id) >= 1);
    kit.scan(&node);
    assert_eq!(kit.balance_of(seq), 0);
    assert!(kit.wollet.staking_key_coins().unwrap().is_empty());
    println!("the rest sent in {drain_id}");
}

/// Run `lwk_wasm/tests/node/staking_key.js` on `fixture`; it needs `node` and
/// the wasm package built for node.js, linked as `lwk_node` in
/// `lwk_wasm/tests/node/node_modules` (`lwk_wasm/README.md`), and fails the
/// test without them. Returns the last line it prints.
fn wasm_half(fixture: &Json) -> String {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../lwk_wasm/tests/node");
    assert!(
        dir.join("node_modules/lwk_node").exists(),
        "the wasm half needs the node.js package linked as lwk_node in {}/node_modules \
         (lwk_wasm/README.md, \"Build for nodejs\")",
        dir.display()
    );
    let path = Path::new(env!("CARGO_TARGET_TMPDIR")).join("staking_key.json");
    std::fs::write(&path, serde_json::to_string_pretty(fixture).unwrap()).unwrap();
    let out = Command::new("node")
        .arg(dir.join("staking_key.js"))
        .arg(&path)
        .current_dir(&dir)
        .output()
        .expect("node runs");
    let _ = std::fs::remove_file(&path);
    let stdout = String::from_utf8_lossy(&out.stdout);
    println!("{stdout}");
    eprintln!("{}", String::from_utf8_lossy(&out.stderr));
    assert!(out.status.success(), "staking_key.js failed");
    stdout.lines().last().unwrap().trim().to_string()
}

#[test]
fn block_rewards_and_payments() {
    // The kit's staking key is the chain's producer.
    let probe = SwSigner::new(MNEMONIC, false).unwrap();
    let xprv = probe
        .derive_xprv(&DerivationPath::from_str("m/2/0").unwrap())
        .unwrap();
    let staker_secret = SecretKey::from_slice(&xprv.private_key.secret_bytes()).unwrap();
    let staker_pub = PublicKey::from_secret_key(&Secp256k1::new(), &staker_secret)
        .serialize()
        .to_vec();
    let producer = wif(&staker_secret);
    let mut node = Node::start("staking_key_rewards", chain_args(&staker_pub, 100 * COIN));
    node.produce(&producer);
    node.wallet("rescanblockchain", json!([]));
    let mut kit = Kit::new(&node);
    assert_eq!(kit.staker, staker_pub);
    let seq = *kit.network.policy_asset();
    node.restart(&[]);
    let node_addr =
        Address::from_str(node.wallet("getnewaddress", json!([])).as_str().unwrap()).unwrap();

    // --- A block reward at the key -----------------------------------------
    node.wallet("settxfee", json!([0.01]));
    node.wallet(
        "sendtoaddress",
        json!({"address": node_addr.to_string(), "amount": 1, "fee_asset_label": "bitcoin"}),
    );
    let reward_height = node.tip() + 1;
    node.produce(&producer);
    let reward_block = node.rpc(
        "getblock",
        json!([node.rpc("getblockhash", json!([reward_height])), 2]),
    );
    let coinbase = decode_hex(reward_block["tx"][0]["hex"].as_str().unwrap());
    let reward = find_coin(&coinbase, &kit.key_script(), seq);
    let reward_value = paid_to(&coinbase, &kit.key_script())[&seq];
    println!("block reward {reward_value} at {reward} in block {reward_height}");

    // --- Someone else pays the key ------------------------------------------
    node.wallet("settxfee", json!([0]));
    let third = Txid::from_str(
        node.wallet(
            "sendtoaddress",
            json!({"address": kit.key_address().to_string(), "amount": 3, "fee_asset_label": "bitcoin"}),
        )
        .as_str()
        .unwrap(),
    )
    .unwrap();
    let third_height = node.tip() + 1;
    assert!(node.produce(&producer).contains(&third));
    kit.scan(&node);
    assert_eq!(
        kit.balance_of(seq),
        3 * COIN,
        "the payment is counted, the reward not yet"
    );
    let coins = kit.wollet.staking_key_coins().unwrap();
    println!("staking key coins: {coins:?}");
    let listed_reward = coins.iter().find(|c| c.outpoint == reward).unwrap();
    assert!(listed_reward.coinbase && !listed_reward.spendable);
    assert_eq!(
        listed_reward.blocks_to_spend,
        MATURITY - (node.tip() + 1 - reward_height)
    );

    // --- The payment's block is taken back ----------------------------------
    let third_block = node.rpc("getblockhash", json!([third_height]));
    node.rpc("invalidateblock", json!([third_block]));
    // Restarted without its mempool, and with the node's wallet keeping its
    // own transaction to itself, so the payment is gone from the chain.
    node.restart(&["-walletbroadcast=0"]);
    node.produce(&producer);
    node.produce(&producer);
    // Not on the best chain, and not waiting to enter it.
    let gone = node.rpc("getrawtransaction", json!([third.to_string(), true]));
    println!(
        "the payment after its block was taken back: in_active_chain {}, confirmations {}",
        gone["in_active_chain"], gone["confirmations"]
    );
    assert_ne!(gone["in_active_chain"], json!(true));
    assert!(!node
        .rpc("getrawmempool", json!([]))
        .as_array()
        .unwrap()
        .contains(&json!(third.to_string())));
    kit.scan(&node);
    assert_eq!(kit.balance_of(seq), 0, "the payment left with its block");
    assert!(
        !kit.wollet
            .transactions()
            .unwrap()
            .iter()
            .any(|t| t.txid == third),
        "and with it the history"
    );
    // The node's wallet gives up its own copy, so that it is not sent again.
    node.wallet("abandontransaction", json!([third.to_string()]));
    node.restart(&[]);

    // --- Paid again, in the clear and in confidence -------------------------
    let third = Txid::from_str(
        node.wallet(
            "sendtoaddress",
            json!({"address": kit.key_address().to_string(), "amount": 3, "fee_asset_label": "bitcoin"}),
        )
        .as_str()
        .unwrap(),
    )
    .unwrap();
    let blinding =
        lwk_common::derive_blinding_key(kit.wollet.descriptor().unwrap(), &kit.key_script())
            .unwrap()
            .public_key(&Secp256k1::new());
    let blech = Address::from_script(
        &kit.key_script(),
        Some(blinding),
        kit.network.address_params(),
    )
    .unwrap();
    let hidden = Txid::from_str(
        node.wallet(
            "sendtoaddress",
            json!({"address": blech.to_string(), "amount": 2, "fee_asset_label": "bitcoin"}),
        )
        .as_str()
        .unwrap(),
    )
    .unwrap();
    let block = node.produce(&producer);
    assert!(block.contains(&third) && block.contains(&hidden));
    kit.scan(&node);
    assert_eq!(kit.balance_of(seq), 5 * COIN, "both counted");
    let coins = kit.wollet.staking_key_coins().unwrap();
    let confidential = coins.iter().find(|c| c.outpoint.txid == hidden).unwrap();
    assert!(confidential.confidential && confidential.value == 2 * COIN);
    println!("paid in confidence: {confidential:?}");

    // Both spent by one ordinary send; the change is blinded, as a
    // confidential input requires.
    let send = kit.signed(
        TxBuilder::new(kit.network)
            .add_explicit_recipient(&node_addr, 4 * COIN, seq)
            .unwrap(),
    );
    let ins = spent(&send);
    assert!(ins.iter().any(|o| o.txid == third) && ins.iter().any(|o| o.txid == hidden));
    assert!(
        !ins.contains(&reward),
        "the immature reward is not selected"
    );
    let send_id = kit.broadcast(&node, &send);
    assert!(node.produce(&producer).contains(&send_id));
    kit.scan(&node);
    println!("both coins sent in {send_id}");

    // --- A key history longer than one page ----------------------------------
    // 35 payments to the key, besides its block rewards: the esplora answers
    // 25 confirmed transactions a page. Every one is counted, through the
    // native client and the bindings, and the next scan deletes none.
    let mut paid = vec![];
    for i in 0..35 {
        let txid = node.wallet(
            "sendtoaddress",
            json!({"address": kit.key_address().to_string(), "amount": 0.1, "fee_asset_label": "bitcoin"}),
        );
        paid.push(Txid::from_str(txid.as_str().unwrap()).unwrap());
        if i % 10 == 9 {
            node.produce(&producer);
        }
    }
    node.produce(&producer);
    kit.scan(&node);
    let held = |kit: &Kit| -> HashSet<Txid> {
        kit.wollet
            .staking_key_coins()
            .unwrap()
            .iter()
            .map(|c| c.outpoint.txid)
            .collect()
    };
    assert!(
        paid.iter().all(|t| held(&kit).contains(t)),
        "all 35 payments counted"
    );
    let listed = held(&kit).len();
    assert!(listed > 25, "more than one page at the key: {listed}");
    kit.scan(&node);
    assert_eq!(held(&kit).len(), listed, "the next scan deletes none");
    let history_fx = json!({
        "phase": "history",
        "policy_asset": seq.to_string(),
        "genesis_hash": kit.network.genesis_hash().to_string(),
        "mnemonic": MNEMONIC,
        "staker": kit.staker.to_hex(),
        "esplora_url": node.esplora_url,
        "paid": paid.iter().map(|t| t.to_string()).collect::<Vec<_>>(),
        "coins": listed,
    });
    wasm_half(&history_fx);
    println!("{listed} coins at the key, over more than one page, all counted");

    // --- A drop with the tip unchanged ---------------------------------------
    // A send of one of those coins, whole, with no change (so nothing else
    // about the wallet moves), seen unconfirmed; the node then restarts
    // without its mempool, and no block comes. The next scan drops the send
    // and gives the coin back, through the native client and the bindings.
    let coin = OutPoint::new(paid[0], {
        let t = node_tx(&node, &paid[0]);
        find_coin(&t, &kit.key_script(), seq).vout
    });
    let with_coin = kit.balance_of(seq);
    let gone = kit.signed(
        TxBuilder::new(kit.network)
            .set_wallet_utxos(vec![coin])
            .drain_lbtc_wallet()
            .drain_lbtc_to(node_addr.clone()),
    );
    assert_eq!(spent(&gone), HashSet::from([coin]));
    assert!(
        gone.output
            .iter()
            .all(|o| o.is_fee() || o.script_pubkey == node_addr.script_pubkey()),
        "no change"
    );
    let gone_id = kit.broadcast(&node, &gone);
    kit.scan(&node);
    assert!(!kit
        .wollet
        .spendable_utxos()
        .unwrap()
        .iter()
        .any(|u| u.outpoint == coin));
    let update_path = Path::new(env!("CARGO_TARGET_TMPDIR")).join("staking_key_same_tip.update");
    let before_drop = json!({
        "phase": "dropped-before",
        "policy_asset": seq.to_string(),
        "genesis_hash": kit.network.genesis_hash().to_string(),
        "mnemonic": MNEMONIC,
        "staker": kit.staker.to_hex(),
        "esplora_url": node.esplora_url,
        "update_path": update_path.display().to_string(),
        "record": gone_id.to_string(),
        "child": gone_id.to_string(),
        "coin": {"txid": coin.txid.to_string(), "vout": coin.vout},
        "balance": kit.balance_of(seq).to_string(),
    });
    wasm_half(&before_drop);
    let tip = node.tip();
    // The send pays the node's own wallet, which would send it again on
    // start; it is told not to.
    node.restart(&["-walletbroadcast=0"]);
    assert_eq!(node.tip(), tip, "no block came");
    assert!(node
        .try_rpc("getrawtransaction", json!([gone_id.to_string(), true]))
        .is_err());
    let mut after_drop = before_drop.clone();
    after_drop["phase"] = json!("dropped-after");
    after_drop["esplora_url"] = json!(node.esplora_url);
    after_drop["balance"] = json!(with_coin.to_string());
    wasm_half(&after_drop);
    kit.scan(&node);
    assert!(
        !kit.wollet
            .transactions()
            .unwrap()
            .iter()
            .any(|t| t.txid == gone_id),
        "the dropped send leaves the history with the tip unchanged"
    );
    assert!(kit
        .wollet
        .spendable_utxos()
        .unwrap()
        .iter()
        .any(|u| u.outpoint == coin));
    assert_eq!(kit.balance_of(seq), with_coin);
    println!("a send dropped with the tip unchanged at {tip} left the wallet; its coin is back");

    // --- The wallet's own send, applied when sent, confirms with its block ---
    // Applied as the apps apply their own broadcast (height not known), seen
    // waiting by one scan, then mined: the first scan after its block gives it
    // and its change the block's height. Natively, then through the bindings.
    let own = kit.signed(
        TxBuilder::new(kit.network)
            .add_explicit_recipient(&node_addr, COIN / 10, seq)
            .unwrap(),
    );
    let own_id = kit.broadcast(&node, &own);
    kit.wollet.apply_transaction(own.clone()).unwrap();
    let own_height = |kit: &Kit| {
        kit.wollet
            .transactions()
            .unwrap()
            .into_iter()
            .find(|t| t.txid == own_id)
            .expect("the wallet holds its own send")
            .height
    };
    assert_eq!(own_height(&kit), None);
    kit.scan(&node);
    assert_eq!(own_height(&kit), None, "waiting");
    assert!(node.produce(&producer).contains(&own_id));
    kit.scan(&node);
    assert_eq!(own_height(&kit), Some(node.tip()), "confirmed at its block");
    let change: Vec<_> = kit
        .wollet
        .spendable_utxos()
        .unwrap()
        .into_iter()
        .filter(|u| u.outpoint.txid == own_id)
        .collect();
    assert!(!change.is_empty(), "the send made a coin of the wallet's");
    assert!(
        change.iter().all(|u| u.height == Some(node.tip())),
        "its coins are confirmed"
    );
    println!(
        "the wallet's own send {own_id}, applied when sent, read confirmed at {}",
        node.tip()
    );
    // The bindings: the JS half sends and applies, scans while it waits, then
    // signals; the block is made here; the JS half scans and checks.
    let signal = Path::new(env!("CARGO_TARGET_TMPDIR")).join("staking_key_own_send");
    let sent = signal.with_extension("sent");
    let mined = signal.with_extension("mined");
    let _ = std::fs::remove_file(&sent);
    let _ = std::fs::remove_file(&mined);
    let own_fx = json!({
        "phase": "own-send",
        "policy_asset": seq.to_string(),
        "genesis_hash": kit.network.genesis_hash().to_string(),
        "mnemonic": MNEMONIC,
        "staker": kit.staker.to_hex(),
        "esplora_url": node.esplora_url,
        "pay_to": node_addr.to_string(),
        "sent_path": sent.display().to_string(),
        "mined_path": mined.display().to_string(),
    });
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../lwk_wasm/tests/node");
    let fx_path = Path::new(env!("CARGO_TARGET_TMPDIR")).join("staking_key_own_send.json");
    std::fs::write(&fx_path, own_fx.to_string()).unwrap();
    let mut js = Command::new("node")
        .arg(dir.join("staking_key.js"))
        .arg(&fx_path)
        .current_dir(&dir)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("node runs");
    let t0 = Instant::now();
    while !sent.exists() {
        if let Ok(Some(status)) = js.try_wait() {
            let out = js.wait_with_output().unwrap();
            panic!(
                "staking_key.js ended ({status}) before sending: {}{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
        }
        assert!(
            t0.elapsed() < Duration::from_secs(120),
            "the JS half did not send"
        );
        std::thread::sleep(Duration::from_millis(200));
    }
    let js_send = Txid::from_str(std::fs::read_to_string(&sent).unwrap().trim()).unwrap();
    assert!(node.produce(&producer).contains(&js_send));
    std::fs::write(&mined, node.tip().to_string()).unwrap();
    let out = js.wait_with_output().unwrap();
    println!("{}", String::from_utf8_lossy(&out.stdout));
    eprintln!("{}", String::from_utf8_lossy(&out.stderr));
    assert!(out.status.success(), "staking_key.js own-send failed");
    let _ = std::fs::remove_file(&fx_path);
    let _ = std::fs::remove_file(&sent);
    let _ = std::fs::remove_file(&mined);
    kit.scan(&node);

    // --- The reward, one block before it may be spent -----------------------
    while kit
        .wollet
        .staking_key_coins()
        .unwrap()
        .iter()
        .find(|c| c.outpoint == reward)
        .unwrap()
        .blocks_to_spend
        > 1
    {
        node.produce(&producer);
        kit.scan(&node);
    }
    assert!(!kit
        .wollet
        .spendable_utxos()
        .unwrap()
        .iter()
        .any(|u| u.outpoint == reward));
    // A spend of it, signed by the key, in the next block: refused.
    let mut early = Transaction {
        version: 2,
        lock_time: LockTime::ZERO,
        input: vec![TxIn {
            previous_output: reward,
            is_pegin: false,
            script_sig: Script::new(),
            sequence: Sequence::from_consensus(0xffff_fffd),
            asset_issuance: Default::default(),
            witness: TxInWitness::default(),
        }],
        output: vec![
            explicit(seq, reward_value - 1_000, node_addr.script_pubkey()),
            TxOut::new_fee(1_000, seq),
        ],
    };
    sign_key_coin_input(&mut early, 0, reward_value, &kit.staker_secret).unwrap();
    let by_mempool = node.refusal(&early);
    let by_block = node
        .block_verdict(&producer, &[early.clone()])
        .expect_err("a block carrying it is invalid");
    println!("reward spent one block early: mempool \"{by_mempool}\"; block {by_block}");
    assert!(by_mempool.contains("bad-txns-premature-spend-of-coinbase"));
    assert!(by_block.contains("bad-txns-premature-spend-of-coinbase"));
    kit.scan(&node);
    // block_verdict advanced the chain by one: the reward is mature now.
    let listed = kit
        .wollet
        .staking_key_coins()
        .unwrap()
        .into_iter()
        .find(|c| c.outpoint == reward)
        .unwrap();
    assert_eq!(listed.blocks_to_spend, 0);
    assert!(listed.spendable);
    let drain = kit.signed(
        TxBuilder::new(kit.network)
            .drain_lbtc_wallet()
            .drain_lbtc_to(node_addr.clone()),
    );
    assert!(
        spent(&drain).contains(&reward),
        "the mature reward is spent"
    );
    let younger: Vec<_> = kit
        .wollet
        .staking_key_coins()
        .unwrap()
        .into_iter()
        .filter(|c| c.coinbase && c.blocks_to_spend > 0)
        .collect();
    assert!(!younger.is_empty(), "the blocks since paid the key too");
    assert!(kit
        .wollet
        .staking_key_coins()
        .unwrap()
        .iter()
        .all(|c| c.value > 0));
    assert!(
        younger.iter().all(|c| !spent(&drain).contains(&c.outpoint)),
        "no younger reward is spent"
    );
    // The drain is only built: it also takes the blinded change of the send
    // above into an all-explicit transaction, which a drain to an explicit
    // address cannot balance. The reward goes out in an ordinary send.
    let send = kit.signed(
        TxBuilder::new(kit.network)
            .set_wallet_utxos(vec![reward])
            .add_explicit_recipient(&node_addr, reward_value / 2, seq)
            .unwrap(),
    );
    assert_eq!(spent(&send), HashSet::from([reward]));
    let send_id = kit.broadcast(&node, &send);
    assert!(node.produce(&producer).contains(&send_id));
    println!("mature reward sent in {send_id}");
}

fn explicit(asset: AssetId, value: u64, spk: Script) -> TxOut {
    TxOut {
        asset: elements::confidential::Asset::Explicit(asset),
        value: elements::confidential::Value::Explicit(value),
        nonce: elements::confidential::Nonce::Null,
        script_pubkey: spk,
        witness: elements::TxOutWitness::default(),
    }
}

/// The fee `tx` pays in `asset`.
fn fee_of(tx: &Transaction, asset: AssetId) -> u64 {
    tx.output
        .iter()
        .filter(|o| o.is_fee() && o.asset.explicit() == Some(asset))
        .filter_map(|o| o.value.explicit())
        .sum()
}

/// The one explicit `asset` output of `tx` paying `script`.
fn find_coin(tx: &Transaction, script: &Script, asset: AssetId) -> OutPoint {
    let found: Vec<_> = tx
        .output
        .iter()
        .enumerate()
        .filter(|(_, o)| &o.script_pubkey == script && o.asset.explicit() == Some(asset))
        .collect();
    assert_eq!(found.len(), 1, "one {asset} output to the key");
    OutPoint::new(tx.txid(), found[0].0 as u32)
}
