//! Stake record transactions built and signed by the kit, confirmed in blocks
//! a real `sequentiad` produces.
//!
//! Each test starts a proof-of-stake `sequentiad` on a fresh `elementsregtest`
//! chain, funds a kit wallet from the genesis output, then restarts the node on
//! its default relay policy, under which every kit transaction must relay.
//!
//! `records_from_block_one`, on a chain with the second generation of stake
//! records and the record hardening in force from block 1 (every new chain):
//!
//! - a bond (the wallet's PSET path), its script equal to the node's
//!   `getstakescript`;
//! - a delegation created with a coin of its controller: the wallet pays the
//!   staking key's `P2WPKH`, and the record's transaction spends it, both mined
//!   in one block; the record funded by wallet coins alone is refused
//!   (`bad-delegation-unauthorized`);
//! - a re-point and a reclaim of that record;
//! - a payout announcement by the staking key, created the same way, and its
//!   withdrawal while still inside its notice;
//! - an unbond in two steps: the stake into its unbonding output, and, once the
//!   unbonding depth has passed, the unbonding output to the wallet (refused
//!   before it with `bad-unbond-premature`).
//!
//! Every record spend is signed for the next block, which on this chain is the
//! second generation. Each wrong case (the record from wallet coins alone, the
//! same spend signed the legacy way, the claim before the depth) is refused by
//! the node's mempool and by a block, with the reason it names: the block the
//! node produces next, taken back, with the transaction added, judged by
//! `testproposedblock`; the right transaction is valid in that same block.
//!
//! `records_across_the_fork_height`, on a chain switching at height 12: below
//! it a record created from wallet coins alone is valid and a re-point is
//! signed the legacy way (the second-generation signature refused); at it the
//! reclaim is signed the second-generation way (the legacy one refused).
//!
//! `record_statements_in_blocks` creates and moves a record with its statement
//! (one of 78 bytes among them, the length every testnet statement has), and
//! refuses each wrong statement; `statements_below_the_height` confirms the
//! forms with and without a statement below the stake-authorization height;
//! `record_from_before_the_rule_moved_in_its_first_block` moves a record made
//! with no statement in the first block that needs one.
//!
//! The first two tests then run `lwk_wasm/tests/node/stake_records.js`, which
//! builds every confirmed transaction again through the wasm bindings, from the
//! recipe a browser wallet would pass, and must get it byte for byte; checks
//! what the bindings refuse to sign; and measures each transaction as the node
//! does. That half needs `node` and the wasm package built for node.js, linked
//! as `lwk_node` in `lwk_wasm/tests/node/node_modules` (`lwk_wasm/README.md`);
//! without the package those tests fail.
//!
//! Needs `SEQUENTIAD_EXEC` (or `ELEMENTSD_EXEC`) pointing at a `sequentiad`:
//!
//! ```text
//! SEQUENTIAD_EXEC=/path/to/sequentiad \
//!   cargo test -p lwk_wollet --features sequentia --test sequentia_stake_records -- --nocapture
//! ```
//!
//! Without it the tests fail and say what they need: a test that cannot run
//! must not pass.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::str::FromStr;
use std::time::{Duration, Instant};

use elements::bitcoin::bip32::{ChildNumber, DerivationPath};
use elements::confidential::{Asset, Nonce, Value};
use elements::encode::{deserialize, serialize};
use elements::hashes::{sha256d, Hash as _};
use elements::hex::{FromHex, ToHex};
use elements::secp256k1_zkp::{PublicKey, Secp256k1, SecretKey};
use elements::{
    AssetId, BlockExtData, BlockHash, BlockHeader, LockTime, OutPoint, Script, Sequence,
    Transaction, TxIn, TxInWitness, TxMerkleNode, TxOut, TxOutWitness, Txid,
};
use lwk_common::{DescriptorBlindingKey, ElementsParamsBuilder, Network, Signer as _, Singlesig};
use lwk_signer::SwSigner;
use lwk_wollet::clients::LastUnused;
use lwk_wollet::sequentia_stake_records::find_key_coins;
use lwk_wollet::{
    build_delegation_create_tx, build_delegation_spend_tx, build_record_create_tx,
    build_unbond_claim_tx, build_unbond_tx, parse_record_statement, pos_records_v2_height,
    record_statement_expiry, record_statement_hash, sequentia_delegation_script,
    sequentia_stake_script, sign_key_coin_input, sign_stake_record_input, Chain,
    DelegationCreatePlan, DelegationSpendPlan, DownloadTxResult, RecordCreatePlan, StakeOutput,
    StakeRecordSigning, TxBuilder, UnbondClaimPlan, UnbondPlan, UnbondingOutput, Update, Wollet,
    WolletBuilder, WolletDescriptor,
};
use serde_json::{json, Value as Json};

const COIN: u64 = 100_000_000;
/// Network fee of every raw record transaction, in atoms: over 4 atoms a vbyte
/// for the largest, a record created with its statement and change.
const FEE: u64 = 2_000;
/// A record's own value.
const RECORD: u64 = 100_000;
/// The wallet's PSET fee rate, atoms per 1000 vbytes.
const FEE_RATE: f32 = 2_000.0;
/// The chain's unbonding period (blocks), hence the bond's relative lock.
const UNBONDING: u32 = 5;
/// Blocks an unbonding output waits before it may be claimed.
const UNBOND_DEPTH: u32 = 3;
/// Blocks between a payout announcement and its activation, at least.
const NOTICE: u32 = 3;
/// A published test mnemonic: the wallet holds nothing outside these tests.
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

/// A port no one is listening on: from `TEST_RUNNER_PORT_MIN` upwards when it
/// is set (as the node's own test framework takes it, so that suites sharing a
/// machine keep to their own range), otherwise one the system picks.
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
            "-disablewallet".into(),
            "-txindex=1".into(),
            // Scripts checked one by one, so a refusal names its script error.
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
            .expect("sequentia_stake_records needs SEQUENTIAD_EXEC set to a sequentiad binary");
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

    fn tip(&self) -> u32 {
        self.rpc("getblockcount", json!([])).as_u64().unwrap() as u32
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

    /// The reason the mempool refuses `tx_hex`; panics if it would accept it.
    fn refusal(&self, tx_hex: &str) -> String {
        let r = &self.rpc("testmempoolaccept", json!([[tx_hex]]))[0];
        assert_eq!(
            r["allowed"],
            json!(false),
            "the node accepts what it should refuse: {r}"
        );
        r["reject-reason"].as_str().unwrap().to_string()
    }

    /// What a block makes of each variant: the block this node produces next,
    /// taken back (`invalidateblock`), with the variant's transactions added
    /// and its merkle root recomputed, judged by `testproposedblock`. That runs
    /// every check a block must pass except the leader's signature over its
    /// hash, the one thing adding a transaction breaks. Every variant is judged
    /// at the same height; the node then returns to its block, so the chain
    /// advances by one.
    ///
    /// The relay policy's verdict can hide a consensus flaw; this one cannot.
    fn block_verdicts(
        &self,
        staker_wif: &str,
        variants: &[Vec<Transaction>],
    ) -> Vec<Result<(), String>> {
        let r = self.rpc("generateposblock", json!([staker_wif]));
        let hash = r["hash"].as_str().unwrap().to_string();
        let block =
            Vec::<u8>::from_hex(self.rpc("getblock", json!([hash, 0])).as_str().unwrap()).unwrap();
        // The header as the node serialises it: this chain has no Bitcoin
        // anchor, so it is spliced as bytes rather than decoded.
        let header = Vec::<u8>::from_hex(
            self.rpc("getblockheader", json!([hash, false]))
                .as_str()
                .unwrap(),
        )
        .unwrap();
        assert_eq!(&block[..header.len()], header.as_slice());
        let txs: Vec<Transaction> = deserialize(&block[header.len()..]).unwrap();
        assert_eq!(txs.len(), 1, "the block carries only its coinbase");
        // The merkle root follows the version and the previous block's hash.
        assert_eq!(
            &header[36..68],
            merkle_root(&txs).to_byte_array().as_slice()
        );
        self.rpc("invalidateblock", json!([hash]));
        let verdicts = variants
            .iter()
            .map(|extra| {
                let mut all = txs.clone();
                all.extend(extra.iter().cloned());
                commit_witnesses(&mut all);
                let mut proposal = header.clone();
                proposal[36..68].copy_from_slice(&merkle_root(&all).to_byte_array());
                proposal.extend(serialize(&all));
                self.try_rpc("testproposedblock", json!([proposal.to_hex()]))
                    .map(|_| ())
            })
            .collect();
        self.rpc("reconsiderblock", json!([hash]));
        assert_eq!(self.rpc("getbestblockhash", json!([])), json!(hash));
        verdicts
    }
}

impl Drop for Node {
    fn drop(&mut self) {
        self.stop();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// The script error of a record spend signed the legacy way where the second
/// generation is in force: the record is checked against the segwit-v0 hash,
/// a mismatching signature must be empty (NULLFAIL), and the record rules
/// enforce that in a block as well as in the mempool.
const WRONG_HASH: &str = "(Signature must be zero for failed CHECK(MULTI)SIG operation)";
/// The script error of a record spend signed the second-generation way below
/// the fork height: the legacy check fails, and a block (which does not
/// enforce NULLFAIL on legacy scripts) sees a false result.
const FALSE_RESULT: &str =
    "(Script evaluated without error but finished with a false/empty top stack element)";

/// `bad` is refused by the node's relay policy and by a block, for the reasons
/// given, and `good` (the same thing done right, possibly several
/// transactions) is valid in that same block. Prints the reasons.
fn refused_everywhere(
    node: &Node,
    producer: &str,
    bad: &Transaction,
    good: &[&Transaction],
    what: &str,
    policy: &str,
    block: &str,
) {
    let by_policy = node.refusal(&hex_of(bad));
    let mut variants = vec![vec![bad.clone()]];
    if !good.is_empty() {
        variants.push(good.iter().map(|t| (*t).clone()).collect());
    }
    let verdicts = node.block_verdicts(producer, &variants);
    let by_block = verdicts[0]
        .clone()
        .expect_err("a block carrying it must be invalid");
    println!("{what}: mempool \"{by_policy}\"; block {by_block}");
    assert!(
        by_policy.contains(policy),
        "{what}: mempool said {by_policy}"
    );
    assert!(by_block.contains(block), "{what}: block said {by_block}");
    if let Some(v) = verdicts.get(1) {
        v.clone()
            .expect("the same block carrying the right transaction is valid");
    }
}

/// A record spend signed for the wrong generation is refused by the mempool
/// and by a block, which accepts the same spend signed for the right one.
/// `in_block` is the script error the block reports.
///
/// The node labels every script failure `mempool-script-verify-flag-failed`
/// when the flags include any standard-only bit, which block flags do (CLTV,
/// CSV, witness), so the label is the same in both places; the verdict on
/// the block is what makes the refusal a consensus one.
fn wrong_signature_refused(
    node: &Node,
    producer: &str,
    bad_hex: &str,
    good_hex: &str,
    what: &str,
    in_block: &str,
) {
    refused_everywhere(
        node,
        producer,
        &decode(bad_hex),
        &[&decode(good_hex)],
        what,
        &format!("script-verify-flag-failed {WRONG_HASH}"),
        &format!("script-verify-flag-failed {in_block}"),
    );
}

/// Rewrite the coinbase's witness commitment for the block's transactions, as
/// the node computes it in Elements mode: a fast merkle root over each
/// transaction's witness-only hash, hashed with the coinbase's witness nonce.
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

/// A block's merkle root: the Bitcoin tree over its transaction ids.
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

/// The chain's consensus options: one staker, short periods, and whatever
/// `extra` sets (the fork heights).
fn chain_args(producer_pub: &[u8], extra: &[&str]) -> Vec<String> {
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
    args.push(format!("-posunbonding={UNBONDING}"));
    args.push(format!("-posunbonddepth={UNBOND_DEPTH}"));
    args.push(format!("-pospayoutnotice={NOTICE}"));
    args.push(format!("-staker={}:{}", producer_pub.to_hex(), COIN));
    args.extend(extra.iter().map(|s| s.to_string()));
    args
}

/// A kit wallet and its staking key, on the node's chain.
struct Kit {
    network: Network,
    signer: SwSigner,
    wollet: Wollet,
    staker_secret: SecretKey,
    staker: Vec<u8>,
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
        // The staking key, m/2/0, as every wallet on the kit derives it.
        let xprv = signer
            .derive_xprv(&DerivationPath::from_str("m/2/0").unwrap())
            .unwrap();
        let staker_secret = SecretKey::from_slice(&xprv.private_key.secret_bytes()).unwrap();
        let staker = PublicKey::from_secret_key(&Secp256k1::new(), &staker_secret)
            .serialize()
            .to_vec();
        Kit {
            network,
            signer,
            wollet,
            staker_secret,
            staker,
        }
    }

    fn asset(&self) -> AssetId {
        *self.network.policy_asset()
    }

    fn genesis(&self) -> BlockHash {
        self.network.genesis_hash()
    }

    fn address_spk(&self, index: u32) -> Script {
        self.wollet
            .address(Some(index))
            .unwrap()
            .address()
            .script_pubkey()
    }

    /// Build, sign and finalize a wallet transaction on the PSET path.
    fn pset_tx(&self, builder: TxBuilder) -> Transaction {
        let mut pset = builder
            .fee_rate(Some(FEE_RATE))
            .finish(&self.wollet)
            .unwrap();
        self.signer.sign(&mut pset).unwrap();
        self.wollet.finalize(&mut pset).unwrap()
    }

    fn applied(&mut self, tx: &Transaction) {
        self.wollet.apply_transaction(tx.clone()).unwrap();
    }

    /// The signature the node wants for a spend entering its next block.
    fn signing(&self, node: &Node, records_v2_height: u32) -> StakeRecordSigning {
        StakeRecordSigning::for_next_block(node.tip(), records_v2_height)
    }
}

/// Teach the wallet its first scripts, which a scan of a blockchain backend
/// would; the test then hands it each transaction it makes or receives
/// (`Wollet::apply_transaction`), which recognises only scripts it knows.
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

/// Fund the kit wallet from the genesis output, then put the node on its
/// default relay policy. Returns the funding transaction.
fn fund(node: &mut Node, kit: &mut Kit, producer_wif: &str) -> Transaction {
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
    let to_wallet = 2 * 200 * COIN;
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
            explicit(asset, 200 * COIN, kit.address_spk(0)),
            explicit(asset, 200 * COIN, kit.address_spk(1)),
            explicit(asset, value - to_wallet - fee, Script::from(vec![0x51])),
            TxOut::new_fee(fee, asset),
        ],
    };
    let id = node.send(&hex_of(&tx));
    assert!(node.produce(producer_wif).contains(&id));
    kit.applied(&tx);

    node.restart_with_default_policy();
    // The remainder at OP_TRUE is now unspendable under relay policy: from here
    // on, what the node accepts is what the testnet would relay.
    let spend_rest = Transaction {
        version: 2,
        lock_time: LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint::new(id, 2),
            is_pegin: false,
            script_sig: Script::new(),
            sequence: Sequence::from_consensus(0xffff_fffe),
            asset_issuance: Default::default(),
            witness: TxInWitness::default(),
        }],
        output: vec![
            explicit(asset, COIN, kit.address_spk(2)),
            explicit(
                asset,
                value - to_wallet - 2 * fee - COIN,
                kit.address_spk(3),
            ),
            TxOut::new_fee(fee, asset),
        ],
    };
    assert_eq!(
        node.refusal(&hex_of(&spend_rest)),
        "bad-txns-nonstandard-inputs"
    );
    tx
}

/// One transaction for the wasm half: what a wallet hands the binding `fun`
/// (`recipe`, the mnemonic added there) and the transaction the node confirmed.
fn wasm_case(what: &str, fun: &str, mut recipe: Json, raw: &str, signing: Option<&str>) -> Json {
    recipe["locktime"] = json!(decode(raw).lock_time.to_consensus_u32());
    let mut case = json!({
        "what": what,
        "fn": fun,
        "recipe": recipe,
        "raw_hex": raw,
        "txid": decode(raw).txid().to_string(),
    });
    if let Some(signing) = signing {
        case["signing"] = json!(signing);
    }
    case
}

/// The wasm half: `lwk_wasm/tests/node/stake_records.js` builds every case
/// through the bindings and must get the transaction the node confirmed, and
/// measures every case and each of `extra` (`(what, raw hex)`) as the node's
/// `decoderawtransaction` does. It needs `node` and the wasm package built for
/// node.js, linked as `lwk_node` in `lwk_wasm/tests/node/node_modules`
/// (`lwk_wasm/README.md`); without them the test fails, since a half that
/// cannot run must not pass.
fn wasm_half(
    name: &str,
    node: &Node,
    kit: &Kit,
    cases: Vec<Json>,
    signing: Vec<Json>,
    extra: Vec<(&str, String)>,
) {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../lwk_wasm/tests/node");
    assert!(
        dir.join("node_modules/lwk_node").exists(),
        "the wasm half needs the node.js package linked as lwk_node in {}/node_modules \
         (lwk_wasm/README.md, \"Build for nodejs\")",
        dir.display()
    );
    let mut measured: Vec<(String, String)> = cases
        .iter()
        .map(|c| {
            (
                c["what"].as_str().unwrap().to_string(),
                c["raw_hex"].as_str().unwrap().to_string(),
            )
        })
        .collect();
    measured.extend(extra.into_iter().map(|(w, h)| (w.to_string(), h)));
    let sizes: Vec<Json> = measured
        .into_iter()
        .map(|(what, raw_hex)| {
            let d = node.rpc("decoderawtransaction", json!([raw_hex]));
            json!({"what": what, "raw_hex": raw_hex, "vsize": d["vsize"], "weight": d["weight"]})
        })
        .collect();
    let fixture = json!({
        "policy_asset": kit.asset().to_string(),
        "genesis_hash": node.rpc("getblockhash", json!([0])),
        "mnemonic": MNEMONIC,
        "staker": kit.staker.to_hex(),
        "unbond_script": lwk_wollet::sequentia_unbond_script(&kit.staker).as_bytes().to_hex(),
        "signing": signing,
        "cases": cases,
        "sizes": sizes,
    });
    let path = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("{name}.json"));
    std::fs::write(&path, serde_json::to_string_pretty(&fixture).unwrap()).unwrap();
    let out = Command::new("node")
        .arg(dir.join("stake_records.js"))
        .arg(&path)
        .current_dir(&dir)
        .output()
        .expect("node runs");
    let _ = std::fs::remove_file(&path);
    println!("{}", String::from_utf8_lossy(&out.stdout));
    eprintln!("{}", String::from_utf8_lossy(&out.stderr));
    assert!(out.status.success(), "stake_records.js failed");
}

/// The unblinded address string of the wallet's receive address `index`.
fn address_string(kit: &Kit, index: u32) -> String {
    kit.wollet
        .address(Some(index))
        .unwrap()
        .address()
        .to_unconfidential()
        .to_string()
}

#[test]
fn records_from_block_one() {
    let (producer_sk, producer_pub) = random_key();
    let producer = wif(&producer_sk);
    // The fork heights are left at the custom chain's default: block 1.
    let mut node = Node::start("stake_records_block_one", chain_args(&producer_pub, &[]));
    let mut kit = Kit::new(&node);
    let v2_height = pos_records_v2_height(&kit.network);
    assert_eq!(v2_height, 1);
    fund(&mut node, &mut kit, &producer);
    let asset = kit.asset();
    let staker = kit.staker.clone();
    let staker_hex = staker.to_hex();
    let mut wasm = vec![];

    // --- Bond -------------------------------------------------------------
    let stake_script = sequentia_stake_script(&staker, UNBONDING);
    assert_eq!(
        stake_script.as_bytes().to_hex(),
        node.rpc("getstakescript", json!([staker_hex, UNBONDING]))["script"]
            .as_str()
            .unwrap(),
        "the kit's staking script is the node's"
    );
    let bond =
        kit.pset_tx(TxBuilder::new(kit.network).add_stake_output(&staker, UNBONDING, 50 * COIN));
    let bond_id = node.send(&hex_of(&bond));
    assert!(node.produce(&producer).contains(&bond_id));
    let bond_height = node.tip();
    kit.applied(&bond);
    let bond_vout = bond
        .output
        .iter()
        .position(|o| o.script_pubkey == stake_script)
        .unwrap() as u32;
    assert_eq!(
        node.rpc("getstakerinfo", json!([false, true]))[&staker_hex],
        json!(50 * COIN)
    );
    println!("bond {bond_id} at {bond_height}");

    // --- Delegation, created with a coin of the controller -----------------
    let (_, pool_p) = random_key();
    let (_, pool_q) = random_key();

    // The wallet's coins alone no longer authorise a record.
    let unauthorised =
        kit.pset_tx(TxBuilder::new(kit.network).add_delegation_output(&staker, &pool_p, RECORD));

    let pay =
        kit.pset_tx(TxBuilder::new(kit.network).add_record_authorization(&staker, RECORD + FEE));
    let coins = find_key_coins(&pay, &staker, asset);
    assert_eq!(coins.len(), 1);
    let (coin_vout, coin_value) = coins[0];
    let (create_raw, create_id) = build_delegation_create_tx(&DelegationCreatePlan {
        coin_txid: pay.txid(),
        coin_vout,
        coin_value,
        asset,
        controller_secret: kit.staker_secret,
        signer: pool_p.clone(),
        record_value: RECORD,
        change_spk: kit.address_spk(4),
        fee_atoms: FEE,
        dust_floor: 1_000,
        locktime: node.tip(),
        genesis_hash: kit.genesis(),
        expiry_height: record_statement_expiry(node.tip()),
    })
    .unwrap();
    refused_everywhere(
        &node,
        &producer,
        &unauthorised,
        &[&pay, &decode(&create_raw)],
        "record funded by wallet coins alone",
        "bad-delegation-unauthorized",
        "bad-delegation-unauthorized",
    );
    let join_payment = hex_of(&pay);
    let pay_id = node.send(&hex_of(&pay));
    assert_eq!(node.send(&create_raw), create_id);
    wasm.push(wasm_case(
        "delegation created with the controller's coin",
        "buildDelegationCreateTx",
        json!({
            "coinTxHex": hex_of(&pay),
            "signer": pool_p.to_hex(),
            "recordValue": RECORD.to_string(),
            "feeAtoms": FEE.to_string(),
        }),
        &create_raw,
        None,
    ));
    let block = node.produce(&producer);
    assert!(
        block.contains(&pay_id) && block.contains(&create_id),
        "mined together"
    );
    kit.applied(&pay);
    assert_eq!(
        node.rpc("getdelegationinfo", json!([]))[&staker_hex],
        json!(pool_p.to_hex())
    );
    println!(
        "authorising payment {pay_id} and delegation {create_id} in block {}",
        node.tip()
    );

    // --- Re-point ---------------------------------------------------------
    let signing = kit.signing(&node, v2_height);
    assert_eq!(signing, StakeRecordSigning::SegwitV0);
    let repoint = |signing| DelegationSpendPlan {
        record_txid: create_id,
        record_vout: 0,
        record_value: RECORD,
        asset,
        current_signer: pool_p.clone(),
        controller_secret: kit.staker_secret,
        rotate_to: Some(pool_q.clone()),
        reclaim_spk: Script::new(),
        fee_atoms: FEE,
        dust_floor: 1_000,
        locktime: node.tip(),
        signing,
        genesis_hash: kit.genesis(),
        expiry_height: record_statement_expiry(node.tip()),
    };
    let (legacy_raw, _) = build_delegation_spend_tx(&repoint(StakeRecordSigning::Legacy)).unwrap();
    let (repoint_raw, repoint_id) = build_delegation_spend_tx(&repoint(signing)).unwrap();
    wrong_signature_refused(
        &node,
        &producer,
        &legacy_raw,
        &repoint_raw,
        "re-point signed the legacy way",
        WRONG_HASH,
    );
    node.send(&repoint_raw);
    assert!(node.produce(&producer).contains(&repoint_id));
    wasm.push(wasm_case(
        "re-point",
        "buildDelegationSpendTx",
        json!({
            "recordTxid": create_id.to_string(),
            "recordVout": 0,
            "recordValue": RECORD.to_string(),
            "currentSigner": pool_p.to_hex(),
            "rotateTo": pool_q.to_hex(),
            "feeAtoms": FEE.to_string(),
        }),
        &repoint_raw,
        Some("segwitV0"),
    ));
    assert_eq!(
        node.rpc("getdelegationinfo", json!([]))[&staker_hex],
        json!(pool_q.to_hex())
    );
    println!("re-point {repoint_id} in block {}", node.tip());

    // --- Reclaim ----------------------------------------------------------
    let reclaim = |signing| DelegationSpendPlan {
        record_txid: repoint_id,
        record_vout: 0,
        record_value: RECORD - FEE,
        asset,
        current_signer: pool_q.clone(),
        controller_secret: kit.staker_secret,
        rotate_to: None,
        reclaim_spk: kit.address_spk(5),
        fee_atoms: FEE,
        dust_floor: 1_000,
        locktime: node.tip(),
        signing,
        genesis_hash: kit.genesis(),
        expiry_height: record_statement_expiry(node.tip()),
    };
    let (legacy_raw, _) = build_delegation_spend_tx(&reclaim(StakeRecordSigning::Legacy)).unwrap();
    let (reclaim_raw, reclaim_id) =
        build_delegation_spend_tx(&reclaim(kit.signing(&node, v2_height))).unwrap();
    wrong_signature_refused(
        &node,
        &producer,
        &legacy_raw,
        &reclaim_raw,
        "reclaim signed the legacy way",
        WRONG_HASH,
    );
    node.send(&reclaim_raw);
    assert!(node.produce(&producer).contains(&reclaim_id));
    wasm.push(wasm_case(
        "reclaim",
        "buildDelegationSpendTx",
        json!({
            "recordTxid": repoint_id.to_string(),
            "recordVout": 0,
            "recordValue": (RECORD - FEE).to_string(),
            "currentSigner": pool_q.to_hex(),
            "reclaimAddress": address_string(&kit, 5),
            "feeAtoms": FEE.to_string(),
        }),
        &reclaim_raw,
        Some("segwitV0"),
    ));
    assert!(node
        .rpc("getdelegationinfo", json!([]))
        .get(&staker_hex)
        .is_none());
    kit.applied(&decode(&reclaim_raw));
    println!("reclaim {reclaim_id} in block {}", node.tip());

    // --- Payout announcement, and its withdrawal inside the notice ---------
    let activation = node.tip() + NOTICE + 10;
    let payout_script = Script::from(
        Vec::<u8>::from_hex(
            node.rpc(
                "getpayoutscript",
                json!([
                    staker_hex,
                    activation,
                    "direct",
                    kit.address_spk(6).as_bytes().to_hex()
                ]),
            )["script"]
                .as_str()
                .unwrap(),
        )
        .unwrap(),
    );
    let pay =
        kit.pset_tx(TxBuilder::new(kit.network).add_record_authorization(&staker, RECORD + FEE));
    let (coin_vout, coin_value) = find_key_coins(&pay, &staker, asset)[0];
    let (announce_raw, announce_id) = build_record_create_tx(&RecordCreatePlan {
        coin_txid: pay.txid(),
        coin_vout,
        coin_value,
        asset,
        key_secret: kit.staker_secret,
        record_script: payout_script.clone(),
        record_value: RECORD,
        change_spk: kit.address_spk(7),
        fee_atoms: FEE,
        dust_floor: 1_000,
        locktime: node.tip(),
        genesis_hash: kit.genesis(),
        expiry_height: record_statement_expiry(node.tip()),
    })
    .unwrap();
    let pay_id = node.send(&hex_of(&pay));
    node.send(&announce_raw);
    let block = node.produce(&producer);
    assert!(
        block.contains(&pay_id) && block.contains(&announce_id),
        "mined together"
    );
    kit.applied(&pay);
    let policies = node.rpc("getpayoutinfo", json!([staker_hex]));
    assert_eq!(policies[&staker_hex][0]["activation"], json!(activation));
    assert_eq!(policies[&staker_hex][0]["in_force"], json!(false));
    println!(
        "authorising payment {pay_id} and payout announcement {announce_id} in block {}",
        node.tip()
    );

    let withdraw = |signing| {
        let mut tx = Transaction {
            version: 2,
            lock_time: LockTime::from_consensus(node.tip()),
            input: vec![TxIn {
                previous_output: OutPoint::new(announce_id, 0),
                is_pegin: false,
                script_sig: Script::new(),
                sequence: Sequence::from_consensus(0xffff_fffd),
                asset_issuance: Default::default(),
                witness: TxInWitness::default(),
            }],
            output: vec![
                explicit(asset, RECORD - FEE, kit.address_spk(8)),
                TxOut::new_fee(FEE, asset),
            ],
        };
        sign_stake_record_input(
            &mut tx,
            0,
            &payout_script,
            Value::Explicit(RECORD),
            &kit.staker_secret,
            signing,
        )
        .unwrap();
        tx
    };
    let withdrawal = withdraw(kit.signing(&node, v2_height));
    wrong_signature_refused(
        &node,
        &producer,
        &hex_of(&withdraw(StakeRecordSigning::Legacy)),
        &hex_of(&withdrawal),
        "payout withdrawal signed the legacy way",
        WRONG_HASH,
    );
    let withdrawal_id = node.send(&hex_of(&withdrawal));
    assert!(node.produce(&producer).contains(&withdrawal_id));
    assert!(node
        .rpc("getpayoutinfo", json!([staker_hex]))
        .get(&staker_hex)
        .is_none());
    kit.applied(&withdrawal);
    println!(
        "payout record withdrawn by {withdrawal_id} in block {}",
        node.tip()
    );

    // --- Unbond, step 1 ---------------------------------------------------
    // The bond's relative lock: spendable in the block UNBONDING after it.
    while node.tip() + 1 < bond_height + UNBONDING {
        node.produce(&producer);
    }
    let unbond = |signing| UnbondPlan {
        stakes: vec![StakeOutput {
            txid: bond_id,
            vout: bond_vout,
            value: 50 * COIN,
            script_pubkey: stake_script.clone(),
        }],
        asset,
        staker_secret: kit.staker_secret,
        fee_atoms: FEE,
        locktime: node.tip(),
        signing,
    };
    let (legacy_raw, _) = build_unbond_tx(&unbond(StakeRecordSigning::Legacy)).unwrap();
    let (unbond_raw, unbond_id) = build_unbond_tx(&unbond(kit.signing(&node, v2_height))).unwrap();
    wrong_signature_refused(
        &node,
        &producer,
        &legacy_raw,
        &unbond_raw,
        "unbond signed the legacy way",
        WRONG_HASH,
    );
    node.send(&unbond_raw);
    assert!(node.produce(&producer).contains(&unbond_id));
    wasm.push(wasm_case(
        "unbond, step 1",
        "buildUnbondTx",
        json!({
            "stakes": [{
                "txid": bond_id.to_string(),
                "vout": bond_vout,
                "value": (50 * COIN).to_string(),
                "script": stake_script.as_bytes().to_hex(),
            }],
            "feeAtoms": FEE.to_string(),
        }),
        &unbond_raw,
        Some("segwitV0"),
    ));
    let unbond_height = node.tip();
    assert!(node
        .rpc("getstakerinfo", json!([false, true]))
        .get(&staker_hex)
        .is_none());
    println!("unbond {unbond_id} in block {unbond_height}");

    // --- Unbond, step 2 ---------------------------------------------------
    let claim = |signing| UnbondClaimPlan {
        unbonding: vec![UnbondingOutput {
            txid: unbond_id,
            vout: 0,
            value: 50 * COIN - FEE,
        }],
        asset,
        staker_secret: kit.staker_secret,
        destination: kit.address_spk(9),
        fee_atoms: FEE,
        dust_floor: 1_000,
        locktime: node.tip(),
        signing,
    };
    let (early_raw, _) = build_unbond_claim_tx(&claim(kit.signing(&node, v2_height))).unwrap();
    refused_everywhere(
        &node,
        &producer,
        &decode(&early_raw),
        &[],
        "claim before the unbonding depth",
        "bad-unbond-premature",
        "bad-unbond-premature",
    );
    while node.tip() + 1 < unbond_height + UNBOND_DEPTH {
        node.produce(&producer);
    }
    let (legacy_raw, _) = build_unbond_claim_tx(&claim(StakeRecordSigning::Legacy)).unwrap();
    let (claim_raw, claim_id) =
        build_unbond_claim_tx(&claim(kit.signing(&node, v2_height))).unwrap();
    wrong_signature_refused(
        &node,
        &producer,
        &legacy_raw,
        &claim_raw,
        "claim signed the legacy way",
        WRONG_HASH,
    );
    node.send(&claim_raw);
    assert!(node.produce(&producer).contains(&claim_id));
    wasm.push(wasm_case(
        "unbond, step 2",
        "buildUnbondClaimTx",
        json!({
            "unbonding": [{
                "txid": unbond_id.to_string(),
                "vout": 0,
                "value": (50 * COIN - FEE).to_string(),
            }],
            "address": address_string(&kit, 9),
            "feeAtoms": FEE.to_string(),
        }),
        &claim_raw,
        Some("segwitV0"),
    ));
    kit.applied(&decode(&claim_raw));
    println!("claim {claim_id} in block {}", node.tip());

    // The claimed coins are the wallet's.
    let claimed = kit.wollet.utxos().unwrap().into_iter().any(|u| {
        u.outpoint == OutPoint::new(claim_id, 0) && u.unblinded.value == 50 * COIN - 2 * FEE
    });
    assert!(claimed, "the wallet holds the claimed coins");

    // An issuance and a reissuance, mined, so the sizes the wasm half checks
    // include an issuing input and its denomination byte.
    let [to_asset, to_token, to_reissued] = [10, 11, 12].map(|i| {
        kit.wollet
            .address(Some(i))
            .unwrap()
            .address()
            .to_unconfidential()
    });
    let issuance = kit.pset_tx(
        TxBuilder::new(kit.network)
            .issue_asset(1_000_000, Some(to_asset), 1, Some(to_token), None)
            .unwrap(),
    );
    let issuance_id = node.send(&hex_of(&issuance));
    assert!(node.produce(&producer).contains(&issuance_id));
    kit.applied(&issuance);
    let (issued, _) = issuance.input[0].issuance_ids();
    let reissuance = kit.pset_tx(
        TxBuilder::new(kit.network)
            .reissue_asset(issued, 500_000, Some(to_reissued), None)
            .unwrap(),
    );
    let reissuance_id = node.send(&hex_of(&reissuance));
    assert!(node.produce(&producer).contains(&reissuance_id));
    kit.applied(&reissuance);

    let signing = vec![
        json!({"tip": 0, "v2_height": null, "expect": "segwitV0"}),
        json!({"tip": 162_998, "v2_height": 163_000, "expect": "legacy"}),
        json!({"tip": 162_999, "v2_height": 163_000, "expect": "segwitV0"}),
    ];
    wasm_half(
        "stake_records_block_one",
        &node,
        &kit,
        wasm,
        signing,
        vec![
            ("payment to the staking key", join_payment),
            ("issuance", hex_of(&issuance)),
            ("reissuance", hex_of(&reissuance)),
        ],
    );
}

#[test]
fn records_across_the_fork_height() {
    const FORK: u32 = 12;
    let (producer_sk, producer_pub) = random_key();
    let producer = wif(&producer_sk);
    let heights = [
        format!("-posrecordsv2height={FORK}"),
        format!("-poshardeningheight={FORK}"),
        format!("-posstakeauthheight={FORK}"),
    ];
    let extra: Vec<&str> = heights.iter().map(String::as_str).collect();
    let mut node = Node::start("stake_records_fork", chain_args(&producer_pub, &extra));
    let mut kit = Kit::new(&node);
    fund(&mut node, &mut kit, &producer);
    let asset = kit.asset();
    let staker = kit.staker.clone();
    let staker_hex = staker.to_hex();
    let (_, pool_p) = random_key();
    let (_, pool_q) = random_key();
    let mut wasm = vec![];

    // Below the height a record from wallet coins alone is still valid.
    let create =
        kit.pset_tx(TxBuilder::new(kit.network).add_delegation_output(&staker, &pool_p, RECORD));
    let create_id = node.send(&hex_of(&create));
    assert!(node.produce(&producer).contains(&create_id));
    kit.applied(&create);
    let record_vout = create
        .output
        .iter()
        .position(|o| lwk_wollet::parse_delegation_script(&o.script_pubkey).is_some())
        .unwrap() as u32;
    assert!(node.tip() + 1 < FORK);

    // ...and its re-point is signed the legacy way.
    let signing = StakeRecordSigning::for_next_block(node.tip(), FORK);
    assert_eq!(signing, StakeRecordSigning::Legacy);
    let repoint = |signing| DelegationSpendPlan {
        record_txid: create_id,
        record_vout,
        record_value: RECORD,
        asset,
        current_signer: pool_p.clone(),
        controller_secret: kit.staker_secret,
        rotate_to: Some(pool_q.clone()),
        reclaim_spk: Script::new(),
        fee_atoms: FEE,
        dust_floor: 1_000,
        locktime: node.tip(),
        signing,
        genesis_hash: kit.genesis(),
        expiry_height: record_statement_expiry(node.tip()),
    };
    let (v2_raw, _) = build_delegation_spend_tx(&repoint(StakeRecordSigning::SegwitV0)).unwrap();
    let (repoint_raw, repoint_id) = build_delegation_spend_tx(&repoint(signing)).unwrap();
    wrong_signature_refused(
        &node,
        &producer,
        &v2_raw,
        &repoint_raw,
        "re-point below the height, signed the second-generation way",
        FALSE_RESULT,
    );
    node.send(&repoint_raw);
    assert!(node.produce(&producer).contains(&repoint_id));
    wasm.push(wasm_case(
        "re-point below the fork height",
        "buildDelegationSpendTx",
        json!({
            "recordTxid": create_id.to_string(),
            "recordVout": record_vout,
            "recordValue": RECORD.to_string(),
            "currentSigner": pool_p.to_hex(),
            "rotateTo": pool_q.to_hex(),
            "feeAtoms": FEE.to_string(),
            "recordsV2Height": FORK,
        }),
        &repoint_raw,
        Some("legacy"),
    ));
    println!(
        "legacy-signed re-point {repoint_id} in block {}",
        node.tip()
    );
    assert_eq!(
        node.rpc("getdelegationinfo", json!([]))[&staker_hex],
        json!(pool_q.to_hex())
    );

    // At the height the reclaim is signed the second-generation way.
    while node.tip() + 1 < FORK {
        node.produce(&producer);
    }
    let signing = StakeRecordSigning::for_next_block(node.tip(), FORK);
    assert_eq!(signing, StakeRecordSigning::SegwitV0);
    let reclaim = |signing| DelegationSpendPlan {
        record_txid: repoint_id,
        record_vout: 0,
        record_value: RECORD - FEE,
        asset,
        current_signer: pool_q.clone(),
        controller_secret: kit.staker_secret,
        rotate_to: None,
        reclaim_spk: kit.address_spk(5),
        fee_atoms: FEE,
        dust_floor: 1_000,
        locktime: node.tip(),
        signing,
        genesis_hash: kit.genesis(),
        expiry_height: record_statement_expiry(node.tip()),
    };
    let (legacy_raw, _) = build_delegation_spend_tx(&reclaim(StakeRecordSigning::Legacy)).unwrap();
    let (reclaim_raw, reclaim_id) = build_delegation_spend_tx(&reclaim(signing)).unwrap();
    // Judged in the block at the fork height itself.
    assert_eq!(node.tip() + 1, FORK);
    wrong_signature_refused(
        &node,
        &producer,
        &legacy_raw,
        &reclaim_raw,
        "reclaim at the height, signed the legacy way",
        WRONG_HASH,
    );
    node.send(&reclaim_raw);
    assert!(node.produce(&producer).contains(&reclaim_id));
    wasm.push(wasm_case(
        "reclaim at the fork height",
        "buildDelegationSpendTx",
        json!({
            "recordTxid": repoint_id.to_string(),
            "recordVout": 0,
            "recordValue": (RECORD - FEE).to_string(),
            "currentSigner": pool_q.to_hex(),
            "reclaimAddress": address_string(&kit, 5),
            "feeAtoms": FEE.to_string(),
            "recordsV2Height": FORK,
        }),
        &reclaim_raw,
        Some("segwitV0"),
    ));
    assert!(node
        .rpc("getdelegationinfo", json!([]))
        .get(&staker_hex)
        .is_none());
    println!(
        "second-generation reclaim {reclaim_id} in block {}",
        node.tip()
    );
    let signing = vec![
        json!({"tip": FORK - 2, "v2_height": FORK, "expect": "legacy"}),
        json!({"tip": FORK - 1, "v2_height": FORK, "expect": "segwitV0"}),
    ];
    wasm_half("stake_records_fork", &node, &kit, wasm, signing, vec![]);
}

/// `tx` with its statement (output 1) replaced by `statement`, or removed when
/// `None`, and input 0 signed again by `resign`: the same transaction a wallet
/// that signed the wrong statement, or none, would have built.
fn with_statement(
    tx: &Transaction,
    statement: Option<Script>,
    resign: &dyn Fn(&mut Transaction),
) -> Transaction {
    let mut tx = tx.clone();
    assert!(parse_record_statement(&tx.output[1].script_pubkey).is_some());
    match statement {
        Some(script) => tx.output[1].script_pubkey = script,
        None => {
            tx.output.remove(1);
        }
    }
    resign(&mut tx);
    tx
}

/// A statement signed here, from the kit's public hash and the encoding the
/// node reads, `OP_RETURN <"SEQREC"> <record_vout> <expiry> <signature>`: the
/// kit's own signer is private to it, and refuses most of the wrong statements
/// these tests need the node to refuse.
fn statement(
    key: &SecretKey,
    record: &Script,
    genesis: BlockHash,
    first: OutPoint,
    expiry: u32,
    record_vout: u32,
) -> Script {
    let secp = Secp256k1::new();
    let keypair = elements::secp256k1_zkp::Keypair::from_secret_key(&secp, key);
    let digest = record_statement_hash(genesis, record, first, expiry);
    let signature = secp.sign_schnorr_no_aux_rand(
        &elements::secp256k1_zkp::Message::from_digest(digest),
        &keypair,
    );
    elements::script::Builder::new()
        .push_opcode(elements::opcodes::all::OP_RETURN)
        .push_slice(b"SEQREC")
        .push_int(record_vout as i64)
        .push_int(expiry as i64)
        .push_slice(&signature.serialize())
        .into_script()
}

/// Every wrong statement on the record at output 0 of `good`, each refused by
/// the mempool and by a block with the reason the node gives, while `good` is
/// valid in that same block. `record` is the record's script, `other` the
/// script of another output of the transaction, which the key never chose.
#[allow(clippy::too_many_arguments)]
fn wrong_statements_refused(
    node: &Node,
    kit: &Kit,
    producer: &str,
    good: &Transaction,
    record: &Script,
    other: &Script,
    resign: &dyn Fn(&mut Transaction),
    what: &str,
) {
    let first = good.input[0].previous_output;
    let genesis = kit.genesis();
    let expiry = record_statement_expiry(node.tip());
    let (stranger, _) = random_key();
    // The test's own signer gives the kit's statement byte for byte.
    let (vout, good_expiry, _) = parse_record_statement(&good.output[1].script_pubkey).unwrap();
    assert_eq!(
        statement(
            &kit.staker_secret,
            record,
            genesis,
            first,
            good_expiry,
            vout
        ),
        good.output[1].script_pubkey,
        "{what}: the test signs statements as the kit does"
    );
    let tip = node.tip();
    let sign = |key: &SecretKey, script: &Script, genesis, expiry| {
        statement(key, script, genesis, first, expiry, 0)
    };
    let other_chain = BlockHash::from_byte_array([7u8; 32]);
    let cases: Vec<(&str, Option<Script>, &str)> = vec![
        ("no statement", None, "bad-record-auth"),
        (
            "a statement by another key",
            Some(sign(&stranger, record, genesis, expiry)),
            "bad-record-auth",
        ),
        (
            "a statement over another output's script",
            Some(sign(&kit.staker_secret, other, genesis, expiry)),
            "bad-record-auth",
        ),
        (
            "a statement over another chain",
            Some(sign(&kit.staker_secret, record, other_chain, expiry)),
            "bad-record-auth",
        ),
        (
            "a statement that expired at the tip",
            Some(sign(&kit.staker_secret, record, genesis, tip)),
            "bad-record-auth-expired",
        ),
    ];
    for (case, statement, reason) in cases {
        let bad = with_statement(good, statement, resign);
        let label = format!("{what}: {case}");
        let by_policy = node.refusal(&hex_of(&bad));
        let verdicts = node.block_verdicts(producer, &[vec![bad], vec![good.clone()]]);
        let by_block = verdicts[0]
            .clone()
            .expect_err("a block carrying it must be invalid");
        println!("{label}: mempool \"{by_policy}\"; block {by_block}");
        // The exact reason: "bad-record-auth" must not be the prefix of the
        // expired one, so compare whole words.
        let word = |text: &str| {
            text.split(|c: char| !(c.is_ascii_alphanumeric() || c == '-'))
                .any(|w| w == reason)
        };
        assert!(word(&by_policy), "{label}: mempool said {by_policy}");
        assert!(word(&by_block), "{label}: block said {by_block}");
        verdicts[1]
            .clone()
            .expect("the same block carrying the kit's transaction is valid");
    }
    // The boundary: a statement expiring at the very block it enters is valid.
    let last = with_statement(
        good,
        Some(sign(&kit.staker_secret, record, genesis, node.tip() + 1)),
        resign,
    );
    node.block_verdicts(producer, &[vec![last]])[0]
        .clone()
        .expect("a statement is valid in the block at its expiry height");
    println!("{what}: a statement expiring at the next block is valid in it");
}

/// Sizes, in virtual bytes, of what the statement adds.
fn vsize(tx: &Transaction) -> usize {
    tx.vsize()
}

#[test]
fn record_statements_in_blocks() {
    let (producer_sk, producer_pub) = random_key();
    let producer = wif(&producer_sk);
    // Every height at the custom chain's default: block 1.
    let mut node = Node::start("stake_records_statements", chain_args(&producer_pub, &[]));
    let mut kit = Kit::new(&node);
    fund(&mut node, &mut kit, &producer);
    let asset = kit.asset();
    let staker = kit.staker.clone();
    let staker_hex = staker.to_hex();
    let (_, pool_p) = random_key();
    let (_, pool_q) = random_key();
    const EXTRA: u64 = 5_000;

    // --- Create -------------------------------------------------------------
    // The coin is confirmed first, so each wrong variant can be judged alone.
    let pay = kit.pset_tx(
        TxBuilder::new(kit.network).add_record_authorization(&staker, RECORD + FEE + EXTRA),
    );
    let pay_id = node.send(&hex_of(&pay));
    assert!(node.produce(&producer).contains(&pay_id));
    kit.applied(&pay);
    let (coin_vout, coin_value) = find_key_coins(&pay, &staker, asset)[0];
    let record = sequentia_delegation_script(&staker, &pool_p);
    let change_spk = kit.address_spk(10);
    let (create_raw, create_id) = build_delegation_create_tx(&DelegationCreatePlan {
        coin_txid: pay_id,
        coin_vout,
        coin_value,
        asset,
        controller_secret: kit.staker_secret,
        signer: pool_p.clone(),
        record_value: RECORD,
        change_spk: change_spk.clone(),
        fee_atoms: FEE,
        dust_floor: 1_000,
        locktime: node.tip(),
        genesis_hash: kit.genesis(),
        expiry_height: record_statement_expiry(node.tip()),
    })
    .unwrap();
    let create = decode(&create_raw);
    assert_eq!(create.output[0].script_pubkey, record);
    assert_eq!(create.output[2].script_pubkey, change_spk);

    // The node's own signer, over the same record and input: the same script
    // but for the signature (the node signs with random auxiliary data), and
    // its signature verifies under the kit's hash.
    let expiry = record_statement_expiry(node.tip());
    let by_node = node.rpc(
        "getrecordauthorization",
        json!([
            wif(&kit.staker_secret),
            record.as_bytes().to_hex(),
            pay_id.to_string(),
            coin_vout,
            0,
            expiry
        ]),
    );
    let node_script =
        Script::from(Vec::<u8>::from_hex(by_node["script"].as_str().unwrap()).unwrap());
    let kit_script = &create.output[1].script_pubkey;
    assert_eq!(node_script.len(), kit_script.len());
    let body = kit_script.len() - 64;
    assert_eq!(
        node_script.as_bytes()[..body],
        kit_script.as_bytes()[..body]
    );
    let (_, _, node_sig) = parse_record_statement(&node_script).unwrap();
    let digest = lwk_wollet::record_statement_hash(
        kit.genesis(),
        &record,
        OutPoint::new(pay_id, coin_vout),
        expiry,
    );
    Secp256k1::verification_only()
        .verify_schnorr(
            &elements::secp256k1_zkp::schnorr::Signature::from_slice(&node_sig).unwrap(),
            &elements::secp256k1_zkp::Message::from_digest(digest),
            &PublicKey::from_slice(&staker)
                .unwrap()
                .x_only_public_key()
                .0,
        )
        .expect("the node's statement verifies under the kit's hash");
    println!(
        "the node's getrecordauthorization signs the kit's hash: {}",
        by_node["script"]
    );
    let secret = kit.staker_secret;
    let resign_coin = move |t: &mut Transaction| {
        sign_key_coin_input(t, 0, coin_value, &secret).unwrap();
    };
    wrong_statements_refused(
        &node,
        &kit,
        &producer,
        &create,
        &record,
        &change_spk,
        &resign_coin,
        "create",
    );
    let without = with_statement(&create, None, &resign_coin);
    println!(
        "SIZE create with change: {} vB with the statement, {} vB without ({} bytes of script)",
        vsize(&create),
        vsize(&without),
        create.output[1].script_pubkey.len()
    );
    assert_eq!(node.send(&create_raw), create_id);
    assert!(node.produce(&producer).contains(&create_id));
    assert_eq!(
        node.rpc("getdelegationinfo", json!([]))[&staker_hex],
        json!(pool_p.to_hex()),
        "the delegation is in force"
    );
    println!("create {create_id} in block {}", node.tip());

    // --- Move ---------------------------------------------------------------
    let signing = kit.signing(&node, 1);
    let (move_raw, move_id) = build_delegation_spend_tx(&DelegationSpendPlan {
        record_txid: create_id,
        record_vout: 0,
        record_value: RECORD,
        asset,
        current_signer: pool_p.clone(),
        controller_secret: kit.staker_secret,
        rotate_to: Some(pool_q.clone()),
        reclaim_spk: Script::new(),
        fee_atoms: FEE,
        dust_floor: 1_000,
        locktime: node.tip(),
        signing,
        genesis_hash: kit.genesis(),
        expiry_height: record_statement_expiry(node.tip()),
    })
    .unwrap();
    let moved = decode(&move_raw);
    let new_record = sequentia_delegation_script(&staker, &pool_q);
    assert_eq!(moved.output[0].script_pubkey, new_record);
    let resign_record = move |t: &mut Transaction| {
        sign_stake_record_input(t, 0, &record, Value::Explicit(RECORD), &secret, signing).unwrap();
    };
    // The move has no other output but the fee; the record it spends is the
    // other script in play.
    let old_record = sequentia_delegation_script(&staker, &pool_p);
    wrong_statements_refused(
        &node,
        &kit,
        &producer,
        &moved,
        &new_record,
        &old_record,
        &resign_record,
        "move",
    );
    let without = with_statement(&moved, None, &resign_record);
    println!(
        "SIZE move: {} vB with the statement, {} vB without",
        vsize(&moved),
        vsize(&without)
    );
    assert_eq!(node.send(&move_raw), move_id);
    assert!(node.produce(&producer).contains(&move_id));
    assert_eq!(
        node.rpc("getdelegationinfo", json!([]))[&staker_hex],
        json!(pool_q.to_hex()),
        "the move is in force"
    );
    println!("move {move_id} in block {}", node.tip());

    // --- A create mined with its unconfirmed coin, no change (the join) -----
    let reclaim = |signing| DelegationSpendPlan {
        record_txid: move_id,
        record_vout: 0,
        record_value: RECORD - FEE,
        asset,
        current_signer: pool_q.clone(),
        controller_secret: kit.staker_secret,
        rotate_to: None,
        reclaim_spk: kit.address_spk(11),
        fee_atoms: FEE,
        dust_floor: 1_000,
        locktime: node.tip(),
        signing,
        genesis_hash: kit.genesis(),
        expiry_height: record_statement_expiry(node.tip()),
    };
    let (reclaim_raw, reclaim_id) = build_delegation_spend_tx(&reclaim(signing)).unwrap();
    assert_eq!(
        decode(&reclaim_raw).output.len(),
        2,
        "a reclaim signs nothing"
    );
    node.send(&reclaim_raw);
    assert!(node.produce(&producer).contains(&reclaim_id));
    let pay =
        kit.pset_tx(TxBuilder::new(kit.network).add_record_authorization(&staker, RECORD + FEE));
    let (coin_vout, coin_value) = find_key_coins(&pay, &staker, asset)[0];
    let (join_raw, join_id) = build_delegation_create_tx(&DelegationCreatePlan {
        coin_txid: pay.txid(),
        coin_vout,
        coin_value,
        asset,
        controller_secret: kit.staker_secret,
        signer: pool_p.clone(),
        record_value: RECORD,
        change_spk: Script::new(),
        fee_atoms: FEE,
        dust_floor: 1_000,
        locktime: node.tip(),
        genesis_hash: kit.genesis(),
        expiry_height: record_statement_expiry(node.tip()),
    })
    .unwrap();
    let join = decode(&join_raw);
    let join_without = with_statement(&join, None, &move |t: &mut Transaction| {
        sign_key_coin_input(t, 0, coin_value, &secret).unwrap();
    });
    println!(
        "SIZE create without change (the join): {} vB with the statement, {} vB without; \
         the payment to the staking key {} vB",
        vsize(&join),
        vsize(&join_without),
        vsize(&pay)
    );
    let pay_id = node.send(&hex_of(&pay));
    assert_eq!(node.send(&join_raw), join_id);
    let block = node.produce(&producer);
    assert!(
        block.contains(&pay_id) && block.contains(&join_id),
        "mined together"
    );
    assert_eq!(
        node.rpc("getdelegationinfo", json!([]))[&staker_hex],
        json!(pool_p.to_hex())
    );
    println!(
        "join {join_id} with its payment {pay_id} in block {}",
        node.tip()
    );

    // --- A 78-byte statement: an expiry of 32,768 or more -----------------
    // On the testnet every expiry is a three-byte number, and the statement
    // one byte longer than at these heights. A wallet whose tip is 22,688 may
    // sign up to 32,768 (10,080 blocks on); the statement is that wallet's,
    // put on a move built here.
    let signing = kit.signing(&node, 1);
    let (move_raw, _) = build_delegation_spend_tx(&DelegationSpendPlan {
        record_txid: join_id,
        record_vout: 0,
        record_value: RECORD,
        asset,
        current_signer: pool_p.clone(),
        controller_secret: kit.staker_secret,
        rotate_to: Some(pool_q.clone()),
        reclaim_spk: Script::new(),
        fee_atoms: FEE,
        dust_floor: 1_000,
        locktime: node.tip(),
        signing,
        genesis_hash: kit.genesis(),
        expiry_height: record_statement_expiry(node.tip()),
    })
    .unwrap();
    let joined = sequentia_delegation_script(&staker, &pool_p);
    let long = statement(
        &secret,
        &new_record,
        kit.genesis(),
        OutPoint::new(join_id, 0),
        32_768,
        0,
    );
    assert_eq!(long.len(), 78);
    let short_move = decode(&move_raw);
    assert_eq!(short_move.output[1].script_pubkey.len(), 77);
    let long_move = with_statement(&short_move, Some(long), &move |t: &mut Transaction| {
        sign_stake_record_input(t, 0, &joined, Value::Explicit(RECORD), &secret, signing).unwrap();
    });
    let long_id = node.send(&hex_of(&long_move));
    assert!(node.produce(&producer).contains(&long_id));
    assert_eq!(
        node.rpc("getdelegationinfo", json!([]))[&staker_hex],
        json!(pool_q.to_hex()),
        "the move with a 78-byte statement is in force"
    );
    println!(
        "SIZE move with a 78-byte statement (expiry 32,768): {} vB ({} WU), with a 77-byte one {} vB ({} WU); \
         move {long_id} in block {}",
        vsize(&long_move),
        long_move.weight(),
        vsize(&short_move),
        short_move.weight(),
        node.tip()
    );
}

#[test]
fn statements_below_the_height() {
    let (producer_sk, producer_pub) = random_key();
    let producer = wif(&producer_sk);
    // Record hardening and the second generation from block 1; statements
    // only from a height this test never reaches.
    let mut node = Node::start(
        "stake_records_below_auth",
        chain_args(&producer_pub, &["-posstakeauthheight=1000"]),
    );
    let mut kit = Kit::new(&node);
    fund(&mut node, &mut kit, &producer);
    let asset = kit.asset();
    let staker = kit.staker.clone();
    let staker_hex = staker.to_hex();
    let secret = kit.staker_secret;
    let pools: Vec<Vec<u8>> = (0..4).map(|_| random_key().1).collect();

    // The old form: the kit's create without its statement.
    let pay =
        kit.pset_tx(TxBuilder::new(kit.network).add_record_authorization(&staker, RECORD + FEE));
    let (coin_vout, coin_value) = find_key_coins(&pay, &staker, asset)[0];
    let plan = DelegationCreatePlan {
        coin_txid: pay.txid(),
        coin_vout,
        coin_value,
        asset,
        controller_secret: secret,
        signer: pools[0].clone(),
        record_value: RECORD,
        change_spk: Script::new(),
        fee_atoms: FEE,
        dust_floor: 1_000,
        locktime: node.tip(),
        genesis_hash: kit.genesis(),
        expiry_height: record_statement_expiry(node.tip()),
    };
    let old = with_statement(
        &decode(&build_delegation_create_tx(&plan).unwrap().0),
        None,
        &move |t: &mut Transaction| sign_key_coin_input(t, 0, coin_value, &secret).unwrap(),
    );
    let pay_id = node.send(&hex_of(&pay));
    let old_id = node.send(&hex_of(&old));
    let block = node.produce(&producer);
    assert!(block.contains(&pay_id) && block.contains(&old_id));
    assert_eq!(
        node.rpc("getdelegationinfo", json!([]))[&staker_hex],
        json!(pools[0].to_hex())
    );
    println!(
        "below the height: create without a statement {old_id} in block {}",
        node.tip()
    );

    // Moves: the new form, then the old one, then the new create.
    let mut record = (old_id, RECORD, pools[0].clone());
    for (i, with) in [(1usize, true), (2, false)] {
        let signing = kit.signing(&node, 1);
        let (raw, _) = build_delegation_spend_tx(&DelegationSpendPlan {
            record_txid: record.0,
            record_vout: 0,
            record_value: record.1,
            asset,
            current_signer: record.2.clone(),
            controller_secret: secret,
            rotate_to: Some(pools[i].clone()),
            reclaim_spk: Script::new(),
            fee_atoms: FEE,
            dust_floor: 1_000,
            locktime: node.tip(),
            signing,
            genesis_hash: kit.genesis(),
            expiry_height: record_statement_expiry(node.tip()),
        })
        .unwrap();
        let spent = sequentia_delegation_script(&staker, &record.2);
        let value = record.1;
        let tx = if with {
            decode(&raw)
        } else {
            with_statement(&decode(&raw), None, &move |t: &mut Transaction| {
                sign_stake_record_input(t, 0, &spent, Value::Explicit(value), &secret, signing)
                    .unwrap()
            })
        };
        let id = node.send(&hex_of(&tx));
        assert!(node.produce(&producer).contains(&id));
        assert_eq!(
            node.rpc("getdelegationinfo", json!([]))[&staker_hex],
            json!(pools[i].to_hex())
        );
        println!(
            "below the height: move {} a statement {id} in block {}",
            if with { "with" } else { "without" },
            node.tip()
        );
        record = (id, value - FEE, pools[i].clone());
    }

    // Leave, then join again the new way.
    let signing = kit.signing(&node, 1);
    let (reclaim_raw, reclaim_id) = build_delegation_spend_tx(&DelegationSpendPlan {
        record_txid: record.0,
        record_vout: 0,
        record_value: record.1,
        asset,
        current_signer: record.2.clone(),
        controller_secret: secret,
        rotate_to: None,
        reclaim_spk: kit.address_spk(12),
        fee_atoms: FEE,
        dust_floor: 1_000,
        locktime: node.tip(),
        signing,
        genesis_hash: kit.genesis(),
        expiry_height: 1,
    })
    .unwrap();
    node.send(&reclaim_raw);
    assert!(node.produce(&producer).contains(&reclaim_id));
    kit.applied(&pay);
    let pay =
        kit.pset_tx(TxBuilder::new(kit.network).add_record_authorization(&staker, RECORD + FEE));
    let (coin_vout, coin_value) = find_key_coins(&pay, &staker, asset)[0];
    let (new_raw, new_id) = build_delegation_create_tx(&DelegationCreatePlan {
        coin_txid: pay.txid(),
        coin_vout,
        coin_value,
        signer: pools[3].clone(),
        locktime: node.tip(),
        expiry_height: record_statement_expiry(node.tip()),
        ..plan
    })
    .unwrap();
    let pay_id = node.send(&hex_of(&pay));
    assert_eq!(node.send(&new_raw), new_id);
    let block = node.produce(&producer);
    assert!(block.contains(&pay_id) && block.contains(&new_id));
    assert_eq!(
        node.rpc("getdelegationinfo", json!([]))[&staker_hex],
        json!(pools[3].to_hex())
    );
    println!(
        "below the height: create with a statement {new_id} in block {}",
        node.tip()
    );
}

#[test]
fn record_from_before_the_rule_moved_in_its_first_block() {
    let (producer_sk, producer_pub) = random_key();
    let producer = wif(&producer_sk);
    // Statements from block 20: the record is created below it, and moved in
    // block 20 itself.
    const RULE: u32 = 20;
    let mut node = Node::start(
        "stake_records_first_rule_block",
        chain_args(&producer_pub, &[&format!("-posstakeauthheight={RULE}")]),
    );
    let mut kit = Kit::new(&node);
    fund(&mut node, &mut kit, &producer);
    let asset = kit.asset();
    let staker = kit.staker.clone();
    let staker_hex = staker.to_hex();
    let secret = kit.staker_secret;
    let (_, pool_p) = random_key();
    let (_, pool_q) = random_key();

    // A record made the old way, with no statement, below the rule.
    let pay =
        kit.pset_tx(TxBuilder::new(kit.network).add_record_authorization(&staker, RECORD + FEE));
    let (coin_vout, coin_value) = find_key_coins(&pay, &staker, asset)[0];
    let old = with_statement(
        &decode(
            &build_delegation_create_tx(&DelegationCreatePlan {
                coin_txid: pay.txid(),
                coin_vout,
                coin_value,
                asset,
                controller_secret: secret,
                signer: pool_p.clone(),
                record_value: RECORD,
                change_spk: Script::new(),
                fee_atoms: FEE,
                dust_floor: 1_000,
                locktime: node.tip(),
                genesis_hash: kit.genesis(),
                expiry_height: record_statement_expiry(node.tip()),
            })
            .unwrap()
            .0,
        ),
        None,
        &move |t: &mut Transaction| sign_key_coin_input(t, 0, coin_value, &secret).unwrap(),
    );
    assert!(old
        .output
        .iter()
        .all(|o| parse_record_statement(&o.script_pubkey).is_none()));
    let pay_id = node.send(&hex_of(&pay));
    let old_id = node.send(&hex_of(&old));
    let block = node.produce(&producer);
    assert!(block.contains(&pay_id) && block.contains(&old_id));
    let created_at = node.tip();
    assert!(created_at < RULE - 2, "the record is made below the rule");
    assert_eq!(
        node.rpc("getdelegationinfo", json!([]))[&staker_hex],
        json!(pool_p.to_hex())
    );
    println!("record {old_id} with no statement in block {created_at}");
    while node.tip() < RULE - 2 {
        node.produce(&producer);
    }

    // The kit's move, and the same move with no statement, built at RULE - 2.
    let signing = kit.signing(&node, 1);
    let (move_raw, move_id) = build_delegation_spend_tx(&DelegationSpendPlan {
        record_txid: old_id,
        record_vout: 0,
        record_value: RECORD,
        asset,
        current_signer: pool_p.clone(),
        controller_secret: secret,
        rotate_to: Some(pool_q.clone()),
        reclaim_spk: Script::new(),
        fee_atoms: FEE,
        dust_floor: 1_000,
        locktime: node.tip(),
        signing,
        genesis_hash: kit.genesis(),
        expiry_height: record_statement_expiry(node.tip()),
    })
    .unwrap();
    let kit_move = decode(&move_raw);
    let record = sequentia_delegation_script(&staker, &pool_p);
    let bare = with_statement(&kit_move, None, &move |t: &mut Transaction| {
        sign_stake_record_input(t, 0, &record, Value::Explicit(RECORD), &secret, signing).unwrap()
    });

    // In the last block below the rule the move needs no statement ...
    node.block_verdicts(&producer, &[vec![bare.clone()]])[0]
        .clone()
        .expect("below the rule a move needs no statement");
    assert_eq!(node.tip(), RULE - 1);
    println!("a move with no statement is valid in block {}", RULE - 1);
    // ... and in the rule's first block it does: the mempool and the block
    // refuse it, and the same block carrying the kit's move is valid.
    refused_everywhere(
        &node,
        &producer,
        &bare,
        &[&kit_move],
        &format!("a move with no statement in block {RULE}"),
        "bad-record-auth",
        "bad-record-auth",
    );
    // That check left an empty block at RULE; take it back and mine the
    // kit's move in block RULE itself.
    let empty = node.rpc("getbestblockhash", json!([]));
    assert_eq!(node.tip(), RULE);
    node.rpc("invalidateblock", json!([empty]));
    assert_eq!(node.tip(), RULE - 1);
    assert_eq!(node.send(&move_raw), move_id);
    // The producer signed the block taken back, and signs no other at that
    // height until its wait for that block's certificate has run out (under a
    // second); then it produces the block with the move.
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        match node.try_rpc("generateposblock", json!([producer])) {
            Ok(_) => break,
            Err(e) if e.contains("signs no other block there") && Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(250))
            }
            Err(e) => panic!("generateposblock: {e}"),
        }
    }
    assert_eq!(node.tip(), RULE, "mined in the rule's first block");
    let best = node.rpc("getbestblockhash", json!([]));
    assert!(
        node.rpc("getblock", json!([best, 1]))["tx"]
            .as_array()
            .unwrap()
            .contains(&json!(move_id.to_string())),
        "the block at {RULE} carries the move"
    );
    assert_eq!(
        node.rpc("getdelegationinfo", json!([]))[&staker_hex],
        json!(pool_q.to_hex()),
        "the record made before the rule now names the new pool"
    );
    println!("the kit's move {move_id} of a record made before the rule in block {RULE}, the rule's first");
}
