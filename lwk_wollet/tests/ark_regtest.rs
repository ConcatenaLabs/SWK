//! Arca leaves built by the Arca tree builder on a regtest chain, verified by
//! the kit, natively and through its wasm bindings, against each round as the
//! node returns it.
//!
//! The test starts a `sequentiad` on a fresh `elementsregtest` chain, issues an
//! asset, and mines six rounds, each a batch of five leaves (three of a wallet
//! whose mnemonic is generated here, two of a stranger's). One round is honest.
//! The other five are attacks consensus accepts, each mined into a block:
//!
//! - two atoms of the sweep token, the second paid straight to `R` (check 1);
//! - the token issued with a reissuance token (check 3);
//! - the only atom paid straight to `R` (check 4);
//! - the atom paid to a clock with an earlier expiry than the one published
//!   (check 5);
//! - a published clock chain whose second step expires before its first
//!   (check 5).
//!
//! `lwk_wasm/tests/node/ark_regtest.js` then restores the wallet from the
//! mnemonic in the wasm bindings, finds its leaf keys from the records' owner
//! nonces, fetches each round from the node, and must accept every leaf of
//! the honest round and refuse every leaf of each attack with its check
//! named. The same verdicts are reached natively.
//!
//! Then a refresh and an offboard: a round paying the wallet a new leaf, an
//! offboard output and the operator's connector is mined, and the bindings
//! build the forfeit and the release for two of the wallet's honest leaves,
//! one given up for the new leaf and one for the offboard. Each must equal the
//! one built natively and name that round's connector asset `M`, and the
//! signatures the bindings make with the old leaves' keys must verify here.
//!
//! Then a rollback: the honest round's block is invalidated and a replacement
//! paying the same batch output from the same issuing coin is mined, once
//! honest and once with a second token atom at `R`. The wasm re-check, at the
//! median time of the node's tip, must accept the first as a replacement and
//! refuse the second by check 1. Between the two, the chain's median time is
//! moved ten days on, where the re-check of the held leaf must still accept
//! it, and then one second past its exit deadline, three days before its
//! first expiry, where it must refuse it.
//!
//! Needs `SEQUENTIAD_EXEC` (a `sequentiad` binary), `node`, and the wasm
//! package built for node.js and linked as `lwk_node` in
//! `lwk_wasm/tests/node/node_modules` (`lwk_wasm/README.md`):
//!
//! ```text
//! SEQUENTIAD_EXEC=/path/to/sequentiad \
//!   cargo test -p lwk_wollet --no-default-features --features ark --test ark_regtest -- --nocapture
//! ```
//!
//! Without `SEQUENTIAD_EXEC` the test fails and says what it needs: a test
//! that cannot run must not pass.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::str::FromStr;
use std::time::{Duration, Instant};

use elements::confidential::{Asset, Nonce, Value};
use elements::encode::{deserialize, serialize};
use elements::hashes::{sha256, Hash};
use elements::hex::{FromHex, ToHex};
use elements::secp256k1_zkp::schnorr::Signature;
use elements::secp256k1_zkp::Message;
use elements::secp256k1_zkp::ZERO_TWEAK;
use elements::{
    AssetId, AssetIssuance, BlockHash, ContractHash, LockTime, OutPoint, Script, Sequence,
    Transaction, TxIn, TxOut, TxOutWitness,
};
use lwk_signer::SwSigner;
use lwk_wollet::ark::covenant::{LeafSpec, Release, ReserveRule, Tree, TreeParams};
use lwk_wollet::ark::forfeit::{self, connector_asset, ConnectorPolicy, GivenUp, OffboardPolicy};
use lwk_wollet::ark::keys::{fresh_leaf_key, LeafKey};
use lwk_wollet::ark::verify::{verify_leaf, verify_round};
use lwk_wollet::ark::ExplicitOutput;
use lwk_wollet::ark::{Chain, ClockSchedule, MedianTime, RelativeTime, Template, WalletPolicy};
use serde_json::{json, Value as Json};

const H: u32 = 3600;
const DAY: u32 = 24 * H;
const LEAF: u64 = 1_000_000;

/// One `sequentiad` on a fresh `elementsregtest` chain, stopped and its data
/// deleted on drop.
struct Node {
    child: Child,
    port: u16,
    dir: PathBuf,
}

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

impl Node {
    fn start(exe: &Path, dir: PathBuf) -> Node {
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let port = free_port();
        let child = Command::new(exe)
            .args([
                "-chain=elementsregtest".to_string(),
                format!("-datadir={}", dir.display()),
                format!("-rpcport={port}"),
                format!("-port={}", free_port()),
                "-listen=0".into(),
                "-server".into(),
                "-printtoconsole=0".into(),
                "-rpcuser=ark".into(),
                "-rpcpassword=ark".into(),
                "-disablewallet".into(),
                "-txindex=1".into(),
                "-par=1".into(),
                "-initialfreecoins=2100000000000000".into(),
                "-con_default_blinded_addresses=0".into(),
                "-validatepegin=0".into(),
                "-con_parent_chain_signblockscript=51".into(),
                "-con_any_asset_fees=1".into(),
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let node = Node { child, port, dir };
        let t0 = Instant::now();
        while node.try_rpc("getblockcount", json!([])).is_err() {
            assert!(
                t0.elapsed() < Duration::from_secs(60),
                "sequentiad did not answer"
            );
            std::thread::sleep(Duration::from_millis(200));
        }
        node
    }

    fn try_rpc(&self, method: &str, params: Json) -> Result<Json, String> {
        let body =
            json!({"jsonrpc": "1.0", "id": 1, "method": method, "params": params}).to_string();
        let mut s = TcpStream::connect(("127.0.0.1", self.port)).map_err(|e| e.to_string())?;
        // "ark:ark", the test node's own credentials.
        let req = format!(
            "POST / HTTP/1.0\r\nHost: 127.0.0.1\r\nAuthorization: Basic YXJrOmFyaw==\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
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

    fn mine(&self, txs: &[&Transaction]) -> BlockHash {
        let hexes: Vec<String> = txs.iter().map(|t| serialize(*t).to_hex()).collect();
        let r = self.rpc("generateblock", json!(["raw(51)", hexes]));
        BlockHash::from_str(r["hash"].as_str().unwrap()).unwrap()
    }

    fn mtp(&self) -> u32 {
        let h = self.rpc("getbestblockhash", json!([]));
        self.rpc("getblockheader", json!([h]))["mediantime"]
            .as_u64()
            .unwrap() as u32
    }

    fn url(&self) -> String {
        format!("http://127.0.0.1:{}/", self.port)
    }
}

impl Drop for Node {
    fn drop(&mut self) {
        let _ = self.try_rpc("stop", json!([]));
        let t0 = Instant::now();
        while t0.elapsed() < Duration::from_secs(30) {
            if let Ok(Some(_)) = self.child.try_wait() {
                break;
            }
            std::thread::sleep(Duration::from_millis(200));
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// Runs `lwk_wasm/tests/node/ark_regtest.js` on `fixture` and requires it to
/// pass.
fn run_js(work: &Path, fixture: &Json) -> String {
    let path = work.join("fixture.json");
    std::fs::write(&path, serde_json::to_string_pretty(fixture).unwrap()).unwrap();
    let script =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../lwk_wasm/tests/node/ark_regtest.js");
    let out = Command::new("node")
        .arg(&script)
        .arg(&path)
        .current_dir(script.parent().unwrap())
        .output()
        .expect("node runs");
    let _ = std::fs::remove_file(&path);
    let stdout = String::from_utf8_lossy(&out.stdout).to_string();
    println!("{stdout}");
    eprintln!("{}", String::from_utf8_lossy(&out.stderr));
    assert!(out.status.success(), "ark_regtest.js failed");
    stdout
}

fn op_true() -> Script {
    Script::from(vec![0x51])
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

fn tx(inputs: Vec<OutPoint>, outputs: Vec<TxOut>) -> Transaction {
    Transaction {
        version: 2,
        lock_time: LockTime::ZERO,
        input: inputs
            .into_iter()
            .map(|o| TxIn {
                previous_output: o,
                sequence: Sequence(0xffff_ffff),
                ..Default::default()
            })
            .collect(),
        output: outputs,
    }
}

fn issuance(contract: [u8; 32], amount: u64, tokens: u64, denomination: u8) -> AssetIssuance {
    AssetIssuance {
        asset_blinding_nonce: ZERO_TWEAK,
        asset_entropy: contract,
        amount: Value::Explicit(amount),
        inflation_keys: if tokens == 0 {
            Value::Null
        } else {
            Value::Explicit(tokens)
        },
        denomination,
    }
}

fn random32() -> [u8; 32] {
    lwk_wollet::ark::keys::new_owner_nonce()
}

/// What a scenario does to an honest round.
#[derive(Clone, Copy, PartialEq, Debug)]
enum Attack {
    None,
    TwoAtomsOneAtR,
    ReissuanceToken,
    AtomAtR,
    HiddenEarlierClock,
    BackwardClock,
}

impl Attack {
    fn name(self) -> &'static str {
        match self {
            Attack::None => "honest round",
            Attack::TwoAtomsOneAtR => "two atoms of the token, the second straight to R",
            Attack::ReissuanceToken => "the token issued with a reissuance token",
            Attack::AtomAtR => "the only atom straight to R",
            Attack::HiddenEarlierClock => {
                "the atom at a clock with an earlier expiry than published"
            }
            Attack::BackwardClock => "a published clock that runs backwards",
        }
    }

    fn check(self) -> Option<u8> {
        match self {
            Attack::None => None,
            Attack::TwoAtomsOneAtR => Some(1),
            Attack::ReissuanceToken => Some(3),
            Attack::AtomAtR => Some(4),
            Attack::HiddenEarlierClock | Attack::BackwardClock => Some(5),
        }
    }
}

#[test]
fn leaves_on_regtest_verify_in_wasm() {
    let exe = std::env::var_os("SEQUENTIAD_EXEC")
        .expect("ark_regtest needs SEQUENTIAD_EXEC set to a sequentiad binary");
    let work = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("ark-regtest-{}", std::process::id()));
    let node = Node::start(Path::new(&exe), work.join("node"));
    let genesis =
        BlockHash::from_str(node.rpc("getblockhash", json!([0])).as_str().unwrap()).unwrap();
    let policy_asset = AssetId::from_str(
        node.rpc("getsidechaininfo", json!([]))["pegged_asset"]
            .as_str()
            .unwrap(),
    )
    .unwrap();
    let tip_time = node.rpc(
        "getblockheader",
        json!([node.rpc("getbestblockhash", json!([]))]),
    )["time"]
        .as_u64()
        .unwrap();
    let mock = tip_time + 1;
    node.rpc("setmocktime", json!([mock]));
    node.rpc("generatetodescriptor", json!([1, "raw(51)"]));

    // The free coins, at a bare OP_TRUE of the genesis block.
    let block = node.rpc("getblock", json!([genesis.to_string(), 2]));
    let mut free = None;
    for t in block["tx"].as_array().unwrap() {
        let t: Transaction =
            deserialize(&Vec::<u8>::from_hex(t["hex"].as_str().unwrap()).unwrap()).unwrap();
        for (i, o) in t.output.iter().enumerate() {
            if o.script_pubkey == op_true() && o.asset.explicit() == Some(policy_asset) {
                free = Some((
                    OutPoint::new(t.txid(), i as u32),
                    o.value.explicit().unwrap(),
                ));
            }
        }
    }
    let (free, total) = free.expect("the genesis block pays the free coins to OP_TRUE");

    // Issue X, an asset that is not the policy asset, and split it into one
    // issuing coin per round.
    let split = tx(
        vec![free],
        vec![
            explicit(policy_asset, 1_000_000_000, op_true()),
            explicit(policy_asset, total - 1_000_000_000 - 10_000, op_true()),
            TxOut::new_fee(10_000, policy_asset),
        ],
    );
    node.mine(&[&split]);
    let contract = random32();
    let issuer = OutPoint::new(split.txid(), 0);
    let x = AssetId::new_issuance(issuer, ContractHash::from_byte_array(contract));
    let mut issue = tx(
        vec![issuer],
        vec![
            explicit(x, 100_000_000_000, op_true()),
            explicit(policy_asset, 1_000_000_000 - 5_000, op_true()),
            TxOut::new_fee(5_000, policy_asset),
        ],
    );
    issue.input[0].asset_issuance = issuance(contract, 100_000_000_000, 0, 8);
    node.mine(&[&issue]);
    let attacks = [
        Attack::None,
        Attack::TwoAtomsOneAtR,
        Attack::ReissuanceToken,
        Attack::AtomAtR,
        Attack::HiddenEarlierClock,
        Attack::BackwardClock,
    ];
    let coin = 2_000_000_000u64;
    let mut outs: Vec<TxOut> = attacks
        .iter()
        .map(|_| explicit(x, coin, op_true()))
        .collect();
    outs.push(explicit(
        x,
        100_000_000_000 - coin * attacks.len() as u64 - 2_000,
        op_true(),
    ));
    outs.push(TxOut::new_fee(2_000, x));
    let issuers = tx(vec![OutPoint::new(issue.txid(), 0)], outs);
    node.mine(&[&issuers]);
    println!("elementsregtest on genesis {genesis}; batch asset X {x}");

    // The wallet, the stranger and the operator: mnemonics made here, for this
    // test alone.
    let words = |_: ()| {
        lwk_signer::bip39::Mnemonic::generate(12)
            .unwrap()
            .to_string()
    };
    let wallet_words = words(());
    let wallet = SwSigner::new(&wallet_words, false).unwrap();
    let stranger = SwSigner::new(&words(()), false).unwrap();
    let operator = SwSigner::new(&words(()), false).unwrap();
    let s_key = fresh_leaf_key(&operator, 0).unwrap().key;

    let now = node.mtp();
    let delay = RelativeTime::from_seconds_ceil(36 * H as u64).unwrap();
    let floor_per_kvb = (node.rpc("getmempoolinfo", json!([]))["minrelaytxfee"]
        .as_f64()
        .unwrap()
        * 1e8)
        .round() as u64;
    let policy = WalletPolicy::new(
        Chain::new(genesis),
        s_key,
        MedianTime::from_consensus(now).unwrap(),
    );
    let mut batches = vec![];
    let mut honest: Option<(Transaction, Vec<Json>)> = None;
    for (i, attack) in attacks.iter().enumerate() {
        let issuer = OutPoint::new(issuers.txid(), i as u32);
        let token = AssetId::new_issuance(issuer, ContractHash::from_byte_array([0; 32]));
        let e = |d: u32| MedianTime::from_consensus(now + d * DAY).unwrap();
        let published = ClockSchedule::new(token, s_key, delay, vec![e(28), e(56), e(84)]).unwrap();
        let keys: Vec<(LeafKey, bool)> = (0..5)
            .map(|j| {
                if j < 3 {
                    (fresh_leaf_key(&wallet, 0).unwrap(), true)
                } else {
                    (fresh_leaf_key(&stranger, 0).unwrap(), false)
                }
            })
            .collect();
        let preimages: Vec<[u8; 32]> = (0..5).map(|_| random32()).collect();
        let leaves: Vec<LeafSpec> = keys
            .iter()
            .enumerate()
            .map(|(j, (k, _))| LeafSpec {
                template: Template::Vtxo1,
                owner: k.key,
                value: LEAF + j as u64,
                owner_nonce: k.owner_nonce,
                operator_nonce: random32(),
                exit_delay: delay,
                unlock_hash: sha256::Hash::hash(&preimages[j]).to_byte_array(),
                htlc: None,
                order: None,
                landing: None,
                channel: None,
                claim: None,
            })
            .collect();
        let tree = Tree::build(
            TreeParams {
                asset: x,
                chain: Chain::new(genesis),
                schedule: published.clone(),
                burn: false,
                delegated_reclaim: false,
                radix: 4,
                reserve: ReserveRule::FeeRate {
                    floor_per_kvb,
                    multiple: 4,
                },
                min_leaf: 1_000,
            },
            &leaves,
        )
        .unwrap();
        let mut records = tree.records();
        let batch = tree.batch_output();
        let r_spk = published.r().script_pubkey();

        // The round: the batch output at 0, the token's atom at 1, change, fee.
        let mut clock = published.clock0_script_pubkey();
        let mut atoms = 1;
        let mut extra = vec![];
        let mut tokens = 0;
        match attack {
            Attack::None => {}
            Attack::TwoAtomsOneAtR => {
                atoms = 2;
                extra.push(explicit(token, 1, r_spk.clone()));
            }
            Attack::ReissuanceToken => {
                tokens = 1;
                let entropy =
                    AssetId::generate_asset_entropy(issuer, ContractHash::from_byte_array([0; 32]));
                extra.push(explicit(
                    AssetId::reissuance_token_from_entropy(entropy, false),
                    1,
                    op_true(),
                ));
            }
            Attack::AtomAtR => clock = r_spk.clone(),
            Attack::HiddenEarlierClock => {
                let hidden =
                    ClockSchedule::new(token, s_key, delay, vec![e(1), e(56), e(84)]).unwrap();
                clock = hidden.clock0_script_pubkey();
            }
            Attack::BackwardClock => {
                let backwards =
                    ClockSchedule::new_unchecked(token, s_key, delay, vec![e(56), e(28), e(84)])
                        .unwrap();
                clock = backwards.clock0_script_pubkey();
                // The schedule the operator publishes with each record.
                for r in records.iter_mut() {
                    r.schedule = backwards.clone();
                }
            }
        }
        let mut outputs = vec![batch.txout(), explicit(token, 1, clock)];
        outputs.extend(extra);
        outputs.push(explicit(x, coin - batch.value - 2_000, op_true()));
        outputs.push(TxOut::new_fee(2_000, x));
        let mut round = tx(vec![issuer], outputs);
        round.input[0].asset_issuance = issuance([0; 32], atoms, tokens, 0);
        // Consensus accepts every one of these rounds.
        node.mine(&[&round]);
        let confirmations = node.rpc("getrawtransaction", json!([round.txid().to_string(), true]))
            ["confirmations"]
            .as_u64()
            .unwrap();
        assert!(confirmations >= 1, "{}: not mined", attack.name());

        // The native verdicts, which the wasm bindings must reach too.
        let fetched: Transaction = deserialize(
            &Vec::<u8>::from_hex(
                node.rpc("getrawtransaction", json!([round.txid().to_string()]))
                    .as_str()
                    .unwrap(),
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(fetched.txid(), round.txid());
        let mut leaves_json = vec![];
        for (j, (k, ours)) in keys.iter().enumerate() {
            let rec = &records[j];
            assert_eq!(rec.owner, k.key);
            let native = if *ours {
                verify_leaf(rec, &fetched, &policy, &k.key, &k.owner_nonce)
            } else {
                verify_round(rec, &fetched, &policy)
            };
            match (attack.check(), &native) {
                (None, Ok(v)) => assert_eq!(v.round_txid, round.txid()),
                (Some(c), Err(e)) => assert_eq!(e.check(), Some(c), "{}: {e}", attack.name()),
                (c, n) => panic!("{}: expected check {c:?}, got {n:?}", attack.name()),
            }
            leaves_json.push(json!({
                "record": rec.to_json_string().unwrap(),
                "record_hex": rec.to_bytes().unwrap().to_hex(),
                "leaf_id": rec.leaf_id().unwrap().to_string(),
                "owner": k.key.serialize().to_hex(),
                "owner_nonce": k.owner_nonce.to_hex(),
                "ours": ours,
                "preimage": preimages[j].to_hex(),
            }));
        }
        if *attack == Attack::None {
            honest = Some((round.clone(), leaves_json.clone()));
        }
        println!("mined round {} for {}", round.txid(), attack.name());
        batches.push(json!({
            "name": attack.name(),
            "round_txid": round.txid().to_string(),
            "check": attack.check(),
            "leaves": leaves_json,
        }));
    }

    // The wasm half.
    let fixture = json!({
        "rpc": {"url": node.url(), "user": "ark", "password": "ark"},
        "genesis_hash": genesis.to_string(),
        "policy_asset": policy_asset.to_string(),
        "operator": s_key.serialize().to_hex(),
        "now": now,
        "mnemonic": wallet_words,
        "batches": batches,
    });
    std::fs::create_dir_all(&work).unwrap();
    run_js(&work, &fixture);

    // A refresh and an offboard (D30, D34), built and signed through the
    // bindings against a round the node mined: the wallet gives its honest
    // leaf 0 up for a new leaf, and its leaf 1 up for an offboard output, in
    // one round that pays the operator's connector at output 2. The forfeits
    // and releases the bindings build must be the ones built natively, name
    // that round's connector asset M, and carry signatures by the old leaves'
    // keys that verify here.
    let (old_round, old_leaves) = honest.clone().unwrap();
    let now2 = node.mtp();
    let policy2 = WalletPolicy::new(
        Chain::new(genesis),
        s_key,
        MedianTime::from_consensus(now2).unwrap(),
    );
    let refresh_issuer = OutPoint::new(issuers.txid(), attacks.len() as u32);
    let refresh_coin = 100_000_000_000 - coin * attacks.len() as u64 - 2_000;
    let token = AssetId::new_issuance(refresh_issuer, ContractHash::from_byte_array([0; 32]));
    let e2 = |d: u32| MedianTime::from_consensus(now2 + d * DAY).unwrap();
    let schedule = ClockSchedule::new(token, s_key, delay, vec![e2(28), e2(56)]).unwrap();
    let new_key = fresh_leaf_key(&wallet, 0).unwrap();
    let new_preimage = random32();
    let leaves: Vec<LeafSpec> = (0..5u64)
        .map(|j| {
            let k = if j == 0 {
                new_key.clone()
            } else {
                fresh_leaf_key(&stranger, 0).unwrap()
            };
            LeafSpec {
                template: Template::Vtxo1,
                owner: k.key,
                value: LEAF + j,
                owner_nonce: k.owner_nonce,
                operator_nonce: random32(),
                exit_delay: delay,
                unlock_hash: sha256::Hash::hash(&new_preimage).to_byte_array(),
                htlc: None,
                order: None,
                landing: None,
                channel: None,
                claim: None,
            }
        })
        .collect();
    let tree = Tree::build(
        TreeParams {
            asset: x,
            chain: Chain::new(genesis),
            schedule: schedule.clone(),
            burn: false,
            delegated_reclaim: false,
            radix: 4,
            reserve: ReserveRule::FeeRate {
                floor_per_kvb,
                multiple: 4,
            },
            min_leaf: 1_000,
        },
        &leaves,
    )
    .unwrap();
    let new_record = tree.records()[0].clone();
    let batch = tree.batch_output();
    const C: u32 = 2;
    let offboard = OffboardPolicy {
        unlock_hash: sha256::Hash::hash(&random32()).to_byte_array(),
        destination: ExplicitOutput::new(x, 500_000, op_true()),
        operator: s_key,
        reclaim_delay: RelativeTime::from_seconds_ceil(10 * DAY as u64).unwrap(),
    };
    let connector = ConnectorPolicy { operator: s_key }.output(x, 5_000).txout();
    let offboard_out = offboard.output(1_000).txout();
    let spent: u64 = [&batch.txout(), &connector, &offboard_out]
        .iter()
        .map(|o| o.value.explicit().unwrap())
        .sum();
    let mut round2 = tx(
        vec![refresh_issuer],
        vec![
            batch.txout(),
            explicit(token, 1, schedule.clock0_script_pubkey()),
            connector,
            offboard_out,
            explicit(x, refresh_coin - spent - 2_000, op_true()),
            TxOut::new_fee(2_000, x),
        ],
    );
    round2.input[0].asset_issuance = issuance([0; 32], 1, 0, 0);
    node.mine(&[&round2]);
    println!(
        "mined refresh round {} (connector at output {C})",
        round2.txid()
    );
    let old = |i: usize| {
        lwk_wollet::ark::LeafRecord::from_json_str(old_leaves[i]["record"].as_str().unwrap())
            .unwrap()
    };
    let refund_delay = RelativeTime::from_seconds_ceil(DAY as u64).unwrap();
    const MARGIN: u64 = 2_000;
    let native_forfeit = forfeit::refresh(
        &GivenUp::leaf(&old(0)).unwrap(),
        &new_record,
        &round2,
        C,
        &policy2,
        &new_key.key,
        &new_key.owner_nonce,
        refund_delay,
        MARGIN,
    )
    .unwrap();
    let native_release = forfeit::release(
        &old(0),
        &old_round,
        &new_record,
        &round2,
        C,
        &policy2,
        &new_key.key,
        &new_key.owner_nonce,
    )
    .unwrap();
    let native_off_forfeit = forfeit::offboard(
        &GivenUp::leaf(&old(1)).unwrap(),
        &offboard,
        &round2,
        C,
        refund_delay,
        MARGIN,
    )
    .unwrap();
    let native_off_release =
        forfeit::release_for_offboard(&old(1), &old_round, &offboard, &round2, C, &policy2)
            .unwrap();
    let m = connector_asset(round2.txid(), C);
    assert_eq!(native_release.release.connector, m);
    let out = run_js(
        &work,
        &json!({
            "mode": "refresh",
            "rpc": fixture["rpc"],
            "genesis_hash": fixture["genesis_hash"],
            "policy_asset": fixture["policy_asset"],
            "operator": fixture["operator"],
            "now": now2,
            "mnemonic": wallet_words,
            "old_round_txid": old_round.txid().to_string(),
            "old_leaves": [old_leaves[0], old_leaves[1]],
            "round_txid": round2.txid().to_string(),
            "c": C,
            "new_leaf": {
                "record": new_record.to_json_string().unwrap(),
                "owner": new_key.key.serialize().to_hex(),
                "owner_nonce": new_key.owner_nonce.to_hex(),
            },
            "refund_delay_seconds": refund_delay.seconds(),
            "margin": MARGIN,
            "offboard": {
                "unlockHash": offboard.unlock_hash.to_hex(),
                "destination": {
                    "asset": x.to_string(),
                    "value": "500000",
                    "scriptPubkey": op_true().as_bytes().to_hex(),
                },
                "operator": s_key.serialize().to_hex(),
                "reclaimDelaySeconds": offboard.reclaim_delay.seconds(),
            },
            "expect": {
                "connector": m.to_string(),
                "connector_internal": serialize(&m).to_hex(),
                "forfeit_digest": native_forfeit.message().digest.to_hex(),
                "release_digest": native_release.release.message().digest.to_hex(),
                "offboard_forfeit_digest": native_off_forfeit.message().digest.to_hex(),
                "offboard_release_digest": native_off_release.release.message().digest.to_hex(),
            },
        }),
    );
    // The signatures the bindings made, by the old leaves' keys.
    let line = out
        .lines()
        .find_map(|l| l.strip_prefix("SIGNATURES "))
        .expect("ark_regtest.js prints the signatures it made");
    let sigs: Json = serde_json::from_str(line).unwrap();
    let sig = |k: &str| {
        Signature::from_slice(&Vec::<u8>::from_hex(sigs[k].as_str().unwrap()).unwrap()).unwrap()
    };
    let secp = elements::secp256k1_zkp::Secp256k1::verification_only();
    let verify =
        |s: &Signature, digest: [u8; 32], key: &elements::secp256k1_zkp::XOnlyPublicKey| {
            secp.verify_schnorr(s, &Message::from_digest(digest), key)
        };
    verify(
        &sig("forfeit"),
        native_forfeit.message().digest,
        &old(0).owner,
    )
    .unwrap();
    verify(
        &sig("offboard_forfeit"),
        native_off_forfeit.message().digest,
        &old(1).owner,
    )
    .unwrap();
    native_release.release.verify(&sig("release")).unwrap();
    native_off_release
        .release
        .verify(&sig("offboard_release"))
        .unwrap();
    // Signed for this round, a release is no release of the node for another.
    let elsewhere = Release {
        connector: connector_asset(old_round.txid(), C),
        ..native_release.release
    };
    assert!(elsewhere.verify(&sig("release")).is_err());
    println!(
        "refresh round {}: forfeit, release, offboard forfeit and offboard release built in wasm, naming M {m}; the four signatures verify natively",
        round2.txid()
    );

    // A rollback (review R1, F2). The honest round's block is disconnected
    // and a replacement spending the same issuing coin, paying the same batch
    // output, is mined in its place: first an honest one with another txid,
    // which the wallet's re-check accepts as a replacement, then one that
    // also issues a second atom of the token straight to R, which the
    // re-check refuses by check 1. Nothing in the tree commits to the round's
    // txid, so only the re-check tells the two apart.
    let (round, leaves) = honest.unwrap();
    let leaf = leaves[0].clone();
    let mut previous = round.txid();
    let replacements = [
        ("an honest replacement", false),
        ("a replacement with a second atom at R", true),
    ];
    for (name, second_atom) in replacements {
        let block =
            node.rpc("getrawtransaction", json!([previous.to_string(), true]))["blockhash"].clone();
        node.rpc("invalidateblock", json!([block]));
        let mut replacement = round.clone();
        replacement.input[0].sequence = Sequence(0xffff_fffe);
        if second_atom {
            let token = round.output[1].asset.explicit().unwrap();
            replacement.input[0].sequence = Sequence(0xffff_fffd);
            replacement.input[0].asset_issuance.amount = Value::Explicit(2);
            let record =
                lwk_wollet::ark::LeafRecord::from_json_str(leaf["record"].as_str().unwrap())
                    .unwrap();
            replacement
                .output
                .insert(2, explicit(token, 1, record.schedule.r().script_pubkey()));
        }
        node.mine(&[&replacement]);
        // The txindex still names the disconnected block; that block is no
        // longer in the active chain.
        let in_chain = match node.try_rpc("getrawtransaction", json!([previous.to_string(), true]))
        {
            Ok(v) => match v["blockhash"].as_str() {
                Some(b) => {
                    node.rpc("getblockheader", json!([b]))["confirmations"]
                        .as_i64()
                        .unwrap()
                        > 0
                }
                None => false,
            },
            Err(_) => false,
        };
        assert!(
            !in_chain,
            "{name}: the replaced round is still in the active chain"
        );
        assert_ne!(replacement.txid(), previous);
        println!(
            "rolled back {previous}; mined {} as {name}",
            replacement.txid()
        );
        let recheck = |name: &str, expect: Json| {
            run_js(
                &work,
                &json!({
                    "mode": "recheck",
                    "name": name,
                    "rpc": fixture["rpc"],
                    "genesis_hash": fixture["genesis_hash"],
                    "policy_asset": fixture["policy_asset"],
                    "operator": fixture["operator"],
                    "now": fixture["now"],
                    "previous_round_txid": previous.to_string(),
                    "round_txid": replacement.txid().to_string(),
                    "leaf": leaf,
                    "expect": expect,
                }),
            )
        };
        if second_atom {
            recheck(
                name,
                json!({"accepted": false, "failed": "check 1", "check": 1}),
            );
        } else {
            recheck(name, json!({"accepted": true}));
            // Review R4, F4: the leaf is held, so a later re-check needs only
            // its exit deadline, not the 27-day horizon a new leaf must leave.
            // The chain's median time is moved by mining eleven blocks at the
            // new time.
            let deadline = now + 28 * DAY - 3 * DAY;
            let later = [
                ("ten days on", now + 10 * DAY, true),
                ("one second past the exit deadline", deadline + 1, false),
            ];
            for (when, t, accepted) in later {
                node.rpc("setmocktime", json!([t]));
                node.rpc("generatetodescriptor", json!([11, "raw(51)"]));
                assert_eq!(node.mtp(), t, "the median time moved to {t}");
                let expect = if accepted {
                    json!({"accepted": true})
                } else {
                    json!({"accepted": false, "failed": "wallet policy", "check": null})
                };
                recheck(&format!("{name}, {when}"), expect);
            }
            node.rpc("setmocktime", json!([mock]));
        }
        previous = replacement.txid();
    }
    drop(node);
    let _ = std::fs::remove_dir_all(&work);
}
