//! Sends of a whole balance, the coins a send spends, and the output that
//! carries a confidential input's blinding, against a real `sequentiad`.
//!
//! Each test starts a `sequentiad` on a fresh `elementsregtest` chain, funds
//! two kit wallets from the genesis output, puts the node on its default relay
//! policy (`-par=1`, so a refused block names its script or balance failure),
//! and has the node judge what the kit builds, in its mempool and in a block
//! of its own:
//!
//! - `drain_of_a_confidential_coin_balances`: a coin whose blinding factors do
//!   not cancel (what the kit's swap pays, change that carried such a coin's
//!   blinding on, a coin received beside another blinded output) drained in
//!   full to an address in the clear, which needs the carrier output.
//! - `carrier_output_is_zero_and_small`: the carrier holds nothing, proves its
//!   value openly in a proof of a few dozen bytes, has no nonce, and sits
//!   beside a caller's data output.
//! - `blinded_change_above_the_dust_figure_is_kept` and `change_rule_edges`: the
//!   change of the asset paying the fee, blinded or in the clear, is kept at the
//!   node's dust figure and not one atom under it; a change of another asset is
//!   kept whatever its size.
//! - `max_spends_a_few_atom_confidential_coin_too` and
//!   `max_over_confidential_coins_pays_the_no_change_fee`.
//! - `policy_rate_prices_the_dust_figure`: the policy asset priced away from 1:1.
//! - `history_and_bump_read_the_carrier`, `carrier_beside_data_and_burns`.
//! - `only_the_max_spends_every_coin` and `a_send_of_nothing_of_the_paying_asset_keeps_its_change`:
//!   an ordinary send keeps the coins it chose, its change or its remainder,
//!   beside a small or a confidential coin, even when its fee coins and a small
//!   one add up to the fee of spending them all.
//! - `a_pruned_update_keeps_the_carrier`, `a_wide_proof_never_panics` and
//!   `the_test_fee_rate_is_on_the_full_size`.
//! - `the_fee_is_on_the_full_size`: every case here builds with the default
//!   sizing; a transaction sized with the confidential discount is refused.
//! - `dust_fold_is_the_nodes_figure`: for each kind of change address, with
//!   the fee in the policy asset and in another asset, the node refuses an
//!   explicit output one atom under the builder's dust figure and accepts one
//!   at it; the builder folds a change one atom under and keeps one at it.
//! - `max_send_leaves_no_dust` and `max_is_one_subtraction_for_any_fee_asset`:
//!   the whole balance less the shortfall the builder reports builds at once,
//!   and sends all of it but the fee, whatever asset pays the fee.
//! - `send_spends_only_the_coins_it_needs` and `selection_is_deterministic`.
//! - `issuance_takes_no_coin_it_does_not_need`: with the fee in another asset,
//!   an issuance takes no coin of the policy asset.
//! - `confidential_shapes_with_the_fee_in_another_asset` and
//!   `fee_bump_replaces_the_original`.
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
const MNEMONIC_C: &str =
    "letter advice cage absurd amount doctor acoustic avoid letter advice cage above";
const MNEMONIC_D: &str = "zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo wrong";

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
        Kit::of_kind(node, mnemonic, Singlesig::Wpkh)
    }

    fn of_kind(node: &Node, mnemonic: &str, kind: Singlesig) -> Kit {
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
            lwk_common::singlesig_desc(&signer, kind, DescriptorBlindingKey::Slip77).unwrap();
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

    /// A builder at the floor fee rate, as a wallet makes one: its default
    /// sizing is what every case here proves.
    fn builder(&self) -> TxBuilder {
        TxBuilder::new(self.network).fee_rate(Some(FLOOR_FEE_RATE))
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
            pos_witness: None,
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
    setup_args(name, a_coins, &[])
}

/// [`setup`] on a node started with `extra` arguments as well.
fn setup_args(name: &str, a_coins: &[u64], extra: &[&str]) -> (Node, Kit, Kit) {
    let mut args = chain_args();
    args.extend(extra.iter().map(|s| s.to_string()));
    let mut node = Node::start(name, args);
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
    let single_anyonecanpay = elements::EcdsaSighashType::SinglePlusAnyoneCanPay.as_u32();
    maker
        .signer
        .sign_filtered(&mut make, None, Some(&[single_anyonecanpay]))
        .unwrap();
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

/// The largest send of `asset` a wallet can make, found as a wallet's Max
/// finds it: ask for the whole balance and take off the shortfall the builder
/// reports, again while it reports one. The fee is paid in `fee.0` at exchange
/// rate `fee.1` when given, else in the policy asset, at `rate` atoms per
/// 1,000 vbytes. Returns the transaction, the number of shortfalls taken off,
/// and whether what it sends and the fee it pays add up to the balance.
fn max_of(
    kit: &Kit,
    to: &Address,
    asset: AssetId,
    fee: Option<(AssetId, u64)>,
    rate: f32,
) -> (Transaction, usize, bool) {
    let balance = kit.balance(asset);
    let build = |amount: u64| {
        let b = kit
            .builder()
            .fee_rate(Some(rate))
            .add_explicit_recipient(to, amount, asset)
            .unwrap();
        match fee {
            Some((fa, r)) => b.fee_asset(fa, r),
            None => b,
        }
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
    let paid: u64 = pset
        .outputs()
        .iter()
        .filter(|o| o.script_pubkey.is_empty())
        .map(|o| o.amount.unwrap())
        .sum();
    println!("max: balance {balance}, shortfalls taken off {tries}, sent {amount}, fee {paid}");
    (kit.sign(pset), tries, amount + paid == balance)
}

fn max_send(kit: &Kit, to: &Address) -> (Transaction, usize, bool) {
    max_of(kit, to, kit.asset(), None, FLOOR_FEE_RATE)
}

#[test]
fn max_send_leaves_no_dust() {
    for coins in [&[3 * COIN][..], &[COIN, 2 * COIN], &[COIN, COIN, COIN]] {
        let (node, mut a, mut b) = setup("max", coins);
        let (tx, tries, fee_is_shortfall) = max_send(&a, &b.clear(1));
        // The largest send: one atom more is refused.
        let sent = tx
            .output
            .iter()
            .filter_map(|o| o.value.explicit())
            .max()
            .unwrap();
        let more = a
            .builder()
            .add_explicit_recipient(&b.clear(1), sent + 1, a.asset())
            .unwrap()
            .finish(&a.wollet);
        assert!(
            matches!(more, Err(lwk_wollet::Error::InsufficientFunds { .. })),
            "{more:?}"
        );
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
        "payment, carrier, fee: {}",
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

// ---------------------------------------------------------------------------
// The carrier output, change, dust, Max for any fee asset, and issuance.

/// The fee a transaction pays, and its asset.
fn fee_of(tx: &Transaction) -> (u64, AssetId) {
    let f = tx.output.iter().find(|o| o.is_fee()).unwrap();
    (f.value.explicit().unwrap(), f.asset.explicit().unwrap())
}

/// The node's virtual size of `tx`.
fn vsize(node: &Node, tx: &Transaction) -> u64 {
    node.rpc("decoderawtransaction", json!([hex_of(tx)]))["vsize"]
        .as_u64()
        .unwrap()
}

/// The node's exchange rates: the policy asset at 1:1 and `extra` beside it.
fn set_rates(node: &Node, policy: AssetId, extra: &[(AssetId, u64)]) {
    let mut m = serde_json::Map::new();
    m.insert(policy.to_string(), json!(COIN));
    for (a, r) in extra {
        m.insert(a.to_string(), json!(*r));
    }
    node.rpc("setfeeexchangerates", json!([Json::Object(m), false]));
}

/// Issue `amount` of a fresh asset to `kit`'s address `index` in the clear.
fn issue_clear(node: &Node, kit: &mut Kit, amount: u64, index: u32) -> AssetId {
    let policy = kit.asset();
    let funding = kit
        .coins(policy)
        .into_iter()
        .filter(|u| !is_confidential(u))
        .max_by_key(|u| u.unblinded.value)
        .unwrap();
    let iss = kit.tx(kit
        .builder()
        .set_wallet_utxos(vec![funding.outpoint])
        .issue_asset(amount, Some(kit.clear(index)), 0, None, None)
        .unwrap());
    mined(node, "issuance in the clear", &iss, &mut [&mut *kit]);
    iss.input[0].issuance_ids().0
}

/// A confidential policy coin of `kit` whose blinding does not cancel: a
/// payment from `from` beside a second blinded output.
fn non_cancelling_coin(
    node: &Node,
    kit: &mut Kit,
    from: &mut Kit,
    value: u64,
    idx: u32,
) -> WalletTxOut {
    let policy = kit.asset();
    let two = from.tx(from
        .builder()
        .add_recipient(&kit.confidential(idx), value, policy)
        .unwrap()
        .add_recipient(&from.confidential(idx + 1), 7_000_000, policy)
        .unwrap());
    mined(
        node,
        "payment beside a second blinded output",
        &two,
        &mut [&mut *kit, &mut *from],
    );
    let c = kit
        .coins(policy)
        .into_iter()
        .find(|u| u.outpoint.txid == two.txid())
        .unwrap();
    assert!(is_confidential(&c) && !blinding_cancels(&c));
    c
}

/// The carrier outputs of `tx`: a bare `OP_RETURN` whose value is committed.
fn carriers(tx: &Transaction) -> Vec<&TxOut> {
    tx.output
        .iter()
        .filter(|o| o.script_pubkey.as_bytes() == [0x6a] && !o.value.is_explicit())
        .collect()
}

#[test]
fn carrier_output_is_zero_and_small() {
    let (node, mut a, mut b) = setup("carrier", &[COIN]);
    let policy = a.asset();

    // A coin whose blinding cancels, drained: no carrier; the yardstick.
    let to_self = a.tx(a
        .builder()
        .add_recipient(&a.confidential(5), 20_000_000, policy)
        .unwrap());
    mined(
        &node,
        "a coin whose blinding cancels",
        &to_self,
        &mut [&mut a],
    );
    let cancels = a
        .coins(policy)
        .into_iter()
        .find(|u| u.outpoint.txid == to_self.txid() && is_confidential(u))
        .unwrap();
    let plain = drain(&a, vec![cancels.outpoint], &b.clear(1));
    assert!(carriers(&plain).is_empty());
    let plain_vsize = vsize(&node, &plain);
    accepted(
        &node,
        "drain of a coin whose blinding cancels",
        &plain,
        &mut [&mut a, &mut b],
    );

    // A coin whose blinding does not cancel, drained: the carrier.
    let c = non_cancelling_coin(&node, &mut a, &mut b, 30_000_000, 8);
    let tx = drain(&a, vec![c.outpoint], &b.clear(2));
    let carrier = carriers(&tx);
    assert_eq!(carrier.len(), 1, "{}", describe_outputs(&tx));
    let carrier = carrier[0];
    let rangeproof = carrier
        .witness
        .rangeproof
        .as_ref()
        .unwrap()
        .serialize()
        .len();
    let surjection = carrier
        .witness
        .surjection_proof
        .as_ref()
        .unwrap()
        .serialize()
        .len();
    let tx_vsize = vsize(&node, &tx);
    println!(
        "carrier: range proof {rangeproof} B, surjection proof {surjection} B, nonce null {}; \
         drain vsize {tx_vsize} against {plain_vsize} for a drain that needs none; fee {}",
        carrier.nonce.is_null(),
        fee_of(&tx).0
    );
    assert!(carrier.nonce.is_null(), "no nonce, so not a data output");
    assert!(!carrier.asset.is_explicit());
    assert_eq!(rangeproof, 65, "the exact-value proof of 0");
    // Nothing is burned: what the explicit outputs and the fee hold is the coin.
    let explicit: u64 = tx.output.iter().filter_map(|o| o.value.explicit()).sum();
    assert_eq!(explicit, c.unblinded.value);
    // Recorded by run: the carrier adds 102 vbytes, 10 atoms of fee at the floor rate.
    assert!(
        tx_vsize < plain_vsize + 120,
        "{tx_vsize} against {plain_vsize}"
    );
    accepted(&node, "drain with the carrier", &tx, &mut [&mut a, &mut b]);

    // Beside a caller's data output: one data output for the node, and the
    // carrier, which it does not count as one.
    let c = non_cancelling_coin(&node, &mut a, &mut b, 25_000_000, 30);
    let tx = a.tx(a
        .builder()
        .set_wallet_utxos(vec![c.outpoint])
        .drain_lbtc_wallet()
        .drain_lbtc_to(b.clear(3))
        .add_data_output(b"a note", policy)
        .unwrap());
    assert_eq!(carriers(&tx).len(), 1);
    accepted(
        &node,
        "drain with the carrier and a data output",
        &tx,
        &mut [&mut a, &mut b],
    );
}

#[test]
fn blinded_change_above_the_dust_figure_is_kept() {
    let (node, mut a, mut b) = setup("blindchange", &[COIN]);
    let policy = a.asset();
    for (i, with_data) in [false, true].into_iter().enumerate() {
        let c = non_cancelling_coin(&node, &mut a, &mut b, 30_000_000, 10 + 4 * i as u32);
        let build = |amount: u64| {
            let bld = a
                .builder()
                .set_wallet_utxos(vec![c.outpoint])
                .add_explicit_recipient(&b.clear(1), amount, policy)
                .unwrap();
            let bld = if with_data {
                bld.add_data_output(b"a note", policy).unwrap()
            } else {
                bld
            };
            a.tx(bld)
        };
        // A send leaving 200 atoms: the change stays, blinded, at 200.
        let probe = build(1_000_000);
        let (f, _) = fee_of(&probe);
        let tx = build(c.unblinded.value - f - 200);
        assert_eq!(fee_of(&tx).0, f);
        let blinded_change = tx
            .output
            .iter()
            .filter(|o| !o.value.is_explicit() && !o.script_pubkey.is_op_return())
            .count();
        assert_eq!(blinded_change, 1, "{}", describe_outputs(&tx));
        assert!(carriers(&tx).is_empty());
        accepted(
            &node,
            &format!(
                "a blinded change of 200{}",
                if with_data {
                    " beside a data output"
                } else {
                    ""
                }
            ),
            &tx,
            &mut [&mut a, &mut b],
        );
    }
    // A Max beside a data output: nothing left, so no change; the carrier
    // takes the blinding; the node relays it.
    let c = non_cancelling_coin(&node, &mut a, &mut b, 30_000_000, 20);
    let build = |amount: u64| {
        a.builder()
            .set_wallet_utxos(vec![c.outpoint])
            .add_explicit_recipient(&b.clear(2), amount, policy)
            .unwrap()
            .add_data_output(b"a note", policy)
            .unwrap()
            .finish(&a.wollet)
    };
    let missing = match build(c.unblinded.value) {
        Err(lwk_wollet::Error::InsufficientFunds { missing_sats, .. }) => missing_sats,
        other => panic!("{other:?}"),
    };
    let tx = a.sign(build(c.unblinded.value - missing).unwrap());
    assert_eq!(carriers(&tx).len(), 1, "{}", describe_outputs(&tx));
    assert_eq!(
        c.unblinded.value - missing + fee_of(&tx).0,
        c.unblinded.value
    );
    accepted(
        &node,
        "a Max beside a data output",
        &tx,
        &mut [&mut a, &mut b],
    );
}

/// The node's dust figure for an explicit output to `script`, at its default
/// dust relay fee, in the policy asset; as `policy.cpp` computes it.
fn node_dust_figure(script: &Script) -> u64 {
    let out = explicit(AssetId::default(), 0, script.clone());
    let witness = script.is_v0_p2wpkh() || script.is_v0_p2wsh() || script.is_v1_p2tr();
    let spend = if witness { 67 } else { 148 };
    ((serialize(&out).len() as u64 + spend) * 100).div_ceil(1000)
}

#[test]
fn dust_fold_is_the_nodes_figure() {
    let (node, mut a, b) = setup("dust", &[50 * COIN]);
    let policy = a.asset();
    let y = issue_clear(&node, &mut a, 50 * COIN, 3);
    let rate = 37_000_000u64;
    set_rates(&node, policy, &[(y, rate)]);
    let mut figures = vec![];
    for (n, kind) in [Singlesig::Wpkh, Singlesig::ShWpkh, Singlesig::Tr]
        .into_iter()
        .enumerate()
    {
        let mut k = Kit::of_kind(&node, MNEMONIC_B, kind);
        let fund = a.tx(a
            .builder()
            .add_explicit_recipient(&k.clear(0), COIN, policy)
            .unwrap()
            .add_explicit_recipient(&k.clear(1), COIN, y)
            .unwrap());
        mined(&node, "funding", &fund, &mut [&mut a, &mut k]);
        let own = k
            .wollet
            .change(Some(5))
            .unwrap()
            .address()
            .to_unconfidential();
        for fee_asset in [None, Some((y, rate))] {
            let asset = fee_asset.map_or(policy, |(fa, _)| fa);
            let figure = match fee_asset {
                None => node_dust_figure(&own.script_pubkey()),
                Some((_, r)) => (node_dust_figure(&own.script_pubkey()) * COIN).div_ceil(r),
            };
            let with_fee = |bld: TxBuilder| match fee_asset {
                Some((fa, r)) => bld.fee_asset(fa, r),
                None => bld,
            };
            // The node: one atom under refused as dust, at the figure accepted.
            for (v, refused) in [(figure - 1, true), (figure, false)] {
                let tx = k.tx(with_fee(
                    k.builder().add_explicit_recipient(&own, v, asset).unwrap(),
                ));
                let verdict = node.mempool_verdict(&tx);
                println!(
                    "{kind:?} fee in {}: an output of {v}: {verdict:?}",
                    if fee_asset.is_some() { "y" } else { "policy" }
                );
                assert_eq!(
                    verdict.as_deref() == Some("\"dust\""),
                    refused,
                    "{kind:?} {v}"
                );
            }
            // The builder: a change one atom under folded, at the figure kept.
            let coin = k
                .coins(asset)
                .into_iter()
                .max_by_key(|u| u.unblinded.value)
                .unwrap();
            let send = |amount: u64| {
                k.tx(with_fee(
                    k.builder()
                        .set_wallet_utxos(vec![coin.outpoint])
                        .add_explicit_recipient(&b.clear(1), amount, asset)
                        .unwrap(),
                ))
            };
            let (f, _) = fee_of(&send(COIN / 4));
            for (v, kept) in [(figure - 1, false), (figure, true)] {
                let tx = send(coin.unblinded.value - f - v);
                let outputs = tx.output.len();
                assert_eq!(
                    outputs,
                    if kept { 3 } else { 2 },
                    "{kind:?} change {v}: {}",
                    describe_outputs(&tx)
                );
                assert_eq!(fee_of(&tx).0, if kept { f } else { f + v });
                assert_eq!(node.mempool_verdict(&tx), None, "{kind:?} change {v}");
            }
            figures.push((format!("{kind:?}"), fee_asset.is_some(), figure));
        }
        let _ = n;
    }
    println!("dust figures (kind, fee in another asset, atoms): {figures:?}");
}

#[test]
fn max_is_one_subtraction_for_any_fee_asset() {
    for rate in [100.0f32, 1000.0, 2500.0] {
        let (node, mut a, mut b) = setup("maxrate", &[COIN, 2 * COIN]);
        let policy = a.asset();
        let (tx, tries, exact) = max_of(&a, &b.clear(1), policy, None, rate);
        assert_eq!(tries, 1);
        assert!(exact, "sent and fee are the balance");
        accepted(
            &node,
            &format!("Max of the policy asset at {rate}"),
            &tx,
            &mut [&mut a, &mut b],
        );
    }
    for r in [COIN, 37_000_000, 250_000_000] {
        let (node, mut a, mut b) = setup("maxy", &[COIN, COIN]);
        let policy = a.asset();
        let y = issue_clear(&node, &mut a, 5_000_000, 4);
        let split = a.tx(a
            .builder()
            .add_explicit_recipient(&a.clear(5), 2_000_000, y)
            .unwrap());
        mined(&node, "a second coin of y", &split, &mut [&mut a]);
        set_rates(&node, policy, &[(y, r)]);
        let (tx, tries, exact) = max_of(&a, &b.clear(1), y, Some((y, r)), FLOOR_FEE_RATE);
        assert_eq!(tries, 1, "rate {r}");
        assert!(exact, "rate {r}: sent and fee are the balance of y");
        assert_eq!(fee_of(&tx).1, y);
        accepted(
            &node,
            &format!("Max of y, its fee in y at rate {r}"),
            &tx,
            &mut [&mut a, &mut b],
        );
        assert_eq!(a.balance(y), 0);
    }
}

#[test]
fn issuance_takes_no_coin_it_does_not_need() {
    let (node, mut a, mut b) = setup("issue", &[COIN, COIN]);
    let policy = a.asset();
    let y = issue_clear(&node, &mut a, 10 * COIN, 3);
    set_rates(&node, policy, &[(y, COIN)]);
    // A wallet holding both: the fee in y, no policy coin among the inputs.
    let tx = a.tx(a
        .builder()
        .issue_asset(1000, Some(a.clear(6)), 0, None, None)
        .unwrap()
        .fee_asset(y, COIN));
    let policy_inputs = tx
        .input
        .iter()
        .filter(|i| {
            a.coins(policy)
                .iter()
                .any(|u| u.outpoint == i.previous_output)
        })
        .count();
    assert_eq!(policy_inputs, 0, "{} input(s)", tx.input.len());
    accepted(&node, "an issuance with its fee in y", &tx, &mut [&mut a]);
    // A wallet holding only y.
    let mut k = Kit::of_kind(&node, MNEMONIC_B, Singlesig::ShWpkh);
    let fund = a.tx(a
        .builder()
        .add_explicit_recipient(&k.clear(0), COIN, y)
        .unwrap());
    mined(
        &node,
        "y for a wallet holding nothing else",
        &fund,
        &mut [&mut a, &mut k],
    );
    assert_eq!(k.balance(policy), 0);
    let tx = k.tx(k
        .builder()
        .issue_asset(1000, Some(k.clear(6)), 0, None, None)
        .unwrap()
        .fee_asset(y, COIN));
    accepted(
        &node,
        "an issuance from a wallet holding only y",
        &tx,
        &mut [&mut k],
    );
    let _ = &mut b;
}

#[test]
fn selection_is_deterministic() {
    let (_node, a, b) = setup("select2", &[COIN, COIN, COIN, 2 * COIN]);
    let policy = a.asset();
    let inputs = |amount: u64| -> Vec<OutPoint> {
        let p = a
            .builder()
            .add_explicit_recipient(&b.clear(1), amount, policy)
            .unwrap()
            .finish(&a.wollet)
            .unwrap();
        let mut v: Vec<_> = p
            .inputs()
            .iter()
            .map(|i| OutPoint::new(i.previous_txid, i.previous_output_index))
            .collect();
        v.sort();
        v
    };
    // Equal coins tie: the same pick every time.
    for amount in [2 * COIN + COIN / 2, 3 * COIN + COIN / 2] {
        let first = inputs(amount);
        assert_eq!(first, inputs(amount));
        println!("{amount}: {} input(s)", first.len());
    }
    assert_eq!(inputs(2 * COIN + COIN / 2).len(), 2);
}

#[test]
fn confidential_shapes_with_the_fee_in_another_asset() {
    let (node, mut a, mut b) = setup("shapes", &[50 * COIN, 50 * COIN]);
    let policy = a.asset();
    // A takes B's offer: A receives B's asset x, confidential.
    let _ = swap(&node, &mut b, &mut a, 1000, 25_000_000, 6);
    let x = a
        .wollet
        .balance()
        .unwrap()
        .keys()
        .copied()
        .find(|k| *k != policy)
        .unwrap();
    let xc = a.coins(x);
    // All of x and all of a confidential policy coin, every output in the clear.
    let p1 = non_cancelling_coin(&node, &mut a, &mut b, 20_000_000, 30);
    let tx = a.tx(a
        .builder()
        .set_wallet_utxos(vec![xc[0].outpoint, p1.outpoint])
        .add_explicit_recipient(&b.clear(20), xc[0].unblinded.value, x)
        .unwrap()
        .drain_lbtc_wallet()
        .drain_lbtc_to(b.clear(21)));
    assert_eq!(carriers(&tx).len(), 1);
    accepted(
        &node,
        "x and a confidential policy coin, all to the clear",
        &tx,
        &mut [&mut a, &mut b],
    );

    // A drain of a non-cancelling policy coin, the fee in y.
    let y = issue_clear(&node, &mut a, 10_000_000, 7);
    set_rates(&node, policy, &[(y, 37_000_000)]);
    let c = non_cancelling_coin(&node, &mut a, &mut b, 30_000_000, 8);
    let ycoin = a.coins(y)[0].outpoint;
    let tx = a.tx(a
        .builder()
        .set_wallet_utxos(vec![c.outpoint, ycoin])
        .drain_lbtc_wallet()
        .drain_lbtc_to(b.clear(22))
        .fee_asset(y, 37_000_000));
    accepted(
        &node,
        "drain of a non-cancelling policy coin, fee in y",
        &tx,
        &mut [&mut a, &mut b],
    );

    // The whole policy balance drained, the fee in y.
    let _ = non_cancelling_coin(&node, &mut a, &mut b, 20_000_000, 10);
    let tx = a.tx(a
        .builder()
        .drain_lbtc_wallet()
        .drain_lbtc_to(b.clear(23))
        .fee_asset(y, 37_000_000));
    accepted(&node, "whole drain, fee in y", &tx, &mut [&mut a, &mut b]);
    assert_eq!(a.balance(policy), 0);

    // A drain of a non-cancelling policy coin, its fee in y from a y coin just
    // above the fee: the small y change is blinded and kept as it is.
    let c = non_cancelling_coin(&node, &mut a, &mut b, 30_000_000, 12);
    let probe = a
        .builder()
        .set_wallet_utxos(vec![c.outpoint, a.coins(y)[0].outpoint])
        .drain_lbtc_wallet()
        .drain_lbtc_to(b.clear(3))
        .fee_asset(y, 37_000_000)
        .finish(&a.wollet)
        .unwrap();
    let fee_y: u64 = probe
        .outputs()
        .iter()
        .filter(|o| o.script_pubkey.is_empty())
        .map(|o| o.amount.unwrap())
        .sum();
    let small = a.tx(a
        .builder()
        .set_wallet_utxos(vec![a.coins(y)[0].outpoint])
        .add_explicit_recipient(&a.clear(14), fee_y + 60, y)
        .unwrap()
        .fee_asset(y, 37_000_000));
    mined(
        &node,
        "a y coin just above the drain's fee",
        &small,
        &mut [&mut a],
    );
    let cs = a
        .coins(y)
        .into_iter()
        .find(|u| u.unblinded.value == fee_y + 60)
        .unwrap();
    let tx = a.tx(a
        .builder()
        .set_wallet_utxos(vec![c.outpoint, cs.outpoint])
        .drain_lbtc_wallet()
        .drain_lbtc_to(b.clear(4))
        .fee_asset(y, 37_000_000));
    println!("drain with a small y change: {}", describe_outputs(&tx));
    accepted(
        &node,
        "drain with a small blinded y change",
        &tx,
        &mut [&mut a, &mut b],
    );
}

#[test]
fn fee_bump_replaces_the_original() {
    let (node, mut a, b) = setup("bump", &[COIN, 2 * COIN, 3 * COIN]);
    let policy = a.asset();
    let tx = a.tx(a
        .builder()
        .add_explicit_recipient(&b.clear(1), COIN / 2, policy)
        .unwrap());
    let id = node.try_send(&tx).unwrap();
    a.wollet.apply_transaction(tx.clone()).unwrap();
    assert_eq!(tx.input.len(), 1);
    let bumped = a.tx(a.wollet.bump_fee_of(id).unwrap().fee_rate(Some(300.0)));
    assert!(fee_of(&bumped).0 > fee_of(&tx).0);
    let new_id = node
        .try_send(&bumped)
        .expect("the bump replaces the original");
    let pool = node.rpc("getrawmempool", json!([]));
    assert!(pool
        .as_array()
        .unwrap()
        .iter()
        .any(|t| t == &json!(new_id.to_string())));
    assert!(!pool
        .as_array()
        .unwrap()
        .iter()
        .any(|t| t == &json!(id.to_string())));
}

// ---------------------------------------------------------------------------
// The change rule at its edges, the policy asset's rate, the carrier's readers.

/// Every asset's rate on the node, the policy asset's included.
fn set_rates_all(node: &Node, rates: &[(AssetId, u64)]) {
    let mut m = serde_json::Map::new();
    for (a, r) in rates {
        m.insert(a.to_string(), json!(*r));
    }
    node.rpc("setfeeexchangerates", json!([Json::Object(m), false]));
}

/// A confidential coin of `asset` for `kit` whose blinding does not cancel:
/// `kit` pays itself beside a second blinded output to `other`.
fn non_cancelling_of(
    node: &Node,
    kit: &mut Kit,
    other: &Kit,
    asset: AssetId,
    value: u64,
    idx: u32,
) -> WalletTxOut {
    let tx = kit.tx(kit
        .builder()
        .add_recipient(&kit.confidential(idx), value, asset)
        .unwrap()
        .add_recipient(&other.confidential(idx + 1), 1000, asset)
        .unwrap());
    mined(
        node,
        "a coin to self beside a second blinded output",
        &tx,
        &mut [&mut *kit],
    );
    let c = kit
        .coins(asset)
        .into_iter()
        .find(|u| u.outpoint.txid == tx.txid() && u.unblinded.value == value)
        .unwrap();
    assert!(is_confidential(&c) && !blinding_cancels(&c));
    c
}

/// The shortfall the builder reports for a send of all of `coins` to `to`: the
/// fee of the transaction without a change.
fn no_change_fee(
    kit: &Kit,
    coins: &[OutPoint],
    to: &Address,
    asset: AssetId,
    fee: Option<(AssetId, u64)>,
) -> u64 {
    let value: u64 = kit
        .coins(asset)
        .iter()
        .filter(|u| coins.contains(&u.outpoint))
        .map(|u| u.unblinded.value)
        .sum();
    let b = kit
        .builder()
        .set_wallet_utxos(coins.to_vec())
        .add_explicit_recipient(to, value, asset)
        .unwrap();
    let b = match fee {
        Some((fa, r)) => b.fee_asset(fa, r),
        None => b,
    };
    match b.finish(&kit.wollet) {
        Err(lwk_wollet::Error::InsufficientFunds { missing_sats, .. }) => missing_sats,
        other => panic!("expected a shortfall, got {other:?}"),
    }
}

/// The blinded outputs of `tx` that are not the carrier: its blinded change.
fn blinded_change(tx: &Transaction) -> usize {
    tx.output
        .iter()
        .filter(|o| !o.value.is_explicit() && !o.script_pubkey.is_op_return())
        .count()
}

/// The node's mempool and a block of its own both take `tx`; the kits learn it.
fn judged(node: &Node, what: &str, tx: &Transaction, kits: &mut [&mut Kit]) {
    accepted(node, what, tx, kits)
}

#[test]
fn change_rule_edges() {
    let (node, mut a, mut b) = setup("edges", &[50 * COIN, 50 * COIN]);
    let policy = a.asset();
    let y = issue_clear(&node, &mut a, 50 * COIN, 3);
    let rate = 37_000_000u64;
    set_rates(&node, policy, &[(y, rate)]);
    let change_script = a.wollet.change(Some(0)).unwrap().address().script_pubkey();
    for (fee_asset, asset) in [(None, policy), (Some((y, rate)), y)] {
        let figure = match fee_asset {
            None => node_dust_figure(&change_script),
            Some((_, r)) => (node_dust_figure(&change_script) * COIN).div_ceil(r),
        };
        let with_fee = |bld: TxBuilder| match fee_asset {
            Some((fa, r)) => bld.fee_asset(fa, r),
            None => bld,
        };
        for (n, v) in [(0u32, figure - 1), (1, figure)] {
            // A fresh confidential coin of the paying asset, so the change is blinded.
            let idx = 20 + 4 * n + 8 * u32::from(fee_asset.is_some());
            let c = non_cancelling_of(&node, &mut a, &b, asset, 3_000_000, idx);
            let send = |amount: u64| {
                a.tx(with_fee(
                    a.builder()
                        .set_wallet_utxos(vec![c.outpoint])
                        .add_explicit_recipient(&b.clear(1), amount, asset)
                        .unwrap(),
                ))
            };
            let probe = send(1_000_000);
            assert_eq!(blinded_change(&probe), 1);
            let (f1, _) = fee_of(&probe);
            let f0 = no_change_fee(&a, &[c.outpoint], &b.clear(1), asset, fee_asset);
            let tx = send(c.unblinded.value - f1 - v);
            let (fee, _) = fee_of(&tx);
            println!(
                "blinded change of {v} (figure {figure}) in {}: F0 {f0}, F1 {f1}, fee {fee}, outputs {}",
                if fee_asset.is_some() { "y" } else { "policy" },
                describe_outputs(&tx)
            );
            if v < figure {
                assert_eq!(blinded_change(&tx), 0, "one atom under: no change");
                assert_eq!(carriers(&tx).len(), 1, "the carrier carries the blinding");
                assert_eq!(fee, f1 + v);
                // Above the no-change fee by less than a change costs plus the figure.
                assert!(fee - f0 < (f1 - f0) + figure, "{fee} - {f0}");
            } else {
                assert_eq!(blinded_change(&tx), 1, "at the figure: kept");
                assert_eq!(fee, f1);
            }
            judged(
                &node,
                &format!("blinded change edge {v}"),
                &tx,
                &mut [&mut a, &mut b],
            );
        }
    }
    // A change of an asset that does not pay the fee: kept at 1 atom, blinded.
    let yc = non_cancelling_of(&node, &mut a, &b, y, 2_000_000, 36);
    let fee_coin = a
        .coins(policy)
        .into_iter()
        .find(|u| !is_confidential(u))
        .unwrap();
    let tx = a.tx(a
        .builder()
        .set_wallet_utxos(vec![yc.outpoint, fee_coin.outpoint])
        .add_explicit_recipient(&b.clear(2), yc.unblinded.value - 1, y)
        .unwrap());
    let y_change: Vec<_> = tx
        .output
        .iter()
        .filter(|o| !o.value.is_explicit() && !o.script_pubkey.is_op_return())
        .collect();
    assert!(!y_change.is_empty(), "{}", describe_outputs(&tx));
    judged(
        &node,
        "a blinded change of 1 atom of y, the fee in the policy asset",
        &tx,
        &mut [&mut a, &mut b],
    );
    let kept = a.coins(y).into_iter().any(|u| u.unblinded.value == 1);
    assert!(kept, "the 1-atom change of y is the wallet's");
}

#[test]
fn max_spends_a_few_atom_confidential_coin_too() {
    let (node, mut a, mut b) = setup("maxsmall", &[COIN]);
    let policy = a.asset();
    let _small = non_cancelling_coin(&node, &mut a, &mut b, 5, 8);
    let balance = a.balance(policy);
    let (tx, tries, exact) = max_send(&a, &b.clear(1));
    println!(
        "Max over {} coins: {}",
        a.coins(policy).len(),
        describe_outputs(&tx)
    );
    assert_eq!(tries, 1);
    assert!(exact, "sent and fee are the balance");
    assert_eq!(tx.input.len(), a.coins(policy).len(), "every coin spent");
    assert_eq!(blinded_change(&tx), 0, "no change");
    // One atom more is possible only by leaving the few-atom coin behind: it is
    // worth less than it costs to spend.
    let sent = tx
        .output
        .iter()
        .filter_map(|o| o.value.explicit())
        .max()
        .unwrap();
    let small = a
        .coins(policy)
        .into_iter()
        .find(|u| u.unblinded.value == 5)
        .unwrap();
    let more = a.sign(
        a.builder()
            .add_explicit_recipient(&b.clear(1), sent + 1, policy)
            .unwrap()
            .finish(&a.wollet)
            .unwrap(),
    );
    assert!(more
        .input
        .iter()
        .all(|i| i.previous_output != small.outpoint));
    judged(
        &node,
        "Max with a few-atom confidential coin",
        &tx,
        &mut [&mut a, &mut b],
    );
    assert_eq!(a.balance(policy), 0);
    let _ = balance;
}

#[test]
fn max_over_confidential_coins_pays_the_no_change_fee() {
    let (node, mut a, mut b) = setup("maxconf2", &[COIN]);
    let policy = a.asset();
    for (n, rate) in [(0u32, 100.0f32), (1, 1000.0)] {
        let c = non_cancelling_coin(&node, &mut a, &mut b, 30_000_000, 10 + 4 * n);
        let (tx, tries, exact) = {
            let build = |amount: u64| {
                a.builder()
                    .fee_rate(Some(rate))
                    .set_wallet_utxos(vec![c.outpoint])
                    .add_explicit_recipient(&b.clear(1), amount, policy)
                    .unwrap()
                    .finish(&a.wollet)
            };
            let missing = match build(c.unblinded.value) {
                Err(lwk_wollet::Error::InsufficientFunds { missing_sats, .. }) => missing_sats,
                other => panic!("{other:?}"),
            };
            let tx = a.sign(build(c.unblinded.value - missing).unwrap());
            let exact = c.unblinded.value - missing + fee_of(&tx).0 == c.unblinded.value;
            (tx, 1, exact)
        };
        let (fee, _) = fee_of(&tx);
        let floor = (vsize(&node, &tx) as f64 * rate as f64 / 1000.0).ceil() as u64;
        println!(
            "Max over a confidential coin at {rate}: fee {fee}, floor at its size {floor}, {}",
            describe_outputs(&tx)
        );
        assert!(exact && tries == 1);
        assert_eq!(blinded_change(&tx), 0);
        assert_eq!(carriers(&tx).len(), 1);
        assert!(
            fee <= floor + floor / 10 + 2,
            "the no-change shape's fee: {fee} against {floor}"
        );
        judged(
            &node,
            &format!("Max over a confidential coin at {rate}"),
            &tx,
            &mut [&mut a, &mut b],
        );
    }
    // The same with the fee in another asset, over a confidential coin of it.
    let y = issue_clear(&node, &mut a, 10_000_000, 7);
    set_rates(&node, policy, &[(y, 37_000_000)]);
    let yc = non_cancelling_of(&node, &mut a, &b, y, 3_000_000, 36);
    let (tx, tries, exact) = max_of(&a, &b.clear(22), y, Some((y, 37_000_000)), FLOOR_FEE_RATE);
    assert!(exact && tries == 1, "{}", describe_outputs(&tx));
    assert_eq!(blinded_change(&tx), 0);
    judged(
        &node,
        "Max of a confidential y, the fee in y",
        &tx,
        &mut [&mut a, &mut b],
    );
    let _ = yc;
}

#[test]
fn policy_rate_prices_the_dust_figure() {
    let (node, mut a, b) = setup("policyrate", &[50 * COIN, 50 * COIN, 50 * COIN]);
    let policy = a.asset();
    let own = a
        .wollet
        .change(Some(5))
        .unwrap()
        .address()
        .to_unconfidential();
    let base = node_dust_figure(&own.script_pubkey());
    for r in [37_000_000u64, COIN, 250_000_000] {
        set_rates_all(&node, &[(policy, r)]);
        let figure = (base * COIN).div_ceil(r);
        let at = |bld: TxBuilder| bld.fee_asset(policy, r);
        // The node's figure for an output in the policy asset at this rate.
        for (v, refused) in [(figure - 1, true), (figure, false)] {
            let tx = a.tx(at(a
                .builder()
                .add_explicit_recipient(&own, v, policy)
                .unwrap()));
            let verdict = node.mempool_verdict(&tx);
            println!("policy at {r}: an output of {v}: {verdict:?}");
            assert_eq!(
                verdict.as_deref() == Some("\"dust\""),
                refused,
                "policy at {r}, {v}"
            );
        }
        // The builder at this rate: one atom under folded, at the figure kept.
        let coin = a
            .coins(policy)
            .into_iter()
            .max_by_key(|u| u.unblinded.value)
            .unwrap();
        let send = |amount: u64| {
            a.tx(at(a
                .builder()
                .set_wallet_utxos(vec![coin.outpoint])
                .add_explicit_recipient(&b.clear(1), amount, policy)
                .unwrap()))
        };
        let (f, _) = fee_of(&send(COIN / 4));
        for (v, kept) in [(figure - 1, false), (figure, true)] {
            let tx = send(coin.unblinded.value - f - v);
            assert_eq!(
                tx.output.len(),
                if kept { 3 } else { 2 },
                "policy at {r}, change {v}: {}",
                describe_outputs(&tx)
            );
            assert_eq!(node.mempool_verdict(&tx), None, "policy at {r}, change {v}");
        }
        // And one at the figure goes into a block.
        let tx = send(coin.unblinded.value - f - figure);
        judged(
            &node,
            &format!("change at the figure, policy at {r}"),
            &tx,
            &mut [&mut a],
        );
    }
}

#[test]
fn history_and_bump_read_the_carrier() {
    let (node, mut a, mut b) = setup("readers", &[COIN, COIN]);
    let policy = a.asset();
    // A drain with the carrier: an outgoing send, before and after mining, and
    // not a recipient.
    let c = non_cancelling_coin(&node, &mut a, &mut b, 25_000_000, 8);
    let pset = a
        .builder()
        .set_wallet_utxos(vec![c.outpoint])
        .drain_lbtc_wallet()
        .drain_lbtc_to(b.clear(1))
        .finish(&a.wollet)
        .unwrap();
    let details = a.wollet.get_details(&pset).unwrap();
    assert_eq!(
        details.balance.recipients.len(),
        1,
        "{:?}",
        details.balance.recipients
    );
    let tx = a.sign(pset);
    assert_eq!(carriers(&tx).len(), 1);
    let id = node.try_send(&tx).unwrap();
    a.wollet.apply_transaction(tx.clone()).unwrap();
    let typed = a.wollet.transaction(&id).unwrap().unwrap().type_;
    assert_eq!(typed, "outgoing", "before mining");
    assert!(node.produce().contains(&id));
    let typed = a.wollet.transaction(&id).unwrap().unwrap().type_;
    assert_eq!(typed, "outgoing", "after mining");

    // A real burn is a burn; a burn beside the carrier is a burn.
    let burn = a.tx(a.builder().add_burn(1000, policy).unwrap());
    mined(&node, "a burn", &burn, &mut [&mut a]);
    assert_eq!(
        a.wollet.transaction(&burn.txid()).unwrap().unwrap().type_,
        "burn"
    );
    let c = non_cancelling_coin(&node, &mut a, &mut b, 25_000_000, 12);
    let both = a.tx(a
        .builder()
        .set_wallet_utxos(vec![c.outpoint])
        .add_burn(1000, policy)
        .unwrap()
        .drain_lbtc_wallet()
        .drain_lbtc_to(b.clear(2)));
    assert_eq!(carriers(&both).len(), 1);
    judged(
        &node,
        "a burn beside the carrier",
        &both,
        &mut [&mut a, &mut b],
    );
    assert_eq!(
        a.wollet.transaction(&both.txid()).unwrap().unwrap().type_,
        "burn"
    );

    // A drain with the carrier, bumped: it replaces in the mempool and is mined.
    let c = non_cancelling_coin(&node, &mut a, &mut b, 25_000_000, 16);
    let tx = drain(&a, vec![c.outpoint], &b.clear(3));
    let id = node.try_send(&tx).unwrap();
    a.wollet.apply_transaction(tx.clone()).unwrap();
    let bumped = a.tx(a.wollet.bump_fee_of(id).unwrap().fee_rate(Some(300.0)));
    println!("bumped drain: {}", describe_outputs(&bumped));
    assert!(fee_of(&bumped).0 > fee_of(&tx).0);
    let new_id = node.try_send(&bumped).expect("the bump replaces the drain");
    assert!(node.produce().contains(&new_id));
    a.wollet.apply_transaction(bumped.clone()).unwrap();
    // replace_tx_of as before.
    let c = non_cancelling_coin(&node, &mut a, &mut b, 25_000_000, 20);
    let tx = drain(&a, vec![c.outpoint], &b.clear(4));
    let id = node.try_send(&tx).unwrap();
    a.wollet.apply_transaction(tx.clone()).unwrap();
    let replaced = a.tx(a
        .wollet
        .replace_tx_of(id)
        .unwrap()
        .fee_rate(Some(300.0))
        .drain_lbtc_wallet()
        .drain_lbtc_to(b.clear(5)));
    let new_id = node
        .try_send(&replaced)
        .expect("the replacement replaces the drain");
    assert!(node.produce().contains(&new_id));
}

#[test]
fn carrier_beside_data_and_burns() {
    let (node, mut a, mut b) = setup("carrier2", &[COIN]);
    let policy = a.asset();
    let data80 = [0x42u8; 80];
    for (i, (what, data, burn)) in [
        ("the carrier and an 80-byte data output", true, false),
        ("the carrier and a burn of 1000", false, true),
        ("the carrier, an 80-byte data output and a burn", true, true),
    ]
    .into_iter()
    .enumerate()
    {
        let c = non_cancelling_coin(&node, &mut a, &mut b, 25_000_000, 10 + 3 * i as u32);
        let mut bl = a
            .builder()
            .set_wallet_utxos(vec![c.outpoint])
            .drain_lbtc_wallet()
            .drain_lbtc_to(b.clear(30 + i as u32));
        if data {
            bl = bl.add_data_output(&data80, policy).unwrap();
        }
        if burn {
            bl = bl.add_burn(1000, policy).unwrap();
        }
        let tx = a.tx(bl);
        assert_eq!(carriers(&tx).len(), 1);
        judged(&node, what, &tx, &mut [&mut a, &mut b]);
    }
    drop(node);
    // A node that relays no data output at all still mines the carrier.
    let (node, mut a, mut b) = setup_args("datacarrier0", &[COIN], &["-datacarrier=0"]);
    let c = non_cancelling_coin(&node, &mut a, &mut b, 25_000_000, 8);
    let tx = drain(&a, vec![c.outpoint], &b.clear(9));
    let mempool = node.mempool_verdict(&tx);
    let block = node.mine_directly(&tx);
    println!("-datacarrier=0: mempool {mempool:?}; block {block:?}");
    assert_eq!(mempool.as_deref(), Some("\"scriptpubkey\""));
    assert_eq!(block, None);
}

#[test]
fn max_and_issuance_at_more_rates() {
    for r in [1_000_000u64, 33_333_333, 7_777_777_777] {
        let (node, mut a, mut b) = setup("maxrates", &[COIN, COIN]);
        let policy = a.asset();
        let y = issue_clear(&node, &mut a, 5_000_000, 4);
        let split = a.tx(a
            .builder()
            .add_explicit_recipient(&a.clear(5), 2_000_000, y)
            .unwrap());
        mined(&node, "a second coin of y", &split, &mut [&mut a]);
        set_rates(&node, policy, &[(y, r)]);
        let (tx, tries, exact) = max_of(&a, &b.clear(1), y, Some((y, r)), FLOOR_FEE_RATE);
        assert!(tries == 1 && exact, "rate {r}: {}", describe_outputs(&tx));
        judged(
            &node,
            &format!("Max of y at {r}"),
            &tx,
            &mut [&mut a, &mut b],
        );
    }
    // A reissuance and an issuance beside a send of a third asset, the fee in y:
    // no policy coin among the inputs.
    let (node, mut a, mut b) = setup("reissue", &[COIN, COIN]);
    let policy = a.asset();
    let y = issue_clear(&node, &mut a, 10 * COIN, 3);
    set_rates(&node, policy, &[(y, 37_000_000)]);
    let policy_inputs = |k: &Kit, tx: &Transaction| {
        tx.input
            .iter()
            .filter(|i| {
                k.coins(policy)
                    .iter()
                    .any(|u| u.outpoint == i.previous_output)
            })
            .count()
    };
    let iss = a.tx(a
        .builder()
        .issue_asset(1000, Some(a.clear(6)), 1, Some(a.clear(7)), None)
        .unwrap()
        .fee_asset(y, 37_000_000));
    assert_eq!(policy_inputs(&a, &iss), 0);
    let z = iss.input[0].issuance_ids().0;
    judged(
        &node,
        "an issuance with a token, the fee in y",
        &iss,
        &mut [&mut a],
    );
    let re = a.tx(a
        .builder()
        .reissue_asset(z, 500, Some(a.clear(8)), None)
        .unwrap()
        .fee_asset(y, 37_000_000));
    assert_eq!(policy_inputs(&a, &re), 0);
    judged(&node, "a reissuance, the fee in y", &re, &mut [&mut a]);
    let beside = a.tx(a
        .builder()
        .issue_asset(1000, Some(a.clear(9)), 0, None, None)
        .unwrap()
        .add_explicit_recipient(&b.clear(9), 10, z)
        .unwrap()
        .fee_asset(y, 37_000_000));
    assert_eq!(policy_inputs(&a, &beside), 0);
    judged(
        &node,
        "an issuance beside a send of z, the fee in y",
        &beside,
        &mut [&mut a, &mut b],
    );
}

// ---------------------------------------------------------------------------
// Only the Max spends every coin; the fee is on the full size.

/// The paying asset's change outputs of `tx` back to `kit`, with their values
/// when explicit.
fn changes_to(kit: &Kit, tx: &Transaction) -> usize {
    tx.output
        .iter()
        .filter(|o| {
            !o.script_pubkey.is_empty()
                && !o.script_pubkey.is_op_return()
                && (0..40).any(|i| {
                    kit.wollet
                        .change(Some(i))
                        .unwrap()
                        .address()
                        .script_pubkey()
                        == o.script_pubkey
                })
        })
        .count()
}

#[test]
fn only_the_max_spends_every_coin() {
    // (coins in the clear, a confidential coin, fee rate, changes the send leaves on its own coin)
    let cases: Vec<(&str, Vec<u64>, Option<u64>, f32, Vec<u64>)> = vec![
        (
            "1e8 and a confidential 5, at 100",
            vec![COIN],
            Some(5),
            100.0,
            vec![14, 30, 60, 100, 120],
        ),
        (
            "1e8 and an explicit 100, at 2,500",
            vec![COIN, 100],
            None,
            2500.0,
            vec![14, 40, 80],
        ),
        (
            "1e8 and a confidential 1,000, at 2,000",
            vec![COIN],
            Some(1000),
            2000.0,
            vec![14, 500, 1000],
        ),
    ];
    for (label, coins, small_conf, rate, changes) in cases {
        let (node, mut a, mut b) = setup("onlymax", &coins);
        let p = a.asset();
        if let Some(v) = small_conf {
            non_cancelling_coin(&node, &mut a, &mut b, v, 8);
        }
        let big = a
            .coins(p)
            .into_iter()
            .max_by_key(|u| u.unblinded.value)
            .unwrap();
        let to = b.clear(1);
        let given = |amount: u64| {
            a.tx(a
                .builder()
                .fee_rate(Some(rate))
                .set_wallet_utxos(vec![big.outpoint])
                .add_explicit_recipient(&to, amount, p)
                .unwrap())
        };
        let chosen = |amount: u64| {
            a.tx(a
                .builder()
                .fee_rate(Some(rate))
                .add_explicit_recipient(&to, amount, p)
                .unwrap())
        };
        let (f1, _) = fee_of(&given(COIN / 2));
        let mut last = None;
        for c in changes {
            let amount = big.unblinded.value - f1 - c;
            let tx = chosen(amount);
            println!(
                "{label}: a send leaving {c} on its coin: {} input(s), {}",
                tx.input.len(),
                describe_outputs(&tx)
            );
            assert_eq!(
                tx.input.len(),
                1,
                "{label}: the send keeps the coin it chose"
            );
            assert_eq!(changes_to(&a, &tx), 1, "{label}: the change of {c} is kept");
            assert_eq!(fee_of(&tx).0, f1);
            last = Some(tx);
        }
        judged(
            &node,
            &format!("{label}: a send with its change"),
            &last.unwrap(),
            &mut [&mut a, &mut b],
        );
    }

    // A send that keeps no change still takes no coin it does not need.
    let (node, mut a, mut b) = setup("onlymax2", &[COIN]);
    let p = a.asset();
    let small = non_cancelling_coin(&node, &mut a, &mut b, 1000, 8);
    let big = a
        .coins(p)
        .into_iter()
        .max_by_key(|u| u.unblinded.value)
        .unwrap();
    let to = b.clear(1);
    let rate = 2000.0f32;
    let f0 = {
        let r = a
            .builder()
            .fee_rate(Some(rate))
            .set_wallet_utxos(vec![big.outpoint])
            .add_explicit_recipient(&to, big.unblinded.value, p)
            .unwrap()
            .finish(&a.wollet);
        match r {
            Err(lwk_wollet::Error::InsufficientFunds { missing_sats, .. }) => missing_sats,
            other => panic!("{other:?}"),
        }
    };
    let tx = a.tx(a
        .builder()
        .fee_rate(Some(rate))
        .add_explicit_recipient(&to, big.unblinded.value - f0 - 10, p)
        .unwrap());
    println!(
        "a send leaving 10, no change: {} input(s), {}",
        tx.input.len(),
        describe_outputs(&tx)
    );
    assert!(
        tx.input.iter().all(|i| i.previous_output != small.outpoint),
        "the 1,000 coin stays"
    );
    assert_eq!(fee_of(&tx).0, f0 + 10);
    judged(
        &node,
        "a send leaving 10 beside a confidential 1,000",
        &tx,
        &mut [&mut a, &mut b],
    );

    // Beside a confidential coin of 5: the Max, Max - 1 and Max + 1.
    let (node, mut a, mut b) = setup("onlymax3", &[COIN]);
    let p = a.asset();
    let small = non_cancelling_coin(&node, &mut a, &mut b, 5, 8);
    let to = b.clear(1);
    let (max_tx, tries, exact) = max_send(&a, &to);
    let max = max_tx
        .output
        .iter()
        .filter_map(|o| o.value.explicit())
        .max()
        .unwrap();
    assert!(tries == 1 && exact && max_tx.input.len() == 2);
    for (what, amount) in [("Max - 1", max - 1), ("Max + 1", max + 1)] {
        let tx = a.tx(a.builder().add_explicit_recipient(&to, amount, p).unwrap());
        let spends_small = tx.input.iter().any(|i| i.previous_output == small.outpoint);
        println!(
            "{what} beside a confidential 5: {} input(s), spends the 5 {spends_small}, change {}, fee {}, {}; mempool {:?}",
            tx.input.len(),
            changes_to(&a, &tx),
            fee_of(&tx).0,
            describe_outputs(&tx),
            node.mempool_verdict(&tx)
        );
        assert!(!spends_small, "{what} keeps the coins it chose");
        assert_eq!(node.mempool_verdict(&tx), None);
    }
    judged(
        &node,
        "the Max beside a confidential 5",
        &max_tx,
        &mut [&mut a, &mut b],
    );
}

#[test]
fn the_fee_is_on_the_full_size() {
    let (node, mut a, mut b) = setup("fullsize", &[COIN, COIN]);
    let p = a.asset();
    // A drain with the carrier, and a send to a confidential address, sized with
    // the discount for confidential outputs: refused for their fee.
    let c = non_cancelling_coin(&node, &mut a, &mut b, 25_000_000, 8);
    let discounted = a.tx(a
        .builder()
        .enable_ct_discount()
        .set_wallet_utxos(vec![c.outpoint])
        .drain_lbtc_wallet()
        .drain_lbtc_to(b.clear(1)));
    let verdict = node.mempool_verdict(&discounted);
    println!(
        "a drain with the carrier, discounted: fee {}, vsize {}, {verdict:?}",
        fee_of(&discounted).0,
        vsize(&node, &discounted)
    );
    assert!(
        verdict
            .as_deref()
            .is_some_and(|v| v.contains("min relay fee not met")),
        "{verdict:?}"
    );
    assert_eq!(fee_of(&discounted).0, 24, "the discounted size's fee");
    let full = drain(&a, vec![c.outpoint], &b.clear(1));
    assert_eq!(fee_of(&full).0, 30, "the full size's fee at the floor rate");
    println!(
        "the same drain on the full size: fee {}, vsize {}",
        fee_of(&full).0,
        vsize(&node, &full)
    );
    judged(
        &node,
        "a drain with the carrier on the full size",
        &full,
        &mut [&mut a, &mut b],
    );

    // One confidential output, at the wallets' 2,000 atoms per 1,000 vbytes: the
    // fee on the full size, against what the discounted size priced it at (which
    // the node takes at this rate only because it is above the floor).
    let mut fees = vec![];
    for discount in [true, false] {
        let mut bl = a
            .builder()
            .fee_rate(Some(2000.0))
            .add_recipient(&b.confidential(5), 1_000_000, p)
            .unwrap();
        if discount {
            bl = bl.enable_ct_discount();
        }
        let tx = a.tx(bl);
        let verdict = node.mempool_verdict(&tx);
        println!(
            "one confidential output at 2,000/kvB, {}: fee {}, vsize {}, {verdict:?}",
            if discount { "discounted" } else { "full size" },
            fee_of(&tx).0,
            vsize(&node, &tx)
        );
        fees.push(fee_of(&tx).0);
        if !discount {
            assert_eq!(verdict, None);
            // The full size, priced at the rate.
            assert!(fee_of(&tx).0 >= vsize(&node, &tx) * 2);
            judged(
                &node,
                "one confidential output at 2,000/kvB",
                &tx,
                &mut [&mut a, &mut b],
            );
        }
    }
    assert_eq!(fees, vec![516, 2748], "discounted, then full size");
}

// ---------------------------------------------------------------------------
// A pruned update, a wide proof on chain, the test helper's rate, and a send of
// nothing of the paying asset.

/// An update carrying `tx`, unconfirmed, as a scan of a blockchain backend would.
fn update_with(kit: &Kit, tx: &Transaction) -> Update {
    Update {
        version: 4,
        wollet_status: kit.wollet.status(),
        new_txs: DownloadTxResult {
            txs: vec![(tx.txid(), tx.clone())],
            unblinds: vec![],
        },
        txid_height_new: vec![(tx.txid(), None)],
        txid_height_delete: vec![],
        timestamps: vec![],
        scripts_with_blinding_pubkey: vec![],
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
    }
}

#[test]
fn a_pruned_update_keeps_the_carrier() {
    let (node, mut a, mut b) = setup("prune", &[COIN, COIN, COIN]);
    for (k, how) in [
        "as downloaded",
        "after Update::prune",
        "after Update::prune_witnesses",
    ]
    .into_iter()
    .enumerate()
    {
        let c = non_cancelling_coin(&node, &mut a, &mut b, 25_000_000, 8 + 4 * k as u32);
        let tx = drain(&a, vec![c.outpoint], &b.clear(1 + k as u32));
        let id = node.try_send(&tx).unwrap();
        let mut u = update_with(&a, &tx);
        match k {
            1 => u.prune(&a.wollet),
            2 => u.prune_witnesses(),
            _ => {}
        }
        let kept = u.new_txs.txs[0]
            .1
            .output
            .iter()
            .any(lwk_common::is_blinding_carrier);
        a.wollet.apply_update(u).unwrap();
        let typed = a.wollet.transaction(&id).unwrap().unwrap().type_;
        println!("a drain with the carrier {how}: carrier recognised {kept}, type {typed}");
        assert!(kept, "{how}: the carrier keeps its range proof");
        assert_eq!(typed, "outgoing", "{how}");
        let bumped = a.tx(a.wollet.bump_fee_of(id).unwrap().fee_rate(Some(300.0)));
        let new_id = node.try_send(&bumped).expect("the bump replaces the drain");
        assert!(node.produce().contains(&new_id), "{how}: the bump is mined");
        a.wollet.apply_transaction(bumped).unwrap();
    }
}

#[test]
fn a_wide_proof_never_panics() {
    use elements::secp256k1_zkp::{Generator, PedersenCommitment, RangeProof, SecretKey, Tweak};
    let (node, mut a, b) = setup("wide", &[COIN]);
    let p = a.asset();
    let secp = Secp256k1::new();
    let mut pset = a
        .builder()
        .add_explicit_recipient(&b.clear(1), 1_000_000, p)
        .unwrap()
        .finish(&a.wollet)
        .unwrap();
    // Two bare OP_RETURN outputs committed to 0 with opposite blinding, so the
    // transaction still balances, each with a 64-bit range proof (a range up to
    // the largest value, not the exact proof of 0).
    let plain = Generator::new_unblinded(&secp, p.into_tag());
    let bare = Script::from(vec![0x6a]);
    let r = SecretKey::from_slice(&[5u8; 32]).unwrap();
    let sk = SecretKey::from_slice(&[3u8; 32]).unwrap();
    for k in [r, r.negate()] {
        let vbf = Tweak::from_slice(&k.secret_bytes()).unwrap();
        let comm = PedersenCommitment::new(&secp, 0, vbf, plain);
        let proof = RangeProof::new(
            &secp,
            0,
            comm,
            0,
            vbf,
            &[],
            bare.as_bytes(),
            sk,
            0,
            64,
            plain,
        )
        .unwrap();
        let out = elements::pset::Output {
            script_pubkey: bare.clone(),
            amount_comm: Some(comm),
            asset: Some(p),
            value_rangeproof: Some(Box::new(proof)),
            ..Default::default()
        };
        let at = pset.n_outputs() - 1;
        pset.insert_output(out, at);
    }
    // Neither reader panics, in this build with overflow checks, and neither
    // output is a carrier.
    assert!(!pset
        .outputs()
        .iter()
        .any(lwk_common::is_blinding_carrier_output));
    let details = a.wollet.get_details(&pset);
    println!(
        "get_details with two wide proofs: {:?}",
        details.as_ref().map(|d| d.balance.fees.clone())
    );
    let tx = a.sign(pset);
    assert!(!tx.output.iter().any(lwk_common::is_blinding_carrier));
    assert_eq!(node.mine_directly(&tx), None, "the chain holds it");
    a.wollet.apply_transaction(tx.clone()).unwrap();
    let typed = a.wollet.transaction(&tx.txid()).unwrap().unwrap().type_;
    println!("the wallet's history of it: {typed}");
    assert_eq!(typed, "burn");
}

#[test]
fn the_test_fee_rate_is_on_the_full_size() {
    let (node, a, b) = setup("testrate", &[COIN]);
    let p = a.asset();
    // Measured on the finalized PSET, whose size is the node's.
    let finalized = |discount: bool| {
        let bl = a
            .builder()
            .add_recipient(&b.confidential(1), 1_000_000, p)
            .unwrap();
        let bl = if discount {
            bl.enable_ct_discount()
        } else {
            bl
        };
        let mut pset = bl.finish(&a.wollet).unwrap();
        a.signer.sign(&mut pset).unwrap();
        let tx = a.wollet.finalize(&mut pset).unwrap();
        (pset, tx)
    };
    let (full_pset, full_tx) = finalized(false);
    let (disc_pset, _) = finalized(true);
    let full = lwk_test_util::compute_fee_rate(&full_pset);
    let discounted = lwk_test_util::compute_fee_rate_with_discount_ct(&disc_pset);
    let node_rate = 1000.0 * fee_of(&full_tx).0 as f32 / vsize(&node, &full_tx) as f32;
    println!("fee rate of a confidential send: full size {full} (the node's {node_rate}), discounted {discounted}");
    assert_eq!(full, node_rate, "the helper reads the node's figure");
    lwk_test_util::assert_fee_rate(full, Some(FLOOR_FEE_RATE));
    lwk_test_util::assert_fee_rate(discounted, Some(FLOOR_FEE_RATE));
}

#[test]
fn a_send_of_nothing_of_the_paying_asset_keeps_its_change() {
    let rate = 2000.0f32;
    let small = 140u64;
    let (node, mut a, _b) = setup("nothingsent", &[50 * COIN, 50 * COIN]);
    let p = a.asset();
    let y = issue_clear(&node, &mut a, 10 * COIN, 3);
    let to = a.clear(30);
    // A wallet holding an explicit coin of `explicit`, a confidential coin of
    // `small` whose blinding does not cancel, and a coin of y.
    let wallet = |node: &Node, a: &mut Kit, mnemonic: &str, explicit: u64| -> Kit {
        let mut k = Kit::new(node, mnemonic);
        let fund = a.tx(a
            .builder()
            .add_explicit_recipient(&k.clear(0), explicit, p)
            .unwrap()
            .add_explicit_recipient(&k.clear(1), COIN, y)
            .unwrap());
        mined(node, "funding", &fund, &mut [&mut *a, &mut k]);
        non_cancelling_coin(node, &mut k, a, small, 8);
        k
    };
    // The fee of sending all of y from all three coins, without a change, read
    // as the shortfall of a wallet of the same shape that holds too little.
    let d = wallet(&node, &mut a, MNEMONIC_D, 100);
    let coins: Vec<OutPoint> = d
        .wollet
        .utxos()
        .unwrap()
        .iter()
        .map(|u| u.outpoint)
        .collect();
    let missing = match d
        .builder()
        .fee_rate(Some(rate))
        .set_wallet_utxos(coins)
        .add_explicit_recipient(&to, COIN, y)
        .unwrap()
        .finish(&d.wollet)
    {
        Err(lwk_wollet::Error::InsufficientFunds { missing_sats, .. }) => missing_sats,
        other => panic!("{other:?}"),
    };
    let f0_all = missing + 100 + small;
    // A wallet whose policy coins add up to exactly that fee.
    let mut e = wallet(&node, &mut a, MNEMONIC_C, f0_all - small);
    let s = e
        .coins(p)
        .into_iter()
        .find(|u| u.unblinded.value == small)
        .unwrap();
    let tx = e.tx(e
        .builder()
        .fee_rate(Some(rate))
        .add_explicit_recipient(&to, COIN, y)
        .unwrap());
    let change: Vec<_> = tx
        .output
        .iter()
        .filter(|o| o.asset.explicit() == Some(p) && !o.script_pubkey.is_empty())
        .filter_map(|o| o.value.explicit())
        .collect();
    println!(
        "all of y, fee in the policy asset, policy coins {} + {small} = F0(all) {f0_all}: {} input(s), {}, policy change {change:?}",
        f0_all - small,
        tx.input.len(),
        describe_outputs(&tx)
    );
    assert!(
        tx.input.iter().all(|i| i.previous_output != s.outpoint),
        "the confidential coin stays"
    );
    assert_eq!(change.len(), 1, "the change is kept");
    judged(
        &node,
        "all of y, keeping the policy change",
        &tx,
        &mut [&mut e],
    );
}

// ---------------------------------------------------------------------------
// A Max typed by hand, and a zero recipient.

#[test]
fn a_send_equal_to_the_max_empties_the_asset() {
    let rate = 2000.0f32;
    let small = 140u64;
    let sent = 1000u64;
    let (node, mut a, _b) = setup("maxbyhand", &[50 * COIN, 50 * COIN]);
    let p = a.asset();
    let y = issue_clear(&node, &mut a, 10 * COIN, 3);
    let to = a.clear(30);
    let wallet = |node: &Node, a: &mut Kit, mnemonic: &str, explicit: u64| -> Kit {
        let mut k = Kit::new(node, mnemonic);
        let fund = a.tx(a
            .builder()
            .add_explicit_recipient(&k.clear(0), explicit, p)
            .unwrap()
            .add_explicit_recipient(&k.clear(1), COIN, y)
            .unwrap());
        mined(node, "funding", &fund, &mut [&mut *a, &mut k]);
        non_cancelling_coin(node, &mut k, a, small, 8);
        k
    };
    let send = |k: &Kit, amount: u64| {
        k.builder()
            .fee_rate(Some(rate))
            .add_explicit_recipient(&to, amount, p)
            .unwrap()
            .add_explicit_recipient(&to, COIN, y)
            .unwrap()
    };
    // The fee of this send from all three coins, read as the shortfall of a
    // wallet of the same shape that holds too little.
    let d = wallet(&node, &mut a, MNEMONIC_D, sent + 100);
    let coins: Vec<OutPoint> = d
        .wollet
        .utxos()
        .unwrap()
        .iter()
        .map(|u| u.outpoint)
        .collect();
    let missing = match send(&d, sent).set_wallet_utxos(coins).finish(&d.wollet) {
        Err(lwk_wollet::Error::InsufficientFunds { missing_sats, .. }) => missing_sats,
        other => panic!("{other:?}"),
    };
    let f0_all = missing + 100 + small;
    // A wallet whose policy balance is exactly that amount plus that fee.
    let mut e = wallet(&node, &mut a, MNEMONIC_C, sent + f0_all - small);
    let s = e
        .coins(p)
        .into_iter()
        .find(|u| u.unblinded.value == small)
        .unwrap();
    let policy_change = |tx: &Transaction, amount: u64| {
        tx.output
            .iter()
            .filter(|o| o.asset.explicit() == Some(p) && !o.script_pubkey.is_empty())
            .filter_map(|o| o.value.explicit())
            .filter(|v| *v != amount)
            .count()
    };
    // At exactly the balance less the all-coins fee: the Max. It spends the
    // small coin and pays the whole remainder as fee.
    let max = e.tx(send(&e, sent));
    println!(
        "{sent} of the policy asset and all of y, F0(all) {f0_all}: {}",
        describe_outputs(&max)
    );
    assert!(
        max.input.iter().any(|i| i.previous_output == s.outpoint),
        "the Max spends the small coin"
    );
    assert_eq!(policy_change(&max, sent), 0);
    assert_eq!(fee_of(&max).0, f0_all);
    // One atom less: the small coin and the change stay.
    let less = e.tx(send(&e, sent - 1));
    println!("one atom less: {}", describe_outputs(&less));
    assert!(
        less.input.iter().all(|i| i.previous_output != s.outpoint),
        "one atom less keeps the coin"
    );
    assert_eq!(policy_change(&less, sent - 1), 1, "and its change");
    assert!(fee_of(&less).0 < f0_all);
    judged(&node, "the Max typed by hand", &max, &mut [&mut e]);
}

#[test]
fn a_zero_explicit_recipient_is_refused() {
    let (_node, a, b) = setup("zero", &[COIN]);
    let p = a.asset();
    let r = a.builder().add_explicit_recipient(&b.clear(1), 0, p);
    assert!(matches!(r, Err(lwk_wollet::Error::InvalidAmount)), "{r:?}");
    // A zero-value data output, on an unspendable script, is still allowed.
    let tx = a.tx(a
        .builder()
        .add_explicit_recipient(&b.clear(1), 1000, p)
        .unwrap()
        .add_data_output(b"a note", p)
        .unwrap());
    assert!(tx
        .output
        .iter()
        .any(|o| o.script_pubkey.is_op_return() && o.value.explicit() == Some(0)));
}
