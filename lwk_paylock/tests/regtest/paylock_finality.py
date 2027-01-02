#!/usr/bin/env python3
"""The payment lock against the released node: explicit finality, no lost-block rule.

Five committee members make and finalize blocks by themselves, anchored to a real Bitcoin
Core on regtest. Every step of the swap runs through `paylock`; the test only moves the
wallets' coins and Bitcoin's blocks.

Cases (PAYLOCK_CASES, all by default). Each needs no other, so they can run at the same
time in separate processes with their own --tmpdir and --portseed:
  path     the terms take F one below the tip's anchor; the lock is not payable before its
           block has a certified child, then is; a payment with no nLockTime at F or above
           is refused; the service completes the claim and calls it final only when its
           block is. A lock funded from that claim is not payable while the claim is
           unburied, and is once it is buried;
  reorg    Bitcoin replaces the payment's block and the payment is double-spent: the mined
           claim leaves the chain, cannot be sent again, and the job ends cancelled;
  cancel   the payment does not confirm: Bitcoin takes its cancel from nobody before two
           blocks below the deadline, then the service's replaces it and is mined;
  refund   nobody pays: the seller's refund is refused before its 60 blocks and mined after.

Run from anywhere:
  PARENT_BITCOIND=<bitcoind> PAYLOCK_NODE_FUNCTIONAL=<node>/test/functional \\
    PAYLOCK_BIN=<target>/debug/paylock python3 paylock_finality.py \\
    --configfile <node>/test/config.ini --tmpdir <dir>
"""

import json
import os
import subprocess
import sys
import time
import urllib.error
import urllib.request
from decimal import Decimal

sys.path.insert(0, os.environ["PAYLOCK_NODE_FUNCTIONAL"])
PAYLOCK = os.environ["PAYLOCK_BIN"]

from feature_btc_payment_proof import BITCOIND  # noqa: E402
from feature_pos_finality_happy_path import HappyPath  # noqa: E402
from feature_pos_signing_record_anchor import ParentGate  # noqa: E402
from test_framework.authproxy import AuthServiceProxy, JSONRPCException  # noqa: E402
from test_framework.key import ECKey, compute_xonly_pubkey, generate_privkey  # noqa: E402
from test_framework.messages import COutPoint, CTransaction, CTxIn, CTxOut, CTxOutAsset  # noqa: E402
from test_framework.script import CScript, OP_TRUE  # noqa: E402
from test_framework.util import assert_equal, get_auth_cookie, p2p_port, rpc_port  # noqa: E402

CASES = os.environ.get("PAYLOCK_CASES", "path,reorg,cancel,refund").split(",")
COIN = 100_000_000
FEE = 100_000
ATOMS = 1_000_000_000
PRICE = 50_000_000
TRUE = CScript([OP_TRUE])


class PayLockFinality(HappyPath):
    # The network of the node's own happy-path test: its peers have distinct addresses, without which
    # a node has no trusted clock and never reports its chain operational.
    def set_test_params(self):
        self.configure()

    # --------------------------------------------------------------- the network
    def btc(self, wallet=None):
        url = "http://%s:%s@127.0.0.1:%d" % (self.btc_user, self.btc_pass, rpc_port(0))
        return AuthServiceProxy(url + ("/wallet/" + wallet if wallet else ""), timeout=120)

    def setup_network(self):
        self.add_nodes(self.num_nodes)
        btcdir = os.path.join(self.options.tmpdir, "btc")
        os.makedirs(btcdir)
        self.btc_proc = subprocess.Popen(
            [BITCOIND, "-datadir=" + btcdir, "-regtest", "-port=%d" % p2p_port(0), "-rpcport=%d" % rpc_port(0),
             "-listen=0", "-server", "-txindex=1", "-fallbackfee=0.0001", "-printtoconsole=0"],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        cookie = os.path.join(btcdir, "regtest", ".cookie")
        self.wait_until(lambda: os.path.exists(cookie), timeout=60)
        with open(cookie, encoding="utf8") as f:
            self.btc_user, self.btc_pass = f.read().strip().split(":", 1)

        def up():
            try:
                return self.btc().getblockcount() >= 0
            except Exception:
                return False
        self.wait_until(up, timeout=60)
        for w in ("miner", "buyer"):
            self.btc().createwallet(w)
        self.miner, self.buyer = self.btc("miner"), self.btc("buyer")
        self.address = self.miner.getnewaddress()
        self.advance(110)
        self.miner.sendtoaddress(self.buyer.getnewaddress(), 5)
        self.advance(1)
        self.common = [
            "-validatepegin=0", "-anyonecanspendaremine=1", "-signblockscript=51",
            "-con_pos=1", "-posvrf=1", "-posbls=1", "-pospubliccommittee=1",
            "-poscommitteesize=9", "-posslotinterval=1", "-posblockspacing=4", "-posblockspacingheight=1",
            "-con_max_block_sig_size=8000", "-con_blocksubsidy=0", "-initialfreecoins=1000000000000",
            "-con_connect_genesis_outputs=1", "-acceptnonstdtxn=1", "-par=1", "-txindex=1",
            "-con_any_asset_fees=1", "-con_bitcoin_anchor=1", "-validateanchor=1", "-anchorpollinterval=1",
            "-anchorminconf=1", "-mainchainrpchost=127.0.0.1", f"-mainchainrpcport={rpc_port(9)}",
            f"-mainchainrpcuser={self.btc_user}", f"-mainchainrpcpassword={self.btc_pass}",
            "-parentgenesisblockhash=" + self.btc().getblockhash(0),
            "-con_pos_finality_height=2", "-posfinalitywait=2", "-posrevotewait=2",
            "-posescapestallmtpgap=0", "-poswindowms=1300"]
        self.gate = ParentGate(rpc_port(9), rpc_port(0))
        self.start_node(1, extra_args=self.common + ["-bind=127.0.0.1"] +
                        [f"-staker={pub}:1" for _, pub in self.stakers])
        self.common += [f"-staker={pub}:1" + self.nodes[1].getblsregistration(key)["spec"]
                        for key, pub in self.stakers]
        self.stop_node(1)
        self.members = self.nodes[1:]
        for i in range(1, len(self.members) + 1):
            self.start_node(i, extra_args=self.args(i))
        self.mesh()

    def advance(self, blocks):
        return self.miner.generatetoaddress(blocks, self.address)

    def shutdown(self):
        if getattr(self, "svc", None) and self.svc.poll() is None:
            self.svc.terminate()
            self.svc.wait(timeout=30)
        try:
            return super().shutdown()
        finally:
            if getattr(self, "btc_proc", None) and self.btc_proc.poll() is None:
                self.btc_proc.terminate()
                self.btc_proc.wait(timeout=60)

    # ------------------------------------------------------------------ paylock
    def env(self):
        u, p = get_auth_cookie(self.nodes[1].datadir, self.chain)
        return dict(os.environ, PAYLOCK_SEQ_URL="http://127.0.0.1:%d" % rpc_port(1), PAYLOCK_SEQ_USER=u,
                    PAYLOCK_SEQ_PASS=p, PAYLOCK_BTC_URL="http://127.0.0.1:%d" % rpc_port(0),
                    PAYLOCK_BTC_USER=self.btc_user, PAYLOCK_BTC_PASS=self.btc_pass)

    def pl(self, *args, ok=True):
        r = subprocess.run([PAYLOCK] + [str(a) for a in args], capture_output=True, text=True, env=self.env(),
                           timeout=60)
        assert r.stdout.strip(), r.stderr
        v = json.loads(r.stdout.strip().splitlines()[-1])
        assert not ok or "error" not in v, (args[0], v)
        return v

    def start_service(self):
        self.svc_port = p2p_port(8)
        with open(os.path.join(self.options.tmpdir, "service.log"), "w") as log:
            self.svc = subprocess.Popen(
                [PAYLOCK, "serve", "--data", os.path.join(self.options.tmpdir, "service"), "--listen",
                 "127.0.0.1:%d" % self.svc_port, "--interval", "0.5", "--watch-every", "1"],
                env=self.env(), stdout=log, stderr=log)
        self.wait_until(lambda: self.http("GET", "/jobs") is not None, timeout=30)

    def http(self, method, path, body=None):
        req = urllib.request.Request("http://127.0.0.1:%d%s" % (self.svc_port, path), method=method,
                                     data=json.dumps(body).encode() if body is not None else None)
        try:
            with urllib.request.urlopen(req, timeout=10) as r:
                return json.loads(r.read())
        except urllib.error.HTTPError as e:
            return json.loads(e.read())
        except OSError:
            return None

    # --------------------------------------------------------------------- coins
    def genesis_coin(self):
        for tx in self.node.getblock(self.node.getblockhash(0), 2)["tx"]:
            for o in tx["vout"]:
                if o["scriptPubKey"]["hex"] == "51" and o.get("value", 0) > 0:
                    return dict(txid=tx["txid"], vout=o["n"], value=int(round(o["value"] * COIN)))
        raise AssertionError("no free coin")

    def spend(self, coin, outs):
        """Spends an OP_TRUE coin to (atoms, script) outputs and OP_TRUE change; the change follows them."""
        tx = CTransaction()
        tx.nVersion = 2
        tx.vin = [CTxIn(COutPoint(int(coin["txid"], 16), coin["vout"]), nSequence=0xFFFFFFFE)]
        asset = CTxOutAsset(b"\x01" + bytes.fromhex(self.asset)[::-1])
        change = coin["value"] - sum(v for v, _ in outs) - FEE
        tx.vout = [CTxOut(v, s, nAsset=asset) for v, s in outs + [(change, TRUE)]]
        tx.vout.append(CTxOut(FEE, nAsset=asset))
        txid = self.node.sendrawtransaction(tx.serialize().hex())
        return dict(txid=txid, vout=len(outs), value=change)

    def join(self, *coins):
        """One mined OP_TRUE coin from several."""
        tx = CTransaction()
        tx.nVersion = 2
        tx.vin = [CTxIn(COutPoint(int(c["txid"], 16), c["vout"]), nSequence=0xFFFFFFFE) for c in coins]
        asset = CTxOutAsset(b"\x01" + bytes.fromhex(self.asset)[::-1])
        total = sum(c["value"] for c in coins) - FEE
        tx.vout = [CTxOut(total, TRUE, nAsset=asset), CTxOut(FEE, nAsset=asset)]
        txid = self.node.sendrawtransaction(tx.serialize().hex())
        self.wait_until(lambda: self.height_of(txid), timeout=60)
        return dict(txid=txid, vout=0, value=total)

    def height_of(self, txid):
        bh = self.node.getrawtransaction(txid, True).get("blockhash")
        if not bh:
            return None
        h = self.node.getblockheader(bh)
        return h["height"] if h["confirmations"] > 0 else None

    # ---------------------------------------------------------------------- swap
    def keyfile(self, sk, name):
        p = os.path.join(self.options.tmpdir, name)
        with open(p, "w") as f:
            f.write(sk.hex())
        os.chmod(p, 0o600)
        return p

    def lock(self, name):
        bsk, ssk, rk = generate_privkey(), generate_privkey(), ECKey()
        rk.generate(compressed=True)
        t = self.pl("terms", "--asset", self.asset, "--atoms", ATOMS, "--price", PRICE,
                    "--buyer", compute_xonly_pubkey(bsk)[0].hex(), "--seller", compute_xonly_pubkey(ssk)[0].hex(),
                    "--receive-key", rk.get_pubkey().get_bytes().hex())
        assert t["payment_lock"], t
        self.coin = self.spend(self.coin, [(ATOMS, CScript(bytes.fromhex(t["lock_script_pubkey"])))])
        s = dict(terms=t["terms"], recv=t["receive_address"], lock=self.coin["txid"] + ":0", txid=self.coin["txid"],
                 bkey=self.keyfile(bsk, name + "-buyer"), skey=self.keyfile(ssk, name + "-seller"))
        self.wait_until(lambda: self.height_of(s["txid"]), timeout=60)
        return s

    def check(self, s):
        return self.pl("check-lock", "--terms", json.dumps(s["terms"]), "--lock", s["lock"])

    def wait_payable(self, s):
        end = time.time() + 60
        while not (v := self.check(s))["payable"]:
            assert time.time() < end, v["reasons"]
            time.sleep(0.5)

    def payment(self, s, locktime):
        raw = self.buyer.createrawtransaction([], [{s["recv"]: Decimal(PRICE) / COIN}], locktime)
        f = self.buyer.fundrawtransaction(raw, {"replaceable": True})
        return self.buyer.signrawtransactionwithwallet(f["hex"])["hex"]

    def check_payment(self, s, pay_hex):
        return self.pl("check-payment", "--terms", json.dumps(s["terms"]), "--payment-hex", pay_hex)

    def buy(self, s):
        """The buyer's side after its checks: claims, payment and cancel, all to the service, which pays."""
        c = self.pl("sign-claim", "--terms", json.dumps(s["terms"]), "--lock", s["lock"], "--key-file", s["bkey"],
                    "--to", TRUE.hex(), "--fee", FEE)
        s["claims"], s["claim_ids"] = c["claims"], c["txids"]
        s["pay_hex"] = self.payment(s, s["terms"]["floor"])
        assert_equal(self.check_payment(s, s["pay_hex"])["ok"], True)
        d = self.buyer.decoderawtransaction(s["pay_hex"])
        s["pay"] = d["txid"]
        values = [int(self.buyer.gettransaction(i["txid"], True, True)["decoded"]["vout"][i["vout"]]["value"] * COIN)
                  for i in d["vin"]]
        spk = self.buyer.getaddressinfo(self.buyer.getnewaddress())["scriptPubKey"]
        def back(deadline):
            c = self.pl("cancel", "--payment-hex", s["pay_hex"], "--values", ",".join(map(str, values)), "--to", spk,
                        "--fee", 50_000, "--deadline", deadline)
            return self.buyer.signrawtransactionwithwallet(c["hex"])["hex"]
        s["cancel_hex"] = back(s["terms"]["deadline"])
        s["double_hex"] = back(3)    # the buyer's own double-spend, good at any height
        r = self.http("POST", "/jobs", {"terms": s["terms"], "lock": s["lock"], "claims": s["claims"],
                                        "payment_hex": s["pay_hex"], "cancel": s["cancel_hex"]})
        assert "id" in r, r
        s["job"] = r["id"]
        self.wait_until(lambda: s["pay"] in self.btc().getrawmempool(), timeout=20)

    def wait_job(self, s, state, timeout=90):
        self.wait_until(lambda: self.http("GET", "/jobs/" + s["job"])["state"] == state, timeout=timeout)

    def mined_claim(self, s):
        for t in s["claim_ids"]:
            try:
                if self.height_of(t):
                    return t
            except JSONRPCException:
                pass
        return None

    # --------------------------------------------------------------------- cases
    def case_path(self):
        before = self.node.getblockheader(self.node.getbestblockhash())["anchorheight"]
        s = self.lock("path")
        assert_equal(s["terms"]["floor"], before - 1)
        # Blocks are four seconds apart, so the lock's child may already be there; when it is not,
        # the lock is not payable and the check says why.
        first = self.check(s)
        h = self.height_of(s["txid"])
        if not first["payable"]:
            assert any("not certified yet" in r for r in first["reasons"]), first
        self.wait_payable(s)
        child = self.node.getblockheader(self.node.getblockhash(h + 1))
        assert child["posstatus"] in ("certified", "final"), child
        self.log.info("payable once block %d is %s", h + 1, child["posstatus"])

        # What a wallet without nodes asks the service: the same answer, and the lock to check itself.
        v = self.http("POST", "/check-lock", {"terms": s["terms"], "lock": s["lock"]})
        assert v["payable"] and not v["reasons"], v
        assert_equal(self.node.decoderawtransaction(v["lock_tx"])["txid"], s["txid"])
        assert_equal(self.btc().getblockhash(v["lock_anchor"]), v["anchor_hash"])
        other = dict(s["terms"], atoms=s["terms"]["atoms"] + 1)
        assert not self.http("POST", "/check-lock", {"terms": other, "lock": s["lock"]})["payable"]
        assert "error" in self.http("POST", "/check-lock", {"terms": s["terms"], "lock": "x"})
        assert_equal(self.http("POST", "/check-funding", {"txids": [s["txid"]]}), {"ok": True, "refused": {}})
        assert "error" in self.http("POST", "/check-funding", {"txids": []})

        r = self.check_payment(s, self.payment(s, 0))
        assert not r["ok"] and "nLockTime" in r["reason"], r
        self.buy(s)
        self.advance(1)
        self.wait_job(s, "final")
        claim = self.mined_claim(s)
        header = self.node.getblockheader(self.node.getblockhash(self.height_of(claim)))
        assert header["posfinal"] and header["anchordepth"] >= 1, header
        self.log.info("the claim %s is final", claim)

        # The seller of the next lock funds it from this claim, which a reorganization can undo for good.
        value = int(round(self.node.getrawtransaction(claim, True)["vout"][0]["value"] * COIN))
        self.coin = self.join(self.coin, dict(txid=claim, vout=0, value=value))
        # The seller sees it before it locks, for the claim's coin and not for the genesis coin.
        r = self.pl("check-funding", "--txid", self.coin["txid"])
        assert not r["ok"] and "payment-proof claim " + claim in r["refused"][self.coin["txid"]], r
        s2 = self.lock("fragile")
        self.wait_until(lambda: not any("certified" in r for r in self.check(s2)["reasons"]), timeout=60)
        r = self.check(s2)
        assert not r["payable"] and len(r["reasons"]) == 1 and "payment-proof claim " + claim in r["reasons"][0], r

    def case_reorg(self):
        s = self.lock("reorg")
        # Buried, so that the reorganization below leaves the lock's own block in place.
        self.advance(3)
        assert_equal(self.pl("check-funding", "--txid", s["txid"]), dict(ok=True, refused={}))
        self.wait_payable(s)
        self.buy(s)
        block = self.advance(1)[0]
        self.wait_until(lambda: self.mined_claim(s), timeout=60)
        claim = self.mined_claim(s)
        raw = self.node.getrawtransaction(claim)
        # Bitcoin replaces the payment's block; the buyer's double-spend is mined in its place.
        self.btc().invalidateblock(block)
        self.wait_until(lambda: s["pay"] in self.btc().getrawmempool(), timeout=20)
        self.btc().sendrawtransaction(s["double_hex"])
        self.advance(3)
        self.wait_until(lambda: not self.mined_claim(s), timeout=90)
        self.wait_job(s, "cancelled")
        assert_equal(self.node.gettxout(s["txid"], 0) is not None, True)
        try:
            self.node.sendrawtransaction(raw)
            raise AssertionError("the claim of a payment that left Bitcoin was accepted")
        except JSONRPCException as e:
            self.log.info("the claim is refused: %s", e.error["message"])
            assert "btcpay-not-in-anchor-chain" in e.error["message"], e.error
        assert self.mined_claim(s) is None

    def case_cancel(self):
        s = self.lock("cancel")
        self.buy(s)
        b, d = self.btc(), s["terms"]["deadline"]
        # The service checked it at hand-over, though Bitcoin does not judge it yet.
        j = self.http("GET", "/jobs/" + s["job"])
        assert_equal((j["cancels"], j["pending_cancels"], j["cancel_sent"]), (1, 0, False))
        cancel = b.decoderawtransaction(s["cancel_hex"])
        assert_equal(cancel["locktime"], d - 2)

        def early():
            try:
                return b.sendrawtransaction(s["cancel_hex"], 0)
            except JSONRPCException as e:
                return e.error["message"]
        addr = self.buyer.getnewaddress()
        assert_equal(early(), "non-final")
        while b.getblockcount() < d - 3:
            b.generateblock(addr, [])
        time.sleep(2)
        assert_equal(early(), "non-final")
        assert s["pay"] in b.getrawmempool()
        self.log.info("at tip D - 3 the cancel is refused by Bitcoin, whoever sends it: non-final")
        b.generateblock(addr, [])
        self.wait_until(lambda: cancel["txid"] in b.getrawmempool(), timeout=30)
        assert s["pay"] not in b.getrawmempool()
        b.generateblock(addr, [cancel["txid"]])
        self.wait_job(s, "cancelled")
        self.log.info("the service's cancel replaced the payment at D - 2 and is mined at D - 1")

    def case_refund(self):
        s = self.lock("refund")
        args = ["sign-refund", "--terms", json.dumps(s["terms"]), "--lock", s["lock"], "--key-file", s["skey"],
                "--to", TRUE.hex(), "--fee", FEE, "--send"]
        self.advance(s["terms"]["deadline"] - self.btc().getblockcount())
        d = s["terms"]["deadline"]
        self.wait_until(lambda: self.node.getblockheader(self.node.getbestblockhash())["anchorheight"] >= d, timeout=60)
        first = self.node.getblockcount()
        while first and self.node.getblockheader(self.node.getblockhash(first - 1))["anchorheight"] >= d:
            first -= 1
        r = self.pl(*args)
        assert r["sent"] is None and "anchorlock-not-reached" in r["send_error"], r
        self.wait_until(lambda: self.node.getblockcount() >= first + 58, timeout=480)
        if self.node.getblockcount() == first + 58:
            r = self.pl(*args)
            assert self.node.getblockcount() > first + 58 or r["sent"] is None, r
        self.wait_until(lambda: self.node.getblockcount() >= first + 59, timeout=60)
        r = self.pl(*args)
        assert r["sent"], r
        self.wait_until(lambda: self.height_of(r["sent"]), timeout=60)
        assert self.height_of(r["sent"]) >= first + 60, (self.height_of(r["sent"]), first)
        self.log.info("anchored at D in block %d, refunded in block %d", first, self.height_of(r["sent"]))

    def run_test(self):
        self.node = self.nodes[1]
        self.asset = self.node.dumpassetlabels()["bitcoin"]
        self.produce()
        self.wait_final(2)
        self.coin = self.genesis_coin()
        self.start_service()
        for case in CASES:
            self.log.info("case %s", case)
            getattr(self, "case_" + case)()


if __name__ == "__main__":
    PayLockFinality().main()
