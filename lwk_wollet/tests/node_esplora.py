#!/usr/bin/env python3
"""A small esplora for the regtest tests, answering from a node's RPC.

It serves the endpoints the kit's `EsploraClient` reads during a scan and a
broadcast, from a `sequentiad` started with `-txindex=1`:

  GET  /blocks/tip/hash            GET  /blocks/tip/height
  GET  /block-height/:height       GET  /block/:hash/header
  GET  /tx/:txid/raw               GET  /tx/:txid/hex
  GET  /tx/:txid/status
  GET  /address/:address/txs       GET  /address/:address/txs/chain/:last_seen
  POST /tx

An address's history is built by reading every block from genesis (the chain
is a test chain of a few hundred blocks) and the mempool, at each request; a
block that left the best chain is noticed and the index is rebuilt.

A custom `elementsregtest` chain has no Bitcoin anchor in its headers, and the
kit reads Sequentia headers, which carry one: each header is served with an
anchor of height 0 and an all-zero hash after its `height` field. The kit uses
a header's height and time; the anchor it reads is not the chain's.

Usage: python3 -I node_esplora.py <rpc port> <listen port> <rpc user> <rpc password>
It prints "ready <port>" once it listens, and runs until killed.
"""

import base64
import json
import sys
import threading
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PAGE = 25  # confirmed transactions per page, as esplora pages them


class Rpc:
    def __init__(self, port, user, password):
        self.url = "http://127.0.0.1:%d/" % port
        self.auth = "Basic " + base64.b64encode(("%s:%s" % (user, password)).encode()).decode()

    def __call__(self, method, *params):
        body = json.dumps({"jsonrpc": "1.0", "id": 1, "method": method, "params": list(params)}).encode()
        req = urllib.request.Request(self.url, data=body, headers={
            "Authorization": self.auth, "Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=60) as r:
                answer = json.loads(r.read())
        except urllib.error.HTTPError as e:
            answer = json.loads(e.read())
        if answer.get("error"):
            raise RuntimeError(answer["error"].get("message", str(answer["error"])))
        return answer["result"]


class Index:
    """Every confirmed transaction touching a script, block by block."""

    def __init__(self, rpc):
        self.rpc = rpc
        self.lock = threading.Lock()
        self.reset()

    def reset(self):
        self.blocks = []        # [(hash, height, time)]
        self.spk_of = {}        # "txid:vout" -> scriptPubKey hex
        self.history = {}       # spk hex -> [(txid, height, hash, time)] in chain order

    def touch(self, tx, spk_of):
        """The scripts `tx` pays or spends from."""
        spks = set()
        for o in tx["vout"]:
            spk = o["scriptPubKey"]["hex"]
            spk_of["%s:%d" % (tx["txid"], o["n"])] = spk
            spks.add(spk)
        for i in tx["vin"]:
            if "coinbase" in i:
                continue
            spk = spk_of.get("%s:%d" % (i["txid"], i["vout"]))
            if spk is None:
                spk = self.spk_of.get("%s:%d" % (i["txid"], i["vout"]))
            if spk is not None:
                spks.add(spk)
        return spks

    def sync(self):
        tip = self.rpc("getblockcount")
        if self.blocks:
            h, height, _ = self.blocks[-1]
            if height > tip or self.rpc("getblockhash", height) != h:
                self.reset()
        start = self.blocks[-1][1] + 1 if self.blocks else 0
        for height in range(start, tip + 1):
            block = self.rpc("getblock", self.rpc("getblockhash", height), 2)
            for tx in block["tx"]:
                for spk in self.touch(tx, self.spk_of):
                    self.history.setdefault(spk, []).append(
                        (tx["txid"], height, block["hash"], block["time"]))
            self.blocks.append((block["hash"], height, block["time"]))

    def address_txs(self, spk):
        """Mempool transactions, then confirmed ones newest first."""
        with self.lock:
            self.sync()
            confirmed = [
                {"txid": t, "status": {"confirmed": True, "block_height": h, "block_hash": b, "block_time": tm}}
                for (t, h, b, tm) in reversed(self.history.get(spk, []))
            ]
            seen = set()
            confirmed = [c for c in confirmed if not (c["txid"] in seen or seen.add(c["txid"]))]
            unconfirmed = []
            spk_of = {}
            for txid in self.rpc("getrawmempool"):
                tx = self.rpc("getrawtransaction", txid, True)
                if spk in self.touch(tx, spk_of):
                    unconfirmed.append({"txid": txid, "status": {"confirmed": False}})
            # A mempool transaction can spend another one's output to the script.
            for txid in self.rpc("getrawmempool"):
                tx = self.rpc("getrawtransaction", txid, True)
                if spk in self.touch(tx, spk_of) and not any(u["txid"] == txid for u in unconfirmed):
                    unconfirmed.append({"txid": txid, "status": {"confirmed": False}})
            return unconfirmed, confirmed


def anchored(header_hex):
    """The header with an anchor (height 0, hash zero) after its height field."""
    at = 2 * (4 + 32 + 32 + 4 + 4)
    return header_hex[:at] + "00" * 36 + header_hex[at:]


def main():
    rpc_port, port, user, password = int(sys.argv[1]), int(sys.argv[2]), sys.argv[3], sys.argv[4]
    rpc = Rpc(rpc_port, user, password)
    index = Index(rpc)
    spk_cache = {}

    def spk_of_address(address):
        if address not in spk_cache:
            spk_cache[address] = rpc("validateaddress", address)["scriptPubKey"]
        return spk_cache[address]

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def reply(self, code, body, kind="text/plain"):
            if isinstance(body, str):
                body = body.encode()
            self.send_response(code)
            self.send_header("Content-Type", kind)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            p = self.path.split("?")[0].strip("/").split("/")
            try:
                if p == ["blocks", "tip", "hash"]:
                    return self.reply(200, rpc("getbestblockhash"))
                if p == ["blocks", "tip", "height"]:
                    return self.reply(200, str(rpc("getblockcount")))
                if len(p) == 2 and p[0] == "block-height":
                    return self.reply(200, rpc("getblockhash", int(p[1])))
                if len(p) == 3 and p[0] == "block" and p[2] == "header":
                    return self.reply(200, anchored(rpc("getblockheader", p[1], False)))
                if len(p) == 3 and p[0] == "tx" and p[2] == "status":
                    try:
                        tx = rpc("getrawtransaction", p[1], True)
                    except Exception:
                        return self.reply(404, "not found")
                    if tx.get("confirmations", 0) > 0:
                        height = rpc("getblockheader", tx["blockhash"])["height"]
                        status = {"confirmed": True, "block_height": height,
                                  "block_hash": tx["blockhash"]}
                    else:
                        status = {"confirmed": False}
                    return self.reply(200, json.dumps(status), "application/json")
                if len(p) == 3 and p[0] == "tx" and p[2] in ("raw", "hex"):
                    raw = rpc("getrawtransaction", p[1])
                    if p[2] == "hex":
                        return self.reply(200, raw)
                    return self.reply(200, bytes.fromhex(raw), "application/octet-stream")
                if len(p) in (3, 5) and p[0] == "address" and p[2] == "txs":
                    unconfirmed, confirmed = index.address_txs(spk_of_address(p[1]))
                    if len(p) == 3:
                        page = unconfirmed + confirmed[:PAGE]
                    else:
                        if p[3] != "chain":
                            return self.reply(404, "not found")
                        ids = [c["txid"] for c in confirmed]
                        after = ids.index(p[4]) + 1 if p[4] in ids else len(ids)
                        page = confirmed[after:after + PAGE]
                    return self.reply(200, json.dumps(page), "application/json")
            except Exception as e:  # the node's refusal, as esplora reports one
                return self.reply(400, str(e))
            return self.reply(404, "not found")

        def do_POST(self):
            if self.path.strip("/") != "tx":
                return self.reply(404, "not found")
            raw = self.rfile.read(int(self.headers.get("Content-Length", "0"))).decode().strip()
            try:
                return self.reply(200, rpc("sendrawtransaction", raw))
            except Exception as e:
                return self.reply(400, "sendrawtransaction RPC error: " + str(e))

    server = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    print("ready %d" % port, flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
