#!/usr/bin/env python3
"""The measurements of spec/04 §11 and spec/09 CF-070 that need no public chain: what the node's calls cost at the
pool sizes a wallet can meet, and what a wallet's call costs through the front there, with Core's beside it.

Nothing is judged against a time: a guest's clock proves no bound. What is checked is that every answer was right (the
pool has the size that was asked for, every barrier sees the payment). The numbers are lines

    NOTE scale {"what": ..., ...}

and are kept in `conformance/data/measurements/`; `04` §11 says what was set from them.

Part 1 starts the node alone and speaks to its unix socket, as `rbw-chain` does (spec/04 CS-082): the listing of the
pool, the spenders of up to 10,000 outpoints, transactions and filters in batches with 1 to 8 requests in flight, the
tip's hash while those run, the tip after `generatetoaddress`, and a wait for a height across a reorg to the same
height. Part 2 fills the pool of our front and of Core's `bitcoind`, neither connected to anything, and times a wallet's
calls, a payment that a client sends and one that comes from the network. Part 1 is left out where there is no
`rbitcoin-node` beside the program (a run with Core on both sides).

SCALE_POOLS names the sizes, `10000,50000,150000` when unset. Run by conformance/harness/run_oracle.py with Core's
framework on the path, never on a workstation.
"""
import http.client
import json
import os
import socket
import statistics
import subprocess
import threading
import time
from pathlib import Path

from test_framework.address import ADDRESS_BCRT1_P2WSH_OP_TRUE, address_to_scriptpubkey
from test_framework.authproxy import JSONRPCException
from test_framework.messages import (
    COIN,
    CBlock,
    COutPoint,
    CTransaction,
    CTxIn,
    CTxInWitness,
    CTxOut,
    from_hex,
    msg_tx,
)
from test_framework.p2p import P2PInterface
from test_framework.script import CScript, OP_TRUE
from test_framework.test_framework import BitcoinTestFramework

CORE = 320100
PAYS = address_to_scriptpubkey(ADDRESS_BCRT1_P2WSH_OP_TRUE)
OUTPUTS = 2000  # of one transaction that makes coins: about 86,000 vbytes, under the 100,000 that are relayed
LEAF_FEE = 1000
SPLIT_FEE = 200_000
BATCH = 250
SENDS = 20  # that are timed one by one: a single one can meet a pause that is not its own


class UnixConnection(http.client.HTTPConnection):
    """HTTP over the node's unix socket."""

    def __init__(self, path):
        super().__init__("localhost", timeout=600)
        self.path = str(path)

    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(600)
        self.sock.connect(self.path)


class Direct:
    """JSON-RPC to the node alone. Each thread has a connection of its own."""

    def __init__(self, path):
        self.path = path
        self.local = threading.local()

    def post(self, body):
        """The reply's bytes."""
        if not hasattr(self.local, "connection"):
            self.local.connection = UnixConnection(self.path)
        connection = self.local.connection
        connection.request("POST", "/", json.dumps(body), {"Content-Type": "application/json"})
        return connection.getresponse().read()

    def __call__(self, method, *params):
        reply = json.loads(self.post({"jsonrpc": "2.0", "id": 1, "method": method, "params": list(params)}))
        if reply.get("error"):
            raise RuntimeError(f"{method}: {reply['error']['code']}")
        return reply["result"]

    def batch(self, calls):
        replies = json.loads(self.post([{"jsonrpc": "2.0", "id": i, "method": method, "params": params}
                                        for i, (method, params) in enumerate(calls)]))
        return [reply.get("result") for reply in sorted(replies, key=lambda reply: reply["id"])]


class Through:
    """The same two calls through a node object of the framework."""

    def __init__(self, node):
        # Without the framework's guard on the calls that make blocks: these nodes have no peer to wait for.
        self.rpc = node.create_new_rpc_connection(client_timeout=600)

    def __call__(self, method, *params):
        return getattr(self.rpc, method)(*params)

    def batch(self, calls):
        replies = self.rpc.batch([{"jsonrpc": "2.0", "id": i, "method": method, "params": params}
                                  for i, (method, params) in enumerate(calls)])
        return [reply.get("result") for reply in sorted(replies, key=lambda reply: reply["id"])]


def milliseconds(function, times):
    """The median and the largest of some calls, in milliseconds."""
    taken = []
    for _ in range(times):
        begun = time.perf_counter()
        function()
        taken.append((time.perf_counter() - begun) * 1000)
    return {"median_ms": round(statistics.median(taken), 2), "max_ms": round(max(taken), 2), "calls": times}


def timed(function):
    """How long one call takes, in milliseconds."""
    begun = time.perf_counter()
    function()
    return round((time.perf_counter() - begun) * 1000, 1)


def spend(txid, n, values):
    """A transaction of one input that anyone can spend, without its fee worked out."""
    tx = CTransaction()
    tx.vin = [CTxIn(COutPoint(txid, n))]
    tx.vout = [CTxOut(value, PAYS) for value in values]
    tx.wit.vtxinwit = [CTxInWitness()]
    tx.wit.vtxinwit[0].scriptWitness.stack = [bytes(CScript([OP_TRUE]))]
    return tx


class Pool:
    """Transactions that anyone can spend, made without a wallet: some that split a block's reward into 2000 coins,
    confirmed, and for each coin one that spends it."""

    def __init__(self, rpc, most):
        # `others`: what a test put into the pool besides.
        self.rpc, self.sent, self.others = rpc, 0, 0
        splits = -(-most // OUTPUTS)
        self.rpc("generatetoaddress", splits + 101, ADDRESS_BCRT1_P2WSH_OP_TRUE)
        self.coins, waiting = [], []
        for height in range(1, splits + 1):
            block = from_hex(CBlock(), rpc("getblock", rpc("getblockhash", height), 0))
            reward = block.vtx[0]
            value = (reward.vout[0].nValue - SPLIT_FEE) // OUTPUTS
            split = spend(int(reward.txid_hex, 16), 0, [value] * OUTPUTS)
            txid = rpc("sendrawtransaction", split.serialize().hex())
            self.coins += [(txid, n, value) for n in range(OUTPUTS)]
            waiting.append(txid)
            if len(waiting) == 8:
                self.confirm(waiting)
                waiting = []
        self.confirm(waiting)

    def confirm(self, txids):
        if txids:
            self.rpc("generatetoaddress", 1, ADDRESS_BCRT1_P2WSH_OP_TRUE)
            assert not self.rpc("getrawmempool"), "a transaction that splits a reward was not mined"

    def one(self, script=PAYS):
        """A transaction besides those of `grow`, that pays to `script`, and what it pays."""
        self.others += 1
        txid, n, value = self.coins[-self.others]
        tx = spend(int(txid, 16), n, [])
        tx.vout = [CTxOut(value - LEAF_FEE, script)]
        return tx, value - LEAF_FEE

    def grow(self, size):
        """Sends transactions until the pool has `size` of them."""
        begun = time.perf_counter()
        first = self.sent
        while self.sent < size:
            some = self.coins[self.sent:min(self.sent + BATCH, size)]
            calls = [("sendrawtransaction", [spend(int(txid, 16), n, [value - LEAF_FEE]).serialize().hex()])
                     for txid, n, value in some]
            assert all(self.rpc.batch(calls)), "a transaction was not taken"
            self.sent += len(some)
        seconds = time.perf_counter() - begun
        assert self.rpc("getmempoolinfo")["size"] == size + self.others, "the pool has another size than what was sent"
        return round((size - first) / seconds) if size > first else None


class ScaleTest(BitcoinTestFramework):
    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 2
        # Core on regtest looks through its whole pool after each transaction, which is no part of what is measured.
        self.extra_args = [["-maxmempool=1000"], ["-maxmempool=1000", "-checkmempool=0"]]
        self.rpc_timeout = 600

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def setup_nodes(self):
        self.add_nodes(self.num_nodes, extra_args=self.extra_args, versions=[None, CORE])
        self.start_nodes()

    def setup_network(self):
        self.setup_nodes()

    def note(self, what, **numbers):
        self.log.info("NOTE scale " + json.dumps({"what": what, **numbers}))

    # -- part 1: the node alone -----------------------------------------------------------------------------------

    def start_alone(self, binary, folder, knob):
        env = {"PATH": os.environ["PATH"]}
        if knob:
            env["RBITCOIN_RPC_WAIT_TIP_IDLE"] = "1"
        log = open(folder.parent / f"{folder.name}.log", "ab")
        argv = [str(binary), "--datadir", str(folder), "--network", "regtest", "--rpc", "--no-listen", "--no-seeds",
                "--block-filter-index", "--mempool-size-mb", "1000"]
        process = subprocess.Popen(argv, env=env, stdout=log, stderr=subprocess.STDOUT)
        direct, deadline = Direct(folder / "rpc.sock"), time.time() + 120
        while True:
            try:
                direct("getblockcount")
                return process, direct
            except (OSError, ValueError, RuntimeError, http.client.HTTPException):
                direct = Direct(folder / "rpc.sock")
                if process.poll() is not None or time.time() > deadline:
                    raise AssertionError(f"the node alone does not answer (exit status {process.poll()})") from None
                time.sleep(0.2)

    def after_generate(self, rpc, knob):
        """How long after `generatetoaddress` answered the tip is still another one."""
        late, longest = 0, 0.0
        for _ in range(100):
            [block] = rpc("generatetoaddress", 1, ADDRESS_BCRT1_P2WSH_OP_TRUE)
            begun, asked = time.perf_counter(), 0
            while rpc("getbestblockhash") != block:
                asked += 1
                assert time.perf_counter() - begun < 30, "the new tip did not come"
            if asked:
                late += 1
                longest = max(longest, (time.perf_counter() - begun) * 1000)
        self.note("the tip after generatetoaddress", knob=knob, blocks=100, not_yet_there=late,
                  longest_ms=round(longest, 2))

    def same_height(self, rpc):
        """A wait for the next height, and one for a new tip, while a reorg goes to a block of the same height."""
        # Each block pays to another address: the same block again would be the one that was made invalid.
        for method, payout in (("waitforblockheight", "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080"),
                               ("waitfornewblock", "bcrt1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3qzf4jry")):
            height, old = rpc("getblockcount"), rpc("getbestblockhash")
            params = [height + 1, 4000] if method == "waitforblockheight" else [4000, old]
            answer = {}

            def wait():
                begun = time.perf_counter()
                answer["result"] = Direct(rpc.path)(method, *params)
                answer["ms"] = round((time.perf_counter() - begun) * 1000)

            below = rpc("getblockheader", old)["previousblockhash"]
            waiter = threading.Thread(target=wait)
            waiter.start()
            time.sleep(1)
            rpc("invalidateblock", old)
            [new] = rpc("generatetoaddress", 1, payout)
            assert new != old and rpc("getblockcount") == height, "the reorg is not to the same height"
            waiter.join()
            self.note("a reorg to the same height", method=method, answered_after_ms=answer["ms"], timeout_ms=4000,
                      reorg_at_ms=1000, says={new: "the new tip", below: "the block below both", old: "the old tip"}
                      .get(answer["result"]["hash"], "another block"))

    def one_more(self, rpc, pool, side, size):
        """One transaction sent, and the pool's list just after it and once more."""
        raw = pool.one()[0].serialize().hex()
        sent = timed(lambda: rpc("sendrawtransaction", raw))
        listed = [timed(lambda: rpc("getrawmempool", False, True)) for _ in range(2)]
        self.note("one transaction more", side=side, pool=size, send_ms=sent, list_after_ms=listed[0],
                  list_again_ms=listed[1])

    def many_more(self, rpc, beside, pool, side, size):
        """Transactions of nobody's wallet sent one by one, and on a connection of its own (`beside`) a call that no
        wallet is asked about: a pause of the node's shows in both, one of a wallet's in the first alone."""
        done, waits, failed = threading.Event(), [], []

        def watch():
            try:
                while not done.is_set():
                    begun = time.perf_counter()
                    beside("getmempoolinfo")
                    waits.append((time.perf_counter() - begun) * 1000)
                    time.sleep(0.005)
            except Exception as error:
                # In a thread of its own nobody would hear of it.
                failed.append(repr(error))

        raws = iter([pool.one()[0].serialize().hex() for _ in range(SENDS)])
        watcher = threading.Thread(target=watch)
        watcher.start()
        try:
            sends = milliseconds(lambda: rpc("sendrawtransaction", next(raws)), SENDS)
        finally:
            done.set()
            watcher.join()
        assert not failed and waits, f"{side}, the call beside: {failed[:1]}"
        self.note("transactions sent one by one", side=side, pool=size, **sends,
                  beside_median_ms=round(statistics.median(waits), 2), beside_max_ms=round(max(waits), 2))

    def in_flight(self, rpc, what, batches):
        """Batches with 1 to 8 requests in flight, and the tip's hash meanwhile, on a connection of its own."""
        for lanes in (1, 2, 4, 8):
            left, lock, waits, done, failed = list(batches), threading.Lock(), [], threading.Event(), []

            def work():
                direct = Direct(rpc.path)
                try:
                    while True:
                        with lock:
                            if not left:
                                return
                            calls = left.pop()
                        assert all(direct.batch(calls)), "an item failed"
                except Exception as error:
                    # In a thread of its own nobody would hear of it.
                    failed.append(repr(error))

            def tip():
                direct = Direct(rpc.path)
                while not done.is_set():
                    begun = time.perf_counter()
                    direct("getbestblockhash")
                    waits.append((time.perf_counter() - begun) * 1000)
                    time.sleep(0.005)

            watcher = threading.Thread(target=tip)
            workers = [threading.Thread(target=work) for _ in range(lanes)]
            begun = time.perf_counter()
            watcher.start()
            for worker in workers:
                worker.start()
            for worker in workers:
                worker.join()
            seconds = time.perf_counter() - begun
            done.set()
            watcher.join()
            assert not failed and waits, f"{what}, {lanes} in flight: {failed[:1]}"
            count = sum(len(calls) for calls in batches)
            self.note(what, batch=len(batches[0]), in_flight=lanes, items=count, per_second=round(count / seconds),
                      tip_median_ms=round(statistics.median(waits), 2), tip_max_ms=round(max(waits), 2))

    def alone(self, binary, sizes):
        folder = Path(self.options.tmpdir) / "alone"
        folder.mkdir()
        for knob in (False, True):
            process, rpc = self.start_alone(binary, folder, knob)
            self.after_generate(rpc, knob)
            process.terminate()
            process.wait(120)
        process, rpc = self.start_alone(binary, folder, False)
        try:
            self.same_height(rpc)
            begun = time.perf_counter()
            pool = Pool(rpc, max(sizes) + len(sizes) + 1)
            self.note("coins made", seconds=round(time.perf_counter() - begun, 1), coins=len(pool.coins))
            for size in [0, *sizes]:
                rate = pool.grow(size)
                body = {"jsonrpc": "2.0", "id": 1, "method": "getrawmempool", "params": [False, True]}
                reply = rpc.post(body)
                assert len(json.loads(reply)["result"]["txids"]) == size + pool.others
                self.note("getrawmempool false true", pool=size, reply_bytes=len(reply), sent_per_second=rate,
                          **milliseconds(lambda: rpc.post(body), 20))
                self.one_more(rpc, pool, "the node alone", size)
                self.note("its reply parsed by Python", pool=size, **milliseconds(lambda: json.loads(reply), 5))
                self.note("getbestblockhash", pool=size, **milliseconds(lambda: rpc("getbestblockhash"), 100))
                for count in (100, 1000, 10000):
                    points = [{"txid": txid, "vout": n} for txid, n, _ in pool.coins[:count]]
                    if len(points) < count:
                        continue
                    found = rpc("gettxspendingprevout", points)
                    assert sum("spendingtxid" in item for item in found) == min(size, count)
                    self.note("gettxspendingprevout", pool=size, outpoints=count,
                              **milliseconds(lambda: rpc("gettxspendingprevout", points), 10))
            txids = rpc("getrawmempool")[:10000]
            for batch in (25, 100, 400):
                self.in_flight(rpc, "getrawtransaction of the pool", [
                    [("getrawtransaction", [txid]) for txid in txids[i:i + batch]]
                    for i in range(0, len(txids), batch)])
            tip = rpc("getblockcount")
            deadline = time.time() + 120
            while not rpc("getindexinfo").get("basic block filter index", {}).get("synced"):
                assert time.time() < deadline, "the filter index is not there"
                time.sleep(0.2)
            hashes = rpc.batch([("getblockhash", [height]) for height in range(1, tip + 1)])
            hashes = (hashes * (2000 // len(hashes) + 1))[:2000]
            for batch in (10, 50, 200):
                self.in_flight(rpc, "getblockfilter", [
                    [("getblockfilter", [block]) for block in hashes[i:i + batch]]
                    for i in range(0, len(hashes), batch)])
        finally:
            process.terminate()
            process.wait(300)

    # -- part 2: a wallet over the pool ------------------------------------------------------------------------------

    def with_wallet(self, node, side, sizes):
        rpc, beside = Through(node), Through(node)
        node.createwallet(wallet_name="scale")
        wallet = node.get_wallet_rpc("scale")
        mine = wallet.getnewaddress()
        node.unloadwallet("scale")
        pool = Pool(rpc, max(sizes) + (2 * SENDS + 3) * (len(sizes) + 1))
        script, paid = address_to_scriptpubkey(mine), 0

        def pending():
            return wallet.getbalances()["mine"]["untrusted_pending"] * COIN

        for size in [0, *sizes]:
            pool.grow(size)
            self.one_more(rpc, pool, f"{side}, no wallet loaded", size)
            self.many_more(rpc, beside, pool, f"{side}, no wallet loaded", size)
            loaded = timed(lambda: node.loadwallet("scale"))
            self.note("a wallet's call", side=side, pool=size, load_ms=loaded, first_ms=timed(wallet.getbalance),
                      **milliseconds(wallet.getbalance, 20))
            self.note("getblockcount beside it", side=side, pool=size, **milliseconds(node.getblockcount, 50))
            self.note("syncwithvalidationinterfacequeue", side=side, pool=size,
                      **milliseconds(node.syncwithvalidationinterfacequeue, 5))
            self.many_more(rpc, beside, pool, side, size)

            # A payment to the wallet that a client sends: the next call has it.
            tx, value = pool.one(script)
            raw = tx.serialize().hex()
            sent = timed(lambda: node.sendrawtransaction(raw))
            paid += value
            begun = time.perf_counter()
            assert pending() == paid, f"{side}: the payment is not in the wallet's next answer"
            self.note("a payment that a client sends", side=side, pool=size, send_ms=sent,
                      next_call_ms=round((time.perf_counter() - begun) * 1000, 1))

            # And one that a peer of the node's sends: how long after it is in the pool a call has it.
            tx, value = pool.one(script)
            node.add_p2p_connection(P2PInterface()).send_and_ping(msg_tx(tx))
            self.wait_until(lambda: self.in_the_pool(node, tx.txid_hex), check_interval=0.01)
            paid += value
            begun = time.perf_counter()
            self.wait_until(lambda: pending() == paid, timeout=600, check_interval=0.05)
            self.note("a payment that a peer sends", side=side, pool=size,
                      seen_after_ms=round((time.perf_counter() - begun) * 1000))
            node.disconnect_p2ps()
            node.unloadwallet("scale")

    @staticmethod
    def in_the_pool(node, txid):
        try:
            node.getmempoolentry(txid)
        except JSONRPCException:
            return False
        return True

    def run_test(self):
        sizes = sorted(int(size) for size in os.environ.get("SCALE_POOLS", "10000,50000,150000").split(","))
        self.note("the machine", cpus=os.cpu_count(), pools=sizes)
        ours, core = self.nodes
        binary = Path(ours.binaries.node_argv()[0]).parent / "rbitcoin-node"
        failed = []
        if binary.is_file():
            try:
                self.alone(binary, sizes)
            except Exception as error:
                # The two parts have nothing to do with each other: one run gives what it can.
                self.log.exception("part 1")
                failed.append(f"part 1: {error!r}")
        else:
            self.log.info("NOTE scale: no rbitcoin-node beside the program, part 1 is left out")
        self.with_wallet(ours, "ours", sizes)
        self.stop_node(0)
        self.with_wallet(core, "core", sizes)
        assert not failed, failed
        self.log.info("CHECK CF-070 every answer was right: ok")


if __name__ == "__main__":
    ScaleTest(__file__).main()
