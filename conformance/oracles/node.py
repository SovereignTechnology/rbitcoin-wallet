#!/usr/bin/env python3
"""The probes of spec/07 about the node: what the pinned `rbitcoin-node` does, started by itself, where the launcher
relies on it and its source alone did not settle it.

A question is a function that starts the node on a data directory of its own and returns what it saw, as a small tree of
facts without times, paths or keys. Each is one line of the log, `NOTE node {...}`, and is held against WANTED, which is
what the pinned release was seen to do. So the script says when a new pin of the node does something else. There is
nothing of Core's in the answers; Core (node 1 of the test) is only a peer that has blocks.

Run by conformance/harness/run_oracle.py with Core's framework on the path, never on a workstation. Where there is no
`rbitcoin-node` beside the program (a run with Core on both sides) it asks nothing.
"""
import http.client
import ipaddress
import json
import os
import re
import secrets
import shutil
import signal
import socket
import subprocess
import time
from pathlib import Path

from test_framework.address import ADDRESS_BCRT1_P2WSH_OP_TRUE
from test_framework.messages import CBlock, from_hex, msg_getcfilters
from test_framework.p2p import P2PInterface
from test_framework.util import p2p_port

from scale import LEAF_FEE, Direct, Pool, UnixConnection, spend
from wallet_files import WalletFilesTest

PATIENCE = 120
# The table that the launcher and the interface share, and the names it has for some numbers.
OWN_SETTINGS = Path(__file__).resolve().parents[2] / "crates" / "rbw-node-keys" / "src" / "lib.rs"
SIZES = {"DAY": 86400, "U32": 2**32 - 1, "ANY": 2**63 - 1, "PERMITS": (2**64 - 1) >> 3}
# Core's names of what a peer may be permitted (core:src/net_permissions.cpp).
PERMISSIONS = ["bloomfilter", "bloom", "noban", "forcerelay", "relay", "mempool", "download", "addr", "all", "in",
               "out", "noban,relay", "nosuchname", ""]
BLOCKS = 5000


def ran(before, after):
    """A run in which the node served, with so many blocks at its start and at its end."""
    return {"serves": True, "blocks": [before, after], "an old block": True, "status": 0, "errors": []}


def ended(*errors):
    """A run that ended before the node served."""
    return {"serves": False, "status": 1, "errors": [f"ERROR {error}" for error in errors]}


# What the node did when it was asked; spec/07 builds on these. Another answer is a change of the node.
WANTED = {
    "node-version-line": {"status": 0, "stdout": "rbitcoin-node 0.10.3\n", "stderr": ""},
    # `-assumevalid` in crates/rbw-launcher-core/src/mappings.rs says the same of it.
    "node-default-milestone": {
        "status": 0, "Core's block": ["mainnet", "testnet"], "another block": [],
        "none": ["regtest", "signet", "testnet4", "testnet5"]},
    "node-health-port0": {
        "written": "127.0.0.1:<port>\n", "/healthz": [200, "ok\n"], "/progress": ["finished", "phase", "stage"],
        "phase": "following", "/nowhere": 404, "stopped": 0, "left": True, "another file in the next run": True},
    # Its [::] listener takes IPv4 as well, so the second line cannot be bound (LA-072).
    "node-dualstack-listen": {
        "serves": False, "::1": False, "127.0.0.1": False, "stopped": 1,
        "errors": ["Error: Unable to bind to 0.0.0.0:<port> on this computer. rbitcoin is probably already running."]},
    "node-socket-path-limit": {
        "107 bytes": {"serves": True, "stopped": 0, "errors": []},
        **{length: {"runs on": False, "a socket": False, "stopped": 1,
                    "errors": ["ERROR configuration error: rpc start: rpc unix bind <folder>/<long>/rpc.sock: path "
                               "must be shorter than SUN_LEN"]} for length in ("108 bytes", "200 bytes")}},
    "node-network-marker": {
        "stopped": 0, "serves": False, "status": 1,
        "errors": ["Error: Wrong datadir for network? stored network regtest fabfb5da does not match started network "
                   "signet 0a03cf40. Use a separate --datadir for each network."]},
    "node-persist-mempool-0": {"persist_mempool=1": 5, "persist_mempool=0": 0},
    # Turned on for a store that was made without it, never off again; the blocks of this short chain are all kept.
    "node-prune-toggle": {
        **{name: {"serves": True, "goes on from its chain": True, "an old block": True, "status": 0, "errors": []}
           for name in ("off", "on", "on again")},
        "off again": {"serves": False, "status": 1,
                      "errors": ["ERROR configuration error: datadir is pruned-seqsigwit; restart with "
                                 "--prune-seqsigwit enabled"]}},
    # It moves no file, and does not notice when the second directory is that of a node with a longer chain: it cuts the
    # files down to its own, and the other node never starts again.
    "node-second-directory": {
        "new": ran(0, 20) | {
            "there": ["blockfilter.body", "blockfilter.idx", "input.body", "input.loc", "input.off", "seqsigwit.body",
                      "seqsigwit.loc", "seqsigwit.loc.ovf", "seqsigwit.off", "txstat.blk", "txstat.body",
                      "txstat.ovf"],
            "in both": [], "its mark": ["seqsigwit.reloc"]},
        **{name: ended("seqsigwit is on a cold datadir (seqsigwit.reloc present); pass --datadir-cold")
           for name in ("left out", "left out, the files back")},
        "left out, the files back, the mark gone": ran(20, 25),
        "given late": ended("seqsigwit is still in <folder>/one/store; move seqsigwit.body and seqsigwit.loc to "
                            "<folder>/one-more/store (copy+remove if cross-device)"),
        "given late, the files moved": ran(25, 30),
        "a new node with it": ended("corrupt record: store meta missing"),
        "its own node after that": ran(30, 30),
        "a node with 10 blocks with it": ran(10, 10),
        "its own node after that too": ended(
            "store: Class A ends at create 11 and committed rows name 31 (an older binary, or the device lost synced "
            "writes)",
            "corrupt record: Class A ends below a committed create (an older binary, or the device lost synced "
            "writes); wipe the datadir and reindex"),
        "without txstat": ran(10, 10),
        "without input": ended("corrupt record: seqsigwit prevout is on inputs")},
    # In kvB: transactions of 96 virtual bytes, one after the other. By default the count of 64 ends the chain first.
    "node-cluster-size-units": {
        "None": {"limitclustersize": 101000, "taken": 64, "their virtual size": 6144,
                 "refused": "sendrawtransaction: -26"},
        "1": {"limitclustersize": 1000, "taken": 10, "their virtual size": 960, "refused": "sendrawtransaction: -26"},
        "2": {"limitclustersize": 2000, "taken": 20, "their virtual size": 1920, "refused": "sendrawtransaction: -26"}},
    "node-permission-names": {
        **{name: "taken" for name in PERMISSIONS if name not in ("in", "out", "nosuchname")},
        "in": {"errors": ["error: Error: Only direction was set, no permissions: 'in@127.0.0.1:<port>'"]},
        "out": {"errors": ["error: Error: --net-permission-bind may only be used for incoming connections (\"out\" was "
                           "passed)"]},
        "nosuchname": {"errors": ["error: Error: Invalid P2P permission: 'nosuchname'"]}},
    # Without peers and with a chain that ends years ago it never says that it is ready.
    "node-rpc-late-bind": {
        "order": ["health.addr", "the socket", "an answer", "not all in 30 s"],
        "/readyz": [503, "not ready: initial block download\n"], "stopped": 0},
    "node-sigterm-exit-code": {
        "SIGTERM": 0, "SIGINT": 0, "SIGHUP": 0, "SIGUSR1": 0, "SIGUSR2": 0,
        "once its health listener is there, 0 or by the signal": True},
    "node-noseeds-peersfile": {"alone": [], "with a peer": ["203.0.113.1:38333"]},
    # What the edge asks of it at every start with -addnode or -mocktime (LA-057).
    "node-named-peer": {
        "nothing": "addnode: -8", "blanks": "addnode: -8", "a name that nobody has": None, "a peer": None,
        "the same again": None, "its peers": [["manual", False]], "its blocks": True, "taken away": None,
        "its peers then": [], "stopped": 0, "it knows after a new start": [], "named again, the new blocks": True},
    "node-mock-time": {
        "the key": {"a block": True, "a transaction": False}, "the call": {"a block": True, "a transaction": True}},
    "node-stop-during-catchup": {
        "it was catching up": True, "status": 0, "within a minute": True, "errors": [], "stopped before the tip": True,
        "reaches the tip": True},
    "node-txospender-confirmed": {
        "in the pool": ["spendingtxid", "txid", "vout"], "confirmed": ["txid", "vout"],
        "confirmed, mempool_only false": ["txid", "vout"]},
    # What `-rbwnode-<key>` may be is what the node takes, to the number (LA-058, GU-403).
    "node-conf-keys": {
        "settings": 35,
        **{size: {"serves": True, "Electrum": True, "Esplora": True, "a log of JSON": True,
                  "the file where the socket is": "deleted", "stopped": 0, "errors": []} for size in ("least", "most")},
        "taken beyond its limit": [], "a word it does not know": {"serves": False, "status": 2},
        "a key it does not know": {"serves": False, "status": 2}},
    # LA-058: the index of addresses after a stop in the middle of a write, and that of silent payments with -prune.
    "node-torn-index": {
        "marked": {"serves": False, "status": 1, "told of the way out": True},
        "without the index": {"serves": True, "status": 0},
        "told to": {"serves": True, "the mark goes": True, "status": 0},
        "after that": {"serves": True, "status": 0}},
    "node-pruned-index": {
        "neither": {"serves": True, "status": 0}, "both at once": {"serves": False, "status": 1},
        "pruned": {"serves": True, "status": 0}, "the index after that": {"serves": False, "status": 1},
        "both from the first": {"serves": True, "status": 0}, "both again": {"serves": True, "status": 0}},
    "node-peerblockfilters": {
        "without the index": {"NODE_COMPACT_FILTERS": False, "filters": 0, "still connected": True},
        "with it": {"NODE_COMPACT_FILTERS": True, "filters": 3, "still connected": True}},
}


def free_port(family=socket.AF_INET, host="127.0.0.1"):
    with socket.socket(family) as free:
        free.bind((host, 0))
        return free.getsockname()[1]


class Alone:
    """The node by itself, with this configuration."""

    def __init__(self, binary, folder, lines, network="regtest", environment=None):
        folder.mkdir(parents=True, exist_ok=True)
        self.folder, self.log = folder, folder.parent / f"{folder.name}.log"
        self.conf = folder.parent / f"{folder.name}.conf"
        self.conf.write_text("\n".join([f"datadir={folder}", f"network={network}", "health_listen=127.0.0.1:0",
                                        "no_seeds=1", *lines]) + "\n")
        self.published = folder / "run" / "health.addr"
        self.before = self.mark()
        self.from_here = self.log.stat().st_size if self.log.exists() else 0
        with open(self.log, "ab") as log:
            self.process = subprocess.Popen([str(binary), "--conf", str(self.conf)],
                                            env={"PATH": "/usr/bin:/bin", **(environment or {})},
                                            stdin=subprocess.DEVNULL, stdout=log, stderr=log)
        self.rpc = Direct(folder / "rpc.sock")

    def mark(self):
        try:
            stat = self.published.stat()
        except OSError:
            return None
        return stat.st_ino, stat.st_mtime_ns

    def until(self, what, seconds=PATIENCE, pause=0.02):
        """Waits for a value that is true; None when the node ends before."""
        deadline = time.time() + seconds
        while time.time() < deadline:
            value = what()
            if value:
                return value
            if self.process.poll() is not None:
                return None
            time.sleep(pause)
        raise AssertionError("waited in vain")

    def height(self):
        try:
            return self.rpc("getblockcount")
        except (OSError, ValueError, RuntimeError, http.client.HTTPException):
            self.rpc = Direct(self.folder / "rpc.sock")
            return None

    def serves(self):
        """Whether it answers, or has ended instead."""
        return self.until(lambda: self.height() is not None) is not None

    def address(self):
        """Its health listener, once it has written it in this run."""
        return self.until(lambda: self.mark() not in (None, self.before) and self.published.read_text().strip())

    def health(self, path):
        """The status and the body; 0 when the node has ended."""
        address = self.address()
        if address is None:
            return 0, ""
        host, port = address.rsplit(":", 1)
        connection = http.client.HTTPConnection(host, int(port), timeout=PATIENCE)
        try:
            connection.request("GET", path)
            reply = connection.getresponse()
            return reply.status, reply.read().decode()
        except (OSError, http.client.HTTPException):
            return 0, ""

    def dials(self):
        """The addresses outside this machine that its sockets are connected to, or being connected to."""
        inodes, found = set(), set()
        for descriptor in Path(f"/proc/{self.process.pid}/fd").iterdir():
            try:
                inodes.add(os.readlink(descriptor).removeprefix("socket:[").removesuffix("]"))
            except OSError:
                pass
        for table in ("tcp", "tcp6", "udp", "udp6"):
            for line in Path(f"/proc/net/{table}").read_text().splitlines()[1:]:
                fields = line.split()
                address, port = fields[2].split(":")
                # Four bytes at a time, each group in the machine's order.
                groups = [bytes.fromhex(address[at:at + 8])[::-1] for at in range(0, len(address), 8)]
                host = ipaddress.ip_address(b"".join(groups))
                host = getattr(host, "ipv4_mapped", None) or host
                if fields[9] in inodes and int(port, 16) and not host.is_loopback:
                    found.add(f"{host}:{int(port, 16)}")
        return found

    def errors(self):
        """What it wrote of errors in this run, without what is another every time."""
        text = self.log.read_bytes()[self.from_here:].decode(errors="replace")
        text = text.replace(str(self.folder.parent), "<folder>")
        text = re.sub(r"((?:\d+\.){3}\d+|\[[0-9a-f:]*\]):\d+", r"\1:<port>", text)
        return re.findall(r"^(?:\S+Z )?(ERROR\b.*|[Ee]rror: .*)$", text, re.M)

    def stop(self, number=signal.SIGTERM):
        """Its exit status after a signal."""
        if self.process.poll() is None:
            self.process.send_signal(number)
        return self.process.wait(PATIENCE)


class NodeTest(WalletFilesTest):
    def set_test_params(self):
        super().set_test_params()
        self.started = []

    def alone(self, name, *lines, network="regtest", environment=None):
        folder = Path(self.options.tmpdir) / "alone" / name
        self.started.append(Alone(self.binary, folder, lines, network, environment))
        return self.started[-1]

    def clear(self):
        """Ends what a question left running and takes its folders away: a store has some hundred megabytes, and the
        tests' file system is a few gigabytes of memory."""
        for node in self.started:
            if node.process.poll() is None:
                node.process.kill()
                node.process.wait()
        self.started = []
        shutil.rmtree(Path(self.options.tmpdir) / "alone", ignore_errors=True)

    def question(self, name, function):
        self.log.info(f"node {name}")
        try:
            seen = json.loads(json.dumps(function()))
        except Exception as error:
            self.log.exception(f"node {name}")
            self.check(f"node {name}", [f"it did not run: {error!r}"[:300]])
            return
        finally:
            self.clear()
        self.log.info("NOTE node " + json.dumps({"name": name, "seen": seen}, sort_keys=True))
        wanted = WANTED.get(name)
        problems = [] if seen == wanted else [f"seen {json.dumps(seen)[:1500]}, wanted {json.dumps(wanted)[:1500]}"]
        self.check(f"node {name}", problems)

    # -- the questions ---------------------------------------------------------------------------------------------

    def version_line(self):
        done = subprocess.run([str(self.binary), "--version"], capture_output=True, text=True, timeout=PATIENCE)
        return {"status": done.returncode, "stdout": done.stdout, "stderr": done.stderr}

    def default_milestone(self):
        """On which chains it checks no scripts up to a block of its own choice, and whether that is the one Core has as
        default of -assumevalid: by its help and by Core's, which our `bitcoind` gives word for word."""
        def text(*argv):
            done = subprocess.run([*map(str, argv)], capture_output=True, text=True, timeout=PATIENCE)
            return done.returncode, " ".join(done.stdout.split())

        status, node = text(self.binary, "--help")
        folder = Path(self.options.tmpdir) / "alone"
        folder.mkdir()
        _, core = text(self.nodes[0].binaries.node_argv()[0], f"-datadir={folder}", "-regtest", "-help-debug")
        core = core.split(" -assumevalid=")[1].split(" -blockfilterindex=")[0]
        core = dict(re.findall(r"(\w+): ([0-9a-f]{64})", core))
        core = {"mainnet": core["default"], "testnet": core["testnet3"]}
        node = node.split("Milestone: ")[1].split("Explicit HEIGHT")[0]
        its = dict(re.findall(r"(\w+) \d+ anchored to block ([0-9a-f]{64})", node))
        return {"status": status, "Core's block": sorted(net for net in its if its[net] == core.get(net)),
                "another block": sorted(net for net in its if its[net] != core.get(net)),
                "none": sorted(re.findall(r"\b(\w+) 0\b", node))}

    def health_port(self):
        """`health_listen` with port 0: what it writes, and what the listener answers."""
        node = self.alone("health", "rpc=1", "listen=0")
        assert node.serves()
        progress, mark = json.loads(node.health("/progress")[1]), node.mark()
        out = {"written": re.sub(r":\d+", ":<port>", node.published.read_text()),
               "/healthz": node.health("/healthz"), "/progress": sorted(progress), "phase": progress.get("phase"),
               "/nowhere": node.health("/nowhere")[0], "stopped": node.stop(), "left": node.published.exists()}
        again = self.alone("health", "rpc=1", "listen=0")
        out["another file in the next run"] = again.address() is not None and again.mark() != mark
        again.stop()
        return out

    def dual_stack(self):
        """One port on every IPv6 and on every IPv4 address."""
        port = free_port()
        node = self.alone("dual", "rpc=1", f"listen=[::]:{port}", f"listen=0.0.0.0:{port}")
        out = {"serves": node.serves()}
        for family, host in ((socket.AF_INET6, "::1"), (socket.AF_INET, "127.0.0.1")):
            with socket.socket(family) as wire:
                wire.settimeout(5)
                out[host] = wire.connect_ex((host, port)) == 0
        return out | {"stopped": node.stop(), "errors": node.errors()}

    def socket_path_limit(self):
        """A data directory whose socket has a path longer than a unix socket can have, and one of 107 bytes."""
        out = {}
        room = Path(self.options.tmpdir) / "alone"
        for name, length in (("107 bytes", 107), ("108 bytes", 108), ("200 bytes", 200)):
            fill = length - len(str(room / "x" / "rpc.sock")) + 1
            node = self.alone("s" * fill, "rpc=1", "listen=0")
            path = node.folder / "rpc.sock"
            assert len(str(path)) == length, len(str(path))
            if length == 107:
                out[name] = {"serves": node.serves()}
            else:
                # Its socket cannot be spoken to: whether it is there, and what its health says, is what can be seen.
                up = node.until(lambda: "following" in node.health("/progress")[1] or path.exists())
                out[name] = {"runs on": up is not None, "a socket": path.exists()}
            errors = [line.replace("s" * fill, "<long>") for line in node.errors()]
            out[name] |= {"stopped": node.stop(), "errors": errors}
        return out

    def other_network(self):
        """A data directory that was another network's."""
        node = self.alone("network", "rpc=1", "listen=0")
        assert node.serves()
        out = {"stopped": node.stop()}
        node = self.alone("network", "rpc=1", "listen=0", network="signet")
        return out | {"serves": node.serves(), "status": node.stop(), "errors": node.errors()}

    def mempool_kept(self):
        """What is in the pool after a restart, with `persist_mempool` and without."""
        out = {}
        for kept in ("1", "0"):
            node = self.alone(f"mempool{kept}", "rpc=1", "listen=0", f"persist_mempool={kept}")
            assert node.serves()
            Pool(node.rpc, 5).grow(5)
            node.stop()
            node = self.alone(f"mempool{kept}", "rpc=1", "listen=0", f"persist_mempool={kept}")
            assert node.serves()
            # What was kept is read after the start.
            time.sleep(3)
            out[f"persist_mempool={kept}"] = node.rpc("getmempoolinfo")["size"]
            node.stop()
        return out

    def prune_toggle(self):
        """`prune_seqsigwit` turned on for a store that was made without, and off again."""
        out, before = {}, None
        for name, prune in (("off", "0"), ("on", "1"), ("off again", "0"), ("on again", "1")):
            node = self.alone("prune", "rpc=1", "listen=0", f"prune_seqsigwit={prune}")
            serves = node.serves()
            out[name] = {"serves": serves}
            if serves:
                node.rpc("generatetoaddress", 20, ADDRESS_BCRT1_P2WSH_OP_TRUE)
                tip = node.until(lambda: node.height() == (before or 0) + 20)
                try:
                    old = len(node.rpc("getblock", node.rpc("getblockhash", 5), 0)) > 160
                except RuntimeError as error:
                    old = str(error)
                out[name] |= {"goes on from its chain": bool(tip), "an old block": old}
                before = node.height()
            out[name] |= {"status": node.stop(), "errors": node.errors()}
        return out

    def second_directory(self):
        """`datadir_cold`: what is kept there, what it takes to leave it again, and what becomes of a second directory
        that is another node's."""
        room, out = Path(self.options.tmpdir) / "alone", {}

        def files(name):
            store = room / name / "store"
            return sorted(path.name for path in store.iterdir()) if store.is_dir() else []

        def move(names, source, target):
            for name in names:
                shutil.move(room / source / "store" / name, room / target / "store" / name)

        def run(name, second, blocks=0):
            """One run of the node `name` with this second directory, in which it makes some blocks."""
            lines = [f"datadir_cold={room / second}"] if second else []
            node = self.alone(name, "rpc=1", "listen=0", "block_filter_index=1", *lines)
            seen = {"serves": node.serves()}
            if seen["serves"]:
                before = node.height()
                if blocks:
                    node.rpc("generatetoaddress", blocks, ADDRESS_BCRT1_P2WSH_OP_TRUE)
                    node.until(lambda: node.height() == before + blocks)
                seen["blocks"] = [before, node.height()]
                try:
                    seen["an old block"] = len(node.rpc("getblock", node.rpc("getblockhash", 5), 0)) > 160
                except RuntimeError as error:
                    seen["an old block"] = str(error)
            return seen | {"status": node.stop(), "errors": node.errors()}

        out["new"] = run("one", "one-more", 20)
        moved = files("one-more")
        out["new"] |= {"there": moved, "in both": sorted(set(moved) & set(files("one"))),
                       "its mark": [name for name in files("one") if name.startswith("seqsigwit")]}
        out["left out"] = run("one", None)
        move(moved, "one-more", "one")
        out["left out, the files back"] = run("one", None)
        (room / "one" / "store" / "seqsigwit.reloc").unlink()
        out["left out, the files back, the mark gone"] = run("one", None, 5)
        out["given late"] = run("one", "one-more")
        move(moved, "one", "one-more")
        out["given late, the files moved"] = run("one", "one-more", 5)
        # Whose they are: a node with no chain, and one with a shorter chain.
        out["a new node with it"] = run("two", "one-more")
        out["its own node after that"] = run("one", "one-more")
        run("three", "three-more", 10)
        out["a node with 10 blocks with it"] = run("three", "one-more")
        out["its own node after that too"] = run("one", "one-more")
        # Files that are gone.
        for stem in ("txstat", "input"):
            names = [name for name in files("three-more") if name.startswith(stem)]
            (room / stem / "store").mkdir(parents=True)
            move(names, "three-more", stem)
            out[f"without {stem}"] = run("three", "three-more")
            for name in names:
                (room / "three-more" / "store" / name).unlink(missing_ok=True)
            move(names, stem, "three-more")
        return out

    def cluster_size(self):
        """The unit of `limit_cluster_size`: a chain of transactions, each spending the one before it."""
        out = {}
        for limit in (None, 1, 2):
            node = self.alone(f"cluster{limit}", "rpc=1", "listen=0",
                              *([] if limit is None else [f"limit_cluster_size={limit}"]))
            if not node.serves():
                out[str(limit)] = {"status": node.stop(), "errors": node.errors()}
                continue
            node.rpc("generatetoaddress", 101, ADDRESS_BCRT1_P2WSH_OP_TRUE)
            reward = from_hex(CBlock(), node.rpc("getblock", node.rpc("getblockhash", 1), 0)).vtx[0]
            txid, value = reward.txid_hex, reward.vout[0].nValue
            size, count, refused = 0, 0, None
            while refused is None and count < 80:
                value -= LEAF_FEE
                tx = spend(int(txid, 16), 0, [value])
                try:
                    txid = node.rpc("sendrawtransaction", tx.serialize().hex())
                except RuntimeError as error:
                    refused = str(error)
                else:
                    count, size = count + 1, size + tx.get_vsize()
            info = node.rpc("getmempoolinfo")
            out[str(limit)] = {"limitclustersize": info.get("limitclustersize"), "taken": count,
                               "their virtual size": size, "refused": refused}
            node.stop()
        return out

    def permission_names(self):
        out = {}
        for name in PERMISSIONS:
            node = self.alone(f"names{PERMISSIONS.index(name)}", "rpc=1",
                              f"net_permission_bind={name}@127.0.0.1:{free_port()}")
            out[name] = "taken" if node.serves() else {"errors": node.errors()}
            node.stop()
        return out

    def rpc_late(self):
        """The order in which a node without peers, whose chain ends years ago, comes up."""
        node = self.alone("late", "rpc=1", "listen=0")
        seen = []

        def look():
            for name, there in (("health.addr", lambda: node.mark() is not None),
                                ("the socket", lambda: (node.folder / "rpc.sock").exists()),
                                ("an answer", lambda: node.height() is not None),
                                ("ready", lambda: "health.addr" in seen and node.health("/readyz")[0] == 200)):
                if name not in seen and there():
                    seen.append(name)
            return len(seen) == 4

        try:
            node.until(look, seconds=30, pause=0.001)
        except AssertionError:
            seen.append("not all in 30 s")
        why = node.health("/readyz")
        return {"order": seen, "/readyz": why, "stopped": node.stop()}

    def stops(self):
        """The exit status of a stop: at rest, right after the start, and by each signal it takes for one."""
        out = {}
        for name in ("SIGTERM", "SIGINT", "SIGHUP", "SIGUSR1", "SIGUSR2"):
            node = self.alone("stops", "rpc=1", "listen=0")
            assert node.serves()
            out[name] = node.stop(getattr(signal, name))
        node = self.alone("stops", "rpc=1", "listen=0")
        node.address()
        # Its handler may not be there yet, and the signal then ends it by itself (LA-069, case (a)).
        out["once its health listener is there, 0 or by the signal"] = node.stop() in (0, -signal.SIGTERM)
        return out

    def no_seeds(self):
        """Whom a node without seeds and without a file of peers calls, on a public network. The second one has a peer
        in its configuration that is not there: that is seen."""
        out = {}
        for name, seconds, lines in (("alone", 90, []), ("with a peer", 20, ["connect=203.0.113.1:38333"])):
            node, seen = self.alone(f"seeds{len(out)}", "rpc=1", "listen=0", *lines, network="signet"), set()
            deadline = time.time() + seconds
            while time.time() < deadline:
                assert node.process.poll() is None, node.errors()
                seen |= node.dials()
                time.sleep(0.02)
            out[name] = sorted(seen)
            node.stop()
        return out

    def named_peer(self):
        """`addnode` as soon as it answers: what it takes, and whether a node that knows nobody else gets its blocks
        from such a peer."""
        core, here = self.nodes[1], f"127.0.0.1:{p2p_port(1)}"

        def more_blocks():
            self.generatetoaddress(core, 20, ADDRESS_BCRT1_P2WSH_OP_TRUE, sync_fun=self.no_op)

        def start():
            node = self.alone("named", "rpc=1", "listen=0")
            assert node.serves(), node.errors()
            return node

        def asked(node, *params):
            try:
                return node.rpc("addnode", *params)
            except RuntimeError as error:
                return str(error)

        def peers(node):
            # Its redial comes every two seconds.
            time.sleep(6)
            return [[peer["connection_type"], peer["inbound"]] for peer in node.rpc("getpeerinfo")]

        more_blocks()
        node = start()
        out = {"nothing": asked(node, "", "add"), "blanks": asked(node, "  ", "add"),
               "a name that nobody has": asked(node, "nobody.invalid", "add"), "a peer": asked(node, here, "add"),
               "the same again": asked(node, here, "add")}
        node.until(lambda: node.height() == core.getblockcount())
        out |= {"its blocks": node.rpc("getbestblockhash") == core.getbestblockhash(), "its peers": peers(node),
                "taken away": asked(node, here, "remove"), "its peers then": peers(node), "stopped": node.stop()}
        node = start()
        out["it knows after a new start"] = peers(node)
        more_blocks()
        asked(node, here, "add")
        out["named again, the new blocks"] = bool(node.until(lambda: node.height() == core.getblockcount()))
        node.stop()
        return out

    def mock_time(self):
        """What its key `mock_time` sets and what `setmocktime` sets: the time of a block that it makes, and the time at
        which a transaction came into its pool."""
        at = 2_000_000_000
        node = self.alone("clock", "rpc=1", "listen=0", f"mock_time={at}")
        assert node.serves(), node.errors()
        pool, out = Pool(node.rpc, 2), {}
        for name in ("the key", "the call"):
            if name == "the call":
                node.rpc("setmocktime", at)
            txid = node.rpc("sendrawtransaction", pool.one()[0].serialize().hex())
            entered = node.rpc("getmempoolentry", txid)["time"]
            block = node.rpc("generatetoaddress", 1, ADDRESS_BCRT1_P2WSH_OP_TRUE)[0]
            # Each block is a little later than the ones before it, whatever the clock says.
            out[name] = {"a block": abs(node.rpc("getblockheader", block)["time"] - at) < 1000,
                         "a transaction": entered == at}
        node.stop()
        return out

    def catch_up(self):
        """SIGTERM while it takes blocks from a peer, and the start after that."""
        core = self.nodes[1]
        self.generatetoaddress(core, BLOCKS - core.getblockcount(), ADDRESS_BCRT1_P2WSH_OP_TRUE, sync_fun=self.no_op)
        lines = ["rpc=1", "listen=0", f"connect=127.0.0.1:{p2p_port(1)}"]
        node = self.alone("catch", *lines)
        # The socket may be there only later: then the store's size cannot be asked, and the phase says where it is.
        phase = node.until(lambda: '"catch-up"' in node.health("/progress")[1], pause=0.001)
        time.sleep(0.1)
        begun = time.perf_counter()
        status = node.stop()
        seconds = time.perf_counter() - begun
        out = {"it was catching up": bool(phase), "status": status, "within a minute": seconds < 60,
               "errors": node.errors()}
        self.log.info(f"NOTE node: the stop took {seconds:.2f} s")
        node = self.alone("catch", *lines)
        assert node.serves()
        at = node.height()
        self.log.info(f"NOTE node: it had {at} blocks at the next start")
        out["stopped before the tip"] = at < BLOCKS
        node.until(lambda: node.height() == BLOCKS)
        out["reaches the tip"] = node.rpc("getbestblockhash") == core.getbestblockhash()
        node.stop()
        return out

    def confirmed_spend(self):
        """`gettxspendingprevout` for an output that a confirmed transaction spends."""
        node = self.alone("spent", "rpc=1", "listen=0")
        assert node.serves()
        pool = Pool(node.rpc, 2)
        pool.grow(1)
        txid, n, _ = pool.coins[0]
        out = {"in the pool": sorted(node.rpc("gettxspendingprevout", [{"txid": txid, "vout": n}])[0])}
        node.rpc("generatetoaddress", 1, ADDRESS_BCRT1_P2WSH_OP_TRUE)
        node.until(lambda: node.rpc("getmempoolinfo")["size"] == 0)
        for name, options in (("confirmed", []), ("confirmed, mempool_only false", [{"mempool_only": False}])):
            try:
                out[name] = sorted(node.rpc("gettxspendingprevout", [{"txid": txid, "vout": n}], *options)[0])
            except RuntimeError as error:
                out[name] = str(error)
        node.stop()
        return out

    def peer_filters(self):
        """Whether a node with a filter index says that it serves filters, and answers a peer that asks for one."""
        out = {}
        for name, options in (("without the index", []), ("with it", ["-blockfilterindex=1"])):
            ours = self.nodes[0]
            self.restart_node(0, extra_args=[*self.extra_args[0], *options])
            if not ours.getblockcount():
                self.generatetoaddress(ours, 5, ADDRESS_BCRT1_P2WSH_OP_TRUE, sync_fun=self.no_op)
            if options:
                self.wait_until(lambda: ours.getindexinfo().get("basic block filter index", {}).get("synced"))
            peer = ours.add_p2p_connection(P2PInterface())
            out[name] = {"NODE_COMPACT_FILTERS": bool(peer.nServices & 64)}
            stop = int(ours.getblockhash(3), 16)
            peer.send_without_ping(msg_getcfilters(filter_type=0, start_height=1, stop_hash=stop))
            time.sleep(3)
            out[name] |= {"filters": peer.message_count["cfilter"], "still connected": peer.is_connected}
            ours.disconnect_p2ps()
        return out

    def own_numbers(self):
        """The settings that only the node has, by the table that the launcher and the interface share: how many there
        are, those that are on or off, and the least and the most of those that are numbers."""
        table = OWN_SETTINGS.read_text(encoding="utf-8").split("pub const KEYS")[1].split("\n};")[0]
        rows = dict(re.findall(r'^    "(\w+)" \w+ (?:shown|advanced) (.+);$', table, re.M))
        limits = {}
        for key, kind in rows.items():
            found = re.match(r"number\((\w+), (\w+), \w+\)|Kind::Number \{ least: (\w+), most: (\w+),", kind)
            if found:
                pair = [part for part in found.groups() if part]
                limits[key] = [SIZES.get(part) or int(part.replace("_", "")) for part in pair]
        switches = [key for key, kind in rows.items() if kind == "OFF" or kind.startswith("Kind::Switch")]
        return len(rows), switches, limits

    def conf_keys(self):
        """Every setting that only the node has, at its least and at its most, and each number beyond them."""
        count, switches, limits = self.own_numbers()
        out = {"settings": count}
        core = self.nodes[1]
        if not core.getblockcount():
            self.generatetoaddress(core, 5, ADDRESS_BCRT1_P2WSH_OP_TRUE, sync_fun=self.no_op)
        beside = Path(self.options.tmpdir) / "alone"
        beside.mkdir()
        key, place, log = beside / "key", beside / "esplora", beside / "logs" / "calls"
        key.write_text(secrets.token_hex(32) + "\n")
        for which, size in enumerate(("least", "most")):
            place.unlink(missing_ok=True)
            place.write_text("a file of the user's")
            log.unlink(missing_ok=True)
            port = free_port()
            # Tor and an I2P router are not there.
            values = {name: int(not name.endswith(("_onion", "_i2p"))) for name in switches}
            values |= {name: pair[which] for name, pair in limits.items()}
            values |= {"electrum_listen": f"127.0.0.1:{port}", "esplora_listen": place,
                       "sv2_tp_listen": f"127.0.0.1:{free_port()}", "sv2_tp_authority_sec_file": key,
                       "log_level": ("info", "debug")[which], "api_log": log}
            assert len(values) == count, sorted(values)
            node = self.alone(size, "rpc=1", "listen=0", f"connect=127.0.0.1:{p2p_port(1)}",
                              *(f"{name}={value}" for name, value in values.items()))

            def electrum():
                try:
                    with socket.create_connection(("127.0.0.1", port), timeout=5) as client:
                        client.sendall(b'{"id":1,"method":"server.version","params":["a test","1.4"]}\n')
                        return json.loads(client.makefile().readline())["result"][1] == "1.4"
                except (OSError, ValueError, KeyError):
                    return False

            def esplora():
                try:
                    connection = UnixConnection(place)
                    connection.request("GET", "/blocks/tip/height")
                    reply = connection.getresponse()
                    return (reply.status, int(reply.read())) == (200, core.getblockcount())
                except (OSError, ValueError, http.client.HTTPException):
                    return False

            out[size] = {"serves": node.serves(), "Electrum": bool(node.until(electrum)),
                         "Esplora": bool(node.until(esplora))}
            out[size] |= {"a log of JSON": log.is_file() and all(map(json.loads, log.read_text().splitlines())),
                          "the file where the socket is": "there" if place.is_file() else "deleted",
                          "stopped": node.stop(), "errors": node.errors()}

        def start(name, *lines):
            node = self.alone(name, "rpc=1", "listen=0", *lines)
            return {"serves": node.serves(), "status": node.stop()}

        beyond = [(name, least - 1) for name, (least, _) in limits.items() if least]
        beyond += [(name, most + 1) for name, (_, most) in limits.items() if most != SIZES["ANY"]]
        out["taken beyond its limit"] = [name for name, value in beyond if start("beyond", f"{name}={value}")["serves"]]
        out["a word it does not know"] = start("beyond", "log_level=loud")
        out["a key it does not know"] = start("beyond", "electrum_nosuchkey=1")
        return out

    def torn_index(self):
        """`sh_index` after the node was stopped while it wrote that index, which a file in its store says."""
        def start(environment=None, index=1, more=None):
            node = self.alone("torn", "rpc=1", "listen=0", f"sh_index={index}", f"connect=127.0.0.1:{p2p_port(1)}",
                              environment=environment)
            seen = {"serves": node.serves()} | (more(node) if more else {})
            return node, seen | {"status": node.stop()}

        node, _ = start()
        mark = node.folder / "store" / "scripthash.dirty"
        mark.write_bytes(b"\1")
        out = {}
        node, out["marked"] = start()
        out["marked"]["told of the way out"] = "RBITCOIN_SH_FORCE_REBUILD=1" in "".join(node.errors())
        _, out["without the index"] = start(index=0)
        mark.write_bytes(b"\1")
        _, out["told to"] = start({"RBITCOIN_SH_FORCE_REBUILD": "1"}, more=lambda node: {
            "the mark goes": bool(node.until(lambda: not mark.exists()))})
        _, out["after that"] = start()
        return out

    def pruned_index(self):
        """`sp_tweaks` and `prune_seqsigwit` on a chain that is longer than what a pruned node keeps."""
        core = self.nodes[1]
        self.generatetoaddress(core, max(0, 600 - core.getblockcount()), ADDRESS_BCRT1_P2WSH_OP_TRUE,
                               sync_fun=self.no_op)

        def start(name, index, prune):
            node = self.alone(name, "rpc=1", "listen=0", f"connect=127.0.0.1:{p2p_port(1)}", f"sp_tweaks={index}",
                              f"prune_seqsigwit={prune}")
            serves = node.serves()
            if serves:
                node.until(lambda: node.height() == core.getblockcount())
            return {"serves": serves, "status": node.stop()}

        return {"neither": start("late", 0, 0), "both at once": start("late", 1, 1), "pruned": start("late", 0, 1),
                "the index after that": start("late", 1, 1), "both from the first": start("both", 1, 1),
                "both again": start("both", 1, 1)}

    # -- the run ---------------------------------------------------------------------------------------------------

    def run_test(self):
        self.binary = Path(self.nodes[0].binaries.node_argv()[0]).parent / "rbitcoin-node"
        if not self.binary.is_file():
            self.log.info("NOTE node: there is no rbitcoin-node beside the program")
            return
        self.question("node-version-line", self.version_line)
        self.question("node-default-milestone", self.default_milestone)
        self.question("node-health-port0", self.health_port)
        self.question("node-dualstack-listen", self.dual_stack)
        self.question("node-socket-path-limit", self.socket_path_limit)
        self.question("node-network-marker", self.other_network)
        self.question("node-persist-mempool-0", self.mempool_kept)
        self.question("node-prune-toggle", self.prune_toggle)
        self.question("node-second-directory", self.second_directory)
        self.question("node-cluster-size-units", self.cluster_size)
        self.question("node-permission-names", self.permission_names)
        self.question("node-rpc-late-bind", self.rpc_late)
        self.question("node-sigterm-exit-code", self.stops)
        self.question("node-noseeds-peersfile", self.no_seeds)
        self.question("node-named-peer", self.named_peer)
        self.question("node-mock-time", self.mock_time)
        self.question("node-stop-during-catchup", self.catch_up)
        self.question("node-txospender-confirmed", self.confirmed_spend)
        self.question("node-peerblockfilters", self.peer_filters)
        self.question("node-conf-keys", self.conf_keys)
        self.question("node-torn-index", self.torn_index)
        self.question("node-pruned-index", self.pruned_index)
        assert not self.failures, f"checks that found a difference: {self.failures}"


if __name__ == "__main__":
    NodeTest(__file__).main()
