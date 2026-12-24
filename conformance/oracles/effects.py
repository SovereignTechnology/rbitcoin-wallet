#!/usr/bin/env python3
"""What an option does on the network and over time, for Bitcoin Core 32.1 and for ours: whom the program calls and
through what, whom it takes in and with which rights, where a payment goes, and what is left after a restart.

The tests of the launcher's mapping say which line the node gets for an option. They cannot say whether that line does
at the node what the option does in Core, and that is what is asked here. Each case is a program on a data directory of
its own. Both programs go through the same case, some cases at a time, and what they did is held against each other.
What Core did is a line `NOTE probe {...}`, which

    store_probes.py LOG --into effects

puts into `conformance/probes/core-32.1/results/effects.json`. Where ours does something else and that is written down,
`KNOWN` has what it does and where that is.

Nothing leaves the machine: the proxy, the I2P router and Tor's control port are stand-ins of this file, the peer is
the release, and an address that is nobody's here is only ever asked of the proxy.

Run by conformance/harness/run_oracle.py with Core's framework on the path, never on a workstation.
"""
import base64
import concurrent.futures
import hashlib
import hmac
import http.client
import ipaddress
import json
import os
import queue
import re
import select
import shutil
import socket
import subprocess
import threading
import time
from pathlib import Path

from test_framework.address import ADDRESS_BCRT1_P2WSH_OP_TRUE
from test_framework.messages import CBlock, from_hex
from test_framework.util import p2p_port, rpc_port

from launcher import LauncherTest
from scale import LEAF_FEE, spend

# Seconds for what has to happen, and for what may not: the node's second wave of calls comes 15 s after its first.
PATIENCE, WHILE = 90, 20
# How many programs run at a time.
AT_ONCE = 6
# Addresses that a peer could have, which nobody has here: one to connect to, and some that a program knows.
SOMEBODY, KNOWN_PEERS = "8.21.1.9", ("9.31.1.1", "11.41.2.2", "12.51.3.3")
MOCK_TIME = 1_700_000_000


def onion(name):
    """An onion address that nobody has the key of."""
    key = hashlib.sha256(name.encode()).digest()
    check = hashlib.sha3_256(b".onion checksum" + key + b"\x03").digest()[:2]
    return base64.b32encode(key + check + b"\x03").decode().lower() + ".onion"


def i2p(name):
    return base64.b32encode(hashlib.sha256(name.encode()).digest()).decode().lower().rstrip("=") + ".b32.i2p"


ONION, I2P = onion("somebody"), i2p("somebody")
CJDNS = "fc00:1::1"
# How the addresses above are written down.
SHOWN = {SOMEBODY: "the peer", ONION: "the peer", I2P: "the peer", CJDNS: "the peer", "hub.example": "the peer",
         "127.0.0.1": "the peer", "seed.example": "the seed node", **dict.fromkeys(KNOWN_PEERS, "a stranger")}
# What ours does where that is not what Core does: the probe, the case, and what differs. A text is how the error begins
# that ours ends the start with. The comment says where it is written down: the rows and the LA numbers are those of
# `spec/07-launcher.md`, the U numbers of `spec/11-open-questions.md`, and the CM numbers of
# `conformance/conformance-mode.toml`.
BY_IP = {"comes from": "an IP address"}
KNOWN = {
    "effect-connect": {
        # The node passes over these while it catches up with the chain: U43.
        "a name": "-connect=", "beside -onlynet": "-connect=",
        # It would end its start: the row of -connect.
        "cjdns, not reachable": "-connect=",
        # It has no switch for this: the row of -dns.
        "no names, an address": "-dns=", "no names, a name": "-dns="},
    # It takes an address alone: the row of -seednode.
    "effect-seednode": {"a name": "-seednode="},
    "effect-proxy": {
        # It gives every proxy a user name and a password. There is a warning: LA-054, U44.
        "no password": {"calls": []}, "no password, none offered": {"calls": []},
        # It would connect to the peer directly, and then has nobody to send its own payments to: the row of -proxy.
        "cjdns": "-proxy=", "cjdns, taken out": "-proxy="},
    "effect-payment": {
        # U43.
        "a proxy and a name": "-connect="},
    # This is the conformance build. The product refuses the option: CM-031, U30.
    "effect-blocksonly": {"with a peer": {
        "it says that it wants transactions": True, "the connection lasts": False, "the peer gets its payment": False,
        "in its mempool after the block": 1,
        "a template": "-1: blocksonly: this node does not serve a block template"}},
    # There is a warning: the row of -persistmempool, U31.
    "effect-persistmempool": {"over some starts": {
        "after it, the payment from before": 0, "after a run that keeps none, its own payment": 1}},
    # LA-055 says what helps, and the files are as they were.
    "effect-blocksdir": {
        "left out and given again": {"without it": "This data directory was used with -blocksdir, "},
        "given late": {"with it": "With -blocksdir these files of rbitcoin-node have to be in "}},
    "effect-prune": {"left out and given again": {
        # The node drops the signatures of all blocks but the last 288 at any size: the row of -prune.
        "with it": {"an old block": "-1: Block not available (pruned data)"},
        # LA-055 again. So this start makes the blocks that Core made in the one before.
        "without it": "This data directory was used with -prune, ",
        "with it again": {"an old block": "-1: Block not available (pruned data)", "blocks": [400, 600]}}},
    "effect-i2p": {
        # The router connects to the node for each of its peers, and the node lists where that comes from: U35.
        **dict.fromkeys(("usual", "an onion bind alone", "a bind elsewhere", "a whitebind", "a whitebind and a bind"),
                        {"a peer from I2P": BY_IP}),
        # Without a place for a peer the node has no listener, and asks for none: the row of -listen.
        "no place for a peer": {"asks the router for peers": False}},
    # U35.
    "effect-tor": dict.fromkeys(("usual", "a whitebind", "no lock"), {"a peer from Tor": BY_IP}),
    "effect-bind": {
        # A listener of the node's on [::] takes IPv4 too. There is a warning: LA-072, U38.
        "IPv6 alone": {"127.0.0.1:port": BY_IP | {"permissions": []}},
        # So the two would mix.
        "a grant for IPv4": "Cannot listen on 0.0.0.0:"},
    "effect-rights": {
        # This is the conformance build. The product's node takes v1 here: CM-032.
        "a whitebind": {"127.0.0.1:third, v1": None},
        # U35.
        "a whitelist": {"127.0.0.1:next": BY_IP},
        # The router's peers come from this machine too. There is a warning: the row of -whitelist.
        "a whitelist, with I2P": {"127.0.0.1:port": {"permissions": []}}},
    "effect-start": {
        # The rows of the two.
        "-maxtipage": "-maxtipage=", "-dns=0": "-dns="},
    # The node is told that its launcher is gone, and stops as always. Core had not written its chain yet: LA-070.
    "effect-killed": {"with some blocks": {"the next start": {"has its chain": True}}},
}


def wait_for(what, seconds=PATIENCE):
    """The first value of `what` that is true, or what it gives when the time is over."""
    deadline = time.time() + seconds
    while True:
        value = what()
        if value or time.time() >= deadline:
            return value
        time.sleep(0.05)


def take(wire, count):
    """So many bytes, and no less."""
    data = b""
    while len(data) < count:
        more = wire.recv(count - len(data))
        if not more:
            raise EOFError
        data += more
    return data


def take_line(wire):
    """A line without its end, read byte by byte: what comes after it may be another protocol's. None at the end."""
    line = b""
    while not line.endswith(b"\n"):
        byte = wire.recv(1)
        if not byte:
            return None
        line += byte
    return line.decode().rstrip("\r\n")


def process(pid):
    """What the system says of a process: its parent, and when it started, for its number may come again. None when it
    is gone, or has ended and nobody has asked for its status."""
    try:
        state, parent, *others = Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()
    except OSError:
        return None
    return None if state in "ZX" else (int(parent), others[17])


def processes_below(pid):
    """The processes that a process has started, and that those have, each with the time of its start."""
    everything = {int(path.name): process(path.name) for path in Path("/proc").glob("[0-9]*")}
    found, last = {}, {pid}
    while last := {child for child, seen in everything.items() if seen and seen[0] in last}:
        found |= {child: everything[child][1] for child in last}
    return found


def relay(one, two):
    """Passes on what comes from either side, until one ends."""
    while True:
        for wire in select.select([one, two], [], [])[0]:
            data = wire.recv(65536)
            if not data:
                return
            (two if wire is one else one).sendall(data)


class Server:
    """Something that listens on a port of this machine, with a thread for each connection."""

    def __init__(self):
        self.door = socket.create_server(("127.0.0.1", 0), backlog=64)
        threading.Thread(target=self.run, daemon=True).start()

    def __str__(self):
        return "127.0.0.1:%d" % self.door.getsockname()[1]

    def run(self):
        while True:
            try:
                wire, _ = self.door.accept()
            except OSError:
                return
            threading.Thread(target=self.attend, args=(wire,), daemon=True).start()

    def attend(self, wire):
        try:
            with wire:
                self.serve(wire)
        except (OSError, EOFError, queue.Empty):
            pass  # The other side is gone, or nobody came.

    def close(self):
        self.door.close()


class Proxy(Server):
    """A SOCKS5 proxy that writes down what it is asked for and reaches only `routes`, by name or address."""

    def __init__(self, routes, methods=(2, 0)):
        self.routes, self.methods, self.asked = routes, methods, []
        super().__init__()

    def serve(self, wire):
        _, count = take(wire, 2)
        offered = take(wire, count)
        method = next((method for method in self.methods if method in offered), 0xff)
        wire.sendall(bytes([5, method]))
        if method == 0xff:
            return
        if method == 2:
            take(wire, 1)
            for _ in ("user", "password"):
                take(wire, take(wire, 1)[0])
            wire.sendall(b"\x01\x00")
        _, _, _, kind = take(wire, 4)
        host = take(wire, take(wire, 1)[0]).decode() if kind == 3 else str(
            ipaddress.ip_address(take(wire, 4 if kind == 1 else 16)))
        port = int.from_bytes(take(wire, 2), "big")
        self.asked.append((host, port))
        route = self.routes.get(host)
        if route is None:
            wire.sendall(bytes([5, 5, 0, 1]) + bytes(6))
            return
        with socket.create_connection(route) as there:
            wire.sendall(bytes([5, 0, 0, 1]) + bytes(6))
            relay(wire, there)


class Router(Server):
    """An I2P router, as far as a program sees one over SAM 3.1. What connects to `peers` is a peer from I2P: it is led
    to who asked for such peers, on a connection that waits for one (Core) or to the port that was named (the node)."""

    class Peers(Server):
        def __init__(self, router):
            self.router = router
            super().__init__()

        def serve(self, wire):
            if self.router.forward:
                with socket.create_connection(self.router.forward, timeout=5) as there:
                    there.settimeout(None)
                    relay(wire, there)
                return
            there, done = self.router.waiting.get(timeout=5)
            try:
                there.sendall(self.spelled(self.router.destination()[:391]) + b"\n")
                relay(wire, there)
            finally:
                done.set()

        @staticmethod
        def spelled(data):
            return base64.b64encode(data, altchars=b"-~")

    def __init__(self):
        self.asked, self.waiting, self.forward = [], queue.Queue(), None
        self.peers = self.Peers(self)
        super().__init__()

    @staticmethod
    def destination():
        """A new destination (391 bytes, its certificate the four of a key type) with its private keys."""
        return os.urandom(384) + b"\x05\x00\x04\x00\x07\x00\x00" + os.urandom(288)

    def takes_peers(self):
        return self.forward is not None or not self.waiting.empty()

    def serve(self, wire):
        def say(line):
            wire.sendall(line.encode() + b"\n")

        spelled = self.peers.spelled
        while (line := take_line(wire)) is not None:
            words = line.split()
            fields = dict(word.split("=", 1) for word in words if "=" in word)
            request = " ".join(words[:2])
            if request == "HELLO VERSION":
                say("HELLO REPLY RESULT=OK VERSION=3.1")
            elif request == "DEST GENERATE":
                new = self.destination()
                say(f"DEST REPLY PUB={spelled(new[:391]).decode()} PRIV={spelled(new).decode()}")
            elif request == "SESSION CREATE":
                own = fields["DESTINATION"]
                own = spelled(self.destination()).decode() if own == "TRANSIENT" else own
                say(f"SESSION STATUS RESULT=OK DESTINATION={own}")
            elif request == "NAMING LOOKUP":
                self.asked.append((fields["NAME"], 0))
                say(f"NAMING REPLY RESULT=OK NAME={fields['NAME']} VALUE={spelled(self.destination()[:391]).decode()}")
            elif request == "STREAM CONNECT":
                if fields["DESTINATION"].endswith(".i2p"):
                    self.asked.append((fields["DESTINATION"], 0))
                say("STREAM STATUS RESULT=CANT_REACH_PEER")
                return
            elif request == "STREAM ACCEPT":
                say("STREAM STATUS RESULT=OK")
                done = threading.Event()
                self.waiting.put((wire, done))
                done.wait()
                return
            elif request == "STREAM FORWARD":
                self.forward = (fields["HOST"], int(fields["PORT"]))
                say("STREAM STATUS RESULT=OK")
            else:
                say("I2P_ERROR")

    def close(self):
        self.peers.close()
        super().close()


class TorControl(Server):
    """Tor's control port, as far as an onion service needs it, with its cookie in a file or without any lock."""

    def __init__(self, cookie=None):
        self.file, self.cookie, self.targets = cookie, os.urandom(32), []
        if cookie:
            cookie.write_bytes(self.cookie)
        super().__init__()

    def serve(self, wire):
        both = None

        def digest(way):
            return hmac.new(f"Tor safe cookie authentication {way} hash".encode(), both, hashlib.sha256).hexdigest()

        while (line := take_line(wire)) is not None:
            command, _, rest = line.partition(" ")
            reply = ["250 OK"]
            if command == "PROTOCOLINFO":
                methods = f'COOKIE,SAFECOOKIE COOKIEFILE="{self.file}"' if self.file else "NULL"
                reply = ["250-PROTOCOLINFO 1", f"250-AUTH METHODS={methods}", '250-VERSION Tor="0.4.8.21"', *reply]
            elif command == "AUTHCHALLENGE":
                nonce = os.urandom(32)
                both = self.cookie + bytes.fromhex(rest.split()[1]) + nonce
                reply = [f"250 AUTHCHALLENGE SERVERHASH={digest('server-to-controller').upper()} "
                         f"SERVERNONCE={nonce.hex().upper()}"]
            elif command == "AUTHENTICATE":
                if self.file and (both is None or rest.lower() != digest("controller-to-server")):
                    reply = ["515 Authentication failed"]
            elif command == "GETINFO":
                value = {"version": "0.4.8.21", "net/listeners/socks": '"127.0.0.1:9050"'}.get(rest, "")
                reply = [f"250-{rest}={value}", *reply]
            elif command == "ADD_ONION":
                self.targets.append(re.search(r"Port=\d+,(\S+)", rest)[1])
                key = base64.b64encode(os.urandom(64)).decode()
                service = onion(self.targets[-1]).removesuffix(".onion")
                reply = [f"250-ServiceID={service}", f"250-PrivateKey=ED25519-V3:{key}", *reply]
            wire.sendall("".join(f"{line}\r\n" for line in reply).encode())


def is_wanted(ours, core, known):
    """Whether ours did what Core did, but for what `known` says of it."""
    if isinstance(ours, dict) and isinstance(known, str):
        return ours.get("starts") is False and ours["stderr"].startswith("Error: " + known)
    if all(isinstance(facts, dict) for facts in (ours, core, known)):
        return ours.keys() == core.keys() and all(
            is_wanted(ours[key], value, known.get(key, value)) for key, value in core.items())
    return ours == known


class Refusal(Exception):
    """An error a call was answered with."""

    def __init__(self, error):
        super().__init__(f"{error['code']}: {error['message']}")
        self.code = error["code"]


def call(folder, port, method, *params, path="/"):
    """A call over a connection of its own, so that every thread may make one."""
    cookie = base64.b64encode((folder / ".cookie").read_bytes()).decode()
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=PATIENCE)
    try:
        connection.request("POST", path, json.dumps({"id": 1, "method": method, "params": params}),
                           {"Authorization": f"Basic {cookie}"})
        reply = json.loads(connection.getresponse().read())
    finally:
        connection.close()
    if reply["error"]:
        raise Refusal(reply["error"])
    return reply["result"]


class Program:
    """A start of a program on the data directory of a case. It asks no gateway for a port, and is silent."""

    def __init__(self, scene, options, chain):
        self.folder, self.rpc_port = scene.folder / chain, scene.port + 9
        self.words = scene.folder / "stderr"
        command = [*scene.node.binaries.node_argv(), f"-datadir={scene.folder}", f"-{chain}", "-natpmp=0",
                   "-printtoconsole=0", f"-port={scene.port}", f"-rpcport={self.rpc_port}", *options]
        with open(self.words, "wb") as words:
            self.process = subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=words)

    def __call__(self, method, *params):
        return call(self.folder, self.rpc_port, method, *params)

    def runs(self):
        return self.process.poll() is None

    def serves(self):
        """Whether it comes up: it answers a call that needs the chain, or it has ended."""
        def up():
            if not self.runs():
                return "ended"
            try:
                self("getblockcount")
            except (OSError, ValueError, http.client.HTTPException):
                return None
            except Refusal as refusal:
                if refusal.code != -28:
                    raise
                return None
            return "up"

        answer = wait_for(up)
        assert answer, "it neither serves nor ends"
        return answer == "up"

    def end(self):
        if self.runs():
            self.process.terminate()
        try:
            return self.process.wait(PATIENCE)
        except subprocess.TimeoutExpired:
            self.process.kill()
            raise


class Scene:
    """What a case has for one program: a data directory, ten ports, and the stand-ins its options name. An option is
    written with their names in braces."""

    def __init__(self, test, node, number):
        self.test, self.node, self.things, self.programs = test, node, {}, []
        self.folder = Path(test.options.tmpdir) / "effects" / str(number)
        self.folder.mkdir(parents=True)
        self.port = 22000 + 10 * number

    def __getitem__(self, name):
        if name not in self.things:
            self.things[name] = self.make(name)
        return self.things[name]

    def make(self, name):
        hub = ("127.0.0.1", p2p_port(1))
        routes = {"127.0.0.1": hub, "hub.example": hub}
        if name == "file":
            path = self.folder / "no-map"
            path.write_text("this is no map\n" * 100)
            return path
        if name == "elsewhere":
            path = self.folder / name
            path.mkdir()
            return path
        return {"hub": lambda: "%s:%d" % hub, "hub_port": lambda: hub[1], "closed": lambda: "127.0.0.1:1",
                "taken_port": lambda: rpc_port(1),
                "port": lambda: self.port, "next": lambda: self.port + 1, "third": lambda: self.port + 2,
                "proxy": lambda: Proxy(routes), "open_proxy": lambda: Proxy(routes, methods=(0,)),
                "router": Router, "tor": lambda: TorControl(self.folder / "cookie"), "open_tor": TorControl}[name]()

    def start(self, *options, chain="regtest"):
        self.programs.append(Program(self, [option.format_map(self) for option in options], chain))
        return self.programs[-1]

    def asked(self):
        """What its proxies and its router were asked for, in order."""
        return [place for thing in list(self.things.values()) for place in getattr(thing, "asked", [])]

    def said(self):
        """What the last program wrote on its console."""
        text = self.programs[-1].words.read_text(errors="replace").replace(str(self.folder), "<datadir>")
        return self.test.text(self.node, re.sub(r":\d{5}\b", ":<port>", text)).strip()

    def close(self):
        for program in self.programs:
            try:
                program.end()
            except subprocess.TimeoutExpired:
                self.test.log.info(f"NOTE a program did not end in {PATIENCE} s: it was killed")
        for thing in self.things.values():
            if isinstance(thing, Server):
                thing.close()
        # A store has some hundred megabytes, and the tests' file system is a few gigabytes of memory.
        shutil.rmtree(self.folder, ignore_errors=True)


class EffectsTest(LauncherTest):
    # -- what a case is written with -----------------------------------------------------------------------------

    def set_test_params(self):
        super().set_test_params()

    def hub(self, method, *params, path="/"):
        """A call to the peer all cases share, which is Core."""
        return call(self.nodes[1].datadir_path / "regtest", rpc_port(1), method, *params, path=path)

    def payment(self):
        """A signed payment of the hub's wallet that nobody has seen, and its id. Each spends a coin of its own."""
        coin = self.coins.get_nowait()
        paid = {self.address: round(coin["amount"] - 0.001, 8)}
        raw = self.hub("createrawtransaction", [{"txid": coin["txid"], "vout": coin["vout"]}], paid)
        signed = self.hub("signrawtransactionwithwallet", raw, path="/wallet/miner")["hex"]
        return signed, self.hub("decoderawtransaction", signed)["txid"]

    def hub_has(self, txid):
        """Whether a payment has reached the hub, whose wallet then lists it."""
        try:
            return bool(self.hub("gettransaction", txid, path="/wallet/miner"))
        except Refusal:
            return False

    def at_tip(self, program, seconds=60):
        return bool(wait_for(lambda: program("getbestblockhash") == self.hub("getbestblockhash"), seconds))

    def mine(self, count=1):
        self.hub("generatetoaddress", count, self.address)

    def own_payment(self, program):
        """The program makes a chain of its own, whose first reward anyone can spend; a payment of that, and its id."""
        program("generatetoaddress", 101, ADDRESS_BCRT1_P2WSH_OP_TRUE)
        reward = from_hex(CBlock(), program("getblock", program("getblockhash", 1), 0)).vtx[0]
        tx = spend(int(reward.txid_hex, 16), 0, [reward.vout[0].nValue - LEAF_FEE])
        return tx.serialize().hex(), tx.txid_hex

    def visit(self, program, address, v2=True):
        """The hub calls an address: how the program lists that peer, or None when there is no connection."""
        self.hub("addnode", address, "onetry", v2)
        if not wait_for(lambda: any(peer["addr"] == address and peer["version"] for peer in self.hub("getpeerinfo")),
                        WHILE / 2):
            return None
        inbound = wait_for(lambda: [peer for peer in program("getpeerinfo") if peer["inbound"]], WHILE / 2)
        try:
            self.hub("disconnectnode", address)
        except Refusal:
            pass  # It is gone already.
        wait_for(lambda: not any(peer["inbound"] for peer in program("getpeerinfo")), WHILE / 2)
        if not inbound:
            return {"it does not list it": True}
        # The node calls an address of this machine one of `ipv4`, and Core one that is not publicly routable (U35).
        network = inbound[0]["network"]
        return {"permissions": sorted(inbound[0]["permissions"]), "since": inbound[0]["conntime"],
                "comes from": network if network in ("onion", "i2p", "cjdns") else "an IP address"}

    def rights(self, program, address, v2=True):
        seen = self.visit(program, address, v2)
        return seen and {key: value for key, value in seen.items() if key != "since"}

    def started(self, scene, *options, chain="regtest"):
        """A start, and what is to be said of it: the program, or None when it ended, and the first facts."""
        program = scene.start(*options, chain=chain)
        if program.serves():
            return program, {"starts": True}
        return None, {"starts": False, "status": program.process.returncode, "stderr": scene.said()}

    def know_strangers(self, scene):
        """The data directory gets an address book, from a run without the network."""
        program, facts = self.started(scene, "-connect=0", "-listen=0")
        assert program, facts
        for host in KNOWN_PEERS:
            assert program("addpeeraddress", host, 18444)["success"]
        program.end()

    # -- the cases -------------------------------------------------------------------------------------------------

    @staticmethod
    def kind(host):
        """What sort of address it is."""
        for ending in ("onion", "i2p"):
            if host.endswith("." + ending):
                return ending
        try:
            return f"ipv{ipaddress.ip_address(host).version}"
        except ValueError:
            return "a name"

    def calls(self, *options, chain="regtest", all_of_them=False, strangers=False, shown=None):
        """Whom a start with these options calls, over the proxy or the router: the first, or all for some seconds."""
        def case(scene):
            if strangers:
                self.know_strangers(scene)
            program, out = self.started(scene, "-listen=0", *options, chain=chain)
            if program:
                if all_of_them:
                    time.sleep(WHILE)
                else:
                    wait_for(scene.asked, 2 * WHILE)
                name = shown or (lambda host: SHOWN.get(host, host))
                calls = {(name(host), port if name(host) == "the peer" else None) for host, port in scene.asked()}
                out |= {"calls": sorted(f"{host}, port {port}" if port else host for host, port in calls),
                        "still runs": program.runs()}
            return out
        return case

    def starts(self, *options, chain="regtest"):
        """Whether a start with these options comes up, and what it says if not."""
        def case(scene):
            program, out = self.started(scene, "-listen=0", "-dnsseed=0", *options, chain=chain)
            return out | ({"still runs": program.runs()} if program else {})
        return case

    def connects(self, *options):
        """Whether a start with these options gets a connection to the hub."""
        def case(scene):
            program, out = self.started(scene, "-listen=0", "-dnsseed=0", "-fixedseeds=0", *options)
            if program:
                peers = wait_for(lambda: [peer for peer in program("getpeerinfo") if peer["version"]], WHILE)
                out["connections"] = sorted(peer["connection_type"] for peer in peers)
            return out
        return case

    def pays(self, *options, strangers=False):
        """Where a payment goes that the program is given: whether the hub has it, and who else is called for it."""
        def case(scene):
            if strangers:
                self.know_strangers(scene)
            program, out = self.started(scene, "-listen=0", *options)
            if not program:
                return out
            out["reaches the tip"] = self.at_tip(program)
            if out["reaches the tip"]:
                before = len(scene.asked())
                payment, txid = self.payment()
                program("sendrawtransaction", payment)
                out["the peer gets the payment"] = bool(wait_for(lambda: self.hub_has(txid), 2 * WHILE))
                called = {SHOWN.get(host, host) for host, _ in scene.asked()[before:]}
                out["others called for it"] = sorted(called - {"the peer"})
            return out
        return case

    def blocks_only(self, scene):
        """A program that wants no transactions, with a peer that has some; and a payment of its own."""
        program, out = self.started(scene, "-listen=0", "-blocksonly", "-connect={hub}", "-uacomment=case{port}")
        assert program and self.at_tip(program)

        def seen():
            """How the hub lists it: by connection, whether it is asked for transactions."""
            return {peer["id"]: peer["relaytxes"] for peer in self.hub("getpeerinfo")
                    if f"case{scene.port}" in peer["subver"]}

        first = wait_for(seen, WHILE)
        assert first, "the hub does not list it"
        out["it says that it wants transactions"] = any(first.values())
        self.hub("sendrawtransaction", self.payment()[0])
        out["the connection lasts"] = not wait_for(lambda: first.keys() - seen().keys(), WHILE)
        out["the peer's transactions in its mempool"] = len(program("getrawmempool"))
        payment, txid = self.payment()
        program("sendrawtransaction", payment)
        out["the peer gets its payment"] = bool(wait_for(lambda: self.hub_has(txid), 2 * WHILE))
        self.mine()
        out["the block arrives"] = self.at_tip(program)
        wait_for(lambda: not program("getrawmempool"), 10)
        out["in its mempool after the block"] = len(program("getrawmempool"))
        try:
            out["a template"] = bool(program("getblocktemplate", {"rules": ["segwit"]}))
        except Refusal as refusal:
            out["a template"] = str(refusal)
        return out

    def kept_payments(self, scene):
        """What a mempool has after a restart when one of the runs was with `-persistmempool=0`."""
        out, usual = {}, ("-connect=0", "-listen=0")

        def size(program):
            wait_for(lambda: program("getmempoolinfo").get("loaded", True), 10)
            time.sleep(2)
            return program("getmempoolinfo")["size"]

        program, _ = self.started(scene, *usual)
        payment, txid = self.own_payment(program)
        program("sendrawtransaction", payment)
        program.end()
        program, _ = self.started(scene, *usual, "-persistmempool=0")
        out["in a run that keeps none"] = size(program)
        program.end()
        program, _ = self.started(scene, *usual)
        out["after it, the payment from before"] = size(program)
        if not out["after it, the payment from before"]:
            program("sendrawtransaction", payment)
        program("generatetoaddress", 1, ADDRESS_BCRT1_P2WSH_OP_TRUE)
        program.end()
        program, _ = self.started(scene, *usual, "-persistmempool=0")
        value = program("gettxout", txid, 0)["value"]
        program("sendrawtransaction", spend(int(txid, 16), 0, [round(value * 10**8) - LEAF_FEE]).serialize().hex())
        program.end()
        program, _ = self.started(scene, *usual)
        out["after a run that keeps none, its own payment"] = size(program)
        return out

    def over_starts(self, *runs, blocks):
        """A data directory over some starts, each with options of its own and more blocks: what it has of its chain
        each time, and whether it can still give an old block."""
        def case(scene):
            out = {}
            for name, *options in runs:
                program, facts = self.started(scene, "-connect=0", "-listen=0", *options)
                if program:
                    before = program("getblockcount")
                    program("generatetoaddress", blocks, ADDRESS_BCRT1_P2WSH_OP_TRUE)
                    try:
                        old = len(program("getblock", program("getblockhash", 3), 0)) > 160
                    except Refusal as refusal:
                        old = str(refusal)
                    facts |= {"blocks": [before, program("getblockcount")], "an old block": old,
                              "status": program.end()}
                out[name] = facts
            return out
        return case

    def from_i2p(self, *options):
        """A peer that comes in from I2P."""
        def case(scene):
            program, out = self.started(scene, "-dnsseed=0", "-fixedseeds=0", "-i2psam={router}", *options)
            if program:
                out["asks the router for peers"] = bool(wait_for(scene["router"].takes_peers, WHILE))
                out["a peer from I2P"] = self.rights(program, str(scene["router"].peers))
                out["still runs"] = program.runs()
            return out
        return case

    def onion_service(self, *options, tor="{tor}"):
        """An onion service: where Tor is told to lead its peers, and what a peer is that comes that way."""
        def case(scene):
            program, out = self.started(scene, "-dnsseed=0", "-fixedseeds=0", "-listenonion=1", f"-torcontrol={tor}",
                                        *options)
            if program:
                port = scene.things[tor.strip("{}")]
                targets = wait_for(lambda: port.targets, WHILE) if isinstance(port, TorControl) else []
                out["a service"] = bool(targets)
                if targets:
                    out["a peer from Tor"] = self.rights(program, targets[0])
                out["still runs"] = program.runs()
            return out
        return case

    def listens(self, *options, at, v1=False):
        """Who gets in, and with what rights, at each of some addresses."""
        def case(scene):
            program, out = self.started(scene, "-dnsseed=0", "-fixedseeds=0", *options)
            for address in at if program else ():
                place = address.format_map(scene)
                out[re.sub(r"[{}]", "", address)] = self.rights(program, place)
                if v1:
                    out[re.sub(r"[{}]", "", address) + ", v1"] = self.rights(program, place, v2=False)
            return out
        return case

    def killed(self, scene):
        """A program that is killed outright: whether something of it stays, and what the next start finds."""
        program, out = self.started(scene, "-connect=0", "-listen=0")
        program("generatetoaddress", 20, ADDRESS_BCRT1_P2WSH_OP_TRUE)
        others = processes_below(program.process.pid)
        program.process.kill()
        program.process.wait(PATIENCE)

        def gone():
            return not any((seen := process(pid)) and seen[1] == start for pid, start in others.items())

        out["all of it ends"] = wait_for(gone)
        program, facts = self.started(scene, "-connect=0", "-listen=0")
        if program:
            facts["has its chain"] = program("getblockcount") == 20
        return out | {"the next start": facts}

    def mock_time(self, scene):
        """Which of its clocks a program has set to the time it was given."""
        program, out = self.started(scene, "-dnsseed=0", "-fixedseeds=0", f"-mocktime={MOCK_TIME}")
        payment, txid = self.own_payment(program)
        program("sendrawtransaction", payment)
        peer = self.visit(program, f"127.0.0.1:{scene.port}")

        def then(moment):
            return abs(moment - MOCK_TIME) < 3600

        return out | {"a block": then(program("getblockheader", program("getbestblockhash"))["time"]),
                      "a transaction in the mempool": then(program("getmempoolentry", txid)["time"]),
                      "a peer's connection": peer and then(peer["since"])}

    def probes(self):
        signet = {"chain": "signet", "shown": self.kind}
        proxy, listen, everywhere = "-proxy={proxy}", "127.0.0.1:{port}", ("127.0.0.1:{port}", "[::1]:{port}")
        moved = "-blocksdir={elsewhere}"
        return {
            "effect-onlynet": {
                "onion": self.calls("-onlynet=onion", proxy, **signet),
                "onion, with -onion": self.calls("-onlynet=onion", "-onion={proxy}", **signet),
                "onion, without DNS seeds": self.calls("-onlynet=onion", proxy, "-dnsseed=0", **signet),
                "onion, without fixed seeds": self.calls("-onlynet=onion", proxy, "-fixedseeds=0", **signet),
                "i2p": self.calls("-onlynet=i2p", "-i2psam={router}", **signet)},
            "effect-connect": {
                "an address": self.calls(f"-connect={SOMEBODY}:18444", proxy, all_of_them=True, strangers=True),
                "a name": self.calls("-connect=hub.example:18444", proxy, all_of_them=True, strangers=True),
                "no port": self.calls(f"-connect={SOMEBODY}", proxy),
                "onion, no port": self.calls(f"-connect={ONION}", proxy),
                "i2p, no port": self.calls(f"-connect={I2P}", "-i2psam={router}"),
                "cjdns, not reachable": self.starts(f"-connect=[{CJDNS}]:18444"),
                "beside -onlynet": self.calls(f"-connect={SOMEBODY}:18444", proxy, "-onlynet=onion"),
                "no names, an address": self.connects("-dns=0", "-connect={hub}"),
                "no names, a name": self.connects("-dns=0", "-connect=localhost:{hub_port}")},
            "effect-seednode": {
                "an address": self.calls(f"-seednode={SOMEBODY}", "-dnsseed=0", proxy),
                "a name": self.calls("-seednode=seed.example", "-dnsseed=0", proxy),
                "onion, no port": self.calls(f"-seednode={ONION}", "-dnsseed=0", proxy)},
            "effect-addnode": {
                "an address": self.connects("-addnode={hub}"),
                "a name": self.connects("-addnode=localhost:{hub_port}")},
            "effect-proxy": {
                "no password": self.calls("-proxy={open_proxy}", f"-connect={SOMEBODY}:18444"),
                "no password, none offered": self.calls("-proxy={open_proxy}", "-proxyrandomize=0",
                                                        f"-connect={SOMEBODY}:18444"),
                "cjdns": self.calls(proxy, "-cjdnsreachable=1", f"-connect=[{CJDNS}]:18444"),
                "cjdns, taken out": self.calls(proxy, "-proxy=0=cjdns", "-cjdnsreachable=1",
                                               f"-connect=[{CJDNS}]:18444")},
            "effect-payment": {
                "no proxy": self.pays("-connect={hub}"),
                "a proxy": self.pays("-connect={hub}", proxy, strangers=True),
                "a proxy and a name": self.pays("-connect=hub.example:{hub_port}", proxy, strangers=True),
                "a proxy for onion alone": self.pays("-connect={hub}", "-onion={proxy}"),
                "a proxy, -privatebroadcast=0": self.pays("-connect={hub}", proxy, "-privatebroadcast=0")},
            "effect-blocksonly": {"with a peer": self.blocks_only},
            "effect-persistmempool": {"over some starts": self.kept_payments},
            "effect-mocktime": {"at a start": self.mock_time},
            "effect-blocksdir": {
                "left out and given again": self.over_starts(
                    ("with it", moved), ("with it again", moved), ("without it", ), ("with it after that", moved),
                    blocks=20),
                "given late": self.over_starts(
                    ("without it", ), ("with it", moved), ("without it again", ), blocks=20)},
            "effect-prune": {
                "left out and given again": self.over_starts(
                    ("before it", ), ("with it", "-prune=550"), ("without it", ), ("with it again", "-prune=550"),
                    blocks=200)},
            "effect-i2p": {
                "usual": self.from_i2p(),
                "an onion bind alone": self.from_i2p("-bind=127.0.0.1:{next}=onion"),
                "a bind elsewhere": self.from_i2p("-bind=127.0.0.2:{port}"),
                "a whitebind": self.from_i2p("-whitebind=127.0.0.1:{third}"),
                "a whitebind and a bind": self.from_i2p("-bind=127.0.0.2:{port}", "-whitebind=" + listen),
                "no place for a peer": self.from_i2p("-maxconnections=8")},
            "effect-tor": {
                "usual": self.onion_service(),
                "a bind": self.onion_service("-bind=" + listen),
                "a bind elsewhere": self.onion_service("-bind=127.0.0.2:{port}"),
                "a whitebind": self.onion_service("-whitebind=127.0.0.1:{third}"),
                "no lock": self.onion_service(tor="{open_tor}"),
                "nobody there": self.onion_service(tor="{closed}"),
                "nobody there, no service": self.starts("-torcontrol={closed}", proxy)},
            "effect-bind": {
                "both, IPv4 first": self.listens("-bind=0.0.0.0", "-bind=[::]", at=everywhere),
                "both, IPv6 first": self.listens("-bind=[::]", "-bind=0.0.0.0", at=everywhere),
                "IPv6 alone": self.listens("-bind=[::]", at=everywhere),
                "a grant for IPv4": self.listens("-bind=[::]:{port}", "-whitebind=noban@0.0.0.0:{port}", at=everywhere),
                "no place for a peer": self.listens("-maxconnections=8", at=(listen, "127.0.0.1:{next}"))},
            "effect-rights": {
                "a whitebind": self.listens("-whitebind=127.0.0.1:{third}", at=("127.0.0.1:{third}",), v1=True),
                "a whitelist": self.listens("-whitelist=127.0.0.1", at=(listen, "127.0.0.1:{next}")),
                "a whitelist, with I2P": self.listens("-whitelist=127.0.0.1", "-i2psam={router}", at=(listen,))},
            "effect-start": {
                "-asmap, no map": self.starts("-asmap={file}"),
                "-limitclustersize": self.starts("-limitclustersize=8000"),
                "-maxtipage": self.starts("-maxtipage=-1"),
                "-signetchallenge": self.starts("-signetchallenge=51 51", chain="signet"),
                "-signetseednode": self.starts(f"-signetseednode={SOMEBODY}:38333"),
                "-dns=0": self.starts("-dns=0"),
                "-onlynet=onion without a proxy": self.starts("-onlynet=onion"),
                "-rpcport, a taken one": self.starts("-rpcport={taken_port}")},
            "effect-killed": {"with some blocks": self.killed},
        }

    # -- the run ---------------------------------------------------------------------------------------------------

    def run_case(self, name, case, node, function):
        """A case for one program; a case that breaks is a finding too, and the others go on."""
        with self.lock:
            self.number += 1
            scene = Scene(self, node, self.number)
        ours = node.index == 0
        try:
            return json.loads(json.dumps(function(scene)))
        except Exception as error:
            self.log.exception(f"{name}, {case}, {'ours' if ours else 'Core'}")
            return {"it did not run": self.clean(repr(error))[:300]}
        finally:
            if ours:
                self.remarks(name, case, scene)
            scene.close()

    def remarks(self, name, case, scene):
        """What ours warned of in its own log, and the node in its log, which nothing else shows."""
        # The node says these two at every start in the tests' machine.
        always = "RLIMIT_NOFILE", "completion session unavailable"
        logs = {"debug.log": r"\[(warning|error)\]", "rbitcoin/node.log": r"\b(WARN|ERROR)\b|^[Ee]rror"}
        for log, marks in logs.items():
            for path in sorted(scene.folder.glob(f"*/{log}")):
                lines = [line for line in path.read_text(errors="replace").splitlines()
                         if re.search(marks, line) and not any(text in line for text in always)]
                for line in list(dict.fromkeys(re.sub(r"^\S+Z ", "", line) for line in lines))[:6]:
                    self.log.info(f"NOTE {log}, {name}, {case}: {self.clean(line)[:300]}")

    def run_test(self):
        self.begin()
        self.stop_node(0)
        core = self.nodes[1]
        self.address = self.miner.getnewaddress()
        self.generatetoaddress(core, 40, self.address, sync_fun=self.no_op)
        self.coins, self.lock, self.number = queue.Queue(), threading.Lock(), 0
        for coin in self.hub("listunspent", path="/wallet/miner"):
            self.coins.put(coin)
        probes, jobs = self.probes(), {}
        with concurrent.futures.ThreadPoolExecutor(AT_ONCE) as pool:
            for name, cases in probes.items():
                for case, function in cases.items():
                    for node in reversed(self.nodes):
                        jobs[name, case, node.index] = pool.submit(self.run_case, name, case, node, function)
        for name, cases in probes.items():
            ours, seen = ({case: jobs[name, case, index].result() for case in cases} for index in (0, 1))
            self.log.info("NOTE probe " + json.dumps({"name": name, "core": seen}, sort_keys=True))
            problems = []
            for case in cases:
                known = {} if self.control else KNOWN.get(name, {}).get(case, {})
                if not is_wanted(ours[case], seen[case], known):
                    problems.append(f"{case}: ours {json.dumps(ours[case], sort_keys=True)[:900]}, Core "
                                    f"{json.dumps(seen[case], sort_keys=True)[:900]}, known {json.dumps(known)}")
            self.check(f"probe {name}", problems)
        self.finish()


if __name__ == "__main__":
    EffectsTest(__file__).main()
