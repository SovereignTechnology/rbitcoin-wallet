#!/usr/bin/env python3
"""Oracle 10 (spec/09 CF-090, spec/06 SE-001): secret canaries, against the PRODUCT build.

The product launcher (not the conformance build, whose debug.log may carry Core's wallet log lines, SE-002) is
started in managed mode on regtest with every debug category on. Wallets are made and used the ways most likely to
leak: addresses of every type, a private descriptor imported (taken from Core's own test file, a published key), an
import refused with the descriptor in its error, PSBT signing, a signed message, every call that takes a descriptor,
a private key or a PSBT and is not a wallet's (spec/03a WK-709, WK-710), a backup and encryption. The checker knows
every encoding of those keys and addresses (keys, descriptors, addresses in both cases, scripts, public keys) and
scans, positively: every file the run left under the datadir that is not an SQLite database (the wallets themselves
hold their keys), the launcher's console output, the command lines of our processes sampled during the run, the node's
/metrics and /progress, and core dumps. Any canary found fails the run, and so does a program of ours whose command
line was never read. Only counts, the names of files and processes and the kind of canary are printed, never a matched
text.

The environments of the launcher and of the node are sampled as well. Those of the others cannot be read from outside:
these processes are not dumpable (spec/06 §7). That each of them starts with the launcher's constant environment alone
is tested from inside (`every_child_starts_with_the_constant_environment_alone`,
crates/rbw-launcher/tests/edge/cases.rs).

The node writes its API log (`--api-log`: every call it is asked, with its parameters), which a wrapper turns on. It
is scanned as well (probe:node-api-log-clean, spec/01 TR-081), except that a call which hands over a transaction or
asks for a block to a script holds scripts, as it must. And none of the calls of WK-709 and WK-710 may be in it at
all (probe:no-forward).

Run by conformance/harness/run_oracle.py with RBW_PRODUCT_BIN naming a directory with rbw-launcher and the binaries it
starts beside it. Framework arguments the runner passes are accepted; only --tmpdir is used.
"""
import argparse
import base64
import json
import os
import re
import signal
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import Counter
from decimal import Decimal
from pathlib import Path

from test_framework.key import ECKey
from test_framework.wallet_util import bytes_to_wif

from crash import children

SQLITE = b"SQLite format 3\x00"
# Answered beside the node, whatever they are given (spec/03a WK-709 and WK-710, spec/01 TR-081).
NOT_THE_NODES = {
    "descriptorprocesspsbt", "getdescriptorinfo", "deriveaddresses", "signrawtransactionwithkey",
    "signmessagewithprivkey", "createpsbt", "converttopsbt", "decodepsbt", "analyzepsbt", "combinepsbt", "finalizepsbt",
    "joinpsbts", "utxoupdatepsbt", "createmultisig", "verifymessage", "validateaddress", "scantxoutset",
    "importdescriptors", "signmessage", "walletprocesspsbt", "walletcreatefundedpsbt", "listdescriptors",
}
# What holds scripts because its caller publishes them: transactions, and the output of a block (spec/04 CS-084).
HOLDS_SCRIPTS = {"sendrawtransaction", "testmempoolaccept", "submitpackage", "submitblock", "generatetodescriptor",
                 "generateblock", "generatetoaddress"}
# A private key for the calls that take one: nobody's, and known to everybody.
PRIVATE_KEY = bytes([9] * 32)
KEY = re.compile(r"[tx](?:pub|prv)[1-9A-HJ-NP-Za-km-z]{100,}")
SHORTEST = 20
# Every program that runs here, by its name in /proc: the launcher, what it keeps running from its start to its stop,
# and an `rbw-walletd` for each loaded wallet. No wallet is loaded at the first sample.
PROGRAMS = ("rbitcoin-node", "rbw-chain", "rbw-edge", "rbw-launcher", "rbw-util", "rbw-walletd")


class RpcError(Exception):
    def __init__(self, method, code):
        super().__init__(f"{method}: code {code}")
        self.code = code


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class Stack:
    def __init__(self, bindir, workdir):
        self.bindir = bindir
        self.datadir = workdir / "datadir"
        self.datadir.mkdir(parents=True)
        self.console = workdir / "console.txt"
        self.api_log = workdir / "node-api.log"
        self.rpcport = free_port()
        self.samples = []  # (label, bytes): command lines and environments, kept in memory only
        self.sampled = {"cmdline": Counter(), "environment": Counter()}  # how many of each, by the process's name

    def start(self):
        # The launcher has no option for the node's API log yet (spec/07 section 2.4, `-rbwnode-<key>`).
        node = self.console.parent / "node-with-api-log"
        real = self.bindir.resolve() / "rbitcoin-node"
        node.write_text(f'''#!/bin/sh
case "$*" in *--version*) exec "{real}" "$@" ;; esac
exec "{real}" "$@" --api-log "{self.api_log}"
''')
        node.chmod(0o755)
        # The backup below is outside the datadir: the launcher opens it for the confined wallet process (SE-053).
        args = [str(self.bindir / "rbw-launcher"), f"-datadir={self.datadir}", "-regtest", "-server=1",
                f"-rpcport={self.rpcport}", f"-port={free_port()}", "-debug=1",
                "-fallbackfee=0.0002", "-keypool=20", f"-rbwnodebin={node}"]
        self.out = open(self.console, "wb")
        self.process = subprocess.Popen(args, stdout=self.out, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL)
        deadline = time.monotonic() + 300
        while True:
            if self.process.poll() is not None:
                raise SystemExit(f"the launcher exited at start with {self.process.returncode}")
            try:
                self.rpc("getblockchaininfo")
                return
            except (RpcError, OSError, ValueError):
                if time.monotonic() > deadline:
                    raise SystemExit("no RPC answer in 300 s")
                time.sleep(1)

    def rpc(self, method, *params, wallet=None):
        cookie = (self.datadir / "regtest" / ".cookie").read_bytes()
        path = "/" if wallet is None else "/wallet/" + urllib.parse.quote(wallet, safe="")
        body = json.dumps({"jsonrpc": "1.0", "id": 1, "method": method, "params": list(params)},
                          default=str).encode()
        request = urllib.request.Request(f"http://127.0.0.1:{self.rpcport}{path}", body, {
            "Content-Type": "application/json",
            "Authorization": "Basic " + base64.b64encode(cookie).decode(),
        })
        try:
            with urllib.request.urlopen(request, timeout=600) as reply:
                data = json.loads(reply.read(), parse_float=Decimal)
        except urllib.error.HTTPError as error:
            data = json.loads(error.read() or b"{}", parse_float=Decimal)
        if data.get("error"):
            raise RpcError(method, data["error"].get("code"))
        return data["result"]

    def sample(self, when):
        """The command line of the launcher and of every process below it, and the environment of those that let it be
        read. The name is the one in `status`, as in crash.py: the `exe` link of a confined process cannot be read."""
        for pid in (self.process.pid, *children(self.process.pid)):
            proc = Path(f"/proc/{pid}")
            for what, file in (("cmdline", "cmdline"), ("environment", "environ")):
                try:
                    name = (proc / "status").read_text().partition("\n")[0].partition("\t")[2]
                    data = (proc / file).read_bytes()
                except OSError:
                    continue
                if data:  # a process that has ended and is not waited for yet has neither
                    self.samples.append((f"{what} of {name} ({when})", data))
                    self.sampled[what][name] += 1

    def health(self):
        """The node's /metrics and /progress, written beside the console output to be scanned."""
        found = list(self.datadir.rglob("run/health.addr"))
        if not found:
            return ["the node's run/health.addr was not found"]
        addr = found[0].read_text().strip()
        problems = []
        for target in ("metrics", "progress"):
            try:
                with urllib.request.urlopen(f"http://{addr}/{target}", timeout=30) as reply:
                    (self.console.parent / f"health-{target}.txt").write_bytes(reply.read())
            except urllib.error.HTTPError as error:
                # The node serves /metrics only with its --metrics, which is off by default and which the launcher
                # never turns on (rbitcoin:crates/rbitcoin-node/src/health.rs:353-354): nothing to scan then.
                if target == "metrics" and error.code == 404:
                    print("CHECK /metrics: not served in managed mode (the node's --metrics is off)")
                else:
                    problems.append(f"/{target} not read: HTTP {error.code}")
            except OSError as error:
                problems.append(f"/{target} not read: {type(error).__name__}")
        return problems

    def stop(self):
        try:
            self.rpc("stop")
        except (RpcError, OSError):
            pass
        try:
            self.process.wait(timeout=300)
        except subprocess.TimeoutExpired:
            self.process.send_signal(signal.SIGKILL)
            self.process.wait()
        self.out.close()
        return self.process.returncode


def add_canaries(canaries, kind, texts):
    for text in texts:
        if isinstance(text, str) and len(text) >= SHORTEST:
            canaries.setdefault(text.encode(), kind)


def collect(stack, wallet, addresses, canaries):
    """Every encoding of the wallet's keys and of its addresses, from the wallet itself."""
    for private in (False, True):
        try:
            descriptors = stack.rpc("listdescriptors", private, wallet=wallet)["descriptors"]
        except RpcError:
            continue
        for item in descriptors:
            desc = item["desc"]
            add_canaries(canaries, "descriptor", [desc, desc.split("#")[0]])
            add_canaries(canaries, "extended key", KEY.findall(desc))
    for address in addresses:
        add_canaries(canaries, "address", [address, address.upper()])
        info = stack.rpc("getaddressinfo", address, wallet=wallet)
        add_canaries(canaries, "script", [info.get("scriptPubKey"), info.get("witness_program")])
        add_canaries(canaries, "public key", [info.get("pubkey")])
        add_canaries(canaries, "descriptor", [info.get("desc"), (info.get("desc") or "").split("#")[0]])


def core_private_descriptor():
    """A private descriptor from Core's own tests: a published regtest key, never a real one. The first `tprv` of
    the functional tests in name order, which the tree's pin fixes."""
    for folder in os.environ.get("PYTHONPATH", "").split(os.pathsep):
        for script in sorted(Path(folder).glob("*.py")):
            found = re.search(r"tprv[1-9A-HJ-NP-Za-km-z]{100,}", script.read_text(errors="replace"))
            if found:
                return f"wpkh({found.group(0)}/84h/1h/0h/0/*)"
    raise SystemExit("no published key found in Core's functional tests")


def run(stack, canaries, imported):
    """The wallet work. Returns problems with the run itself (not leaks)."""
    problems = []
    rpc = stack.rpc
    stack.sample("started")
    rpc("createwallet", "miner")
    rpc("generatetoaddress", 110, rpc("getnewaddress", wallet="miner"))

    rpc("createwallet", "canary")
    addresses = [rpc("getnewaddress", "", kind, wallet="canary")
                 for kind in ("legacy", "p2sh-segwit", "bech32", "bech32m") for _ in range(3)]
    addresses += [rpc("getrawchangeaddress", "bech32", wallet="canary") for _ in range(2)]
    for address in addresses[:12]:
        rpc("sendtoaddress", address, 1, wallet="miner")
    rpc("generatetoaddress", 1, rpc("getnewaddress", wallet="miner"))
    collect(stack, "canary", addresses, canaries)
    stack.sample("funded")

    # Reads that carry addresses and scripts back to the caller.
    for method in ("listunspent", "listtransactions", "getbalances", "listaddressgroupings", "listlabels"):
        rpc(method, wallet="canary")
    # A signed message, and its check (a gap-fill call the edge answers).
    signature = rpc("signmessage", addresses[0], "canary message", wallet="canary")
    if rpc("verifymessage", addresses[0], signature, "canary message") is not True:
        problems.append("verifymessage did not verify")
    # Descriptor calls answered without a wallet.
    public = rpc("listdescriptors", wallet="canary")["descriptors"][0]["desc"]
    rpc("getdescriptorinfo", public)
    rpc("deriveaddresses", public, [0, 2])
    # A payment out through a PSBT, and one through sendtoaddress.
    miner_address = rpc("getnewaddress", wallet="miner")
    funded = rpc("walletcreatefundedpsbt", [], [{miner_address: 2}], 0, {}, True, wallet="canary")
    processed = rpc("walletprocesspsbt", funded["psbt"], wallet="canary")
    final = rpc("finalizepsbt", processed["psbt"])
    rpc("sendrawtransaction", final["hex"])
    rpc("sendtoaddress", miner_address, 1, wallet="canary")
    rpc("generatetoaddress", 1, miner_address)

    problems += beside_the_node(stack, canaries, addresses, miner_address)

    # An imported private descriptor, and an import refused with the descriptor in its error.
    info = rpc("getdescriptorinfo", imported)
    rpc("createwallet", "imported", False, True)
    add_canaries(canaries, "descriptor", [imported])
    add_canaries(canaries, "extended key", KEY.findall(imported))
    result = rpc("importdescriptors", [{"desc": imported + "#" + info["checksum"], "timestamp": "now",
                                        "active": True, "range": [0, 5]}], wallet="imported")
    if not result[0]["success"]:
        problems.append("the import of Core's published descriptor failed")
    broken = rpc("importdescriptors", [{"desc": imported + "#00000000", "timestamp": "now"}], wallet="imported")
    if broken[0]["success"]:
        problems.append("an import with a wrong checksum succeeded")
    imported_addresses = [rpc("getnewaddress", wallet="imported") for _ in range(3)]
    collect(stack, "imported", imported_addresses, canaries)
    stack.sample("imported")

    # A backup outside the datadir, encryption, a lock and an unlock, an unload and a load.
    rpc("backupwallet", str(stack.datadir.parent / "canary.backup"), wallet="canary")
    rpc("encryptwallet", "canary passphrase", wallet="canary")
    rpc("walletpassphrase", "canary passphrase", 60, wallet="canary")
    rpc("listdescriptors", True, wallet="canary")
    rpc("walletlock", wallet="canary")
    rpc("unloadwallet", "canary")
    rpc("loadwallet", "canary")
    rpc("getbalances", wallet="canary")
    stack.sample("before the stop")
    problems += stack.health()
    return problems


def beside_the_node(stack, canaries, addresses, miner_address):
    """Every call of `NOT_THE_NODES` that is no wallet's, and the two that make a block for a descriptor: with the
    descriptors, the keys and the coins of the wallet."""
    rpc = stack.rpc
    key = ECKey()
    key.set(PRIVATE_KEY, True)
    wif, public = bytes_to_wif(PRIVATE_KEY), key.get_pubkey().get_bytes().hex()
    add_canaries(canaries, "private key", [wif, PRIVATE_KEY.hex()])
    add_canaries(canaries, "public key", [public])
    # The descriptors with their private keys, and without.
    pairs = []
    for private in (True, False):
        [found] = [item["desc"] for item in rpc("listdescriptors", private, wallet="canary")["descriptors"]
                   if item["desc"].startswith("wpkh(") and not item["internal"]]
        pairs.append(found)
    private, shown = pairs
    rpc("getdescriptorinfo", private)
    rpc("deriveaddresses", private, [0, 2])
    rpc("validateaddress", addresses[0])
    rpc("createmultisig", 1, [public])
    rpc("signmessagewithprivkey", wif, "canary message")
    problems = []

    # Two coins of the descriptor above: what is left of the others may be change, which another one has.
    own = [rpc("getnewaddress", "", "bech32", wallet="canary") for _ in range(2)]
    for address in own:
        rpc("sendtoaddress", address, 1, wallet="miner")
    rpc("generatetoaddress", 1, miner_address)
    collect(stack, "canary", own, canaries)
    coins = [coin for coin in rpc("listunspent", wallet="canary") if coin["address"] in own]
    inputs = [[{"txid": coin["txid"], "vout": coin["vout"]}] for coin in coins]
    first, second = (rpc("createpsbt", source, [{miner_address: Decimal("0.5")}], 0, True, 2, 0) for source in inputs)
    updated = rpc("utxoupdatepsbt", first, [{"desc": shown, "range": 20}])
    rpc("decodepsbt", updated)
    rpc("analyzepsbt", updated)
    rpc("combinepsbt", [first, updated])
    rpc("joinpsbts", [first, second])
    signed = rpc("descriptorprocesspsbt", first, [{"desc": private, "range": 20}])
    if not signed["complete"]:
        problems.append("descriptorprocesspsbt did not sign the wallet's coin")
    rpc("finalizepsbt", signed["psbt"])
    raw = rpc("createrawtransaction", inputs[0], [{miner_address: Decimal("0.5")}])
    rpc("converttopsbt", raw)
    # A coin that is another's: the key signs nothing, and has been given all the same.
    source = {**inputs[0][0], "scriptPubKey": coins[0]["scriptPubKey"], "amount": coins[0]["amount"]}
    rpc("signrawtransactionwithkey", raw, [wif], [source])

    # Blocks for an address of the wallet's, asked for by its descriptor (spec/04 CS-084).
    single = shown.split("#")[0].replace("/*)", "/3)")
    rpc("generatetodescriptor", 1, single)
    rpc("generateblock", single, [])
    try:
        rpc("scantxoutset", "start", [{"desc": shown, "range": 20}])
    except RpcError:
        pass  # what it answers is another matter (spec/11 section 2)
    return problems


def api_log(stack):
    """The problems the node's API log shows, and what is left of it to scan."""
    if not stack.api_log.is_file():
        return ["the node wrote no API log"], []
    calls = [json.loads(line) for line in stack.api_log.read_text(encoding="utf-8").splitlines()]
    methods = {call["method"] for call in calls}
    problems = []
    # Had the log been cut short or the calls gone elsewhere, nothing would be found in it either.
    for method in ("sendrawtransaction", "generatetodescriptor", "generateblock"):
        if method not in methods:
            problems.append(f"the node's API log has no {method}, which it was asked")
    if not any(b"raw(" in call["params"].encode() for call in calls if call["method"] == "generatetodescriptor"):
        problems.append("the node's API log does not show the script of generatetodescriptor")
    forwarded = sorted(methods & NOT_THE_NODES)
    print(f"CHECK the node's API log: {len(calls)} calls of {len(methods)} methods")
    print("CHECK probe:no-forward: " + (f"DIFF the node was asked {forwarded}" if forwarded else "ok"))
    problems += [f"the node was asked {method}" for method in forwarded]
    return problems, [("the node's API log", json.dumps([call["method"], call["params"], call["err"]]).encode(),
                       call["method"] in HOLDS_SCRIPTS) for call in calls]


def scan(sources, canaries):
    """Counts of canaries per source and kind."""
    hits = {}
    for label, data in sources:
        for canary, kind in canaries.items():
            count = data.count(canary)
            if count:
                hits[(label, kind)] = hits.get((label, kind), 0) + count
    return hits


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--tmpdir", required=True, type=Path)
    args, _ = ap.parse_known_args()
    bindir = Path(os.environ["RBW_PRODUCT_BIN"])
    workdir = args.tmpdir
    workdir.mkdir(parents=True, exist_ok=False)
    stack = Stack(bindir, workdir)
    canaries = {}
    imported = core_private_descriptor()
    stack.start()
    try:
        problems = run(stack, canaries, imported)
    except (RpcError, KeyError, IndexError, TypeError) as error:
        problems = [f"the run stopped at {type(error).__name__}: {error if isinstance(error, RpcError) else ''}"]
    code = stack.stop()
    if code != 0:
        problems.append(f"the launcher exited with {code}")
    # In a command line that was never read, nothing would be found either.
    problems += [f"no command line of {name} was read" for name in PROGRAMS if not stack.sampled["cmdline"][name]]

    sources = []
    for path in sorted(workdir.rglob("*")):
        if not path.is_file() or path.name == "canary.backup" or path == stack.api_log:
            continue
        data = path.read_bytes()
        if data.startswith(SQLITE):
            continue
        sources.append((str(path.relative_to(workdir)), data))
    for pattern in ("core", "core.*"):
        for path in Path.cwd().glob(pattern):
            sources.append((f"core dump {path.name}", path.read_bytes()))
    sources += stack.samples
    more, calls = api_log(stack)
    problems += more
    hits = scan(sources, canaries)
    secret = {canary: kind for canary, kind in canaries.items() if kind not in ("script", "public key")}
    for label, data, holds_scripts in calls:
        for key, count in scan([(label, data)], secret if holds_scripts else canaries).items():
            hits[key] = hits.get(key, 0) + count

    kinds = {}
    for kind in canaries.values():
        kinds[kind] = kinds.get(kind, 0) + 1
    print(f"CHECK canaries known: {sum(kinds.values())} ({', '.join(f'{n} {k}' for k, n in sorted(kinds.items()))})")
    print(f"CHECK sources scanned: {len(sources)} ({sum(len(d) for _, d in sources)} bytes)")
    for what, names in stack.sampled.items():
        counts = ", ".join(f"{count} {name}" for name, count in sorted(names.items()))
        print(f"CHECK {what} samples: {sum(names.values())} ({counts})")
    for problem in problems:
        print(f"CHECK run: {problem}")
    if hits:
        print(f"CHECK CF-090 canaries: DIFF {len(hits)}")
        for (label, kind), count in sorted(hits.items()):
            print(f"CHECK CF-090 canaries:   {count} x {kind} in {label}")
    else:
        print("CHECK CF-090 canaries: ok")
    return 1 if hits or problems or len(canaries) < 30 else 0


if __name__ == "__main__":
    sys.exit(main())
