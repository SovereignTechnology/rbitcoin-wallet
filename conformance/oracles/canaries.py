#!/usr/bin/env python3
"""Oracle 10 (spec/09 CF-090, spec/06 SE-001): secret canaries, against the PRODUCT build.

The product launcher (not the conformance build, whose debug.log may carry Core's wallet log lines, SE-002) is started
in managed mode on regtest with every debug category on. Wallets are made and used the ways most likely to leak:
addresses of every type, a private descriptor imported (taken from Core's own test file, a published key), an import
refused with the descriptor in its error, PSBT signing, a signed message, descriptor gap-fill calls, a backup and
encryption. The checker knows every encoding of those keys and addresses (keys, descriptors, addresses in both cases,
scripts, public keys) and scans, positively: every file the run left under the datadir that is not an SQLite database
(the wallets themselves hold their keys), the launcher's console output, the command lines and environments of our
processes sampled during the run, the node's /metrics and /progress, and core dumps. Any canary found fails the run.
Only counts, file names and the kind of canary are printed, never a matched text.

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
from decimal import Decimal
from pathlib import Path

SQLITE = b"SQLite format 3\x00"
KEY = re.compile(r"[tx](?:pub|prv)[1-9A-HJ-NP-Za-km-z]{100,}")
SHORTEST = 20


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
        self.rpcport = free_port()
        self.samples = []  # (label, bytes): command lines and environments, kept in memory only

    def start(self):
        # The backup below is outside the datadir; until the launcher hands the opened file to the wallet (SE-053),
        # that call needs the file system left as it was (`-rbwallowfs`).
        args = [str(self.bindir / "rbw-launcher"), f"-datadir={self.datadir}", "-regtest", "-server=1",
                f"-rpcport={self.rpcport}", f"-port={free_port()}", "-debug=1",
                "-fallbackfee=0.0002", "-keypool=20", "-rbwallowfs"]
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
        """The command line and environment of every process running one of our binaries."""
        ours = str(self.bindir.resolve())
        for proc in Path("/proc").iterdir():
            if not proc.name.isdigit():
                continue
            try:
                exe = os.readlink(proc / "exe")
                if not exe.startswith(ours):
                    continue
                name = Path(exe).name
                self.samples.append((f"cmdline of {name} ({when})", (proc / "cmdline").read_bytes()))
                self.samples.append((f"environment of {name} ({when})", (proc / "environ").read_bytes()))
            except OSError:
                continue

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

    sources = []
    for path in sorted(workdir.rglob("*")):
        if not path.is_file() or path.name == "canary.backup":
            continue
        data = path.read_bytes()
        if data.startswith(SQLITE):
            continue
        sources.append((str(path.relative_to(workdir)), data))
    for pattern in ("core", "core.*"):
        for path in Path.cwd().glob(pattern):
            sources.append((f"core dump {path.name}", path.read_bytes()))
    sources += stack.samples
    hits = scan(sources, canaries)

    kinds = {}
    for kind in canaries.values():
        kinds[kind] = kinds.get(kind, 0) + 1
    print(f"CHECK canaries known: {sum(kinds.values())} ({', '.join(f'{n} {k}' for k, n in sorted(kinds.items()))})")
    print(f"CHECK sources scanned: {len(sources)} ({sum(len(d) for _, d in sources)} bytes)")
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
