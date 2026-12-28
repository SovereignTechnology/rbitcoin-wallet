#!/usr/bin/env python3
"""Record the pinned Bitcoin Core release's RPC help, byte for byte.

    record_core_rpc.py --bindir DIR [--emit]

The first probe run (conformance/probes/core-32.1/probe.py) passed every help text and the OpenRPC document
through its key-masking filter, which also hit ordinary words and Core's public examples: 40 of the 176 help
texts are not the binary's bytes there. Help text is a constant compiled into the binary; it holds no key of
ours, so it is recorded here as it is:

    rpc-help.json               {"listing", "categories", "help": {method: text}}, the layout of the probe's
                                help.json
    rpc-openrpc.json            the `getopenrpcinfo` result, keys in the order Core wrote them
    rpc-help-conversions.json   the result of `help dump_all_command_conversions`

Runs ONLY in a throwaway VM: it starts the downloaded `bitcoind` on regtest in a scratch datadir, with no
P2P listener and no outbound connections, asks for help and stops it. No wallet is created.
`--emit` prints the files, gzip and base64, between marker lines for conformance/tools/extract_summary.py. The exit
status is 1 when Core gave no conversion table; the rest comes out still.
"""

import argparse
import base64
import gzip
import http.client
import json
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
# The method names of the hidden category come from the first probe run; `help` does not list them.
PROBE_HELP = HERE.parent / "probes" / "core-32.1" / "results" / "help.json"
RPCPORT = 18777
BEGIN, END = "=== RBW-TEXTS-BEGIN ===", "=== RBW-TEXTS-END ==="


class Node:
    def __init__(self, bitcoind, datadir):
        self.datadir = datadir
        self.proc = subprocess.Popen(
            [str(bitcoind), "-regtest", f"-datadir={datadir}", f"-rpcport={RPCPORT}", "-listen=0", "-connect=0",
             "-server=1"],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    def raw(self, method, params):
        """The reply body of one call, as bytes."""
        cookie = (Path(self.datadir) / "regtest" / ".cookie").read_text()
        conn = http.client.HTTPConnection("127.0.0.1", RPCPORT, timeout=60)
        body = json.dumps({"jsonrpc": "1.0", "id": 1, "method": method, "params": params})
        conn.request("POST", "/", body, {"Authorization": "Basic " + base64.b64encode(cookie.encode()).decode()})
        response = conn.getresponse()
        data = response.read()
        conn.close()
        return response.status, data

    def call(self, method, params=()):
        status, data = self.raw(method, list(params))
        reply = json.loads(data)
        if reply.get("error") is not None:
            raise RuntimeError(f"{method}: HTTP {status}, error code {reply['error'].get('code')}")
        return reply["result"]

    def wait_ready(self):
        deadline = time.time() + 120
        while time.time() < deadline:
            if self.proc.poll() is not None:
                raise RuntimeError(f"bitcoind exited with {self.proc.returncode}")
            try:
                self.call("getblockcount")
                return
            except (OSError, RuntimeError, ValueError):
                time.sleep(0.5)
        raise RuntimeError("bitcoind did not answer within 120 s")

    def stop(self):
        try:
            self.call("stop")
            self.proc.wait(timeout=120)
        except (OSError, RuntimeError, ValueError, subprocess.TimeoutExpired):
            self.proc.kill()


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--bindir", required=True, type=Path)
    ap.add_argument("--emit", action="store_true")
    args = ap.parse_args()

    hidden = json.loads(PROBE_HELP.read_text(encoding="utf-8"))["categories"]["hidden"]
    datadir = tempfile.mkdtemp(prefix="rbw-rpc-")
    node = Node(args.bindir / "bitcoind", datadir)
    try:
        node.wait_ready()
        listing = node.call("help")
        categories, current = {}, None
        for line in listing.splitlines():
            if line.startswith("== "):
                current = line.strip("= ").strip()
                categories[current] = []
            elif line.strip() and current:
                categories[current].append(line.split()[0])
        categories["hidden"] = hidden
        texts = {}
        for names in categories.values():
            for name in names:
                texts[name] = node.call("help", [name])
        # The OpenRPC document is kept as Core serialized it: Python keeps the key order of what it parses.
        openrpc = node.call("getopenrpcinfo")
        try:
            conversions = node.call("help", ["dump_all_command_conversions"])
        except RuntimeError as exc:
            conversions = {"error": str(exc)}
    finally:
        node.stop()
        shutil.rmtree(datadir, ignore_errors=True)

    files = {
        "rpc-help.json": json.dumps({"listing": listing, "categories": categories, "help": texts},
                                    indent=1, sort_keys=True) + "\n",
        "rpc-openrpc.json": json.dumps(openrpc, indent=1) + "\n",
        "rpc-help-conversions.json": json.dumps(conversions, indent=1) + "\n",
    }
    # The table is a list. When `help` does not know the command, it says so in a text and gives no error.
    recorded = isinstance(conversions, list)
    table = f"list of {len(conversions)}" if recorded else f"NOT recorded: {conversions}"
    print(f"rpc help: {len(texts)} methods in {len(categories)} categories;"
          f" openrpc: {len(openrpc.get('methods', [])) if isinstance(openrpc, dict) else '?'} methods;"
          f" conversions: {table}")
    if args.emit:
        blob = base64.encodebytes(gzip.compress(json.dumps(files, sort_keys=True).encode(), mtime=0)).decode()
        print(BEGIN)
        print(blob, end="")
        print(END, flush=True)
    return 0 if recorded else 1


if __name__ == "__main__":
    sys.exit(main())
