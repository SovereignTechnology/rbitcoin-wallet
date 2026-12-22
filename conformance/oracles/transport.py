#!/usr/bin/env python3
"""The probes of spec/01 section 8: what Bitcoin Core 32.1 answers on the wire where its source alone did not settle it,
and whether ours answers the same. Node 0 is ours, node 1 the 32.1 release.

It is `probes.py` for the transport: a probe is a function that does something to a node and returns what it saw, first
on Core and then on ours, and the two are held against each other. What Core did is a line `NOTE probe {...}`, which

    store_probes.py LOG --into transport

puts into `conformance/probes/core-32.1/results/transport.json`.

Requests are written and replies read as bytes, because what is asked is what an HTTP library hides: the order and the
spelling of headers, a body that should not be there, whether the connection stays open. That is asked with a second
request on the same connection, and not with a pause. No reply's date, key, address or hash is in a fact; the
credentials are throwaway ones and in none either.

Run by conformance/harness/run_oracle.py with Core's framework on the path, never on a workstation.
"""
import base64
import hashlib
import hmac
import json
import re
import select
import signal
import socket
import subprocess
import time
from pathlib import Path

from test_framework.util import rpc_port

from probes import OUR_NAME, ProbesTest

PASSWORD, SALT = "throwaway", "0a1b2c3d"
DATE = re.compile(r"^Date: (Mon|Tue|Wed|Thu|Fri|Sat|Sun), \d\d [A-Z][a-z]{2} \d{4} \d\d:\d\d:\d\d GMT$")
MAX_BODY = 32 * 1024 * 1024
# A call whose answer is the same on every chain of a kind, whatever was done to it before.
CALL = '{"id":1,"method":"getblockhash","params":[0]}'


def rpcauth(user, upper=False):
    """An `-rpcauth` for the throwaway password."""
    digest = hmac.new(SALT.encode(), PASSWORD.encode(), hashlib.sha256).hexdigest()
    return f"-rpcauth={user}:{SALT}${digest.upper() if upper else digest}"


def basic(user, password=PASSWORD):
    return "Basic " + base64.b64encode(f"{user}:{password}".encode()).decode()


def post(body, authorization, *, method="POST", target="/", version="1.1", headers=(), length=None):
    """A request as bytes. `length` is what `Content-Length` says when it is not the body's."""
    body = body.encode()
    lines = [f"{method} {target} HTTP/{version}", "Host: 127.0.0.1"]
    if authorization:
        lines.append(f"Authorization: {authorization}")
    lines += [*headers, f"Content-Length: {len(body) if length is None else length}"]
    return "\r\n".join(lines).encode() + b"\r\n\r\n" + body


class Wire:
    """One connection to a node's RPC server."""

    def __init__(self, node, host="127.0.0.1"):
        self.sock = socket.create_connection((host, rpc_port(node.index)), timeout=60)
        self.rest = b""

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.sock.close()

    def send(self, data):
        self.sock.sendall(data)

    def more(self):
        """Reads once; whether there was something."""
        try:
            piece = self.sock.recv(65536)
        except ConnectionResetError:
            piece = b""
        self.rest += piece
        return bool(piece)

    def quiet(self, seconds):
        """Whether nothing comes for so long, not even the end."""
        return not select.select([self.sock], [], [], seconds)[0]

    def reply(self, to_head=False):
        """The next reply: its first line, its headers as they came, its body. None when the connection ends before."""
        while b"\r\n\r\n" not in self.rest:
            if not self.more():
                return None
        block, self.rest = self.rest.split(b"\r\n\r\n", 1)
        first, *headers = block.decode("latin-1").split("\r\n")
        lengths = [int(line.split(":")[1]) for line in headers if line.lower().startswith("content-length:")]
        if to_head:
            # Whether a body follows is the question, so what comes in a second is it.
            while not self.quiet(1) and self.more():
                pass
            body, self.rest = self.rest, b""
        elif lengths:
            while len(self.rest) < lengths[0] and self.more():
                pass
            body, self.rest = self.rest[:lengths[0]], self.rest[lengths[0]:]
        elif first.split(" ")[1] == "204":
            body = b""
        else:
            while self.more():
                pass
            body, self.rest = self.rest, b""
        return {"first": first, "headers": headers, "body": body.decode("utf-8", "replace")}

    def stays(self, authorization):
        """Whether the connection goes on after a reply: it is not closed, and a second request is answered. Core closes
        a moment after the reply and may still answer what comes in between."""
        if not self.quiet(0.5) and not self.more():
            return False
        try:
            self.send(post(CALL, authorization))
            return self.reply() is not None
        except (BrokenPipeError, ConnectionResetError):
            return False


class TransportTest(ProbesTest):
    def set_test_params(self):
        super().set_test_params()

    # -- what a probe is written with ----------------------------------------------------------------------------

    def cookie(self, node):
        user, password = (node.datadir_path / "regtest" / ".cookie").read_text().split(":")
        return basic(user, password)

    def fact(self, reply):
        """A reply without what differs from call to call."""
        if reply is None:
            return "closed without a reply"
        headers = ["Date: <RFC 1123>" if DATE.match(line) else self.clean(line) for line in reply["headers"]]
        return {"first": reply["first"], "headers": headers, "body": self.clean(reply["body"])}

    def short(self, reply):
        """Its status and its body."""
        if reply is None:
            return "closed without a reply"
        return f"{reply['first'].split(' ')[1]} {self.clean(reply['body'])}".rstrip("\n")

    def one(self, node, data, to_head=False):
        """One request on a connection of its own."""
        with Wire(node) as wire:
            wire.send(data)
            return wire.reply(to_head)

    def grid(self, node, bodies, target="/"):
        """What each body is answered with."""
        authorization = self.cookie(node)
        return {body: self.short(self.one(node, post(body, authorization, target=target))) for body in bodies}

    def error(self, reply):
        """The status, code and text of an error; the text of a method's help by its beginning and a digest."""
        status = reply["first"].split(" ")[1]
        error = json.loads(reply["body"])["error"]
        if error is None:
            return f"{status} no error"
        text = self.clean(error["message"])
        if len(text) > 200:
            text = f"{text[:80]!r}, sha256 {hashlib.sha256(text.encode()).hexdigest()[:16]}"
        return f"{status} {error['code']} {text}"

    # -- HTTP ----------------------------------------------------------------------------------------------------

    def outsider(self, node):
        """A request from an address that is not allowed."""
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as asked:
            # Sends nothing: the kernel says which address it would send from.
            asked.connect(("192.0.2.1", 9))
            own = asked.getsockname()[0]
        assert not own.startswith("127."), "the guest has no address but the loopback one"
        self.again(node, "-rpcbind=0.0.0.0", "-rpcallowip=127.0.0.1")
        authorization = self.cookie(node)
        allowed = self.one(node, post(CALL, authorization))
        got = b""
        with Wire(node, own) as wire:
            try:
                wire.send(post(CALL, authorization))
                while wire.more():
                    pass
                got = wire.rest
            except (BrokenPipeError, ConnectionResetError):
                pass
        return {"an allowed address": self.short(allowed), "bytes for another": len(got)}

    def header_case(self, node):
        authorization, out = self.cookie(node), {}
        body = CALL.encode()
        for name in ("Authorization", "authorization", "AUTHORIZATION", "aUTHORIZATION"):
            out[name] = self.short(self.one(node, post(CALL, None, headers=[f"{name}: {authorization}"])))
        for name in ("content-length", "CONTENT-LENGTH"):
            lines = ["POST / HTTP/1.1", f"Authorization: {authorization}", f"{name}: {len(body)}"]
            out[name] = self.short(self.one(node, "\r\n".join(lines).encode() + b"\r\n\r\n" + body))
        for scheme in ("basic", "BASIC"):
            other = authorization.replace("Basic", scheme)
            out[f"the scheme {scheme}"] = self.short(self.one(node, post(CALL, other)))
        return out

    def methods(self, node):
        authorization, out = self.cookie(node), {}
        for method in ("HEAD", "GET", "PUT", "DELETE", "post"):
            for target in ("/", "/wallet/x", "/nowhere"):
                for who, header in (("", authorization), (" without credentials", None)):
                    data = post("", header, method=method, target=target)
                    out[f"{method} {target}{who}"] = self.fact(self.one(node, data, to_head=method == "HEAD"))
        return out

    def targets(self, node):
        authorization, out = self.cookie(node), {}
        for target in ("/", "/wallet", "/?x", "//", "http://127.0.0.1/", "/wallet/", "/wallet//", "/wallet/?x",
                       "/wallet/none", "/wallets/", "/Wallet/", "/%2F", "*"):
            out[target] = self.short(self.one(node, post(CALL, authorization, target=target)))
        return out

    def every_reply(self, node):
        """Each kind of reply there is, with its headers in their order, and whether the connection is kept."""
        self.again(node, rpcauth("limited"), "-rpcwhitelist=limited:uptime", "-rpcwhitelistdefault=0")
        good, out = self.cookie(node), {}
        requests = {
            "200": dict(body=CALL, authorization=good),
            "204": dict(body='{"jsonrpc":"2.0","method":"getblockhash","params":[0]}', authorization=good),
            "400 of the envelope": dict(body='{"id":1}', authorization=good),
            "401 without credentials": dict(body=CALL, authorization=None),
            "401 for a wrong password": dict(body=CALL, authorization=basic("limited", "wrong")),
            "401 for no Base64": dict(body=CALL, authorization="Basic ???"),
            "401 for another scheme": dict(body=CALL, authorization="Bearer x"),
            "403": dict(body=CALL, authorization=basic("limited")),
            "404 for a method": dict(body='{"id":1,"method":"nosuchmethod"}', authorization=good),
            "404 for a path": dict(body=CALL, authorization=good, target="/nowhere"),
            "405": dict(body="", authorization=good, method="GET"),
            "405 for an unknown method": dict(body="", authorization=good, method="BREW"),
            "413": dict(body="", authorization=good, length=MAX_BODY + 1),
            "500": dict(body="{", authorization=good),
        }
        for version in ("1.1", "1.0"):
            for name, request in requests.items():
                with Wire(node) as wire:
                    wire.send(post(version=version, **request))
                    reply = self.fact(wire.reply())
                    out[f"{version} {name}"] = {"reply": reply, "stays": wire.stays(good)}
        # What is no request line is answered in one attempt, so that the reply can be lost (spec/01 TR-003). Alone on
        # its connection it is not.
        out["400 of the request line"] = self.fact(self.one(node, b"POST /\r\n\r\n"))
        return out

    def full_queue(self, node):
        """The reply that is made when no worker is free and the queue is full."""
        self.again(node, "-rpcthreads=1", "-rpcworkqueue=1")
        good = self.cookie(node)
        with Wire(node) as runs, Wire(node) as waits, Wire(node) as refused:
            runs.send(post('{"id":1,"method":"waitfornewblock","params":[4000]}', good))
            time.sleep(1)
            waits.send(post(CALL, good))
            time.sleep(1)
            refused.send(post(CALL, good))
            reply = self.fact(refused.reply())
            return {"refused": reply, "waited": self.short(waits.reply()), "refused stays": refused.stays(good),
                    "ran": runs.reply()["first"]}

    def persistence(self, node):
        good, out = self.cookie(node), {}
        for version in ("1.0", "1.1", "1.9"):
            for value in (None, "keep-alive", "Keep-Alive", "close", "CLOSE", "keep-alive, Upgrade"):
                with Wire(node) as wire:
                    headers = [f"Connection: {value}"] if value else []
                    wire.send(post(CALL, good, version=version, headers=headers))
                    reply = self.fact(wire.reply())
                    names = [line for line in reply["headers"] if line.startswith(("Connection", "Content-Length"))]
                    out[f"{version}, Connection: {value}"] = {"first": reply["first"], "headers": names,
                                                              "stays": wire.stays(good)}
        return out

    def after_stop(self, node):
        """A request on a connection that was there when the server began to stop."""
        good = self.cookie(node)
        with Wire(node) as stops, Wire(node) as late:
            stops.send(post('{"id":1,"method":"stop","params":[3000]}', good))
            time.sleep(1.5)
            late.send(post(CALL, good))
            out = {"late": self.fact(late.reply()), "stop": self.short(stops.reply())}
        out["exit status"] = node.process.wait(120)
        return out

    def judge_after_stop(self, ours, core):
        """Ours answers `stop` first and stops then, so a request during its `wait` is still served (spec/01 §5)."""
        problems = [f"{key}: ours {ours[key]}, Core {core[key]}" for key in ("exit status",) if ours[key] != core[key]]
        if ours["stop"].replace(OUR_NAME, "Bitcoin Core") != core["stop"]:
            problems.append(f"stop: ours {ours['stop']}, Core {core['stop']}")
        if ours["late"] != core["late"] and not ours["late"]["first"].endswith(" 200 OK"):
            problems.append(f"late: ours {ours['late']}, Core {core['late']}")
        return problems

    def upper_hash(self, node):
        self.again(node, rpcauth("lower"), rpcauth("upper", upper=True))
        return {user: self.short(self.one(node, post(CALL, basic(user)))) for user in ("lower", "upper")}

    def cookie_files(self, node):
        """Where the cookie of each chain is, what it looks like, and that it goes with the program."""
        out = {}
        with socket.socket() as free:
            free.bind(("127.0.0.1", 0))
            port = free.getsockname()[1]
        for chain in ("main", "test", "testnet4", "signet", "regtest"):
            folder = Path(self.options.tmpdir) / "chains" / f"{node.index}-{chain}"
            folder.mkdir(parents=True)
            process = subprocess.Popen(
                [*node.binaries.node_argv(), f"-datadir={folder}", f"-chain={chain}", f"-rpcport={port}", "-listen=0",
                 "-connect=0", "-dnsseed=0", "-fixedseeds=0", "-listenonion=0", "-natpmp=0", "-printtoconsole=0"],
                stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
            deadline, found = time.time() + 120, []
            while not found and process.poll() is None and time.time() < deadline:
                time.sleep(0.05)
                found = list(folder.rglob(".cookie"))
            if found:
                text = found[0].read_text()
                shape = "as known" if re.fullmatch(r"__cookie__:[0-9a-f]{64}", text) else "another"
                out[chain] = {"path": str(found[0].relative_to(folder)), "shape": shape,
                              "mode": oct(found[0].stat().st_mode & 0o777)}
                process.send_signal(signal.SIGTERM)
            else:
                process.kill()
                out[chain] = {"path": "none"}
            _, errors = process.communicate(timeout=300)
            # How much room there is for the blocks is the machine's.
            errors = "".join(line for line in errors.splitlines(True) if not line.startswith("Warning: Disk space for"))
            out[chain] |= {"exit status": process.returncode, "stderr": self.clean(errors)[:300],
                           "left behind": len(list(folder.rglob(".cookie")))}
        return out

    def judge_chains(self, ours, core):
        """Our build for these tests refuses mainnet (spec/07 LA-140); the other chains are to be as Core has them."""
        problems = [f"{chain}: ours {ours[chain]}, Core {core[chain]}" for chain in core
                    if chain != "main" and ours[chain] != core[chain]]
        if "does not run on mainnet" not in ours["main"]["stderr"]:
            problems.append(f"main: {ours['main']}")
        return problems

    # -- JSON-RPC ------------------------------------------------------------------------------------------------

    def envelopes(self, node):
        params = '"params":[0]'
        bodies = ["", "{", "{}", '{"id":1}', '{"id":1,"method":null}', '{"id":1,"method":5}', '{"method":5}',
                  '{"id":1,"method":"getblockhash","params":1}', '{"id":1,"method":"getblockhash","params":"x"}',
                  '{"id":1,"method":"getblockcount","params":5}', '{"method":"getblockhash","params":true}']
        for version in ("null", '"1.0"', '"1.1"', '"2.1"', '""', "2", "2.0", "[]"):
            bodies.append(f'{{"jsonrpc":{version},"id":1,"method":"getblockhash",{params}}}')
            bodies.append(f'{{"jsonrpc":{version},"method":"getblockhash",{params}}}')
        for number in ("null", '"a"', "1.50", "-0", "1e2", '{"b":[1]}', "[]", "false"):
            bodies.append(f'{{"id":{number},"method":"getblockhash",{params}}}')
            bodies.append(f'{{"jsonrpc":"2.0","id":{number},"method":"getblockhash",{params}}}')
        return self.grid(node, bodies)

    def version_2_errors(self, node):
        return self.grid(node, [
            '{"jsonrpc":"2.0","id":1}', '{"jsonrpc":"2.0","id":1,"method":5}',
            '{"jsonrpc":"2.0","id":1,"method":"x","params":1}', '{"jsonrpc":"2.0","id":1,"method":"nosuchmethod"}',
            '{"jsonrpc":"2.0","id":1,"method":"getblockhash","params":[-1]}'])

    def notification_errors(self, node):
        return self.grid(node, [
            '{"jsonrpc":"2.0"}', '{"jsonrpc":"2.0","method":5}', '{"jsonrpc":"2.0","method":"x","params":1}',
            '{"jsonrpc":"2.0","method":"nosuchmethod"}', '{"jsonrpc":"2.0","method":"getblockhash","params":[-1]}'])

    def scalars(self, node):
        return self.grid(node, ["1", '"x"', "null", "true"])

    def stale_ids(self, node):
        call = '"method":"getblockhash","params":[0]'
        return self.grid(node, [
            "[5]", f'[{{"id":7,{call}}},5]', f'[{{"jsonrpc":"2.0","id":7,{call}}},5]',
            f'[{{"id":7,{call}}},5,null,[]]',
            '[{"jsonrpc":"2.0","id":8,"method":5},5]', '[{"jsonrpc":"3.0","id":9},5]',
            f'[{{"id":7,{call}}},{{}},5]'])

    def after_notifications(self, node):
        told = '{"jsonrpc":"2.0","method":"getblockhash","params":[0]}'
        return self.grid(node, ["[]", f"[{told}]", f"[{told},5]", f"[{told},5,{CALL}]", f"[{CALL},{told},5]"])

    def mixed_batch(self, node):
        """One batch whose items are answered by the wallet, by the node and by neither, and what each saw of the ones
        before it."""
        name, wallet = self.make(node, "mixed")
        address = wallet.getnewaddress()
        items = [("getbalance", []), ("getblockhash", [0]), ("listlabels", []), ("setlabel", [address, "first"]),
                 ("nosuchmethod", []), ("listlabels", []), ("getblockhash", [-1]), ("setlabel", [address, "second"]),
                 ("validateaddress", ["x"]), ("listlabels", []), ("echo", ["last"])]
        batch = [{"id": number, "method": method, "params": params} for number, (method, params) in enumerate(items)]
        # The same as version 2, with one item nobody waits for in the middle.
        second = [{"jsonrpc": "2.0", **item} for item in batch]
        del second[7]["id"]
        good, out = self.cookie(node), {}
        for version, body in (("1", batch), ("2", second)):
            reply = self.one(node, post(json.dumps(body), good, target=f"/wallet/{name}"))
            out[f"version {version}"] = self.short(reply)
            wallet.setlabel(address, "")
        return out

    def old_getinfo(self, node):
        return self.grid(node, ['{"id":1,"method":"getinfo"}', '{"jsonrpc":"2.0","id":1,"method":"getinfo"}'])

    def limited_batches(self, node):
        self.again(node, rpcauth("limited"), "-rpcwhitelist=limited:getblockhash", "-rpcwhitelistdefault=0")
        bodies = ['[{"id":1,"params":[]}]', '[{"id":1,"method":null}]', '[{"id":1,"method":5}]', "[5]", "[]",
                  f"[{CALL}]",
                  f'[{CALL},{{"id":2}}]', f"[{CALL},5]", f'[{CALL},{{"id":2,"method":"uptime"}}]',
                  '[{"id":2,"method":"uptime"},5]', '{"id":1}', '{"id":1,"method":"uptime"}',
                  '{"id":1,"method":"nosuchmethod"}', "5", "{"]
        return {body: self.short(self.one(node, post(body, basic("limited")))) for body in bodies}

    def in_warmup(self, node):
        """Calls while the server is up and the program is not. Asked on one connection at once, between two calls that
        say that it was so."""
        def call(method):
            return f'{{"id":1,"method":"{method}"}}'

        asked = [("anybody", "getblockcount"), ("anybody", "nosuchmethod"), ("anybody", "help"), ("anybody", "stop"),
                 ("limited", "getblockcount"), ("limited", "uptime"), ("limited", "nosuchmethod"),
                 ("anybody", "getblockcount")]
        # Core is up within a few milliseconds of its server; with wallets to load it is not.
        wallets = [self.make(node, f"slow{number}")[0] for number in range(20)]
        for _ in range(10):
            if self.alive(node):
                self.stop_node(node.index)
            elif node.running:
                self.ended(node)
            node.start([*self.extra_args[node.index], rpcauth("anybody"), rpcauth("limited"),
                        "-rpcwhitelist=limited:uptime", "-rpcwhitelistdefault=0",
                        *(f"-wallet={name}" for name in wallets)])
            node.changed, deadline, wire = True, time.time() + 60, None
            while wire is None and time.time() < deadline:
                try:
                    wire = Wire(node)
                except OSError:
                    time.sleep(0.001)
            with wire:
                wire.send(b"".join(post(call(method), basic(user)) for user, method in asked))
                replies = [wire.reply() for _ in asked]
            if self.process_ends(node):
                continue
            node.wait_for_rpc_connection()
            if all(reply and '"code":-28' in reply["body"] for reply in (replies[0], replies[-1])):
                # Which text the server is at is chance.
                return {f"{user}: {method}": re.sub(r'("code":-28,"message":)"[^"]*"', r'\1"<status>"',
                                                    self.short(reply))
                        for (user, method), reply in list(zip(asked, replies))[1:-1]}
        raise AssertionError("no start was slow enough to be asked in")

    def process_ends(self, node):
        """Whether `stop` was obeyed, because the program was up already."""
        try:
            node.process.wait(3)
        except subprocess.TimeoutExpired:
            return False
        return True

    def long_call(self, node):
        good = self.cookie(node)
        with Wire(node) as first, Wire(node) as second:
            first.send(post('{"id":1,"method":"waitfornewblock","params":[3000]}', good))
            time.sleep(0.5)
            second.send(post(CALL, good))
            answer = self.short(second.reply())
            waits = first.quiet(0.2)
            return {"the second call": answer, "the first still waits": waits, "the first": first.reply()["first"]}

    def trailing_nulls(self, node):
        name, _ = self.make(node, "nulls")
        good, out = self.cookie(node), {}
        for method, params in (("getnewaddress", "[null,null]"), ("getnewaddress", "[null,null,null]"),
                               ("getblockhash", "[0,null]"), ("getblockhash", "[0]"), ("getblockhash", "[null]"),
                               ("getblockhash", "[]"), ("getbalance", "[null,null,null,null]"),
                               ("getbalance", "[null,null,null,null,null]")):
            body = f'{{"id":1,"method":"{method}","params":{params}}}'
            out[f"{method} {params}"] = self.error(self.one(node, post(body, good, target=f"/wallet/{name}")))
        return out

    def amounts(self, node):
        """How an amount is read, by what `sendtoaddress` says of a wallet that has nothing."""
        name, wallet = self.make(node, "amounts")
        good, address, out = self.cookie(node), wallet.getnewaddress(), {}
        numbers = ["1", "0", "-0", "-1", "0.1", "1.0", "0.00000001", "0.000000010", "0.000000001", "0.123456789",
                   "1e-8", "1e-9", "10e-9", "1E+2", "1e2", "1e0", "0e5", "1e10", "1e-100", "1e99999", "21000000",
                   "21000000.0", "21000000.00000001", "21000001", "92233720368.54775807", "92233720368.54775808",
                   "99999999999999999999", "01", "00.1", ".5", "5.", "+1", "1.", "1e", "0x1", "NaN", "- 1"]
        strings = [f'"{text}"' for text in (*numbers, "", " 1", "1 ", "1,0", "1_0", "one", "1\\u0000")]
        for text in (*numbers, *strings, "null", "true", "[]", "{}", "[1]"):
            body = f'{{"id":1,"method":"sendtoaddress","params":["{address}",{text}]}}'
            out[text] = self.error(self.one(node, post(body, good, target=f"/wallet/{name}")))
        return out

    # -- the run ---------------------------------------------------------------------------------------------------

    def run_test(self):
        self.begin()
        self.probe("header-name-case", self.header_case)
        self.probe("head-put-405", self.methods)
        self.probe("path-edge-cases", self.targets)
        self.probe("http10-keepalive", self.persistence)
        self.probe("top-level-scalar", self.scalars)
        self.probe("envelope-errors", self.envelopes)
        self.probe("v2-envelope-error-status", self.version_2_errors)
        self.probe("v2-notification-envelope-error", self.notification_errors)
        self.probe("batch-stale-id", self.stale_ids)
        self.probe("batch-nonobject-after-notification", self.after_notifications)
        self.probe("mixed-owner-batch", self.mixed_batch)
        self.probe("getinfo-32601", self.old_getinfo)
        self.probe("concurrent-long-call", self.long_call)
        self.probe("null-trailing-positional-count", self.trailing_nulls)
        self.probe("amount-parse-grid", self.amounts)
        self.probe("response-headers", self.every_reply)
        self.probe("full-queue-503", self.full_queue)
        self.probe("rpcauth-uppercase-hex", self.upper_hash)
        self.probe("whitelist-batch-missing-method", self.limited_batches)
        self.probe("warmup-unknown-method", self.in_warmup)
        self.probe("rpcallowip-reject", self.outsider)
        self.probe("shutdown-503", self.after_stop, judge=self.judge_after_stop)
        self.probe("cookie-path-per-chain", self.cookie_files, judge=self.judge_chains)
        self.finish()


if __name__ == "__main__":
    TransportTest(__file__).main()
