#!/usr/bin/env python3
"""Facts about the pinned Bitcoin Core release that the spec depends on.

Runs ONLY inside a throwaway VM (kata-run). It downloads the pinned release by sha256, runs it
on regtest with throwaway keys, and records STRUCTURE: method names, help text, field names,
status codes, record types, lengths, booleans. It never prints key bytes; descriptor strings
are masked before they are recorded.

Output: one gzip tar, base64, between the BEGIN/END markers on stdout.
"""
import base64
import hashlib
import http.client
import io
import json
import os
import re
import shutil
import sqlite3
import subprocess
import sys
import tarfile
import time
import traceback
import urllib.request

PIN_VERSION = "32.1"
PIN_URL = "https://bitcoincore.org/bin/bitcoin-core-32.1/bitcoin-32.1-x86_64-linux-gnu.tar.gz"
# Same pin as rbitcoin scripts/core-functional/inventory.toml [[release.linux]] x86_64.
PIN_SHA256 = "61545c17c3120fb7412f896d248b11993af04ec8817aad3649c55b2afb044963"

HIDDEN = ("addconnection addpeeraddress echo echoipc echojson estimaterawfee generate generateblock "
          "generatetoaddress generatetodescriptor getmempoolfeeratediagram getorphantxs getrawaddrman "
          "invalidateblock mockscheduler reconsiderblock sendmsgtopeer setmocktime "
          "syncwithvalidationinterfacequeue").split()

WORK = "/tmp/rbw-probe"
DATADIR = WORK + "/datadir"
RPCPORT = 18555
R = {"pin": {"version": PIN_VERSION, "url": PIN_URL, "sha256": PIN_SHA256}, "errors": {}}
HELP = {}
OPENRPC = None


def log(msg):
    print("probe: " + msg, flush=True)


PARTIAL = {}


def probe(name, fn):
    PARTIAL.clear()
    try:
        R[name] = fn()
    except Exception as exc:  # every probe is independent
        R["errors"][name] = "".join(traceback.format_exception_only(type(exc), exc)).strip()[:600]
        if PARTIAL:
            R[name + "_partial"] = dict(PARTIAL)
        log(f"FAILED {name}: {R['errors'][name][:200]}")


def mask(text):
    """Remove anything key-shaped from a descriptor or address string, keep its punctuation."""
    text = re.sub(r"\b(bcrt|tb|bc)1[0-9a-z]{20,}", "<addr>", text)
    text = re.sub(r"\[[0-9a-f]{8}", "[<fpr>", text)
    text = re.sub(r"[1-9A-HJ-NP-Za-km-z]{24,}", "<KEY>", text)
    text = re.sub(r"\b[0-9a-f]{64,}\b", "<HEX>", text)
    text = re.sub(r"#[0-9a-z]{8}", "#<chk>", text)
    return text


def mask_tree(obj):
    if isinstance(obj, dict):
        return {k: mask_tree(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [mask_tree(v) for v in obj]
    return mask(obj) if isinstance(obj, str) else obj


def shape(obj, depth=4):
    """Field names and types only."""
    if isinstance(obj, dict):
        if depth == 0:
            return "object"
        return {k: shape(v, depth - 1) for k, v in sorted(obj.items())}
    if isinstance(obj, list):
        if not obj:
            return []
        return [shape(obj[0], depth - 1)] if depth else "array"
    if obj is None:
        return "null"
    return type(obj).__name__


# ---------------------------------------------------------------- release
def fetch_core():
    os.makedirs(WORK, exist_ok=True)
    tgz = WORK + "/core.tar.gz"
    with urllib.request.urlopen(PIN_URL, timeout=300) as resp, open(tgz, "wb") as out:
        shutil.copyfileobj(resp, out)
    digest = hashlib.sha256(open(tgz, "rb").read()).hexdigest()
    if digest != PIN_SHA256:
        raise SystemExit(f"sha256 mismatch: got {digest}")
    with tarfile.open(tgz) as tar:
        try:
            tar.extractall(WORK + "/core", filter="data")
        except TypeError:
            tar.extractall(WORK + "/core")
    layout, found = [], {}
    for base, _dirs, files in os.walk(WORK + "/core"):
        for name in files:
            rel = os.path.relpath(os.path.join(base, name), WORK + "/core")
            if "/bin/" in "/" + rel or "/libexec/" in "/" + rel:
                layout.append(rel)
            if name in ("bitcoind", "bitcoin-cli", "bitcoin-wallet", "bitcoin") and name not in found:
                found[name] = os.path.join(base, name)
    R["tarball_layout"] = sorted(layout)
    return found


# ---------------------------------------------------------------- node control
class Node:
    def __init__(self, bins):
        self.bins = bins
        self.proc = None

    def start(self, extra=()):
        os.makedirs(DATADIR, exist_ok=True)
        args = [self.bins["bitcoind"], "-regtest", f"-datadir={DATADIR}", f"-rpcport={RPCPORT}",
                "-listen=0", "-fallbackfee=0.0002", "-server=1"] + list(extra)
        self.proc = subprocess.Popen(args, stdout=open(WORK + "/stdout.log", "ab"), stderr=subprocess.STDOUT)
        deadline = time.time() + 120
        last = None
        while time.time() < deadline:
            if self.proc.poll() is not None:
                raise RuntimeError(f"bitcoind exited {self.proc.returncode}")
            try:
                status, _h, body, _ms = raw(body=req("getblockcount"))
                if status == 200:
                    return
                last = body[:120]
                samples = R.setdefault("warmup_samples", [])
                sample = {"http": status, "body": body[:200]}
                if sample not in samples and len(samples) < 6:
                    samples.append(sample)
            except Exception as exc:
                last = repr(exc)
            time.sleep(0.5)
        raise RuntimeError(f"bitcoind not ready: {last}")

    def stop(self):
        if self.proc is None:
            return None
        try:
            out = call("stop")
        except Exception as exc:
            out = repr(exc)
        try:
            self.proc.wait(timeout=120)
        except subprocess.TimeoutExpired:
            self.proc.kill()
        self.proc = None
        return out


def cookie():
    return open(DATADIR + "/regtest/.cookie").read()


def req(method, params=None, jsonrpc=None, rid=1):
    obj = {"method": method, "params": [] if params is None else params}
    if rid is not None:
        obj["id"] = rid
    if jsonrpc:
        obj["jsonrpc"] = jsonrpc
    return json.dumps(obj).encode()


def raw(method="POST", path="/", body=b"", auth=True, timeout=600):
    headers = {"Content-Type": "application/json"}
    if auth is True:
        headers["Authorization"] = "Basic " + base64.b64encode(cookie().encode()).decode()
    elif auth == "bad":
        headers["Authorization"] = "Basic " + base64.b64encode(b"__cookie__:wrong").decode()
    conn = http.client.HTTPConnection("127.0.0.1", RPCPORT, timeout=timeout)
    start = time.time()
    conn.request(method, path, body=body, headers=headers)
    resp = conn.getresponse()
    data = resp.read()
    elapsed = int((time.time() - start) * 1000)
    hdrs = {k.lower(): v for k, v in resp.getheaders()}
    conn.close()
    return resp.status, hdrs, data.decode("utf-8", "replace"), elapsed


class RpcError(Exception):
    def __init__(self, status, err):
        super().__init__(f"HTTP {status} {err}")
        self.status, self.err = status, err


def call(method, params=None, wallet=None):
    path = "/" if wallet is None else "/wallet/" + urllib.request.quote(wallet, safe="")
    status, _h, body, _ms = raw(path=path, body=req(method, params, jsonrpc="2.0"))
    obj = json.loads(body)
    if obj.get("error"):
        raise RpcError(status, obj["error"])
    return obj["result"]


def err_of(method, params=None, wallet=None):
    """Status, code and message of a call expected to fail (JSON-RPC 1.0 envelope, as most clients use)."""
    path = "/" if wallet is None else "/wallet/" + urllib.request.quote(wallet, safe="")
    status, _h, body, _ms = raw(path=path, body=req(method, params))
    try:
        obj = json.loads(body)
        return {"http": status, "error": obj.get("error"), "result_type": type(obj.get("result")).__name__}
    except ValueError:
        return {"http": status, "body": body[:200]}


def transport_case(**kw):
    status, hdrs, body, ms = raw(**kw)
    return {"http": status, "headers": hdrs, "body": mask(body[:700]), "ms": ms}


# ---------------------------------------------------------------- probes: help and versions
def p_versions(bins):
    out = {}
    for name in ("bitcoind", "bitcoin-cli", "bitcoin-wallet"):
        if name in bins:
            text = subprocess.run([bins[name], "-version"], capture_output=True, text=True, timeout=60).stdout
            out[name] = text.splitlines()[:3]
    net = call("getnetworkinfo")
    out["getnetworkinfo"] = {k: net.get(k) for k in ("version", "subversion", "protocolversion")}
    return out


def p_help():
    listing = call("help")
    cats, cur = {}, None
    for line in listing.splitlines():
        if line.startswith("== "):
            cur = line.strip("= ").strip()
            cats[cur] = []
        elif line.strip() and cur:
            cats[cur].append(line.split()[0])
    cats["hidden"] = HIDDEN
    HELP["listing"] = mask(listing)
    HELP["categories"] = cats
    HELP["help"] = {}
    for names in cats.values():
        for name in names:
            try:
                HELP["help"][name] = mask(call("help", [name]))
            except RpcError as exc:
                HELP["help"][name] = {"error": exc.err}
    return {cat: len(names) for cat, names in cats.items()}


def p_openrpc():
    global OPENRPC
    try:
        OPENRPC = mask_tree(call("getopenrpcinfo"))
        return {"present": True, "top_keys": sorted(OPENRPC) if isinstance(OPENRPC, dict) else type(OPENRPC).__name__}
    except RpcError as exc:
        return {"present": False, "error": exc.err}


# ---------------------------------------------------------------- probes: transport
def p_transport_no_wallets():
    return {
        "wallet_rpc_root_no_wallet_v1": err_of("getwalletinfo"),
        "wallet_rpc_unknown_wallet_v1": err_of("getwalletinfo", wallet="nope"),
        "node_rpc_on_unknown_wallet_path": err_of("getblockcount", wallet="nope"),
        "listwallets_on_unknown_wallet_path": err_of("listwallets", wallet="nope"),
    }


def p_transport():
    t = {}
    t["noauth"] = transport_case(body=req("getblockcount"), auth=False)
    t["badauth"] = transport_case(body=req("getblockcount"), auth="bad")
    t["v1_ok_raw"] = transport_case(body=req("getblockcount"))
    t["v2_ok_raw"] = transport_case(body=req("getblockcount", jsonrpc="2.0"))
    t["v11_ok_raw"] = transport_case(body=req("getblockcount", jsonrpc="1.1"))
    t["v1_unknown_method"] = transport_case(body=req("nosuchmethod"))
    t["v2_unknown_method"] = transport_case(body=req("nosuchmethod", jsonrpc="2.0"))
    t["v1_type_error"] = transport_case(body=req("getblockhash", ["abc"]))
    t["v2_type_error"] = transport_case(body=req("getblockhash", ["abc"], jsonrpc="2.0"))
    t["v1_range_error"] = transport_case(body=req("getblockhash", [999999]))
    t["v2_range_error"] = transport_case(body=req("getblockhash", [999999], jsonrpc="2.0"))
    t["parse_error"] = transport_case(body=b"{")
    t["empty_body"] = transport_case(body=b"")
    t["top_level_string"] = transport_case(body=b'"x"')
    t["batch_v1_mixed"] = transport_case(body=b"[" + req("getblockcount", rid=1) + b"," + req("nosuchmethod", rid=2) + b"]")
    t["batch_v2_mixed"] = transport_case(body=b"[" + req("getblockcount", jsonrpc="2.0", rid=1) + b","
                                         + req("nosuchmethod", jsonrpc="2.0", rid=2) + b"]")
    t["batch_empty"] = transport_case(body=b"[]")
    t["batch_non_object"] = transport_case(body=b"[1]")
    t["v2_notification"] = transport_case(body=req("getblockcount", jsonrpc="2.0", rid=None))
    t["v1_no_id"] = transport_case(body=req("getblockcount", rid=None))
    t["get_root"] = transport_case(method="GET")
    t["put_root"] = transport_case(method="PUT", body=req("getblockcount"))
    t["post_other_path"] = transport_case(path="/other", body=req("getblockcount"))
    t["named_ok"] = transport_case(body=req("getblockhash", {"height": 0}))
    t["named_unknown_key"] = transport_case(body=req("getblockhash", {"height": 0, "bogus": 1}))
    t["named_args_mix"] = transport_case(body=req("getblockhash", {"args": [0]}))
    t["params_null"] = transport_case(body=b'{"method":"getblockcount","params":null,"id":1}')
    t["params_missing"] = transport_case(body=b'{"method":"getblockcount","id":1}')
    t["string_id_echo"] = transport_case(body=b'{"method":"getblockcount","params":[],"id":"abc"}')
    t["wallet_root_multi"] = err_of("getwalletinfo")
    t["wallet_unknown"] = err_of("getwalletinfo", wallet="nope")
    t["wallet_path_encoded"] = {"walletname": call("getwalletinfo", wallet="sub/w_path")["walletname"]}
    t["node_rpc_on_wallet_path"] = err_of("getblockcount", wallet="w_hot")
    t["node_rpc_on_unknown_wallet_path"] = err_of("getblockcount", wallet="nope")
    t["listwallets_on_unknown_wallet_path"] = err_of("listwallets", wallet="nope")
    t["null_positional"] = err_of("getnewaddress", [None, None], wallet="w_hot")
    t["null_positional"]["result_masked"] = "ok" if t["null_positional"]["error"] is None else None
    return t


def p_wallet_errors(addr_foreign):
    e = {}
    e["loadwallet_already_loaded"] = err_of("loadwallet", ["w_hot"])
    e["loadwallet_missing"] = err_of("loadwallet", ["no_such_wallet"])
    e["createwallet_exists"] = err_of("createwallet", ["w_hot"])
    e["unloadwallet_not_loaded"] = err_of("unloadwallet", ["no_such_wallet"])
    e["getnewaddress_nokeys"] = err_of("getnewaddress", wallet="w_nokeys_empty")
    e["getnewaddress_blank"] = err_of("getnewaddress", wallet="w_blank")
    e["walletpassphrase_wrong"] = err_of("walletpassphrase", ["wrong", 5], wallet="w_enc")
    e["walletpassphrase_unencrypted"] = err_of("walletpassphrase", ["x", 5], wallet="w_hot")
    e["send_locked"] = err_of("sendtoaddress", [addr_foreign, 0.001], wallet="w_enc")
    e["send_insufficient"] = err_of("sendtoaddress", [addr_foreign, 100000], wallet="w_hot")
    e["send_bad_address"] = err_of("sendtoaddress", ["notanaddress", 0.001], wallet="w_hot")
    e["send_bad_amount"] = err_of("sendtoaddress", [addr_foreign, -1], wallet="w_hot")
    e["gettransaction_unknown"] = err_of("gettransaction", ["00" * 32], wallet="w_hot")
    e["abandon_unknown"] = err_of("abandontransaction", ["00" * 32], wallet="w_hot")
    e["enumeratesigners_no_signer"] = err_of("enumeratesigners")
    e["importdescriptors_privkeys_disabled_mismatch"] = err_of(
        "importdescriptors", [[{"desc": "garbage", "timestamp": "now"}]], wallet="w_nokeys")
    e["amount_as_string"] = err_of("sendtoaddress", [addr_foreign, "0.0001"], wallet="w_hot")
    e["amount_as_string"]["result_masked"] = "txid" if e["amount_as_string"]["error"] is None else None
    return e


# ---------------------------------------------------------------- probes: wallets (run 1)
STATE = {}


def run1_wallets():
    out = {}
    out["createwallet_default"] = shape(call("createwallet", ["w_hot"]))
    out["createwallet_blank"] = shape(call("createwallet", {"wallet_name": "w_blank", "blank": True}))
    out["createwallet_nokeys"] = shape(call("createwallet", {"wallet_name": "w_nokeys", "disable_private_keys": True}))
    call("createwallet", {"wallet_name": "w_nokeys_empty", "disable_private_keys": True})
    out["createwallet_encrypted"] = shape(call("createwallet", {"wallet_name": "w_enc", "passphrase": "probe-pass"}))
    call("createwallet", ["sub/w_path"])
    out["createwallet_load_on_startup"] = shape(
        call("createwallet", {"wallet_name": "w_los", "load_on_startup": True}))
    out["listwallets"] = call("listwallets")
    out["listwalletdir"] = call("listwalletdir")

    mine = call("getnewaddress", wallet="w_hot")
    call("generatetoaddress", [101, mine])
    a_label = call("getnewaddress", ["lab1"], wallet="w_hot")
    a2 = call("getnewaddress", ["", "bech32m"], wallet="w_hot")
    a3 = call("getnewaddress", ["", "legacy"], wallet="w_hot")
    a4 = call("getnewaddress", ["", "p2sh-segwit"], wallet="w_hot")
    foreign = call("getnewaddress", wallet="w_enc")
    STATE["foreign"] = foreign

    tx_a = call("sendtoaddress", {"address": a_label, "amount": 1.0, "replaceable": True}, wallet="w_hot")
    out["bumpfee_result"] = shape(call("bumpfee", [tx_a], wallet="w_hot"))
    call("generatetoaddress", [1, mine])
    tx_c = call("sendtoaddress", [a2, 0.5], wallet="w_hot")
    call("generatetoaddress", [1, mine])
    tx_f = call("sendtoaddress", [foreign, 0.3], wallet="w_hot")
    call("generatetoaddress", [1, mine])
    tx_d = call("sendtoaddress", [a3, 0.25], wallet="w_hot")
    tx_e = call("sendtoaddress", [a4, 0.125], wallet="w_hot")
    STATE.update(tx_a=tx_a, tx_c=tx_c, tx_d=tx_d, tx_e=tx_e, tx_f=tx_f)

    call("createwallet", {"wallet_name": "w_reuse", "avoid_reuse": True})
    a_reuse = call("getnewaddress", wallet="w_reuse")
    call("sendtoaddress", [a_reuse, 0.2], wallet="w_hot")
    call("generatetoaddress", [1, mine])
    call("sendtoaddress", [mine, 0.05], wallet="w_reuse")
    call("generatetoaddress", [1, mine])
    out["getbalances_avoid_reuse"] = shape(call("getbalances", wallet="w_reuse"))
    values = {}
    for wname in ("w_hot", "w_blank", "w_nokeys", "w_enc", "w_reuse"):
        info = call("getwalletinfo", wallet=wname)
        values[wname] = {k: info.get(k, "absent") for k in (
            "format", "descriptors", "private_keys_enabled", "blank", "avoid_reuse", "external_signer",
            "flags", "keypoolsize", "keypoolsize_hd_internal", "walletversion", "unlocked_until", "scanning",
            "birthtime")}
        if isinstance(values[wname].get("birthtime"), int):
            values[wname]["birthtime"] = "int"
    out["getwalletinfo_values"] = values

    unspent = call("listunspent", wallet="w_hot")
    out["lockunspent_persistent"] = call(
        "lockunspent", [False, [{"txid": unspent[0]["txid"], "vout": unspent[0]["vout"]}], True], wallet="w_hot")
    call("setlabel", [a2, "lab2"], wallet="w_hot")

    descs = call("listdescriptors", wallet="w_hot")
    out["listdescriptors_shape"] = shape(descs)
    out["listdescriptors_masked"] = [
        {"desc": mask(d["desc"]), "active": d.get("active"), "internal": d.get("internal"),
         "range": d.get("range"), "next": d.get("next"), "next_index": d.get("next_index")}
        for d in descs["descriptors"]]
    STATE["listdesc_ids"] = [hashlib.sha256(d["desc"].encode()).hexdigest() for d in descs["descriptors"]]
    ext_wpkh = next(d["desc"] for d in descs["descriptors"]
                    if d["desc"].startswith("wpkh(") and not d.get("internal"))
    out["getdescriptorinfo"] = {k: (mask(v) if isinstance(v, str) else v)
                                for k, v in call("getdescriptorinfo", [ext_wpkh]).items()}
    imp = call("importdescriptors", [[
        {"desc": ext_wpkh, "active": True, "range": [0, 20], "timestamp": "now", "internal": False},
        {"desc": call("getdescriptorinfo", [f"addr({a3})"])["descriptor"], "timestamp": "now", "label": "watched"},
    ]], wallet="w_nokeys")
    out["importdescriptors_result"] = shape(imp)
    out["importdescriptors_success"] = [i.get("success") for i in imp]
    out["rescanblockchain_result"] = call("rescanblockchain", [0], wallet="w_nokeys")
    try:
        out["gethdkeys_shape"] = shape(call("gethdkeys", wallet="w_hot"))
    except RpcError as exc:
        out["gethdkeys_shape"] = {"error": exc.err}

    shapes = {}
    for name, (method, params, wallet) in {
        "getblockchaininfo": ("getblockchaininfo", None, None),
        "getnetworkinfo": ("getnetworkinfo", None, None),
        "getrpcinfo": ("getrpcinfo", None, None),
        "getmempoolinfo": ("getmempoolinfo", None, None),
        "getindexinfo": ("getindexinfo", None, None),
        "getzmqnotifications": ("getzmqnotifications", None, None),
        "getwalletinfo_hot": ("getwalletinfo", None, "w_hot"),
        "getwalletinfo_blank": ("getwalletinfo", None, "w_blank"),
        "getwalletinfo_nokeys": ("getwalletinfo", None, "w_nokeys"),
        "getwalletinfo_enc": ("getwalletinfo", None, "w_enc"),
        "getbalances_hot": ("getbalances", None, "w_hot"),
        "getbalances_nokeys": ("getbalances", None, "w_nokeys"),
        "getbalance": ("getbalance", None, "w_hot"),
        "listunspent": ("listunspent", [0], "w_hot"),
        "listunspent_nokeys": ("listunspent", [0], "w_nokeys"),
        "listtransactions": ("listtransactions", ["*", 50], "w_hot"),
        "listsinceblock": ("listsinceblock", None, "w_hot"),
        "listlockunspent": ("listlockunspent", None, "w_hot"),
        "listlabels": ("listlabels", None, "w_hot"),
        "getaddressesbylabel": ("getaddressesbylabel", ["lab1"], "w_hot"),
        "listaddressgroupings": ("listaddressgroupings", None, "w_hot"),
        "listreceivedbyaddress": ("listreceivedbyaddress", [0, True], "w_hot"),
        "getaddressinfo_own": ("getaddressinfo", [a_label], "w_hot"),
        "getaddressinfo_foreign": ("getaddressinfo", [foreign], "w_hot"),
        "getaddressinfo_watch": ("getaddressinfo", [a3], "w_nokeys"),
        "gettransaction_confirmed": ("gettransaction", [tx_c], "w_hot"),
        "gettransaction_verbose": ("gettransaction", [tx_c, True, True], "w_hot"),
        "gettransaction_mempool": ("gettransaction", [tx_d], "w_hot"),
        "gettransaction_conflicted": ("gettransaction", [tx_a], "w_hot"),
        "uptime": ("uptime", None, None),
    }.items():
        try:
            shapes[name] = shape(call(method, params, wallet))
        except RpcError as exc:
            shapes[name] = {"error": exc.err}
    if isinstance(shapes.get("getaddressesbylabel"), dict) and "error" not in shapes["getaddressesbylabel"]:
        shapes["getaddressesbylabel"] = {"<addr>": next(iter(shapes["getaddressesbylabel"].values()), None)}
    out["shapes"] = shapes
    conflicted = call("gettransaction", [tx_a], wallet="w_hot")
    out["conflicted_tx_state"] = {k: (len(v) if isinstance(v, list) else v) for k, v in conflicted.items()
                                  if k in ("confirmations", "abandoned", "walletconflicts", "mempoolconflicts",
                                           "trusted", "replaced_by_txid", "bip125-replaceable")}
    if isinstance(out["conflicted_tx_state"].get("replaced_by_txid"), str):
        out["conflicted_tx_state"]["replaced_by_txid"] = "txid"
    cats = {}
    for row in call("listtransactions", ["*", 200], wallet="w_hot"):
        cats[row["category"]] = cats.get(row["category"], 0) + 1
    out["listtransactions_categories"] = cats
    return out


def p_psbt():
    out = {}
    utxo = call("listunspent", wallet="w_hot")[0]
    dest = STATE["foreign"]
    ins = [{"txid": utxo["txid"], "vout": utxo["vout"]}]
    for name, method, params, wallet in (
        ("createpsbt_default", "createpsbt", [ins, [{dest: 0.01}]], None),
        ("walletcreatefundedpsbt_default", "walletcreatefundedpsbt", [[], [{dest: 0.01}]], "w_hot"),
    ):
        res = call(method, params, wallet)
        psbt = res if isinstance(res, str) else res["psbt"]
        dec = call("decodepsbt", [psbt])
        out[name] = {"result_shape": shape(res) if not isinstance(res, str) else "str",
                     "first_bytes_hex": base64.b64decode(psbt)[:8].hex(),
                     "decode_top_keys": sorted(dec), "psbt_version": dec.get("psbt_version", "absent")}
    for ver in (0, 2):
        try:
            psbt = call("createpsbt", {"inputs": ins, "outputs": [{dest: 0.01}], "psbt_version": ver})
            out[f"createpsbt_version_{ver}"] = {"decoded_version": call("decodepsbt", [psbt]).get("psbt_version", "absent")}
        except RpcError as exc:
            out[f"createpsbt_version_{ver}"] = {"error": exc.err}
    funded = call("walletcreatefundedpsbt", [[], [{dest: 0.01}]], wallet="w_hot")["psbt"]
    processed = call("walletprocesspsbt", [funded], wallet="w_hot")
    out["walletprocesspsbt_shape"] = shape(processed)
    out["finalizepsbt_shape"] = shape(call("finalizepsbt", [processed["psbt"]]))
    out["analyzepsbt_shape"] = shape(call("analyzepsbt", [funded]))
    try:
        fresh = call("sendtoaddress", {"address": dest, "amount": 0.011, "replaceable": True}, wallet="w_hot")
        out["psbtbumpfee_shape"] = shape(call("psbtbumpfee", [fresh], wallet="w_hot"))
    except RpcError as exc:
        out["psbtbumpfee_shape"] = {"error": exc.err}
    return out


def p_notify_log():
    out = {}
    for name in ("walletnotify.log", "blocknotify.log", "startupnotify.log"):
        path = WORK + "/" + name
        if not os.path.exists(path):
            out[name] = "absent"
            continue
        lines = open(path).read().splitlines()
        patterns = {}
        for line in lines:
            pat = re.sub(r"\b[0-9a-f]{64}\b", "<hash64>", line)
            patterns[pat] = patterns.get(pat, 0) + 1
        out[name] = {"lines": len(lines), "patterns": patterns}
    return out


# ---------------------------------------------------------------- probes: run 2 (states, locking)
def run2_states():
    out = PARTIAL
    out["autoloaded_at_start"] = call("listwallets")
    call("loadwallet", ["w_hot"])
    out["mempool_size_after_restart"] = call("getmempoolinfo")["size"]
    out["rawmempool_has_run1_unconfirmed"] = {
        "tx_d": STATE["tx_d"] in call("getrawmempool"), "tx_e": STATE["tx_e"] in call("getrawmempool")}
    before = call("gettransaction", [STATE["tx_e"]], wallet="w_hot")
    out["run1_unconfirmed_tx_keys"] = sorted(before)
    out["run1_unconfirmed_tx_state"] = {k: before.get(k) for k in ("confirmations", "abandoned", "trusted")}
    out["abandon_run1_unconfirmed"] = err_of("abandontransaction", [STATE["tx_e"]], wallet="w_hot")
    # With -walletbroadcast=0 a new send is committed to the wallet and never submitted.
    spare = call("getnewaddress", wallet="w_hot")
    tx_g = call("sendtoaddress", [spare, 0.0625], wallet="w_hot")
    STATE["tx_g"] = tx_g
    out["unbroadcast_in_mempool"] = tx_g in call("getrawmempool")
    unb = call("gettransaction", [tx_g], wallet="w_hot")
    out["unbroadcast_tx_state"] = {k: unb.get(k) for k in ("confirmations", "abandoned", "trusted")}
    out["abandon_unbroadcast"] = err_of("abandontransaction", [tx_g], wallet="w_hot")
    after = call("gettransaction", [tx_g], wallet="w_hot")
    out["abandoned_tx_state"] = {k: after.get(k) for k in ("confirmations", "abandoned", "trusted")}
    out["abandoned_details_fields"] = sorted({k for d in after.get("details", []) for k in d})
    out["getbalances_after"] = shape(call("getbalances", wallet="w_hot"))
    out["backupwallet"] = call("backupwallet", [WORK + "/w_hot.bak"], wallet="w_hot")
    out["restorewallet_shape"] = shape(call("restorewallet", ["w_restored", WORK + "/w_hot.bak"]))
    out["encryptwallet_result"] = call("encryptwallet", ["probe-pass2"], wallet="w_restored")
    out["getwalletinfo_after_encrypt"] = shape(call("getwalletinfo", wallet="w_restored"))
    out["walletpassphrase_result"] = call("walletpassphrase", ["probe-pass2", 60], wallet="w_restored")
    out["walletlock_result"] = call("walletlock", wallet="w_restored")
    return dict(out)


def p_lock_while_loaded():
    path = DATADIR + "/regtest/wallets/w_hot/wallet.dat"
    out = {"dir_while_loaded": sorted(os.listdir(os.path.dirname(path)))}
    for attempt in (1, 2):
        try:
            con = sqlite3.connect(f"file:{path}?mode=ro", uri=True, timeout=0.3)
            count = con.execute("SELECT count(*) FROM main").fetchone()[0]
            con.close()
            out[f"second_reader_attempt_{attempt}"] = f"READ OK ({count} rows)"
        except sqlite3.Error as exc:
            out[f"second_reader_attempt_{attempt}"] = f"{type(exc).__name__}: {exc}"
    # After a foreign open+close in ANOTHER process Core's lock is untouched (POSIX locks are per
    # process); what matters is whether Core itself still works.
    try:
        call("getnewaddress", wallet="w_hot")
        out["core_still_writes"] = True
    except RpcError as exc:
        out["core_still_writes"] = exc.err
    out["datadir_lock_files"] = [n for n in os.listdir(DATADIR + "/regtest") if n.startswith(".")] + \
        [n for n in os.listdir(DATADIR) if n.startswith(".")]
    return out


def p_lock_drop():
    """Does Core still hold its lock on a loaded wallet after it inspects the wallet directory?

    Core checks wallet files by opening and closing a second descriptor on them; on POSIX, closing any
    descriptor of a file releases every lock the process holds on it. The second opener here is another
    process: it asks SQLite for an exclusive lock and rolls back at once, writing nothing.
    """
    path = DATADIR + "/regtest/wallets/w_hot/wallet.dat"

    def second_opener():
        try:
            con = sqlite3.connect(f"file:{path}?mode=rw", uri=True, timeout=0.3, isolation_level=None)
            con.execute("BEGIN EXCLUSIVE")
            con.execute("ROLLBACK")
            con.close()
            return "EXCLUSIVE LOCK OBTAINED by a second process"
        except sqlite3.Error as exc:
            return f"{type(exc).__name__}: {exc}"

    journal = path + "-journal"
    out = {"journal_exists_while_loaded": os.path.exists(journal)}
    if out["journal_exists_while_loaded"]:
        out["journal_size"] = os.path.getsize(journal)
        out["journal_first_8_bytes_hex"] = open(journal, "rb").read(8).hex()
    out["before_listwalletdir"] = second_opener()
    call("listwalletdir")
    out["after_listwalletdir"] = second_opener()
    try:
        call("getnewaddress", wallet="w_hot")
        out["core_write_after"] = "ok"
    except RpcError as exc:
        out["core_write_after"] = exc.err
    out["after_core_write"] = second_opener()
    out["loadwallet_same_name"] = err_of("loadwallet", ["w_hot"])
    out["after_loadwallet_same_name"] = second_opener()
    return out


# ---------------------------------------------------------------- probes: files (node stopped)
def read_compact(buf, pos):
    first = buf[pos]
    if first < 253:
        return first, pos + 1
    if first == 253:
        return int.from_bytes(buf[pos + 1:pos + 3], "little"), pos + 3
    if first == 254:
        return int.from_bytes(buf[pos + 1:pos + 5], "little"), pos + 5
    return int.from_bytes(buf[pos + 1:pos + 9], "little"), pos + 9


def skip_tx(buf):
    """Return the offset just past a serialized transaction (witness or legacy form)."""
    pos = 4
    witness = buf[pos] == 0 and buf[pos + 1] != 0
    if witness:
        pos += 2
    n_in, pos = read_compact(buf, pos)
    for _ in range(n_in):
        pos += 36
        slen, pos = read_compact(buf, pos)
        pos += slen + 4
    n_out, pos = read_compact(buf, pos)
    for _ in range(n_out):
        pos += 8
        slen, pos = read_compact(buf, pos)
        pos += slen
    if witness:
        for _ in range(n_in):
            items, pos = read_compact(buf, pos)
            for _ in range(items):
                ilen, pos = read_compact(buf, pos)
                pos += ilen
    return pos + 4


INPUT_CHARSET = ("0123456789()[],'/*abcdefgh@:$%{}IJKLMNOPQRSTUVWXYZ&+-.;<=>?!^_|~"
                 "ijklmnopqrstuvwxyzABCDEFGH`#\"\\ ")
CHECKSUM_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
GENERATOR = [0xf5dee51989, 0xa9fdca3312, 0x1bab10e32d, 0x3706b1677a, 0x644d626ffd]


def descsum_create(text):
    """BIP380 descriptor checksum, as in Core's test framework."""
    symbols, groups = [], []
    for char in text:
        value = INPUT_CHARSET.find(char)
        if value < 0:
            return None
        symbols.append(value & 31)
        groups.append(value >> 5)
        if len(groups) == 3:
            symbols.append(groups[0] * 9 + groups[1] * 3 + groups[2])
            groups = []
    if len(groups) == 1:
        symbols.append(groups[0])
    elif len(groups) == 2:
        symbols.append(groups[0] * 3 + groups[1])
    chk = 1
    for value in symbols + [0] * 8:
        top = chk >> 35
        chk = (chk & 0x7ffffffff) << 5 ^ value
        for i in range(5):
            chk ^= GENERATOR[i] if ((top >> i) & 1) else 0
    chk ^= 1
    return text + "#" + "".join(CHECKSUM_CHARSET[(chk >> (5 * (7 - i))) & 31] for i in range(8))


# A hardened marker written as "h": a path element (digits or *) followed by h, then / ] ) or ,
HPATH = re.compile(r"(/(?:[0-9]+|\*))h(?=[/\]),])")


def read_string(buf, pos):
    slen, pos = read_compact(buf, pos)
    return buf[pos:pos + slen], pos + slen


def inspect_wallet(name):
    path = f"{DATADIR}/regtest/wallets/{name}/wallet.dat"
    out = {"dir": sorted(os.listdir(os.path.dirname(path))), "size": os.path.getsize(path),
           "header_magic": open(path, "rb").read(16).decode("latin1")}
    con = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
    for pragma in ("application_id", "user_version", "journal_mode", "page_size", "auto_vacuum", "encoding",
                   "schema_version", "freelist_count"):
        out["pragma_" + pragma] = con.execute("PRAGMA " + pragma).fetchone()[0]
    out["application_id_hex"] = "%08x" % (out["pragma_application_id"] & 0xFFFFFFFF)
    out["sqlite_master"] = [list(r) for r in con.execute("SELECT type,name,tbl_name,sql FROM sqlite_master")]
    types, descs, small, txs = {}, [], {}, []
    for key, value in con.execute("SELECT key, value FROM main"):
        key, value = bytes(key), bytes(value)
        try:
            tlen, pos = read_compact(key, 0)
            rtype = key[pos:pos + tlen].decode("ascii")
            rest = key[pos + tlen:]
        except Exception:
            rtype, rest = "?unparsed", key
        t = types.setdefault(rtype, {"count": 0, "key_rest_len": set(), "value_len": set()})
        t["count"] += 1
        t["key_rest_len"].add(len(rest))
        t["value_len"].add(len(value))
        if rtype == "walletdescriptor":
            slen, p = read_compact(value, 0)
            dstr = value[p:p + slen]
            tail = value[p + slen:]
            text = dstr.decode("ascii", "replace")
            nochk = text.split("#")[0]
            variants = {
                "stored_string": text, "stored_without_checksum": nochk,
                "apostrophe_to_h": text.replace("'", "h"), "h_to_apostrophe": HPATH.sub(r"\1'", text),
                "nochk_apostrophe_to_h": nochk.replace("'", "h"),
                "nochk_h_to_apostrophe": HPATH.sub(r"\1'", nochk),
                "apostrophe_form_with_recomputed_checksum": descsum_create(HPATH.sub(r"\1'", nochk)) or "",
                "h_form_with_recomputed_checksum": descsum_create(nochk.replace("'", "h")) or "",
            }
            checksum_selftest = descsum_create(nochk) == text
            match = [n for n, s in variants.items()
                     if hashlib.sha256(s.encode()).digest() in (rest, rest[::-1])]
            listdesc = [i for i in STATE.get("listdesc_ids", []) if bytes.fromhex(i) in (rest, rest[::-1])]
            descs.append({
                "masked": mask(text), "has_apostrophe": "'" in text,
                "has_h_marker": bool(HPATH.search(text)), "has_checksum": "#" in text,
                "probe_checksum_reproduces_stored_checksum": checksum_selftest,
                "id_len": len(rest), "id_matches_sha256_of": match,
                "id_equals_a_listdescriptors_string_hash": bool(listdesc),
                "tail_len": len(tail),
                "tail_as_u64_i32_i32_i32": ([int.from_bytes(tail[0:8], "little")]
                                             + [int.from_bytes(tail[8 + 4 * i:12 + 4 * i], "little", signed=True)
                                                for i in range(3)]) if len(tail) >= 20 else None,
            })
        elif rtype in ("flags", "minversion", "version", "orderposnext"):
            small[rtype] = int.from_bytes(value, "little")
        elif rtype in ("bestblock", "bestblock_nomerkle"):
            small[rtype] = {"len": len(value), "first_i32": int.from_bytes(value[:4], "little", signed=True),
                            "hash_count": read_compact(value, 4)[0] if len(value) > 4 else None}
        elif rtype == "mkey":
            clen, p = read_compact(value, 0)
            p2 = p + clen
            slen, p3 = read_compact(value, p2)
            small["mkey"] = {"crypted_key_len": clen, "salt_len": slen,
                             "method_u32": int.from_bytes(value[p3 + slen:p3 + slen + 4], "little"),
                             "iterations_u32": int.from_bytes(value[p3 + slen + 4:p3 + slen + 8], "little"),
                             "trailing_len": len(value) - (p3 + slen + 8)}
        elif rtype in ("activeexternalspk", "activeinternalspk"):
            small.setdefault(rtype, []).append({"key_rest_hex": rest.hex(), "value_len": len(value)})
        elif rtype == "tx" and len(txs) < 12:
            try:
                end = skip_tx(value)
                txs.append({"txid_key_len": len(rest), "tx_len": end, "trailer_hex": value[end:].hex()})
            except Exception as exc:
                txs.append({"unparsed": repr(exc)})
        elif rtype == "wtxvariant":
            entry = small.setdefault("wtxvariant_samples", [])
            shape_key = (len(rest), len(value), value[:1].hex())
            seen = small.setdefault("_wtxvariant_seen", [])
            if list(shape_key) not in seen and len(entry) < 8:
                seen.append(list(shape_key))
                try:
                    end = skip_tx(value)
                    entry.append({"key_rest_len": len(rest), "tx_len": end, "trailer_hex": value[end:].hex()})
                except Exception as exc:
                    entry.append({"key_rest_len": len(rest), "unparsed": repr(exc)})
        elif rtype == "destdata":
            try:
                _addr, p = read_string(rest, 0)
                subkey, _p = read_string(rest, p)
                names = small.setdefault("destdata_subkeys", {})
                label = re.sub(r"[0-9]+$", "<n>", subkey.decode("ascii", "replace"))
                names[label] = names.get(label, 0) + 1
                small.setdefault("destdata_value_lens", []).append(len(value))
            except Exception as exc:
                small["destdata_unparsed"] = repr(exc)
        elif rtype in ("name", "purpose", "lockedutxo", "settings"):
            entry = small.setdefault(rtype + "_samples", [])
            if len(entry) < 4:
                entry.append({"key_rest_len": len(rest), "value_hex_or_len": value.hex() if rtype in
                              ("purpose", "lockedutxo") else len(value)})
    con.close()
    small.pop("_wtxvariant_seen", None)
    out["record_types"] = {k: {"count": v["count"], "key_rest_len": sorted(v["key_rest_len"]),
                               "value_len": sorted(v["value_len"])[:12]} for k, v in sorted(types.items())}
    out["descriptors"] = descs
    out["small"] = small
    out["tx_trailers"] = txs
    return out


def p_wallet_tool(bins):
    if "bitcoin-wallet" not in bins:
        return "bitcoin-wallet not shipped"
    out = {}
    dump = WORK + "/w_hot.dump"
    res = subprocess.run([bins["bitcoin-wallet"], "-regtest", f"-datadir={DATADIR}", "-wallet=w_hot",
                          f"-dumpfile={dump}", "dump"], capture_output=True, text=True, timeout=120)
    out["dump_exit"] = res.returncode
    out["dump_stdout"] = mask(res.stdout[:300])
    out["dump_stderr"] = mask(res.stderr[:300])
    if os.path.exists(dump):
        lines = open(dump).read().splitlines()
        out["dump_lines"] = len(lines)
        out["dump_header"] = lines[:2]
        out["dump_last_key"] = lines[-1].split(",")[0]
        types = {}
        for line in lines[2:-1]:
            key = bytes.fromhex(line.split(",")[0])
            tlen, pos = read_compact(key, 0)
            rtype = key[pos:pos + tlen].decode("ascii", "replace")
            types[rtype] = types.get(rtype, 0) + 1
        out["dump_record_types"] = types
    info = subprocess.run([bins["bitcoin-wallet"], "-regtest", f"-datadir={DATADIR}", "-wallet=w_hot", "info"],
                          capture_output=True, text=True, timeout=120)
    out["info_stdout"] = mask(info.stdout[:600])
    return out


def p_datadir():
    tree = []
    for base, dirs, files in os.walk(DATADIR):
        depth = os.path.relpath(base, DATADIR).count(os.sep)
        if depth >= 4:
            dirs[:] = []
        for name in sorted(files):
            rel = os.path.relpath(os.path.join(base, name), DATADIR)
            if "/blocks/" in "/" + rel or "/chainstate/" in "/" + rel or "/indexes/" in "/" + rel:
                continue
            tree.append({"path": rel, "mode": oct(os.stat(os.path.join(base, name)).st_mode & 0o777)})
    out = {"files": tree}
    settings = DATADIR + "/regtest/settings.json"
    if os.path.exists(settings):
        out["settings_json"] = json.load(open(settings))
    return out


def p_cookie_shape():
    text = cookie()
    user, _, password = text.partition(":")
    return {"user": user, "password_len": len(password), "password_is_hex": bool(re.fullmatch(r"[0-9a-f]+", password)),
            "trailing_newline": text.endswith("\n"), "mode": oct(os.stat(DATADIR + "/regtest/.cookie").st_mode & 0o777)}


# ---------------------------------------------------------------- main
KEYSHAPED = re.compile(r"[tx]p(ub|rv)[1-9A-HJ-NP-Za-km-z]{20,}|\b(bcrt|tb|bc)1[0-9a-z]{20,}"
                       r"|\b[KLc5][1-9A-HJ-NP-Za-km-z]{50,51}\b")


def emit():
    for name, obj in (("results.json", R), ("help.json", HELP), ("openrpc.json", OPENRPC)):
        hits = len(KEYSHAPED.findall(json.dumps(obj, default=lambda o: sorted(o))))
        log(f"key-shaped strings in {name}: {hits}")
        if hits:
            raise SystemExit("refusing to emit: key-shaped strings in " + name)
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        for name, obj in (("results.json", R), ("help.json", HELP), ("openrpc.json", OPENRPC)):
            if obj is None:
                continue
            data = json.dumps(obj, indent=1, sort_keys=True, default=lambda o: sorted(o)).encode()
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    blob = base64.b64encode(buf.getvalue()).decode()
    print("-----BEGIN RBW PROBE-----")
    for i in range(0, len(blob), 76):
        print(blob[i:i + 76])
    print("-----END RBW PROBE-----", flush=True)


def finish():
    """Emits what there is and gives the exit status: a refresh of the pin is complete only when every probe ran and the
    two documents beside the results are there."""
    for name, got in (("help.json", HELP.get("help")), ("openrpc.json", OPENRPC)):
        if not got:
            R["errors"].setdefault(name, "not recorded")
    for name, entry in (HELP.get("help") or {}).items():
        if not isinstance(entry, str):
            R["errors"].setdefault(f"help.json:{name}", "no help text recorded")
    log("errors: " + (", ".join(sorted(R["errors"])) or "none"))
    emit()
    return 1 if R["errors"] else 0


def main():
    if not os.environ.get("CI"):
        raise SystemExit("refusing to run outside a CI/Kata job: use kata-run")
    shutil.rmtree(WORK, ignore_errors=True)
    bins = fetch_core()
    log("release verified: " + ", ".join(sorted(bins)))
    node = Node(bins)
    notify = [f"-walletnotify=echo '%s|%w|%b|%h' >> {WORK}/walletnotify.log",
              f"-blocknotify=echo '%s' >> {WORK}/blocknotify.log",
              f"-startupnotify=echo started >> {WORK}/startupnotify.log"]
    try:
        node.start(notify)
        probe("cookie", p_cookie_shape)
        probe("versions", lambda: p_versions(bins))
        probe("help_counts", p_help)
        probe("openrpc", p_openrpc)
        probe("transport_no_wallets", p_transport_no_wallets)
        probe("run1_wallets", run1_wallets)
        probe("transport", p_transport)
        probe("wallet_errors", lambda: p_wallet_errors(STATE["foreign"]))
        probe("psbt", p_psbt)
        time.sleep(2)
        probe("notify", p_notify_log)
        R["stop_result_run1"] = node.stop()
        log("run 1 done")

        node.start(["-persistmempool=0", "-walletbroadcast=0"])
        probe("run2_states", run2_states)
        probe("lock_while_loaded", p_lock_while_loaded)
        probe("lock_drop", p_lock_drop)
        node.stop()
        log("run 2 done")

        node.start(["-deprecatedrpc=bip125"])
        def deprecated():
            call("loadwallet", ["w_hot"])
            return sorted(call("gettransaction", [STATE["tx_c"]], wallet="w_hot"))
        probe("gettransaction_keys_with_deprecatedrpc_bip125", deprecated)
        node.stop()
        log("run 3 done")
    finally:
        if node.proc is not None:
            node.proc.kill()

    for name in ("w_hot", "w_blank", "w_nokeys", "w_enc", "w_reuse", "w_restored", "sub/w_path"):
        probe("file_" + name, lambda n=name: inspect_wallet(n))
    probe("wallet_tool", lambda: p_wallet_tool(bins))
    probe("datadir", p_datadir)
    return finish()


if __name__ == "__main__":
    sys.exit(main())
