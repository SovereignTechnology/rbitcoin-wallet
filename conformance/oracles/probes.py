#!/usr/bin/env python3
"""The wallet probes of spec/05, 03a, 03b and 04a (CF-005): what Bitcoin Core 32.1 does where its source alone did not
settle it, and whether ours does the same. Node 0 is ours, node 1 the 32.1 release, on one chain.

A probe is a function that does something to a node and returns what it saw: a small tree of facts. Each runs on Core
first. What Core did is one line of the log,

    NOTE probe {"name": ..., "core": {...}}

which `conformance/tools/store_probes.py` puts into `conformance/probes/core-32.1/results/wallet.json`; the probe map
beside it says what was learned. Then the same function runs on our side and the two trees are held against each other
(CHECK). Where a requirement of ours asks for something else than what Core does, the probe has a `judge` that says
what, and names the requirement. Where only Core can be asked, the probe says why.

The facts are structure: counts, booleans, codes, error texts and the spelling of descriptors with the keys taken out.
No key, address, descriptor or transaction id is in them (spec/06 SE-001); `clean` masks what is passed on from a text.

With Core on both sides (run_oracle.py with the release as --bindir) the script is its own control: every probe that
differs there measures chance, not a program.

Run by conformance/harness/run_oracle.py with Core's framework on the path, never on a workstation.
"""
import base64
import collections
import hashlib
import hmac
import http.client
import json
import os
import re
import shutil
import sqlite3
import struct
import subprocess
import time
from decimal import Decimal
from pathlib import Path

from test_framework.address import base58_to_byte, byte_to_base58
from test_framework.authproxy import JSONRPCException
from test_framework.descriptors import descsum_create
from test_framework.key import ECKey
from test_framework.psbt import PSBT
from test_framework.test_node import FailedToStartError
from test_framework.util import rpc_port
from test_framework.wallet_util import bytes_to_wif

from wallet_files import WalletFilesTest, differing_paths, record_type

PASS = "throwaway"
# The seeds of the keys the probes import: nobody's, and known to everybody.
# Our `CLIENT_NAME`, which Core's texts have where they name the program.
OUR_NAME = "rbitcoin-wallet"
SEED, OTHER_SEED = bytes(range(16)), bytes(range(16, 32))


def compact(number):
    """A length as Core serializes it."""
    if number < 253:
        return bytes([number])
    return b"\xfd" + struct.pack("<H", number)


def text_key(name, *rest):
    """The key of a record: its type, and strings after it."""
    return b"".join(compact(len(part)) + part for part in (name.encode(), *rest))


def extended_key(seed):
    """The private master key of a seed, spelled for the test networks (BIP 32)."""
    digest = hmac.new(b"Bitcoin seed", seed, hashlib.sha512).digest()
    return byte_to_base58(b"\x35\x83\x94" + bytes(9) + digest[32:] + b"\x00" + digest[:32], 0x04)


class Reader:
    """Reads Core's serialization, as far as a `tx` record needs it."""

    def __init__(self, data):
        self.data, self.at = data, 0

    def take(self, count):
        piece = self.data[self.at:self.at + count]
        assert len(piece) == count, "the record is shorter than its fields"
        self.at += count
        return piece

    def compact(self):
        first = self.take(1)[0]
        if first < 253:
            return first
        return int.from_bytes(self.take({253: 2, 254: 4, 255: 8}[first]), "little")

    def string(self):
        return self.take(self.compact())

    def transaction(self):
        self.take(4)
        witness = self.data[self.at] == 0
        if witness:
            self.take(2)
        inputs = self.compact()
        for _ in range(inputs):
            self.take(36)
            self.string()
            self.take(4)
        for _ in range(self.compact()):
            self.take(8)
            self.string()
        if witness:
            for _ in range(inputs):
                for _ in range(self.compact()):
                    self.string()
        self.take(4)


def tx_record(value):
    """What a `tx` record says beside its transaction (spec/05 §4.3): the kind of its block hash and of its index, the
    keys of its map, and how many bytes come after."""
    reader = Reader(value)
    reader.transaction()
    block = reader.take(32)
    branch = reader.compact()
    index = struct.unpack("<i", reader.take(4))[0]
    ancestors = reader.compact()
    assert branch == 0 and ancestors == 0, "a legacy field of a tx record holds something"
    keys = []
    for _ in range(reader.compact()):
        keys.append(reader.string().decode())
        reader.string()
    kinds = {bytes(32): "zero", b"\x01" + bytes(31): "one"}
    return {"hash": kinds.get(block, "a block"), "index": index if index < 1 else "a position", "map": keys,
            "map_sorted": keys == sorted(keys)}


class ProbesTest(WalletFilesTest):
    def set_test_params(self):
        super().set_test_params()
        self.dumps = 0

    # -- what a probe is written with ----------------------------------------------------------------------------

    def clean(self, text):
        """A text a program gave, without its paths, without the node's number in the names made here, and without
        anything shaped like a key, an address or a hash."""
        for node in self.nodes:
            text = text.replace(str(node.datadir_path), "<datadir>")
        text = text.replace(str(self.options.tmpdir), "<tmpdir>")
        text = re.sub(r"\b([a-z]+)[_-][01](?=_[0-9]|\b)", r"\1", text)
        text = re.sub(r"\[[0-9a-f]{8}(?=[/\]])", "[<fpr>", text)
        text = re.sub(r"\b(bcrt|tb|bc)1[0-9a-z]{20,}", "<addr>", text)
        text = re.sub(r"\b[0-9a-f]{40,}\b", "<hex>", text)
        text = re.sub(r"[1-9A-HJ-NP-Za-km-z]{30,}", "<key>", text)
        return re.sub(r"#[0-9a-z]{8}\b", "#<sum>", text)

    def refusal(self, call, *args, **named):
        """The code and the text a call fails with; None when it does not fail."""
        try:
            call(*args, **named)
        except JSONRPCException as error:
            return {"code": error.error["code"], "text": self.clean(error.error["message"])}
        return None

    def spelling(self, descriptor):
        """A descriptor with its keys, fingerprints and checksum taken out: the function and every path as it is
        spelled."""
        return self.clean(descriptor)

    def probe(self, name, function, judge=None, ignore=(), core_only=None):
        """One probe (the module's documentation). `ignore` names facts that are Core's own affair and are not
        compared, `judge(ours, core)` gives the problems where ours is meant to differ, and `core_only` is why ours is
        not asked. With Core on both sides nothing is meant to differ, so there every probe is a comparison."""
        self.log.info(f"probe {name}")
        try:
            core = function(self.nodes[1])
        except Exception as error:
            # What the probe expected of Core is wrong, which is a finding too; the others go on.
            self.log.exception(f"probe {name} on Core")
            self.check(f"probe {name}", [f"it did not run on Core: {self.clean(repr(error))[:300]}"])
            self.usual()
            return
        self.log.info("NOTE probe " + json.dumps({"name": name, "core": core}, sort_keys=True, default=str))
        if core_only:
            self.log.info(f"NOTE probe {name}: Core alone, {core_only}")
            self.usual()
            return
        # What the probe did to Core, where the miner's wallet is, is undone before ours is asked.
        self.usual()
        try:
            ours = function(self.nodes[0])
        except Exception as error:
            self.log.exception(f"probe {name} on ours")
            self.check(f"probe {name}", [f"it did not run on ours: {self.clean(repr(error))[:300]}"])
            self.usual()
            return
        if judge and not self.control:
            problems = judge(ours, core)
        else:
            problems = []
            for key in sorted(set(ours) | set(core)):
                # An entry that only one side has differs, also when its value is null.
                one, other = ({k: v for k, v in side.items() if k == key} for side in (ours, core))
                if key not in ignore and differing_paths(one, other):
                    says = [json.dumps(side[key], sort_keys=True, default=str)[:400] if key in side else "no such entry"
                            for side in (ours, core)]
                    problems.append(f"{key}: ours {says[0]}, Core {says[1]}")
        self.check(f"probe {name}", problems)
        self.usual()

    def usual(self):
        """Both nodes run with the usual options, are connected and have one chain and one empty mempool; the miner's
        wallet is loaded and no other is. Every probe begins here, whatever the one before it left."""
        for node in self.nodes:
            if not self.alive(node) or node.changed:
                self.again(node, alone=True)
            for name in node.listwallets():
                if name != "miner":
                    node.unloadwallet(name)
        self.together()
        ours, core = self.nodes
        for txid in set(ours.getrawmempool()) - set(core.getrawmempool()):
            self.refusal(core.sendrawtransaction, ours.getrawtransaction(txid))
        if core.getrawmempool():
            self.mine()

    def alive(self, node):
        return node.running and node.process.poll() is None

    def ended(self, node):
        """Forgets a process that ended by itself, whatever it said and answered."""
        node.process.wait()
        node.running, node.process, node.rpc_connected, node._rpc = False, None, False, None
        node.changed = True

    def again(self, node, *options, alone=False):
        """The node is started again, with more options than usual, and joins the other unless it is to be `alone`."""
        if self.alive(node):
            self.stop_node(node.index)
        elif node.running:
            self.ended(node)
        self.start_node(node.index, extra_args=[*self.extra_args[node.index], *options])
        node.changed = bool(options)
        if not alone:
            self.together()

    def together(self):
        """One connection between the two, the miner's wallet open, one chain."""
        ours, core = self.nodes
        if "miner" not in core.listwallets():
            core.loadwallet("miner")
        self.miner = core.get_wallet_rpc("miner")
        # A connection one side still lists may be to a process that has ended.
        self.wait_until(lambda: bool(ours.getpeerinfo()) == bool(core.getpeerinfo()))
        if not core.getpeerinfo():
            self.connect_nodes(0, 1)
        self.sync_blocks()

    def make(self, node, name, **options):
        """A new wallet, under a name no other probe and no other node has."""
        name = f"{name}_{node.index}"
        node.createwallet(wallet_name=name, **options)
        return name, node.get_wallet_rpc(name)

    def mine(self, count=1):
        self.generatetoaddress(self.nodes[1], count, self.miner.getnewaddress())

    def pay(self, address, amount="1"):
        self.miner.sendtoaddress(address, Decimal(amount))
        self.mine()

    def file(self, node, name):
        return node.wallets_path / name / "wallet.dat"

    def records(self, node, name):
        """The records of an unloaded wallet, by the hex of their keys."""
        self.dumps += 1
        return dict(self.dump(self.wallet_file(node, name), f"probe-{self.dumps}"))

    def changes(self, before, after):
        return self.record_changes(set(before.items()), set(after.items()))

    def edited(self, node, name, new, edit):
        """A copy of an unloaded wallet under a new name, with `edit` done to it by another program."""
        folder = node.wallets_path / new
        folder.mkdir(parents=True)
        shutil.copyfile(self.wallet_file(node, name), folder / "wallet.dat")
        con = sqlite3.connect(folder / "wallet.dat", isolation_level=None)
        try:
            edit(con)
        finally:
            con.close()
        for rest in ("wallet.dat-journal", "wallet.dat-wal", "wallet.dat-shm"):
            (folder / rest).unlink(missing_ok=True)
        return new

    def opens(self, node, name):
        """Whether a wallet loads: `loaded`, what it is refused with, or that it was the end of the program."""
        try:
            return self.refusal(node.loadwallet, name) or "loaded"
        except (OSError, http.client.HTTPException):
            time.sleep(1)
            if self.alive(node):
                raise
            self.again(node)
            return "the program ended"

    def debug_log(self, node, start=0):
        with open(node.debug_log_path, encoding="utf-8", errors="replace") as log:
            log.seek(start)
            return log.read()

    def active(self, records):
        """The active descriptors of a dump: how many of each kind."""
        return dict(sorted(collections.Counter(record_type(key) for key in records
                                               if record_type(key).startswith("active")).items()))

    # -- the wallet file (spec/05) -------------------------------------------------------------------------------

    def load_writes(self, node):
        """Loading and unloading a wallet that has been used, with no other call."""
        name, wallet = self.make(node, "writes")
        self.pay(wallet.getnewaddress())
        node.unloadwallet(name)
        out = {}
        for how in ("unloadwallet", "stop"):
            before, bytes_before = self.records(node, name), self.file(node, name).read_bytes()
            self.again(node, "-debug=walletdb", "-loglevel=walletdb:trace")
            start = node.debug_log_size()
            node.loadwallet(name)
            if how == "unloadwallet":
                node.unloadwallet(name)
            log = self.debug_log(node, start)
            self.again(node)
            if how == "stop":
                log = self.debug_log(node, start)
            verbs = collections.Counter(line.split("SQLite Statement: ")[1].split()[0].upper()
                                        for line in log.splitlines() if "SQLite Statement: " in line)
            out[how] = {"records_changed": self.changes(before, self.records(node, name))}
            out[f"{how}_file"] = {"same_bytes": self.file(node, name).read_bytes() == bytes_before,
                                  "writes": sorted(verb for verb in verbs if verb not in ("SELECT", "PRAGMA"))}
        return out

    def kill9(self, node):
        """Core is killed while it writes: is there a journal, and what opens?"""
        name, wallet = self.make(node, "killed")
        issued, left, hot, with_journal, without = [], 0, 0, [], []
        for turn in range(6):
            stop_at = time.time() + 0.4 + turn / 10
            while time.time() < stop_at:
                issued.append(wallet.getnewaddress())
            node.kill_process()
            folder = node.wallets_path / name
            journal = folder / "wallet.dat-journal"
            left += journal.exists()
            hot += journal.exists() and any(journal.read_bytes()[:8])
            self.again(node)
            for kind, results in (("with", with_journal), ("without", without)):
                copy = f"{name}_{kind}_{turn}"
                target = node.wallets_path / copy
                target.mkdir()
                shutil.copyfile(folder / "wallet.dat", target / "wallet.dat")
                if kind == "with" and journal.exists():
                    shutil.copyfile(journal, target / "wallet.dat-journal")
                results.append(self.opens(node, copy))
                if results[-1] == "loaded":
                    node.unloadwallet(copy)
            assert self.opens(node, name) == "loaded"
            wallet = node.get_wallet_rpc(name)
        known = all(wallet.getaddressinfo(address)["ismine"] for address in issued)
        return {"journal_left": left, "of": 6, "hot": hot, "with_the_journal": sorted(set(map(str, with_journal))),
                "without_it": sorted(set(map(str, without))), "every_address_given_out_is_known": known}

    def lock_drop(self, node):
        """Core's lock while it has a wallet, in the two layouts the first run did not have."""
        out = {}
        outside = Path(self.options.tmpdir) / f"walletdir-{node.index}"
        outside.mkdir()
        for layout in ("in the datadir", "in a -walletdir outside"):
            if layout != "in the datadir":
                # The miner's wallet is not in there.
                self.again(node, f"-walletdir={outside}", alone=True)
            folder = (node.wallets_path if layout == "in the datadir" else outside) / f"held_{node.index}"
            node.createwallet(wallet_name=folder.name)
            wallet = node.get_wallet_rpc(folder.name)
            seen = {"after createwallet": self.third_opener(folder / "wallet.dat")}
            refused = self.refusal(node.loadwallet, str(folder))
            seen["after loadwallet by its path"] = self.third_opener(folder / "wallet.dat")
            node.listwalletdir()
            seen["after listwalletdir"] = self.third_opener(folder / "wallet.dat")
            wallet.getnewaddress()
            seen["after a write"] = self.third_opener(folder / "wallet.dat")
            node.unloadwallet(folder.name)
            seen["after unloadwallet"] = self.third_opener(folder / "wallet.dat")
            out[layout] = {"a_third_process_gets_the_lock": seen, "loadwallet_by_its_path": refused}
        return out

    def lock_drop_judge(self, ours, _core):
        """Ours keeps its lock as long as it has the wallet (WF-177, spec/06 SE-081)."""
        return [f"{layout}: a third process {'gets' if taken else 'does not get'} the lock {when}"
                for layout, seen in ours.items()
                for when, taken in seen["a_third_process_gets_the_lock"].items()
                if taken != (when == "after unloadwallet")]

    def lock_selftest(self, _node):
        """What `statfs` says of the filesystems here, and whether one process's lock keeps another out on them. No node
        has a part in it: it is what WF-174's test finds."""
        out = {}
        with open("/proc/self/mounts", encoding="utf-8") as mounts:
            kinds = {line.split()[1]: line.split()[2] for line in mounts}
        holder = ("import sqlite3,sys\n"
                  "con=sqlite3.connect(sys.argv[1],isolation_level=None)\n"
                  "con.execute('CREATE TABLE IF NOT EXISTS t(a)')\ncon.execute('BEGIN EXCLUSIVE')\n"
                  "print('held',flush=True)\nsys.stdin.read()\n")
        for place, kind in sorted(kinds.items()):
            if kind in ("proc", "sysfs", "cgroup2", "devpts", "mqueue", "devtmpfs") or not os.access(place, os.W_OK):
                continue
            if not os.path.isdir(place) or kind in out:
                continue
            magic = subprocess.run(["stat", "-f", "-c", "%t", place], capture_output=True, text=True).stdout.strip()
            path = Path(place) / f"rbw-lock-{os.getpid()}.db"
            try:
                first = subprocess.Popen(["python3", "-I", "-c", holder, str(path)], stdin=subprocess.PIPE,
                                         stdout=subprocess.PIPE, text=True)
                held = first.stdout.readline().strip() == "held"
                kept_out = held and not self.third_opener(path)
                first.communicate("")
            except OSError:
                continue
            finally:
                path.unlink(missing_ok=True)
            out[kind] = {"f_type": magic, "a_second_process_is_kept_out": kept_out}
        return out

    def encrypt_journal(self, node):
        """Plain key bytes after `encryptwallet`: in the journal while the wallet is loaded, and in the file."""
        name, wallet = self.make(node, "journal")
        before = {base58_to_byte(key)[0][-32:] for item in wallet.listdescriptors(True)["descriptors"]
                  for key in re.findall(r"tprv[1-9A-HJ-NP-Za-km-z]+", item["desc"])}
        assert before, "the wallet showed no private key"
        folder = node.wallets_path / name

        def found(path):
            data = path.read_bytes() if path.exists() else b""
            return any(key in data for key in before)

        assert found(folder / "wallet.dat"), "the keys of a wallet without a passphrase are not where the probe looks"
        wallet.encryptwallet(PASS)
        out = {"in_the_journal_while_loaded": found(folder / "wallet.dat-journal"),
               "in_the_file_while_loaded": found(folder / "wallet.dat")}
        node.unloadwallet(name)
        out["journal_after_unload"] = (folder / "wallet.dat-journal").exists()
        out["in_the_file_after_unload"] = found(folder / "wallet.dat")
        return out

    def encrypt_journal_judge(self, ours, _core):
        """No plain key stays anywhere, in the journal neither (WF-178)."""
        return [f"{where} is {is_so}" for where, is_so in ours.items() if is_so]

    def restore_hostile(self, node):
        """`restorewallet` of files that are not only a wallet, and `loadwallet` of the same."""
        name, wallet = self.make(node, "hostile")
        backup = Path(self.options.tmpdir) / f"hostile-{node.index}.bak"
        wallet.backupwallet(str(backup))
        node.unloadwallet(name)
        before = self.records(node, name)
        edits = {
            "as it was": [],
            "a trigger": ["CREATE TRIGGER t AFTER INSERT ON main BEGIN SELECT 1; END"],
            "a view": ["CREATE VIEW v AS SELECT * FROM main"],
            "a second table": ["CREATE TABLE more(a)"],
            "a second index": ["CREATE INDEX i ON main(value)"],
            "WAL mode": ["PRAGMA journal_mode=WAL"],
            "no main": ["DROP TABLE main"],
            "main with other columns": ["DROP TABLE main", "CREATE TABLE main(a, b)"],
            "a text value": ["INSERT INTO main VALUES(x'03787878', 'text')"],
            "application_id 0": ["PRAGMA application_id=0"],
            "user_version 1": ["PRAGMA user_version=1"],
        }
        out = {}
        for number, (what, statements) in enumerate(edits.items()):
            path = Path(self.options.tmpdir) / f"hostile-{node.index}-{number}.bak"
            shutil.copyfile(backup, path)
            con = sqlite3.connect(path, isolation_level=None)
            for statement in statements:
                con.execute(statement)
            con.close()
            restored = f"{name}_{number}"
            refused = self.refusal(node.restorewallet, restored, str(path))
            out[what] = refused or "restored"
            if refused:
                out[f"{what}: folder"] = (node.wallets_path / restored).exists()
            else:
                node.unloadwallet(restored)
                try:
                    out[f"{what}: records"] = self.changes(before, self.records(node, restored))
                except subprocess.CalledProcessError:
                    out[f"{what}: records"] = "bitcoin-wallet does not dump it"
        return out

    def restore_hostile_judge(self, ours, core):
        """Ours takes a file that holds a wallet and nothing else (WF-173), where Core takes more."""
        problems = [] if ours["as it was"] == "restored" else [f"an untouched backup: {ours['as it was']}"]
        for what, answer in ours.items():
            if what.endswith(": folder"):
                if answer:
                    problems.append(f"{what} is left after a refusal")
            elif what != "as it was" and not what.endswith(": records") and answer == "restored":
                problems.append(f"{what}: restored")
        # What Core refuses with a text of its own, ours refuses with the same one.
        for what in ("application_id 0", "user_version 1", "as it was: records"):
            if ours.get(what) != core[what]:
                problems.append(f"{what}: ours {ours.get(what)}, Core {core[what]}")
        return problems

    def unknown_records(self, node):
        """Records no program of today writes: are they a hindrance, and are they kept?"""
        name, wallet = self.make(node, "unknown")
        address = wallet.getnewaddress().encode()
        node.unloadwallet(name)
        added = {
            "an unknown type": (text_key("zzunknown"), b"\x01"),
            "destdata of an unknown kind": (text_key("destdata", address, b"xx"), compact(1) + b"1"),
            "a receive request of the GUI": (text_key("destdata", address, b"rr7"), compact(4) + b"some"),
            "minversion": (text_key("minversion"), struct.pack("<i", 999999)),
        }
        copy = self.edited(node, name, f"{name}_edited", lambda con: con.executemany(
            "INSERT INTO main VALUES(?, ?)", list(added.values())))
        before = self.records(node, copy)
        out = {"opens": self.opens(node, copy)}
        if out["opens"] == "loaded":
            node.unloadwallet(copy)
            after = self.records(node, copy)
            out["kept"] = {what: after.get(key.hex()) == value.hex() for what, (key, value) in added.items()}
            out["changes"] = self.changes(before, after)
        return out

    def unknown_flags(self, node):
        """`flags` with bits no release has, and no `flags` record at all."""
        name, _ = self.make(node, "flags")
        node.unloadwallet(name)

        def with_flags(change):
            def edit(con):
                key = text_key("flags")
                [(value,)] = con.execute("SELECT value FROM main WHERE key=?", (key,)).fetchall()
                flags = change(struct.unpack("<Q", value)[0])
                if flags is None:
                    con.execute("DELETE FROM main WHERE key=?", (key,))
                else:
                    con.execute("UPDATE main SET value=? WHERE key=?", (struct.pack("<Q", flags), key))
            return edit

        out = {}
        for number, (what, change) in enumerate({
                "bit 3": lambda flags: flags | 1 << 3, "bit 31": lambda flags: flags | 1 << 31,
                "bit 36": lambda flags: flags | 1 << 36, "bit 63": lambda flags: flags | 1 << 63,
                "no record": lambda flags: None}.items()):
            copy = self.edited(node, name, f"{name}_{number}", with_flags(change))
            out[what] = self.opens(node, copy)
            if out[what] == "loaded":
                wallet = node.get_wallet_rpc(copy)
                wallet.setwalletflag("avoid_reuse")
                node.unloadwallet(copy)
                stored = self.records(node, copy).get(text_key("flags").hex())
                out[f"{what}: stored after setwalletflag"] = stored
        return out

    def unknown_flags_judge(self, ours, core):
        """The text names the program, and a wallet without the record is refused where Core 32.1 ends."""
        problems = []
        for what in sorted((set(ours) | set(core)) - {"no record"}):
            wanted = json.loads(json.dumps(core.get(what)).replace("Bitcoin Core", OUR_NAME))
            if ours.get(what) != wanted:
                problems.append(f"{what}: ours {ours.get(what)}, Core {core.get(what)}")
        gone = ours.get("no record")
        if not isinstance(gone, dict) or gone["code"] != -4 or not gone["text"].endswith(": Wallet corrupted"):
            problems.append(f"no record: ours {gone}")
        return problems

    def unused_descriptor(self, node):
        """`addhdkey` in a blank wallet: the descriptor it stores."""
        name, wallet = self.make(node, "unused", blank=True)
        wallet.addhdkey()
        listed = [self.spelling(item["desc"]) for item in wallet.listdescriptors()["descriptors"]]
        node.unloadwallet(name)
        records = self.records(node, name)
        [descriptor] = [bytes.fromhex(value) for key, value in records.items()
                        if record_type(key) == "walletdescriptor"]
        reader = Reader(descriptor)
        stored = self.spelling(reader.string().decode())
        reader.take(8)
        next_index, start, end = struct.unpack("<iii", reader.take(12))
        self.unused = name
        return {"listed": listed, "stored": stored, "next_index": next_index, "range": [start, end],
                "types": dict(sorted(collections.Counter(record_type(key) for key in records).items()))}

    def unused_in_ours(self):
        """Ours has no `addhdkey` before M3, but takes the wallet of a Core that ran it (WF-054)."""
        ours, core = self.nodes
        self.move(core, ours, self.unused)
        before = self.records(core, self.unused)
        problems = []
        opened = self.opens(ours, self.unused)
        if opened != "loaded":
            problems.append(f"not loaded: {opened}")
        else:
            listed = [self.spelling(item["desc"])
                      for item in ours.get_wallet_rpc(self.unused).listdescriptors()["descriptors"]]
            if len(listed) != 1 or not listed[0].startswith("unused("):
                problems.append(f"listed as {listed}")
            ours.unloadwallet(self.unused)
            problems += self.changes(before, self.records(ours, self.unused))
        self.check("probe unused-desc: ours takes Core's file", problems)

    def lh_upgrade(self, node):
        """A wallet from before the last hardened keys were kept: flag bit 2 and the lhcache records taken away."""
        out = {}
        for kind in ("plain", "locked"):
            name, wallet = self.make(node, f"upgrade_{kind}")
            if kind == "locked":
                wallet.encryptwallet(PASS)
            node.unloadwallet(name)

            def strip(con):
                key = text_key("flags")
                [(value,)] = con.execute("SELECT value FROM main WHERE key=?", (key,)).fetchall()
                flags = struct.unpack("<Q", value)[0] & ~(1 << 2)
                con.execute("UPDATE main SET value=? WHERE key=?", (struct.pack("<Q", flags), key))
                prefix = text_key("walletdescriptorlhcache")
                con.execute("DELETE FROM main WHERE substr(key, 1, ?)=?", (len(prefix), prefix))

            copy = self.edited(node, name, f"{name}_old", strip)
            original = self.records(node, name)

            def state():
                records = self.records(node, copy)
                flags = struct.unpack("<Q", bytes.fromhex(records[text_key("flags").hex()]))[0]
                same = all(records.get(key) == value for key, value in original.items()
                           if record_type(key) == "walletdescriptorlhcache")
                return {"bit_2": bool(flags & 4), "lhcache_as_it_was": same}

            seen = {"before": state(), "opens": self.opens(node, copy)}
            node.unloadwallet(copy)
            seen["after a load"] = state()
            if kind == "locked":
                node.loadwallet(copy)
                node.get_wallet_rpc(copy).walletpassphrase(PASS, 60)
                node.unloadwallet(copy)
                seen["after an unlock"] = state()
            out[kind] = seen
        return out

    def backup(self, node):
        """`backupwallet`: the copy, and the places it cannot be written to."""
        name, wallet = self.make(node, "backup")
        self.pay(wallet.getnewaddress())
        directory = Path(self.options.tmpdir)
        copy = directory / f"copy-{node.index}.bak"
        wallet.backupwallet(str(copy))
        out = {}
        con = sqlite3.connect(f"file:{copy}?mode=ro", uri=True)
        for pragma in ("application_id", "user_version", "page_size", "journal_mode", "integrity_check"):
            out[pragma] = con.execute(f"PRAGMA {pragma}").fetchone()[0]
        con.close()
        out["mode"] = oct(copy.stat().st_mode & 0o777)
        text = directory / f"text-{node.index}.bak"
        text.write_text("no database\n" * 100)
        out["onto a file that is no database"] = self.refusal(wallet.backupwallet, str(text))
        empty = directory / f"empty-{node.index}.bak"
        empty.touch()
        out["onto an empty file"] = self.refusal(wallet.backupwallet, str(empty))
        out["onto an older backup"] = self.refusal(wallet.backupwallet, str(copy))
        out["onto itself"] = self.refusal(wallet.backupwallet, str(self.file(node, name)))
        out["into its own folder by name"] = self.refusal(wallet.backupwallet, str(self.file(node, name).parent))
        out["where no folder is"] = self.refusal(wallet.backupwallet, str(directory / "none" / "w.bak"))
        folder = directory / f"folder-{node.index}"
        folder.mkdir()
        out["into a folder"] = self.refusal(wallet.backupwallet, str(folder))
        out["the name in the folder"] = sorted(entry.name.replace(name, "<wallet>") for entry in folder.iterdir())
        node.unloadwallet(name)
        source = self.records(node, name)
        self.dumps += 1
        out["records differ"] = self.changes(source, dict(self.dump(copy, f"probe-{self.dumps}")))
        return out

    def dump_order(self, node):
        """The order of the lines of `bitcoin-wallet dump`."""
        name, wallet = self.make(node, "order")
        for _ in range(20):
            wallet.getnewaddress()
        node.unloadwallet(name)

        def lines(change=None):
            self.dumps += 1
            path = Path(self.options.tmpdir) / f"order-{self.dumps}.dat"
            shutil.copyfile(self.wallet_file(node, name), path)
            con = sqlite3.connect(path, isolation_level=None)
            if change:
                con.execute(change)
            by_rowid = [bytes(key).hex() for key, in con.execute("SELECT key FROM main ORDER BY rowid")]
            con.close()
            label = f"order-{self.dumps}"
            self.dump(path, label)
            text = (Path(self.options.tmpdir) / "dumps" / label / "dump.txt").read_text().splitlines()
            return [line.partition(",")[0] for line in text[2:-1]], by_rowid

        first, rowid = lines()
        second, _ = lines()
        vacuumed, _ = lines("VACUUM")
        return {"twice_the_same": first == second, "after_VACUUM_the_same": first == vacuumed,
                "by_key": first == sorted(first), "by_rowid": first == rowid}

    def encryption(self, node):
        """What `encryptwallet` and `walletpassphrasechange` leave in the file."""
        name, wallet = self.make(node, "encrypted")
        out = {}

        def state():
            node.unloadwallet(name)
            records = self.records(node, name)
            con = sqlite3.connect(f"file:{self.file(node, name)}?mode=ro", uri=True)
            free = con.execute("PRAGMA freelist_count").fetchone()[0]
            con.close()
            node.loadwallet(name)
            types = collections.Counter(record_type(key) for key in records)
            keys = {}
            for key, value in records.items():
                if record_type(key) == "mkey":
                    reader = Reader(bytes.fromhex(value))
                    crypted, salt = reader.string(), reader.string()
                    method, rounds = struct.unpack("<II", reader.take(8))
                    keys[key] = (crypted, salt, method, rounds)
            return {"descriptors": types["walletdescriptor"], "active": self.active(records),
                    "plain_keys": types["walletdescriptorkey"], "crypted_keys": types["walletdescriptorckey"],
                    "mkeys": len(keys), "free_pages": free}, keys, records

        out["made"], _, plain = state()
        wallet = node.get_wallet_rpc(name)
        wallet.encryptwallet(PASS)
        out["encrypted"], keys, crypted = state()
        [(master, salt, method, rounds)] = keys.values()
        out["mkey"] = {"key_bytes": len(master), "salt_bytes": len(salt), "method": method,
                       "rounds_at_least_25000": rounds >= 25000}
        pointers = {key: value for key, value in plain.items() if record_type(key).startswith("active")}
        out["active_ones_are_new"] = all(crypted[key] != value for key, value in pointers.items())
        node.get_wallet_rpc(name).walletpassphrasechange(PASS, PASS + "2")
        out["changed"], keys, _ = state()
        [(master_after, salt_after, _, _)] = keys.values()
        out["change"] = {"salt_kept": salt == salt_after, "key_written_anew": master != master_after}
        return out

    def keypool(self, node):
        """The ranges of a wallet that is opened with a larger and with a smaller `-keypool`."""
        out = {}

        def ranges(name):
            found = collections.Counter()
            records = self.records(node, name)
            for key, value in records.items():
                if record_type(key) == "walletdescriptor":
                    reader = Reader(bytes.fromhex(value))
                    reader.string()
                    reader.take(8)
                    next_index, start, end = struct.unpack("<iii", reader.take(12))
                    found[f"next {next_index}, range [{start}, {end})"] += 1
            return dict(sorted(found.items())), records

        self.again(node, "-keypool=10")
        name, wallet = self.make(node, "pool")
        out["sizes with 10"] = [wallet.getwalletinfo()[key] for key in ("keypoolsize", "keypoolsize_hd_internal")]
        for _ in range(3):
            wallet.getnewaddress()
        node.unloadwallet(name)
        out["made with 10"], before = ranges(name)
        self.again(node, "-keypool=50")
        node.loadwallet(name)
        out["sizes with 50"] = [node.get_wallet_rpc(name).getwalletinfo()[key]
                                for key in ("keypoolsize", "keypoolsize_hd_internal")]
        node.unloadwallet(name)
        out["opened with 50"], after = ranges(name)
        out["changes with 50"] = self.changes(before, after)
        self.again(node, "-keypool=5")
        node.loadwallet(name)
        node.unloadwallet(name)
        out["opened with 5"], _ = ranges(name)
        node.loadwallet(name)
        node.get_wallet_rpc(name).keypoolrefill(80)
        node.unloadwallet(name)
        out["after keypoolrefill 80"], _ = ranges(name)
        return out

    def tx_encoding(self, node):
        """The `tx` record of a transaction in every state, the keys of its map, and the records of a second witness."""
        name, wallet = self.make(node, "states")
        for _ in range(6):
            self.miner.sendtoaddress(wallet.getnewaddress(address_type="bech32"), 1)
        self.mine()
        core, foreign = self.nodes[1], self.miner.getnewaddress()
        coins = wallet.listunspent()
        txids = {"received": wallet.listtransactions()[0]["txid"]}

        def spend(coin, amount, kind="ALL"):
            source = [{"txid": coin["txid"], "vout": coin["vout"]}]
            raw = wallet.createrawtransaction(source, {foreign: amount}, 0, True)
            return wallet.signrawtransactionwithwallet(raw, [], kind)["hex"]

        def alone(hexes):
            """A block of Core's with these transactions and no other."""
            self.generateblock(core, self.miner.getnewaddress(), hexes)

        # Two witnesses of one transaction: one in the mempool, the other in a block.
        first, second = spend(coins[0], Decimal("0.999")), spend(coins[0], Decimal("0.999"), "NONE")
        assert first != second
        txids["another witness"] = node.sendrawtransaction(first)
        self.sync_mempools()
        alone([second])
        # A payment that a block conflicts with.
        txids["conflicted"] = node.sendrawtransaction(spend(coins[1], Decimal("0.998")))
        self.sync_mempools()
        alone([spend(coins[1], Decimal("0.997"))])
        # A payment with comments, and its replacement.
        paid = wallet.sendtoaddress(address=foreign, amount=Decimal("0.3"), comment="a comment", comment_to="someone",
                                    replaceable=True)
        self.sync_mempools()
        txids["replaced"] = paid
        txids["replacement in the mempool"] = wallet.bumpfee(paid)["txid"]
        self.sync_mempools()
        node.unloadwallet(name)
        # One that no mempool has, and one that was given up.
        self.again(node, "-walletbroadcast=0")
        node.loadwallet(name)
        wallet = node.get_wallet_rpc(name)
        txids["not sent"] = wallet.sendtoaddress(foreign, Decimal("0.2"))
        txids["abandoned"] = wallet.sendtoaddress(foreign, Decimal("0.21"))
        wallet.abandontransaction(txids["abandoned"])
        node.unloadwallet(name)
        records = self.records(node, name)
        out = {}
        variants = collections.Counter()
        for key, value in records.items():
            if record_type(key) == "wtxvariant":
                rest = bytes.fromhex(key)[len(text_key("wtxvariant")):]
                variants[rest[:32]] += 1
        for what, txid in txids.items():
            identity = bytes.fromhex(txid)[::-1]
            record = tx_record(bytes.fromhex(records[(text_key("tx") + identity).hex()]))
            record["variants"] = variants.get(identity, 0)
            out[what] = record
        return out

    # -- descriptors, keys and PSBTs (spec/03a) ------------------------------------------------------------------

    def apostrophes(self, node):
        """Which spelling of a hardened step is kept where, and what a second import with another spelling does."""
        _, wallet = self.make(node, "spelling", blank=True)
        master = extended_key(SEED)
        mixed = descsum_create(f"wpkh([d34db33f/84'/1h/0']{master}/0'/1h/2'/*h)")
        plain = descsum_create(f"wpkh([d34db33f/84h/1h/0h]{master}/0h/1h/2h/*h)")
        out = {"getdescriptorinfo": self.spelling(node.getdescriptorinfo(mixed)["descriptor"])}

        def bring(descriptor, end):
            [result] = wallet.importdescriptors([{"desc": descriptor, "timestamp": "now", "range": [0, end]}])
            listed = wallet.listdescriptors()["descriptors"]
            return {"success": result["success"], "warnings": result.get("warnings"),
                    "error": self.clean(str(result.get("error"))),
                    "listed": [self.spelling(item["desc"]) for item in listed],
                    "private": [self.spelling(item["desc"]) for item in wallet.listdescriptors(True)["descriptors"]],
                    "ranges": [item["range"] for item in listed]}

        out["imported mixed"] = bring(mixed, 5)
        # The first import has filled the keypool's 100.
        out["again with h and a wider range"] = bring(plain, 149)
        out["again with a narrower range"] = bring(mixed, 120)
        name = wallet.getwalletinfo()["walletname"]
        node.unloadwallet(name)
        stored = [self.spelling(Reader(bytes.fromhex(value)).string().decode())
                  for key, value in self.records(node, name).items() if record_type(key) == "walletdescriptor"]
        out["stored"] = stored
        return out

    def checksum_texts(self, node):
        """The texts for a checksum that is wrong, twice there, too short, or of a string that can have none."""
        key = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"  # gitleaks:allow (BIP341 generator public key)
        good = descsum_create(f"pk({key})")
        body = good.split("#")[0]
        cases = {"a character that has none": f"pk({key}\u00e9)", "a tab": f"pk({key}\t)",
                 "two": f"{good}#{good.split('#')[1]}", "short": good[:-1], "long": good + "q", "empty": body + "#",
                 "wrong": body + "#" + ("q" * 8), "none": body, "a character no checksum has": good[:-1] + "b"}
        out = {}
        for what, descriptor in cases.items():
            out[f"getdescriptorinfo, {what}"] = self.refusal(node.getdescriptorinfo, descriptor)
            out[f"deriveaddresses, {what}"] = self.refusal(node.deriveaddresses, descriptor)
        return out

    def descriptorinfo(self, node):
        """Whose checksum `getdescriptorinfo` gives, and what it shows of a private key."""
        master = extended_key(OTHER_SEED)
        out = {}
        for mark in "'h":
            text = f"wpkh({master}/1{mark}/2/*)"
            info = node.getdescriptorinfo(text)
            out[f"spelled with {mark}"] = {
                "checksum_of_the_input": info["checksum"] == descsum_create(text)[-8:],
                "checksum_of_what_it_shows": info["checksum"] == info["descriptor"][-8:],
                "shown": self.spelling(info["descriptor"]), "a_private_key_is_shown": "tprv" in info["descriptor"],
                "flags": [info[key] for key in ("isrange", "issolvable", "hasprivatekeys")]}
        return out

    def import_checks(self, node):
        """Every check of `importdescriptors` (spec/03a §3.6), each failed by a request that passes those before it."""
        master = extended_key(SEED)
        secret = ECKey()
        secret.set(bytes([1] * 32), True)
        wif = bytes_to_wif(secret.get_bytes())
        public = secret.get_pubkey().get_bytes().hex()
        # Of keys the wallet is never given: another key, and the master key of another seed.
        secret.set(bytes([2] * 32), True)
        other = secret.get_pubkey().get_bytes().hex()
        shown, others = (node.getdescriptorinfo(f"wpkh({key}/1/*)")["descriptor"].split("(")[1].split("/")[0]
                         for key in (master, extended_key(OTHER_SEED)))
        _, keys = self.make(node, "checks", blank=True)
        _, watch = self.make(node, "checks_watch", blank=True, disable_private_keys=True)
        good = descsum_create

        def request(wallet, desc=None, **more):
            asked = {"timestamp": "now", **more}
            if desc is not None:
                asked["desc"] = desc
            try:
                [result] = wallet.importdescriptors([asked])
            except JSONRPCException as error:
                return {"the call": {"code": error.error["code"], "text": self.clean(error.error["message"])}}
            if "error" in result:
                result["error"] = {"code": result["error"]["code"], "text": self.clean(result["error"]["message"])}
            return result

        ranged = good(f"wpkh({master}/1/*)")
        multi = good(f"wpkh({master}/<2;3>/*)")
        out = {
            "1 no desc": request(keys, label="*"),
            "2 label *": request(keys, "garbage", label="*"),
            "3 no checksum": request(keys, f"wpkh({wif})", internal=True, range=5),
            "3 garbage": request(keys, "garbage", internal=True, range=5),
            "4 internal with multipath": request(keys, multi, internal=True, range=[5, 1]),
            "5 range without *": request(keys, good(f"wpkh({wif})"), range=5, active=True),
            "5a below 0": request(keys, ranged, range=[-1, 5], next_index=99),
            "5a too high": request(keys, ranged, range=[0, 1 << 31], next_index=99),
            "5a too large": request(keys, ranged, range=[0, 1000001], next_index=99),
            "5a begin after end": request(keys, ranged, range=[5, 1], next_index=99),
            "5a three": request(keys, ranged, range=[1, 2, 3], next_index=99),
            "5a text": request(keys, ranged, range="x", next_index=99),
            "5b no range, 6 next_index": request(keys, ranged, next_index=5000, label="a"),
            "6 next_index": request(keys, ranged, range=[2, 5], next_index=1, label="a"),
            "7 active without *": request(keys, good(f"wpkh({wif})"), active=True, label="a", internal=True),
            "8 label with multipath": request(keys, multi, range=5, label="a"),
            "9 label with *": request(keys, ranged, range=5, label="a", internal=True),
            "10 label and internal": request(keys, good(f"combo({wif})"), label="a", internal=True),
            "11 active combo": request(watch, good(f"combo({master}/1/*)"), range=5, active=True),
            "12 private into watch-only": request(watch, good(f"wpkh({wif})")),
            "13 hardened without the key": request(keys, good(f"wpkh({shown}/1h/*)"), range=5),
            "14 public into a wallet with keys": request(keys, good(f"wpkh({public})")),
            "14a some keys": request(keys, good(f"wsh(multi(1,{wif},{other}))")),
            "14a some keys, two": request(keys, good(f"wsh(multi(1,{master}/7/*,{others}/8/*))"), range=5),
            "15 unused into watch-only": request(watch, good(f"unused({shown})")),
            "16 unused twice": [request(keys, good(f"unused({master})")), request(keys, good(f"unused({master})"))],
            "18 active without an address type": request(keys, good(f"wsh(pk({master}/9/*))"), range=5, active=True),
            "18 active raw": request(keys, good(f"pk({master}/9/*)"), range=5, active=True),
            "timestamp text": request(keys, ranged, range=5, timestamp="soon"),
            "timestamp below 1": request(keys, good(f"wpkh({master}/11/*)"), range=5, timestamp=-5),
        }
        out["what the watch-only wallet holds"] = len(watch.listdescriptors()["descriptors"])
        out["what the other holds"] = sorted(self.spelling(item["desc"]) + (" active" if item["active"] else "")
                                             for item in keys.listdescriptors()["descriptors"])
        return out

    def import_partial(self, node):
        """A batch whose second request has no `timestamp`, or one that is no time."""
        master = extended_key(SEED)
        out = {}
        for what, second in (("no timestamp", {}), ("a text", {"timestamp": "later"}), ("null", {"timestamp": None})):
            _, wallet = self.make(node, f"partial_{what.replace(' ', '_')}", blank=True)
            first = {"desc": descsum_create(f"wpkh({master}/1/*)"), "timestamp": "now", "range": 5}
            other = {"desc": descsum_create(f"wpkh({master}/2/*)"), "range": 5, **second}
            out[what] = {"the call": self.refusal(wallet.importdescriptors, [first, other]),
                         "descriptors afterwards": len(wallet.listdescriptors()["descriptors"])}
        return out

    def import_now(self, node):
        """The birth time that `now` stands for."""
        _, wallet = self.make(node, "now", blank=True)
        tip = node.getblock(node.getbestblockhash())
        master = extended_key(SEED)
        wallet.importdescriptors([{"desc": descsum_create(f"wpkh({master}/1/*)"), "timestamp": "now", "range": 5}])
        [item] = wallet.listdescriptors()["descriptors"]
        return {"is_the_median_time_past": item["timestamp"] == tip["mediantime"],
                "is_the_time_of_the_tip": item["timestamp"] == tip["time"],
                "birthtime_is_the_same": wallet.getwalletinfo().get("birthtime") == item["timestamp"]}

    def locked_top_up(self, node):
        """A payment to the far end of the pool of a locked wallet."""
        name, wallet = self.make(node, "topup", passphrase=PASS)
        listed = [item for item in wallet.listdescriptors()["descriptors"]
                  if item["active"] and not item["internal"] and item["desc"].startswith("wpkh(")]
        [item] = listed
        last = item["range"][1]
        [address] = node.deriveaddresses(item["desc"], [last, last])

        def state():
            [found] = [entry for entry in wallet.listdescriptors()["descriptors"] if entry["desc"] == item["desc"]]
            info = wallet.getwalletinfo()
            return {"next": found["next_index"], "range": found["range"],
                    "sizes": [info["keypoolsize"], info["keypoolsize_hd_internal"]],
                    "locked": info["unlocked_until"] == 0}

        out = {"before": state()}
        self.pay(address)
        out["paid at the end"] = state()
        out["the payment is seen"] = wallet.getbalance() == 1
        out["getnewaddress"] = self.refusal(wallet.getnewaddress)
        out["after getnewaddress"] = state()
        out["keypoolrefill"] = self.refusal(wallet.keypoolrefill, 500)
        return out

    def relock(self, node):
        """`walletpassphrase` with 0, twice in a row, with a very long time and with a negative one."""
        _, wallet = self.make(node, "relock", passphrase=PASS)

        def until():
            return wallet.getwalletinfo()["unlocked_until"]

        def unlock(seconds, phrase=PASS):
            return self.refusal(wallet.walletpassphrase, phrase, seconds)

        out = {"timeout 0": unlock(0)}
        time.sleep(1.5)
        out["after timeout 0: locked"] = until() == 0
        out["60, then 2"] = [unlock(60), unlock(2)]
        out["at once: unlocked for"] = "2 s" if 0 < until() - time.time() <= 3 else "another time"
        time.sleep(4)
        out["4 s later: locked"] = until() == 0
        out["2, then 60"] = [unlock(2), unlock(60)]
        time.sleep(4)
        out["4 s later: still unlocked"] = until() > 0
        out["200000000"] = unlock(200000000)
        out["200000000 stands for 100000000"] = abs(until() - time.time() - 100000000) < 30
        out["negative"] = unlock(-1)
        out["wrong while unlocked"] = unlock(5, "wrong")
        out["after the wrong one: unlocked"] = until() > 0
        out["empty"] = unlock(5, "")
        return out

    def signer_io(self, node):
        """What becomes of a signer's output."""
        folder = Path(self.options.tmpdir) / f"signer-{node.index}"
        folder.mkdir()
        script = folder / "signer"
        script.write_text(f"#!/bin/sh\ncat > /dev/null\n. '{folder}/mode'\n")
        script.chmod(0o755)
        good = '[{"fingerprint":"00000001","model":"m"}]'
        modes = {
            "one line": f"echo '{good}'",
            "no newline": f"printf '%s' '{good}'",
            "two lines": f"echo '{good}'; echo garbage",
            "the second line good": f"echo garbage; echo '{good}'",
            "an empty first line": f"echo; echo '{good}'",
            "exit 3": f"echo '{good}'; echo wrong >&2; exit 3",
            "exit 3 without a word": "exit 3",
            "killed": "kill -9 $$",
            "nothing": "true",
            "garbage": "echo garbage",
            "on stderr too": f"echo noise >&2; echo '{good}'",
            "an object": "echo '{\"error\":\"broken\"}'",
            "an entry with an error": "echo '[{\"fingerprint\":\"00000001\",\"error\":\"broken\"}]'",
            "error null": "echo '[{\"fingerprint\":\"00000001\",\"model\":\"m\",\"error\":null}]'",
            "no model": "echo '[{\"fingerprint\":\"00000001\"}]'",
            "no fingerprint": "echo '[{\"model\":\"m\"}]'",
            "one twice": "echo '[{\"fingerprint\":\"00000001\",\"model\":\"a\"},"
                         "{\"fingerprint\":\"00000001\",\"model\":\"b\"}]'",
            "a fingerprint that is none": "echo '[{\"fingerprint\":\"xyz\",\"model\":\"m\"}]'",
            "3 s": f"sleep 3; echo '{good}'",
        }
        (folder / "mode").write_text(modes["one line"])
        self.again(node, f"-signer={script}")
        out = {}
        for what, body in modes.items():
            (folder / "mode").write_text(body + "\n")
            try:
                out[what] = node.enumeratesigners()
            except JSONRPCException as error:
                text = error.error["message"].replace(str(folder), "<folder>")
                out[what] = {"code": error.error["code"], "text": self.clean(text)}
        return out

    def message_headers(self, node):
        """`verifymessage` of a good signature under each of the 256 first bytes it can have."""
        out = {}
        for kind in ("compressed", "uncompressed"):
            key = ECKey()
            key.set(bytes([7] * 32), kind == "compressed")
            wif = bytes_to_wif(key.get_bytes(), kind == "compressed")
            [address] = node.deriveaddresses(descsum_create(f"pkh({key.get_pubkey().get_bytes().hex()})"))
            signature = bytearray(base64.b64decode(node.signmessagewithprivkey(wif, "a message")))
            answers = collections.defaultdict(list)
            for header in range(256):
                signature[0] = header
                shown = base64.b64encode(bytes(signature)).decode()
                try:
                    answer = str(node.verifymessage(address, shown, "a message"))
                except JSONRPCException as error:
                    answer = f"code {error.error['code']}: {self.clean(error.error['message'])}"
                answers[answer].append(header)
            out[kind] = {answer: headers if len(headers) < 40 else f"the other {len(headers)}"
                         for answer, headers in sorted(answers.items())}
        out["64 bytes"] = self.refusal(node.verifymessage, address, base64.b64encode(bytes(64)).decode(), "a")
        out["no base64"] = self.refusal(node.verifymessage, address, "???", "a")
        return out

    def psbt_version(self, node):
        """A version 0 PSBT that says so in a version field."""
        coin = [{"txid": "11" * 32, "vout": 0}]
        plain = node.createpsbt(coin, {"data": "00"}, 0, True, 2, 0)
        parsed = PSBT.from_base64(plain)
        field = 0xfb
        out = {"createpsbt writes the field": field in parsed.g.map}
        parsed.g.map[field] = struct.pack("<I", 0)
        marked = parsed.to_base64()
        out["decodepsbt"] = self.refusal(node.decodepsbt, marked)
        if out["decodepsbt"] is None:
            out["psbt_version"] = node.decodepsbt(marked)["psbt_version"]
            out["combinepsbt keeps it"] = field in PSBT.from_base64(node.combinepsbt([marked, marked])).g.map
        for version in (1, 3, 0xffffffff):
            parsed.g.map[field] = struct.pack("<I", version)
            out[f"version {version}"] = self.refusal(node.decodepsbt, parsed.to_base64())
        parsed.g.map[field] = b"\x00\x00"
        out["a field of 2 bytes"] = self.refusal(node.decodepsbt, parsed.to_base64())
        return out

    # -- fees, transactions and the chain (spec/03b, 04a) ----------------------------------------------------------

    def conf_target(self, node):
        """The bounds of a confirmation target."""
        _, wallet = self.make(node, "target")
        self.pay(wallet.getnewaddress())
        foreign = self.miner.getnewaddress()
        out = {}
        for target in (0, 1, 1008, 1009, -1):
            out[f"estimatesmartfee {target}"] = self.refusal(node.estimatesmartfee, target)
            out[f"sendtoaddress {target}"] = self.refusal(
                wallet.sendtoaddress, address=foreign, amount=Decimal("0.01"), conf_target=target,
                estimate_mode="economical")
            out[f"fundrawtransaction {target}"] = self.refusal(
                wallet.fundrawtransaction, wallet.createrawtransaction([], {foreign: Decimal("0.01")}),
                {"conf_target": target, "estimate_mode": "economical"})
        return out

    def paytxfee(self, node):
        """A start with the option that is gone."""
        self.stop_node(node.index)
        node.changed = True
        out = {}
        for option in ("-paytxfee=0.0001", "-txconfirmtarget=0", "-txconfirmtarget=1009"):
            try:
                self.start_node(node.index, extra_args=[*self.extra_args[node.index], option])
            except FailedToStartError as error:
                text = str(error).split("during initialization. ")[-1].replace("*" * 24, "").strip()
                self.ended(node)
                out[option] = {"refused": self.clean(text)}
                continue
            out[option] = "started"
            self.stop_node(node.index)
        return out

    def notifications(self, node):
        """How often `-walletnotify` runs for one payment."""
        told = Path(self.options.tmpdir) / f"told-{node.index}"
        told.touch()
        self.again(node, f"-walletnotify=echo %w %s %h >> {told}")
        name, wallet = self.make(node, "told")

        def lines():
            # On Core the miner's wallet has notifications too.
            return [line for line in told.read_text().splitlines() if line.split()[0].strip("'") == name]

        def settled():
            """The lines so far, once no more came for 2 s: `unconfirmed` or `confirmed` each."""
            count, since = -1, time.time()
            while time.time() - since < 2:
                now = len(lines())
                if now != count:
                    count, since = now, time.time()
                time.sleep(0.1)
            kinds = ["unconfirmed" if line.endswith(" -1") else "confirmed" for line in lines()]
            return dict(sorted(collections.Counter(kinds).items()))

        self.miner.sendtoaddress(wallet.getnewaddress(), 1)
        self.sync_mempools()
        out = {"in the mempool": settled()}
        self.mine()
        out["in a block"] = settled()
        wallet.rescanblockchain(node.getblockcount() - 1)
        out["after a rescan"] = settled()
        self.mine()
        out["a block later"] = settled()
        return out

    def resubmitted(self, node):
        """A payment that no mempool has after a restart: does the node get it back, and does a peer hear of it?"""
        other = self.nodes[1 - node.index]
        name, wallet = self.make(node, "resubmit")
        self.pay(wallet.getnewaddress())
        foreign = self.miner.getnewaddress()
        self.disconnect_nodes(0, 1)
        txid = wallet.sendtoaddress(foreign, Decimal("0.5"))
        self.again(node, "-persistmempool=0", f"-wallet={name}", alone=True)
        deadline = time.time() + 20
        while txid not in node.getrawmempool() and time.time() < deadline:
            time.sleep(0.2)
        out = {"in the node's mempool after the start": txid in node.getrawmempool()}
        self.connect_nodes(0, 1)
        time.sleep(15)
        out["a peer has it 15 s later"] = txid in other.getrawmempool()
        return out

    def reorganized(self, node):
        """The `AddToWallet` lines while two blocks go and three come, which have one payment again and one that
        conflicts with the other."""
        core = self.nodes[1]
        name, wallet = self.make(node, "reorg")
        for _ in range(2):
            self.miner.sendtoaddress(wallet.getnewaddress(address_type="bech32"), 1)
        self.mine()
        coins = wallet.listunspent()
        foreign = self.miner.getnewaddress()

        def spend(coin, amount):
            raw = wallet.createrawtransaction([{"txid": coin["txid"], "vout": coin["vout"]}], {foreign: amount})
            return wallet.signrawtransactionwithwallet(raw)["hex"]

        kept, lost = spend(coins[0], Decimal("0.99")), spend(coins[1], Decimal("0.99"))
        instead = spend(coins[1], Decimal("0.98"))
        names = {node.decoderawtransaction(kept)["txid"]: "kept", node.decoderawtransaction(lost)["txid"]: "lost",
                 node.decoderawtransaction(instead)["txid"]: "instead"}
        payout = self.miner.getnewaddress()
        fork = core.getblockcount() + 1
        self.generateblock(core, payout, [kept])
        self.generateblock(core, payout, [lost])
        # The chain that will win, made on Core with our side away; then both see it at once.
        self.disconnect_nodes(0, 1)
        gone = core.getblockhash(fork)
        core.invalidateblock(gone)
        for hexes in ([kept, instead], [], []):
            self.generateblock(core, payout, hexes, sync_fun=self.no_op)
        new_tip = core.getbestblockhash()
        wallet.syncwithvalidationinterfacequeue()
        start = node.debug_log_size()
        if node.index == 1:
            # Core goes back to the old chain and then over to the new one in one step.
            first_new = core.getblockhash(fork)
            core.invalidateblock(first_new)
            core.reconsiderblock(gone)
            assert core.getblockcount() == fork + 1
            wallet.syncwithvalidationinterfacequeue()
            start = node.debug_log_size()
            core.reconsiderblock(first_new)
        self.connect_nodes(0, 1)
        self.wait_until(lambda: node.getbestblockhash() == new_tip)
        self.sync_all()
        wallet.syncwithvalidationinterfacequeue()
        # On Core the miner's wallet has such lines too.
        found = re.findall(rf"\[{name}\] AddToWallet ([0-9a-f]{{64}}) (new, update|new|update|no-change) (\w+)",
                           self.debug_log(node, start))
        # Core made the winning chain itself, so there its wallet has met `instead` before: not `new` as on ours.
        lines = [f"{names[txid]}: {state}" if names[txid] == "instead" else f"{names[txid]}: {status} {state}"
                 for txid, status, state in found if txid in names]
        final = {what: wallet.gettransaction(txid)["confirmations"] for txid, what in names.items()}
        return {"lines": lines, "confirmations": final}

    def hangup(self, node):
        """A `rescanblockchain` whose caller goes away."""
        name, wallet = self.make(node, "hangup")
        self.pay(wallet.getnewaddress())
        start = node.debug_log_size()
        user, password = (node.datadir_path / "regtest" / ".cookie").read_text().split(":")
        token = base64.b64encode(f"{user}:{password}".encode()).decode()
        connection = http.client.HTTPConnection("127.0.0.1", rpc_port(node.index))
        body = json.dumps({"method": "rescanblockchain", "params": [0], "id": 1})
        connection.request("POST", f"/wallet/{name}", body, {"Authorization": f"Basic {token}"})
        connection.close()
        deadline = time.time() + 30
        while "Rescan completed in" not in self.debug_log(node, start) and time.time() < deadline:
            time.sleep(0.2)
        log = self.debug_log(node, start)
        return {"started": "Rescan started from block" in log, "completed": "Rescan completed in" in log,
                "scanning afterwards": wallet.getwalletinfo()["scanning"]}

    def warmup_texts(self, node):
        """The -28 texts while a wallet of the startup is opened that has blocks to catch up with. The polls see some of
        them, by chance."""
        name, _ = self.make(node, "warm")
        node.unloadwallet(name)
        self.mine(100)
        self.stop_node(node.index)
        node.changed = True
        node.start([*self.extra_args[node.index], f"-wallet={name}"])
        cookie = node.datadir_path / "regtest" / ".cookie"
        texts, deadline = [], time.time() + 120
        while time.time() < deadline:
            try:
                user, password = cookie.read_text().split(":")
                token = base64.b64encode(f"{user}:{password}".encode()).decode()
                connection = http.client.HTTPConnection("127.0.0.1", rpc_port(node.index), timeout=30)
                connection.request("POST", "/", '{"method":"getwalletinfo","params":[],"id":1}',
                                   {"Authorization": f"Basic {token}"})
                answer = json.loads(connection.getresponse().read())
                connection.close()
            except (OSError, ValueError, http.client.HTTPException):
                time.sleep(0.002)
                continue
            if answer["error"] is None:
                break
            text = f"{answer['error']['code']} {self.clean(answer['error']['message'])}"
            if text not in texts:
                texts.append(text)
        node.wait_for_rpc_connection()
        return {"texts": texts, "opened": name in node.listwallets()}

    def warmup_judge(self, ours, _core):
        """Until the wallet is open every answer of ours is a -28 (TR-071 has the texts of the node's start)."""
        others = [text for text in ours["texts"] if not text.startswith("-28 ")]
        return ([f"answered with {others}"] if others else []) + ([] if ours["opened"] else ["the wallet is not open"])

    def binary(self, node):
        """What the program says of itself: external signers, and the SQLite it has."""
        shown = subprocess.run(node.binaries.node_argv() + ["-help-debug"], capture_output=True, text=True).stdout
        versions = re.findall(r"Using SQLite Version ([0-9.]+)", self.debug_log(node))
        return {"-signer is there": "-signer=<cmd>" in shown, "sqlite": sorted(set(versions))}

    def begin(self):
        # A run with Core on both sides: there is no node of ours beside the program.
        self.control = not (Path(self.nodes[0].binaries.node_argv()[0]).parent / "rbitcoin-node").is_file()
        self.log.info(f"NOTE probes: {'Core on both sides' if self.control else 'ours beside Core'}")
        core = self.nodes[1]
        core.createwallet(wallet_name="miner")
        self.miner = core.get_wallet_rpc("miner")
        self.generatetoaddress(core, 130, self.miner.getnewaddress())
        for node in self.nodes:
            node.changed = False

    def finish(self):
        assert not self.failures, f"checks that found a difference: {self.failures}"

    def run_test(self):
        self.begin()
        self.probe("load-writes", self.load_writes, ignore=("unloadwallet_file", "stop_file"))
        self.probe("kill9", self.kill9, core_only="ours is killed inside its writes by crash.py (CF-046)")
        self.probe("lock-drop", self.lock_drop, judge=self.lock_drop_judge)
        self.probe("lock-selftest", self.lock_selftest, core_only="it asks the filesystems, not a node")
        self.probe("encrypt-journal", self.encrypt_journal, judge=self.encrypt_journal_judge)
        self.probe("restore-hostile", self.restore_hostile, judge=self.restore_hostile_judge)
        self.probe("unknown-record", self.unknown_records)
        self.probe("unknown-flag", self.unknown_flags, judge=self.unknown_flags_judge)
        self.probe("unused-desc", self.unused_descriptor, core_only="addhdkey is M3's; what follows is ours")
        self.unused_in_ours()
        self.probe("lh-upgrade", self.lh_upgrade)
        self.probe("backup", self.backup)
        self.probe("dump-order", self.dump_order, core_only="it asks bitcoin-wallet, which is Core's on both sides")
        self.probe("encryption", self.encryption)
        self.probe("keypool", self.keypool)
        self.probe("tx-encoding", self.tx_encoding)

        self.probe("apostrophe-mixed", self.apostrophes)
        self.probe("checksum-charset", self.checksum_texts)
        self.probe("getdescriptorinfo-checksum", self.descriptorinfo)
        self.probe("import-order", self.import_checks)
        self.probe("import-timestamp-partial", self.import_partial)
        self.probe("importdescriptors-now", self.import_now)
        self.probe("locked-topup", self.locked_top_up)
        self.probe("relock-timer", self.relock)
        self.probe("signer-io", self.signer_io)
        self.probe("verifymessage-header", self.message_headers)
        self.probe("psbt-v0-version-field", self.psbt_version)

        self.probe("max-conf-target", self.conf_target)
        self.probe("paytxfee-refused", self.paytxfee)
        self.probe("walletnotify-nochange", self.notifications)
        self.probe("startup-resubmit-no-relay", self.resubmitted)
        self.probe("reorg-event-order", self.reorganized)
        self.probe("rescan-survives-hangup", self.hangup)
        self.probe("warmup-28-texts", self.warmup_texts, judge=self.warmup_judge, ignore=("texts",))
        self.probe("sqlite-version", self.binary, ignore=("sqlite",))
        self.finish()


if __name__ == "__main__":
    ProbesTest(__file__).main()
