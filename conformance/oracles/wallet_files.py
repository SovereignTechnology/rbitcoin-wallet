#!/usr/bin/env python3
"""Oracle 4 (spec/09 §6): one wallet file, two programs. Node 0 is ours, node 1 is Bitcoin Core 32.1, on one chain.

CF-041 we write, Core reads: Core loads a wallet we made and used, and its read-out equals ours.
CF-042 Core writes, we read (32.1 only here; the older releases are wallet_backwards_compatibility.py's).
CF-043 zero unexplained writes: the other side opens and closes the wallet, and no record changes. Both sides run
       with the same `-keypool` and one chain, and the mempool is empty, so every write of spec/05 §7.3 rewrites a
       record with the bytes it had.
CF-045 locking, in the three layouts of spec/09. For a wallet named by absolute path, and for a wallet named by
       name in a `-walletdir` both sides share, outside either datadir: while one side has it loaded the other
       cannot open it, also after the holder ran `listwalletdir`, `backupwallet` and a `loadwallet` by its path;
       once it is unloaded, the other side can. At each of those points a process of neither side asks SQLite for
       an exclusive lock on the wallet and rolls back at once (probe:lock-drop): while ours holds the wallet it
       must be refused; while Core holds it, what it gets is recorded, since Core 32.1 drops its own lock after
       its `listwalletdir` (spec/11 C1). A shared datadir: either program started on the datadir the other runs
       on stops with Core's lock error.
CF-047 encryption: a wallet encrypted on either side unlocks with the same passphrase on the other, and a
       passphrase change on one side is the one the other asks for.

Run by conformance/harness/run_oracle.py with Core's framework on the path, never on a workstation. A difference
is reported by field path or record type only: the values hold addresses and descriptors (spec/06 SE-001).
"""
import hashlib
import json
import os
import shutil
import sqlite3
import subprocess
from decimal import Decimal
from pathlib import Path

from test_framework.authproxy import JSONRPCException
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_raises_rpc_error

# The version number of the release the framework is told node 1 is: its binary is <releases>/v32.1/bin.
CORE = 320100
ADDRESS_TYPES = ("legacy", "p2sh-segwit", "bech32", "bech32m")
DUMP_FRAME = {"BITCOIN_CORE_WALLET_DUMP", "format", "checksum"}
# Core's refusal of a wallet another process has locked (core:src/wallet/sqlite.cpp:295), and ours once Core has
# dropped its lock (spec/06 SE-081: after its own listwalletdir and the like) and only its journal is left
# (spec/05 WF-171, rbw-walletdb rails.rs `check_journal`).
LOCK_TEXT = "Unable to obtain an exclusive lock"
JOURNAL_TEXT = "Another program has it open"
# Core's error for a datadir another process has locked (core:src/init.cpp:1237), as its user sees it on stderr.
DATADIR_LOCK_TEXT = "Error: Cannot obtain a lock on directory "


def canonical(value):
    """A JSON value with every list of objects sorted, so that order alone is no difference."""
    if isinstance(value, dict):
        return {key: canonical(item) for key, item in value.items()}
    if isinstance(value, list):
        items = [canonical(item) for item in value]
        return sorted(items, key=lambda item: json.dumps(item, sort_keys=True, default=str))
    return value


def is_number(value):
    """A JSON number: Python counts `True` among its integers, and holds it equal to 1."""
    return isinstance(value, (int, Decimal)) and not isinstance(value, bool)


def differing_paths(a, b, path="$"):
    """Where two JSON values differ, as paths: never the values."""
    if isinstance(a, dict) and isinstance(b, dict):
        out = []
        for key in sorted(set(a) | set(b)):
            if key not in a:
                out.append(f"{path}.{key} (only Core's)")
            elif key not in b:
                out.append(f"{path}.{key} (only ours)")
            else:
                out += differing_paths(a[key], b[key], f"{path}.{key}")
        return out
    if isinstance(a, list) and isinstance(b, list):
        if len(a) != len(b):
            return [f"{path} (length {len(a)} vs {len(b)})"]
        out = []
        for i, (x, y) in enumerate(zip(a, b)):
            out += differing_paths(x, y, f"{path}[{i}]")
        return out
    if type(a) is not type(b) and not (is_number(a) and is_number(b)):
        return [f"{path} (type {type(a).__name__} vs {type(b).__name__})"]
    return [] if a == b else [path]


def record_type(key_hex):
    """The type string a wallet record's key starts with (spec/05 §3): a length byte, then ASCII."""
    key = bytes.fromhex(key_hex)
    if not key or key[0] >= 0xfd or len(key) < 1 + key[0]:
        return "?"
    return key[1:1 + key[0]].decode("ascii", "replace")


class WalletFilesTest(BitcoinTestFramework):
    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 2
        # CF-045's backupwallet names a path outside the wallet's folder, which the launcher opens for the confined
        # wallet process (SE-053).
        self.extra_args = [["-keypool=100"], ["-keypool=100"]]
        self.failures = []

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def setup_nodes(self):
        self.add_nodes(self.num_nodes, extra_args=self.extra_args, versions=[None, CORE])
        self.start_nodes()

    # -- what is compared ---------------------------------------------------------------------------------------

    def check(self, name, problems):
        """Record one check's outcome; every check runs, and the test fails at the end if any did."""
        if problems:
            self.log.info(f"CHECK {name}: DIFF {len(problems)}")
            for problem in problems[:40]:
                self.log.info(f"CHECK {name}:   {problem}")
            self.failures.append(name)
        else:
            self.log.info(f"CHECK {name}: ok")

    def read_out(self, wallet, addresses):
        """What CF-041 compares: everything a client reads of a wallet that does not depend on the process."""
        info = wallet.getwalletinfo()
        for key in ("scanning", "unlocked_until"):
            info.pop(key, None)
        out = {
            "getwalletinfo": info,
            "getbalances": wallet.getbalances(),
            "listtransactions": wallet.listtransactions("*", 10000, 0, True),
            "listunspent": wallet.listunspent(0),
            "listdescriptors": wallet.listdescriptors(),
            "listlabels": wallet.listlabels(),
            "listlockunspent": wallet.listlockunspent(),
            "listaddressgroupings": wallet.listaddressgroupings(),
            "listsinceblock": wallet.listsinceblock(),
        }
        out["labels"] = {label: wallet.getaddressesbylabel(label) for label in out["listlabels"]}
        # By index, so that a path names no address.
        out["getaddressinfo"] = {f"address{i}": wallet.getaddressinfo(a) for i, a in enumerate(addresses)}
        return canonical(out)

    def private_digest(self, wallet):
        """A hash of the private descriptors: equal on both sides when the keys decrypt the same."""
        text = json.dumps(canonical(wallet.listdescriptors(True)["descriptors"]), sort_keys=True, default=str)
        return hashlib.sha256(text.encode()).hexdigest()

    def dump(self, wallet_dat, label):
        """`bitcoin-wallet dump` of a copy taken while no process holds the wallet (spec/05 WF-161), as a set of
        record lines without the frame lines (WF-160)."""
        name = "dumped"
        datadir = Path(self.options.tmpdir) / "dumps" / label
        folder = datadir / "regtest" / "wallets" / name
        folder.mkdir(parents=True)
        shutil.copyfile(wallet_dat, folder / "wallet.dat")
        dumpfile = datadir / "dump.txt"
        tool = os.environ["BITCOINWALLET"]
        subprocess.run([tool, f"-datadir={datadir}", "-regtest", f"-wallet={name}", f"-dumpfile={dumpfile}", "dump"],
                       check=True, capture_output=True)
        records = set()
        for line in dumpfile.read_text().splitlines():
            key, _, value = line.partition(",")
            if key not in DUMP_FRAME:
                records.add((key, value))
        return records

    def record_changes(self, before, after):
        """CF-043's finding, by record type: how many were added, removed or rewritten with other bytes."""
        keys_before = {key: value for key, value in before}
        keys_after = {key: value for key, value in after}
        changes = {}
        for key in set(keys_before) | set(keys_after):
            if key not in keys_before:
                kind = "added"
            elif key not in keys_after:
                kind = "removed"
            elif keys_before[key] != keys_after[key]:
                kind = "changed"
            else:
                continue
            changes[(record_type(key), kind)] = changes.get((record_type(key), kind), 0) + 1
        return [f"{kind} {count} {rtype}" for (rtype, kind), count in sorted(changes.items())]

    # -- moving a file between the two ------------------------------------------------------------------------------

    def wallet_file(self, node, name):
        folder = node.wallets_path / name
        journal = folder / "wallet.dat-journal"
        assert not journal.exists(), f"a hot journal was left beside {name} on node {node.index} (spec/05 W2)"
        assert not (folder / "wallet.dat-wal").exists(), f"{name} on node {node.index} is in WAL mode"
        return folder / "wallet.dat"

    def move(self, source, target, name):
        """Copy a wallet that `source` has unloaded into `target`'s walletdir, replacing what was there."""
        folder = target.wallets_path / name
        folder.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(self.wallet_file(source, name), folder / "wallet.dat")

    # -- the scenario --------------------------------------------------------------------------------------------

    def use(self, wallet, miner):
        """What a user does with a wallet: addresses of every type with labels, payments in, a payment out with
        change, a coin locked across restarts, a label changed. Ends with an empty mempool."""
        addresses = []
        for kind in ADDRESS_TYPES:
            addresses.append(wallet.getnewaddress(label=f"label-{kind}", address_type=kind))
        addresses.append(wallet.getnewaddress(label="", address_type="bech32"))
        addresses.append(wallet.getrawchangeaddress("bech32"))
        for i, address in enumerate(addresses):
            miner.sendtoaddress(address, Decimal("0.5") + Decimal(i) / 10)
        self.generate(self.nodes[1], 1)
        wallet.sendtoaddress(miner.getnewaddress(), Decimal("0.7"))
        self.generate(self.nodes[1], 1)
        coin = wallet.listunspent()[0]
        wallet.lockunspent(False, [{"txid": coin["txid"], "vout": coin["vout"]}], True)
        wallet.setlabel(addresses[0], "relabelled")
        addresses += [a for group in wallet.listaddressgroupings() for a, *_ in group if a not in addresses]
        return addresses

    def round_trip(self, maker, opener, name, miner):
        """CF-041 or CF-042, then CF-043: `maker` makes and uses a wallet; `opener` reads it, then closes it."""
        ours = maker.index == 0
        direction = "ours to Core" if ours else "Core to ours"
        maker.createwallet(wallet_name=name)
        wallet = maker.get_wallet_rpc(name)
        addresses = self.use(wallet, miner)
        made = self.read_out(wallet, addresses)
        # Something to compare: the payments in and out, and the records of a wallet that has them.
        assert len(made["listtransactions"]) >= len(addresses), "the wallet has fewer transactions than addresses"
        maker.unloadwallet(name)
        before = self.dump(self.wallet_file(maker, name), f"{name}-before")
        types = {record_type(key) for key, _ in before}
        assert {"walletdescriptor", "walletdescriptorcache", "tx", "bestblock_nomerkle"} <= types, sorted(types)
        self.log.info(f"{name}: {len(before)} records, {len(made['listtransactions'])} transactions, "
                      f"{len(addresses)} addresses")
        self.move(maker, opener, name)

        opener.loadwallet(name)
        read = self.read_out(opener.get_wallet_rpc(name), addresses)
        self.check(f"{'CF-041' if ours else 'CF-042'} read-out, {direction}", differing_paths(read, made))
        opener.unloadwallet(name)
        after = self.dump(self.wallet_file(opener, name), f"{name}-after")
        self.check(f"CF-043 records after the other side's load and unload, {direction}",
                   self.record_changes(before, after))
        return after

    def control(self, name, before):
        """The comparison sees a write: Core opens the wallet again with a larger keypool and tops it up, which
        rewrites every active descriptor's record with a larger range end (spec/05 §7.3 W9; these descriptors derive
        unhardened, so no cache record is added: the lab of 2026-12-07 found none). Then node 1 is as it was."""
        core = self.nodes[1]
        self.restart_node(1, extra_args=["-keypool=150"])
        self.connect_nodes(0, 1)
        core.loadwallet(name)
        core.unloadwallet(name)
        after = self.dump(self.wallet_file(core, name), f"{name}-control")
        changes = self.record_changes(before, after)
        seen = any(change.startswith("changed") and change.endswith(" walletdescriptor") for change in changes)
        self.log.info(f"control: {changes}")
        self.check("control: a top-up by Core is seen as rewritten descriptor records",
                   [] if seen else [f"not seen; the changes were {changes}"])
        self.restart_node(1, extra_args=self.extra_args[1])
        self.connect_nodes(0, 1)

    def encryption(self, maker, other, name, miner):
        """CF-047: encrypted on `maker`, unlocked and re-keyed on `other`, unlocked with the new passphrase on
        `maker` again, with the same keys each time."""
        direction = "ours first" if maker.index == 0 else "Core first"
        problems = []
        maker.createwallet(wallet_name=name, passphrase="first passphrase")
        wallet = maker.get_wallet_rpc(name)
        miner.sendtoaddress(wallet.getnewaddress(), 1)
        self.generate(self.nodes[1], 1)
        wallet.walletpassphrase("first passphrase", 600)
        keys = self.private_digest(wallet)
        maker.unloadwallet(name)
        self.move(maker, other, name)

        other.loadwallet(name)
        there = other.get_wallet_rpc(name)
        assert_raises_rpc_error(-14, None, there.walletpassphrase, "wrong passphrase", 600)
        there.walletpassphrase("first passphrase", 600)
        if self.private_digest(there) != keys:
            problems.append("the keys the other side decrypts differ")
        there.walletlock()
        there.walletpassphrasechange("first passphrase", "second passphrase")
        other.unloadwallet(name)
        self.move(other, maker, name)

        maker.loadwallet(name)
        back = maker.get_wallet_rpc(name)
        assert_raises_rpc_error(-14, None, back.walletpassphrase, "first passphrase", 600)
        back.walletpassphrase("second passphrase", 600)
        if self.private_digest(back) != keys:
            problems.append("the keys after the passphrase change differ")
        # The keys sign: a payment out, mined.
        back.sendtoaddress(miner.getnewaddress(), Decimal("0.3"))
        self.generate(self.nodes[1], 1)
        if back.getbalances()["mine"]["trusted"] >= 1:
            problems.append("the payment out did not leave the wallet")
        back.walletlock()
        maker.unloadwallet(name)
        self.check(f"CF-047 encryption, {direction}", problems)

    @staticmethod
    def third_opener(wallet_file):
        """Whether a process of neither side obtains SQLite's exclusive lock on a wallet file: it asks and rolls back
        at once, writing nothing (probe:lock-drop, conformance/probes/core-32.1/probe.py `p_lock_drop`)."""
        try:
            con = sqlite3.connect(f"file:{wallet_file}?mode=rw", uri=True, timeout=0.3, isolation_level=None)
            try:
                con.execute("BEGIN EXCLUSIVE")
                con.execute("ROLLBACK")
            finally:
                con.close()
            return True
        except sqlite3.Error:
            return False

    def locking(self, holder, other, name, walletdir=None):
        """CF-045: `holder` loads a wallet, `other` asks for it: by its absolute path, or by its name when both share
        `walletdir`."""
        direction = "ours holds, Core asks" if holder.index == 0 else "Core holds, ours asks"
        layout = "by absolute path" if walletdir is None else "in a shared -walletdir"
        problems, guards, taken = [], [], []
        holder.createwallet(wallet_name=name)
        path = str((holder.wallets_path if walletdir is None else Path(walletdir)) / name)
        asked = path if walletdir is None else name
        wallet_file = Path(path) / "wallet.dat"

        def refused(when):
            if self.third_opener(wallet_file):
                if holder.index == 0:
                    problems.append(f"{when}: a third process obtained the lock")
                else:
                    taken.append(when)
            try:
                other.loadwallet(asked)
            except JSONRPCException as error:
                code, message = error.error["code"], error.error["message"]
                # Core's own assertion for this case (core:test/functional/wallet_multiwallet.py:458).
                if code == -4 and LOCK_TEXT in message:
                    guards.append(f"{when}: the lock")
                elif code == -4 and other.index == 0 and JOURNAL_TEXT in message:
                    guards.append(f"{when}: the journal rule")
                else:
                    problems.append(f"{when}: refused with code {code} and another text")
                return
            problems.append(f"{when}: the other side opened it")
            other.unloadwallet(asked)

        refused("while loaded")
        holder.listwalletdir()
        refused("after listwalletdir")
        holder.get_wallet_rpc(name).backupwallet(str(Path(self.options.tmpdir) / f"{name}.backup"))
        refused("after backupwallet")
        try:
            holder.loadwallet(path)
        except JSONRPCException:
            pass
        refused("after a loadwallet by the absolute path on the holder")
        holder.unloadwallet(name)
        try:
            other.loadwallet(asked)
            other.unloadwallet(asked)
        except JSONRPCException as error:
            problems.append(f"once unloaded, the other side could not open it: code {error.error['code']}")
        self.log.info(f"CF-045 {layout}, {direction}: refused by {guards}")
        if holder.index == 1:
            self.log.info(f"CF-045 {layout}, {direction}: probe:lock-drop, a third process obtained Core's lock "
                          f"{taken or 'at no point'}")
        self.check(f"CF-045 locking {layout}, {direction}", problems)

    def datadir_lock(self, running, starter):
        """CF-045 with a shared datadir: the program of `starter` is started on the datadir `running` has, with an empty
        configuration file (and `-allowignoredconf`, since the datadir has a `bitcoin.conf` of its own:
        core:src/common/init.cpp:67-96) and no settings file, and must stop with Core's lock error
        (core:src/init.cpp:1230-1246) before it starts anything. If it starts, `subprocess.run` kills it at the timeout.
        Another error is reported by its `Error:` line, with the test's directory masked: Core's init texts hold no
        addresses or keys."""
        direction = "ours runs, Core starts" if running.index == 0 else "Core runs, ours starts"
        empty = Path(self.options.tmpdir) / "empty.conf"
        empty.write_text("")
        argv = starter.binaries.node_argv() + [
            f"-datadir={running.datadir_path}", f"-conf={empty}", "-allowignoredconf", "-nosettings", "-regtest",
            "-server=0", "-listen=0",
        ]
        problems = []
        try:
            done = subprocess.run(argv, capture_output=True, timeout=60 * self.options.timeout_factor)
        except subprocess.TimeoutExpired:
            problems.append("the second program started on a datadir in use")
        else:
            if done.returncode == 0:
                problems.append("the second program exited 0")
            else:
                stderr = done.stderr.decode(errors="replace")
                if DATADIR_LOCK_TEXT not in stderr:
                    error = next((line for line in stderr.splitlines() if line.startswith("Error:")), "no Error: line")
                    error = error.replace(str(self.options.tmpdir), "<tmpdir>")[:200]
                    problems.append(f"the second program exited {done.returncode} without Core's lock error: {error}")
        self.check(f"CF-045 locking in a shared datadir, {direction}", problems)

    def run_test(self):
        ours, core = self.nodes
        assert ours.wallets_path.parent.is_dir(), "our datadir has no chain folder where Core's has one"
        core.createwallet(wallet_name="miner")
        miner = core.get_wallet_rpc("miner")
        self.generatetoaddress(core, 110, miner.getnewaddress())

        after_core = self.round_trip(ours, core, "made_by_ours", miner)
        self.control("made_by_ours", after_core)
        # The restarts closed the miner's wallet and its connection.
        core.loadwallet("miner")
        miner = core.get_wallet_rpc("miner")
        self.round_trip(core, ours, "made_by_core", miner)
        self.encryption(ours, core, "encrypted_by_ours", miner)
        self.encryption(core, ours, "encrypted_by_core", miner)
        self.locking(ours, core, "locked_by_ours")
        self.locking(core, ours, "locked_by_core")
        self.datadir_lock(ours, core)
        self.datadir_lock(core, ours)
        # A `-walletdir` outside either datadir, the same for both.
        shared = Path(self.options.tmpdir) / "shared-walletdir"
        shared.mkdir()
        for node in self.nodes:
            self.restart_node(node.index, extra_args=self.extra_args[node.index] + [f"-walletdir={shared}"])
        self.locking(ours, core, "shared_by_ours", walletdir=shared)
        self.locking(core, ours, "shared_by_core", walletdir=shared)

        assert not self.failures, f"checks that found a difference: {self.failures}"


if __name__ == "__main__":
    WalletFilesTest(__file__).main()
