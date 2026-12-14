#!/usr/bin/env python3
"""Oracle 4, CF-048 (spec/09 §6): process isolation, the parts that need no confinement. Node 0 is ours, node 1 is
Bitcoin Core 32.1, on one chain that Core mines.

One wallet process each (spec/06 SE-014, spec/07 LA-206). Two wallets are loaded on our side, and each answers a
stream of calls over a connection of its own: new addresses, balances, a few payments out. In each round one of the
two `rbw-walletd` processes is killed with SIGKILL. Then:
- every call to the other wallet was answered, before the kill and after it, and its payments reach Core's mempool;
- the killed wallet leaves `listwallets`, and a call to it ends with the error Core gives for a wallet that is not
  loaded;
- no process is started for it until a `loadwallet`, which then loads it again.

A wallet outside the wallet directory, on each side:
- a wallet named by an absolute path outside the wallet directory is made, used, unloaded and loaded again;
- it is backed up to a destination outside either datadir, and restored from there under a plain name and under
  another absolute path; each restored wallet reads out as the original (CF-041);
- each side restores the other side's backup, and reads it out as the side that made it does;
- the calls that fail on Core fail alike on ours, code and text, with each side's paths replaced by one placeholder,
  and leave the same things behind: a destination in a missing directory, a destination that is a directory or a
  file that is no wallet, an earlier backup as destination, a source that is missing, a directory or no wallet, a
  name that is loaded, and an existing directory as the new wallet's path.

What each wallet process gave up, read from outside it in `/proc` (spec/06 §7): a seccomp filter, no new
privileges, no core file, and not dumpable, so that another process of the same user cannot read its `exe` link.
What the filter refuses is tried from inside a process under the same policy, `rbw_sandbox::WALLET_DENIED`, by
`crates/rbw-sandbox/tests/confine.rs`. The path rules (Landlock, spec/06 §7) are not active in this oracle: it backs up
and restores outside the datadir and the launcher's fd handoff (SE-053) is not built, so node 0 runs `-rbwallowfs`.
`crates/rbw-sandbox/tests/wallet_policy.rs` tries the rules themselves.

Run by conformance/harness/run_oracle.py with Core's framework on the path, never on a workstation. A difference is
reported by field path, case name, error code, or Core's text with the paths replaced; never by an address or a
descriptor (spec/06 SE-001).
"""
import os
import random
import signal
import threading
import time
from decimal import Decimal
from pathlib import Path

from test_framework.authproxy import AuthServiceProxy, JSONRPCException

from crash import WALLETD, walletd_pids
from wallet_files import WalletFilesTest, differing_paths

WALLETS = ("iso-a", "iso-b")
ROUNDS = 4
# Payments out per wallet and round: few enough that no chain of unconfirmed change reaches the mempool's limits.
SENDS = 4
SQLITE_HEADER = b"SQLite format 3\x00"


def outcome(call):
    """"ok", or the error's code and text."""
    try:
        call()
        return "ok"
    except JSONRPCException as e:
        return f"{e.error['code']} {e.error['message']}"


def what_is(path):
    """What is at a path, by kind only."""
    if not path.exists():
        return "nothing"
    if path.is_dir():
        return "a directory"
    with open(path, "rb") as f:
        return "an SQLite file" if f.read(16) == SQLITE_HEADER else "another file"


class Caller(threading.Thread):
    """Calls to one wallet until told to stop, each counted as answered or failed."""

    def __init__(self, url, payee):
        super().__init__(daemon=True)
        self.rpc = AuthServiceProxy(url, timeout=30)
        self.payee = payee
        self.stop = threading.Event()
        self.killed = threading.Event()
        self.answered = 0
        self.after_kill = 0
        self.failures = []
        self.txids = []

    def run(self):
        n = 0
        while not self.stop.is_set():
            n += 1
            try:
                if n % 3 == 0 and len(self.txids) < SENDS:
                    self.txids.append(self.rpc.sendtoaddress(self.payee, Decimal("0.001")))
                elif n % 3 == 1:
                    self.rpc.getnewaddress()
                else:
                    self.rpc.getbalances()
            except JSONRPCException as e:
                self.failures.append(str(e.error["code"]))
                time.sleep(0.05)
                continue
            except Exception as e:  # the connection itself
                self.failures.append(type(e).__name__)
                time.sleep(0.05)
                continue
            self.answered += 1
            if self.killed.is_set():
                self.after_kill += 1
            time.sleep(0.02)


class IsolationTest(WalletFilesTest):
    def set_test_params(self):
        super().set_test_params()
        # Backups and restores name paths outside the datadir; until the launcher hands the opened file to the wallet
        # (SE-053), those need the file system left as it was (`-rbwallowfs`).
        self.extra_args = [["-keypool=100", "-fallbackfee=0.0002", "-rbwallowfs"], ["-keypool=100"]]

    def walletds(self):
        return walletd_pids(self.nodes[0].process.pid)

    def confined(self):
        """What each wallet process gave up, as `/proc` shows it to another process."""
        problems = []
        pids = self.walletds()
        if not pids:
            return ["no wallet process"]
        def status_of(pid):
            return {key: value.strip() for key, value in
                    (line.split(":", 1) for line in Path(f"/proc/{pid}/status").read_text().splitlines()
                     if ":" in line)}

        for pid in pids:
            status = status_of(pid)
            for field, want in (("Seccomp", "2"), ("NoNewPrivs", "1")):
                if status.get(field, "") != want:
                    problems.append(f"{field} is {status.get(field, '') or 'missing'}, not {want}")
            # A filter of an outer sandbox, inherited, also reads "Seccomp: 2": the wallet process's own is one more
            # than its parent's (the field is in Linux 5.9 and later).
            parent = status_of(status["PPid"])
            if "Seccomp_filters" in status and "Seccomp_filters" in parent:
                want = int(parent["Seccomp_filters"]) + 1
                if int(status["Seccomp_filters"]) != want:
                    problems.append(f"Seccomp_filters is {status['Seccomp_filters']}, not its parent's + 1 = {want}")
            core = next((line.split()[4:6] for line in Path(f"/proc/{pid}/limits").read_text().splitlines()
                         if line.startswith("Max core file size")), None)
            if core != ["0", "0"]:
                problems.append(f"the core file limit is {core}, not 0")
            try:
                os.readlink(f"/proc/{pid}/exe")
                problems.append("its exe link is readable: the process is dumpable")
            except PermissionError:
                pass
        self.log.info(f"CHECK CF-048 confinement seen from outside: {len(pids)} wallet processes")
        return problems

    # -- one wallet process each --------------------------------------------------------------------------------

    def kill_one(self, r, rng, payee):
        ours_node, core_node = self.nodes
        problems = []
        pids = sorted(self.walletds())
        if len(pids) != 2:
            return [f"{len(pids)} {WALLETD} processes, not two"]
        callers = {name: Caller(f"{ours_node.url}/wallet/{name}", payee) for name in WALLETS}
        for caller in callers.values():
            caller.start()
        deadline = time.time() + 10
        while min(c.answered for c in callers.values()) < 5 and time.time() < deadline:
            time.sleep(0.05)
        os.kill(rng.choice(pids), signal.SIGKILL)
        for caller in callers.values():
            caller.killed.set()
        deadline = time.time() + 20
        while len(ours_node.listwallets()) == 2 and time.time() < deadline:
            time.sleep(0.2)
        loaded = ours_node.listwallets()
        # The other wallet goes on being asked for a while after the kill.
        time.sleep(2)
        for caller in callers.values():
            caller.stop.set()
        for caller in callers.values():
            caller.join(45)

        gone = [name for name in WALLETS if name not in loaded]
        if len(gone) != 1:
            return [f"{len(gone)} wallets left listwallets after one process was killed"]
        killed = gone[0]
        kept = next(name for name in WALLETS if name != killed)
        other = callers[kept]
        if other.is_alive():
            problems.append("a call to the other wallet had no answer within 45 s")
        if other.failures:
            problems.append(f"{len(other.failures)} calls to the other wallet failed: {sorted(set(other.failures))}")
        if other.after_kill == 0:
            problems.append("the other wallet answered no call after the kill")
        if callers[killed].is_alive():
            problems.append("a call to the killed wallet had no answer within 45 s")

        ours = outcome(lambda: ours_node.get_wallet_rpc(killed).getwalletinfo())
        core = outcome(lambda: core_node.get_wallet_rpc(killed).getwalletinfo())
        if ours != core:
            problems.append(f"a call to the killed wallet: ours {ours.split()[0]}, Core {core.split()[0]} "
                            f"for a wallet that is not loaded")
        if len(self.walletds()) != 1:
            problems.append(f"{len(self.walletds())} {WALLETD} processes before the reload, not one (LA-206)")

        self.sync_mempools()
        pool = set(core_node.getrawmempool())
        lost = [txid for txid in other.txids if txid not in pool]
        if lost:
            problems.append(f"{len(lost)} of the other wallet's {len(other.txids)} payments are not in Core's mempool")
        self.generate(core_node, 1)

        ours_node.loadwallet(killed)
        if sorted(ours_node.listwallets()) != sorted(WALLETS):
            problems.append("the killed wallet is not listed after its reload")
        if len(self.walletds()) != 2:
            problems.append(f"{len(self.walletds())} {WALLETD} processes after the reload, not two")
        self.log.info(f"CHECK CF-048 round {r}: the other wallet answered {other.answered} calls, {other.after_kill} "
                      f"after the kill, sent {len(other.txids)}; the killed one answered {callers[killed].answered}")
        return problems

    # -- a wallet outside the wallet directory ------------------------------------------------------------------

    def comparable(self, wallet, addresses):
        out = self.read_out(wallet, addresses)
        out["getwalletinfo"].pop("walletname", None)
        out["listdescriptors"].pop("wallet_name", None)
        return out

    def outside(self, miner):
        """Each side makes, uses, backs up and restores a wallet named by an absolute path; returns per side its
        folder outside the datadirs, the wallet's path, its backup and its addresses."""
        sides = {}
        for node in self.nodes:
            base = Path(self.options.tmpdir) / "outside" / f"n{node.index}"
            (base / "dir").mkdir(parents=True)
            path = str(base / "wallet")
            node.createwallet(wallet_name=path)
            wallet = node.get_wallet_rpc(path)
            addresses = self.use(wallet, miner)
            made = self.comparable(wallet, addresses)
            node.unloadwallet(path)
            node.loadwallet(path)
            self.check(f"CF-048 a wallet named by an absolute path loads again, node {node.index}",
                       differing_paths(self.comparable(wallet, addresses), made))
            backup = base / "wallet.bak"
            wallet.backupwallet(str(backup))
            for name in ("restored", str(base / "restored")):
                node.restorewallet(name, str(backup))
                self.check(f"CF-048 restored from a backup outside the datadir, under "
                           f"{'a plain name' if name == 'restored' else 'an absolute path'}, node {node.index}",
                           differing_paths(self.comparable(node.get_wallet_rpc(name), addresses), made))
            sides[node.index] = {"base": base, "path": path, "backup": backup, "addresses": addresses}

        ours_node, core_node = self.nodes
        for opener, maker in ((ours_node, core_node), (core_node, ours_node)):
            made = sides[maker.index]
            name = f"from-n{maker.index}"
            opener.restorewallet(name, str(made["backup"]))
            # Blocks were mined since `made`: the original is read again, at the same tip.
            original = self.comparable(maker.get_wallet_rpc(made["path"]), made["addresses"])
            self.check(f"CF-048 node {opener.index} restores node {maker.index}'s backup",
                       differing_paths(self.comparable(opener.get_wallet_rpc(name), made["addresses"]), original))
        return sides

    def failures_alike(self, sides):
        """The calls that fail on Core fail alike on ours, and leave the same behind."""
        for side in sides.values():
            (side["base"] / "junk-dest").write_bytes(b"no wallet\n" * 64)
            (side["base"] / "junk-src").write_bytes(b"no wallet\n" * 64)
        cases = [
            ("backup into a missing directory",
             lambda n, w, b, k: w.backupwallet(str(b / "missing" / "w.bak")),
             lambda n, b: what_is(b / "missing")),
            ("backup onto a directory",
             lambda n, w, b, k: w.backupwallet(str(b / "dir")),
             lambda n, b: what_is(b / "dir")),
            ("backup onto a file that is no wallet",
             lambda n, w, b, k: w.backupwallet(str(b / "junk-dest")),
             lambda n, b: what_is(b / "junk-dest")),
            ("backup onto an earlier backup",
             lambda n, w, b, k: w.backupwallet(str(k)),
             lambda n, b: what_is(b / "wallet.bak")),
            ("restore from a missing source",
             lambda n, w, b, k: n.restorewallet("r-missing", str(b / "nothing.bak")),
             lambda n, b: what_is(n.wallets_path / "r-missing")),
            ("restore from a directory",
             lambda n, w, b, k: n.restorewallet("r-dir", str(b / "dir")),
             lambda n, b: what_is(n.wallets_path / "r-dir")),
            ("restore from a file that is no wallet",
             lambda n, w, b, k: n.restorewallet("r-junk", str(b / "junk-src")),
             lambda n, b: what_is(n.wallets_path / "r-junk")),
            ("restore under a name that is loaded",
             lambda n, w, b, k: n.restorewallet("restored", str(k)),
             lambda n, b: what_is(n.wallets_path / "restored")),
            ("restore into an existing directory",
             lambda n, w, b, k: n.restorewallet(str(b / "dir"), str(k)),
             lambda n, b: what_is(b / "dir" / "wallet.dat")),
        ]
        for case, call, after in cases:
            seen = {}
            for node in self.nodes:
                side = sides[node.index]
                wallet = node.get_wallet_rpc(side["path"])
                text = outcome(lambda: call(node, wallet, side["base"], side["backup"]))
                for path, placeholder in ((node.wallets_path, "<walletdir>"), (node.datadir_path, "<datadir>"),
                                          (side["base"], "<outside>")):
                    text = text.replace(str(path), placeholder)
                seen[node.index] = (text, after(node, side["base"]))
            problems = []
            if seen[0][0] != seen[1][0]:
                problems += [f"ours: {seen[0][0]}", f"Core: {seen[1][0]}"]
            if seen[0][1] != seen[1][1]:
                problems.append(f"left behind: ours {seen[0][1]}, Core {seen[1][1]}")
            self.log.info(f"CHECK CF-048 {case}: Core {seen[1][0].split()[0]}")
            self.check(f"CF-048 {case}", problems)

    def run_test(self):
        ours_node, core_node = self.nodes
        seed = int(os.environ.get("ISOLATION_SEED", time.time()))
        rng = random.Random(seed)
        self.log.info(f"CHECK CF-048 seed {seed} (ISOLATION_SEED replays it)")

        core_node.createwallet(wallet_name="miner")
        miner = core_node.get_wallet_rpc("miner")
        self.generatetoaddress(core_node, 110, miner.getnewaddress())
        payee = miner.getnewaddress()

        outputs = {}
        for name in WALLETS:
            ours_node.createwallet(wallet_name=name)
            wallet = ours_node.get_wallet_rpc(name)
            outputs.update({wallet.getnewaddress(): Decimal("1") for _ in range(2 * SENDS * ROUNDS)})
        miner.sendmany("", outputs)
        self.generate(core_node, 1)
        assert sorted(ours_node.listwallets()) == sorted(WALLETS), "this oracle starts with exactly its two wallets"

        self.check("CF-048 the wallet processes are confined", self.confined())
        for r in range(1, ROUNDS + 1):
            self.check(f"CF-048 round {r}", self.kill_one(r, rng, payee))

        sides = self.outside(miner)
        self.failures_alike(sides)
        self.check("CF-048 the wallet processes are confined, at the end", self.confined())
        assert not self.failures, f"checks that found a difference: {self.failures}"


if __name__ == "__main__":
    IsolationTest(__file__).main()
