#!/usr/bin/env python3
"""Oracle 4, CF-046 (spec/09 §6): crash safety. Node 0 is ours, node 1 is Bitcoin Core 32.1, on one chain.

A workload runs against one wallet of ours: new addresses of every type with labels, labels changed, payments
out, coins locked for good. `rbw-walletd`, the process that holds the wallet, is killed with SIGKILL: in odd rounds
at a random moment, in even rounds inside a write (a kill at a random moment almost never lands inside one: 0 of 20
did). For that, the process is stopped (SIGSTOP) as soon as the journal's header shows a write under way, and the
header is read again once every thread of it has stopped. A write still under way is killed there; one that ended
meanwhile is let go on (SIGCONT) and the next is waited for. A kill on the first sight of the header, without the
stop, came after the commit nearly every time where a commit is fast (4 of 140 landed). Reading the journal from
this process cannot drop the wallet process's lock, which is on `wallet.dat` and belongs to that process (spec/05
§2.5). Rounds go on until three kills came inside a write, and none in 40 rounds fails the oracle. Then, in each
round:

- the wallet is reported as not loaded (CF-048's crash half), and the call in flight was answered;
- `wallet.dat` is copied as the kill left it, with its journal when there is one, into Core's wallet directory;
- our side loads the wallet again, which is the recovery of its own crash (spec/05 WF-171 (a));
- Core loads the copy, and plays the journal back itself;
- every operation that had been acknowledged is in Core's copy, and Core's read-out equals ours (CF-041). The call
  in flight when the kill came may have been written or not, as in Core: a label it set is taken as the address's
  label too.

The seed of the random moments and choices is printed, so a failing round can be replayed.

Run by conformance/harness/run_oracle.py with Core's framework on the path, never on a workstation. A difference
is reported by field path, operation kind or count only: the values hold addresses and descriptors (spec/06 SE-001).
"""
import os
import random
import shutil
import signal
import threading
import time
from decimal import Decimal
from pathlib import Path

from test_framework.authproxy import AuthServiceProxy, JSONRPCException

from wallet_files import ADDRESS_TYPES, WalletFilesTest, differing_paths

NAME = "crash"
# At least ROUNDS rounds, then more until HOT kills came inside a write, up to ROUNDS_MAX. No such kill in ROUNDS_MAX
# rounds fails the oracle.
ROUNDS = 12
ROUNDS_MAX = 40
HOT = 3
WALLETD = "rbw-walletd"
# How long a stopped process may take to have every thread stopped, in seconds. A signal reaches a running thread
# within microseconds; this bounds a process that is gone.
STOP_WAIT = 2.0
# The first bytes of a SQLite rollback journal's header while it holds pages to play back
# (crate:libsqlite3-sys-0.39.1/sqlite3/sqlite3.c:59716-59718). A journal kept after a commit has a zeroed header.
JOURNAL_MAGIC = bytes([0xd9, 0xd5, 0x05, 0xf9, 0x20, 0xa1, 0x63, 0xd7])


def journal_state(path):
    """none, zeroed (nothing to play back) or hot (the kill came inside a write transaction)."""
    try:
        head = path.read_bytes()[:8]
    except FileNotFoundError:
        return "none"
    return "hot" if head == JOURNAL_MAGIC else "zeroed"


def header_hot(path):
    """Whether the journal's header is that of a write under way."""
    try:
        with open(path, "rb") as f:
            return f.read(8) == JOURNAL_MAGIC
    except FileNotFoundError:
        return False


def all_stopped(pid):
    """Whether every thread of `pid` is stopped (`T`), by the state in `/proc/<pid>/task/<tid>/stat`: those are
    readable while the process is not dumpable. `None` when the process is gone."""
    try:
        tids = os.listdir(f"/proc/{pid}/task")
    except FileNotFoundError:
        return None
    for tid in tids:
        try:
            with open(f"/proc/{pid}/task/{tid}/stat") as f:
                state = f.read().rsplit(")", 1)[1].split()[0]
        except FileNotFoundError:
            continue  # a thread that ended
        if state not in ("T", "t"):
            return False
    return True


def children(pid):
    """Every process below `pid`, read from /proc."""
    parent = {}
    for entry in Path("/proc").iterdir():
        if not entry.name.isdigit():
            continue
        try:
            for line in (entry / "status").read_text().splitlines():
                if line.startswith("PPid:"):
                    parent[int(entry.name)] = int(line.split()[1])
                    break
        except OSError:
            continue
    below, todo = set(), [pid]
    while todo:
        current = todo.pop()
        for child, up in parent.items():
            if up == current and child not in below:
                below.add(child)
                todo.append(child)
    return below


def walletd_pids(root):
    """By the name in `/proc/<pid>/status`: a wallet process is not dumpable (spec/06 §7), so its `exe` link is not
    readable by another process."""
    pids = []
    for pid in children(root):
        try:
            with open(f"/proc/{pid}/status") as f:
                name = f.readline().split(None, 1)[1].strip()
        except (OSError, IndexError):
            continue
        if name == WALLETD:
            pids.append(pid)
    return pids


class Workload(threading.Thread):
    """Operations on our wallet over a connection of its own, each recorded once it is acknowledged."""

    def __init__(self, url, rng, payee, tag):
        super().__init__(daemon=True)
        self.rpc = AuthServiceProxy(url, timeout=30)
        self.rng = rng
        self.payee = payee
        self.tag = tag
        self.addresses = {}   # address -> its label as last acknowledged
        self.txids = []
        self.locks = []
        self.done = 0
        self.ended = None     # how the call in flight ended: an RPC error code, or the exception's type name
        self.relabel = None   # the address and label of a setlabel in flight: it may have been written

    def run(self):
        n = 0
        while True:
            n += 1
            pick = self.rng.random()
            try:
                if pick < 0.4 or not self.addresses:
                    kind = self.rng.choice(ADDRESS_TYPES)
                    label = f"{self.tag}-{n}"
                    address = self.rpc.getnewaddress(label, kind)
                    self.addresses[address] = label
                elif pick < 0.7:
                    amount = Decimal(self.rng.randint(1, 50)) / 1000
                    self.txids.append(self.rpc.sendtoaddress(self.payee, amount))
                elif pick < 0.85:
                    address = self.rng.choice(sorted(self.addresses))
                    label = f"{self.tag}-{n}-relabel"
                    self.relabel = (address, label)
                    self.rpc.setlabel(address, label)
                    self.addresses[address] = label
                    self.relabel = None
                else:
                    coins = [c for c in self.rpc.listunspent(1) if c["amount"] < Decimal("0.6")]
                    if len(self.locks) >= 4 or not coins:
                        continue
                    coin = self.rng.choice(coins)
                    outpoint = {"txid": coin["txid"], "vout": coin["vout"]}
                    if self.rpc.lockunspent(False, [outpoint], True):
                        self.locks.append(outpoint)
                self.done += 1
            except JSONRPCException as e:
                self.ended = e.error["code"]
                return
            except Exception as e:  # the connection itself: reset, closed, timed out
                self.ended = type(e).__name__
                return


class CrashTest(WalletFilesTest):
    def set_test_params(self):
        super().set_test_params()
        self.extra_args = [["-keypool=100", "-fallbackfee=0.0002"], ["-keypool=100"]]

    def kill_inside_write(self, journal, pid, seconds):
        """SIGKILL `pid` inside a write, or after `seconds`. When the journal's header shows a write under way the
        process is stopped, and once every thread of it has stopped the header is read again: still under way, the
        kill comes there; ended meanwhile, the process goes on and the next write is waited for. A thread stops only
        between system calls, so a write the header shows is not finished by the stop. The launcher waits for its
        children without asking for stops (`try_wait`), so a stop is nothing to it. Returns how often the process
        was stopped."""
        deadline = time.time() + seconds
        stops = 0
        try:
            while time.time() < deadline:
                if not header_hot(journal):
                    continue
                os.kill(pid, signal.SIGSTOP)
                stops += 1
                waited = time.time() + STOP_WAIT
                while (stopped := all_stopped(pid)) is False and time.time() < waited:
                    pass
                if stopped is None or (stopped and header_hot(journal)):
                    break
                os.kill(pid, signal.SIGCONT)
            os.kill(pid, signal.SIGKILL)
        except ProcessLookupError:
            pass  # gone: the round reports what it finds
        return stops

    def run_test(self):
        ours_node, core_node = self.nodes
        seed = int(os.environ.get("CRASH_SEED", time.time()))
        rng = random.Random(seed)
        self.log.info(f"CHECK CF-046 seed {seed} (CRASH_SEED replays it)")

        core_node.createwallet(wallet_name="miner")
        miner = core_node.get_wallet_rpc("miner")
        self.generatetoaddress(core_node, 110, miner.getnewaddress())
        payee = miner.getnewaddress()

        ours_node.createwallet(wallet_name=NAME)
        ours = ours_node.get_wallet_rpc(NAME)
        miner.sendmany("", {ours.getnewaddress(): Decimal("1") for _ in range(30)})
        self.generate(core_node, 1)
        assert ours_node.listwallets() == [NAME], "this oracle needs exactly one wallet loaded on our side"

        url = f"{ours_node.url}/wallet/{NAME}"
        journals = {}
        acknowledged = 0
        endings = {}
        landed = 0  # setlabel calls in flight whose label was written
        r = 0
        while r < ROUNDS or (journals.get("hot", 0) < HOT and r < ROUNDS_MAX):
            r += 1
            pids = walletd_pids(ours_node.process.pid)
            if len(pids) != 1:
                self.check(f"CF-046 round {r}", [f"{len(pids)} {WALLETD} processes, not one"])
                break
            work = Workload(url, rng, payee, f"r{r}")
            work.start()
            aimed = r % 2 == 0
            stops = None
            if aimed:
                stops = self.kill_inside_write(ours_node.wallets_path / NAME / "wallet.dat-journal", pids[0], 10)
            else:
                time.sleep(rng.uniform(0.02, 0.8))
                os.kill(pids[0], signal.SIGKILL)
            work.join(45)
            problems = []
            if work.is_alive():
                problems.append("the call in flight had no answer within 45 s")
            endings[str(work.ended)] = endings.get(str(work.ended), 0) + 1
            acknowledged += work.done

            # CF-048, the crash half: the wallet is reported as not loaded.
            deadline = time.time() + 20
            while NAME in ours_node.listwallets() and time.time() < deadline:
                time.sleep(0.2)
            if NAME in ours_node.listwallets():
                problems.append("still listed as loaded 20 s after its process was killed")

            # The file as the kill left it, journal and all, goes to Core.
            folder = ours_node.wallets_path / NAME
            copy = core_node.wallets_path / NAME
            shutil.rmtree(copy, ignore_errors=True)
            copy.mkdir(parents=True)
            for name in ("wallet.dat", "wallet.dat-journal"):
                if (folder / name).exists():
                    shutil.copyfile(folder / name, copy / name)
            journal = journal_state(copy / "wallet.dat-journal")
            journals[journal] = journals.get(journal, 0) + 1

            try:
                ours_node.loadwallet(NAME)
            except JSONRPCException as e:
                problems.append(f"our side did not load the wallet again: {e.error['code']} {e.error['message']}")
                self.check(f"CF-046 round {r}", problems)
                break
            core_node.loadwallet(NAME)
            core = core_node.get_wallet_rpc(NAME)
            self.sync_mempools()
            for node in self.nodes:
                node.syncwithvalidationinterfacequeue()

            # Every acknowledged operation is in Core's copy.
            for address, label in work.addresses.items():
                info = core.getaddressinfo(address)
                if not info["ismine"]:
                    problems.append("an acknowledged address is not the wallet's")
                elif info["labels"] != [label]:
                    if work.relabel is not None and (address, info["labels"]) == (work.relabel[0], [work.relabel[1]]):
                        landed += 1
                    else:
                        problems.append("an acknowledged label is not the address's label")
            for txid in work.txids:
                try:
                    core.gettransaction(txid)
                except JSONRPCException:
                    problems.append("an acknowledged payment is not in the wallet")
            locked = core.listlockunspent()
            problems += ["an acknowledged lock is not held" for lock in work.locks if lock not in locked]

            # CF-041: Core's read-out of the copy equals ours of the recovered wallet.
            addresses = sorted(work.addresses)
            problems += differing_paths(self.read_out(ours, addresses), self.read_out(core, addresses))
            self.log.info(f"CHECK CF-046 round {r} ({'aimed' if aimed else 'random'}): {work.done} acknowledged, "
                          f"journal {journal}, "
                          + (f"{stops} stops, " if aimed else "")
                          + f"ended by {work.ended}")
            self.check(f"CF-046 round {r}", problems)

            core_node.unloadwallet(NAME)
            shutil.rmtree(copy)
            self.generate(core_node, 1)

        self.log.info(f"CHECK CF-046 totals: {acknowledged} operations acknowledged; journals {sorted(journals.items())}; "
                      f"calls in flight ended by {sorted(endings.items())}; "
                      f"labels of a setlabel in flight that were written: {landed}")
        self.check(f"CF-046 a kill inside a write, in {r} rounds",
                   [] if journals.get("hot") else ["none: no round played a journal back"])
        ours_node.unloadwallet(NAME)
        self.wallet_file(ours_node, NAME)
        assert not self.failures, f"checks that found a difference: {self.failures}"


if __name__ == "__main__":
    CrashTest(__file__).main()
