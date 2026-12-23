#!/usr/bin/env python3
"""The probes of spec/07 about Bitcoin Core: what the 32.1 release does as a program where its source alone did not
settle it (its errors, signals, locks, notify commands and signer), and whether our launcher does the same. Node 0 is
ours, node 1 the release.

It is `probes.py` for the launcher: a probe is a function that does something to a node, or runs its program on a data
directory of its own, and returns what it saw. Core is asked first, then ours, and the two are held against each other.
What Core did is a line `NOTE probe {...}`, which

    store_probes.py LOG --into launcher

puts into `conformance/probes/core-32.1/results/launcher.json`. Where spec/07 has ours do something else, the probe's
judge says what and names the requirement.

No secret is in a fact: of an environment only whether it is the starter's, by the names, and of a cookie nothing.

Run by conformance/harness/run_oracle.py with Core's framework on the path, never on a workstation.
"""
import base64
import fcntl
import http.client
import json
import os
import re
import shlex
import signal
import socket
import subprocess
import sys
import time
from pathlib import Path

from test_framework.address import ADDRESS_BCRT1_UNSPENDABLE

from probes import OUR_NAME, ProbesTest

# What a notify command or a signer notes of how it was started. Python itself ignores SIGPIPE, so what the server
# hands down is read from the shell in between.
HOOK = r'''
import json, os, sys
def argv(pid):
    return open(f"/proc/{pid}/cmdline", "rb").read().decode().split("\0")[:-1]
own, open_files = f"/proc/{os.getpid()}/fd", {}
for number in os.listdir(own):
    try:
        target = os.readlink(f"{own}/{number}")
    except OSError:
        continue
    if target != own:
        open_files[int(number)] = target.split(":[")[0]
parent = os.getppid()
status = dict(line.split(":\t", 1) for line in open(f"/proc/{parent}/status").read().splitlines() if ":\t" in line)
out = sys.argv[1]
note = {"arguments": sys.argv[2:], "parent": argv(parent), "files": open_files, "cwd": os.getcwd(),
        "group": os.getpgrp(), "ignored": status["SigIgn"], "names": sorted(os.environ)}
if out.endswith("signer"):
    note["stdin"] = len(sys.stdin.buffer.read())
    print("[]")
with open(f"{out}.{os.getpid()}.part", "w") as handle:
    json.dump(note, handle)
os.rename(f"{out}.{os.getpid()}.part", f"{out}.{os.getpid()}.note")
'''
PATIENCE = 120
# The limit on open files where an answer depends on it: what a process may have open, and to what it may raise that.
FILES = (1024, 1024)
OPEN_FILES = [
    ((1024, 1024), []), ((100, 1024), []), ((100, 1024), ["-maxconnections=846"]),
    ((1024, 1024), ["-maxconnections=847"]), ((1024, 1024), ["-maxconnections=2000"]),
    ((100, 1024), ["-maxconnections=3000"]), ((378, 378), []), ((377, 377), []), ((178, 178), []), ((177, 177), []),
    ((178, 178), ["-maxconnections=0"]), ((160, 160), ["-server=0"]), ((159, 159), ["-server=0"]),
    ((1024, 1024), ["-maxconnections=2000", "-bind=127.0.0.1", "-bind=127.0.0.2", "-whitebind=127.0.0.1:1"]),
    ((1024, 1024), ["-maxconnections=2000", "-rpcbind=127.0.0.1"]),
    ((1024, 1024), ["-maxconnections=2000", "-rpcbind=127.0.0.1", "-rpcbind=127.0.0.2", "-rpcbind=127.0.0.3"]),
    ((1024, 1024), ["-maxconnections=2000", "-server=0", "-rpcmaxconnections=100"]),
    ((1024, 1024), ["-maxconnections=846", "-privatebroadcast=1"]),
    ((1024, 1024), ["-maxconnections=846", "-privatebroadcast=1", "-rpcmaxconnections=17"]),
    ((1024, 1024), ["-maxconnections=2000", "-rpcmaxconnections=17"]), ((1024, 1024), ["-rpcmaxconnections=17"]),
    ((1024, 1024), ["-maxconnections=2000", "-rpcmaxconnections=1"]), ((1024, 1024), ["-rpcmaxconnections=1000"]),
    ((1024, 1024), ["-rpcmaxconnections=18446744073709551616"]),
    ((1024, 1024), ["-rpcmaxconnections=18446744073709551616", "-server=0"]),
]
# Bad values in the order Core's start comes to them on regtest, one row for each of its checks that ours makes too. The
# test `of_two_bad_values_the_one_core_meets_first_is_named` of crates/rbw-launcher has the same rows with their texts.
BAD_VALUES = [
    ["-blocksdir=nodir"], ["-blockfilterindex=abc"], ["-prune=600", "-txindex=1"], ["-forcednsseed=1", "-dnsseed=0"],
    ["-listen=0", "-bind=127.0.0.1"], ["-listen=0", "-listenonion=1"], ["-maxconnections=-1"], ["-rpcmaxconnections=0"],
    ["-debug=abc"], ["-peertimeout=0"], ["-blockmintxfee=abc"], ["-minimumchainwork=xyz"], ["-assumevalid=xyz"],
    ["-prune=2"], ["-minrelaytxfee=abc"], ["-dustrelayfee=abc"], ["-limitclustercount=65"], ["-port=0"], ["-rpcport=0"],
    ["-i2psam=1.2.3.4:x"], ["-onion=1.2.3.4:x"], ["-proxy=1.2.3.4:x"], ["-bind=1.2.3.4:x"], ["-rpcbind=1.2.3.4:x"],
    ["-torcontrol=1.2.3.4:x"], ["-whitebind=1.2.3.4:x"], ["-zmqpubhashblock=abc:x"], ["-onlynet=abc"],
    ["-asmap=/no/such/file"], ["-uacomment=/"], ["-proxy=0.0.0.0:1"], ["-onion=0.0.0.0:1"], ["-externalip=0.0.0.0"],
    ["-maxmempool=1"], ["-bind=nowhere"], ["-whitebind=127.0.0.1"], ["-whitelist=nowhere"], ["-i2psam=0.0.0.0:1"]]
# The same for an option with checks that are far apart, and for the warnings on the way.
BAD_TOGETHER = [
    ["-bind=127.0.0.1:18555", "-bind=127.0.0.1:18555"],
    ["-bind=127.0.0.1:18555", "-bind=127.0.0.1:18555", "-whitelist=nowhere"],
    ["-bind=nowhere", "-externalip=0.0.0.0"], ["-bind=nowhere", "-whitebind=1.2.3.4:x"],
    ["-onlynet=i2p", "-bind=nowhere"], ["-onlynet=onion", "-dnsseed=1", "-uacomment=/"],
    ["-onlynet=onion", "-dnsseed=1", "-proxy=0.0.0.0:1"], ["-peerblockfilters=1", "-prune=600", "-txindex=1"],
    ["-maxconnections=3000", "-blockfilterindex=abc"], ["-maxconnections=3000", "-peertimeout=0"],
    ["-test=other", "-maxconnections=3000", "-assumevalid=xyz"], ["-bind=127.0.0.1:22", "-whitelist=nowhere"],
    ["-port=22", "-i2psam=0.0.0.0:1"]]
SIGPIPE_BIT = 1 << (signal.SIGPIPE - 1)


class LauncherTest(ProbesTest):
    # -- what a probe is written with ----------------------------------------------------------------------------

    def set_test_params(self):
        super().set_test_params()
        self.folders, self.signalling = 0, []

    def folder(self, node, conf=None):
        """A new data directory, with this configuration file."""
        self.folders += 1
        path = Path(self.options.tmpdir) / "own" / f"{self.folders}"
        path.mkdir(parents=True)
        if conf is not None:
            (path / "bitcoin.conf").write_text(conf)
        return path

    def text(self, node, text, folder=None):
        """A program's text without paths, versions and the one name that is ours."""
        if folder is not None:
            text = text.replace(str(folder), "<datadir>")
        text = re.sub(r"\bv\d+\.\d+\.\d+\b", "v<version>", text.replace(OUR_NAME, "Bitcoin Core"))
        return self.clean(text)

    def run_program(self, node, *arguments, folder=None, files=None):
        """Runs the program to its end. `files`: how many it may have open, and to what it may raise that."""
        command = [*node.binaries.node_argv(), *arguments]
        if files is not None:
            limited = 'ulimit -S -n "$1" && ulimit -H -n "$2" && shift 2 && exec "$@"'
            command = ["/bin/sh", "-c", limited, "sh", *map(str, files), *command]
        done = subprocess.run(command, capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=PATIENCE)
        lines = done.stdout.splitlines()
        return {"status": done.returncode, "stderr": self.text(node, done.stderr, folder),
                "stdout": self.text(node, lines[0], folder) if lines else ""}

    def spawn(self, node, folder, *arguments):
        """The program in the background on a data directory of its own, without peers; its RPC port."""
        with socket.socket() as free:
            free.bind(("127.0.0.1", 0))
            port = free.getsockname()[1]
        process = subprocess.Popen(
            [*node.binaries.node_argv(), f"-datadir={folder}", "-regtest", f"-rpcport={port}", "-listen=0",
             "-connect=0", "-dnsseed=0", "-fixedseeds=0", "-listenonion=0", "-natpmp=0", "-printtoconsole=0",
             *arguments],
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        return process, port

    def ask(self, folder, port, method, *params):
        """A call to a program of `spawn`; None while it does not answer."""
        try:
            cookie = (folder / "regtest" / ".cookie").read_bytes()
            connection = http.client.HTTPConnection("127.0.0.1", port, timeout=PATIENCE)
            connection.request("POST", "/", json.dumps({"id": 1, "method": method, "params": params}),
                               {"Authorization": "Basic " + base64.b64encode(cookie).decode()})
            reply = json.loads(connection.getresponse().read())
        except (OSError, http.client.HTTPException):
            return None
        if reply["error"]:
            if reply["error"]["code"] == -28:
                return None
            raise AssertionError(f"{method}: {reply['error']['code']}")
        return reply["result"]

    def serves(self, folder, port, process=None):
        """Waits until a program of `spawn` answers a call that needs the chain. `process` is the one that must not end
        before that."""
        def ended():
            return process is not None and process.poll() is not None

        self.until(lambda: self.ask(folder, port, "getblockcount") is not None or ended())
        if ended():
            errors = self.clean(process.communicate()[1])
            raise AssertionError(f"it ended: status {process.returncode}, {errors[-300:]}")

    def said(self, folder):
        """The lines of its log, without the time."""
        lines = (folder / "regtest" / "debug.log").read_text().splitlines()
        return [line.split(" ", 1)[1] for line in lines if " " in line]

    def until(self, what, seconds=PATIENCE):
        """Waits for a value that is true, and gives it."""
        deadline = time.time() + seconds
        while time.time() < deadline:
            value = what()
            if value:
                return value
            time.sleep(0.05)
        raise AssertionError("waited in vain")

    def finished(self, process, folder, node):
        """How a program of `spawn` ended."""
        out, errors = process.communicate(timeout=PATIENCE)
        return {"status": process.returncode, "stdout": self.text(node, out, folder),
                "stderr": self.text(node, errors, folder)}

    def hook(self, name):
        """A command that notes how it was started, and how to read its notes."""
        folder = Path(self.options.tmpdir) / "hooks"
        folder.mkdir(exist_ok=True)
        script = folder / "hook.py"
        script.write_text(HOOK)

        def notes(count, last=None):
            """At least so many notes, in the order they were made; with `last`, only those with this last argument."""
            def found():
                paths = sorted(folder.glob(f"{name}.*.note"), key=lambda path: path.stat().st_mtime_ns)
                read = [json.loads(path.read_text()) for path in paths]
                read = [note for note in read if last is None or note["arguments"][-1] == last]
                return read if len(read) >= count else None
            return self.until(found)

        return f"{shlex.quote(sys.executable)} {script} {folder / name}", notes

    def started(self, node, note):
        """What a note says of how the command was run, without what is another every time."""
        # The tests' own files may be in /dev/shm; their names are other ones every time.
        kinds = [note["files"].get(str(number), "closed") for number in range(3)]
        kinds = ["a file" if kind.startswith("/") and kind != "/dev/null" else kind for kind in kinds]
        return {"stdin, stdout, stderr": kinds, "other open files": any(int(number) > 2 for number in note["files"]),
                "in the test's folder": note["cwd"] == os.getcwd(),
                "in the server's process group": note["group"] == os.getpgid(node.process.pid),
                "SIGPIPE is ignored": bool(int(note["ignored"], 16) & SIGPIPE_BIT),
                "the starter's variables": set(note["names"]) >= set(os.environ)}

    def chosen(self, folder, options, conf=""):
        """The folder, and regtest where nothing else is asked for: our build for these tests refuses mainnet."""
        chain = any(word in " ".join([*options, conf]) for word in ("regtest", "signet", "-chain"))
        return [f"-datadir={folder}", *([] if chain else ["-regtest"]), *options]

    # -- the probes ------------------------------------------------------------------------------------------------

    def parse_errors(self, node):
        """What a start says that ends before the server is one. `-version` ends those that Core does not refuse."""
        out = {}
        missing = Path(self.options.tmpdir) / "own" / "missing"
        for name, arguments in {
                "an unknown option": ["-foo"], "a loose word": ["foo"], "both": ["-foo", "foo"],
                "both, the word first": ["foo", "-foo"], "a dotted option": ["-regtest.port=1"],
                "-includeconf": ["-includeconf=x"], "no such folder": [f"-datadir={missing}"],
                "no such folder and a word": [f"-datadir={missing}", "foo"],
                "help, no such folder": ["-help", f"-datadir={missing}"],
                "version, no such folder": ["-version", f"-datadir={missing}"]}.items():
            # Some of these get as far as the data directory: one of their own, never the user's.
            folder = self.folder(node)
            if not any(argument.startswith("-datadir") for argument in arguments):
                arguments = self.chosen(folder, arguments)
            out[name] = self.run_program(node, *arguments, folder=folder)
        for name, options in {"help and a word": ["-help", "foo"], "help": ["-help"], "-h": ["-h"], "-?": ["-?"],
                              "help is 0": ["-help=0"], "no help": ["-nohelp"], "version": ["-version"],
                              "version and help": ["-version", "-help"],
                              "version is 0": ["-version=0", "-help"],
                              "two chains": ["-regtest", "-signet", "-version"],
                              "an unknown chain": ["-chain=other", "-version"]}.items():
            folder = self.folder(node)
            out[name] = self.run_program(node, *self.chosen(folder, options), folder=folder)
            out[name]["left"] = sorted(str(path.relative_to(folder)) for path in folder.rglob("*"))
        for conf in ("-x=1", "rpcpassword=a#b", "noprune", "conf=x", "reindex=1", "bogus=1", "[bogus]", "[bogus]\nx=1",
                     "nolisten=1", "regtest=1\nsignet=1", "datadir=/nowhere/at/all", "includeconf=none.conf", "=1",
                     "a b=1", "# only a comment", "server=1 # a comment", "[main", "wallet"):
            folder = self.folder(node, conf + "\n")
            out[f"conf: {conf}"] = self.run_program(node, *self.chosen(folder, ["-version"], conf), folder=folder)
        return out

    def judge_parse_errors(self, ours, core):
        """LA-002: ours has no lock yet when it prints its help, so it leaves no settings file."""
        problems = []
        for name, wanted in core.items():
            wanted = dict(wanted)
            if "left" in wanted:
                wanted["left"] = [path for path in wanted["left"] if not path.endswith("settings.json")]
            if ours[name] != wanted:
                problems.append(f"{name}: ours {json.dumps(ours[name])[:500]}, wanted {json.dumps(wanted)[:500]}")
        return problems

    def error_order(self, node):
        """Which of two bad values a start names. Each row stands before the next, so the rows' order is Core's."""
        out = {}
        for options in [*BAD_VALUES, *map(list.__add__, BAD_VALUES, BAD_VALUES[1:]), *BAD_TOGETHER]:
            folder = self.folder(node)
            with socket.socket() as free:
                free.bind(("127.0.0.1", 0))
                port = free.getsockname()[1]
            usual = ["-printtoconsole=0", f"-rpcport={port}"]
            ended = self.run_program(node, *self.chosen(folder, [*usual, *options]), folder=folder, files=FILES)
            out[" ".join(options)] = [ended["status"], ended["stderr"]]
        return out

    def open_files(self, node):
        """What a start says of the files it may open. The category Core does not know ends it at the next check."""
        out = {}
        for files, options in OPEN_FILES:
            folder = self.folder(node)
            arguments = self.chosen(folder, ["-printtoconsole=0", *options, "-debug=abc"])
            ended = self.run_program(node, *arguments, folder=folder, files=files)
            out[" ".join([f"{files[0]} of {files[1]}:", *options])] = [ended["status"], ended["stderr"]]
        return out

    def unknown_keys(self, node):
        """What a start that goes on says of what it does not know."""
        folder = self.folder(node, "bogus=1\nregtest=1\n[bogus]\nx=1\n[regtest]\nother=2\nmain.port=5\n")
        process, port = self.spawn(node, folder)
        self.serves(folder, port, process)
        process.send_signal(signal.SIGTERM)
        out = self.finished(process, folder, node)
        out["log"] = [self.text(node, line, folder) for line in self.said(folder)
                      if "gnoring" in line or "ecognized" in line]
        return out

    def daemon(self, node):
        out = {}
        for option in ("-daemon", "-daemonwait"):
            folder = self.folder(node)
            process, port = self.spawn(node, folder, option)
            out[option] = self.finished(process, folder, node)
            # Only -daemonwait says that calls are answered now.
            if option == "-daemonwait":
                out[option]["answers at once"] = self.ask(folder, port, "getblockcount") is not None
            self.serves(folder, port)
            pid = int((folder / "regtest" / "bitcoind.pid").read_text())
            out[option]["a session of its own"] = os.getsid(pid) != os.getsid(0)
            out[option]["its folder"] = os.readlink(f"/proc/{pid}/cwd") == os.getcwd()
            out[option]["stdin, stdout, stderr"] = [os.readlink(f"/proc/{pid}/fd/{n}") for n in range(3)]
            self.ask(folder, port, "stop")
            self.until(lambda: not (folder / "regtest" / "bitcoind.pid").exists())
            folder = self.folder(node)
            process, _ = self.spawn(node, folder, option, f"-pid={folder}/none/x.pid")
            out[f"{option} that fails"] = self.finished(process, folder, node)
        return out

    def judge_daemon(self, ours, core):
        """Decision D16: without a wallet to load, `-daemonwait` does not wait for the node, which may need a moment
        more before a call is answered."""
        def without(answers):
            return {name: {key: value for key, value in answers[name].items() if key != "answers at once"}
                    for name in answers}

        ours, core = without(ours), without(core)
        return [f"{name}: ours {ours.get(name)}, Core {core[name]}" for name in core if ours.get(name) != core[name]]

    def second_start(self, node):
        """What a second program on a data directory in use leaves of its settings file."""
        settings = node.datadir_path / "regtest" / "settings.json"

        def state():
            stat = settings.stat()
            return stat.st_ino, stat.st_mtime_ns, settings.read_bytes()

        out = {}
        for name, options in {"alone": [], "with an option that is refused": ["-maxmempool=0"]}.items():
            before = state()
            done = subprocess.run([*node.binaries.node_argv(), f"-datadir={node.datadir_path}", "-printtoconsole=0",
                                   *options], capture_output=True, text=True, timeout=PATIENCE)
            after = state()
            out[name] = {"status": done.returncode, "stderr": self.text(node, done.stderr),
                         "the file is another": before[:2] != after[:2], "it holds the same": before[2] == after[2]}
        out["the first answers"] = node.getblockcount() > 0
        return out

    def judge_second_start(self, ours, core):
        """LA-004: ours takes the lock before it writes the file, and before it looks at the options."""
        problems = [f"{name}: the file is another (LA-004)" for name in core
                    if name != "the first answers" and ours[name]["the file is another"]]
        for name in ("alone", "with an option that is refused"):
            if (ours[name]["status"], ours[name]["stderr"]) != (1, core["alone"]["stderr"]):
                problems.append(f"{name}: {ours[name]}, and not Core's lock error")
        if not ours["the first answers"]:
            problems.append("the first program does not answer")
        return problems

    def lock_files(self, node):
        net = node.datadir_path / "regtest"
        return {".lock": net / ".lock", "blocks/.lock": net / "blocks" / ".lock"}

    def lock_kind(self, node):
        out = {}
        for name, path in self.lock_files(node).items():
            inode = str(path.stat().st_ino)
            rows = [line.split() for line in Path("/proc/locks").read_text().splitlines()]
            rows = [row for row in rows if row[5].split(":")[-1] == inode]
            out[name] = [{"kind": " ".join(row[1:4]), "the server's": int(row[4]) == node.process.pid,
                          "range": " ".join(row[6:8])} for row in rows]
        return out

    def lock_interop(self, node):
        """Whether the server's lock and one of flock(2) keep each other out, one of fcntl(2), and a real Core."""
        out = {}
        for name, path in self.lock_files(node).items():
            # In a program of its own: closing a file ends every POSIX lock its process has on it.
            code = ("import fcntl, sys; f = open(sys.argv[1], 'r+')\n"
                    "for kind in ('flock', 'lockf'):\n"
                    "    try:\n        getattr(fcntl, kind)(f, fcntl.LOCK_EX | fcntl.LOCK_NB); print(kind, 'taken')\n"
                    "    except OSError as error:\n        print(kind, error.strerror)\n")
            done = subprocess.run([sys.executable, "-c", code, str(path)], capture_output=True, text=True, check=True)
            out[name] = done.stdout.splitlines()
        # The one that must never run beside ours on its folder is Core itself.
        out["Core beside it"] = self.run_program(self.nodes[1], f"-datadir={node.datadir_path}", "-printtoconsole=0")
        self.stop_node(node.index)
        path = self.lock_files(node)[".lock"]
        with open(path, "r+") as held:
            fcntl.flock(held, fcntl.LOCK_EX | fcntl.LOCK_NB)
            self.start_node(node.index)
            out["starts beside a flock"] = node.getblockcount() > 0
        self.stop_node(node.index)
        code = ("import fcntl, sys; f = open(sys.argv[1], 'r+'); fcntl.lockf(f, fcntl.LOCK_EX)\n"
                "print('held', flush=True); sys.stdin.read()\n")
        with subprocess.Popen([sys.executable, "-c", code, str(path)], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                              text=True) as holder:
            assert holder.stdout.readline() == "held\n"
            out["beside a lock of fcntl"] = self.run_program(node, f"-datadir={node.datadir_path}", "-printtoconsole=0")
            holder.stdin.close()
        self.start_node(node.index)
        node.changed = True
        return out

    def hang_up(self, node):
        """SIGHUP: the log file is opened anew, by its name, with the next line."""
        log = node.debug_log_path
        moved = log.with_name("moved.log")
        # A line of another thread could come in between; nothing here is asked that this would change.
        os.rename(log, moved)
        node.getblockcount()
        out = {"moved, without a signal": log.exists()}
        node.process.send_signal(signal.SIGHUP)
        time.sleep(1)
        node.getblockcount()
        self.until(log.exists)
        size = moved.stat().st_size
        node.getblockhash(0)
        out |= {"after the signal": log.exists(), "mode": oct(log.stat().st_mode & 0o777),
                "the moved one grows": moved.stat().st_size > size, "alive": self.alive(node),
                "it is said in the log": "SIGHUP" in log.read_text()}
        # The framework reads the whole log when the node stops.
        log.write_bytes(moved.read_bytes() + log.read_bytes())
        return out

    def signalled(self, node):
        out = {}
        for name in ("SIGTERM", "SIGINT"):
            folder = self.folder(node)
            marks = [folder / f"mark{number}" for number in (1, 2)]
            process, port = self.spawn(node, folder, *(
                f"-shutdownnotify=date +%s%N > {mark}; sleep 2; date +%s%N >> {mark}" for mark in marks))
            self.serves(folder, port, process)
            process.send_signal(getattr(signal, name))
            # A second one changes nothing.
            time.sleep(0.2)
            process.send_signal(getattr(signal, name))
            out[name] = self.finished(process, folder, node)
            times = [[int(line) for line in mark.read_text().split()] if mark.exists() else [] for mark in marks]
            log = self.said(folder)
            out[name] |= {"commands that ran to their end": sum(len(mark) == 2 for mark in times),
                          "both at once": max(mark[0] for mark in times) < min(mark[-1] for mark in times),
                          "log": [line for line in log if line.startswith("Shutdown")], "the last line": log[-1],
                          "left": sorted(path.name for path in (folder / "regtest").iterdir()
                                         if path.name in ("bitcoind.pid", ".cookie", ".lock"))}
        return out

    def notify(self, node):
        """How the commands are run, and what they are given."""
        out, wallet_name = {}, "it's %s %b; $HOME"
        command, wallet_notes = self.hook(f"wallet{node.index}")
        blocks, block_notes = self.hook(f"block{node.index}")
        # The shell goes on after the command, so that it is still there to be looked at.
        self.again(node, f"-walletnotify={command} %s %b %h %w; true", f"-blocknotify={blocks} %s; true")
        node.createwallet(wallet_name)
        address = node.get_wallet_rpc(wallet_name).getnewaddress()
        txid = self.miner.sendtoaddress(address, 1)
        # The miner's wallet is Core's, and tells of its payments too.
        first = wallet_notes(1, wallet_name)[-1]
        self.sync_mempools()
        self.mine()
        second = wallet_notes(2, wallet_name)[-1]
        block = node.getbestblockhash()
        told = block_notes(1)[-1]
        known = {txid: "<txid>", block: "<block>", str(node.getblockcount()): "<height>"}
        for what, note in (("in the mempool", first), ("in a block", second), ("a block", told)):
            # Core's C library passes "--" too from glibc 2.38 on, and ours always does (LA-122).
            shell = [word for word in note["parent"][:-1] if word != "--"]
            out[what] = {"arguments": [known.get(argument, argument) for argument in note["arguments"]],
                         "the shell": shell, **self.started(node, note)}
        return out

    def judge_notify(self, ours, core):
        """LA-126: ours gets /dev/null, no file of the server's, a group of its own and SIGPIPE as it is by default."""
        problems = []
        for what, wanted in core.items():
            stricter = {"stdin, stdout, stderr": None, "other open files": False,
                        "in the server's process group": False, "SIGPIPE is ignored": False}
            for key, value in wanted.items():
                if key == "stdin, stdout, stderr":
                    if ours[what][key][0] != "/dev/null":
                        problems.append(f"{what}: standard input is {ours[what][key][0]} (LA-126)")
                elif ours[what][key] != stricter.get(key, value):
                    problems.append(f"{what}, {key}: {ours[what][key]!r}, wanted {stricter.get(key, value)!r}")
        return problems

    def signer(self, node):
        """How `-signer` is split and what the program gets."""
        out = {}
        command, notes = self.hook(f"signs{node.index}signer")
        cases = {"words": " one two", "quotes": " 'a b' \"c\"", "spaces and a tab": "  one \t two ",
                 "a backslash": " a\\ b", "a variable": " $HOME;true"}
        for count, (name, words) in enumerate(cases.items(), 1):
            self.again(node, f"-signer={command}{words}")
            answer = node.enumeratesigners()
            note = notes(count)[-1]
            out[name] = {"answer": answer, "arguments": note["arguments"], "bytes of stdin": note["stdin"]}
        return out

    def signalling_blocks(self):
        """A chain of 500 blocks that all have a version bit nobody knows (3; Core looks at the first five). A Core
        makes them: rbitcoin-node's `generatetoaddress` does not take the version of `-blockversion` (spec/11 U26)."""
        if not self.signalling:
            core = self.nodes[1]
            folder = self.folder(core)
            process, port = self.spawn(core, folder, "-blockversion=536870920")
            self.serves(folder, port, process)
            hashes = self.ask(folder, port, "generatetoaddress", 500, ADDRESS_BCRT1_UNSPENDABLE)
            self.signalling = [self.ask(folder, port, "getblock", block, 0) for block in hashes]
            process.send_signal(signal.SIGTERM)
            self.finished(process, folder, core)
        return self.signalling

    def alert(self, node):
        """The text of `-alertnotify` for that bit."""
        command, notes = self.hook(f"alert{node.index}")
        blocks, folder = self.signalling_blocks(), self.folder(node)
        process, port = self.spawn(node, folder, f"-alertnotify={command} %s; true")
        self.serves(folder, port, process)
        for block in blocks:
            assert self.ask(folder, port, "submitblock", block) is None
        assert self.ask(folder, port, "getblockcount") == len(blocks)
        note = notes(1)[-1]
        network = self.ask(folder, port, "getnetworkinfo")
        process.send_signal(signal.SIGTERM)
        ended = self.finished(process, folder, node)
        return {"arguments": note["arguments"], "command": [part.split(f"alert{node.index}")[-1]
                                                            for part in note["parent"][-1:]],
                "warnings": network["warnings"], "stderr": ended["stderr"]}

    def client(self, node):
        """The stock bitcoin-cli on the node's data directory: no socket is there for it, so it goes over HTTP; and keys
        that are ours alone are in the configuration file."""
        conf = node.datadir_path / "bitcoin.conf"
        text, out = conf.read_text(), {}
        cli = [*self.nodes[1].binaries.rpc_argv(), f"-datadir={node.datadir_path}"]
        with_ours = f"rbwmode=managed\nrbwnodebin=/x\n{text}rbwutilbin=/x\n"
        for name, content in {"as it is": text, "with our keys": with_ours}.items():
            conf.write_text(content)
            try:
                done = subprocess.run([*cli, "getblockhash", "0"], capture_output=True, text=True, timeout=PATIENCE)
            finally:
                conf.write_text(text)
            out[name] = {"status": done.returncode, "stdout": self.clean(done.stdout.strip()),
                         "stderr": self.clean(done.stderr)}
        out["node.sock"] = (node.datadir_path / "regtest" / "node.sock").exists()
        return out

    # -- the run ---------------------------------------------------------------------------------------------------

    def run_test(self):
        self.begin()
        self.probe("core-parse-errors", self.parse_errors, judge=self.judge_parse_errors)
        self.probe("core-error-order", self.error_order)
        self.probe("core-open-files", self.open_files)
        self.probe("unknown-conf-keys", self.unknown_keys)
        self.probe("core-daemonwait", self.daemon, judge=self.judge_daemon)
        self.probe("core-settings-before-lock", self.second_start, judge=self.judge_second_start)
        self.probe("core-lock-kind", self.lock_kind)
        self.probe("lock-interop", self.lock_interop)
        self.probe("core-sighup", self.hang_up)
        self.probe("core-signal-shutdown", self.signalled)
        self.probe("core-notify-shell", self.notify, judge=self.judge_notify)
        self.probe("core-signer-argv", self.signer)
        self.probe("core-alertnotify-text", self.alert)
        self.probe("cli-ipc-auto", self.client)
        self.finish()


if __name__ == "__main__":
    LauncherTest(__file__).main()
