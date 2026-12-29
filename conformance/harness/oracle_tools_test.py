#!/usr/bin/env python3
"""Tests of what the oracles and the probe run judge with, without Core or a node of ours:

- `differing_paths` (conformance/oracles/wallet_files.py), by which the wallet oracles hold one read-out against another:
  a boolean is not a number;
- the same where a probe's answer is compared, ours with Core's (conformance/oracles/probes.py) and Core's with the
  stored one (conformance/tools/store_probes.py);
- where the secret canaries are looked for (conformance/oracles/canaries.py): on the command line of every process below
  the launcher, a confined one too. A run that never read the command line of one of our programs fails;
- the end of a probe run (conformance/probes/core-32.1/probe.py): one with a probe that failed, or without the help texts
  or the OpenRPC document, is no complete refresh of the pin. Its exit status says so, and what there is comes out still;
- the end of a record of Core's RPC help (conformance/harness/record_core_rpc.py): the same when Core gives no conversion
  table;
- the end of the baseline run (conformance/harness/baseline.sh): one that did not record a text of Core's ends with 1,
  after the rest is done;
- what the JoinMarket labs make of a run of their consumer's suite (conformance/harness/suite_report.py): one that its
  time limit cut off has not passed, though its report names no fault.

    python3 conformance/harness/oracle_tools_test.py

Runs ONLY inside a throwaway VM (kata-run), as every test of this repository. Standard library only.
"""

import base64
import contextlib
import gzip
import importlib.util
import io
import json
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile
import types
import unittest
from decimal import Decimal
from pathlib import Path
from unittest import mock

CONFORMANCE = Path(__file__).resolve().parent.parent
sys.path.append(str(CONFORMANCE / "oracles"))  # they import one another
# What the oracles tested here take from Core's framework, which is not in this repository.
FRAMEWORK = {
    "address": ("base58_to_byte", "byte_to_base58"),
    "authproxy": ("AuthServiceProxy", "JSONRPCException"),
    "descriptors": ("descsum_create",),
    "key": ("ECKey",),
    "psbt": ("PSBT",),
    "test_framework": ("BitcoinTestFramework",),
    "test_node": ("FailedToStartError",),
    "util": ("assert_raises_rpc_error", "rpc_port"),
    "wallet_util": ("bytes_to_wif",),
}
# Stands in for a program of ours until its standard input ends: a copy of this interpreter runs it under the program's
# name. The launcher starts the others, and all of these but the node are not dumpable, as ours are not (spec/06 §7).
STAND_IN = """
import ctypes, json, subprocess, sys
from pathlib import Path

name, below = Path(sys.executable).name, []
if name == "rbw-launcher":
    for args in json.loads(Path(__file__).with_name("below.json").read_text()):
        below.append(subprocess.Popen(args, stdout=subprocess.PIPE))
        below[-1].stdout.readline()
elif name != "rbitcoin-node":
    ctypes.CDLL(None).prctl(4, 0, 0, 0, 0)  # PR_SET_DUMPABLE
print("up", flush=True)
sys.stdin.read()
for process in below:
    process.wait()
"""
SECRET = "what only a wallet may hold"
# Stands in for each script of the baseline run: the one named by FAILING fails, and a run of tests reports a pass.
STEP = """
import os, sys

if "--label" in sys.argv:
    print(f"== {sys.argv[sys.argv.index('--label') + 1]}: pass 2; regressions 0")
sys.exit(1 if os.path.basename(sys.argv[0]) == os.environ["FAILING"] else 0)
"""


def load(script):
    """A fresh copy of a script, as a module."""
    spec = importlib.util.spec_from_file_location(Path(script).stem, CONFORMANCE / script)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def oracle(script):
    """An oracle, as a module: with an empty class for everything it takes from Core's framework."""
    sys.modules["test_framework"] = types.ModuleType("test_framework")
    for name, taken in FRAMEWORK.items():
        module = types.ModuleType(f"test_framework.{name}")
        for thing in taken:
            setattr(module, thing, type(thing, (), {}))
        sys.modules[module.__name__] = module
    return load(f"oracles/{script}")


class DifferingPaths(unittest.TestCase):
    def setUp(self):
        self.differ = oracle("wallet_files.py").differing_paths

    def test_a_boolean_is_not_a_number(self):
        for ours, core, kinds in ((True, 1, "bool vs int"), (0, False, "int vs bool"),
                                  (True, Decimal(1), "bool vs Decimal")):
            self.assertEqual(self.differ({"a": [ours]}, {"a": [core]}), [f"$.a[0] (type {kinds})"])

    def test_what_is_equal_and_what_is_not(self):
        self.assertEqual(self.differ({"a": 1, "b": True, "c": None}, {"a": Decimal(1), "b": True, "c": None}), [])
        self.assertEqual(self.differ({"a": True, "b": 1}, {"a": False, "b": Decimal(2)}), ["$.a", "$.b"])


class Probes(unittest.TestCase):
    def failures(self, answers):
        """The probes that fail, for the answers of both sides by name."""
        test = oracle("probes.py").ProbesTest()
        test.nodes, test.failures, test.log, test.usual = ("ours", "Core"), [], mock.Mock(), lambda: None
        for name, ours, core in answers:
            test.probe(name, {"ours": ours, "Core": core}.get)
        return test.failures

    def test_a_boolean_is_not_a_number(self):
        self.assertEqual(self.failures((("equal", {"fact": [1, True]}, {"fact": [Decimal(1), True]}),
                                        ("a number", {"fact": 0}, {"fact": False}),
                                        ("nested", {"fact": {"a": [True]}}, {"fact": {"a": [1]}}))),
                         ["probe a number", "probe nested"])

    def test_an_entry_that_only_one_side_has(self):
        self.assertEqual(self.failures((("both", {"fact": None}, {"fact": None}), ("ours", {"fact": None}, {}),
                                        ("Core", {}, {"fact": None}))), ["probe ours", "probe Core"])

    def test_the_log_says_which_side_has_no_entry(self):
        test = oracle("probes.py").ProbesTest()
        test.nodes, test.usual, test.check = ("ours", "Core"), lambda: None, mock.Mock()
        test.log = mock.Mock()
        test.probe("a call", {"ours": {"fact": None}, "Core": {}}.get)
        test.check.assert_called_once_with("probe a call", ["fact: ours null, Core no such entry"])


class StoredProbes(unittest.TestCase):
    def check(self, stored, seen):
        """The exit status of `--check`, for one probe whose stored answer is held against the one in a log."""
        tool = load("tools/store_probes.py")
        with tempfile.TemporaryDirectory() as folder, contextlib.redirect_stdout(io.StringIO()):
            tool.RESULTS, log = Path(folder), Path(folder, "log")
            (tool.RESULTS / "results.json").write_text(json.dumps({"pin": "v32.1"}))
            (tool.RESULTS / "wallet.json").write_text(json.dumps({"probes": {"a call": {"answer": stored}}}))
            log.write_text("NOTE probe " + json.dumps({"name": "a call", "core": {"answer": seen}}) + "\n")
            with mock.patch.object(sys, "argv", ["store_probes.py", str(log), "--check"]):
                return tool.main()

    def test_a_boolean_is_not_a_number(self):
        self.assertEqual(self.check([False], [False]), 0)
        self.assertEqual(self.check([False], [0]), 1)


class Canaries(unittest.TestCase):
    def setUp(self):
        self.oracle = oracle("canaries.py")
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = Path(folder.name)
        # Below the launcher once a wallet is loaded, each with what its command line has beside the stand-in's.
        self.below = {name: [] for name in ("rbitcoin-node", "rbw-chain", "rbw-edge", "rbw-util", "rbw-walletd")}

    def main(self):
        """The oracle's exit status and what it printed, with no wallet work and stand-ins for the processes."""
        bindir, script = self.folder / "bin", self.folder / "stand_in.py"
        script.write_text(STAND_IN)
        bindir.mkdir()
        shutil.copy(sys.executable, bindir / "rbw-launcher")
        for name in self.below:
            os.link(bindir / "rbw-launcher", bindir / name)
        (self.folder / "below.json").write_text(json.dumps(
            [[str(bindir / name), str(script), *more] for name, more in self.below.items()]))

        def start(stack):
            # A copy of the interpreter finds its library by PYTHONHOME.
            stack.process = subprocess.Popen([bindir / "rbw-launcher", script], stdin=subprocess.PIPE,
                                             stdout=subprocess.PIPE, env={**os.environ, "PYTHONHOME": sys.base_prefix})
            stack.process.stdout.readline()

        def run(stack, canaries, _):
            canaries[SECRET.encode()] = "descriptor"
            canaries.update((f"another canary {i}".encode(), "address") for i in range(30))
            stack.sample("started")
            return []

        def stop(stack):
            stack.process.communicate()
            return stack.process.returncode

        self.oracle.Stack.start, self.oracle.Stack.stop, self.oracle.run = start, stop, run
        self.oracle.core_private_descriptor, self.oracle.api_log = str, lambda stack: ([], [])
        out = io.StringIO()
        argv = ["canaries.py", "--tmpdir", str(self.folder / "run")]
        with mock.patch.object(sys, "argv", argv), mock.patch.dict(os.environ, RBW_PRODUCT_BIN=str(bindir)), \
                contextlib.redirect_stdout(out):
            status = self.oracle.main()
        return status, out.getvalue().splitlines()

    def test_the_command_line_of_a_confined_process_is_searched(self):
        self.below["rbw-walletd"] = [SECRET]
        status, lines = self.main()
        self.assertEqual(status, 1)
        self.assertIn("CHECK CF-090 canaries:   1 x descriptor in cmdline of rbw-walletd (started)", lines)
        self.assertNotIn(SECRET, "\n".join(lines))

    def test_the_samples_are_counted(self):
        status, lines = self.main()
        self.assertEqual(status, 0)
        self.assertIn("CHECK cmdline samples: 6 (1 rbitcoin-node, 1 rbw-chain, 1 rbw-edge, 1 rbw-launcher, 1 rbw-util, "
                      "1 rbw-walletd)", lines)
        [environments] = [line for line in lines if line.startswith("CHECK environment samples: ")]
        self.assertIn("1 rbitcoin-node", environments)
        self.assertIn("1 rbw-launcher", environments)

    def test_a_program_that_was_never_read_fails_the_run(self):
        del self.below["rbw-chain"]
        status, lines = self.main()
        self.assertEqual((status, [line for line in lines if line.startswith("CHECK run: ")]),
                         (1, ["CHECK run: no command line of rbw-chain was read"]))


class ProbeRun(unittest.TestCase):
    def setUp(self):
        self.probe = load("probes/core-32.1/probe.py")
        self.probe.HELP.update(listing="uptime", help={"uptime": "text"})
        self.probe.OPENRPC = {"openrpc": "1.0"}

    def finish(self):
        """The exit status, and the results as they came out."""
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            status = self.probe.finish()
        lines = out.getvalue().splitlines()
        blob = lines[lines.index("-----BEGIN RBW PROBE-----") + 1:lines.index("-----END RBW PROBE-----")]
        with tarfile.open(fileobj=io.BytesIO(base64.b64decode("".join(blob)))) as tar:
            return status, json.load(tar.extractfile("results.json"))

    def test_a_complete_run(self):
        self.probe.probe("cookie", lambda: {"user": "__cookie__"})
        status, results = self.finish()
        self.assertEqual((status, results["errors"], results["cookie"]), (0, {}, {"user": "__cookie__"}))

    def test_a_probe_that_failed(self):
        def fails():
            raise OSError("gone")

        with contextlib.redirect_stdout(io.StringIO()):
            self.probe.probe("cookie", fails)
        status, results = self.finish()
        self.assertEqual((status, results["errors"]), (1, {"cookie": "OSError: gone"}))

    def test_an_individual_help_request_that_failed(self):
        def call(_method, params=None):
            if params is None:
                return "== Control ==\nuptime\ngetrpcinfo"
            if params == ["getrpcinfo"]:
                raise self.probe.RpcError(500, {"code": -1})
            return "text"

        with mock.patch.object(self.probe, "call", call):
            self.probe.probe("help_counts", self.probe.p_help)
        status, results = self.finish()
        self.assertEqual((status, results["errors"]), (1, {"help.json:getrpcinfo": "no help text recorded"}))

    def test_a_document_that_was_not_recorded(self):
        self.probe.HELP.clear()
        self.probe.OPENRPC = None
        status, results = self.finish()
        self.assertEqual((status, sorted(results["errors"])), (1, ["help.json", "openrpc.json"]))


class RpcRecord(unittest.TestCase):
    def record(self, **reply):
        """The exit status, and the conversion table as it came out, when Core answers the request for the table so."""
        recorder, out = load("harness/record_core_rpc.py"), io.StringIO()

        def raw(_, method, params):
            if params == ["dump_all_command_conversions"]:
                return 500 if "error" in reply else 200, json.dumps(reply)
            result = {"methods": []} if method == "getopenrpcinfo" else "== Control ==\nuptime"
            return 200, json.dumps({"result": result})

        argv = ["record_core_rpc.py", "--bindir", "bin", "--emit"]
        with mock.patch.object(recorder.subprocess, "Popen") as popen, mock.patch.object(recorder.Node, "raw", raw), \
                mock.patch.object(sys, "argv", argv), contextlib.redirect_stdout(out):
            popen.return_value.poll.return_value = None
            status = recorder.main()
        lines = out.getvalue().splitlines()
        blob = lines[lines.index(recorder.BEGIN) + 1:lines.index(recorder.END)]
        files = json.loads(gzip.decompress(base64.b64decode("".join(blob))))
        self.assertEqual(json.loads(files["rpc-help.json"])["categories"]["Control"], ["uptime"])
        return status, json.loads(files["rpc-help-conversions.json"])

    def test_a_table_that_core_does_not_give(self):
        table = [["getblockhash", 0, "height", False]]
        self.assertEqual(self.record(result=table), (0, table))
        self.assertEqual(self.record(error={"code": -1}), (1, {"error": "help: HTTP 500, error code -1"}))
        # What `help` says of a command it does not know is a result.
        unknown = "help: unknown command: dump_all_command_conversions"
        self.assertEqual(self.record(result=unknown), (1, unknown))


class Baseline(unittest.TestCase):
    def test_a_text_that_was_not_recorded(self):
        with tempfile.TemporaryDirectory() as folder:
            for name in ("harness", "tools", "work"):
                Path(folder, name).mkdir()
            script = shutil.copy(CONFORMANCE / "harness/baseline.sh", Path(folder, "harness"))
            for step in ("harness/fetch.py", "tools/check_inventory.py", "harness/record_core_texts.py",
                         "harness/record_core_rpc.py", "harness/run_functional.py"):
                Path(folder, step).write_text(STEP)
            for failing, status in (("", 0), ("record_core_texts.py", 1), ("record_core_rpc.py", 1)):
                run = subprocess.run(["bash", script, Path(folder, "work")], env={**os.environ, "FAILING": failing},
                                     capture_output=True, text=True)
                with self.subTest(failing):
                    self.assertEqual(run.returncode, status, run.stderr)
                    # The long runs are made all the same.
                    self.assertIn("== core-32.1-on-nodepin: pass 2; regressions 0", run.stdout.splitlines())


class SuiteReport(unittest.TestCase):
    """Reports as pytest 6.2.5 writes them. One of a run that was interrupted has the tests that came to their end, and
    for the one that hung an entry with a time and nothing else."""
    HUNG = '<testcase time="0.1" />'

    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = Path(folder.name)
        (self.folder / "test").mkdir()
        (self.folder / "test/test_wallet.py").touch()

    @staticmethod
    def case(n, inner=""):
        return f'<testcase classname="test.test_wallet.Some" name="test_{n}" time="0.1">{inner}</testcase>'

    def judge(self, *arguments):
        return subprocess.run([sys.executable, "-I", CONFORMANCE / "harness/suite_report.py", *arguments],
                              capture_output=True, text=True)

    def suite(self, target, cases, status="0"):
        report = self.folder / "report.xml"
        report.write_text(f'<?xml version="1.0"?><testsuites><testsuite>{"".join(cases)}</testsuite></testsuites>')
        return self.judge("suite", target, "own", self.folder, report, status)

    def test_a_run_passes_when_all_of_it_ran_and_passed(self):
        case, failure = self.case, '<failure message="x  y"/>'
        for what, cases, status, passes, line in (
            ("all", [case(0), case(1), case(2, '<skipped message="no"/>')], "0", True,
             "passed=2 failed=0 error=0 skipped=1 exit=0"),
            ("one fails", [case(0), case(1, failure)], "1", False, "passed=1 failed=1 error=0 skipped=0 exit=1"),
            ("the end of one fails", [case(0), case(0, '<error message="x"/>')], "1", False,
             "passed=0 failed=0 error=1 skipped=0 exit=1"),
            ("the second hangs", [case(0), self.HUNG], "124", False,
             "passed=1 failed=0 error=0 skipped=0 cut_off=1 exit=124"),
            ("the second hangs, and its end is lost", [case(0), self.HUNG], "0", False,
             "passed=1 failed=0 error=0 skipped=0 cut_off=1 exit=0"),
            ("cut off between two", [case(0)], "124", False, "passed=1 failed=0 error=0 skipped=0 exit=124"),
            ("nothing ran", [], "0", False, "passed=0 failed=0 error=0 skipped=0 exit=0"),
        ):
            with self.subTest(what):
                run = self.suite("ours", cases, status)
                self.assertEqual((run.returncode == 0, run.stderr), (passes, ""))
                self.assertEqual(run.stdout.splitlines()[-1], f"TESTS ours own {line}")
        self.assertIn("TEST ours own failed test/test_wallet.py::Some::test_1 x y\n",
                      self.suite("ours", [case(1, failure)], "1").stdout)

    def test_no_report_is_no_pass(self):
        run = self.judge("suite", "ours", "own", self.folder, self.folder / "none.xml", "0")
        self.assertEqual((run.returncode, run.stdout),
                         (1, "TESTS ours own error=no junit report (FileNotFoundError) exit=0\n"))

    def test_the_summary_wants_on_the_second_what_the_first_has(self):
        def results(target, steps, cases):
            (self.folder / f"{target}.txt").write_text(
                "".join(f"STEP {target} {step} {word} said\n" for step, word in steps))
            (self.folder / f"{target}-tests.txt").write_text(self.suite(target, cases).stdout)

        both, step = [self.case(0), self.case(1)], [("tests/own", "PASS")]
        for what, steps, cases, status, says in (
            ("alike", step, both, 0, "tests with another outcome on ours than on core: 0"),
            ("a test is missing", step, both[:1], 1, "  own test/test_wallet.py::Some::test_1: passed -> -"),
            ("a test more", step, [*both, self.case(2)], 0, "  own test/test_wallet.py::Some::test_2: - -> passed"),
            ("a step failed", [("tests/own", "FAIL")], both, 1, "tests/own             PASS    FAIL    "),
            ("a step failed first", [("tests/own", "FAIL"), *step], both, 1, "tests/own             PASS    FAIL    "),
            ("a step is missing", [("other", "PASS")], both, 1, "tests/own             PASS    -       "),
            ("no step", [], both, 1, "tests/own             PASS    -       "),
        ):
            with self.subTest(what):
                results("core", step, both)
                results("ours", steps, cases)
                run = self.judge("summary", self.folder, "core", "ours")
                self.assertEqual((run.returncode, run.stderr), (status, ""))
                self.assertIn(says, run.stdout.splitlines())


if __name__ == "__main__":
    unittest.main()
