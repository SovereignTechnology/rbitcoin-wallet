#!/usr/bin/env python3
"""Checks of the oracle helpers without Core's framework or a node (`differing_paths`, `probe.py` status/emit, the
missing-node check of `node.py`). Standard library only, like `fault_proxy_test.py`.

    python3 conformance/harness/oracle_tools_test.py
"""

import contextlib
import importlib.util
import io
import os
import sys
import tempfile
import types
import unittest
from decimal import Decimal
from pathlib import Path

HERE = Path(__file__).resolve().parent
ORACLES = HERE.parent / "oracles"
PROBES = HERE.parent / "probes" / "core-32.1"


def load(path, name):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


def stub_framework():
    """The names the oracle modules import at load time, without Core's test tree."""
    for package in ("test_framework", "test_framework.address", "test_framework.authproxy",
                    "test_framework.messages", "test_framework.p2p",
                    "test_framework.test_framework", "test_framework.util"):
        sys.modules.setdefault(package, types.ModuleType(package))
    sys.modules["test_framework.address"].ADDRESS_BCRT1_P2WSH_OP_TRUE = "bcrt1qtest"
    sys.modules["test_framework.authproxy"].JSONRPCException = type("JSONRPCException", (Exception,), {})
    sys.modules["test_framework.messages"].CBlock = object
    sys.modules["test_framework.messages"].from_hex = bytes.fromhex
    sys.modules["test_framework.messages"].msg_getcfilters = object
    sys.modules["test_framework.p2p"].P2PInterface = object
    sys.modules["test_framework.test_framework"].BitcoinTestFramework = object
    sys.modules["test_framework.util"].assert_raises_rpc_error = lambda *a, **k: None
    sys.modules["test_framework.util"].p2p_port = lambda *a, **k: 0
    scale = types.ModuleType("scale")
    scale.LEAF_FEE = 0
    scale.Direct = object
    scale.Pool = object
    scale.spend = lambda *a, **k: None
    sys.modules.setdefault("scale", scale)


class DifferingPathsTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        stub_framework()
        sys.path.insert(0, str(ORACLES))
        cls.wallet_files = load(ORACLES / "wallet_files.py", "wallet_files")

    def test_bool_is_not_a_number(self):
        diff = self.wallet_files.differing_paths
        self.assertEqual(diff({"a": True}, {"a": 1}), ["$.a (type bool vs int)"])
        self.assertEqual(diff({"a": False}, {"a": 0}), ["$.a (type bool vs int)"])
        self.assertEqual(diff({"a": True}, {"a": Decimal(1)}), ["$.a (type bool vs Decimal)"])
        self.assertEqual(diff({"a": 1}, {"a": Decimal(1)}), [])
        self.assertEqual(diff({"a": True}, {"a": True}), [])
        self.assertEqual(diff({"a": True}, {"a": False}), ["$.a"])


class ProbeStatusTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.probe = load(PROBES / "probe.py", "core_probe")

    def test_errors_make_a_nonzero_status(self):
        probe = self.probe
        probe.R["errors"] = {}
        self.assertEqual(probe.status(), 0)
        probe.R["errors"] = {"help_counts": "boom"}
        self.assertEqual(probe.status(), 1)

    def test_emit_refuses_missing_help_or_openrpc(self):
        probe = self.probe
        probe.HELP = {}
        probe.OPENRPC = None
        with self.assertRaises(SystemExit) as caught:
            probe.emit()
        self.assertIn("missing help.json, openrpc.json", str(caught.exception))
        probe.HELP = {"listing": "x", "help": {"getblockcount": "y"}}
        probe.OPENRPC = {}
        with contextlib.redirect_stdout(io.StringIO()) as out:
            probe.emit()
        self.assertIn("BEGIN RBW PROBE", out.getvalue())


class NodeBinaryTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        stub_framework()
        sys.path.insert(0, str(ORACLES))
        load(ORACLES / "wallet_files.py", "wallet_files")
        cls.node = load(ORACLES / "node.py", "node_oracle")

    def fake(self, directory):
        class Log:
            def __init__(self):
                self.lines = []

            def info(self, text):
                self.lines.append(text)

        fake = object.__new__(self.node.NodeTest)
        binaries = types.SimpleNamespace(node_argv=lambda: [str(Path(directory) / "bitcoind")])
        fake.nodes = [types.SimpleNamespace(binaries=binaries)]
        fake.log = Log()
        fake.failures = []
        fake.check = lambda name, problems: fake.failures.append((name, problems))
        return fake

    def test_missing_node_fails_unless_control_run(self):
        old = os.environ.pop("RBW_CORE_BOTH_SIDES", None)
        try:
            with tempfile.TemporaryDirectory() as directory:
                fake = self.fake(directory)
                with self.assertRaises(AssertionError):
                    fake.run_test()
                self.assertEqual(len(fake.failures), 1)
                self.assertEqual(fake.failures[0][0], "node binary present")
                os.environ["RBW_CORE_BOTH_SIDES"] = "1"
                fake = self.fake(directory)
                fake.run_test()
                self.assertEqual(fake.failures, [])
                self.assertTrue(any("Core on both sides" in line for line in fake.log.lines))
        finally:
            if old is None:
                os.environ.pop("RBW_CORE_BOTH_SIDES", None)
            else:
                os.environ["RBW_CORE_BOTH_SIDES"] = old


if __name__ == "__main__":
    unittest.main(verbosity=2)
