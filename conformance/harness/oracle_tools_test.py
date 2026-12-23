#!/usr/bin/env python3
"""Tests of what the oracles and the probe run judge with, without Core or a node of ours:

- `differing_paths` (conformance/oracles/wallet_files.py), by which the wallet oracles hold one read-out against another:
  a boolean is not a number;
- the end of a probe run (conformance/probes/core-32.1/probe.py): one with a probe that failed, or without the help texts
  or the OpenRPC document, is no complete refresh of the pin. Its exit status says so, and what there is comes out still.

    python3 conformance/harness/oracle_tools_test.py

Runs ONLY inside a throwaway VM (kata-run), as every test of this repository. Standard library only.
"""

import base64
import contextlib
import importlib.util
import io
import json
import sys
import tarfile
import types
import unittest
from decimal import Decimal
from pathlib import Path

CONFORMANCE = Path(__file__).resolve().parent.parent


def load(script):
    """A fresh copy of a script, as a module."""
    spec = importlib.util.spec_from_file_location(Path(script).stem, CONFORMANCE / script)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class DifferingPaths(unittest.TestCase):
    def setUp(self):
        # What the script takes from Core's framework, which is not here.
        for name, taken in (("authproxy", "JSONRPCException"), ("test_framework", "BitcoinTestFramework"),
                            ("util", "assert_raises_rpc_error")):
            module = types.ModuleType(f"test_framework.{name}")
            setattr(module, taken, type(taken, (), {}))
            sys.modules[module.__name__] = module
        sys.modules["test_framework"] = types.ModuleType("test_framework")
        self.differ = load("oracles/wallet_files.py").differing_paths

    def test_a_boolean_is_not_a_number(self):
        for ours, core, kinds in ((True, 1, "bool vs int"), (0, False, "int vs bool"),
                                  (True, Decimal(1), "bool vs Decimal")):
            self.assertEqual(self.differ({"a": [ours]}, {"a": [core]}), [f"$.a[0] (type {kinds})"])

    def test_what_is_equal_and_what_is_not(self):
        self.assertEqual(self.differ({"a": 1, "b": True, "c": None}, {"a": Decimal(1), "b": True, "c": None}), [])
        self.assertEqual(self.differ({"a": True, "b": 1}, {"a": False, "b": Decimal(2)}), ["$.a", "$.b"])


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

    def test_a_document_that_was_not_recorded(self):
        self.probe.HELP.clear()
        self.probe.OPENRPC = None
        status, results = self.finish()
        self.assertEqual((status, sorted(results["errors"])), (1, ["help.json", "openrpc.json"]))


if __name__ == "__main__":
    unittest.main()
