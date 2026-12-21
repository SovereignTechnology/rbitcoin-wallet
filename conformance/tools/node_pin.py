"""The pin of the rbitcoin node, read from conformance/pins.toml: the one place that names it for the tools."""

import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
with (ROOT / "conformance" / "pins.toml").open("rb") as _handle:
    _PINS = tomllib.load(_handle)["rbitcoin"]

# The full commit, the nine digits the data folders and the citations' prose use, and what the binary reports.
COMMIT = _PINS["node_commit"]
SHORT = COMMIT[:9]
VERSION = _PINS["node_version"]
# The node's release tag, for the documents.
RELEASE = f"v{VERSION}"
