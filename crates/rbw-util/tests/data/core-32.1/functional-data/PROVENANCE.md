# Provenance

`rpc_bip67.json` is a copy of Bitcoin Core's test vectors, byte for byte.

| | |
|---|---|
| Project | Bitcoin Core, https://github.com/bitcoin/bitcoin |
| Tag | `v32.1` |
| Commit | `f0de87f040621468b956f01f526a43a010310501` |
| Path | `test/functional/data/` |
| Licence | MIT (Core's `COPYING`) |

| File | Core's test | Ours | sha256 |
|---|---|---|---|
| `rpc_bip67.json` | `test/functional/rpc_createmultisig.py` | `tests/output_script.rs` | `00bf144e50dd8385fcd2d49d4deeda762af6d60920ea183a61ac606717adb065` |

Do not edit it. To check it against a Core checkout:

    python3 conformance/tools/check_vendored.py --core <path to bitcoin v32.1>
