# rbitcoin-wallet

A Rust wallet for the [rbitcoin](https://github.com/rbitcoin-org/rbitcoin) full node that looks, to every
client, like Bitcoin Core's `bitcoind` with its wallet, plus a Rust desktop GUI with Bitcoin-Qt's features.

**Status: specification, and the start of milestone M0.** There is no wallet code in this repository yet. Nothing here
can hold funds. The build order is in [`docs/m0-plan.md`](docs/m0-plan.md); the Core tests the wallet must pass are
tracked one by one in [`conformance/inventory.toml`](conformance/inventory.toml)
(`python3 conformance/tools/check_inventory.py --git <rbitcoin checkout>` prints the count that is green).

The gate runs in a Kata VM, never on a workstation: `kata-run --net --cwd <checkout> -- bash tools/check.sh ci`.

rbitcoin itself has no wallet and states that Core wallet RPC is a permanent non-goal. This project sits beside a
stock, unpatched node and supplies what software written for `bitcoind`'s wallet expects.

## Read in this order

| File | What it settles |
|---|---|
| [`spec/00-overview.md`](spec/00-overview.md) | goals, non-goals, the compatibility tiers, pins, decisions |
| [`spec/11-open-questions.md`](spec/11-open-questions.md) | what is still undecided, and what would be asked of upstream |
| [`spec/10-milestones.md`](spec/10-milestones.md) | build order and exit gates |
| `spec/01` to `spec/09` | the contract, one area per document |

## Pins

| What | Pin |
|---|---|
| Bitcoin Core (reference dialect, test oracle) | v32.1, commit `f0de87f040621468b956f01f526a43a010310501`; release tarball sha256 in `conformance/probes/core-32.1/probe.py` |
| rbitcoin (facts cited in the spec) | upstream `master` at `0e2d21f19` (2026-11-25) |

## Layout

```
spec/                         the specification
conformance/probes/           the probe run against the pinned Core binary, its stored results, and STATUS.md
conformance/tools/            check_citations.py    every source citation resolves at the pins
                              normalize_citations.py  short file names -> full pinned paths
                              check_probes.py       which cited probes have been run (writes STATUS.md)
                              gen_rpc_matrix.py     spec/02-rpc-matrix.* from Core's help + the overlay
```

Tests and probes never run on a workstation: they run in a throwaway Kata VM. The tools above only read files.

## Checks to run after editing the specification

```
python3 conformance/tools/normalize_citations.py --write
python3 conformance/tools/check_citations.py
python3 conformance/tools/check_probes.py
python3 conformance/tools/gen_rpc_matrix.py
```

## License

Licensed under either of Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE)) or MIT license
([LICENSE-MIT](LICENSE-MIT)) at your option. Algorithms ported from Bitcoin Core keep Bitcoin Core's MIT notice.
