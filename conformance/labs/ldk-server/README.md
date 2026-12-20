# The ldk-server lab

spec/09 section 10, "cdk, ldk-server, rust-lightning integration tests", milestone M1: ldk-server's own end-to-end
tests, unpatched, with our launcher as the `bitcoind` they start.

[ldk-server](https://github.com/lightningdevkit/ldk-server) is LDK Node's daemon: a Lightning node behind a gRPC
API, with a CLI (`ldk-server-cli`) and an MCP server (`ldk-server-mcp`). Its `e2e-tests` crate starts, for each test,
a regtest `bitcoind` and one to three `ldk-server` processes whose chain source is that `bitcoind`'s JSON-RPC. The
tests fund the servers from the `bitcoind`'s own wallet, mine, and then open, use, splice, bump, close and
force-close channels, pay BOLT11 invoices, BOLT12 offers and refunds, forward payments through a third node, and
check what the servers report on-chain and off. The lab runs the crate as upstream's CI runs it, twice: once with
Bitcoin Core 32.1 (the control run) and once with our launcher, installed as `bitcoind` in front of the stock rbitcoin
node.

## How the suite starts the node, and what sits in between

- **`BITCOIND_EXE`**, started through corepc-node (0.10.1, feature `29_0`) as
  `bitcoind -datadir=<temp> -rpcport=<free> -listen=0 -regtest -fallbackfee=0.0001 -incrementalrelayfee=0.00000100`,
  plus `-rest=1` for the one test of the REST chain source. corepc-node waits for the cookie file, creates the wallet
  `default`, and calls `getblockchaininfo` until it answers; the suite mines 101 blocks to it. It stops the node by
  killing the process. The suite itself calls `getnewaddress`, `generatetoaddress`, `sendtoaddress`, `getblockcount`,
  `getrawmempool`, `getrawtransaction` and `getmempoolentry`.
- **ldk-server**, built from the same checkout by the e2e-tests build script, with `[bitcoind] rpc_address`,
  `rpc_user` and `rpc_password` read from the node's cookie. Its chain source is LDK Node's (0.8.0-rc.1): blocks and
  headers through lightning-block-sync (`getblockheader`, `getblock`, `getblockhash`, `getblockchaininfo`, `gettxout`
  for gossip), the mempool through `getrawmempool` and `getrawtransaction`, fees through `estimatesmartfee` and
  `getmempoolinfo`, and broadcasts through `sendrawtransaction` and `submitpackage`.

- **PostgreSQL**, for the two tests of `postgres.rs` that upstream marks `#[ignore]` and its CI runs in a second step,
  `--test postgres -- --ignored` with `POSTGRES_CONNECTION_STRING`: two servers sharing one database in tables of their
  own, and a server moved between SQLite and PostgreSQL. The lab does the same with a cluster of its own on
  `/dev/shm`, started from the guest's package as user `postgres`, listening on loopback port 5439 only and trusting
  local connections (no password anywhere), with a fresh database for each target. Their results replace the first
  step's `ignored`. `LAB_POSTGRES=0` leaves them ignored.

So between ldk-server and the node there is only our launcher, answering the JSON-RPC: no shim, no faucet, no proxy.

One argument is taken out on both sides, `-incrementalrelayfee=0.00000100`, by a wrapper that `BITCOIND_EXE` names.
Every test starts its node with it. Its value is Core 32.1's default (100 sat/kvB, `core:src/policy/policy.h:48`), so
Core does the same without it, and it is the node's own constant incremental relay fee
(`rbitcoin:crates/rbitcoin-rpc/src/methods/mempool.rs:23-25`). The launcher refuses it all the same, because it
counts an amount as changed whenever it is set (`spec/07-launcher.md` LA-041), and with it no test gets a node on
ours. Each run on ours prints the launcher's answer to it. `LAB_INCREMENTALRELAYFEE=keep` leaves the wrapper out.

## Run

In a throwaway VM with network, never on a workstation:

```
kata-run --net --no-setup --max-wait 10800 --timeout 3300 --cwd <checkout> -- bash conformance/labs/ldk-server/run.sh
```

`run.sh core` and `run.sh ours` run one target, `run.sh list` stops after the build and lists the tests. The work
directory defaults to `/tmp/rbw-lab`. In a 12-CPU guest the suite builds in about 5 minutes, Core's run takes about
5.5 and ours about 6.5; with the node and our binaries the whole job takes about 23. `LAB_CARGO_ARGS` (default: every
test target of e2e-tests, e.g. `--test config`) and `LAB_TEST_ARGS` (a libtest filter) narrow a run while a finding is
looked at. Each test binary is stopped after `LAB_BINARY_TIMEOUT` (1200 s), so that a test that hangs costs its binary
and not the run; a test that was listed but printed no result counts as `missing`.

The summary lists per target the tests that passed, failed, were ignored and are missing, a table per test binary,
then every test with another outcome on ours than on Core, and the tests that failed on both with their messages. The
run fails when a test that passes on Core fails (or goes missing) on ours and `KNOWN` in `run.sh` does not name it with
a reason: a later milestone, a decision of the specification, or a node gap written up under spec/09 CF-080. A KNOWN
entry names one test as `<test binary>::<test>` (`config::test_config_chain_source_bitcoind_rest`), or every test of
a binary with a trailing `::`. Under each difference KNOWN does not name, the summary prints the test's panic message
on ours, and it lists the KNOWN entries that no longer differ. The parser and the comparison are the bisq-musig lab's
(`conformance/labs/bisq-musig/musig_results.py`).

## What it found

At ldk-server `e355309443c8`, Core 32.1 and the node at `0e2d21f19`, without `-incrementalrelayfee=0.00000100` on
both sides: e2e-tests has 92 tests (64 in `e2e`, 11 in `config`, 8 in `macaroons`, 6 in `mcp`, 3 in `postgres`, two
of which run in the PostgreSQL step). Core passes all 92. Ours passes 91, and the one that differs is in KNOWN:

- `config::test_config_chain_source_bitcoind_rest` starts its node with `-rest=1`, which the launcher refuses
  (`-rest=1 is not supported with rbitcoin-node: the REST interface is not served yet`, spec/07 section 3.7; spec/11
  Q13), so corepc-node gives up after its five attempts.

No test fails on both sides, none goes missing and none passes on ours only, and no process of either side was left
running after its suite. So LDK Node's bitcoind chain source, as ldk-server runs it, syncs, broadcasts, bumps fees,
splices, and claims after a force-close against our launcher as it does against Core, in every test upstream has but
the REST one.

The argument the lab takes out is the one thing found on the way. Every test starts its node with
`-incrementalrelayfee=0.00000100`, and our launcher answers it with `Error: -incrementalrelayfee=0.00000100 is not
supported with rbitcoin-node: the node's incremental relay fee cannot be set` and exit 1 (printed by each run), so
unaided no test of the suite would get a node on ours. The value is Core 32.1's default and the node's own constant.
That is LA-041 as written: an amount counts as changed whenever it is set, while Core's own parser of amounts is
ported for the value check (LA-043). Whether an amount at Core's default should pass, as every other option at its
default does, is a decision of the specification, not taken here.

## Pins

- ldk-server: `[lab.ldk-server]` in `conformance/pins.toml`. It has no release tags, so the pin is main of 2026-12-18
  (`e355309443c8`, the merge that moved it to LDK Node 0.8.0-rc.1), checked by its commit and fetched by
  `conformance/harness/fetch.py --lab ldk-server`. Its crates come from its own two lock files, checked by cargo with
  `--locked`: e2e-tests' (outside the workspace) for the test crate, the workspace's for the build of `ldk-server`,
  `ldk-server-cli` and `ldk-server-mcp` that the e2e-tests build script runs. That inner build is not given
  `--locked`, so the lab checks that the checkout, lock file included, is unchanged after it. The run itself is
  offline.
- Bitcoin Core: `[core_release]` (32.1, by SHA256), the control run's `bitcoind`. Upstream's CI uses Core 29.0.
- Ours: the product release build of this checkout, `rbw-launcher` installed as `bitcoind` with `rbw-edge`,
  `rbw-util`, `rbw-chain`, `rbw-walletd` and the stock node (`[rbitcoin] node_commit`, built by `build_node.sh`) beside
  it. Our SQLite flags (`tools/sqlite-flags.sh`) are set for our build only, not for ldk-server's, whose LDK Node
  store has a bundled SQLite of its own.
- Not pinned: PostgreSQL, from the guest's own archive (15.20 on the runs below; upstream's CI uses the
  `postgres:latest` image), and the Debian packages the guest may lack, installed in the fetch step (`libssl-dev`,
  `pkg-config`, `procps`); the Rust toolchain of the guest image (cargo 1.98.0 on the runs below; ldk-server's
  minimum is 1.85).

Every bitcoind datadir and ldk-server storage directory goes under `/dev/shm`: the guest's shared disk is FUSE, where
our wallets refuse to open (spec/05 WF-174). Both targets run with the same number of test threads, upstream's four
(fewer on a guest with fewer CPUs).

## Not covered

- The REST chain source on ours (the one KNOWN test), until `-rest` is served.
- Zero-fee-commitment channels: ldk-server leaves `enable_zero_fee_commitments` off, and no test turns it on. A server
  with it on has LDK Node check at its start that `getnetworkinfo` reports at least 290000
  (`ldk-node:src/lib.rs:352-354`, `src/chain/bitcoind.rs:251`, 0.8.0-rc.1), and the node reports 190000 unless its
  operator raises it (spec/01 TR-090), so such a server would not start on ours as it is installed.
- LDK Node's Esplora and Electrum chain sources: the suite's config builder has an Esplora source, which no test uses.
- The workspace's unit tests (`cargo test --all-features` in upstream's build workflow): they start no `bitcoind`.
- Core 29.0, the version upstream's CI uses: the control run is Core 32.1.
- corepc-node's `download` feature, which fetches Core itself: the lab names the executable.
