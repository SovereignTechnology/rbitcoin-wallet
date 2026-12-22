# The rust-lightning lab

spec/09 section 10, "cdk, ldk-server, rust-lightning integration tests", milestone M1: the rust-lightning part. The
test suite of rust-lightning that starts a `bitcoind`, unpatched, with our launcher as that `bitcoind`.

[rust-lightning](https://github.com/lightningdevkit/rust-lightning) is LDK, the Lightning Development Kit. Of the
crates of its release only one starts a node for its tests: `lightning-transaction-sync`, which feeds LDK's `Confirm`
interface from an Esplora or Electrum server. Its integration tests give each test a regtest `bitcoind` and an
`electrs` of its own, fund themselves from that `bitcoind`'s wallet, and check that the sync client sees the
confirmations of watched transactions and outputs, and their unconfirmation and reconfirmation when the tip is
invalidated and mined again. The lab runs them as rust-lightning's CI runs them (`ci/ci-tx-sync-tests.sh`), `cargo
test` once per client feature (`esplora-blocking`, `esplora-async`, `esplora-async-https`, `electrum`), twice: once
with Bitcoin Core 32.1 (the control run) and once with our launcher, installed as `bitcoind` in front of the stock
rbitcoin node.

## How the tests start the node, and what sits in between

The tests find their executables in two environment variables, `BITCOIND_EXE` and `ELECTRS_EXE`, as upstream's CI
sets them; the pinned dev-dependencies download nothing:

- **`BITCOIND_EXE`**, started through corepc-node (0.8.0, feature `28_0`, reached through electrsd) as `bitcoind
  -datadir=<temp> -rpcport=<free> -listen=0 -regtest -fallbackfee=0.0001`. corepc-node waits a second, then up to ten
  times a second for the cookie file and an answer to `getblockchaininfo`, creates or loads the wallet `default`
  (`createwallet`, else `loadwallet`), and at the end of the test kills the process (SIGKILL; the datadir is a
  temporary one). Our launcher's children die with it (`PR_SET_PDEATHSIG`).
- **`ELECTRS_EXE`**, started through electrsd (0.35.0, feature `legacy`): Blockstream's electrs with `--network
  regtest --cookie <the cookie file's content> --daemon-rpc-addr 127.0.0.1:<rpcport> --jsonrpc-import` and its
  Electrum, Esplora (the tests turn HTTP on) and monitoring ports. With `--jsonrpc-import` electrs reads blocks with
  `getblock` over the node's JSON-RPC, not from Core's block files, so it runs against our launcher as it does against
  Core. Before it starts, electrsd mines one block if `getblockchaininfo` says the node is in initial block download;
  the tests send electrs `SIGUSR1` while they wait for a block.

The tests' own calls go through corepc's typed client for Core 28: `getblockcount`, `getnewaddress`,
`generatetoaddress`, `sendtoaddress`, `gettransaction`, `getbestblockhash` and `invalidateblock`. So between the
tests and the node there is only what their harness starts itself: our launcher, answering that JSON-RPC and
electrs' block, mempool and broadcast calls, and the electrs release upstream's CI uses, answering Electrum and
Esplora. There is no shim and no faucet.

One argument is added on both sides, `-deprecatedrpc=bip125`, by a two-line wrapper that `BITCOIND_EXE` names: the
client's Core 28 type for `gettransaction` needs `bip125-replaceable`, which Core 32 leaves out unless asked
(`core:src/wallet/rpc/transactions.cpp:59-68`), and our wallet does the same. Without it every one of the six
integration tests fails on Core 32.1 with ``missing field `bip125-replaceable` ``. `LAB_BIP125=0` leaves the argument
out. The wrapper also counts the nodes the tests start, which each `SUITE` line prints as `nodes=`.

## Run

In a throwaway VM with network, never on a workstation:

```
kata-run --net --no-setup --max-wait 10800 --timeout 3300 --cwd <checkout> -- bash conformance/labs/rust-lightning/run.sh
```

`run.sh core` and `run.sh ours` run one target, `run.sh lock` makes `tx-sync.Cargo.lock` afresh and prints it. The
work directory defaults to `/tmp/rbw-lab`. `LAB_FEATURES` (e.g. `electrum`) and `LAB_TEST_ARGS` (a libtest filter)
narrow a run while a finding is looked at. Each test binary is stopped after `LAB_BINARY_TIMEOUT` (600 s), so that a
test that hangs costs its binary and not the run; a test that was listed but printed no result counts as `missing`.

A test is named `<feature>/<test binary>::<test>`: the same test function is built under several features
(`esplora-blocking/integration_tests::test_esplora_syncs`, `electrum/integration_tests::test_electrum_syncs`). The
summary lists per target the tests that passed, failed, were ignored and are missing, a table per feature and test
binary, then every test with another outcome on ours than on Core, and the tests that failed on both with their
messages. The run fails when a test that passes on Core fails (or goes missing) on ours and `KNOWN` in `run.sh` does
not name it with a reason: a later milestone, a decision of the specification, or a node gap written up under spec/09
CF-080. A KNOWN entry names one test, every test of a binary with a trailing `::`, or a test under every feature with a
leading `*/`. Under each difference KNOWN does not name, the summary prints the test's panic message on ours, and it
lists the KNOWN entries that no longer differ. Both targets run with the same number of test threads, at most four.

## What it found

At rust-lightning `v0.2.9` (`cef9b40f0507`), Core 32.1 and the node at v0.10.3 (`9de2ab150`), with
`-deprecatedrpc=bip125` on both sides, the four feature builds have 13 tests:

- 6 integration tests that start a node and electrs: `test_esplora_syncs` under each of the three Esplora features,
  and under `electrum` `test_electrum_syncs`, `test_conflicting_output_watches_same_sync` and
  `test_conflicting_output_watches_separate_syncs`, the last two each in two environments of their own (8 nodes a
  target in all: `nodes=` 1, 1, 1 and 5);
- 3 unit tests that start nothing, `esplora::tests::register_output_dedups_on_script_pubkey` under each Esplora
  feature;
- 4 doc tests, one per feature, which upstream marks `ignore`.

Core passes the 9 that run, and ours passes the same 9: no test has another outcome, none goes missing, no node or
electrs is left running after a feature's run, and `KNOWN` is empty. A feature's run took 5 to 11 s on ours and 3 to 6 s
on Core in the last run, electrum the longest on both.

What the passing tests show on ours: the calls corepc's Core 28 client makes and reads (`createwallet`, `getnewaddress`,
`generatetoaddress`, two `sendtoaddress`, `gettransaction` of a send and of the coinbase it spends, `getbestblockhash`,
`invalidateblock` followed by a new tip at the same height and then a higher one); `getblockchaininfo` reporting initial
block download on a fresh regtest chain, as Core does, so that electrsd mines its block and the tests find their tip at
the height they assert (102); and electrs following the launcher over JSON-RPC through each reorganisation, its
Electrum and Esplora answers giving the sync client the confirmations, unconfirmations and reconfirmations the tests
expect.

## Pins

- rust-lightning: `[lab.rust-lightning]` in `conformance/pins.toml`, the release tag `v0.2.9` (the newest release on
  2026-12-20; 0.3 is at release candidates), checked by its commit `cef9b40f0507` and fetched by
  `conformance/harness/fetch.py --lab rust-lightning`.
- Its crates: `lightning-transaction-sync` is outside rust-lightning's workspace and has no lock file, and upstream's
  CI resolves its dependencies afresh on each run. `tx-sync.Cargo.lock` here is that resolution, made once in a VM by
  `run.sh lock` (cargo 1.98.0, 2026-12-20; sha256 `73dd48ddf104...`) and checked by cargo with `--locked`. The
  `lightning` crate's one git dependency (musig2, at the revision its manifest names) is fetched with the crates. The
  run itself is offline.
- electrs: `[[lab.rust-lightning.file]]`, the release zip that rust-lightning's `contrib/download_bitcoind_electrs.sh`
  fetches for its CI, by the sha256 that script checks (also the one in electrsd's own `sha256` file, and the file of
  the bisq-musig lab).
- Bitcoin Core: `[core_release]` (32.1, by SHA256), the control run's `bitcoind`. Upstream's CI runs Core 28.1.
- Ours: the product release build of this checkout, `rbw-launcher` installed as `bitcoind` with `rbw-edge`,
  `rbw-util`, `rbw-chain`, `rbw-walletd` and the stock node (`[rbitcoin] node_commit`, built by `build_node.sh`) beside
  it. Our SQLite flags (`tools/sqlite-flags.sh`) are set for our build only.
- Not pinned: the Debian packages a guest may lack (`build-essential`, `procps`), installed from its configured
  archive in the fetch step (the runs below needed none), and the Rust toolchain of the guest image (cargo 1.98.0;
  rust-lightning's CI runs stable, beta and 1.75.0).

Every datadir and electrs database goes under `/dev/shm`: the guest's shared disk is FUSE, where our wallets refuse to
open (spec/05 WF-174).

## Not covered

- The rest of rust-lightning's tests (`ci/ci-tests.sh`): none starts a node. `lightning-block-sync`'s RPC and REST
  clients, which an LDK node uses to follow `bitcoind`, are tested against a mock HTTP server
  (`lightning-block-sync/src/http.rs`'s `client_tests`), so the lab does not exercise them against a node.
- The `electrum-rustls-ring` feature, which upstream's CI does not test either.
- rust-lightning 0.3 (release candidates; its `lightning-transaction-sync` takes electrsd 0.38).
- electrsd's and corepc-node's download features: the lab names both executables.
