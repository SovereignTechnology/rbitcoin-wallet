# 11 Open questions

What is not decided, who decides it, and what waits on it. Settled decisions are in `00-overview.md` §7.

## 1. Decided on 2026-11-26

The maintainer answered these as multiple-choice questions. They are recorded in `00-overview.md` §7 and written into
the documents named.

| Was | Question | Answer | Where it lands |
|---|---|---|---|
| Q1 | Name | `rbitcoin-wallet`, for good | `07` D1; README |
| Q2 | License | `MIT OR Apache-2.0` | `LICENSE-MIT`, `LICENSE-APACHE` |
| Q3 | When public | after M1's exit gate | `10` M1 |
| Q4 | `rbw-signer` | yes, in M3 | `10` M3; `06` §4 |
| Q5 | First supported rbitcoin release | 0.10.0 when it ships | `10` M0 |
| Q6 | Deprecated fields by default | included (compat profile); strict for Core's own tests | `01` TR-091 |
| D-a | Identity on the wallet port | our own name everywhere; `getnetworkinfo` is not rewritten, so clients see the node's own number (190000 unless raised with the node's `--rpc-client-version`) and the node's `subversion`. Chosen knowing that version-gated clients then need that node flag raised | `01` TR-090; `07` D2 |
| D-b | Core's `-prune` | mapped to the node's witness pruning for 550 or more, with a warning | `07` D11 |
| D-f | "Restart node now" button | no; Bitcoin-Qt's restart-required flow only | `08` D9, GU-302 |
| D-m | Wallets at any path | one wallet process per loaded wallet, each confined to its wallet's folder ("most secure"); any path then works as in Core | `00` §9; `06` SE-014; `07` §10a; `04` §2a |
| D-k | Our reader stricter than Core | kept as drafted | `05` §10 |
| C1 | The Core 32.1 lock finding | report publicly and submit a fix at the same time | §2.1 |
| U1-U7 | Requests to rbitcoin | prepare and file all four groups | §2 |
| | Feature parity with Go wallets or nodes | not wanted, as long as JoinMarket and joinmarket-ng use the wallet natively | `00` G8, N8 |
| | Next step | plan M0, then build it | `10` M0 |
| | 2026-11-30: the Core wallet tests rbitcoin skips as `no-wallet` (73) | "we need to implement those bitcoin core wallet tests for our wallet make sure it works" | `00` G9; `09` CF-025, CF-026; `10` M1 (encryption moved in), M4 (new); `conformance/wallet-tests.toml` |

## 1a. Still open

| # | Question | Default if no answer | Blocks |
|---|---|---|---|
| Q7 | **Outside review** for M3: who, and with what budget. | decide at M2's end | lifting the mainnet-keys gate |
| Q8 | Whether to offer rbitcoin a row for this project in its `docs/wallets.md` once it is public. | ask when M1 is done | nothing |
| Q9 | **Which copy of Core's tests the wallet gates use.** The spec pins the wallet dialect and its tests at the v32.1 release. The 73 tests of G9 are counted in rbitcoin's tree, a later Core master commit, where 35 of the 75 wallet scripts differ from v32.1 (most by a few lines; `rpc_psbt`, `wallet_bumpfee`, `wallet_migration` and `wallet_sendall` by a lot) and one exists only there (counted from the two trees' blob ids by `conformance/tools/check_inventory.py`; an earlier count of 43 compared against the wrong Core commit). **Measured on 2026-11-30** by running Core 32.1's own binaries under our runner (`conformance/baseline/`): in the 32.1 tree Core passes every in-scope script the guest can run; in the node's tree **17 of G9's scripts fail on Core 32.1 itself**, because they were written for a newer Core (a new start option `-maxfeerate`, renamed named parameters, the new RPC `listrawtransactions`, reworded errors, escaped names in `debug.log`; the reason of each is in the inventory). A wallet that is exactly Core 32.1 therefore cannot pass more than 55 of the 73 where rbitcoin counts them (the 17, and `wallet_assumeutxo`, which nothing can pass on this node). | both: gates at v32.1, G9 counted at the node's pin, identical scripts run once, and the newer behaviour behind a dialect switch (`09` CF-026): this means building those 17 scripts' worth of post-32.1 behaviour on top of the 32.1 wallet. Alternative A: count G9 in the 32.1 tree, where 72 of the 73 exist (Core passed the 68 the guest could run; three more need old Core releases as extra nodes, and `wallet_assumeutxo` stays out), and treat the node-pin copies as a later, separate target. Alternative B: one tree, the node's, with the 32.1 release kept only as the differential and wallet-file oracle: fewer runs, but the gates then follow unreleased Core | M1's gate definition |
| Q11 | **The HTTP server in the edge.** The approved plan named `hyper`. Core 32.1 has its own server, and its transport test `interface_http.py` asserts that server's behaviour (log lines, 400 for an oversized header block, a 32 MiB send backlog, HTTP 1.0 to 1.9). | a port of Core's server with Core's own test cases (`docs/m0-plan.md` D2). With `hyper` that test leaves the gate | M0 step S3 |
| Q12 | **The node's reported version and `bitcoin-cli -netinfo`.** Stock `bitcoin-cli -netinfo` refuses a server below 209900; the node reports 190000 and the 2026-11-26 decision was not to change that. | unchanged in the product; raised to 320100 in the conformance build only (`docs/m0-plan.md` D7). To make `-netinfo` work for users, the launcher would set the node's `rpc_client_version` in managed mode | M0a's `interface_bitcoin_cli` profile |
| Q13 | **`-rest`.** The spec refuses it; `interface_http.py` uses it. | mapped to the node's REST and forwarded (D11) | M0 step S24 |
| Q14 | **`cargo vet`.** The spec asks for it; no other repository of ours uses it. | from the first public release, after M1 (D10) | nothing |
| Q15 | **`bitcoind -help` and `-version` touch the data directory.** Core 32.1 handles both only after it has read the configuration: it checks `-datadir`, creates the network directory and rewrites `settings.json` first (found while porting its argument handling; `07` LA-002, D10). The spec had said "before any datadir access". | follow Core's order, so the same errors and the same directories appear, but do not rewrite `settings.json` on that path, because the launcher holds no lock there | M0 step S9 |
| Q16 | **The switch of CM-022 is in the product's `rbw-walletd`.** Core's own `wallet_signer.py` needs a wallet that takes another transaction from the signer than it sent. The wallet process has no conformance build, so the switch is a field of its configuration, which the release launcher always sends as "no" (`06` SE-033, `07` §8). The other way is a conformance build of `rbw-walletd`. | as built: whoever can write that configuration is the launcher, which has the process anyway | nothing |
| Q17 | **A signer that still runs when the launcher stops** has 30 s, is then sent SIGTERM and not waited for; Core waits for ever (`07` LA-128). | as built | nothing |
| Q18 | **`restorewallet` reads its backup file, and `exportwatchonlywallet` and `backupwallet` write theirs, in the wallet process itself.** LA-205 and SE-053 want the launcher to copy them, while LA-203 says the launcher sees no parameters of a wallet's call. Before the wallet process is confined to its folder (M3) one of the three has to change. | the launcher gets a typed message with the two paths, and copies | the confinement of the wallet process |
| Q19 | **`walletdisplayaddress` puts the address's descriptor on the signer's command line** (`rbw-launcher-core` `signer.rs`), where `/proc/<pid>/cmdline` shows it to other local users. Core does the same (`core:src/external_signer.cpp:70-73`), and the external-signer protocol has no other way, but SE-001 forbids descriptors in process arguments and names no exception (security review of 2026-12-06). Options: state an exception in SE-001 for this one call; or refuse `walletdisplayaddress` on a host with other users; or pass it on standard input to signers that accept that (HWI `--stdin`) | as built: Core's command line | SE-001 and the canary scan of `/proc/*/cmdline` |
| Q20 | **The wallet's txids and the outpoints of its conflicts go to `debug.log` at info level** in the product build (`AddToWallet`, the conflict lines), as Core writes them. SE-001 does not list txids, but §1 counts the transaction graph as an asset and SE-015 forbids `rbw-chain` to log the same data (security review of 2026-12-06). Keep Core's lines, or move them to conformance mode | as built: Core's lines | SE-001 or SE-015, and the lines Core's tests read |
| Q10 | **`-reindex`.** Changed from refused to accepted-with-a-warning so that `wallet_basic` can pass whole (`07` option table). The node has nothing to reindex. | as changed | nothing |

## 2. Upstream asks (rbitcoin)

Each is something the design works without, at a stated cost. On 2026-11-26 the maintainer asked for all of them to be
prepared and filed: each after a duplicate check, with a reproduction on current master, posted from his GitHub
account. The status of each is kept in this table.

| # | Ask | What it would buy | Cost of not having it | Status |
|---|---|---|---|---|
| U1 | `mempool_sequence` on `getmempoolinfo`, or a long-poll that returns when the mempool changes | a cheap "has anything changed" test at the barrier | third parties' unconfirmed payments are bounded-stale on large pools (`04` §6.3) | already asked upstream: rbitcoin-org/rbitcoin#1635 (open, 2026-11-14) proposes an ordered mempool event stream with a client-held cursor, which covers this. Nothing filed |
| U2 | An "added" feed beside `/mempool/removed`, or a delta-since-sequence call | mempool tracking by delta | the wallet diffs whole txid lists | same issue, #1635. Nothing filed |
| U3 | A current-tip argument on `waitfornewblock` (Core has one) | one long-poll that cannot miss a block | we use `waitforblockheight` plus a timer (`04` §4.1) | **filed 2026-11-30: rbitcoin-org/rbitcoin#2232.** Measured on `3ad81411a`: named `current_tip` answers `-8 Unknown named parameter current_tip`; the positional value is never read (`rbitcoin:crates/rbitcoin-rpc/src/methods/chain.rs:1533-1538`); a block that arrived before the call is returned only after the full timeout |
| U4 | `setban`, `listbanned`, `clearbanned` | Bitcoin-Qt's peer ban actions | shown disabled in the GUI | already asked upstream: rbitcoin-org/rbitcoin#1707 (open, 2026-11-19). Nothing filed |
| U5 | `setnetworkactive` | Bitcoin-Qt's network on/off toggle | shown disabled | already asked upstream: rbitcoin-org/rbitcoin#1710 (open, 2026-11-19), which also lists `getmemoryinfo`, `getaddednodeinfo` and merkle-proof RPCs. Nothing filed |
| U6 | The scripthash index in `getindexinfo` | capability detection without probing Electrum or Esplora | a probe query at attach | **filed 2026-11-30: rbitcoin-org/rbitcoin#2233.** Measured on `3ad81411a` with `--sh-index --block-filter-index`: the answer lists `txindex` and `basic block filter index` only |
| U7 | A machine-readable description of the node's flags and conf keys (name, type, default) | the GUI's settings table generated instead of hand-kept per release | a hand-kept, versioned table (`07`, `08`) | **filed 2026-11-30: rbitcoin-org/rbitcoin#2234** (feature request). Measured on `3ad81411a`: `--help` prints usage text only |
| U8 | `getnetworkinfo.relayfee` giving the rate set with `--min-relay-tx-fee` (conf `min_relay_tx_fee`), as `getmempoolinfo.minrelaytxfee` already does | clients that read `relayfee` see the rate the node enforces | Core's `wallet_fundrawtransaction.py` starts its nodes with `-minrelaytxfee=0.00001000`, takes `relayfee` as its fee rate, and fails at 0.1 sat/vB (lab of 2026-12-06). The wallet itself reads `getmempoolinfo`, which is right | **not filed: a parity gap, filed only on the maintainer's go.** At `0e2d21f19` the node applies the setting to its mempool (`rbitcoin:crates/rbitcoin-node/src/run.rs:713`, `:744`) and `getmempoolinfo` reports it (`rbitcoin:crates/rbitcoin-rpc/src/methods/mempool.rs:62`), while `getnetworkinfo` prints the built-in rate (`rbitcoin:crates/rbitcoin-rpc/src/methods/net.rs:460`, `rbitcoin:crates/rbitcoin-rpc/src/methods/mempool.rs:23-25`). Needs a reproduction on current master and a duplicate check first |
| U9 | `sendrawtransaction` of a transaction already in the mempool announcing it again to the peers that do not know it, as Core does (`core:src/node/transaction.cpp:62-70`, `:132-136`) | the wallet's resend reaches a peer that missed the first announcement | Core's wallet resends its unconfirmed transactions every 12 to 36 hours to get them to peers that missed them; on this node the resend is a no-op, so `wallet_resendwallettransactions.py` waits for an announcement that never comes (lab of 2026-12-06) | **not filed: a parity gap, filed only on the maintainer's go.** At `0e2d21f19` a transaction in the pool with the same witness returns its txid and announces nothing (`rbitcoin:crates/rbitcoin-rpc/src/methods/mempool.rs:1127-1131`); only one with another witness is announced again (`:1132-1140`). Needs a reproduction on current master and a duplicate check first |
| U10 | A mempool reloaded at start re-admitted under the rules of this start, as Core re-admits each saved transaction (`core:src/node/mempool_persist.cpp:105`) | a restart with a higher `--min-relay-tx-fee` drops what no longer pays it | the saved mempool comes back whole: Core's `wallet_abandonconflict.py` restarts its node with `-minrelaytxfee=0.0001` to empty the mempool and finds three transactions still there (lab of 2026-12-06) | **not filed: a parity gap, filed only on the maintainer's go.** At `0e2d21f19` the saved transactions are taken in without a check (`rbitcoin:crates/rbitcoin-mempool/src/accept.rs:984-1000`), and the configured rate is set on the mempool after that (`rbitcoin:crates/rbitcoin-node/src/run.rs:728-745`). Needs a reproduction on current master and a duplicate check first |
| U11 | A transaction of a disconnected block re-admitted without the TRUC rules, as Core re-admits one with `bypass_limits`, which skips `SingleTRUCChecks` (`core:src/validation.cpp:951-953`) | a TRUC child of a non-TRUC parent comes back to the mempool beside its parent | the child is dropped: Core's `wallet_v3_txs.py` (`test_coins_availability_reorg`) reorganizes out a v2 parent and its v3 child and asks `getmempoolcluster` for the child, which is not in the mempool (lab of 2026-12-06) | **not filed: a parity gap, filed only on the maintainer's go.** At `0e2d21f19` the reorg re-admit (`rbitcoin:crates/rbitcoin-net/src/tx_relay.rs:6262-6298`) runs the same TRUC check as any admit (`rbitcoin:crates/rbitcoin-mempool/src/accept.rs:2126`). Needs a reproduction on current master and a duplicate check first |
| U12 | A block of `generate*` whose coinbase pays the subsidy and the fees of the transactions in it, as Core's does (`core:src/node/miner.cpp:189`) | a wallet that mines its own sends gets their fees back with the coinbase | the coinbase pays the subsidy only, and the fees are lost: Core's `wallet_basic.py` mines node0's two sends with node0 and finds its balance 0.000072 short of `100 - 21` (lab of 2026-12-06) | **not filed: a parity gap, filed only on the maintainer's go.** At `0e2d21f19` the regtest block puts in a coinbase of `block_subsidy` (`rbitcoin:crates/rbitcoin-consensus/src/regtest_pad.rs:269`, `:338-354`). Needs a reproduction on current master and a duplicate check first |
| U13 | `invalidateblock` puts back in the mempool the transactions of at most the ten blocks it disconnects first, as Core does (`core:src/validation.cpp:3597`): a deeper invalidation leaves the rest out | a transaction mined more than ten blocks below the tip stays out of the mempool after `invalidateblock` | every disconnected block's transactions come back: Core's `wallet_conflicts.py` mines `tx2_conflict` eleven blocks deep, invalidates them on another node and finds two transactions in its mempool where Core has one (lab of 2026-12-06) | **not filed: a parity gap, filed only on the maintainer's go.** At `0e2d21f19` the disconnect gathers the transactions of every block above the kept height (`rbitcoin:crates/rbitcoin-net/src/chain.rs:5022-5037`) and re-admits all of them (`rbitcoin:crates/rbitcoin-net/src/chain.rs:5012`). Needs a reproduction on current master and a duplicate check first |
| U14 | `reconsiderblock` clears the mark of the block, its descendants and its ancestors only, as Core does (`core:src/validation.cpp:3724-3726`) | a fork invalidated on its own stays invalid when a sibling fork is reconsidered | the sibling fork is cleared too: Core's `wallet_orphanedreward.py` invalidates `conflict_block`, reconsiders `blk`, whose parent is the same block, and finds the node back on the heavier conflict chain instead of the original tip (lab of 2026-12-06) | **not filed: a parity gap, filed only on the maintainer's go.** At `0e2d21f19` the reconsider seeds its search with the block's connected parent (`rbitcoin:crates/rbitcoin-net/src/chain.rs:3266-3276`) and takes every invalidated path whose first block has a seed for its parent (`rbitcoin:crates/rbitcoin-net/src/chain.rs:3466-3490`). Needs a reproduction on current master and a duplicate check first |

| U15 | The peer's address in the node's P2P log lines under `-logips`, as Core logs it (`core:src/init/common.cpp:59`, `core:src/net.cpp:712-720`, `core:src/net_processing.cpp:3952-3954`) | Core's `feature_logging.py` sees `peer=0, peeraddr=` in `debug.log` when it starts a node with `-debug=net -logips=1` and connects a test peer | the last check fails: the node's P2P log has no peer address, so the launcher's conformance log map can translate only what the node wrote (lab of 2026-12-18) | **not filed: a parity gap, filed only on the maintainer's go.** At `0e2d21f19` the node's configuration has no `-logips` option, its connection line names no address (`rbitcoin:crates/rbitcoin-net/src/peers.rs:3888`), and rbitcoin's own log map copies that line as it is (`rbitcoin:scripts/core-functional/debuglog_map.toml:189-191`). Needs a reproduction on current master and a duplicate check first |

Not asked for, by decision: a wallet, ZMQ, or anything the maintainers have called out of scope.

### 2.1 A report to Bitcoin Core

| # | Observation | Evidence | Status |
|---|---|---|---|
| C1 | Bitcoin Core 32.1 drops its own lock on every loaded SQLite wallet when `listwalletdir` runs: it checks wallet files by opening and closing a second descriptor on them (`core:src/wallet/db.cpp:23-73`, `:126-142`), and POSIX releases the process's locks on a file when any descriptor on it is closed. Afterwards a second process, a second Bitcoin Core included, can open the same wallet for writing. | `probe:lock-drop` in `conformance/probes/core-32.1/results/results.json`: `database is locked` before, an exclusive lock obtained by a second process after | The maintainer, 2026-11-26: report it publicly and submit a fix together. **Bitcoin Core's AI policy (`core:doc/AI_POLICY.md` on master) forbids an agent opening or driving a pull request and requires issue and PR text in the human author's own words**, so the report and the pull request are the maintainer's to write and open. Prepared for him (2026-11-30): no duplicate found on bitcoin/bitcoin; the bug reproduced on Core master `dd96035` by two added lines in `wallet_multiwallet.py` (a second node starts on a wallet directory the first still has loaded); a candidate fix (a registry of open database files that `IsSQLiteFile` and `IsBDBFile` consult instead of opening the file) with which that test and 14 related wallet tests pass; notes with the facts, the limits and a manual reproduction in `~/Documents/notes/bitcoin-core-wallet-lock-drop-20261126.md`; the patch uncommitted in `~/Projects/bitcoin`. Nothing filed |

## 3. To settle by measurement (before M1 closes)

From `04-chain-sync.md` §11: the cost of `getrawmempool false true` at 10k, 50k and 150k transactions;
`getblockfilter` batch throughput; `gettxspendingprevout` with 10,000 outpoints; `waitforblockheight` across a
same-height reorg; the delay between `generatetoaddress` returning and `getbestblockhash` showing the new tip, with
and without the test knob. These set `MEMPOOL_EXACT_MAX`, `MEMPOOL_POLL`, `NODE_INFLIGHT` and batch sizes.

## 4. To settle by spike (G0)

The toolkit questions of `08-gui.md`: very long tables, tray on Linux, input methods and right-to-left text, font
fallback, screen readers, single-instance and URI hand-off. Any "no" that would block Bitcoin-Qt parity comes
back here as a question for the maintainer.

## 5. Raised while writing the specification

Items the individual documents could not confirm in source are in each document's "Unverified" list. The ones
that need a decision rather than a lookup are collected here.

### 5.1 Decisions the drafts made

Put to the maintainer on 2026-11-26. D-a, D-b, D-f and D-m were answered (§1) and the rows below show the outcome; the
others stand as drafted and were not objected to.

| # | Decision | Where | Alternative | Leaning |
|---|---|---|---|---|
| D-a | Drafted: the wallet listener presents Core's identity numbers. **Overturned:** our own name everywhere and no rewriting of `getnetworkinfo`; clients see the node's number and `subversion`. | `01` TR-090; `07` D1, D2 | | decided |
| D-b | A Core `-prune` of 550 or more is mapped to the node's witness pruning (`prune_seqsigwit`), with a warning that the size target has no effect. Witness pruning is one-way. | `07` D11 | refuse `-prune` and require the explicit option | **decided: map it, with the warning** (the editor had leaned toward refusing) |
| D-c | Default datadir `${XDG_DATA_HOME:-~/.local/share}/<product>`, never `~/.bitcoin`. | `07` D15 | a dot-directory in `$HOME`, as Core | keep |
| D-d | `-connect=0` and `-addnode` are refused in the product: the node has no "dial nobody" switch and its `connect` is exclusive. | `07` D21 | approximate them | keep (and it is upstream ask material) |
| D-e | Conformance mode is a separate binary, so "never in the product" can be checked on the release artefact. | `07` D13 | a hidden flag | keep |
| D-f | The Node tab offers "Restart node now" behind a confirmation. Bitcoin-Qt has no such button: it only shows "Client restart required to activate changes". | `08` D9 | Qt's flow only: label, and the user restarts the application | **decided: no button**, Qt's flow only |
| D-g | The GUI has an "attached" mode: it connects to an already-running local `bitcoind` (ours or Bitcoin Core's), loopback or unix socket only, and starts nothing. It exists so the same build is tested against real Core. No settings pages in that mode. | `08` D2, GU-104 | none: without it the GUI cannot be tested against Core | keep |
| D-h | The GUI unlocks a wallet for at most 300 s and relocks when the operation ends. | `08` D10 | unlock per operation only | keep |
| D-i | Where a screen exists in Bitcoin-Qt, the GUI's English strings are Qt's verbatim, so Core's translation catalogues can be imported. | `08` D17 | our own strings | keep |
| D-j | Outside regtest the wallet does not resubmit its unconfirmed transactions to the node at load: Core adds them to its own mempool without relaying, and rbitcoin cannot accept without relaying. Mempool state is read from the node instead. | `03b` WT-706; `04a` CC-404 | resubmit (and thereby rebroadcast at every start, a privacy cost) | keep |
| D-k | Our reader refuses some wallets Core would load: a private key that does not match its public key, inconsistent encryption records, a WAL-mode file, a hot journal. | `05` §10, decisions | load whatever Core loads | keep while the software is young; revisit at M3 |
| D-l | The edge speaks Core's JSON-RPC envelope itself and returns the node's `result` and `error` values byte for byte inside it, instead of passing whole HTTP bodies through. | `01` TR-082 to TR-084 | whole-body pass-through, which would expose the node's envelope differences | keep |
| D-m | Drafted: a wallet by absolute path loads only under a directory named at start. **Replaced:** one wallet process per loaded wallet, each confined to its own folder, so any path works as in Core and confinement is tighter than before. | `06` SE-014, SE-053; `07` §10a | | decided |
| D-n | Two places where we are stricter than Core on purpose: the best-block record is lowered for the duration of an import rescan, so a crash cannot hide the import's history from a later opener (Core has that gap); and a filter-driven rescan also matches the scripts spent by unconfirmed wallet transactions, so it finds the conflicts a full scan finds (Core's fast rescan does not). | `04` CS-012, CS-042 | Core's exact behaviour, gaps included | keep |

### 5.2 Statements in the approved plan that the source contradicts

Corrected in the documents named. Listed so the plan is not read as still asserting them.

| Plan said | Source says | Corrected in |
|---|---|---|
| Five wallet tests (`wallet_musig`, `wallet_derivehdkey`, `wallet_exported_watchonly`, `wallet_v3_txs`, `wallet_anchor`) exist only at Core master | All five are at the v32.1 tag (67 `wallet_*.py` files) | `00` §6, `09` §4 |
| The node binds RPC only after catch-up | It binds before a catch-up that waits for peers; unix socket and TCP bind together (`rbitcoin:crates/rbitcoin-node/src/run.rs:1096-1100`) | `04` CS-071, `04a` CC-402, `01` §9 |
| A kill during catch-up can corrupt the node's store | That is the fleet's own unit-file note. Upstream's documents say a hard kill is survivable and can lose the last unflushed pages. The launcher never sends SIGKILL either way | `07` LA-069, `08` §9 |
| Core recomputes a descriptor's id on load and refuses a mismatch | It trusts the stored id; no such check exists at the tag | `05` §4.2, §11 |
| "Core opens and closes our wallet with zero writes" can be a test | Core rewrites every active descriptor record on load and the best-block record on unload; the test compares record sets against that known list | `05` §7.3, WF-130; `09` CF-043 |
| joinmarket-ng matches the text "already being loaded" | Core's text is `Wallet already loading.`; joinmarket-ng matches both forms | `01` §9 |
| The cookie is at `<datadir>/<chain>/.cookie` | On mainnet the chain directory is empty: `<datadir>/.cookie` | `01` §2, `07` |
| Changing an option in Bitcoin-Qt asks for confirmation and shuts the client down | Only Reset Options does; a changed option shows a restart-required label | `08` §3.2 |
| Bitcoin-Qt shows process memory, so `getmemoryinfo` is needed | The figure is the mempool's | `08` §5 |
| Bitcoin-Qt's PSBT dialog can combine | Sign, broadcast, copy and save only | `08-gui-parity.toml` |
| A file lock keeps Core and us off one wallet | Core itself opens a second descriptor on wallet files, which can drop a POSIX lock; a datadir lock and a lock self-test are added | `05` WF-174, `06` SE-083 |

### 5.3 What the independent review changed

One reviewer who had not written the documents checked `04`, `05` and `06` against the sources and the probe
results and reported 25 findings. All were applied or answered. The ones that changed a rule:

- A file lock cannot prove Core does not have a wallet open: Core can drop its own lock. The wallet's journal
  file is now a second signal, with an open marker to tell our own crash from someone else's (`05` WF-171,
  WF-172; `06` SE-083).
- Wallets on network and FUSE filesystems are refused unless the operator opts in (`05` WF-174).
- The order of the first steps on a wallet file is fixed: raw header, journal rule, copy and audit, and only then
  SQLite (`05` §2.1).
- The pre-write copy has a place, a mode and a lifetime, and does not outlive encryption (`05` WF-170; `06` SE-084).
- A disconnected block's coinbase becomes abandoned, not merely inactive (`04` CS-023).
- The barrier re-reads the tip after the mempool step, so a transaction mined a moment ago is not shown as
  dropped (`04` CS-060).
- The mempool sequence number is only comparable within one node run (`04` CS-052).
- The wallet's outpoints are named as something the node learns (`04` CS-083; `06` SE-001).
