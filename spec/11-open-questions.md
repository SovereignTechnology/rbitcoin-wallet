# 11 Open questions

What is not decided, who decides it, and what waits on it. Settled decisions are in `00-overview.md` §7.

## 1. For the maintainer

| # | Question | Default if no answer | Blocks |
|---|---|---|---|
| Q1 | **Name.** `rbitcoin-wallet` is a working name. rbitcoin's maintainers state a wallet and a GUI are not part of their project, so a public name built on theirs may read as an official component. | keep the working name while private | going public |
| Q2 | **License.** Proposal: `MIT OR Apache-2.0`, as rbitcoin. Ported algorithms come from Bitcoin Core (MIT) and keep its notice. iced is MIT. | the proposal | first public push |
| Q3 | **When it goes public,** and whether to offer rbitcoin a row for this project in its `docs/wallets.md`. | private until asked | nothing |
| Q4 | **`rbw-signer`:** build the software signer behind Core's external-signer protocol in M3 (`06` §4)? It is the only arrangement that keeps keys out of the wallet process on a server. | spec it, decide at M2's end | M3 scope |
| Q5 | **First supported rbitcoin release.** The spec cites master at `0e2d21f19`; the last published release is 0.9.2 and lacks facts the design uses (`mempool_sequence`, `logging`, the fatal unknown-conf-key rule). Target 0.10.0 when it ships? | 0.10.0 | M0 |
| Q6 | **Compat profile as the default.** The default response profile adds deprecated fields Core 32.1 no longer sends unless asked (`01`). Agreed as default, with strict for Core's own tests? | yes | M0 |
| Q7 | **Outside review** for M3: who, and with what budget. | decide at M2's end | lifting the mainnet-keys gate |

## 2. Upstream asks (rbitcoin)

Each is something the design works without, at a stated cost. Each is filed only on the maintainer's go, one at a time,
after a duplicate check, with a reproduction on current master.

| # | Ask | What it would buy | Cost of not having it |
|---|---|---|---|
| U1 | `mempool_sequence` on `getmempoolinfo`, or a long-poll that returns when the mempool changes | a cheap "has anything changed" test at the barrier | third parties' unconfirmed payments are bounded-stale on large pools (`04` §6.3) |
| U2 | An "added" feed beside `/mempool/removed`, or a delta-since-sequence call | mempool tracking by delta | the wallet diffs whole txid lists |
| U3 | A current-tip argument on `waitfornewblock` (Core has one) | one long-poll that cannot miss a block | we use `waitforblockheight` plus a timer (`04` §4.1) |
| U4 | `setban`, `listbanned`, `clearbanned` | Bitcoin-Qt's peer ban actions | shown disabled in the GUI |
| U5 | `setnetworkactive` | Bitcoin-Qt's network on/off toggle | shown disabled |
| U6 | The scripthash index in `getindexinfo` | capability detection without probing Electrum or Esplora | a probe query at attach |
| U7 | A machine-readable description of the node's flags and conf keys (name, type, default) | the GUI's settings table generated instead of hand-kept per release | a hand-kept, versioned table (`07`, `08`) |

Not asked for, by decision: a wallet, ZMQ, or anything the maintainers have called out of scope.

### 2.1 A possible report to Bitcoin Core

| # | Observation | Evidence | Status |
|---|---|---|---|
| C1 | Bitcoin Core 32.1 drops its own lock on every loaded SQLite wallet when `listwalletdir` runs: it checks wallet files by opening and closing a second descriptor on them (`core:src/wallet/db.cpp:23-73`, `:126-142`), and POSIX releases the process's locks on a file when any descriptor on it is closed. Afterwards a second process, a second Bitcoin Core included, can open the same wallet for writing. | `probe:lock-drop` in `conformance/probes/core-32.1/results/results.json`: `database is locked` before, an exclusive lock obtained by a second process after | Not searched for an existing report and not filed. Whether to report it, and through which channel, is the maintainer's call. Our own design no longer relies on that lock (`06` SE-083) |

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

### 5.1 Decisions the drafts made, for the maintainer to confirm or overturn

Each is in force in the documents as written. "Leaning" is the editor's view, not a decision.

| # | Decision | Where | Alternative | Leaning |
|---|---|---|---|---|
| D-a | The wallet listener presents Core's identity numbers: `getnetworkinfo.version` 320100 and `subversion` `/Satoshi:32.1.0/`, and `-version` prints Core's first-line shape with `v32.1.0` under our product name. Clients parse both. The node's own port keeps the node's identity. | `01` TR-090; `07` D1, D2 | present our own version and let clients that gate on Core's fall back | keep |
| D-b | A Core `-prune` of 550 or more is mapped to the node's witness pruning (`prune_seqsigwit`), with a warning that the size target has no effect. Witness pruning is one-way. | `07` D11 | refuse `-prune` in the product and require the explicit `-rbwnode-prune_seqsigwit=1`; map it only in conformance mode and behind the GUI's own warning | **refuse**: a flag that means something else should not trigger an irreversible change |
| D-c | Default datadir `${XDG_DATA_HOME:-~/.local/share}/<product>`, never `~/.bitcoin`. | `07` D15 | a dot-directory in `$HOME`, as Core | keep |
| D-d | `-connect=0` and `-addnode` are refused in the product: the node has no "dial nobody" switch and its `connect` is exclusive. | `07` D21 | approximate them | keep (and it is upstream ask material) |
| D-e | Conformance mode is a separate binary, so "never in the product" can be checked on the release artefact. | `07` D13 | a hidden flag | keep |
| D-f | The Node tab offers "Restart node now" behind a confirmation. Bitcoin-Qt has no such button: it only shows "Client restart required to activate changes". | `08` D9 | Qt's flow only: label, and the user restarts the application | Qt's flow only, to honour "match how core gui works on linux"; the button can be added later |
| D-g | The GUI has an "attached" mode: it connects to an already-running local `bitcoind` (ours or Bitcoin Core's), loopback or unix socket only, and starts nothing. It exists so the same build is tested against real Core. No settings pages in that mode. | `08` D2, GU-104 | none: without it the GUI cannot be tested against Core | keep |
| D-h | The GUI unlocks a wallet for at most 300 s and relocks when the operation ends. | `08` D10 | unlock per operation only | keep |
| D-i | Where a screen exists in Bitcoin-Qt, the GUI's English strings are Qt's verbatim, so Core's translation catalogues can be imported. | `08` D17 | our own strings | keep |
| D-j | Outside regtest the wallet does not resubmit its unconfirmed transactions to the node at load: Core adds them to its own mempool without relaying, and rbitcoin cannot accept without relaying. Mempool state is read from the node instead. | `03b` WT-706; `04a` CC-404 | resubmit (and thereby rebroadcast at every start, a privacy cost) | keep |
| D-k | Our reader refuses some wallets Core would load: a private key that does not match its public key, inconsistent encryption records, a WAL-mode file, a hot journal. | `05` §10, decisions | load whatever Core loads | keep while the software is young; revisit at M3 |
| D-l | The edge speaks Core's JSON-RPC envelope itself and returns the node's `result` and `error` values byte for byte inside it, instead of passing whole HTTP bodies through. | `01` TR-082 to TR-084 | whole-body pass-through, which would expose the node's envelope differences | keep |
| D-m | A wallet named by an absolute path outside the walletdir loads only under a directory the operator named at start; backup destinations and restore sources are moved by the launcher. Core accepts any path. Reason: the wallet process is confined to the walletdir. | `06` SE-053 | give the wallet process the whole filesystem, as Core has | keep |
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
