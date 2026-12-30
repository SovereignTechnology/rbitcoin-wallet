# 09 Conformance: how "compatible" is tested

"Just works with everything that uses bitcoind's wallet" is a claim about behaviour we do not define. It is only
worth making if it is tested against the thing that does define it. This document lists the oracles, what each
can and cannot catch, and the rules that stop the tests from being bent to fit the implementation.

All of it runs in Kata VMs, on home runners only while the repository is private. Nothing runs on a workstation.

## 1. Oracles at a glance

| # | Oracle | Catches | Blind to |
|---|---|---|---|
| 1 | Transparency gate: the node's own Core-functional run, through our front | the front changing node behaviour | wallet behaviour |
| 2 | Core's functional tests, with our launcher as `bitcoind` | RPC behaviour Core's authors thought worth asserting | file compatibility; anything the tests do not assert; scale |
| 3 | Deterministic differential runs against real Core | field-level and byte-level divergence in responses and transactions | behaviour needing randomness |
| 4 | Wallet-file oracles with real Core | T4: files Core cannot read, or reads differently | RPC behaviour |
| 5 | Response-schema check | missing or mistyped result fields on any path exercised | values |
| 6 | Fault injection between front and node | barrier races, hangs, stale answers | logic errors unrelated to timing |
| 7 | Scale lab | cost and lag at mainnet size | correctness on small chains |
| 8 | Consumer labs | real clients' habits no test suite encodes | clients not in a lab |
| 9 | Fuzzing | parser crashes and differential parse disagreements | semantics |
| 10 | Secret canaries | key material leaking into logs, argv, the node | everything else |
| 11 | GUI checks | view logic; RPC use against real Core | rendering, accessibility (manual) |

## 2. Probes (verifying the specification itself)

`conformance/probes/core-32.1/probe.py` runs the pinned Core binary on regtest in a throwaway VM and records
structure only: method lists and help text, result field names, HTTP statuses and error texts for a fixed set of
requests, the SQLite container facts and record-type inventory of wallets it creates, the PSBT version each
creating RPC emits, the notify-hook argument patterns, the datadir layout.

The questions about wallet files, keys and coins are asked by `conformance/oracles/probes.py`, one function for
each: on Core first, and then on our side, whose answer must be Core's or, where a rail of ours is meant to refuse
more, the refusal the specification names. `conformance/tools/store_probes.py` keeps Core's answers in
`results/wallet.json`.

The questions about HTTP and JSON-RPC are asked the same way by `conformance/oracles/transport.py`, in requests written
and replies read as bytes: the first line, every header in its order, the body, and whether the connection is served
on. Core's answers are kept in `results/http.json`. Those about how the program is started, locked, signalled and
stopped, and how it runs other programs, are asked by `conformance/oracles/launcher.py` (`results/launcher.json`). The
questions about the node alone have no Core side: `conformance/oracles/node.py` starts the real `rbitcoin-node` by
itself and holds each answer against the one this specification is written for, so a new pin that answers otherwise
fails there. The five methods that Core does not have (`08` §7) are held beside it all the same, by
`conformance/oracles/own_methods.py`: the records they write are ones that Core reads and writes, and what they say of a
transaction is what Core's own calls say of it on a copy of the wallet.

What an option does on the network and over time is asked by `conformance/oracles/effects.py` (`results/effects.json`):
whom the program calls and through what, whom it takes in and with which rights, where a payment goes, and what is left
after a restart. The tests of the mapping say which line the node gets for an option, and cannot say whether that line
does at the node what the option does in Core. The proxy, the I2P router and Tor's control port are stand-ins of the
script, so nothing leaves the machine. Where ours does something else and this specification says so, a table in the
script has what it does, beside the requirement, the row or the gap that says it. Any other difference fails.

- **CF-001** Every `probe:<name>` cited in the specification appears in `conformance/probes/STATUS.md`, generated
  by `conformance/tools/check_probes.py` from the citations, the probe map
  (`conformance/probes/core-32.1/probe-map.toml`) and the stored results
  (`conformance/probes/core-32.1/results/`). A question about our own programs is answered by tests, which the map
  names. Its status is *answered*, *partly* (with what is still open) or
  *not run*. A requirement whose only verification is a probe that is not *answered* is unverified, and the
  documents are written so that such a requirement rests on a source citation in the meantime.
- **CF-005** A milestone cannot close while a probe cited by the requirements it implements is *not run*: the
  transport and launcher probes by M0, the file-format, key and coin probes by M1. Probes that need the front
  itself (marked *(edge)* in `01-transport.md`) are tests of the front and run in its CI.
- **CF-002** `spec/02-rpc-matrix.toml` is generated from the probe's help dump plus the hand-kept overlay
  (`02-rpc-overlay.toml`) by `conformance/tools/gen_rpc_matrix.py`. Regenerating it from the same inputs MUST be
  byte-identical, and a method present in the dump but absent from the overlay fails the generator.
- **CF-003** `conformance/tools/check_citations.py` checks that every `core:` and `rbitcoin:` citation in `spec/`
  names a file that exists at the pinned commit and a line inside it. It proves a citation points somewhere, not
  that the sentence is right; reviewers check that.
- **CF-004** When a pin moves, the probe is re-run and the diff of `results.json` is reviewed before any spec text
  changes.

## 3. Oracle 1: the transparency gate

rbitcoin runs an inventory of Bitcoin Core's functional tests against itself, through a test-only `bitcoind`
adapter and RPC proxy (`rbitcoin:docs/core-functional.md`; `rbitcoin:scripts/core-functional/inventory.toml`: 73
tests with `status = "run"`).

- **CF-010** With our launcher and edge in place of that adapter, every one of the node's `run` tests MUST be
  green at the node's own test pin, or be skipped in our inventory with a closed reason. The adapter does more
  than pass calls through (`docs/m0-plan.md` section 1): it answers `scantxoutset` and
  `syncwithvalidationinterfacequeue` itself, holds calls until the node relays, rewrites some replies, and
  creates files that tests then find. We answer the first two in M0, keep the hold as a listed conformance-mode
  difference, and copy neither the rewrites nor the files; a test that passes upstream only on those is skipped
  as `node-dialect` or `node-gap` by name. About 65 of the 73 are expected green. This is M0b's gate and it stays
  in every later gate: the front must never be the reason a node-only client breaks.

## 4. Oracle 2: Core's functional tests

Core's test framework starts `bitcoind` processes with Core flags and a `bitcoin.conf`, talks to them over RPC with
cookie authentication, and connects test peers over P2P. Our launcher is that `bitcoind`.

- **CF-020** The tests are Core's files at the pinned tag, unmodified, fetched by commit. We do not copy or edit
  them.
- **CF-021** `conformance/inventory.toml` lists every test file of both test trees (CF-026) with `status` (`run` or
  `skip`) and, for a skip, a `reason` from the closed list of CF-024. `name`, `status` and `reason` are rbitcoin's own
  fields (`rbitcoin:docs/core-functional.md`, "Inventory schema"), and each row carries rbitcoin's classification of
  the same script in `upstream`, so the two inventories compare mechanically. Our own fields: `trees` and `same`
  (which tree has the script, and whether the two copies are identical), `gate` (the first gate that requires a pass:
  `G-a`, `G-b`, `G-c` inside M0, then `M1` to `M4`; a gate runs its own rows and those of every earlier gate),
  `milestone` where the whole script is green later than its gate, `profile` (extra test configuration,
  `conformance/harness/profiles.toml`), `variants`, `tree_skip`, `by_chance` (CF-022), `needs` and `note`. `reason =
  "unknown"` is not allowed. `conformance/tools/check_inventory.py` checks the schema offline, and against rbitcoin's
  inventory and the two Core trees when given them.
- **CF-027** **A skip is not a pass.** Core's framework lets a script skip itself when the test configuration
  says a component is missing (exit status 77), and Core's runner then reports success. Our runner
  (`conformance/harness/run_functional.py`) counts a row green only if every runner entry of the script
  passed; `Skipped` is recorded as such and is never green. M0's gates run with no wallet in the test
  configuration (`ENABLE_WALLET=false`), M1 and later gates with one, so a wallet test cannot turn green by
  skipping.
- **CF-028** **Expected-fail mode.** The runner runs any row on demand, whatever its status. For a `skip` row it
  records `xpass` or `xfail` and never fails the run; for a `run` row anything but a pass is a regression and
  fails it. Every test of goal G9 can therefore be tried from the day its RPCs exist; three `xpass` in a row is
  the ratchet signal of CF-022.
- **CF-029** **The oracle run.** The same runner, with Bitcoin Core's own release binaries in place of ours
  (`conformance/harness/baseline.sh`), is recorded in `conformance/baseline/` for both trees. A test that fails
  there fails because of the guest or the harness, or, in the node-pin tree, because the script asserts
  behaviour the 32.1 release does not have (CF-026); a later failure of ours on a test that passes there is
  ours. The run is repeated when a pin moves. Recorded on 2026-11-30: in the v32.1 tree Core 32.1 passes all
  157 in-scope scripts that the guest can run (four skip themselves: three need old Core releases, one the
  Python ZMQ module); in the node-pin tree it passes 38 of the 66 that differ and fails 26.
  `conformance/tools/check_inventory.py` fails when a row and the recorded run disagree.
- **CF-022** **Ratchet.** A test moves from `skip` to `run` only when the unmodified script is green three times in a
  row. A test never moves from `run` to `skip` without a recorded reason reviewed by the owner. CI fails if a `run`
  test fails. A gap of the node can fail a script in some runs and not in others. Such a `run` row names the gap
  (`by_chance`, a number of `11` §2), and `BY_CHANCE` in `conformance/tools/inventory.py` has the words that the node
  writes to its log when it was the gap. After a failed run whose node logs have those words the runner runs the
  script again, up to ten times in all, and the summary says how many runs it took. A failure without them is a
  regression at once.
- **CF-023** **Conformance mode is enumerated.** Everything the launcher and front do differently for tests
  (`07-launcher.md`, conformance mode) is listed in one table in this repository, each row with the test that
  needs it and why the product behaviour differs. A difference not in the table is a bug. The table is expected
  to shrink.
- **CF-024** Skip reasons, closed list: `node-gap` (needs a node feature rbitcoin lacks, with the feature named:
  `-prune`, assumeutxo, `getblockfrompeer`, BIP37, ZMQ, ...), `legacy-wallet` (BDB or legacy RPC, N2),
  `previous-releases` (needs old Core binaries; replaced by oracle 4), `not-yet` (in scope, milestone named),
  `node-dialect` (asserts node behaviour the node deliberately differs in, with rbitcoin's citation), `pin-skew`
  (the script at one test tree asserts what only that Core version does; the other tree's copy runs, CF-026),
  `core-tool` (tests one of Core's own tools that this project does not replace: `bitcoin-tx`, `bitcoin-util`,
  `bitcoin-chainstate`, the signet miner and the like),
  `harness` (framework self-tests, and a script that runs on mainnet, which the conformance build refuses: `07`
  LA-143), `gui`.

- **CF-025** **The node's `no-wallet` list (goal G9).** rbitcoin's inventory skips 73 of Core's tests with the
  one reason `no-wallet` (`rbitcoin:scripts/core-functional/inventory.toml`, read at v0.10.5, `05e86055e`).
  Every one of them, plus the two wallet tests the node runs on its test-only wallet stand-in, has a row in
  `conformance/inventory.toml` naming the gate and milestone that turn the whole unmodified script green, or a
  closed skip reason with what is missing. `conformance/tools/check_inventory.py` reads rbitcoin's inventory
  and fails when a `no-wallet` test has no such row; it prints the count that is green. Of the 73 today: 5 at
  M0, 30 at M1, 13 at M2, 19 at M3, 2 at M4, and four that cannot pass on this node. `node-gap`: `wallet_assumeutxo`
  needs `dumptxoutset` and `loadtxoutset`, and the node keeps no UTXO set; `wallet_backup` and `wallet_migration` prune
  a node by hand with `pruneblockchain`, which the node lacks. `node-dialect`: `wallet_send` asserts that `-datacarriersize=16` keeps a
  43-byte OP_RETURN out of the mempool, and the node enforces no such cap on purpose (found 2026-12-02 by reading the
  scripts' options against `07` §3). (The two stand-in tests are M1 as well.)
- **CF-026** **Two test trees.** The milestone gates are Core's files at the dialect tag (v32.1). G9 is counted
  at the node's own test pin, a later Core master commit (`e211dd01` today), because that is the tree the 73 are
  counted in. A script that is byte-identical in both trees is run once (172 of the 284 scripts both trees
  have, and 39 of goal G9's 75 rows, on 2026-11-30). Where the newer script asserts behaviour the 32.1 release
  does not have, the behaviour is added behind the dialect profile and never changes what a 32.1 client sees.
  How much that is has been measured (CF-029): of the 66 in-scope scripts that differ, Core 32.1's own
  binaries fail 26, and 17 of those are among G9's 75. They need a start option added after 32.1
  (`-maxfeerate`), named parameters 32.1 does not know (`lock_unspents`, `subtract_fee_from_outputs`,
  `minimum_amount`, `change_position`), one new RPC (`listrawtransactions`), reworded error texts, escaped
  names in `debug.log`, and a few changed rules; each row of `conformance/inventory.toml` says which in
  `nodepin_needs`. Several of these contradict 32.1 (one error can have only one wording), so they cannot be
  added without a switch. Whether the gates should move to the node's tree altogether, or G9 be counted in
  the 32.1 tree instead, is `11` Q9.

The tag has 67 `wallet_*.py` files and these wallet-adjacent ones, all in scope unless a closed reason applies:
`rpc_psbt`, `rpc_createmultisig`, `rpc_rawtransaction`, `rpc_signrawtransactionwithkey`, `rpc_deriveaddresses`,
`rpc_getdescriptorinfo`, `rpc_scantxoutset`, `rpc_txoutproof`, `rpc_signmessagewithprivkey`, `rpc_signer`,
`rpc_users`, `rpc_whitelist`, `rpc_named_arguments`, `rpc_deprecated`, `rpc_help`, `rpc_bind`, `rpc_uptime`,
`interface_rpc`, `interface_http`, `interface_bitcoin_cli`, `interface_zmq`, `feature_notifications`,
`feature_settings`, `feature_config_args`, `feature_includeconf`, `feature_filelock`, `feature_startupnotify`,
`feature_shutdown`, `feature_help`, `feature_logging`, `tool_wallet`, `tool_rpcauth`.

First tranche (M1 exit gate). Chosen because together they exercise the file format, the barrier, coin selection
and signing on a small surface: `wallet_basic`, `wallet_balance`, `wallet_createwallet`, `wallet_multiwallet`,
`wallet_startup`, `wallet_descriptor`, `wallet_listdescriptors`, `wallet_importdescriptors`, `wallet_keypool`,
`wallet_keypool_topup`, `wallet_labels`, `wallet_listtransactions`, `wallet_listsinceblock`,
`wallet_listreceivedby`, `wallet_address_types`, `wallet_change_address`, `wallet_coinbase_category`,
`wallet_txn_clone`, `wallet_txn_doublespend`, `wallet_abandonconflict`, `wallet_conflicts`,
`wallet_reorgsrestore`, `wallet_fallbackfee`, `wallet_create_tx`, `wallet_sendmany`,
`wallet_signrawtransactionwithwallet`, `wallet_fundrawtransaction`, `wallet_blank`, `wallet_disable`,
`wallet_fast_rescan`, `wallet_rescan_unconfirmed`, `wallet_resendwallettransactions`, `wallet_encryption`; and
from the adjacent set
`rpc_users`, `rpc_whitelist`, `interface_rpc`, `interface_http`, `interface_bitcoin_cli`, `rpc_help`,
`rpc_named_arguments`, `rpc_createmultisig`, `rpc_deriveaddresses`, `rpc_getdescriptorinfo`,
`rpc_signrawtransactionwithkey`, `rpc_rawtransaction`, `rpc_psbt`, `feature_filelock`, `feature_settings`.

Ten of these encrypt a wallet somewhere in the script (`wallet_createwallet`, `wallet_descriptor`,
`wallet_keypool`, `wallet_listdescriptors`, `wallet_multiwallet`, `wallet_blank`, `wallet_importdescriptors`,
`wallet_fundrawtransaction`, `wallet_signrawtransactionwithwallet`, `interface_bitcoin_cli`), so wallet
encryption is built in M1 and not in M3 (`10`). `wallet_basic` ends by restarting every node with `-reindex`,
which the launcher therefore accepts with a warning (`07`, option table). Some name a backup or restore file
outside the wallet folder (`wallet_fast_rescan`): the launcher opens it for the confined wallet process (`06`
SE-053), so they run with the product's path rules, and the confinement itself is tried by `wallet_policy.rs` and
`isolation.py`.

Later tranches by milestone are in `10-milestones.md`. Read against the scripts on 2026-11-30, the earlier list
of expected permanent skips shrank to one: `wallet_assumeutxo` (`node-gap`, CF-025). `wallet_reindex` passes no
`-reindex` at either pin and is an M2 test. `wallet_migration`, `wallet_ancient_migration` and
`wallet_backwards_compatibility` need old Core binaries as extra nodes, which Core's own
`test/get_previous_releases.py` fetches, and a reader for BDB wallets; they are M4's gate.

## 5. Oracle 3: deterministic differential runs

The same script runs against (a) real Core 32.1 and (b) stock rbitcoin plus this project, and the outputs are
compared.

CF-030 to CF-032 and CF-040 are `conformance/oracles/differential.py`, run by `conformance/harness/lab_gate.sh
oracles`. Nine spends cover `fundrawtransaction`, `walletcreatefundedpsbt`, `send` and `sendall`, inputs of all four
address types, a fee taken from the output, and `ALL|ANYONECANPAY`. Bumps of them cover `psbtbumpfee` and `bumpfee`:
with and without a fee rate, with other outputs, with a named change output, with a coin added, of a bump, and nine
that are refused. Both wallets run on one `setmocktime` clock, so the closed list of CF-031 is empty there. Each
spend is sent to both nodes, because with the clock fixed the two nodes relay nothing; a wallet learning of a spend
from its node's mempool alone is left to Core's two-node tests. Not covered: anti-fee-sniping (random by design, so
only its bounds can be checked). CF-034 is `conformance/oracles/descriptors.py`: 880 descriptors and 480 with a slip
in the text, half of each from a fixed seed and half from the run's own. Both oracles also pass with Core on both
sides, which shows that nothing in them is left to chance.

- **CF-030** Determinism is engineered, not hoped for: both sides import the same private descriptors (regtest
  test vectors generated in the VM), share one chain (the Core node mines; the rbitcoin node syncs from it over
  P2P), and every spend fixes inputs, change position, fee rate and locktime. Then the comparison is **byte
  equality of the transaction hex** and equality of every response after normalisation.
- **CF-031** Normalisation is a closed, reviewed list of fields that legitimately differ (timestamps of receipt,
  `lastprocessedblock` at different moments, fee estimates, node version strings). Adding a field to it requires
  a reason.
- **CF-032** Signatures: because both sides use the same keys and the same grinding rule (`03a`, signing), signed
  transactions must be byte-identical. This is the test of low-R grinding parity and of size estimation.
- **CF-033** Coin selection is random in Core. It is tested at unit level against vectors taken from Core's own
  coin-selection tests (cited in `03b`), and end to end only for properties (a valid selection, the documented
  option semantics, fee within the bound Core's algorithm guarantees).
- **CF-034** Descriptors: a generator produces descriptors over Core's whole grammar; both sides answer
  `getdescriptorinfo`, `deriveaddresses` and `importdescriptors` followed by `listdescriptors`; every string and
  every derived script must be equal. This is the test behind the descriptor-id requirement of `05`.

## 6. Oracle 4: wallet files

CF-041, CF-042 for Core 32.1, CF-043, CF-047, and CF-045 in its three layouts, are
`conformance/oracles/wallet_files.py`: our stack and the 32.1
release on one chain, in Core's test framework, run by `conformance/harness/lab_gate.sh oracles`. It reports a
difference by field path or record type only, and carries a control that must see a write. CF-044 is
`conformance/oracles/old_core.py`: the releases still in maintenance (31.1 and 30.2 at 2026-12) open a wallet our side
made and read it as CF-041 does. Fields came and went between releases, so where a release's read-out of ours differs
from what our side read is held against where its read-out of a wallet 32.1 made the same way differs from what
32.1 read; a path only ours shows is a failure. CF-042 for the older releases, and CF-044 down to 0.21, are Core's
`wallet_backwards_compatibility.py` (inventory row, M4 for its `migratewallet` part).
CF-040 is `conformance/oracles/differential.py` (§5). CF-046, and the half of CF-048 that a killed wallet process
is reported as not loaded, are `conformance/oracles/crash.py`: `rbw-walletd` is killed under a workload, half the
kills aimed inside a write (the process is stopped when the journal's header shows a write under way, and killed
only if the header still shows it once every thread has stopped), and the rounds go on until three kills came
inside a write. Core opens the file as the kill left it, journal included, and our side recovers its own crash
(spec/05 WF-171 (a)). A label set by the call in flight at the kill may or may not have been written, as in Core.
The rest of CF-048 is `conformance/oracles/isolation.py`. That covers one of two wallet
processes killed while both answer calls, and a wallet named by an absolute path that loads, backs up and restores
outside either datadir. Nine failing backup and restore calls are compared with Core, code and text. What a
wallet process gives up is tried from inside a process that calls the same function,
`rbw_sandbox::confine_wallet_process`, by `crates/rbw-sandbox/tests/wallet_policy.rs`. The gate sets
`RBW_SANDBOX_REQUIRE=1` there, so a VM without seccomp or Landlock fails it instead of passing with nothing tried.
`isolation.py` reads from `/proc` that every wallet process has a filter of its own (one more than its parent's), no new
privileges, no core file, and is not dumpable. Its backups and restores go outside the datadir, through the
launcher's fd handoff (SE-053), with the path rules on; its failing backup and restore calls answer as Core 32.1's,
byte for byte. Core's functional tests run the same way. `wallet_policy.rs` applies the path rules of `06`
§7 through the same function and tries them: the wallet folder and `/proc` read work, a sibling file and
`/etc/hostname` do not; `crates/rbw-sandbox/tests/confine.rs` tries the rules themselves.
`crates/rbw-sandbox/tests/wallet_paths.rs` takes the product's own rules, as `rbw-walletproc`'s `path_rules` makes
them for a named wallet, through the same function, and tries every change: read, list, write, create, make a
directory, rename, truncate by an open and by `truncate(2)`, remove a file and a directory work in the wallet's
folder and its two per-wallet directories, and none of them in a sibling wallet's folder, the wallet directory, the
network data directory, another wallet's per-wallet directories or the directories holding them, nor a move or a
link across the folder's edge, nor a write under `/proc`; on Landlock ABI 1 and 2 a path's `truncate(2)` outside
works, as `06` §12 item 15 (d) says. The same run with `-rbwallowfs` must find every change within one directory
working; a move or a link into another directory fails with `EXDEV` in both runs, between the wallet's own places
too (`06` §7).
CF-045's shared datadir is each program started on the datadir the other runs on, which must stop with Core's lock
error; its shared `-walletdir` and its wallet by absolute path take the same steps, and at each a process of neither
side asks SQLite for an exclusive lock (`probe:lock-drop`): refused while ours holds the wallet, recorded while Core
does. The rest of this section has no script yet.

- **CF-040** **Dump equality.** The same scripted operations (CF-030 conditions) are applied to a wallet under
  Core and a wallet under us. `bitcoin-wallet dump` of both, with a closed list of records allowed to differ
  (those that hold wall-clock times or random data: the master-key salt, key metadata times), must be equal
  record for record.
- **CF-041** **We write, Core reads.** Core loads every wallet our tests produce, and the full RPC read-out
  (balances, transactions, descriptors, labels, locked coins, address info for every issued address) equals ours.
- **CF-042** **Core writes, we read.** The reverse, for wallets created by Core 32.1 and by each older release
  that could create descriptor wallets (the binaries `wallet_backwards_compatibility.py` uses name the set).
- **CF-043** **Zero unexplained writes.** Core opens and closes a wallet we wrote, with no user action. The dump
  before and after is compared; every changed record must be on the list of writes Core performs on its own
  (`05`, load sequence). That list depends on the opener: its `-keypool` setting, and whether it knows the blocks
  the wallet's coinbase transactions are in (an opener whose chain lacks them abandons those coinbases; the
  chainless `bitcoin-wallet` tool does not update transaction state at all, `core:src/wallet/wallet.cpp:1210-1214`).
  The comparison is run with both set equal. Then the same in reverse.
- **CF-044** **Old Core reads ours** down to the oldest release still in maintenance at the time of the test.
- **CF-045** **Locking.** While one side has a wallet loaded, the other must refuse to open it; tested both ways,
  and again after `listwalletdir`, `backupwallet` and a `loadwallet` by absolute path have run on the loaded
  side. The test runs in three layouts, because the datadir lock only helps in the first: a shared datadir; a
  `-walletdir` outside either program's datadir; a wallet named by absolute path. It also records, as a
  measurement, whether a third process can take an exclusive lock on a wallet Core has loaded after Core's
  `listwalletdir` (`probe:lock-drop`).
- **CF-046** **Crash safety.** `kill -9` of a wallet process at random points during a scripted workload, then Core
  must open the wallet and pass CF-041 for the operations that had been acknowledged.
- **CF-048** **Process isolation.** With two wallets loaded: a wallet process cannot open the other wallet's
  file or any path outside its own folder, and cannot create a socket (negative tests run inside a process under
  the wallet process's own policy, and `/proc` shows every wallet process carrying it); `kill -9` of one wallet process leaves the other answering and the first
  reported as not loaded; a wallet at an absolute path outside the walletdir loads, backs up to an arbitrary
  destination and restores from an arbitrary source exactly as Core does.
- **CF-047** **Encryption.** A wallet encrypted by either side unlocks with the same passphrase on the other;
  `walletpassphrasechange` on one side is honoured by the other.

## 7. Oracle 5: response schemas

- **CF-050** In the conformance build every result the front makes itself is held against the pinned release's
  description of it, the stored `getopenrpcinfo` (`conformance/probes/core-32.1/results/openrpc.json`): an unknown
  field, a missing field that is not optional and a wrong JSON type fail the request, with the error Core's own check
  gives (`-rpcdoccheck`, `core:src/rpc/util.cpp:671-690`, `:1152-1216`). Core's framework starts every node with that
  option, so each of its tests is a test of the shapes as well. A field given twice fails too, which Core's check does
  not see. The deprecated fields of the compat profile (TR-091) are optional in the same description, so one set of
  descriptions serves both profiles. Not held: the node's own results, which pass through as they are (TR-084; what
  differs there is in `11-open-questions.md` section 2), and the result of a hidden method, which Core's
  document leaves out. The product holds nothing: a caller of `send` would get an error after the transaction is out.

## 8. Oracle 6: fault injection

A proxy sits between the front and the node and adds, per call or at random: latency, HTTP 503, connection
resets, reordering of concurrent replies, a stale reply to `getbestblockhash`, and a node that stops answering.

- **CF-060** Under every fault the invariants of `04-chain-sync.md` hold: no response computed from a tip older
  than the barrier requires; no hang past the barrier deadline; no wallet-file change that a fault-free run would
  not make; recovery without restart.
- **CF-061** The first tranche of oracle 2 is run repeatedly through the fault proxy with mild faults (latency and
  occasional 503). A test that passes only without faults is a barrier bug, not a flaky test. The lab is
  `conformance/harness/lab_gate.sh M1-faults <work dir>`: the first tranche's `run` rows, three passes, 5 ms
  before each request (forwarded, or answered with the injected 503) and every 20th request of each client process
  answered with the node's 503 (`RBW_FAULT_PASSES`, `RBW_FAULT_LATENCY_MS`, `RBW_FAULT_503_EVERY` change them).
  `fault_proxy.py` starts the real node and takes the launcher's node socket once the node's own socket accepts, so
  that before then there is no socket, as with the node; a connection the node ends between two requests ends the
  client's too. `<work dir>/fault-proxy.log` records each node start, listening socket, injected 503 (with the
  client process and the JSON-RPC method) and exit, with each client's count. The lab is red when no node went
  through the proxy or no 503 was injected, and, with test names, when a named test is not green, whatever its
  row says. `conformance/harness/fault_proxy_test.py` tries the proxy itself against a stand-in node.

## 9. Oracle 7: scale lab

Core's tests use chains of a few hundred blocks and keypools of one. The lab uses a mainnet-synced node and a
signet node on the fleet's lab host.

- **CF-070** Measured and recorded per release: full rescan time with and without the filter index; catch-up after
  1, 144 and 1,008 blocks offline; the barrier's added latency per wallet RPC; mempool reconcile cost at the pool
  sizes named in `04` §11; behaviour with a wallet of 10,000 transactions and 50,000 addresses; a reorg of 100
  blocks; the node's work-queue occupancy during a rescan while a second client polls the node.
- **CF-071** The defaults of `04` (`MEMPOOL_EXACT_MAX`, `MEMPOOL_POLL`, `NODE_INFLIGHT`, batch sizes) are set from
  these measurements and the measurements are kept in the repository.

What needs no public chain is measured by `conformance/oracles/scale.py`: the listing of the pool, the spenders of
up to 10,000 outpoints and batches of transactions and of filters against the node alone, at pools of up to 150,000
transactions; the tip after `generatetoaddress`, and a wait for a height across a reorg to the same height; and a
wallet's calls over the same pools, on our side and on Core's.

## 10. Oracle 8: consumer labs

Each lab pins the consumer, the node and this project, runs in Kata with the fleet's lab pattern (pins file,
fetch step, offline run), and has a Core control run of the same scenario.

| Lab | Scenario | Milestone |
|---|---|---|
| Rust harnesses | a crate that spawns `bitcoind` (corepc-node, the `bitcoind` crate) starts our launcher instead, unmodified | M1 |
| bisq-musig testenv | its test suite with our launcher as `BITCOIND_EXEC`, without the lab's faucet shim | M1 |
| cdk, ldk-server, rust-lightning integration tests | their regtest suites | M1 |
| joinmarket-ng (goal G8) | its own e2e on the `descriptor_wallet` backend, unpatched: regtest, then signet, then a mainnet watch-only sync | M1 regtest; M2 signet and mainnet |
| JoinMarket 0.9.12, `joinmarket-clientserver` (goal G8) | its Bitcoin Core interface with a descriptor wallet, unpatched: sync, coinjoin, sweep, reorg, restart on regtest; then signet and a mainnet watch-only sync. Its own test suite creates legacy wallets, which Core 30 and later cannot, so the lab drives it with a descriptor wallet as its production setup does | M1 regtest; M2 signet and mainnet |
| Sparrow (Bitcoin Core server type), Specter (Core connection), Liana (bitcoind backend), Electrum Personal Server | create or import a watch-only wallet, sync, receive, build a PSBT | M2 |
| Jam, Fully Noded | wallet control through the RPC | M3 |
| Eclair | needs the ZMQ publisher as well | M3 |
| Regression: LND, NBXplorer/BTCPay, mempool | unchanged behaviour on the node's own port with the front running beside it | every milestone |

The joinmarket-ng lab's regtest run lives in `conformance/labs/joinmarket-ng/` (`run.sh core` is the control run,
`run.sh ours` the run against our launcher); its consumer is pinned as `[lab.joinmarket-ng]` in
`conformance/pins.toml` and fetched by `conformance/harness/fetch.py --lab joinmarket-ng`.

The JoinMarket 0.9.12 lab's regtest run lives in `conformance/labs/joinmarket-clientserver/` (`run.sh core` is the
control run, `run.sh ours` the run against our launcher); its consumer is pinned as `[lab.joinmarket-clientserver]` in
`conformance/pins.toml` and fetched by `conformance/harness/fetch.py --lab joinmarket-clientserver`. Its regtest
wallets are p2sh-segwit: with the Core interface, JoinMarket takes testnet's address format, which a regtest node accepts
only for p2sh. Native segwit through that interface is part of the signet run. Its first runs on ours met `04`
CS-072, which held up the suite's own setup.

The Rust harness lab lives in `conformance/labs/rust-harnesses/`. corepc's `bitcoind` crate and its
`integration_test` crate (`[lab.corepc]`) run unmodified, once with Core 32.1 as `BITCOIND_EXE` and once with our
launcher, and the summary compares the two runs test by test. A test that passes on Core and fails on ours fails the
lab unless `KNOWN` in its `run.sh` names it with a reason. Its first runs found `04` CS-072 and the node gaps `11`
U16 to U24.

The bisq-musig lab lives in `conformance/labs/bisq-musig/`. bisq-musig (`[lab.bisq-musig]`, unpatched) runs its own
`cargo test --workspace` twice: once with Core 32.1 as `BITCOIND_EXEC` and once with our launcher, and the summary
compares the two runs test by test, with the same `KNOWN` rule. Between bisq-musig and the node there is only what
its test environment starts itself: the launcher answers its JSON-RPC, the electrs release it pins
(`[[lab.bisq-musig.file]]`) reads the chain over that JSON-RPC, and its compact-filter client speaks P2P to the
`-bind` address. There is no faucet shim and no relay. Both sides run with `-deprecatedrpc=bip125`, which the
suite's RPC clients need from Core 32 as well. Its first runs found the node gap `11` U25, and a probe beside them
the cookie timing of `07` LA-212.

The rust-lightning lab lives in `conformance/labs/rust-lightning/`. Of rust-lightning's release
(`[lab.rust-lightning]`, unpatched) only `lightning-transaction-sync`'s integration tests start a node. They run once
per client feature (Esplora blocking, async and async with rustls, Electrum), as upstream's CI runs them, with Core
32.1 and with our launcher as `BITCOIND_EXE`, and the summary compares the two runs test by test, with the same
`KNOWN` rule. The crate has no lock file of its own; the lab keeps the one its crates are fetched by. Between the
tests and the node there is only what their harness starts: the launcher answers their JSON-RPC (the wallet, mining
and `invalidateblock`), and the electrs release upstream's CI uses (`[[lab.rust-lightning.file]]`) reads the chain over
that JSON-RPC and serves the sync client's Esplora and Electrum calls. Both sides run with `-deprecatedrpc=bip125`, as
in the bisq-musig lab. Its first runs found no difference: the nine tests that run pass on both.

The ldk-server lab lives in `conformance/labs/ldk-server/`. ldk-server's `e2e-tests` crate (`[lab.ldk-server]`,
unpatched) runs twice: once with Core 32.1 as `BITCOIND_EXE` and once with our launcher, and the summary compares the
two runs test by test, with the same `KNOWN` rule. Each test starts its own `bitcoind` and one to three ldk-server
processes whose chain source is that `bitcoind`'s JSON-RPC, and drives channels, payments, splices, fee bumps and
closes on regtest; between ldk-server and the node there is only the launcher. Its two PostgreSQL tests run as
upstream's CI runs them, in a second step against a database of their own. Its first runs found no node gap and
one bug of ours: every test passes `-incrementalrelayfee=0.00000100`, Core 32.1's default, and the launcher refused
it, as `07` LA-041 then counted any amount as changed (fixed 2026-12-20: an amount at Core's default passes). Core
passes all 92 tests, ours all but the one that starts its node with `-rest`, which `07` refuses.

- **CF-080** A lab finding that is a node difference is written up with a reproduction against stock rbitcoin and
  a Core control, and filed upstream only on the owner's go.

## 11. Oracle 9: fuzzing

The targets are in `fuzz/`, a workspace of its own, so that no lockfile and no program of the wallet has libFuzzer in
it. They start from Core's test data at the tag, as the crates' tests have it, and from files that our own writers make.
A target is not only a hunt for panics: what a parser takes has to survive the way back, and where two readers of ours
read the same bytes, they have to agree.

| target | reads | and holds that |
|---|---|---|
| `json` | JSON | the reader and the scanner of spans take the same texts; what was read, written out, reads the same |
| `http` | requests on one connection | they are the same requests however the bytes are cut |
| `message` | a frame between two of our processes | a message has one encoding |
| `signer_request` | what the wallet process asks of an external signer | a request is the one its frame says |
| `signer_reply` | what an external signer answers | a PSBT that is taken is of our transaction (SE-033) |
| `descriptor` | descriptors | the public text parses to itself; the cache gives the scripts that the keys give |
| `infer` | scripts | the descriptor inferred for a script is of that script |
| `psbt` | PSBTs of both versions, and their analysis with the scripts run | the bytes written read the same |
| `transaction` | transactions and blocks | the wallet's reader and the one that walks over a block take the same bytes |
| `filter` | BIP158 filters | a filter has every script it was made of |
| `address` | addresses and keys on each chain | the text written reads the same |
| `record` | single records of a wallet | the record written reads the same |
| `wallet` | all records of a wallet, loaded | |
| `dump` | a dump, made into a wallet | nothing is left of one that failed |
| `bdb` | legacy wallet files | laid out again, they have the same records; none has more bytes than its file |

- **CF-085** `tools/fuzz.sh run` builds the targets with the coverage that libFuzzer reads, and runs a negative control
  first: a target that fails for one input, which no blind search finds. When it is not found, the run fails, whatever
  the others say. Every pull request runs each target for a minute, the weekly run for a quarter of an hour. The same
  functions are called by ordinary tests with the seeds and with what is near them (`tools/fuzz.sh check`).

Not there: the JSON-RPC envelope of the edge by itself (what it reads goes through `http` and `json`); the `bitcoin:`
URI parser, which is the GUI's; and Core as the judge of what a descriptor or a PSBT is, inside the fuzzer. For that,
Core is asked by the runs of section 5 (CF-034 for descriptors). There is no address sanitizer, which needs a nightly
compiler: our crates have no `unsafe` code but `rbw-sandbox`, which parses nothing.

## 12. Oracle 10: secret canaries

- **CF-090** Test wallets are created from fixed regtest keys whose encodings are known to the checker. After a run
  the checker scans, positively, every log of every process, the node's log and API log, process command lines
  sampled during the run, metrics output and core-dump directories. Any canary found fails the run. The checker
  reports counts and file names, never the matched text. It is `conformance/oracles/canaries.py`, run by
  `conformance/harness/lab_gate.sh oracles` against the product build in managed mode with every debug category on
  (the conformance build is excluded by SE-002). The node's API log is on in that run: in the calls that publish a
  transaction or ask for a block to a script it may hold scripts and public keys, exempt there and nowhere else, and it
  must hold no call that is answered beside the node (`probe:no-forward`, `probe:node-api-log-clean`).

## 13. Oracle 11: the GUI

- Update functions are pure and unit-tested.
- Simulator runs drive the GUI against a regtest stack.
- **CF-100** The same GUI build is run against real Bitcoin Core 32.1. Every feature whose `backend` in
  `08-gui-parity.toml` is `rpc` must work there. This is what keeps the GUI honest about using only Core's RPC.
- Rendering, input methods and screen-reader behaviour are manual checks with a written script.

## 14. What a wrong implementation could still get past

Listed so nobody mistakes green CI for proof.

1. Behaviour Core's tests do not assert and no differential script exercises. Mitigation: grow the scripts from
   every lab finding.
2. Rare coin-selection paths. Mitigation: Core's own vectors at unit level.
3. Time-dependent behaviour (rebroadcast, passphrase timeouts) on real clocks. Mitigation: mock-time tests only
   go so far; long-running soak on signet.
4. Files from Core versions or build options not in the oracle-4 set.
5. Anything at mainnet scale not in the lab's measurements.
6. A client whose habits no lab covers.
