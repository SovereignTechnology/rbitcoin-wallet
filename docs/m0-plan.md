# M0 implementation plan

Written 2026-11-30. M0 is the milestone of `spec/10-milestones.md` that builds the launcher and the RPC front
with no wallet. This file says in what order it is built, what each step proves, and which choices were made
on the way. The contracts are the spec's; where this plan found the spec wrong or silent, the edit is listed in
section 7 and lands with the step that implements it.

Sources read for it: the spec, Bitcoin Core v32.1, rbitcoin's test adapter at upstream/master `3ad81411a`
(`scripts/core-functional/`), and the conventions of the owner's other Rust workspaces.

## 1. What the research changed

1. **Pass-through is not enough for rbitcoin's 73 `run` tests.** Its test proxy answers calls the node lacks:
   `scantxoutset` (Core's test wallet calls it at setup in 30 of the 73), `syncwithvalidationinterfacequeue`,
   `createrawtransaction`, `signrawtransactionwithkey`, `createmultisig`, `combinerawtransaction`,
   `deriveaddresses`. Both `scantxoutset` and `syncwithvalidationinterfacequeue` are M0 work, not M1.
2. **Some of the 73 pass upstream only on things we will not copy.** `rpc_getblockstats` renames a dummy
   `blk00000.dat` the adapter creates. `rpc_generate`, `rpc_packages`, `mempool_package_limits` and perhaps
   `mining_template_verification` depend on the adapter rewriting the node's replies. Two (`wallet_txn_clone`,
   `wallet_txn_doublespend`) need a wallet. So the transparency gate is a classified set: about 65 expected
   green, each of the others skipped with a named reason. Experiment E1 gives the exact list.
3. **Core's own transport test asserts Core's own HTTP server.** `interface_http.py` checks log lines, a 400 for
   an oversized header block, a 32 MiB send backlog, HTTP versions 1.0 to 1.9 and `/rest/` paths. A general HTTP
   library answers differently in each case. Hence decision D2.
4. **Stock `bitcoin-cli -netinfo` refuses a server that reports a version below 209900**
   (`core:src/bitcoin-cli.cpp:519-520`). The node reports 190000 and the owner decided not to rewrite it. See D7.
5. **`wallet_disable.py` is green at the end of M0b with no wallet code**, so four of goal G9's tests fall in M0.
6. **Core's test framework cannot build its 199-block cache through us** (it deletes directory entries by name),
   but it copies a cache directory that already exists. The harness pre-builds the cache in our own layout.
7. **Unix socket paths under Core's test runner reach about 105 bytes** against a limit of 108. The launcher puts
   the node's socket in a short private directory when the default path is too long.
8. **Cheap exact oracles exist in Core's tree**: SHA-256 hashes over thousands of settings merges
   (`core:src/test/argsman_tests.cpp`, `settings_tests.cpp`), 1,108 lines of HTTP cases
   (`core:src/test/httpserver_tests.cpp`), 55 JSON vector files (`core:src/univalue/test/`). The unit tiers port
   these, so most of M0 is checked without starting a node.

## 2. Process tree at M0's exit

```
bitcoind = rbw-launcher        debug.log, locks, pid file, cookie file, settings.json, node conf, notify hooks
 ├─ rbitcoin-node --conf …     managed mode only; stock; cleared environment
 ├─ rbw-chain                  node link; no listening socket, no exec
 ├─ rbw-util                   answers the stateless RPCs; no network, no files, no exec
 └─ rbw-edge                   listeners, auth, routing, node link; no exec; parses no key or descriptor
```

`rbw-util` is new (D1). It is M1's wallet process without a wallet: the same worker runtime, the same
confinement, the same request envelope. Every child gets a control socketpair and a stderr pipe into
`debug.log`; configuration, credentials included, travels over the socketpair, never argv or environment.

## 3. Steps

Three gates. Each step is one merge request of at most about 1,500 hand-written lines with its tests. Tracks:
**L** launcher, **E** edge, **C** libraries, **H** harness. After S2 the tracks run in parallel.

### M0a "front door"

| Step | Track | Crates | Adds | Tests |
|---|---|---|---|---|
| S1 | all | root, `rbw-coreutil` | workspace, the gate script, Core's string, number and encoding helpers | Core's `util_tests.cpp`, `base64_tests.cpp`, `common_url_tests.cpp`, `util_string_tests.cpp` cases |
| S2 | all | `rbw-json` | UniValue port and a span scanner | Core's 55 vector files and `object.cpp` cases |
| S3 | E | `rbw-http` | sans-IO request parser, reply writer, client reply parser, Core's limits | `httpserver_tests.cpp` cases |
| S4 | L | `rbw-args` | settings model, argv, conf files with sections and `includeconf`, merge rules | the three hash oracles, `getarg_tests.cpp` |
| S5 | L | `rbw-args` | chain selection, datadir rules, `settings.json`, soft-set, argument logging | `util_datadir`, `util_ReadWriteSettings` |
| S6 | L | tools, data | option table generated from Core's `AddArg` calls plus a hand-kept overlay | every option has a row; set equals the recorded `-help-debug` |
| S7 | E | `rbw-rpc-model` | method table, named arguments, arity and type errors, amounts, help | every transport error text; help equals the recorded dump |
| S8 | E/L | `rbw-ipc`, `rbw-testkit` | control frames; a fake node with fault modes | frame round trips |
| S9 | L | `rbw-launcher` | umask, datadir, locks, pid file, `debug.log`, `-help`, `-version`, init errors | spawn tests |
| S10 | L | `rbw-launcher` | node version check, node conf, supervision, signals, shutdown order | spawn tests against the fake node |
| S11 | E | `rbw-edge` | binds, peer filter, connection cap, connection state machine, work queue | recorded Core exchanges replayed byte for byte |
| S12 | E | `rbw-edge` | auth, whitelist, envelope, batches, status mapping, the local methods | transport requirement rows; probe goldens |
| S13 | E | `rbw-edge` | node link, forwarding with byte splice, `-28` | every edge probe against the fake node |
| S14 | L+E | both, two conformance bins | cookie lifecycle, `-daemon`, hook traits, dependency budgets | end to end with the fake node; release binary carries no conformance marker |
| S15 | H | `conformance/`, `lab/` | inventory, selector, runner, config profiles, cache builder, pins | first lab run |

**Gate G-a:** unit and spawn suites green; Core v32.1 `interface_rpc`, `rpc_users`, `rpc_whitelist`,
`rpc_named_arguments`, `rpc_help`, `feature_shutdown`, `rpc_uptime`, `feature_uacomment`, `feature_includeconf`,
`feature_help`, and `interface_bitcoin_cli` in the no-wallet profile with the stock client.

### M0b "transparency"

| Step | Track | Crates | Adds | Tests |
|---|---|---|---|---|
| S16 | E | `rbw-sandbox` | landlock, seccomp, not-dumpable; says so when unavailable | negative tests inside the confined process |
| S17 | E | `rbw-nodelink`, `rbw-chain` | blocking node client; block, header, tip, coin and tx queries; raw-block cache; tip and warning events | against the fake node |
| S18 | E | `rbw-worker`, `rbw-util` | worker protocol and runtime, edge routing, `validateaddress` | Core's `key_io_valid.json`, `key_io_invalid.json` |
| S19 | C | `rbw-keys`, `rbw-util` | WIF, low-R ECDSA, legacy and segwit v0 sighash, `createrawtransaction`, `signrawtransactionwithkey`, `combinerawtransaction` | `sighash.json` |
| S20 | C | `rbw-descriptor`, `rbw-util` | checksum, the simple descriptor forms, `createmultisig`, `deriveaddresses` (slice) | matching `descriptor_tests.cpp` cases |
| S21 | E | `rbw-util`, `rbw-chain` | `scantxoutset` by block scan, `gettxoutproof`, `verifytxoutproof`, `syncwithvalidationinterfacequeue` | `pmt_tests`, `merkleblock_tests` vectors |
| S22 | L | `rbw-launcher` | the remaining option dispositions and Core's value checks | one test per refused and mapped row |
| S23 | L | launcher, conformance bin | `-startupnotify`, `-shutdownnotify`, `-alertnotify`; signet magic line; node-log mapper | Core's substitution bytes; all map rules compile |
| S24 | E | edge, conformance bin | `/rest/` pass-through, `/progress` text for `-28`, relay-ready hold | fake node |
| S25 | L | launcher | sidecar mode | fake node on TCP with a token file |
| S26 | H | harness | transparency classification, the node-pin tree, expected-fail mode, conformance-mode table check | gate run |

**Gate G-b:** the transparency set; Core v32.1 `interface_http`, `rpc_txoutproof`, `rpc_createmultisig`,
`feature_signet`, `feature_startupnotify`, `wallet_disable`; sidecar smoke; LND, NBXplorer and mempool unaffected
on the node's own port.

### M0c "descriptors and PSBT"

Library work; it can start right after S2, beside everything above.

| Step | Crates | Adds | Tests |
|---|---|---|---|
| S27 | `rbw-descriptor` | key expressions, the string forms | `descriptor_tests.cpp` vectors |
| S28 | `rbw-descriptor` | `tr`, `rawtr`, `multi_a`, `sortedmulti_a`, `musig`; cache; expansion | same |
| S29 | `rbw-descriptor` | miniscript bridge with Core's texts, inference | `miniscript_tests` vectors |
| S30 | `rbw-util`, edge | `getdescriptorinfo`, full `deriveaddresses`, descriptor conversion for `generate*` | Core's scripts |
| S31 | `rbw-keys`, `rbw-util` | signing for legacy, segwit v0 and taproot key path; message sign and verify | `bip341_wallet_vectors.json` |
| S32 | `rbw-psbt` | v0 and v2 model, parse, serialize | `rpc_psbt.json` |
| S33 | `rbw-psbt` | merge, sign input, finalize, analyze | `psbt_tests.cpp` cases |
| S34 | `rbw-util` | `createpsbt`, `converttopsbt`, `decodepsbt`, `combinepsbt`, `joinpsbts`, `finalizepsbt` | `rpc_psbt.json` roles |
| S35 | `rbw-util` | `analyzepsbt`, `utxoupdatepsbt`, `descriptorprocesspsbt` | same |
| S36 | harness | descriptor and PSBT differential against the Core binary, fuzz wiring | gate run |

**Gate G-c = M0's exit:** Core v32.1 `rpc_deriveaddresses`, `rpc_getdescriptorinfo`,
`rpc_signrawtransactionwithkey`, `rpc_signmessagewithprivkey`; the `rpc_psbt.json` vectors through the RPCs; both
differentials; fuzz targets running; G-a and G-b still green.

A port of Core's script interpreter (`rbw-script`) is not needed by any M0 test. M1 needs it; it starts during
M0c without gating M0.

### From M0 to the first wallet test

1. `wallet_disable.py` is green at G-b.
2. `wallet_startup.py` is the first test that needs a wallet process: create, load, unload, list,
   load-on-startup, restarts; no chain, no key import. New crates: `rbw-walletdb`, `rbw-wallet` (create and load
   only), `rbw-walletd` on the worker runtime. About four merge requests after M0.
3. `wallet_coinbase_category.py` is the first with the chain follower and the transaction model.

From S15 the harness can run any wallet test on demand in expected-fail mode, so each of goal G9's tests is
tried as soon as its RPCs exist.

## 4. Where tests run

| Tier | What | Where | When |
|---|---|---|---|
| A | unit tests and ported Core vectors | `kata-run --net --cwd <checkout> -- bash tools/check.sh quick <crate>` | every merge request |
| B | spawn tests of our binaries against the fake node | same, in `tools/check.sh ci` | every merge request |
| C | Core's Python tests, probes, differential | a lab host, offline Kata VMs after a fetch step | each gate, and one test on demand |

One CI job per merge request: the home runner takes one job at a time and each job waits in its queue. A gate
is "green in a recorded lab run at the tagged commit", not "green in CI" (D13).

## 5. Decisions

Defaults taken on 2026-11-30 so that work can start. Rows marked **owner** change something the maintainer decided or
approved earlier, or are his by nature; the rest are engineering choices recorded for review.

| # | Question | Taken | |
|---|---|---|---|
| D1 | Where the stateless RPCs that take keys or descriptors run | A confined helper, `rbw-util`. The edge routes them unparsed; `rbw-chain` only fetches. Keys never enter a process with a listening socket | |
| D2 | HTTP server: a port of Core's own, or `hyper` | **Port of Core's.** The approved plan said `hyper`. With `hyper`, `interface_http.py` leaves the gate and four transport rules cannot be met exactly | **owner** |
| D3 | JSON: a UniValue port, or `serde_json` | Port. It defines "valid" on this endpoint and keeps number text and key order | |
| D4 | Transparency gate: all 73, or a classified set | Classified set, each skip named; the adapter's reply rewrites are not copied | |
| D5 | `scantxoutset` in M0 | A block scan with a height bound; the scripthash-index path stays for long chains | |
| D6 | Tests that pass upstream on invented evidence | `feature_signet`: the launcher logs the real derived magic, as Core does. `rpc_getblockstats`: skipped. `feature_port`: kept, on the node's own "listening on" line | |
| D7 | The node's reported version | **Unchanged: 190000 in the product** (decided 2026-11-26). The conformance build raises it to 320100, listed in the conformance-mode table. Consequence to know: stock `bitcoin-cli -netinfo` refuses the product until this is raised | **owner** |
| D8 | `CLIENT_NAME` in the test configuration | Per-test profile: `Bitcoin Core` where the assertion is about the stock client, ours elsewhere | |
| D9 | Who writes the cookie file | The launcher, after the edge reports its binds; the edge needs no write access | |
| D10 | `cargo vet` | At the first public release (after M1). Until then: `cargo deny`, exact pins, per-binary allow-lists | **owner** |
| D11 | `-rest` | Mapped to the node's REST and forwarded (S24); the spec refused it | **owner** |
| D12 | M0's gate list | "Non-wallet parts of `rpc_psbt`" removed (the script skips itself whole without a wallet); the `rpc_psbt.json` vectors and a PSBT differential added; `rpc_rawtransaction` only if green | |
| D13 | "Green in CI" | A recorded lab run at the tagged commit | |
| D14 | How the conformance build is separated | Separate binary crates and a hooks trait; a dependency check and a strings check prove the release binary has none of it | |
| D15 | Lints | `print_stdout` and `print_stderr` denied; `overflow-checks` on in release | |
| D16 | Signing scope in M0 | Legacy, segwit v0, taproot key path. Script path and miniscript satisfaction stay M3 | |
| D18 | Core's small vector files copied into crate test data, with provenance and a hash check | Yes; the unit tier must not need a Core checkout | |
| D19 | Who watches tip and warnings for the notify hooks | `rbw-chain`, with typed events to the launcher | |
| D21 | Which Core test tree the gates use (`spec/11` Q9) | Both through M0; the runner handles both and identical scripts run once | **owner** |

## 6. Risks and the experiment that settles each

| # | Risk | Experiment |
|---|---|---|
| E1 | Which of the 73 need the relay hold, the reply rewrites or the index | three lab runs of rbitcoin's own adapter with one behaviour switched off each, before S13 |
| E2 | Our stricter parameter checks reject calls the node accepts | record every (method, parameter shape) of one adapter run; replay through `rbw-rpc-model` after S7 |
| E3 | `--jobs 4` makes p2p tests flaky | the adapter run at jobs 1 and 4 |
| E4 | Stock `bitcoin-cli` meets node fields it cannot read | run the 32.1 client against the node directly |
| E5 | Socket path over 108 bytes | a probe, plus a short temp prefix in the runner |
| E6 | Node exit status and stop time against the test framework's 60 s | a probe in the first lab run |
| E7 | Node REST over the unix socket; its budget against Core's send backlog | `interface_http.py` in expected-fail mode after S24 |
| E8 | Landlock and seccomp inside Kata guests | print the landlock ABI in a Kata VM; S16 degrades with a logged line |
| E9 | Node master reports `0.9.99` for many commits | the lab pins the commit; the key table is diffed at every pin bump |
| E11 | `rust-miniscript` disagrees with Core on sanity or spelling | differential fuzz in S36; start S29 early |
| E15 | M0 is about 45,000 lines in 36 steps | three gates, four parallel tracks, library steps independent of the processes |

## 7. Spec edits owed, by step

- With this plan: `02-rpc-overlay.toml` (`scantxoutset`, `syncwithvalidationinterfacequeue` to M0);
  `10-milestones.md` (M0a, M0b, M0c and the corrected gate list); `09-conformance.md` (the transparency gate as a
  classified set, the `pin-skew` reason); `conformance/wallet-tests.toml` (`wallet_disable` to M0; since S15 its rows live in `conformance/inventory.toml`).
- S3, S11 to S13: `01-transport.md` gains what Core's server does that the spec leaves unsaid: "not JSON" means
  what `UniValue::read` rejects; `id` is re-serialized, not echoed; the work-queue depth counts waiting requests
  only; bare-LF line endings; Core's HTTP log lines; names for the node-link limits; a second listener and
  profile option; what a wallet method answers before M1 (`-32601`).
- S14: `07-launcher.md` (the launcher writes the cookie; the conformance-mode rows; the edge's conformance binary).
- S16 to S18: `00-overview.md` and `06-security.md` (`rbw-util` in the picture, the process table and the
  confinement table; the edge's filesystem access becomes "none"); `03-wallet-engine.md` section 2 (the new
  crates; `rbw-rpc-model` is no longer "serde only").
- S21: `04-chain-sync.md` (block-scan strategy for `scantxoutset`; a minimal `rbw-chain` from M0b).
- S23, S24: `07-launcher.md` (`-rest`, the signet magic line as product behaviour).
- S15, S26: `09-conformance.md` (inventory fields `trees`, `config`, `gate`; the three tiers; expected-fail mode;
  a PSBT differential requirement).

## 8. What the built steps found (read before building on them)

**S1 `rbw-coreutil`** (differential against Core's compiled sources: 1,422,128 calls, no difference).
- Core's strings are bytes. The `&str` functions are exact for what Core's callers pass; `trim_bytes`,
  `trim_bytes_with`, `sanitize_bytes`, `LineReader` and `url_decode` take bytes. For the integer, hex and base64
  parsers `std::str::from_utf8(b).ok().and_then(f)` gives Core's answer, since input that is not UTF-8 fails in
  Core too.
- `split_host_port` is `None` where Core returns `false`. Core's `Lookup` and `ConnectNode` ignore that result
  and carry on with the host it wrote: use `split_host_port_parts` there.
- `to_integral` is `std::from_chars`, not `str::parse`: no `+`, no whitespace, `-` for signed types only.
  `CoreInt` has no `usize` (Core's REST code parses `size_t`: use `u64`).
- Dates outside years -32768 to 32767 print what Core built with GCC prints (libstdc++'s wrap), not a calendar.
- Not ported yet, wanted by later steps: `ParseByteUnits`, `FormatISO8601Date`, `ParseISO8601DateTime`,
  `UrlEncode`, `ParseMoney`, `FormatMoney`, base32, `CaseInsensitiveEqual` (it is
  `<[u8]>::eq_ignore_ascii_case`). `FormatParagraph` came with S4, as `format_paragraph`.

**S2 `rbw-json`** (differential against Core's compiled UniValue: 466,720 records, no difference).
- Strings and object keys are bytes (`Vec<u8>`), not `String`: Core's reader accepts overlong UTF-8 and code
  points up to 0x1FFFFF and writes them back as it read them. `get_str()` is the checked UTF-8 view,
  `get_str_bytes()` is Core's `get_str`. `write()` returns bytes.
- `read`, `write` and the scanners do not recurse, so nesting depth costs heap, not stack.
- `scan_top` and `scan_members` give byte spans into the request without building a tree: the edge uses them to
  splice a request to the node unchanged (S13).

**Both.** `bash conformance/differential/run-all.sh <Core v32.1 checkout>` repeats the comparisons and checks the
vendored vector files; it needs g++ and Core's source, so it is a lab-tier check, not part of `tools/check.sh`.
A new ported crate gets a directory there with the same shape (corpus generator, C++ driver, Rust driver, a
negative control).

**S3 `rbw-http`** (55 tests in the gate; no differential, because `httpserver.cpp` does not compile without
sockets, logging, netbase, the argument manager and the thread pool. By reading, the replies recorded in
`conformance/probes/core-32.1/results/results.json` under `transport` have the headers its reply writer gives).
- The driver (S11) runs Core's loop (`core:src/httpserver.cpp:890-929`): send what is queued; read at most
  `RECV_BUFFER_SIZE` only when nothing waits to be sent and `Connection::wants_receive()`; then call
  `try_read_request(send_buffer_len, now)` once per turn, read or not. `receive()` has no cap of its own: that
  read policy is what bounds the buffer. A read of zero bytes is the end of the stream and never goes to it.
- From `ReadOutcome::Complete` until `reply_queued(reply.keep_alive)` the connection is busy and nothing more
  is read from it, so a bad pipelined request is refused only after the reply before it. `Held` is the 32 MiB
  send backlog; Core logs `Received a %s request for %s ...` at `Complete` only.
- When the send buffer is written out and `keep_alive()` is false, close at once. Stock `bitcoin-cli` depends
  on it: it sends `Connection: close` and reads a reply with `Content-Length: 0` or none until the server
  closes (`core:src/bitcoin-cli.cpp:1089-1116`), so a connection left open makes it wait out
  `-rpcclienttimeout`.
- Only the request decides keep-alive: a handler's own `Connection: close` (Core's 500) is sent and the
  connection stays open. A 400 or 413 comes out of `try_read_request` as `Rejected`, built from the request as
  far as it was read; whether to write it out before closing or drop it as Core can is open for S11
  (`spec/01-transport.md` TR-003).
- Left to S11: sockets, the allow list, the connection cap, the idle timer (`request_busy()` is what it asks),
  the send buffer, dispatch (the 405 for an unknown method, handler prefixes, 404 and 503 are each one
  `write_no_store_error_reply`) and Core's HTTP log lines. Left to S12: 401 with `WWW-Authenticate` and the
  405 for a non-POST on an RPC path.
- `write_header` and `Headers::stringify` check nothing, as in Core: never put bytes of the request into a
  reply header. `Reply::to_bytes` trusts that the body is the one whose length went into `write_reply`.
- One `ReplyParser` per reply (S13, and test clients from S8 on). It is stricter than the reader inside
  `bitcoin-cli`: CR LF only, no 1xx, one statement of the body's length, no coding but `chunked`.
  `ClosedBeforeReply` means the server dropped an idle connection and the request may be sent again;
  `ReceivedReply::keep_alive()` says whether the connection may be pooled; bytes after a reply are not
  consumed.
- Target, header names and values and bodies are bytes, as in S1 and S2. Before authentication one connection
  can hold a body of 32 MiB (twice that in capacity), so the connection cap is also the memory bound.

**S7 `rbw-rpc-model`** (table checked against the recorded help of all 176 methods, the recorded OpenRPC document
of 157 and Core's client conversion table; not yet against a running binary).
- The table is `src/table_gen.rs`, written by `conformance/tools/gen_rpc_model.py <Core checkout>`. Method set,
  categories and help text are the recorded `help.json`; owner and milestone are `spec/02-rpc-overlay.toml`;
  argument kinds (Core's `RPCArg::Type`, not JSON types), aliases, hidden arguments, `skip_type_check` and the
  members of options objects are parsed from Core's source, because no recording carries them in full, and
  checked against every recording that carries part of them. The generator stops at anything it cannot fully
  describe.
- `gen_rpc_model.py <Core checkout> --check` needs Core's source, so it is a lab-tier check and runs in
  `conformance/differential/run-all.sh`. The unit tier checks only that the three inputs inside the repository
  still have the hashes the table records.
- The first probe run masked key-shaped runs of the help texts. The generator restores 125 of them from Core's
  source and lists each in `tests/data/core-32.1-help-restored.tsv`; given an unmasked recording it restores
  none. Until that recording lands those bytes are Core's source, not the binary's.
- S12: `method(name)`, then `Method::prepare(&params)` once the envelope has made an absent or null `params`
  into `[]`; the reply's error is `RpcError::to_value()`. `http_status()` is for version 1 singletons and
  envelope errors only. `help` is `help_result(command, served)`. While wallet-owned methods are not served,
  `Signer` leaves the listing together with `Wallet` (`enumeratesigners` is wallet-owned), so `rpc_help.py`
  needs a test configuration with the external signer off and ZMQ on. Once the configuration says the wallet
  is compiled, `rpc_help.py` requires the argument map to cover the client's whole conversion table,
  `node-absent` methods included (`01-transport.md` TR-073). `getopenrpcinfo` and `rpc.discover` are not built.
- S13: `plan_named_arguments` says which member of the `params` object goes to which position, by index, so a
  forwarded request can be built from `scan_members` spans. Dropping trailing nulls (TR-083) is not built.
- S18: the same `prepare`. `AMOUNT`, `RANGE` and `skip_type_check` arguments are checked by the method body
  only. Of Core's body helpers `AmountFromValue` and `ParseFeeRate` are ported; `RPCTypeCheckObj`, `ParseRange`,
  `ParseHashV` and `ParseVerbosity` are not.
- One knowing difference from Core: with several unknown named parameters Core names whichever its
  `std::unordered_map` iterates first; we name the last key of the request (TR-040). Differential requests
  carry at most one unknown name.
- Open for S12, from M1 on: `rpc_help.py`, once the test configuration says a wallet is compiled in, wants
  the non-string rows of `help dump_all_command_conversions` to equal Core's client table, which includes
  methods the node lacks (`dumptxoutset`). Either that dump is not filtered like the `help` listing, or the test
  stays expected-fail; `dump_arg_map(served)` takes the predicate either way.
- The first probe run masked its help recordings (40 of 176 texts); the generator restored those runs from
  Core's source. The oracle job of 2026-11-30 recorded them unmasked (`conformance/harness/record_core_rpc.py`)
  and they replaced the probe's files: the generator now restores nothing and wrote the same help texts, so
  the binary confirms all of them.

**S4 and S5 `rbw-args`** (Core's three settings-merge oracles pass with Core's own constants: `util_ArgsMerge`
47,488 description lines, `util_ChainMerge` 1,369, `settings_tests` `Merge` 1,484; Core's hash there is double
SHA-256. No differential against compiled Core yet.)
- A value the caller owns: no global, no lock, nothing printed, no environment variable read. Values, keys read
  from input, error texts (`ArgsError`) and log lines are bytes; a configuration file need not be UTF-8. The
  getters return `Result`, because Core's throw when `settings.json` holds a value of a type they cannot convert.
  What Core logs on the way comes out of `take_log()` in Core's order, each line `Info`, `Warning` or `Stderr`.
- S6: register with `add_arg("-name=<param>", help, flags, category)`. It returns an error where Core asserts, so
  one test should register the whole table. Only a `HIDDEN` registration may share a name with another. No name
  may begin with `-no`: Core strips `no` from any key (`core:src/common/args.cpp:84`). `get_help_message()` is
  Core's option list (groups in `OptionsCategory` order, by name within a group); the usage text around it is the
  launcher's.
- S9: Core's order is `parse_parameters`, `init_config_dirs`, (our lock), `init_settings`, the loose-token check
  over the raw arguments, and only then `-help` and `-version` (`core:src/bitcoind.cpp:114-135`, `:281-283`).
  Call `set_default_data_dir` first; `CLIENT_NAME` is a parameter. A `ConfigError` is printed as `Error: ` plus
  `full_message()`. `chain_check` is the place where Core builds its full chain parameters and throws for a bad
  `-signetchallenge`. After init come `get_unsuitable_section_only_args()` (an init error for each) and
  `get_unrecognized_sections()` (a warning).
- S9: `ConfigFileError` says whether Core reports a configuration file failure, which `bitcoind` prints after
  `Error reading configuration file: `, or throws it, which it prints alone. A chain conflict found while
  looking for `includeconf` lines is of the second kind.
- S9: `log_args()` and the double-negative warning follow Core, which prints `settings.json` values and that
  warning's value unmasked even for `SENSITIVE` options; parse errors quote whole lines. The launcher masks them
  (`spec/07-launcher.md` LA-027).
- S9: every file system access is in `crates/rbw-args/src/fsx.rs`. `get_data_dir_*` and `check_data_dir_option`
  stat, `get_blocks_dir_path` creates, relative `-datadir` and `-blocksdir` are resolved against the current
  directory. The data directory is cached until `clear_path_cache`, as in Core, and a relative `includeconf` is
  under the data directory looked up before the file was read.
- S9 and S10: `settings.json` feeds every option, the chain switches included, so `get_chain_type()` can answer
  differently after `init_settings`. Keep the chain that `init_config_dirs` selected (it is handed to
  `chain_check`); `base_params()` gives its directory name and default RPC port.
- S10: a value is bytes. One from a configuration file can hold CR or NUL, one from the command line LF, one from
  `settings.json` anything: check before writing `rbw-node.conf`.
- Taken from knowledge of the C++ library, not from Core's tree or a compiler: the wording of a
  `std::filesystem` error (`filesystem error: <what>: <strerror> [<path>]`), `fs::absolute("")` failing,
  `fs::equivalent` with a missing file, an `ifstream` that opens a directory and reads nothing, `std::quoted`,
  and `lexically_normal` beyond Core's `patharg` and `util_datadir` cases. A differential under
  `conformance/differential/args/` is owed for these and for the parser as a whole.
- One deliberate deviation: with an unusable data directory and no `-blocksdir`, Core's `GetBlocksDirPath` goes
  on to create `<chain>/blocks` under the current directory (`core:src/common/args.cpp:314-319`);
  `get_blocks_dir_path` returns the empty path instead.
- `bitcoin_hashes` 1.2.0 is a dev-dependency (SHA-256 for the oracles). `Cargo.lock` holds
  `bitcoin-consensus-encoding` at 1.2.0 on purpose: 1.3.0 wants `bitcoin-internals` 0.7 where `bitcoin_hashes`
  wants 0.6, and two versions fail cargo-deny. A plain `cargo update` undoes that. cargo-deny does not check the
  licences of dev-dependencies, so `CC0-1.0` is not in `deny.toml` yet; the first binary that takes the crate as
  a normal dependency has to add it.
