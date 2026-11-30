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
confinement, the same request envelope. Every child of ours gets a control socketpair as its standard input
(D22) and a stderr pipe into `debug.log`; its stdout is `/dev/null`. Configuration, credentials included,
travels over the socketpair, never argv or environment.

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
| S11 | E | `rbw-edge-core`, `rbw-edge` | binds, peer filter, connection cap, connection state machine, work queue | unit tests of the pure parts; spawn tests of the real binary over its control channel and TCP, mirroring `interface_http.py` and the socket cases of `httpserver_tests.cpp` |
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
| D22 | Which descriptor carries the control channel | The child's standard input: one end of a socket pair, handed over with `Command::stdin` and adopted in the child with safe `std` calls. `std` has no safe way to adopt descriptor 3, and first-party code forbids `unsafe`. Descriptor 3 is dropped from the design (`spec/06` SE-016, `spec/07` section 10b) | |
| D23 | The edge's concurrency | Core's own shape: one socket thread on `poll` and a pool of worker threads, std sockets and `rustix`; no async runtime. The loop follows `core:src/httpserver.cpp` line by line, which is what `interface_http.py` measures, and the network-facing binary links three third-party crates. It replaces the design note's `tokio`, as D2 replaced its `hyper` (`spec/06` SE-061) | |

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
  what `UniValue::read` rejects; `id` is re-serialized, not echoed; bare-LF line endings; Core's HTTP log lines;
  names for the node-link limits; a second listener and profile option; what a wallet method answers before M1
  (`-32601`). Landed with S11: who logs what about binding, the peer filter's rules, the decision on a refused
  request, the loop's 50 ms turn, the idle timer's whole seconds, the work-queue count, the stop and its 30 s,
  the two places where the edge's loop differs (TR-001 to TR-015); `06` SE-061 and SE-073; `07` LA-214 to LA-217.
  Still owed from S11: a requirement that lists Core's HTTP log lines, whose texts are in `rbw-edge-core` and its
  tests.
- S14: `07-launcher.md` (the conformance-mode rows; the edge's conformance binary). That the launcher writes the
  cookie landed with S8 (LA-212).
- S16 to S18: `00-overview.md` and `06-security.md` (`rbw-util` in the picture, the process table and the
  confinement table; the edge's filesystem access is already down to the node's token file, with S8);
  `03-wallet-engine.md` section 2 (the new crates; `rbw-rpc-model` is no longer "serde only").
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

**S8 `rbw-ipc` and `rbw-testkit`** (55 tests in the gate. The fake node follows the real one by reading: its source
at the pin, and hyper 1.12.0 and axum 0.8.9 from its lockfile. Nothing was compared with a running node.)
- The frame: a 4-byte big-endian length and one compact JSON object of at most 16 MiB whose first member is
  `type`. The launcher reads its children with a limit of 256 KiB. Reading is strict and one message has one
  encoding; bytes travel as hex (`spec/06-security.md` section 3.1, SE-016 to SE-019).
- The messages: `hello` both ways, then `edge_config`, `shutdown`, `listeners_bound`, `init_error`,
  `node_serving`, `stop_requested`, `warning` (the table in `spec/06` section 3.1; the launcher's side is
  `spec/07` section 10b). A new one is an enum variant, a tag, two match arms and a test sample, and raises
  `PROTOCOL_VERSION`.
- The control channel is the child's standard input (D22). `rbw-ipc` is handed a `UnixStream` and adopts no
  descriptor itself: S9 passes the pair with `Command::stdin`, a child takes it with
  `stdin().as_fd().try_clone_to_owned()`. Both type-check under `forbid(unsafe_code)`; neither has run yet.
- The build identity in `hello` is a string the binaries pass in. Nothing in the workspace gives one that
  differs between two commits of one version, so S9 has to pick its source.
- `rbw-ipc` passes no descriptors (`SCM_RIGHTS`): `std` has no stable call for it. Pairs between children
  (M0b: the edge with `rbw-util`, `rbw-util` with `rbw-chain`; M1: each wallet process) cannot be inherited by
  number under D22, so the step that first needs one (S17 or S18) brings descriptor passing through a vetted
  crate, or one of the other ways listed in `spec/07` section 10b.
- How another crate gets the fake node as a process: the dev-dependency `rbw-testkit` (which changes
  `Cargo.lock`), and a file `examples/<package>-fake-node.rs` whose `main` is `rbw_testkit::fake_node_main()`.
  Its tests call `fake_node_binary!()`, then `install_fake_node`. Cargo builds a tested package's examples
  before any test runs, which is what makes this work under `-p <crate>` in a fresh checkout. The trap:
  `cargo test -p <crate> --test <name>` builds no examples, so add `--example <package>-fake-node`, and an
  example left from an older build is used without a word. Proved inside `rbw-testkit` with an example of its
  own; not yet from a second crate.
- The fake's `--version` says `0.0.0-fake` unless a test installs it with a version file
  (`install_fake_node(.., Some(PINNED_NODE_VERSION))`). The cargo target `rbitcoin-node` lands in
  `target/<profile>/`, beside the launcher, whose default node path is "beside the launcher": LA-060 then
  refuses the stray fake.
- What `FakeNode` reproduces of the node: header names in lower case and in hyper's order (the handler's, then
  `content-length`, then `date`); both JSON-RPC envelopes with their HTTP statuses; 204 without a length for
  notifications; the 503 `Work queue depth exceeded` (connection kept) and the 401 with `connection: close`;
  404 off `/` and 405 with `allow: POST`; the token asked for on TCP only.
- What it does not: the node re-serializes `id` and sorts result keys, the fake copies `id` and sends canned
  bytes as given; the node's limits are not enforced, only their answers can be injected; no `/rest/`. Not read
  from the source: how hyper splits a reply into writes, and what it does for HTTP/1.0 and `Connection: close`
  requests (the fake closes without a header).
- Two node facts found on the way, now in `spec/07` section 4.1: the node mints `rpc.token` whenever any RPC
  listener is on, the socket alone included; and it publishes `run/health.addr` before it takes its datadir
  lock, so a second node on a held datadir replaces that file before it fails.
- What a launcher test can see with the fake binary: its argv, the names of its environment variables and its
  pid (`fake-node.started`); the datadir entries the node creates; the node's texts and exit statuses for an
  unknown conf key, a held lock and another network's datadir; and, scripted with `NodeScript` (a file in the
  node datadir written before the start), a failure at start, a late RPC, a slow exit and an exit status. It
  stops on its `stop` RPC and when a file `fake-node.stop` appears.
- What it cannot see until S10 registers a SIGTERM handler at the place marked in `fake_node_main`: SIGTERM
  ends the fake at once by the signal's default action, and the scripted exit delay and exit status do not
  apply. A test sees that and when the node was signalled, and that it was not SIGKILL; it does not see the
  launcher wait on a slow stop, or use the node's exit status after SIGTERM (LA-069).
- Both crates came out about four times the estimate: 956 and 2,007 lines of code, against about 350 and 600.

**S6 and S9: the option table and `rbw-launcher`** (in the gate: 17 spawn tests of the real binary and 24 tests
of `rbw-launcher-core`; with Core's client name the rebuilt `-help` and `-help-debug` are the release binary's
bytes. Not yet run under Core's test framework, which waits for an RPC answer.)
- The table is `crates/rbw-launcher-core/src/options_gen.rs`, written with `spec/07-options.toml` by
  `conformance/tools/gen_options.py` from `conformance/data/core-32.1/options.json` (what Core registers), the
  release binary's recorded `-help-debug` and `-help` texts and the hand-kept `spec/07-options-overlay.toml`. The
  generator stops on an option without a row, a row without an option, an owner or a disposition that is not the
  cell of `spec/07-launcher.md` section 3, and unless both help texts come out of the table byte for byte through
  a port of `FormatParagraph`.
- What makes it stale: the Rust file records the sha256 of those four inputs and `tests/options.rs` hashes them
  again, so an edit of the overlay, of `options.json` or of a recorded help text without a generator run fails
  `cargo test`. `spec/07-launcher.md` is read and compared, not hashed: editing it never stales the table, and a
  changed owner or disposition cell shows only at the next `gen_options.py --check`, which is not in
  `tools/check.sh`. Both tools find a row of section 3 by a line that starts with a backticked option name, so no
  other line of that section may start that way.
- Counts: 197 options (184 visible, 13 hidden): 73 emulated, 52 mapped, 41 accepted-no-effect, 31 refused. Of the
  mapped, 19 are plain data (`bool`, `not`, `int`, `str`, `chain`) and 33 are `later`: an explicit value is
  refused as not yet supported until S22 gives the mapping a function. The test
  `mappings_without_a_function_are_refused_as_not_yet_supported` is that list. `evaluate(args, chain)` returns
  the findings (`Refused`, `Warning`, `NodeConf`, `Emulated`); "other than Core's default" is judged with Core's
  own getter for the option's type (`spec/07-launcher.md` LA-041).
- The start sequence, `run(argv, home, hooks, children) -> u8` in `start.rs`:
  1. umask 077.
  2. `parse_parameters`.
  3. `init_config_dirs`, with the signet challenge check where Core builds its chain parameters.
  4. `settings.json` is read without a lock, to learn whether it asks for help or version.
  5. The loose-token check over the raw arguments.
  6. Help and version print and exit 0: nothing is written and no lock is taken.
  7. The lock on `<net>/.lock`, earlier than Core takes it (LA-004).
  8. `init_settings` under the lock: the second reading is the one used, logged and written back.
  9. `-server` is soft-set.
  10. The logging options are read and the version line is logged.
  11. Core's warnings for removed options, the section-only errors, the testnet3 line, the unknown sections;
      then the disposition engine (a refusal ends the start); `blocks/` and its lock; `-debug`,
      `-debugexclude`, `-loglevel`.
  12. The pid file, then `debug.log` is opened and the lines kept so far are written, then Core's first lines
      and the argument log.
  13. The seam, `Children::run(&mut StartContext) -> Result<(), Vec<u8>>`.
  14. `Shutdown in progress...`, the pid file removed, `Shutdown done`; the locks go with the process.
- The seam: `StartContext` gives `args`, `chain` (the one `init_config_dirs` selected), `datadir_net`, `findings`
  (the node conf lines and the owners of the emulated options) and `log(level, bytes)`. `Ok(())` means shutdown
  was asked for and the children are gone: exit 0. `Err(text)` is an init error: `Error: <text>` on stderr, exit
  1. Either way the launcher removes the pid file itself. The product passes `NoChildren`, which logs one line.
  S10 puts the node there and S14 the edge; the launcher's own standard input is used for nothing, since a
  child's control channel is the child's standard input.
- `Hooks` (D14) has `client_name()`, `version()`, `core_version()` and `now()`; `ProductHooks` is zero-sized. A
  binary is `launcher_main(&hooks, &mut children)`; a difference of the conformance build becomes a method.
- `output.rs` is the only code that names `std::io::stdout` and `stderr`, with `write_all`, never `print!`, which
  panics on a closed stream. It guarantees that a `SENSITIVE` value is masked in the three places where Core
  prints it and in the two errors that quote a whole argument or line (LA-027), and it searches every byte for
  stdout, stderr and the log file for the collected `SENSITIVE` values and writes `****` in their place. That
  last check has two limits: a value shorter than 8 bytes is not searched for, and neither is one that is part
  of an option name or is `bitcoind` (`rpcpassword=password` would turn every `rpcpassword` into `rpc****`). The
  help and version texts are constants and are printed unsearched. The one environment variable read is `HOME`,
  in `home_from_environment()`.
- Tests keep a launcher running with the example `crates/rbw-launcher/examples/hold.rs`: the real start sequence
  with a `Children` that waits until a file `rbw-hold-release` appears in the net datadir, or fails as a child
  would on `rbw-hold-fail`. Cargo builds a package's examples with its integration tests, and `tests/spawn.rs`
  finds it beside the test binaries. From S10 on the fake node can stand there instead.
- Covered of Core's functional tests, as far as a launcher without children can be, each assertion quoted by
  file and line in `tests/spawn.rs`: `feature_help.py` whole; the init errors, section rules, early log lines and
  argument log of `feature_config_args.py`; the errors and the warning of `feature_includeconf.py`; the file
  names and option errors of `feature_logging.py`; the datadir lock of `feature_filelock.py`;
  `feature_settings.py` but its wallet part; `feature_posix_fs_permissions.py`. Waiting for S10 and S14: whatever
  goes through RPC (`feature_shutdown.py`, the `logging` and `getnetworkinfo` calls), and every start under the
  framework itself, whose `bitcoin.conf` has `connect=0`, refused by the product and mapped by the conformance
  build. `feature_uacomment.py` waits for S22, and the default-datadir case of `feature_config_args.py` expects
  `~/.bitcoin`.
- `rustix` 1.1.6 (features `fs`, `process`) is the fcntl lock and umask. Into the binary link `rustix`,
  `bitflags` and `linux-raw-sys`, which is `deps/rbw-launcher.allow`; `errno`, `libc`, `windows-sys` and
  `windows-link` are in `Cargo.lock` for other targets only.
- Unproven: that the fcntl lock holds across guests, or between a guest and its host, when the datadir is on
  virtiofs. The spawn tests prove it between processes of one guest. `probe:lock-interop` against a real
  `bitcoind` is still owed.
- Not built yet is listed in `spec/07-launcher.md` section 3.9: parameter interaction, `-daemon`, rate limiting
  among them. `XDG_DATA_HOME` is not read yet (LA-100): S10 owes it.

**S11 `rbw-edge`: the server loop** (26 unit tests and 30 spawn tests in the gate: 18 on the real binary, 12 on
the example `rbw-edge-test-handlers`, the same `main` with handlers registered through the hooks. Nothing was run
against Core itself, the real `interface_http.py` or stock `bitcoin-cli`.)
- The crates are `rbw-edge-core` (the library) and `rbw-edge` (a `main` of one line): a port of `HTTPServer`,
  `HTTPRemoteClient`, the dispatch and the thread pool, function by function, in D23's shape. The socket thread
  waits at most 50 ms, then per client sends, reads at most 64 KiB and tries once to take a request, then
  accepts, then drops; `-rpcthreads` workers run the handlers; the main thread reads the control channel. Core
  has no wake-up for its socket thread and its workers write their own replies
  (`core:src/httpserver.cpp:645-651`): after a worker's reply, a close, the next pipelined request and the rest
  of a large reply each wait up to one turn. Kept as Core has it.
- Locks: per client `conn` (the `rbw_http::Connection`) and `send` (the send buffer and its flag), the pool's
  queue lock, and the server's `rejecting`, held during one dispatch. `rejecting` first, then any one of the
  other three; no two of those three together.
- S12: implement `Handler` (`fn handle(&self, req: &mut HttpRequest, path: &[u8]) -> Result<(), HandlerError>`)
  and register it with `Handlers::register(prefix, exact_match, handler)` in `Server::init` (`server.rs`), before
  the hooks register theirs: the first registered match wins. A handler runs on a worker, may block, and has to
  reply (`write_header`, `write_reply`) before it returns; there is no way to reply later from another thread. An
  `Err`, a panic and a return without a reply all become Core's 500, and a second reply is ignored.
  `HttpRequest::peer()` is Core's `GetPeer().ToStringAddrPort()`, `log()` is the log and `Category::Rpc` the
  category of S12's lines. `serve` in `lib.rs` drops the configuration once the listeners are bound: S12 takes
  the credentials, the cookie and the whitelists out of it there, before the drop.
- S10: a child's stderr is one line per message, `<category> <level> <message>`, the message escaped as Core
  escapes, and never anything else (`spec/07` LA-214; the crate docs of `rbw-edge-core`). Also LA-215 (a process
  group per child: the edge cannot ignore a signal), LA-216 (the stop can take 30 s; the exit statuses) and
  LA-217 (the build identity is the package version today). The launcher resolves the bind addresses and writes
  the warnings about `-rpcbind` and `-rpcallowip` (`spec/01` TR-001); the edge's `init_error` text is `Unable to
  start HTTP server. See debug log for details.`
- The product binary today: hello, configuration, binds, `listeners_bound`, then Core's HTTP layer with no
  handler: 404 for every readable request, 405 for an unknown method, 400 and 413, with Core's persistence,
  limits, idle timeout, connection cap and log lines, until `shutdown` or the end of the channel. With no bind
  address (`-server=0`) it serves nothing and waits.
- Of `interface_http.py`, covered with a 404 or a test handler in place of the JSON-RPC answer: the three
  persistence checks, socket exclusivity, the size limits, pipelining with and without a bad second request,
  chunked bodies, both idle-timeout checks, the five unknown methods, path traversal, smuggling, duplicate
  `Content-Length`, the NUL byte, bad versions, whitespace in headers, the connection limit and both throttles;
  the three grepped log lines are asserted with their whole text. Waiting: for S12 the three authentication
  checks, the GET on `/` and the `method=` log lines; for S13 the JSON results; for S24 the `/rest/` requests. Of
  `httpserver_tests.cpp`: `http_server_socket_tests` (the reply compared byte for byte) and
  `http_server_rejects_disallowed_client_before_read` run over real sockets; `http_socket_error_tests` is not
  ported as written (it needs a mock socket), and its paths run in the large-reply test.
- Memory before authentication, per connection: about 72 KiB of receive buffer, a body of at most 32 MiB (up to
  twice that reserved), and a send buffer that takes no new reply once more than 32 MiB wait. In total
  `-rpcmaxconnections` of these (16: about 512 MiB of bodies), one request per connection with the workers,
  `-rpcthreads` and two more threads (`spec/06` SE-073). From S12 on the send side depends on the largest reply a
  handler makes.
- Two deliberate differences from Core, both where its loop spins: the listeners leave the wait-set once
  accepting has stopped, and for one turn after an `accept` that failed (`spec/01` TR-012).
- No test reaches: a failed `accept` and the pause after it, a socket that refuses non-blocking mode, a thread
  the system refuses at start, a failing `poll`, a write that fails (`Error sending HTTP response data`), the 503
  `Request rejected during server shutdown` (unreachable in Core's sequence too), the guard that ends the process
  when the socket thread fails, the effect of `IPV6_V6ONLY` on a bind to `::`, the branch for a machine without
  `::1`, and the product's 30 s wait itself (the test build's 2 s ran). The tests that depend on time (the idle
  timeout, the stop, both throttles, the work queue) have run twice, green both times; that is all that is known
  about their steadiness.
- `rustix` 1.1.6 with `event` (`poll`) and `net` (socket, the options before bind, bind and listen as separate
  calls) is the edge's one direct third-party crate; `deps/rbw-edge.allow` is its budget. It came out at 1,500
  lines of code without comments and tests, 2,239 with the doc comments.
