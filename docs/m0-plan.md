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
   (`core:src/bitcoin-cli.cpp:518-519`). The node reports 190000 and the owner decided not to rewrite it. See D7.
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
 ├─ rbitcoin-node --conf …     managed mode only; stock; cleared environment; own process group; parent-death signal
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
| S18 | E | `rbw-worker`, `rbw-util` | worker protocol and runtime, edge routing, `validateaddress`, `verifymessage`, `signmessagewithprivkey` | Core's `key_io_valid.json`, `key_io_invalid.json` |
| S19 | C | `rbw-keys`, `rbw-util` | WIF, low-R ECDSA, legacy and segwit v0 sighash, `createrawtransaction`; `signrawtransactionwithkey` and `combinerawtransaction` with the signing of S31 and S33 | `sighash.json` |
| S20 | C | `rbw-descriptor`, `rbw-util` | checksum, the simple descriptor forms, `createmultisig`, `deriveaddresses` (slice) | matching `descriptor_tests.cpp` cases |
| S21 | E | `rbw-util`, `rbw-chain` | `scantxoutset` by block scan, `gettxoutproof`, `verifytxoutproof`, `syncwithvalidationinterfacequeue` | `pmt_tests`, `merkleblock_tests` vectors |
| S22 | L | `rbw-launcher` | the remaining option dispositions and Core's value checks | one test per refused and mapped row |
| S23 | L | launcher, conformance bin | `-startupnotify`, `-shutdownnotify`, `-blocknotify`, `-alertnotify` (built); signet magic line; node-log mapper | Core's substitution bytes; all map rules compile |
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
| S31 | `rbw-sign`, `rbw-keys`, `rbw-util` | signing for legacy, segwit v0 and taproot, MuSig2, `signrawtransactionwithkey`, `combinerawtransaction` (message sign and verify came with S18) | `bip341_wallet_vectors.json`, `script_tests.json` |
| S32 | `rbw-psbt` | v0 and v2 model, parse, serialize | `rpc_psbt.json` |
| S33 | `rbw-psbt`, `rbw-sign` | merge, sign input, finalize, analyze | `psbt_tests.cpp` cases, `rpc_psbt.json` |
| S34 | `rbw-util` | `createpsbt`, `converttopsbt`, `decodepsbt`, `combinepsbt`, `joinpsbts`, `finalizepsbt` | `rpc_psbt.json` roles |
| S35 | `rbw-util` | `analyzepsbt`, `utxoupdatepsbt`, `descriptorprocesspsbt` | same |
| S36 | harness | descriptor and PSBT differential against the Core binary, fuzz wiring | gate run |
| S37 | `rbw-util` | `getdescriptoractivity` and `scanblocks` | gate run |

**Gate G-c = M0's exit:** Core v32.1 `rpc_deriveaddresses`, `rpc_getdescriptorinfo`,
`rpc_signrawtransactionwithkey`, `rpc_signmessagewithprivkey`; the `rpc_psbt.json` vectors through the RPCs; both
differentials; fuzz targets running; G-a and G-b still green.

A port of Core's script interpreter (`rbw-script`) is needed at G-c: `signrawtransactionwithkey` runs `VerifyScript`
on every input it signed, and reports what fails, as `SignTransaction` does in Core. M1 needs it for every signature.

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
| E9 | A node built from another commit can report the same version (`0.9.99` was a month of commits) | the lab pins the commit; the key table is diffed at every pin bump |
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
- S16 to S18: `00-overview.md` and `06-security.md` (landed with S18: `rbw-util` in the picture, the process table
  and the confinement table; the edge's filesystem access is already down to the node's token file, with S8);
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
  needs a test configuration with the external signer off and ZMQ on. Since the external signer (`docs/m1-plan.md`
  section 8) `enumeratesigners` is `rbw-util`'s and always listed: the profile `zmq-rpc` has both on. Once the configuration says the wallet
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
  stays expected-fail; `dump_arg_map(served)` takes the predicate either way. (Decided 2026-12-23: not filtered, but
  for the wallet's methods where there is no wallet; TR-073.)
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
  number under D22. Since S18 they are passed over the control channel, through `rustix` (`spec/06` SE-023).
- How another crate gets the fake node as a process: the dev-dependency `rbw-testkit` (which changes
  `Cargo.lock`), and a file `examples/<package>-fake-node.rs` whose `main` is `rbw_testkit::fake_node_main()`.
  Its tests call `fake_node_binary!()`, then `install_fake_node`. Cargo builds a tested package's examples
  before any test runs, which is what makes this work under `-p <crate>` in a fresh checkout. The trap:
  `cargo test -p <crate> --test <name>` builds no examples, so add `--example <package>-fake-node`, and an
  example left from an older build is used without a word. Proved inside `rbw-testkit` with an example of its
  own, and since S10 from a second crate: `crates/rbw-launcher/examples/rbw-launcher-fake-node.rs`.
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
- Since S10 the fake handles the node's five stop signals (SIGTERM, SIGINT, SIGHUP, SIGUSR1, SIGUSR2) through
  `signal-hook`: each is an orderly stop with the scripted exit delay and exit status, the listeners up until
  the end. It notes in `fake-node.stopped` why it stopped (`reason signal 15`, `reason stop file`, `reason rpc
  stop`) and, after the delay, `exit <status>`; a fake that is killed notes nothing. So a test sees which
  signal reached the node, that the launcher waited on a slow stop, and what it made of the exit status after
  SIGTERM (LA-069). `rbw-testkit` stays out of every product binary: `deps/rbw-launcher.allow` has no line for
  it.
- Both crates came out about four times the estimate: 956 and 2,007 lines of code, against about 350 and 600.

**S6 and S9: the option table and `rbw-launcher`** (in the gate: 17 spawn tests of the start sequence and 24 tests
of `rbw-launcher-core`; with Core's client name the rebuilt `-help` and `-help-debug` are the release binary's
bytes. Not yet run under Core's test framework, which waits for an RPC answer. Since S10 the product goes on
to start a node, so the 17 run the example `start-only`, which is the product's `launcher_main` with
`NoChildren`; the product binary itself is the S10 paragraph's.)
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
- The start sequence, `run(argv, environment, hooks, children) -> u8` in `start.rs`:
  1. umask 077.
  2. `parse_parameters`.
  3. `init_config_dirs`, with the signet challenge check where Core builds its chain parameters.
  4. `settings.json` is read without a lock, to learn whether it asks for help or version.
  5. The loose-token check over the raw arguments.
  6. Help and version print and exit 0: nothing is written and no lock is taken.
  7. The lock on `<net>/.lock`, earlier than Core takes it (LA-004).
  8. `init_settings` under the lock: the second reading is the one used, logged and written back.
  9. `-server` is soft-set.
  10. The logging options are read and the version line is logged. Since S10 the signal handlers go in here,
      where Core registers its own: before the pid file, so that a SIGTERM never leaves one behind.
  11. Core's warnings for removed options, the section-only errors, the testnet3 line, the unknown sections;
      then the disposition engine (a refusal ends the start); `blocks/` and its lock; `-debug`,
      `-debugexclude`, `-loglevel`.
  12. The pid file, then `debug.log` is opened and the lines kept so far are written, then Core's first lines
      and the argument log.
  13. The seam, `Children::run(&mut StartContext) -> Result<(), Vec<u8>>`.
  14. `Shutdown in progress...`, then the seam's second method, `Children::stop(&mut StartContext)`, then the
      pid file removed, then `Shutdown done`; the locks go with the process. Since S10 the children are
      stopped between Core's two lines, as Core stops its own services between them.
- The seam: `StartContext` gives `args`, `chain` (the one `init_config_dirs` selected), `datadir_net`, `findings`
  (the node conf lines and the owners of the emulated options) and `log(level, bytes)`; since S10 also
  `client_name`, `runtime_dir` (`XDG_RUNTIME_DIR`), `shrink_logs` (`-shrinkdebugfile` as it applies), `signals`
  (`stop_requested()`, `take_reopen()`), `init_error(bytes)` for an error printed before the one a method
  returns, and `reopen_log()` for SIGHUP. `run` returns when shutdown is to begin: `Ok(())` when it was asked
  for, `Err(text)` for an init error or a failure while running, printed as `Error: <text>` on stderr. What it
  started may still run then: `stop` is called next, either way, and returns when everything is gone; its
  `Err(text)` is printed the same way. The exit status is 0 only if both returned `Ok`. The launcher removes
  the pid file itself. The product passes `ManagedNode` (the S10 paragraph); `NoChildren`, which logs one line
  and has the default `stop` that does nothing, is what the tests of the start sequence run. S14 adds the
  edge; the launcher's own standard input is used for nothing, since a child's control channel is the child's
  standard input.
- `Hooks` (D14) has `client_name()`, `version()`, `core_version()` and `now()`; `ProductHooks` is zero-sized. A
  binary is `launcher_main(&hooks, &mut children)`; a difference of the conformance build becomes a method.
- `output.rs` is the only code that names `std::io::stdout` and `stderr`, with `write_all`, never `print!`, which
  panics on a closed stream. It guarantees that a `SENSITIVE` value is masked in the three places where Core
  prints it and in the two errors that quote a whole argument or line (LA-027), and it searches every byte for
  stdout, stderr and the log file for the collected `SENSITIVE` values and writes `****` in their place. That
  last check has two limits: a value shorter than 8 bytes is not searched for, and neither is one that is part
  of an option name or is `bitcoind` (`rpcpassword=password` would turn every `rpcpassword` into `rpc****`). The
  help and version texts are constants and are printed unsearched. Three environment variables are read,
  `HOME`, `XDG_DATA_HOME` and `XDG_RUNTIME_DIR`, in one function, `Environment::from_process()`; `run` takes the
  `Environment`, so a test can hand it another (`home_from_environment()` is gone).
- Tests keep a launcher running with the example `crates/rbw-launcher/examples/hold.rs`: the real start sequence
  with a `Children` that waits until a file `rbw-hold-release` appears in the net datadir, or fails as a child
  would on `rbw-hold-fail`. Cargo builds a package's examples with its integration tests, and `tests/spawn.rs`
  finds it beside the test binaries. Since S10 it also returns when a signal asks for shutdown, and the runs
  that have to end by themselves use the example `start-only` (above).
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
  `bitflags` and `linux-raw-sys`, and since S10 `signal-hook`, `signal-hook-registry`, `libc` and `errno` (the
  S10 paragraph), which is `deps/rbw-launcher.allow`; `windows-sys` and `windows-link` are in `Cargo.lock` for
  other targets only.
- Unproven: that the fcntl lock holds across guests, or between a guest and its host, when the datadir is on
  virtiofs. The spawn tests prove it between processes of one guest. `probe:lock-interop` against a real
  `bitcoind` is still owed.
- Not built yet is listed in `spec/07-launcher.md` section 3.9: parameter interaction, `-daemon`, rate limiting
  among them. `XDG_DATA_HOME` is read since S10 (LA-100).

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

**S10: the launcher and the node** (in the gate: 25 spawn tests of the product binary against the fake node,
`crates/rbw-launcher/tests/node.rs`, and 26 unit tests in `rbw-launcher-core`. The fake follows the node by
reading; nothing here has run against a real `rbitcoin-node` or under Core's test framework.)
- The product's `Children` is `ManagedNode` (`managed.rs`; `spec/07-launcher.md` section 4.2). Its sequence:
  1. The node binary: `-rbwnodebin`, else `rbitcoin-node` beside the launcher's own executable. `PATH` is never
     searched.
  2. `<node> --version`, 10 s at most, one line `rbitcoin-node <version>`; the version picks the key table
     (LA-060). One release is supported: 0.10.5 at `05e86055e`.
  3. `<net datadir>/rbitcoin/` is created 0700, or refused when it exists with access for others; the socket's
     place; `rbw-node.conf` (LA-061, LA-063, LA-065).
  4. A test-bind of the TCP addresses written into the conf (LA-072): today `rpc_listen` alone.
  5. `rbitcoin/node.log` is cut down by `-shrinkdebugfile`'s rule and handed to the node as its standard output
     and standard error; the node is started through the shim (LA-066, LA-062, LA-070).
  6. The wait for a new `run/health.addr` and the first 200 from `/healthz`, 60 s at most (LA-064, LA-067):
     the node is up, and `ManagedNode::link()` gives its socket and health address.
  7. The watch, every 25 ms: SIGHUP reopens `debug.log` as Core does, at the next line; SIGTERM or SIGINT
     ends the watch; the node's exit is an error (LA-068). Every 10 s `/healthz` is asked and a change logged.
  8. `Children::stop`: one SIGTERM to the node and a wait with no deadline, logged every 10 s with the node's
     `/progress` (LA-069); the cookie's place, empty until S14; the socket directory. Then the start
     sequence removes the pid file.
- No thread and no lock. Everything runs on the main thread; the handlers of `signal-hook` set flags that the
  loops read. That thread is also the one the node's parent-death signal follows, which is the forking
  THREAD's end, not the process's (`prctl(2)`): whoever adds a thread must keep the node's start on a thread
  that lives as long as the launcher. The blocking calls are bounded: a health request 2 s, the version
  probe 10 s.
- Decided on the way, each a rule of `spec/07-launcher.md` now. The node gets `node.log` itself, not a pipe: it
  prints errors with `eprintln!`, which panics on a broken pipe, and a pipe would break in the very case the
  parent-death signal is for; its `Error:` lines are read back from the file when it has exited (LA-066). Once
  shutdown is requested, how the node ends is `stop`'s to judge, not an unexpected exit: a service manager
  signals every process of a unit at once (LA-069). A node that is ended by our SIGTERM itself, before it had
  a handler, counts as stopped, and a stop that is asked for before the node is up is exit 0 with Core's
  `Shutdown requested. Exiting.` (LA-008). The node's `PATH` is a constant, not the launcher's own (LA-062).
  The version probe is the one thing that is ever killed with SIGKILL, when it does not finish.
- The error texts are in the tests, one assertion each, not repeated here: the node binary and its version
  (`a_node_binary_that_is_missing_or_not_the_supported_release_is_refused`,
  `a_node_binary_that_hangs_on_version_is_given_up_on_and_killed`), the conf values
  (`a_value_the_conf_file_cannot_hold_and_a_refused_option_never_start_the_node` and the unit tests of
  `node_conf.rs`), the node datadir's mode, the TCP port, a node that fails at start, exits later, is killed, or
  does not stop cleanly. Every one is `Error: <text>` on stderr, `[error] <text>` in `debug.log`, exit status 1.
  A line of the node that starts with `Error:` is relayed first as `Error: rbitcoin-node: <text>`.
- `rbw-node.conf` of a default regtest start: a comment line, then `datadir`, `network`, `rpc`, `health_listen`.
  Added when they apply: `rpc_socket` (long path), `rpc_listen` (`-rbwnoderpcport`), then one line per data
  mapping in the table's order. A value must be valid UTF-8 without CR, LF or NUL, must not begin or end with
  white space and must fit its key's type, because the node reads the file as UTF-8 and trims; the error never
  shows the value. Mode 0600, a new temporary file renamed into place. `alert_notify` and `startup_notify`
  have no type in the table and so cannot be written.
- The key table: `conformance/data/rbitcoin-05e86055e/conf-keys.txt` is generated by
  `conformance/tools/gen_node_keys.py --node <rbitcoin checkout>` from the arms of `apply_kv` (117 keys);
  `launcher-keys.txt` beside it is hand-kept, the 20 keys the launcher writes with their types. `--check`
  without `--node` is in `tools/check.sh`; with `--node` it is the optional second argument of
  `conformance/differential/run-all.sh`. Tests hold the fake node's key list and every key the launcher can
  emit against the table. A pin bump regenerates the file and reviews the diff.
- The socket: up to 107 bytes the node's default `<node datadir>/rpc.sock`. Beyond that, which Core's test
  runner reaches, a directory `rbw-<launcher pid>-<8 hex digits>` made with `mkdir`, mode 0700, under
  `XDG_RUNTIME_DIR` when that is absolute and the path fits, else under `/tmp`; `rpc_socket` points into it. It
  is removed at shutdown, the socket first, never recursively. A launcher killed with SIGKILL leaves it.
- The shim: `PR_SET_PDEATHSIG` has to be set in the child between `fork` and `exec`, and `pre_exec` is
  `unsafe`. So the launcher starts itself (`/proc/self/exe`) with `argv[0]` `rbw-launcher/node-shim/`, a name
  no option reaches and no file can have; the shim sets the signal with `rustix`, requires that its parent is
  still the process named in its arguments (the race of `prctl(2)`) and that this parent runs the same
  executable file (`/proc/<pid>/exe`), and then replaces itself with the node through the safe
  `CommandExt::exec`. Anything else is refused with one `Error:` line in `node.log`.
- `exec.rs` is the only module that makes a `Command`. Its one constructor gives every child a cleared
  environment with a constant `PATH`, a process group of its own (a terminal's Ctrl-C reaches the launcher
  alone) and `/dev/null` as standard input. S14's children go through it; the control socket replaces the
  standard input.
- What S14 builds on. `ManagedNode::start(&mut StartContext) -> Result<bool, _>` is steps 1 to 6 (`false`:
  shutdown was asked for first); `link()` gives `NodeLink { rpc_socket, health }` for `edge_config`;
  `watch(&mut StartContext) -> Result<bool, _>` is one look of step 7, to be called every `ManagedNode::POLL`;
  `Children::stop` is step 8. S14 writes a `Children` of its own that owns a `ManagedNode`: start the node,
  start the edge, loop on `watch` beside the edge's own polling, and in `stop` the edge first, then the node.
  What it has to add or decide:
  - how the launcher reads a child's control channel and stderr pipe with no thread today: threads (then see
    the parent-death note above) or reads that do not block, in the same loop;
  - a way to tell `ManagedNode` that the edge reported `node_serving`, so that the `Error:` relay stops there
    (LA-066): today every unexpected exit relays;
  - the node's extra environment for the conformance build (`RBITCOIN_RPC_WAIT_TIP_IDLE`,
    `RBITCOIN_RPC_PACKAGE_DIALECT`): `CHILD_ENVIRONMENT` is a constant, `Hooks` has no method for it, and
    `StartContext` carries `client_name` but not the hooks;
  - the cookie: its place in `ManagedNode::stop` is a comment between the node's stop and the removal of the
    socket directory;
  - `-daemon`: the fork comes before the node, and the node's parent must be the process that stays;
  - S16: a launcher that is not dumpable cannot be recognised by the shim (LA-070).
- Dependencies: `signal-hook` `=0.4.6` (2026-10-31) without default features, for flags set by signals, in the
  launcher and in `rbw-testkit`; with it `signal-hook-registry` 1.4.8, and `libc` 0.2.191 and `errno` 0.3.15,
  which were in `Cargo.lock` already for other targets and now link. `rbw-http` links too, for the reply
  parser of the health client. `rustix` needs no new feature; `rbw-launcher-core` and `rbw-launcher` name the
  features `fs` and `process` themselves.
- Options of our own: `-rbwnodebin` and `-rbwnoderpcport` are registered, hidden. The help's `-rbw` group and
  the other options of `spec/07-launcher.md` section 2.4 are still owed (section 3.9).
- Found on the way, for S22: the overlay gives `-test` the node key `bip94`, and the node's key is `test`
  with the value `bip94` (`spec/07-launcher.md` section 3.9); a test holds it as the one known exception.
- Not run: a real node; Core's framework; the 60 s start limit; the log lines of the periodic `/healthz`
  polling; the bind error that is not "address in use"; the name's fallback when `/dev/urandom` cannot be
  read. `gen_node_keys.py --node` was run against the rbitcoin checkout at the pin; the edit of `run-all.sh`
  was only checked for syntax.
- **What still stops Core's `test_node.py`.** The option mappings of step S22 must therefore come before the
  first lab run of gate G-a, together with the conformance build's rows for them:
  1. The framework's own options have `later` mappings, so the product ends the start with exit status 1 and
     `Error: -<name>=<value> is not supported with rbitcoin-node: not yet supported ...`, which the framework
     reports as `bitcoind exited with status 1 during initialization`
     (`core:test/functional/test_framework/test_node.py:363-370`). They are `-bind`, added to every listening
     node (`test_node.py:260-261`), and `-uacomment` (`:149`) on the command line, and `port`,
     `listenonion=0`, `peertimeout` and `connect=0` in the `bitcoin.conf` it writes
     (`core:test/functional/test_framework/util.py:533`, `:545`, `:550`, `:557`). The first in the table's
     order is the one reported: `-bind`. `connect=0` stays refused in the product by decision (`spec/07` D21)
     and is the conformance build's to map.
  2. There is no RPC endpoint and no `.cookie`: `wait_for_rpc_connection` would look for credentials and call
     `getblockcount` four times a second until its timeout (`test_node.py:351-420`). That is the edge and
     step S14.
  3. `stop_node` stops a node with the `stop` RPC (`test_node.py:496-510`). A SIGTERM already ends the
     launcher as the framework wants a stop to end, exit status 0 and an empty stderr (`:516-545`).
  4. The framework waits 60 s for the exit (`test_node.py:46`, `:557-560`). The launcher waits for the node
     with no deadline, and a real node that is stopped in the middle of catch-up is said to take 40 to 125 s
     (risk E6).

**S12 and S13: the edge's JSON-RPC layer and the node link** (in the gate: 74 unit tests of `rbw-edge-core`, of
which 23 drive the whole JSON-RPC server without a socket, and 23 spawn tests of the real binary with the test as
its launcher, 12 without a node and 11 against `rbw_testkit::FakeNode`; 29 recorded exchanges of the 32.1 binary
come out equal in status, header set and body. Nothing ran against a real node or under Core's test framework.)
- The path of a request, `crates/rbw-edge-core/src/rpc.rs`, each step with the Core lines it ports:
  1. Anything but POST is 405, before the credentials (`core:src/httprpc.cpp:198-202`).
  2. No `Authorization` header is 401 at once; one that does not authorize is a warning with the peer, 250 ms on
     the worker, then 401 (`:203-226`; `RPCAuthorized` and `CheckUserAuthorized`, `:62-101`, in `auth.rs`).
  3. The body is scanned, not read into a tree; not JSON is `Parse error` (`:232-236`).
  4. `ExecuteHTTPRPC` (`:103-194`): the default-deny 403, then an object as one request, an array as a batch,
     anything else as `Top-level object parse error`.
  5. `JSONRPCRequest::parse` over member spans (`core:src/rpc/request.cpp:201-257`, in `envelope.rs`): id,
     version, method, Core's debug line, params. One request value lives for the whole HTTP request, which is
     where 32.1's stale id and version for an item that is no object come from.
  6. `CRPCTable::execute` (`core:src/rpc/server.cpp:859-894`): warmup, the method table of `rbw-rpc-model`, the
     route, the entry in the list of running commands, `Method::prepare`, then the method in `local.rs` or the
     link.
  7. The reply is `JSONRPCReplyObj`'s bytes and a newline (`core:src/rpc/request.cpp:56-73`), with the status of
     `JSONErrorReply` for version 1 errors and envelope errors (`core:src/httprpc.cpp:41-58`).
  8. After the reply to `stop` is written, `stop_requested`, once.
- What arrives for authentication (`rbw_ipc::EdgeConfig`): `auth`, the (user, salt, hash) entries, which are
  every `-rpcauth` value and the `-rpcuser`/`-rpcpassword` pair as the launcher salted it; and `cookie`, the
  cookie's password. The edge makes the cookie's entry itself, for `__cookie__`, as the hex of HMAC-SHA256 keyed
  with a fixed label, and has no random source (`spec/07-launcher.md` LA-212). The credentials are taken into
  `auth::Credentials`, whose `Debug` prints a count, before the server starts; the configuration is dropped
  before `listeners_bound`.
- Routing is the overlay's owner column and nine names (`rpc::route`). Answered by the edge: `help`,
  `getrpcinfo`, `stop`, `logging` (`local`; `logging` from M1) and `getopenrpcinfo`, `rpc.discover`,
  `getzmqnotifications`, `syncwithvalidationinterfacequeue` (`gapfill`; the plan had the last under S21, and what
  S21 owes it is the wallet's barrier, which has nothing to wait for before M1). Forwarded: `proxy` and `proxy-observed`, `uptime`
  among them, with no hold yet. `Method not found`, with the parameters not looked at and no place in `help`:
  `wallet`, the other 22 `gapfill` methods, `validateaddress`, `node-absent`, and `generatetodescriptor`, whose
  descriptor must not reach the node (`spec/01-transport.md` TR-080, TR-081). `/wallet/<name>` is served and its
  name decoded; nothing reads the name yet.
- The link is behind a trait, `rpc::NodeLink`: `call(&NodeCall) -> Result<Outcome, LinkFault>` and `interrupt()`.
  A `NodeCall` is the method's name from the table, the positional parameters as the JSON text of an array, and
  two flags, long poll and read-only; an `Outcome` is the bytes of a result or of an error object with its code;
  a `LinkFault` is one of seven reasons, each with its answer in `LinkFault::error`. `link::Link` is the one
  implementation, and the unit tests of `rpc` have a recording one. Its numbers are `LinkLimits`, public, with
  the product's as the default; a test build passes smaller ones through `Hooks::link_limits` (the example
  `rbw-edge-test-handlers` does). The numbers and every answer are tabled in `spec/01-transport.md` section 6.3.
- Forwarding, what is copied and what is parsed. Copied: every parameter, from the request's bytes by span
  (`scan_top` for a `params` array, `scan_members` with `plan_named_arguments` for an object), so numbers keep
  their text and strings their escapes; and from the node's reply the span of `result` or of `error`, into the
  edge's own envelope with the client's id and version. Parsed: the `id` (it is written again, as Core writes
  it); `params` as a tree, once, for `Method::prepare`, dropped before the node is asked; of the node's reply
  only its `id`, compared as bytes with the link's, and the `code` of an error. Trailing nulls are dropped but
  for `echo` and `echojson`.
- The probe (`nodeprobe`, in `link.rs`) is what makes the node "serving": `getblockchaininfo` on the link once a
  second while the node does not serve, with `chain` compared to `EdgeConfig::chain`. Until it succeeds, and
  again after a refused connection, calls for the node are `-28` and the node is not asked. It starts after
  `listeners_bound` is sent and tells the launcher with `node_serving` each time the node starts to answer.
- Tests, by kind. Unit: the header parsing and the HMAC against the `rpcauth` lines of Core's own tests; the
  envelope; the server without sockets (every case of `test_batch_requests` in `interface_rpc.py`, its status
  codes, `rpc_whitelist.py`'s users, `rpc_named_arguments.py`, `rpc_help.py`, warmup, the routing of all 176
  methods, each `LinkFault`, the overload rule); the cutting of the node's reply. Spawn, without a node
  (`tests/rpc.rs`): the three authentication checks and the 405 of `interface_http.py`, `rpc_users.py`, the log
  lines, `stop` with `stop_requested` seen on the launcher's end. Spawn, with the fake node on a unix socket and
  on TCP with a token (`tests/node.rs`): the request as the node gets it; every fault of the fake; the pool, the
  budget, the probe; a batch of 1,000, a result of 20 MiB; `feature_shutdown.py`'s waiting call. Each test that
  mirrors an assertion of Core's names its file and line.
- The recorded exchanges that match (`results.json`, `transport`): without a node `noauth`, `badauth`,
  `get_root`, `put_root`, `post_other_path`, `v11_ok_raw`, `v1_unknown_method`, `v2_unknown_method`,
  `v1_type_error`, `v2_type_error`, `parse_error`, `empty_body`, `top_level_string`, `batch_empty`,
  `batch_non_object`, `named_unknown_key`; with the fake node `v1_ok_raw`, `v2_ok_raw`, `v1_range_error`,
  `v2_range_error`, `batch_v1_mixed`, `batch_v2_mixed`, `v2_notification`, `v1_no_id`, `named_ok`,
  `named_args_mix`, `params_null`, `params_missing`, `string_id_echo`. The wallet exchanges do not match and are
  not meant to before M1: the record is of a wallet-enabled build, which answers -18 where the edge answers
  `Method not found`.
- Not run: anything against a real `rbitcoin-node` (the fake follows its source); Core's Python tests; the
  product values of the link's numbers, which the tests reach through small ones while a unit test pins the
  constants; `-logips` beyond one spawn test. Read, not run: that the node's `echo` keeps trailing nulls, and
  every Core behaviour cited.
- Two things the gate found. The 20 MiB test had its expected length wrong by one. And the warmup ended after
  `listeners_bound` was written: a client that connected at once could get `-28`, which one spawn test met as
  HTTP 500 in one run; the warmup now ends before the message is sent (`spec/01-transport.md` TR-070).
- For S14, the launcher's side. Build `EdgeConfig` at protocol 2 (`rbw-ipc`'s `PROTOCOL_VERSION`): the two new
  fields are `log_path`, the debug log's path as Core's `getrpcinfo` reports it, and `log_ips`. Send the cookie's
  password in `cookie` and the other credentials as salted entries. Write the cookie file when `listeners_bound`
  is read, never before. Take `node_serving`, which never comes before `listeners_bound` and can come more than
  once, as "the node serves now". Start the shutdown on `stop_requested`, which comes at most once and after the
  reply is written, and send `shutdown`: the edge then answers a waiting `waitfornewblock` from the node's tip,
  so the node has to be still running at that point (LA-010's order). Log Core's lines about which credentials
  are in use: the edge cannot.
- For S18 and S24. S18 changes `rpc::route`: `validateaddress` and the `gapfill` methods go from
  `Route::NotFound` to a route of their own to `rbw-util`, unparsed; they then join `help` and the OpenRPC
  document through `rpc::served` with no other change. S24 has two places: `LinkFault::error`, where the text of
  `-28` gets the phase and stage of `/progress` (`EdgeConfig::node_health` is not read yet), and
  `Hooks::register_handlers` or a registration beside `start_http_rpc` for `/rest/`, with `Link` as the client.
  The descriptor conversion of S30 replaces `rpc::carries_descriptor` and the `NotFound` of
  `generatetodescriptor`.
- Also changed: `rbw-ipc` (`edge_config` gained `log_path` and `log_ips`; protocol 2). `bitcoin_hashes` 1.2.0 is
  now a normal dependency of the edge, with no feature on, for the HMAC; it and the two crates it pulls in are
  CC0-1.0, with one licence exception each in `deny.toml`. Sizes: about 1,400 lines of source without tests for
  S12 and 1,000 for S13; with their tests each is over the 1,500 lines section 3 allows a step (about 4,500 and
  2,500 lines added).
- Open, and written into the specs with this step: `getopenrpcinfo true` is refused until the hidden half of the
  document is recorded; a batch's reply is cut at 256 MiB, which Core does not do; an unexpected reply of the
  node is answered and not yet logged; a call that is no long poll is not given up when the edge stops; the
  read-only methods are a list in `rpc.rs` until the matrix has a column.

**S22: every option mapping** (in the gate, green on one run: 23 tests in `rbw-launcher-core/tests/mappings.rs`, 6
unit tests in `mappings.rs`, 5 more spawn tests in `rbw-launcher/tests/node.rs` (30 there), one more each in
`managed.rs`, `node_conf.rs` and `node_keys.rs`; `tests/options.rs` replaced
`mappings_without_a_function_are_refused_as_not_yet_supported` with `every_mapping_that_is_a_function_has_one` and
gained `what_the_node_does_anyway_is_not_warned_about`. All against the fake node: nothing ran against Core, the
real node or Core's test framework.)
- How a mapping is found and called. `conversion = "fn"` in the overlay (it replaced `later`) marks the 33 rows
  whose mapping is a function; `function = "..."` says what it does that data cannot. `evaluate_option` hands
  such a row to `mappings::run(id, ctx)`, which finds the function by the mapping's id in the `match` of
  `function()` in `crates/rbw-launcher-core/src/mappings.rs` and calls it with `Ctx { args, chain, row }`: the
  arguments after parameter interaction, the chain `init_config_dirs` selected, the row. It runs at every start,
  set or not. It makes Core's check with Core's text (`Verdict::Invalid`), then the row's refusal
  (`Verdict::Refused`), then the `NodeConf` lines; `Verdict::CoreWarning` is a warning of Core's (stderr and the
  log), `Verdict::Warning` one of ours (the log only, D9). Options that act together share a reader, `net()` for
  the listeners and `proxies()` for the two proxies, and each node key is written by one function. An id with no
  function would be refused; `every_mapping_that_is_a_function_has_one` keeps that from shipping. `-asmap` is the
  one function that looks outside, at its file.
- `evaluate_with(args, chain, overrides)` is `evaluate` with each option's verdicts shown first to
  `overrides: Overrides<'_>`, which is `&dyn Fn(&'static OptionRow, &[Verdict]) -> Option<Vec<Verdict>>`; `None`
  keeps the product's. `evaluate` passes `|_, _| None`; the start sequence passes
  `Hooks::conformance_verdicts(option, args, product)`, whose default is `None` (`spec/07` LA-144). The caller
  stopped at the first `Refused` or `Invalid` in table order; since 2026-12-22 it gives Core's errors and warnings
  in the order of Core's start and a refusal after them (`crates/rbw-launcher-core/src/order.rs`, LA-041).
- Overlay keys added: `fn` and `function`; `node_does` (`-txindex = true`, `-natpmp = false`), the value the node
  acts as, accepted without a warning while the other one, given explicitly, is warned; `node_follows`
  (`-fixedseeds` follows `-dnsseed`), where a value equal to the followed option's is not warned; `silent` also on
  `-rpcdoccheck`. The eight refused rows that had none got a `reason`. `launcher-keys.txt` gained 30 keys;
  `gen_node_keys.py --check` counts 116 conf keys of the node, 50 written by the launcher.
- Counts: 197 options (184 visible, 13 hidden): 73 emulated, 52 mapped, 41 accepted-no-effect, 31 refused. Of the
  mapped, 19 are data and 33 functions; 8 rows say `mapped / refused`, and 14 more refuse a case the row names
  while their cell stays `mapped`. 7 accepted-no-effect rows are silent: the six GUI-only options and
  `-rpcdoccheck`.
- Also built: parameter interaction (`interaction.rs`, `spec/07` LA-047), made and logged right after the version
  line, the wallet's share there too, where Core makes it later; the deployment checks at chain selection
  (`mappings::check_deployment_args` from `start.rs`'s `check_chain_params`, LA-049); Core's bad-port warning
  (LA-048); the bind test before the node starts (`rehearse_binds` in `managed.rs`, LA-072).
- The framework's default start, line by line (`core:test/functional/test_framework/util.py:520-575`):
  `regtest=1` and `[regtest]` (`:530`, `:532`) → `network=regtest`; `port=P` (`:533`) → the port of the `listen`
  line; `rpcport`, `rpcservertimeout=99000`, `rpcthreads=2`, `server=1` (`:534-540`) → the edge's, emulated;
  `rpcdoccheck=1` (`:537`) → silent; `fallbackfee=0.0002`, `keypool=1`, `unsafesqlitesync=1` (`:539`, `:541`,
  `:555`) → the wallet process's, emulated; `discover=0` (`:542`) → `no_discover=1`; `dnsseed=0` (`:543`) →
  `no_seeds=1` and the warning that it turns the fixed seeds off too; `fixedseeds=0`, `listenonion=0`,
  `natpmp=0` (`:544`, `:545`, `:552`) → nothing and no warning; `peertimeout=999999999` (`:550`) →
  `peer_timeout=999999999`; `printtoconsole=0`, `shrinkdebugfile=0` (`:551`, `:553`) → the launcher's;
  `connect=0` (`:556-557`) → refused by the product, the conformance row below; `maxconnections=76` (`:571`) →
  `max_inbound=65` and `max_outbound=8`; `par=2`, `prevoutfetchthreads=1` (`:572`, `:574`) → warned. `bind=127.0.0.1`
  (`core:test/functional/test_framework/test_framework.py:443-444`, on by default, `:114`) → `listen=127.0.0.1:P`
  and the line `parameter interaction: -bind set -> setting -listen=1`; without it `TestNode.start` adds
  `-bind=0.0.0.0:P` and `-bind=127.0.0.1:T=onion` (`core:test/functional/test_framework/test_node.py:253-261`) →
  `listen=0.0.0.0:P` and `listen=127.0.0.1:T=onion`. A test's `noban_tx_relay` adds
  `-whitelist=noban,in,out@127.0.0.1` (`core:test/functional/test_framework/test_framework.py:450-452`) →
  `net_permission=noban,in,out@127.0.0.1/32`. The command line
  (`core:test/functional/test_framework/test_node.py:144-182`): `-datadir`, `-logtimemicros`, `-debug`,
  `-debugexclude=leveldb`, `-debugexclude=rand`, `-logthreadnames`, `-logsourcelocations`, `-loglevel=trace`,
  `-nologratelimit` → the launcher's; `-uacomment=testnode<n>` → `ua_comment=testnode<n>`; `-disablewallet`
  (`uses_wallet` is false by default, `core:test/functional/test_framework/test_framework.py:127`) → no wallet
  process; `-v2transport=0` → warned, `=1` → nothing. Node 0's `rbw-node.conf` in a default test, through the
  conformance row: `datadir=<tmp>/node0/regtest/rbitcoin`, `network=regtest`, `rpc=1` (and `rpc_socket` when the path is too long for a socket), `health_listen=127.0.0.1:0`,
  `listen=127.0.0.1:P`, `no_discover=1`, `no_seeds=1`, `max_inbound=65`, `max_outbound=8`, `peer_timeout=999999999`,
  `ua_comment=testnode0`. `the_frameworks_default_start_is_served_but_for_connect_0_in_the_product` (since S14 in
  `crates/rbw-launcher/tests/edge/cases.rs`, run against both builds) starts nodes 0 and 1 that way, side by side,
  from the framework's files and arguments rebuilt in `framework_conf` and `framework_argv`, and makes its first
  call through the edge.
- The one conformance row built: `-noconnect` / `connect=0`, refused by the product (D21), `no_seeds=1` in
  conformance (`spec/07` section 8), through `Hooks::conformance_verdicts`. It writes `no_seeds=1` only while
  `-dnsseed` is still on, since `dnsseed=0` writes it already. Since S14 it is in `rbw-launcher-conformance`.
- What the join step (S14) needs: the edge's options are `Emulated` findings in `StartContext::findings`, and their
  values come from the `ArgsManager` after parameter interaction, which is also where the wallet process finds
  `-walletbroadcast=0` under `-blocksonly`; the port checks of `-rpcport` and `-rpcbind` from Core's
  `CheckHostPortOptions` (`core:src/init.cpp:1289-1299`, `:1307`) are owed there (`spec/07` section 3.9). What the
  hooks step needs: a conformance binary whose `Hooks::conformance_verdicts` answers for every option row of
  `spec/07` section 8 (`-noconnect`, `-addnode`, `-blocksdir`, `-maxmempool`, `-acceptnonstdtxn`), starting from
  the example; mainnet and the banner are not options and need hooks of their own.
- Read, not run: what the real node does with each key (read at `0e2d21f19`: its conf parser, listeners, proxies, Tor
  control connection, `peers` file and refill; `spec/07` section 4.1) and what Core checks for each option (the
  v32.1 sources). Still owed by probe: `probe:node-noseeds-peersfile`, `probe:node-dualstack-listen`,
  `probe:node-peerblockfilters`, `probe:node-cluster-size-units`, `probe:node-permission-names`,
  `probe:node-prune-toggle`. This replaces what the S6 and S9 paragraph says about `later` and about parameter
  interaction.

**S14 (the launcher starts the edge; the conformance binaries).**

- The launcher's children are `ManagedChildren` (`crates/rbw-launcher-core/src/edge.rs`, whose module documentation
  is the manual: the bring-up in seven steps, the running state, the stop, the two threads). `ManagedNode` stays the
  node's half. New modules: `edge_config.rs` (Core's RPC options to `EdgeConfig`), `netaddr.rs` (`-rpcallowip` subnets
  and the numeric addresses), `cookie.rs` (the cookie file). Product binary: `crates/rbw-launcher/src/main.rs`.
- Order: the RPC options are checked first (Core's texts, before any child), then the node up to its health listener,
  then the edge (`-rbwedgebin`, else beside the launcher's own executable), the two hellos, `edge_config`,
  `listeners_bound` or `init_error`, the cookie, Core's credential lines, `init message: Done loading`. Stop: the edge
  is sent `shutdown` and waited for without a deadline, then the node, then the cookie (only if it is still our open
  file), the socket directory, the pid file.
- What an edge sent before it exited is read before its end is judged, so an `init_error` is never lost to the exit
  that follows it (`spec/07` LA-211). A stop request that comes during the bring-up, by a signal or by the `stop`
  call, is acted on once the edge has answered, and no cookie is written then.
- `-daemon` is not built: the launcher stays in the foreground. (Built since: `spec/07` LA-003.)
- The build identity is `rbw_ipc::BUILD_IDENTITY`: `RBW_BUILD_ID` at compile time, else the package version (LA-217).
- Conformance binaries (D14): `rbw-launcher-conformance` and `rbw-edge-conformance`, with the table
  `conformance/conformance-mode.toml`. Built rows: CM-001 client name (a profile file beside the binary), CM-002 edge
  binary, CM-003 node environment, CM-004 reported version, CM-005 mainnet refused, CM-006 banner, CM-010
  `connect=0`, CM-012 `-blocksdir` (the launcher's existence check and `blocks/.lock`; retired 2026-12-23, when the
  product came to map the option), CM-013 `-maxmempool`,
  CM-014 `-acceptnonstdtxn`, CM-020 the node's log copied into `debug.log`,
  CM-023 Core's words for its lines, CM-024 the node at trace level, CM-025 a Core without the wallet, CM-026
  a second `=onion` bind as a plain listener (built 2026-12-02). Pending: CM-021 wallet log lines; CM-011
  `-addnode` was too, and was retired 2026-12-23, when the product came to take the option.
  The test `the_table_is_the_hooks_and_the_hooks_are_the_table` ties
  the table to the hooks; a row about an option names it, and the hook answers for the built ones alone.
- Separation: `tools/check-conformance-separation.py` in the gate: 9 markers absent from both product binaries and
  present in the conformance ones, and the product's sources read no environment variable but the known ones. It reads
  debug builds; the source check is a regular expression.
- Tests: `crates/rbw-launcher/tests/edge/cases.rs` runs against the product and against the conformance build (each has
  a `build` module with what its rows show); `crates/rbw-launcher/tests/node.rs` is the product's alone, with the edge
  beside it and no listener.
- Not run: the real `rbitcoin-node`, Core's Python tests (the first lab run, `conformance/harness/lab_gate.sh`). The
  framework waits 60 s for an exit (risk E6).
- First lab run (2026-12-01, at `d68abc2`, the stock node at the pin): the twelve tests of G-a on Core v32.1's tree,
  nine green (`feature_help`, `feature_includeconf`, `feature_shutdown`, `feature_uacomment`, `interface_rpc`,
  `rpc_named_arguments`, `rpc_uptime`, `rpc_whitelist`, `tool_rpcauth`). `rpc_users`: the launcher logged `init
  message: Done loading` before the node served; it now follows the first `node_serving` (LA-211). `rpc_help`: the
  listing has Core's Zmq category and the test configuration did not declare it; profile `zmq-rpc` does.
  `interface_bitcoin_cli`: green up to line 247, where it starts with `-i2psam` and no I2P router; the node exits
  there and Core retries, so it waits for the node. E6 is settled: the node's orderly stop on regtest takes under a
  second. Rows become `run` after three green runs (CF-022); each start took about 1.2 s, probably the edge's probe interval of one second.

**S17 (the blocking node client; the chain crate's first slice).**

- `crates/rbw-nodelink`: `NodeLink`, plain threads and blocking I/O, over the node's unix socket (no credential, none
  read) or TCP with the token file (`Bearer`) or a Core cookie file (`Basic`, by the node's own rule for that file). It
  uses `rbw-http`'s reply parser and `rbw-json`; a result is the bytes the node sent, untouched. Its crate
  documentation is the manual. `src/lanes.rs` is the budget: `NODE_INFLIGHT` = 4 connections (CS-080), the first one
  for barrier calls alone; no bulk call starts while a barrier call waits (CS-045); a pause after a 503 holds no
  connection; a wait call has one connection of its own outside the four, since the node holds no slot while it waits.
  `src/link.rs` is what is tried again: the edge's rules (TR-100 to TR-106), with a deadline for barrier calls and no
  limit for bulk calls on a 503. An error keeps the node's code and message; `Display` and `Debug` show the code alone.
- `crates/rbw-chain`, a library without a process yet: `Chain` (the typed queries and a 64 MiB cache of raw blocks),
  `Follower` (the last 2016 blocks, the walk of `spec/04` section 4.2, changes as disconnected and connected blocks),
  `Watcher` (the follower at the node's tip, and the events of D19: `Tip`, `Warning`, `NodeServing`, `NodeGone`,
  `WrongNetwork`). Every header, block and transaction is hashed and compared with what was asked for: up to 0.9.99 the
  node put a verbose header together from several reads without a lock, so in a reorg it could be another block's
  (0.10.5 does not: `rbitcoin:crates/rbitcoin-rpc/src/methods/chain.rs:436-468`).
- `Tip` is sent for the blocks Core runs `-blocknotify` for (`TipChange::notified`), with the node's initial block
  download flag beside it, since Core runs nothing then; `Warning` for a warning that was not among the ones read
  before. The command, the quoting and `SanitizeString` are the launcher's (S21).
- `rbw-testkit`: the fake node takes a cookie beside the token (`set_cookie`) and can end every open connection
  (`close_connections`), which with `close_listener` and `reopen_listener` is a node that goes away and comes back.
- Not built here: the `rbw-chain` process and what it says on the control channel (D22; S21 has both), the mempool (`spec/04`
  section 6), the barrier (section 7), block filters, the locator of CS-024, a check of a block's merkle root, one
  fetch for several callers of the same block, and the sharing of the edge's `link.rs` with this crate (its retry code
  is written twice). CS-002 is the genesis block and the chain's name, which two custom signets share.
- Numbers of ours, in `Limits`, `WatchLimits` and `CACHE_LIMIT`: the long poll waits 2 s (the spec's short timer),
  warnings are read after each new tip and every 30 s, a look that follows one that went well ends after 10 s, the
  cache holds 64 MiB, and the reply time and size limits are the edge's.
- Not run: the real `rbitcoin-node` (the fake stands in for it, and answers as the pinned source reads).

**S19, library half (`rbw-keys`).**

- `crates/rbw-keys` holds keys, destinations and addresses (S18's `key_io`), transactions and signature hashes: a
  library with no input or output, no clock, no environment and no random numbers; where Core draws random bytes the
  caller passes them (`key::randomize_context`, the `aux` of a Schnorr signature). The module table is in `src/lib.rs`.
  Nothing links it yet.
- Own types, not the `bitcoin` crate's: `bitcoin` 0.32 needs `bitcoin_hashes` 0.14 and `secp256k1` 0.29, which are
  second versions and more crates, and does not give Core's error texts and edge cases. The curve is libsecp256k1
  (`secp256k1` =0.33.1, `secp256k1-sys` 0.14.1, built by `cc`), wiping is `zeroize` =1.9.2, the hashes are
  `bitcoin_hashes` =1.2.0. What the crate links is held to `deps/rbw-keys.allow`. `Cargo.lock` also lists 15 crates
  behind `rand` (a weak feature of `secp256k1`'s `std`) that are never built. For S29: `miniscript` 12 and 13 need
  `bitcoin` 0.32.
- Only valid private keys exist as a `Key`, and where Core asserts a function answers `None` or an error. `Debug` of
  every type that holds a key, a key hash, a script or an address is redacted (SE-001), an extended public key's text
  is a `SecretString`, and no error holds a part of its input but where Core's does (`src/lib.rs`).
- `secp256k1`'s context is per thread: each thread that signs calls `key::randomize_context` for itself, once at its
  start, as Core does for the process (`core:src/key.cpp:474-480`).
- Tests: `tests/suite`, with Core's vector files copied under `tests/data/core-32.1/test-data` (`PROVENANCE.md`; a
  sha256 check when a test loads one, and `conformance/tools/check_vendored.py` against a Core checkout). Ported:
  `key_tests`, `bip32_tests`, `base58_tests`, `key_io_tests`, `bech32_tests`, `sighash_tests` with `SignatureHashOld` as
  the oracle, the parts of `script_standard_tests` and `script_tests` this crate has code for, both parts of
  `bip341_wallet_vectors.json`, `tx_valid.json` and `tx_invalid.json` as serialization round trips, and the signatures of
  `tx_valid.json` whose script needs no interpreter.
- Not built: `TaprootBuilder`, ElligatorSwift, `SigHashCache`, the interpreter's signature checkers,
  `CheckTransaction`. Weaker than it could be (SE-051, SE-061): the long-lived secret buffers are locked with `mlock`
  and wiped (S16, `06` §7), but libsecp256k1's stack copies and the hash engines are not wiped, temporary derivation
  buffers are not locked, and that a dropped key is overwritten is not seen by a test.
- Not run: the RPCs of S18 to S20 against this crate, and Core's Python tests of them.

**S20, S27, S28 (`rbw-descriptor`).** Written on 2026-12-01 and left out of the plan until 2026-12-02. Since then
miniscript is S29 (`rbw-miniscript`), signing is S31 (`rbw-sign`), and `rbw-spkm` and `rbw-wallet` link the crate.

- `crates/rbw-descriptor` is `core:src/script/descriptor.cpp` without miniscript, with the signing providers and the
  taproot trees of `core:src/script/signingprovider.cpp`: the parser and the printer of every other form, the
  expansion with and without the cache, the sizes, `CompatDescriptorHash` and `InferDescriptor`. It is a library with
  no input or output; nothing links it yet. The module table and the list of what Core does that looks like an
  oversight are in `src/lib.rs`. What it links is held to `deps/rbw-descriptor.allow`, which is that of `rbw-keys` and
  the crate itself.
- `Descriptor` holds a pointer to the chain's `AddressParams`, where Core reads a global. The provider asked and the
  provider filled are two arguments, where Core's callers often pass one. A `Descriptor` holds no private keys.
- All texts of descriptors are `SecretString`s, also public ones. `ParseError` has no `Display`: an error text of Core
  quotes what it could not read, which can be a private key with a typing error. `ParseError::message` is for the
  answer to the authenticated caller only. `Debug` of every type is redacted, and so is that of the keys of the public
  maps (`ScriptId`, `LeafScript`).
- `TaprootBuilder` is here and not in `rbw-keys`, because only descriptors and PSBTs use it. `rbw-keys` got
  `hash::ripemd160`, `musig` (the aggregate key and the BIP328 extended key, without signing) and a public
  `SecretString::new`.
- For the wallet: the key of a descriptor in the database is `Descriptor::compat_hash`, in the order of the bytes (a
  `uint256` is printed from the last one). Its text has every hardened step as `'`
  (`core:src/script/descriptor.cpp:3025-3031`), and is not the text that was imported. The private keys of a text are
  put into the provider also when the text does not parse, and the text of an error can be empty. `expand_from_cache`
  fails for a hardened wildcard at a position that is not in the cache.
- For S29: the module `miniscript` is the seam, and its comment lists what goes there. `ParseError::Miniscript` and
  `MiniscriptNotBuilt` are given exactly where Core would have called miniscript. `may_be_miniscript` decides this for
  a text by its first function and is to be deleted: an expression Core's miniscript does not read at all has the
  error text of an unknown function. Key errors come before those of miniscript, and here are not seen when the key is
  in a miniscript. A miniscript prints its keys as they were written in the text the database key is made of
  (`core:src/script/descriptor.cpp:1693-1698`). `SKIPPED` in `tests/suite/descriptor_vectors.rs` is the list of Core's
  cases to turn on; the test asserts that each is refused as miniscript today.
- One answer differs from Core's on purpose: `infer_taproot_tree` gives up at 2^15 leaves. Equal subtrees are stored
  once in what is needed to spend an output, so a few hundred kilobytes of it can stand for 2^65 leaves, and Core has
  no limit. An inference then ends in `rawtr()`, where Core would use up its memory.
- Tests: `tests/suite`. `descriptor_vectors.rs` is made from `core:src/test/descriptor_tests.cpp` (the script is not
  kept): DESCRIPTOR_COUNTS. Ported by hand: what Core does with each, `script_standard_taproot_builder`,
  `bip341_spk_test_vectors`, `bip328_tests`. Ours: every error text, the sizes by hand, the cache, inference, random
  descriptors (printing and parsing again, the cache against expansion, normalizing, inferring, changed texts),
  secrecy.
- Not built: miniscript; signing, so the part of Core's `DoCheck` that signs is not ported; MuSig2 nonces and
  `FillableSigningProvider`; the RPCs of S20. A multipath descriptor has no limit on its number of values, as in Core:
  a text of N bytes can take memory in the order of N squared.
- Spec edits owed: `03a` section 1.5 leaves out that the cache's error texts begin with `MergeAndDiff: `; its section
  2 and the crate table of `03-wallet-engine.md` section 2 still plan on the `miniscript` and `bitcoin` crates.
- Not run: Core's Python tests, and any comparison with a running Core.

**S19, `createrawtransaction`.** Written and linted, not yet run in the gate.

- `ConstructTransaction`, `AddInputs`, `AddOutputs`, `NormalizeOutputs` and `ParseOutputs` are in `rbw-rpc-util`, with
  `ParseHashV`, `ParseHexV` and `DescribeAddress`: `createpsbt` (S34) and the wallet's `send`, `fundrawtransaction` and
  `walletcreatefundedpsbt` call the same functions in Core. The crate is apart from `rbw-rpc-model` because that one is
  linked into the edge, which has no key code.
- Tests: `createrawtransaction_tests` of `rpc_rawtransaction.py`, with the transactions compared as bytes.
- Not run: that script (it is in G-c, for `getrawtransaction`'s sake).

**S18 (`rbw-worker`, `rbw-util`, the edge's route to it).** Written and linted, not yet run in the gate.

- The path of a call. The edge (`Route::Util` in `rpc.rs`) copies `params` unread into a `rbw_worker::Call` and waits
  in `Client::call`; `rbw-util` runs `rbw_worker::serve` on `-rpcthreads` threads with the handler `Util`
  (`crates/rbw-util/src/rpc.rs`). The list of its methods is `rbw_worker::UTIL_METHODS`, which both ends read. A new
  method is a name there, an arm in `Util::call` and its function: the edge, `help` and the OpenRPC document follow.
  The crate documentation of `rbw-worker` has the frame and what each end may assume of the other.
- Three methods: `validateaddress`, `verifymessage`, `signmessagewithprivkey`. The last two were S31's; they need
  nothing but `rbw-keys`, where message signing is `signmessage.rs`. `Method::prepare` (named arguments, count, types)
  runs in `rbw-util`, the same code the edge runs for its own methods.
- The pair between two children reaches them by `SCM_RIGHTS` on the control channel, as the message `worker_link`
  (`spec/06` SE-023): `rbw_ipc::write_worker_link`, `LinkReader`. Protocol 3. The launcher keeps no copy of either end.
  M1's wallet processes get theirs the same way.
- The launcher's children are `OwnChild`s now (`own_child.rs`: start, hello, log lines, watch, stop), with `edge.rs` for
  what is said to each and in which order. `rbw-util` comes first and goes last (LA-218, LA-010). The end of either is
  the end of the launcher. Every text that named the edge is the same with the child's name.
- What a child does with its standard input, its log lines and its panics is `rbw_ipc::child`, used by both.
- Tests: the frames and both ends of `rbw-worker` against a misbehaving other end; the 35 addresses of Core's
  `rpc_validateaddress.py` on main, generated from the script, and the ones of `rpc_invalid_address_message.py` on
  regtest; Core's message vectors (`core:src/test/util_tests.cpp`); the process with a played launcher and edge; the
  edge with a played `rbw-util`; the launcher with the real three. `rpc_invalid_address_message.py` is in G-b now;
  `rpc_validateaddress.py` cannot be run, since it is on mainnet (LA-143).
- The confinement is built (S16; `rbw-walletd` has all of it since 2026-12-08, the secret buffers of `rbw-keys` locked
  with `mlock` since 2026-12-14, `06` §7). Not built: a deadline for a call (a call waits for as long as it runs, as
  in Core); a process that is restarted after it died. Not run: Core's Python tests; anything on the fleet.

**S23, first part (`-startupnotify`, `-shutdownnotify`).** Written and linted, not yet run in the gate.

- `crates/rbw-launcher-core/src/notify.rs` runs the operator's commands as Core's `runCommand` does, over
  `exec::spawn_shell`. No thread waits for a command: the launcher's loop looks at those that run.
- `-startupnotify` starts after step 7 of the bring-up (`edge.rs`), when the edge's warmup is over (D16), whether the
  node serves or not. `-shutdownnotify` commands run at once and are waited for, before `Shutdown in progress...`.
- `-shutdownnotify` also runs after an init error, as in Core, where `main` calls `Interrupt` after every failure of
  `AppInit`: a second launcher on a locked data directory runs the command too. `start.rs` is split at that point
  (`app_init`).
- Not built: the signet magic line. The node-log mapper was built on 2026-12-02 (CM-020, CM-023, CM-024). Not run:
  `feature_startupnotify.py`.

**S21, without `scantxoutset`; S23, `-blocknotify` and `-alertnotify`.** Written and linted, not yet run in the gate.

- `rbw-chain` is a process now (`crates/rbw-chain/src/process.rs`): its configuration is the chain and the node link
  (`chain_config`), the watcher runs on a thread of its own and reports on the control channel (`chain_tip`,
  `chain_warning`), and each `worker_link` is a process that asks. Protocol 4.
- The questions (`spec/04` CS-085) are `crates/rbw-chainlink`: `ChainSource` is what an asker sees, `ChainClient` the
  socket end of it, `serve_queries` the other end. Blocks, headers, hashes and the transaction walker moved there, so
  that `rbw-util` links no node client. The frames are `rbw-worker`'s, with the operands and answers as bytes.
- No answer crosses before the node is of the launcher's network. The watcher says so; a question that comes before its
  first look makes the check itself. No text of the node crosses at all.
- `gettxoutproof` and `verifytxoutproof` are `crates/rbw-util/src/txoutproof.rs`, over `merkleblock.rs` (since W7b in
  `rbw-rpc-util`, for `importprunedfunds`), a port of
  `CMerkleBlock` and `CPartialMerkleTree` with Core's `pmt_tests` and `merkleblock_tests`. The node has no UTXO set by
  transaction: what Core looks up with `AccessByTxid` is the transaction's outputs, asked for in `gettxout` batches of
  1000. Without `-txindex` a transaction whose outputs are all spent is `Transaction not yet in block`, as in Core,
  although the node could say.
- The launcher starts `rbw-chain` first and stops it last of its own (LA-218, LA-207). `-blocknotify` and
  `-alertnotify` are built from its reports (`notify.rs`, `block_command` and `alert_command`), outside the initial
  download for the first, with `SanitizeString` and the quotes for the second.
- Tests: the questions over a socket against a misbehaving other end; the process with a played launcher, asker and
  node; the two RPCs against a played chain; the launcher with the real four, and both hooks run by a shell. The fake
  node of `rbw-testkit` gives several canned answers to one method in turn.
- Not built: `scantxoutset` (its own paragraph, below). Not run: `rpc_txoutproof.py`, `feature_notifications.py`; anything against the real node.

**S20 and S30, the RPCs.** Written and linted, not yet run in the gate.

- `createmultisig`, `deriveaddresses` and `getdescriptorinfo` are `crates/rbw-util/src/output_script.rs`. What Core has
  for them in `core:src/rpc/util.cpp` and the wallet's RPCs call too (`HexToPubKey`, `AddAndGetMultisigDestination`,
  `ParseDescriptorRange`, `EvalDescriptorStringOrObject`) is `rbw_rpc_util::descriptor`, over `rbw-descriptor`.
- `generatetodescriptor`, and `generateblock` with a descriptor, are forwarded with the descriptor's script in its place
  (`crates/rbw-util/src/mining.rs`; `Route::Convert` and `forward_converted` in the edge; `spec/01` TR-081). The methods
  are `rbw_worker::CONVERTED_METHODS`. Core's test framework mines nearly all its blocks with the first.
- Miniscript was refused in all five with a text of ours until S29 (below).
- Tests: what `rpc_deriveaddresses.py`, `rpc_getdescriptorinfo.py`, `rpc_generate.py` and, without its transactions,
  `rpc_createmultisig.py` ask, with the BIP67 vectors of the last copied under `crates/rbw-util/tests/data/core-32.1`;
  the edge with a played `rbw-util`.
- Not run: those four scripts. `rpc_createmultisig.py` also needs `signrawtransactionwithkey` and
  `combinerawtransaction` (S31, below).

**S21, `scantxoutset`.** Written and linted, not yet run in the gate.

- `crates/rbw-util/src/scan.rs`, over the questions `rbw-chain` has answered since S21 and over
  `RawBlock::transactions`, the transaction walker with inputs and outputs. The blocks are read from the tip to the
  first: what is spent is known before what is created, each block is the parent the last one named, and only what
  later blocks spend of earlier ones is held. `spec/04` CS-046 has the rules and the bound of 50,000 blocks (D5).
- `rbw-worker` has a third kind of frame, from the end that calls: the calls in progress are to end. The edge sends it
  with Core's `InterruptRPC`; the end of the stream is one too (CS-047). Nothing else looks at it yet.
- Tests: what `rpc_scantxoutset.py` asks, but for `gettxoutsetinfo`; what is unspent, with a child in its parent's block;
  one scan at a time, its progress, abort and the stop.
- Not built: the scripthash index above the bound. Not run: any script. MiniWallet's `rescan_utxos`, which 30 of the 73
  call at setup, is the first user.

**S34 and S35, the RPCs of PSBTs.** Written and linted, not yet run in the gate.

- The nine are `crates/rbw-util/src/psbt.rs`, with `decodepsbt`'s answer in `psbt/decode.rs`, over `rbw-psbt` and
  `rbw-sign`. What the wallet's RPCs have too is in `rbw-rpc-util`: `decode.rs` (`ScriptToAsmStr`, `ScriptToUniv`,
  `TxToUniv`, which `gettransaction` had in `rbw-wallet` before) and `psbt.rs` (the argument, the result, and
  `JSONRPCPSBTError`). `eval_descriptor_string_or_object` takes the provider and `expand_priv`.
- `ProcessPSBT`: Core has the transactions of its mempool and, with `-txindex`, those of its index; the node gives any.
  So one that is in a block counts with the operator's `-txindex` alone, as for `gettxoutproof`, and what is spent in
  a block is otherwise asked for as coins. A legacy input of a confirmed transaction stays empty without the index.
- Other than Core: a PSBT whose outputs have script trees with more than 256 MiB of control blocks is not decoded (Core
  takes the memory); `analyzepsbt` has Core's default of `-bytespersigop`; `joinpsbts` shuffles with the system's
  random bytes and fails without them.
- Tests: `crates/rbw-util/tests/psbt.rs`. `rpc_psbt.json` in the roles of `rpc_psbt.py`, the signer's with
  `descriptorprocesspsbt` byte for byte; that script's cases without a wallet; fees, versions and lock times of joined
  PSBTs, hash types, what is known from the mempool, the chain and the index.
- Not run: `rpc_psbt.py`, which also needs the wallet's spending RPCs.

**S37, the RPCs that look for scripts in blocks.** Written and linted, not yet run in the gate.

- `activity.rs` is `getdescriptoractivity`, with what blocks have to do with scripts; `scanblocks.rs` is `scanblocks`,
  over the same reservation as `scantxoutset` but one of its own.
- `rbw-util` asks four questions more, which were a wallet process's alone: `mempool`, `transactions`, `has_filters`,
  `filters` (`spec/04` CS-085). They are in `ChainSource` and `Query` now, and `WalletChain` has what is a wallet's only.
- Other than Core: the outputs that are spent come from the transactions that made them and not from undo data; a block
  without a filter is read; `abort` and `status` by steps of 50 blocks (`spec/04` CS-048).
- Tests: `crates/rbw-util/tests/activity.rs`, the cases of the two functional tests over a chain in a list, with whole
  events, what is spent in its own block, filters that lie and filters that are not there, what is refused, and a scan
  that is aborted and interrupted while it runs.
- Not run: the two functional tests.

**`rbw-script`.** Written and linted, not yet run in the gate.

- `crates/rbw-script` is a port of `core:src/script/interpreter.cpp` without the parts that only consensus uses: the
  wallet runs `VerifyScript` on what it has signed (`core:src/script/sign.cpp:815`, `core:src/psbt.cpp:580`). A library with
  no input or output, no clock, no environment and no unsafe code; it links `rbw-keys` and `bitcoin_hashes` and no crate
  that was not there. Nothing links it yet.
- Built: `verify_script`, `eval_script` for scripts before segwit, witness v0 and tapscript, the 21 flags with Core's
  names, bits and sets, the 55 errors with Core's texts, `SignatureChecker` with the checkers of a transaction's input,
  `BaseSignatureChecker` and `DeferringSignatureChecker`. Signature hashes, `FindAndDelete`, the taproot hashes and
  `IsWitnessProgram` are those of `rbw-keys`, which is unchanged.
- Followed to the letter: the order of the checks and so which error comes first, the stack that a failed script
  leaves, the order in which a multisig asks for its signatures, and the error "No error" of a taproot key path whose
  checker gives no reason. `DeferringSignatureChecker` is held by the checker that changes one method, where Core
  derives from it.
- Different: where Core asserts (flags that do not go together, execution data that is missing, an input that does not
  exist) the functions refuse, with `UnknownError` where there is no better one. A signature hash that cannot be computed
  is refused (`MissingDataBehavior::FAIL`); aborting is for consensus code.
- Not built: the signature cache, `SigHashCache` and `CScriptCheck`. `CountWitnessSigOps`, `GetSigOpCount` and the signing
  checkers (`SignatureExtractorChecker`, the dummy ones) came with the signing code, below.
- Tests: `tests/suite`. Ported: `script_tests.json` in full with the 256 random flag sets of each line, `tx_valid.json`
  and `tx_invalid.json` in full with the flag logic of `transaction_tests.cpp`, the cases of `script_tests`, `multisig_tests`,
  `script_p2sh_tests`, `script_segwit_tests`, `scriptnum_tests`, `sigopcount_tests` and `transaction_tests` that run scripts,
  and `bip341_wallet_vectors.json` (the signed transaction and every script path). Own: every opcode and every rule by
  itself, the limits on both sides, the number opcodes against a second implementation, random scripts and spends. What
  signing code makes in Core's cases is made with `rbw-keys`. `script_build` is left out: its scripts are the JSON's.
- Not run: anything on a chain, and Core's fuzz corpora (`script_assets_test` needs a file that is not in Core's tree).

**`rbw-coinselect`.** `tools/check.sh quick rbw-coinselect` is green (83 tests); the full gate has not run on it.

- What is built: `core:src/wallet/coinselection.{h,cpp}` whole, as a library with no input or output, no clock, no
  environment and no random numbers of its own. `CFeeRate` and the parts of `FeeFrac` it needs, `COutput`, `OutputSet`,
  `OutputGroup`, `CoinEligibilityFilter`, `OutputGroupTypeMap`, `CoinSelectionParams`, `SelectionResult`,
  `GenerateChangeTarget`, Branch and Bound, CoinGrinder, Single Random Draw and Knapsack, and `FastRandomContext` with
  its ChaCha20. The module table is in `src/lib.rs`. It depends on `rbw-keys` and on no new crate, and nothing links it
  yet. `IgnoreFeesWhen...` is not in v32.1.
- Core's behaviour is followed closely in: the tries an algorithm counts and the limit of 100'000; the order in which
  Branch and Bound and CoinGrinder look at selections and the clones they pass over; that Branch and Bound takes the
  last of selections with the same waste, and can miss a lighter group of the same amount (`tests/suite/oracle.rs`); the
  rounding and the comparison of fee rates, where the rate for no bytes is equal to every rate; the order of libstdc++'s
  `std::shuffle`, `std::sort` and `std::priority_queue`, so that the same 32 bytes give the same coins as a Core of the
  Linux releases. A Core built with libc++ can give others.
- Other than Core: where Core asserts, throws or reads out of bounds the call is refused with a `Violation`; an amount
  stops at the limits of `i64` where Core's would overflow, and weights are `i64`; `GetFeePerK` of the rate for no bytes
  is zero, where Core divides by zero; a group sets the long-term fee in its own copy of an output and not in the
  wallet's; Branch and Bound, CoinGrinder and Single Random Draw refuse a group that counts for nothing, which
  Core's `Assume` does in debug builds only; the random numbers are an argument, also of `shuffled_input_vector`, for
  which Core seeds a context of its own.
- For the wallet (M1): a `Utxo` is all it has to give for a coin. A bump fee is applied to an `Output` before it goes
  into a group. Each `FastRandomContext` needs 32 new bytes from the operating system, and the one for the order of the
  inputs is not the one that selected.
- Tests: `coinselection_tests`, `coinselector_tests`, `amount_tests`, the `FastRandomContext` parts of `random_tests`, the
  ChaCha20 vectors of `crypto_tests`, and the fuzz targets of `coinselection.cpp` with a generator of fixed numbers;
  every pool of up to four coins and some thousand larger ones against all subsets; 855 outcomes of a second
  transcription in Python (`tests/model/model.py`).
- Not built, for the wallet crate: `AvailableCoins`, `GroupOutputs`, `AttemptSelection`, `ChooseSelectionResult`,
  `SelectCoins` and their parts of Core's tests (`SelectCoins_effective_value_test`'s inputs from coin control,
  `wallet_coinsresult_test`). A part of `SelectCoins` is in `tests/suite/coinselector.rs`, for the tests alone.
- Not run: a comparison with Core's compiled code. The differential test of WT-401 needs a harness that links Core, as
  `bitcoind` takes no seed for a wallet's random numbers and the order of the inputs has a context of its own.

**S32 (`rbw-psbt`).**

- `crates/rbw-psbt` is Core's `src/psbt.{h,cpp}` without what signs: the model of versions 0 and 2, reading, writing,
  merging, adding inputs and outputs, the lock time, the unsigned transaction, and the copying between a PSBT and
  `SignatureData`. It has the part of S33 that needs no signing provider. Nothing links it yet. The table in
  `src/lib.rs` says what is where.
- Own types. The `bitcoin` crate's PSBT refuses version 2 and has no MuSig2 fields (spec/03a 7.8). No third-party
  crate comes in: `deps/rbw-psbt.allow` is the list of `rbw-keys` and the crate itself. Spec/03 names `bitcoin` as its
  dependency and spec/03a 7.9 says it converts to `bitcoin::Transaction`: neither is what was built.
- Containers are ordered as Core's are, and where Core keeps a null value (an amount of -1, an empty script, a key of
  zeros) the field here has it too. A record of an unknown type is kept. `TapTree` and `GlobalXpub` can only be made
  from what Core can write.
- The text of an error is that of `e.what()`, as `DecodeRawPSBT` returns it: libstdc++ puts `: iostream error` behind
  the text of a `std::ios_base::failure`. The functional tests do not pin it, as they look for a part of the text.
  Spec/03a 7.3 does not say it. `DecodeError` adds it in one place; `ParseError` is the text alone.
- The error for a duplicate key holds the key in hex, as Core's does. It is the only one that holds input. It goes to
  the caller who sent the PSBT and is never logged; `Debug` leaves it out (SE-001).
- `rbw-keys` got `taproot_builder`, `signature_data`, and two functions that became public (`TxOut::unserialize`,
  `serialize::write_length`).
- For S33: implement `InputSigner` (`src/analysis.rs`) for `PSBTInputSignedAndVerified` and `SignPSBTInput`; then
  `FinalizePSBT`, `UpdatePSBTOutput` and the first half of `FinalizeAndExtractPSBT`. `tx_with_final_scripts` is the
  second half and checks nothing: call it after a `FinalizePSBT` that returned true. `PsbtInput::utxo` hashes the
  previous transaction each time, which Core has at hand, and `unsigned_tx` copies: keep what they return instead of
  asking again. `SignatureData::merge` takes no taproot and no MuSig2 data, as Core's does.
- For S34 and S35: `combine_psbts` of no PSBT is `None`; `combinepsbt` has its own text for that. `CFeeRate` of
  `analyzepsbt` is made of `fee` and `estimated_vsize` there. `decodepsbt` of a hash type that has no name is an empty
  text. Limit the size of a PSBT at the RPC. An output of 10 bytes is an object of some 250, and a leaf of a script
  tree that takes 3 bytes becomes a control block of up to 4 kB in `PsbtOutput::fill_signature_data`. Core pays the
  second when it reads the PSBT; here reading looks at the depths alone.
- What is not as in Core, and cannot be seen in its answers: that a version 0 was stated is not remembered; two inputs
  are equal when their previous transactions are, and not when the pointers are; a `TaprootBuilder` with omitted
  leaves gives no tree where Core would give a part of one.
- Tests: `tests/suite`, with `rpc_psbt.json` under `tests/data/core-32.1/functional-data` (`PROVENANCE.md`, a sha256
  check, a row in `check_vendored.py`). All its valid and invalid PSBTs, its creator, combiner and extractor; the
  PSBTs of its signer and finalizer are read and written and not signed. Ported: the cases of `psbt_tests.cpp` without
  a signing provider, the parts of `rpc_psbt.py` on combining and analyzing without a wallet, the assertions of the
  fuzz target. Ours: each field and each error text byte by byte, `canonical.rs` as a second statement of the order of
  records, merging as a union of records, changed bytes and records, truncations, secrecy.
- Not built: whatever needs the script interpreter, a signing provider or a finalizer, `PSBTFillOptions`,
  `GetTransactionSigOpCost`, and the RPCs. `MAX_FILE_SIZE_PSBT` is the GUI's and is left out.
- Not run: the differential against the Core binary and the fuzzer (S36), and Core's Python tests of the PSBT RPCs.

**The libraries together.** `rbw-script`, `rbw-coinselect` and `rbw-psbt` were built beside `rbw-descriptor` and joined
with it on `m1/libs`. Two had a `TaprootBuilder`: there is one now, in `rbw-keys` (`taproot_builder.rs`), and
`rbw-descriptor` keeps `InferTaprootTree`. A script in a tree is a `LeafScript` everywhere, so that no map of them
shows one in a `Debug`.

- Not built: `-alertnotify` and `-blocknotify` (they need `rbw-chain`'s watcher in a process), the signet magic line,
  the node-log mapper (built 2026-12-02). Not run: `feature_startupnotify.py`.

**`rbw-walletdb` and `rbw-walletdir`.** Written and linted, not yet run in the gate.

- `rbw-walletdb` is `spec/05`: the container (`sqlite.rs`, Core's `SQLiteDatabase` and `SQLiteBatch` with their
  statements, order and texts), every record type (`records.rs`, `flags.rs`, `wallet_tx.rs`), Core's `WalletBatch`,
  the load with its results and log lines (`load.rs`), the safety rails (`rails.rs`), and the dump format (`dump.rs`).
  What parses descriptors is the caller's, as a trait (`load::DescriptorCheck`). Log lines go to the caller
  (`log::Log`); one whose text has record data in it, because Core's has, is marked `private`.
- `rbw-walletdir` is what needs no SQLite, for the launcher (LA-202): names to folders (`get_wallet_path`), what
  `MakeDatabase` says before it opens anything (`examine`), `list_databases`, `get_wallet_dir`, `verify_wallet_dir`.
  The other crate has it under the same names. It also has the list of the files this process has open (WF-177):
  everything that could open a `wallet.dat` through `std` asks it first.
- SQLite is the bundled one of `libsqlite3-sys`, built with the flags of `tools/sqlite-flags.sh`. `tools/check.sh` and
  the harness source it; a developer's shell must. A build without them compiles, and opens no wallet:
  `sqlite::check_build` reads `PRAGMA compile_options` and says what to do.
- How the engine uses it:
  - **create**: `dir::get_wallet_path`, then `rails::make_database` with `require_create` and without an audit. Then,
    as `CWallet::CreateNew`, with one `WalletBatch`: `write_version`, `write_wallet_flags`, and for each descriptor
    `write_descriptor_key` (or the encrypted one), `write_descriptor_cache`, `write_descriptor`, `write_active_spk`,
    all in `atomically`; `write_best_block` once there is a tip.
  - **load**: `get_wallet_path`, then `make_database` with `require_existing` and an `Audit` (the load options and the
    engine's `DescriptorCheck`). That is all of the rails: the filesystem, the header, the lock, the journal, the copy
    and its audit, the marker, Core's open and verification. The audit loads the copy, so the `DescriptorCheck` can run
    twice and must change nothing. Then `load::load_wallet` over a `WalletBatch`, whose
    error is a `DbErrors` with Core's text in `message`. Then Core's writes, in this order: the states against the
    chain and `abandon_coinbases` (W8, whatever the result), and after `LOAD_OK` alone `write_version` (W4),
    `reorder_transactions` when `any_unordered` (W5), the last-hardened cache (W6, the engine's: it needs private
    keys) and `remove_extraneous_master_keys` (W7). The keypool's top-up (W9) is the engine's. `OpenWallet::copy` is
    for the wallet's status. The lock self-test is `rails::lock_self_test`, for a helper process, while the wallet is
    open and in no transaction.
  - **unload**: `write_best_block`, end every batch, then `OpenWallet::close`, which hashes the records, closes the
    connection, checks that the journal is gone and clears the marker. A wallet that is only dropped is closed too,
    but keeps its marker and its old hash: the next open audits it when its records changed.
  - **a transaction**: a new one is `write_order_pos_next` and `write_full_tx` (`AddToWallet`); a change of state
    alone is `write_tx_metadata`; a new witness variant is `WalletTx::add_variant`, `write_wtx_variant`, and
    `write_tx_metadata` when the canonical one changed (`CWalletTx::Update`). What belongs together goes into one
    `atomically` (WF-176), and memory changes after it answered, not before.
  - **`encryptwallet`**: one transaction, then `Database::rewrite`, `OpenWallet::close_and_reopen` (WF-178) and
    `rails::delete_copies` (WF-170).
  - A batch borrows the database. `OpenWallet` is `Send` and not `Sync`: it belongs under the engine's lock, or in a
    mutex of its own when a batch is to live across calls that change the rest of the wallet.
- Tests: unit and property tests with a fixed generator; Core's `db_tests`, `walletdb_tests`, `walletload_tests` as
  far as they are about the file, the directory part of `init_tests`, the dump cases of `tool_wallet.py` and the path
  cases of `wallet_multiwallet.py`; the record sizes and headers of the probes' real Core 32.1 files; the statements
  of an open compared with Core's; a second process for the lock, the crash and the test of the lock
  (`tests/process.rs`). Wallet files of tests are on `/tmp`, since the shared directories of a guest are virtiofs.
- Not built: the datadir's `.lock` (WF-150), `settings.json` (WF-005), encryption, the helper process of the lock
  self-test, `-unsafesqlitesync` (it has no effect), SQLite's error log (it needs `unsafe`), Core's SQL trace
  (`-debug=walletdb`), `DbTxnListener`. Not run: a wallet of ours opened by a real Core 32.1 and the other way round
  (the roundtrip of `spec/05`); Core's Python tests; `cargo deny`.

**S29 (`rbw-miniscript`).** Written and linted, not yet run in the gate.

- `crates/rbw-miniscript` is a port of `core:src/script/miniscript.h` and `core:src/script/miniscript.cpp`, decided
  against the `miniscript` crate: that one needs `bitcoin` 0.32, and its verdicts and spelling were never compared
  with Core's. A library over the key type, with no input or output, no clock and no unsafe code; it links `rbw-keys`
  and `rbw-coreutil` and no third-party crate that was not there (`deps/rbw-miniscript.allow`). The table in
  `src/lib.rs` says what is where.
- The place in descriptors is `crates/rbw-descriptor/src/miniscript.rs`: `KeyParser`, the branches of the parser and
  of the inference, `ScriptMaker`, `StringMaker`, the warnings. `ParseError::Miniscript` and `MiniscriptNotBuilt` are
  gone, `infer_descriptor` always answers, and the five RPCs of `rbw-util` answer for miniscript as Core does.
- Followed to the letter: the order of the checks and so which text comes first; that a copy of a node is not sane
  until its keys are looked at again (Core's `Clone` leaves that out); which of two satisfactions of the same size is
  taken; the key comparison of the parser, with the first byte of a tapscript key and with the texts of keys that
  cannot be derived (`spec/03a` 1.1); that inference takes a miniscript that is never satisfied.
- Different: where Core asserts or throws, the answer is `None` or a `ConsistencyError`; sums of sizes stop at the
  largest number; nothing recurses, `Drop` and comparison included; scripts, texts and witnesses are put together
  without Core's copies at each node. The size tables of `thresh(k,...)` are made up to `k`, where Core makes all of
  them and looks at `k`.
- For the signing code: `Satisfier` is what `WshSatisfier` and `TapSatisfier` are to Core, with `FromScriptContext` on
  the same type (`src/lib.rs`). Core does not ask whether a script is sane before it satisfies it and runs the script
  afterwards. A `thresh` takes time with the square of its number of expressions, as in Core: a leaf that somebody
  else made can have some 80,000 of them, so the process that signs needs a limit.
- Tests: `tests/suite` of both crates. Ported: `miniscript_tests.cpp` whole, with Core's file under
  `tests/data/core-32.1/unit-tests` as the source of the 97 texts and their scripts, and with the interpreter of
  `rbw-script` running each satisfaction; the 37 cases of `descriptor_tests.cpp` that had been left out, and
  `descriptor_older_warnings`; `wallet_miniscript.py`, with the file as the source of its descriptors, each signed for
  and run without a wallet or a PSBT, the largest tapscript included. Ours: generated trees from text to script and
  back with `TestSatisfy` on each, witnesses written out, changed texts and scripts, the limits on both sides, deep
  and wide expressions, the error texts and their order, random descriptors, secrecy.
- Not built: the signing part of `DoCheck` in `descriptor_tests.cpp` (it needs `ProduceSignature`), and Core's fuzz
  targets for miniscript, whose corpora are not in Core's tree.
- Not run: `wallet_miniscript.py` and the other scripts with miniscript (M1 and later), and a comparison with Core's
  compiled code (S36).

**S31, S33 (`rbw-sign`).** Written and linted, not yet run in the gate.

- `crates/rbw-sign` is `core:src/script/sign.{h,cpp}` and the half of `core:src/psbt.cpp` that signs. `creator.rs`: the
  creator of a transaction's input (ECDSA, Schnorr, the three steps of MuSig2) and the two dummies; `produce.rs` and
  `taproot.rs`: `ProduceSignature`, `SignStep`, `SignTaproot`, `SignMuSig2`; `extract.rs`: `DataFromTransaction`;
  `transaction.rs`: `SignTransaction` and its helpers; `psbt.rs`: `SignPSBTInput`, `PSBTInputSignedAndVerified`,
  `UpdatePSBTOutput`, `FinalizePSBT`, `FinalizeAndExtractPSBT`, `PSBTFillOptions`, and `PsbtInputSigner`, the `InputSigner`
  that `analyze_psbt` asks for; `size.rs`: weights and virtual sizes. The table in `src/lib.rs` says what is where.
- It is a crate of its own, above `rbw-descriptor` (the providers), `rbw-script` (the interpreter) and `rbw-psbt` (the
  model). PSBT signing is here and not in `rbw-psbt`, which stays what it is: a model that links nothing that signs. No
  third-party crate came in: `deps/rbw-sign.allow` is that of `rbw-keys` with our own four.
- `rbw-keys::musig` has the rest of `core:src/musig.cpp`, over the `musig` module of the `secp256k1` crate in use. What
  would panic there (no key, no nonce, zeros for random bytes) is asked before, and so is what would stop the process in
  libsecp256k1 (a nonce of another key). `rbw-descriptor` has `FillableSigningProvider` and the secret nonces of a provider:
  `MuSig2SecNonces`, which clones share. `rbw-script` has the signature checks of a transaction (`sigops.rs`).
- Other than Core. Core asserts or throws, and here there is `None`, `false` or an error: an input or output that is not
  there, a hash for a taproot version asked of ECDSA. Core draws the random bytes of a nonce itself; here the caller gives
  a source (`SignOptions::random`), and without one no nonce is made. A secret nonce is taken out of its map to sign
  and put back only when it has not signed, where Core deletes it afterwards: two threads cannot use it twice. An empty
  ECDSA signature in a PSBT is one of another hash type; Core reads before its first byte. `SignSignature` is a test helper
  in v32.1 and is here as one; `IsSolvable` is no longer in `sign.h`, and a descriptor's is in `rbw-descriptor`.
- As in Core, and odd: a hash type is 32 bits wide and its low byte is what is written; taproot in P2SH is signed, into a
  scriptSig that does not verify; a multisig that has too few signatures is filled up by a loop that goes half way; an
  unknown redeem script is looked for among scripts that may be empty; the hash type that was asked for stays in a PSBT
  whose signatures have another one; a taproot input that is signed is not complete to `DataFromTransaction`, which has no
  outputs, and keeps its witness all the same; finalizing leaves the MuSig2 fields.
- Miniscript is `src/miniscript.rs`: `satisfy_witness_script` and `satisfy_tapscript`, asked after the templates, with Core's
  `WshSatisfier` and `TapSatisfier` over `rbw-miniscript` (S29).
- For the wallet (M1): `DUMMY_SIGNATURE_CREATOR` and `DUMMY_MAXIMUM_SIGNATURE_CREATOR` with `produce_signature` and a
  provider that has scripts and public keys give an input's size; `lib.rs` has the example. `transaction_weight` and
  `virtual_transaction_size` are beside them. `SignTransaction` of the wallet asks each of its providers in turn with
  the same map of errors. `PsbtFillOptions::sign` and `bip32_derivs` do nothing by themselves: the wallet hides keys and
  origins with a `HidingSigningProvider`, as Core's does; `tests/suite/common.rs` has `FillPSBT` in small. The secret
  nonces of a wallet are one `MuSig2SecNonces`, put into each provider it makes.
- `signrawtransactionwithkey` and `combinerawtransaction` are `crates/rbw-util/src/rawtransaction.rs`; `ParsePrevouts`,
  `ParseSighashString` and the result are `rbw_rpc_util::signing`, as `signrawtransactionwithwallet` has them too.
- `FindCoins` takes an output of a transaction in the mempool also when another one in the mempool spends it, which the
  node's `gettxout` does not give. So the chain alone is asked for the coins, and for what it does not have the
  transaction: one that is in no block is in the mempool, and has the output. What is in a block is asked for once more,
  for a block that came in between. The protocol to `rbw-chain` is as it was.
- Tests: `crates/rbw-sign/tests/suite`. Core's vectors are read where they are, with their sha256: `bip341_wallet_vectors.json`
  (each signature byte for byte, and whole inputs), 16 inputs of `script_tests.json` byte for byte (Core's builder
  takes the same nonces), the signer, finalizer and extractor of `rpc_psbt.json` byte for byte, and `psbt_wallet_tests.cpp`
  whole. Ported: what signs in `script_tests`, `multisig_tests`, `script_p2sh_tests`, `transaction_tests` (its big
  transaction with 500 inputs for 4500) and `psbt_tests`, `sigopcount_tests` whole, the analysis of `rpc_psbt.py`, the
  descriptors of `wallet_musig.py` without miniscript and its failures. Ours: every kind of descriptor without miniscript,
  by itself, all in one transaction and through PSBTs of both versions, with each hash type, all verified with `rbw-script`;
  what each signature does not sign; hash types in PSBTs; which leaf is taken; each error; the dummies against what their
  sizes are made of; secrecy. `crates/rbw-util/tests/rawtransaction.rs`: `rpc_signrawtransactionwithkey.py`, and
  `rpc_createmultisig.py` with its transactions, over a chain in a list.
- Not built: miniscript satisfaction, and with it `update_psbt_output_miniscript_timelock` and the six descriptors of
  `wallet_musig.py` with `and_v`; `signrawtransactionwithwallet`.
- Not run: any script of Core's, a comparison with Core's own signatures but for the vectors above (S36), and a MuSig2
  session with another implementation. BIP327's vectors are not among Core's, and are libsecp256k1's to pass.
