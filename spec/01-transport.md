# 01 Transport (T0): the `rbw-edge` endpoint

Pins: Bitcoin Core tag v32.1 (commit `f0de87f04062`); rbitcoin v0.10.3 (`9de2ab150`). Status: draft.

`rbw-edge` is the one process a client talks to. It speaks Core 32.1's HTTP JSON-RPC on `/` and
`/wallet/<name>`, checks Core's credential forms and whitelist, answers control methods itself, hands wallet
methods to `rbw-walletd` with an identity envelope (`06-security.md` SE-010), answers the gap-fill set, and
forwards the rest to a stock rbitcoin node, passing the node's result bytes through. This document fixes the wire
behaviour of that process. Method semantics belong to `02-rpc-matrix`, the barrier and the node budget to
`04-chain-sync.md`, flags and process lifecycle to `07-launcher.md`.

## 0. Conventions

Citations follow `00-overview.md` section 11. Keys added here for client code:

| Key | Source |
|---|---|
| `jm:` | JoinMarket `joinmarket-clientserver`, tag v0.9.12 |
| `jmng:` | joinmarket-ng, commit `2b30f4d3a26b`, file prefix `jmwallet/src/jmwallet/backends/` |
| `crate:bitcoincore-rpc-0.19.0/`, `crate:bitcoincore-rpc-json-0.19.0/`, `crate:jsonrpc-0.18.0/` | crates.io sources of those versions |
| `btcd:` | Go module `github.com/btcsuite/btcd` `v0.25.1-0.20260310163610-1c55c7c18179` |
| `cpython:` | CPython 3.13 standard library |

"Core" below means Core 32.1 at the pin. "The front" is `rbw-edge`, `rbw-chain` and the wallet processes as a
client sees them. There is one `rbw-walletd` process per loaded wallet (`00-overview.md` §9): where this document
says a request goes "to `rbw-walletd`", it goes to the process of the wallet the request names, and wallet
lifecycle requests (`createwallet`, `loadwallet`, `unloadwallet`, `restorewallet`, `listwallets`,
`listwalletdir`) involve the launcher first (`07-launcher.md` §10a).

**Verified by** takes one of:

- `<name>.py`: Core's functional test `test/functional/<name>.py` at the pin, run against the front
  (`09-conformance.md`).
- `probe:<name>`: a scripted exchange in section 8. It runs against the Core 32.1 binary first and its recorded
  answer becomes the expected value for the edge. A probe marked *(edge)* has no Core run: it checks an edge
  decision that Core has no counterpart for.
- `differential`: one request sent to Core 32.1 and to the front, compared on status line, the headers TR-008
  names, and body bytes. `differential (node)` compares the front with a direct call to the node.

## 1. HTTP layer

- **TR-001 Binding.** The RPC server MUST bind as Core does. With `-rpcallowip` or `-rpcbind` unset it binds `::1`
  and `127.0.0.1` on the RPC port; with both set it binds each `-rpcbind` host[:port]
  (`core:src/httpserver.cpp:208-239`). Default ports: main 8332, testnet3 18332, testnet4 48332, signet 38332,
  regtest 18443 (`core:src/chainparamsbase.cpp:40-55`). The node uses the same default ports
  (`rbitcoin:docs/rpc.md:58`); `07` gives the RPC server Core's port. The launcher binds, and the edge accepts.
  The launcher is the process clients and Core's tests know as `bitcoind`: `rpc_bind.py` looks for the server's
  listening sockets among the descriptors of that process
  (`core:test/functional/test_framework/netutil.py:97-107`), and Core binds before it loads anything
  (`core:src/init.cpp:781-787`, before step 5). So the launcher works out the list (Core's `GetBindAddresses`),
  binds it in Core's place of the start (`07` LA-211 (1)), logs every line about it, and hands each listening
  socket to the edge with a `listener` message (`06` SE-023). It MUST log, verbatim and in Core's order: `Option
  -rpcallowip was specified without -rpcbind; this doesn't usually make sense` and `Option -rpcbind was ignored
  because -rpcallowip was not specified, refusing to allow everyone to connect` (`core:src/httpserver.cpp:222`,
  `:225`); then for each address in the order of the list `Binding RPC on address %s port %i` with the host as the
  option gave it (`:1367`), followed by `Could not bind RPC on address %s port %i: Address lookup failed.` for a
  host that does not resolve without a name lookup (`:1368`, `:1380`), or else by `The RPC server is not safe to
  expose to untrusted networks such as the public internet` when, and only when, the address is `0.0.0.0` or `::`
  (Core's `IsBindAny`, `:1370-1372`; `core:src/netaddress.cpp:303-309`), not for every address off loopback, and,
  if the bind fails, `Binding RPC on address %s failed: %s` (`core:src/httpserver.cpp:1375`). The bad-port error
  of a `-rpcbind` value is an init error before any of this (`:231-233`; `core:src/init.cpp:1288-1326`), and an
  invalid `-rpcallowip` is the launcher's too (TR-002). Each socket is a non-blocking TCP socket with
  `TCP_NODELAY` and `SO_REUSEADDR`, with `IPV6_V6ONLY` on an IPv6 address and with the backlog `SOMAXCONN`
  (`core:src/httpserver.cpp:738`, `:750`, `:785`; `core:src/netbase.cpp:522-575`); a failure to set one of these
  options is not an error, as in Core, which logs it at debug level, and the launcher, which has no debug lines,
  says nothing. The reason of a failed bind is Core's: `Unable to bind to %s on this computer. %s is probably
  already running.` for a busy port, with `CLIENT_NAME` (`core:src/httpserver.cpp:774`), and `Unable to bind to %s
  on this computer (bind returned error %s)` otherwise (`:778`). Start-up fails only when no address at all is
  bound (`:1373-1387`): the launcher logs `Unable to bind any endpoint for RPC server` at error level (`:1385`),
  and what Core's user sees on stderr is `Error: Unable to start HTTP server. See debug log for details.`
  (`core:src/init.cpp:1635-1636`; `07` LA-008, LA-011, LA-211). Nothing has been started then. The launcher keeps
  its own copy of each listening socket until the edge has stopped (`07` LA-010), and never accepts on it, reads
  from it or waits on it; the port is therefore held, and connections wait in the backlog, from the bind until the
  edge accepts them, as Core's do between its bind and `StartHTTPServer`. The edge never binds or listens: its
  seccomp filter denies both (`06` §7). It checks that each socket it is handed is bound to the address its
  message names, and accepts on it. With `-server=0` nothing is bound and the edge serves nothing
  (`core:src/init.cpp:1633-1637`).
  Verified by: `rpc_bind.py`; `interface_http.py` (`check_socket_exclusivity`).
- **TR-002 Peer filter.** Peers in `127.0.0.0/8`, `::1`, and each `-rpcallowip` subnet are allowed
  (`core:src/httpserver.cpp:90-114`, `:97-98`). An invalid subnet is the init error `Invalid -rpcallowip subnet
  specification: %s. Valid values are ...` (`core:src/httpserver.cpp:103`). The launcher parses the subnets as
  Core does (`core:src/netbase.cpp:831-864`), reports an invalid one itself, and gives the edge an address and a
  prefix length for each; that says all of a subnet, because Core takes a netmask only when it is a run of
  leading one-bits (`core:src/netaddress.cpp:926-945`, `:966-996`). The edge MUST match as Core's
  `CSubNet::Match` does (`core:src/netaddress.cpp:1025-1051`). A subnet admits peers of its own address family
  only: `0.0.0.0/0` admits no IPv6 peer and `::/0` no IPv4 peer. An IPv4 address embedded in IPv6
  (`::ffff:a.b.c.d`) is that IPv4 address (`core:src/netaddress.cpp:144-147`). A peer whose address is not valid
  by Core's rule is refused whatever the list says: `0.0.0.0`, `255.255.255.255`, `::`, the documentation ranges
  `2001:db8::/32` and `3fff::/20`, and the two IPv6 prefixes Core reserves for its own use
  (`core:src/httpserver.cpp:81`; `core:src/netaddress.cpp:430-457`, `:148-158`). The check is made right after
  `accept`, before anything is read: a disallowed peer's connection is closed with nothing read from it and no
  HTTP response (`core:src/httpserver.cpp:820-856`; `core:src/test/httpserver_tests.cpp:1063-1106`;
  `core:doc/release-notes.md:436-445`).
  Verified by: `rpc_bind.py`; `probe:rpcallowip-reject`.
- **TR-003 Request line.** A line ends at LF, and one CR directly before it is dropped, so a bare LF is accepted
  wherever CR LF is; this holds for every line the edge reads (`core:src/util/string.cpp:35-68`). The request line
  is at most 8192 bytes before its LF, a CR included (`core:src/httpserver.cpp:1226`; `core:src/httpserver.h:78`),
  at least 14 bytes (`core:src/httpserver.h:72`) and holds no NUL, and split on every single space it has exactly
  three parts (`core:src/httpserver.cpp:386-394`). The method is compared exactly with GET, POST, HEAD and PUT;
  anything else, the empty string too, is "unknown" and no parse error (`:396-406`). The target is kept as
  received: it is not decoded or normalised, may be empty and may hold a CR (`:408`). The third part must have its
  last `HTTP/` at its start, followed by two one-character fields around one dot, the first `1` and the second a
  digit: versions 1.0 to 1.9 (`:410-421`). Empty lines before a request line are not skipped, so a CR LF sent after
  a body is a request line of length 0 (`:380-386`). The edge MUST accept and refuse exactly these lines. A
  violation answers 400 with `Cache-Control: no-store` and the connection is closed (`:1110-1121`, `:130-134`); the
  400 is an `HTTP/1.1` reply whatever the line said, because the version is stored only once the whole line is
  valid (`:420-421`; `core:src/httpserver.h:133-142`). After a refused request Core drops the client at the end of
  the same I/O loop turn (`core:src/httpserver.cpp:1108`, `:1120`, `:1177-1179`): the error reply gets one
  non-blocking send, and only if nothing was waiting in the send buffer (`:645-651`), so the reply, and any earlier
  reply still unsent, can be lost. The edge MUST do the same and no more (decided at step S11 of `docs/m0-plan.md`,
  where this was the open point): the reply is put in the send buffer, written with one attempt when nothing was
  waiting before it, and the client is dropped in that turn; the edge MUST NOT keep the connection in order to
  write the reply out. A client that is still sending when it is dropped sees a reset and may lose the reply, which
  Core's test allows (`core:test/functional/interface_http.py:114-128`). Either way the edge MUST log Core's line
  `HTTPResponse (status code: %d size: %lld) added to send buffer for client %s (id=%llu)` for it
  (`core:src/httpserver.cpp:637-643`), which that test greps (`core:test/functional/interface_http.py:121`).
  Verified by: `interface_http.py` (`check_null_byte_in_uri`, `check_invalid_http_version`).
- **TR-004 Headers.** All header lines of a request together are at most 8192 bytes (`core:src/httpserver.h:78`).
  The count includes each line's terminator and the empty line that ends the block, leaves out the request line,
  runs over all reads, and includes the trailer lines of a chunked body (`core:src/httpserver.cpp:303-313`, `:350`,
  `:466-472`); each single line is also capped at 8192 bytes before its LF (`:1226`). A line with a NUL or with a
  CR that is not part of its line end, without a colon, with whitespace (space, tab, CR, LF, FF, VT) before its
  first colon, or with nothing before it answers 400 and closes as in TR-003; the tests run in that order, and a
  folded continuation line fails one of them (`:322-340`). Nothing else about a name is checked: control characters
  and bytes above 0x7f pass. The value is what follows the first colon, trimmed of the same whitespace on both
  sides; it may be empty (`:335`). Names keep their spelling and are looked up without regard to the case of A to
  Z; repeated names are kept in order and a lookup finds the first (`:265-284`).
  Verified by: `interface_http.py` (`check_whitespace_in_headers`, `check_excessive_request_size`);
  `probe:header-name-case`.
- **TR-005 Body.** The body is chunked when the FIRST `Transfer-Encoding` header is exactly `chunked`, in any case;
  `Content-Length` is then not looked at, not even to see that it is a number (`core:src/httpserver.cpp:434-435`).
  A value such as `gzip, chunked`, or `chunked` in a second `Transfer-Encoding` line, is not chunked. Otherwise,
  with no `Content-Length` header the request has no body and the bytes after its headers are the next request
  (`:507-509`); with one or more, all values must be the same bytes after trimming (`5` and `05` differ), else 400,
  and the first must be a decimal number that fits 64 bits with nothing around it, else 400 (`:511-519`). A value
  above 32 MiB (`core:src/httpserver.h:82`) answers 413 as soon as the headers are complete, before any body byte
  is read (`core:src/httpserver.cpp:521`). In a chunked body a chunk-size line is cut at its first `;` (extensions
  are ignored, within the 8192 bytes of a line), trimmed, and read as hexadecimal; a line that is not a hexadecimal
  number that fits 64 bits answers 400 (`:441-453`). A chunk that would take the body past 32 MiB answers 413 at
  its size line, before its data (`:455-457`). The line after a chunk's data must be empty, else 400 (`:489-496`).
  After the chunk of size 0 the trailer lines are validated as headers, counted with them (TR-004) and dropped, and
  an empty line ends the request (`:464-473`). Every 400 and 413 here carries `Cache-Control: no-store` and closes
  the connection as in TR-003 (`:1097-1122`).
  Verified by: `interface_http.py` (`check_chunked_transfer`, `check_request_smuggling_cl_te`,
  `check_duplicate_content_length`, `check_excessive_request_size`).
- **TR-006 Methods.** An unknown method answers 405 with an empty body and `Cache-Control: no-store`, before
  routing (`core:src/httpserver.cpp:138-144`). GET, HEAD or PUT on an RPC path answers 405 with the body
  `JSONRPC server handles only POST requests`, before authentication and without `no-store`
  (`core:src/httprpc.cpp:198-201`).
  Verified by: `interface_http.py` (`check_disallowed_http_methods`); `probe:head-put-405`.
- **TR-007 Paths.** The request-target is matched in order against `/` (exact) and `/wallet/` (prefix)
  (`core:src/httprpc.cpp:345-349`; `core:src/httpserver.cpp:147-160`). Anything else, including `/wallet`,
  `/?x` and an absolute-form target, answers 404 with an empty body and `no-store`
  (`core:src/httpserver.cpp:197-199`). Core registers `/wallet/` only when built with wallet support
  (`core:src/httprpc.cpp:347`); the edge always registers it.
  Verified by: `interface_http.py` (`check_path_traversal`); `probe:path-edge-cases`.
- **TR-008 Response framing.** The status line is `HTTP/<major>.<minor> <code> <reason>`, echoing the request's
  version, 1.0 to 1.9 (`core:src/httpserver.cpp:543`, `:368-376`), with Core's reason phrases, for example `Content
  too large` (`core:src/rpc/protocol.h:27-43`). Each header is written `Name: value\r\n`, one space after the
  colon, and an empty line ends the block (`core:src/httpserver.cpp:355-366`). The headers and their order are
  fixed by the source, which settles what `probe:response-headers` left open (the probe run recorded which headers
  each reply has, not their order). In order: the headers the handler set, as set (`:540`); on HTTP/1.0 only, and
  only when the request said `Connection: keep-alive`, `Connection: keep-alive` (`:559-568`); on HTTP/1.1 to 1.9
  only, `Date` in RFC 1123 form (`:571-573`); `Content-Length`, whenever a body is allowed (status not 204 and not
  1xx), even an empty one, on HTTP/1.1 to 1.9, and on HTTP/1.0 only with keep-alive (`:550`, `:566`, `:576`,
  `:583-585`); when a body is allowed and the handler set no `Content-Type`, `Content-Type: text/html;
  charset=ISO-8859-1`, which covers the empty 401, 404, 405 and 503 replies (`:587-590`); last, when the request
  said `Connection: close`, `Connection: close`, replacing any `Connection` header written before it (`:592-598`).
  An HTTP/1.0 reply therefore has no `Date`, and without keep-alive no `Content-Length`: the end of the connection
  ends its body. A JSON reply carries exactly `Content-Type: application/json` and its body is compact JSON plus
  `\n` (`core:src/httprpc.cpp:238-245`). Replies MUST NOT use chunked encoding.
  Verified by: `differential`; `probe:response-headers`.
- **TR-009 Persistence.** Only the request decides. HTTP/1.1 to 1.9 is keep-alive by default. HTTP/1.0 is kept
  alive only when the request says `Connection: keep-alive`, and the reply then says it too. A request `Connection:
  close` gets a reply `Connection: close` and the connection closes once that reply is written out
  (`core:src/httpserver.cpp:553-599`, `:1328-1337`). The request's FIRST `Connection` header is compared whole, in
  any case, after trimming: `keep-alive, Upgrade` is neither `keep-alive` nor `close` (`:560-561`, `:592-593`). A
  `Connection` header set by the handler decides nothing (TR-014). A 400 or 413 reply (TR-003 to TR-005) is built
  the same way from the request as far as it was read, so it has the request's version and follows its `Connection`
  header if those were read before the error (`:1107`, `:1119`), but the connection is closed after it whatever it
  says (`:1108`, `:1120`). The edge MUST close a connection as soon as a reply that does not keep it alive is
  written out: stock `bitcoin-cli` sends `Connection: close` and, for a reply with `Content-Length: 0` or none,
  reads until the server closes (`core:src/bitcoin-cli.cpp:887`, `:1089-1116`).
  Verified by: `interface_http.py` (`check_default_connection`, `check_keepalive_connection`,
  `check_close_connection`); `probe:http10-keepalive`.
- **TR-010 Pipelining.** One request per connection is in progress at a time; pipelined requests are served in
  order; while more than 32 MiB of replies wait unsent on a connection, no further request from it is dispatched
  (`core:src/httpserver.cpp:1085-1148`).
  The rule is Core's loop, and the edge MUST keep that loop's shape (`docs/m0-plan.md` D23). The socket thread
  waits for socket events for at most 50 ms (`SELECT_TIMEOUT`, `core:src/httpserver.cpp:47`, `:1066-1072`) and
  then, for every client, writes what is queued, reads once, at most 64 KiB (`:933`), and tries once to take a
  request out of what it has (`:890-929`). While a request is with a worker nothing of its connection is parsed
  (`:1087-1090`) and at most one more read is taken from it (`:1043-1049`); what the client sends beyond that
  stays in the kernel. While reply bytes wait behind a write that did not take them all, the socket is waited on
  for writing only and nothing is read (`:1022-1028`), and a complete request is held back for as long as more
  than 32 MiB wait (`:1131-1134`): a send buffer holds at most 32 MiB and one reply. There is no wake-up of the
  socket thread. A reply is put in the send buffer by the thread that made it, and written at once by that same
  thread when nothing was waiting before it (`:645-651`); the rest of a reply the socket did not take whole, the
  next pipelined request, and the closing of a connection whose reply ends it (TR-009) are left to the socket
  thread's next turn, so each can come up to one tick, 50 ms, after the reply. A client that closes or resets its
  connection while its request is with a worker is dropped when the socket thread reads the end of its stream;
  the worker runs the call to its end and the reply is discarded (`:939-956`, `:1177-1179`, `:601-603`).
  Verified by: `interface_http.py` (`check_pipelining`, `check_pipelined_data_is_throttled`,
  `check_slow_read_throttle`).
- **TR-011 Idle timeout.** `-rpcservertimeout`, default 30 s, 0 disables; never applied while a request on that
  connection is in progress (`core:src/httpserver.h:42`; `core:src/httpserver.cpp:1360`, `:1165-1185`).
  A connection's time runs from its accept and again from the last bytes read from it or written to it (`:959`,
  `:1345`), is counted in whole seconds of the steady clock, and ends when more than the timeout has passed
  (`:1152`, `:1173-1175`): the connection is dropped between the timeout and one second more after its last byte,
  at the loop's next turn (TR-010). Only a request that is with a worker exempts a connection (`:1175`). The
  timeout therefore also ends a connection that never sent anything, one whose request is not complete, and one
  whose client does not read its reply: reply bytes that make no progress for that long are dropped with the
  connection (`:1177-1179`). The edge MUST time out exactly these.
  Verified by: `interface_http.py` (`check_idle_timeout`, `check_server_busy_idle_timeout`).
- **TR-012 Connection cap.** `-rpcmaxconnections`, default 16, must be greater than zero
  (`core:src/httpserver.h:47`; `core:src/init.cpp:1080-1082`). At the cap the edge stops accepting; further
  connections wait in the kernel backlog and are not accepted and closed (`core:src/httpserver.cpp:994-1016`).
  Below the cap, every waiting connection is accepted in one turn of the loop, until the cap is reached, the
  queue is empty, or one is refused (`:991-999`). The edge's loop differs from Core's in two places, on purpose,
  both where Core's loop turns without waiting while it serves nobody. (1) Once accepting has stopped for
  shutdown, Core still waits on its listening sockets and never accepts from them (`:984`, `:1012-1016`), so a
  connection that arrives then makes its loop spin until the stop is over, up to 30 s (TR-015); the edge takes
  the listening sockets out of its wait-set at that point. (2) After an `accept` that fails with the connection
  still in the queue, as when the process is out of descriptors, Core waits on the listening socket again at once
  and fails again (`:829-839`); the edge leaves the listening sockets out of its wait-set for one turn after such
  a failure. Neither difference is visible to a client: in both cases the connection stays in the kernel's queue,
  as it does in Core.
  Verified by: `interface_http.py` (`check_connection_limit`).
- **TR-013 Work queue.** At most `-rpcthreads` requests execute (default 16, minimum 1) and at most
  `-rpcworkqueue` wait (default 64, minimum 1). A request arriving at a full queue answers 503 with the body
  `Work queue depth exceeded` and `no-store`, and a warning is logged (`core:src/httpserver.h:34`, `:40`;
  `core:src/httpserver.cpp:1391`, `:1397-1403`, `:164-170`). One HTTP request is one entry, a batch included
  (`core:src/httpserver.cpp:172-189`).
  What is counted is the requests that wait for a worker, not those a worker is running
  (`core:src/httpserver.cpp:166`; `core:src/util/threadpool.h:274-277`), and the count is taken when a request is
  dispatched: one that arrives after another was queued, and before a worker has taken that other from the queue,
  can be refused while a worker is idle (`core:src/util/threadpool.h:184-197`, `:60-87`). The edge MUST count the
  same way. A connection has at most one request with the workers (TR-010), so `-rpcmaxconnections` bounds the
  running and the waiting requests together. Persistence follows TR-009: the refused client keeps its connection.
  Verified by: `interface_rpc.py` (`test_work_queue_exceeded`).
- **TR-014 Internal fault.** An error escaping request handling answers 500 with the reply headers `Connection:
  close` and `Cache-Control: no-store` and the error text as body; the client is never left waiting
  (`core:src/httpserver.cpp:172-188`). That `Connection: close` is only a header: whether the connection closes is
  decided by the request alone (TR-009), so after this 500 to an HTTP/1.1 request that did not say `Connection:
  close` Core keeps the connection open (`:592-599`). The edge MUST send the header and MUST NOT take it as a
  reason to close. Confirmed by test at step S11 (`crates/rbw-edge/tests/http.rs`): after the 500 the same
  connection is served again, and it is closed when the request said `Connection: close`. A handler of the edge
  can fail in three ways, and each MUST end in this reply: an error it returns, which is Core's `std::exception`
  and whose text is logged and is the body (`core:src/httpserver.cpp:177-179`); a panic; and a return without a
  reply. The last two are Core's `catch (...)`, with the body `unknown error` (`core:src/httpserver.cpp:180-183`);
  the text of a panic MUST NOT be sent to the client.
  Verified by: `probe:edge-internal-fault` *(edge)*.
- **TR-015 Shutdown.** Once shutdown starts, a newly read request answers 503 with an empty body and `no-store`
  (`core:src/httpserver.cpp:202-206`, `:1405-1415`); one whose dispatch fails because the workers stopped answers
  503 `Request rejected during server shutdown` (`core:src/httpserver.cpp:191-196`). In Core's own sequence that
  second answer cannot occur: the server is switched to rejecting under the lock that every dispatch holds, and
  only then are the workers told to take no more (`:925-926`, `:1410-1414`), so a request is either handed to
  workers that still take it or rejected with the empty 503. The edge ports the branch all the same. Replies in
  progress are written, waiting up to 30 s (`core:src/httpserver.cpp:1417-1450`): the workers finish the requests
  they have and those that wait, and are joined (`:1421-1422`); accepting stops (`:1427`); then each client is
  dropped as soon as nothing is left to write to it (`:1429`, `:1187-1199`). "Nothing left" is Core's
  `m_connection_busy`, which is set when a client connects and whenever bytes are read from it, and cleared only
  when a reply to it has been written out (`core:src/httpserver.h:614-620`; `core:src/httpserver.cpp:962`,
  `:1330`). A client that connected and sent nothing, or sent part of a request, therefore holds the stop until
  its idle timeout ends it (TR-011) or the 30 s are over (`:1432-1439`); what is still connected then is dropped
  as it is, with Core's two warnings (`:1435`, `:1217`). The edge MUST stop in this order and with these waits,
  so its exit can come up to 30 s after `shutdown` (`07` LA-216).
  Verified by: `probe:shutdown-503`.
- **TR-016 Wait calls at shutdown.** A `waitfornewblock` running when `stop` arrives gets a normal reply before
  the edge exits (`core:test/functional/feature_shutdown.py:11-13`, `:21-32` expects height 0 from a pending
  call after `stop` with `wait=1000`). For a forwarded wait call whose node keeps running, the edge answers it in
  Core's result shape from the node's current tip.
  As built at step S13 of `docs/m0-plan.md`: when the launcher's `shutdown` arrives, the edge MUST end every long
  poll it has at the node (TR-101) within a quarter of a second, by giving up that call's connection. A
  `waitfornewblock`, `waitforblock` or `waitforblockheight` ended this way MUST be answered
  `{"hash":<h>,"height":<n>}`, which is what Core returns from these three on exit
  (`core:src/rpc/blockchain.cpp:335`, `:378-384`, `:439-445`, `:502-508`): the edge asks the node
  `getblockchaininfo` once more and copies the bytes of its `bestblockhash` and `blocks` members. When that call
  fails, and for a `getblocktemplate` long poll, the answer is Core's own for a long poll at shutdown, -9
  `Shutting down` (`core:src/rpc/server.cpp:684-687`; `core:src/rpc/mining.cpp:874`). A call that is no long poll
  is not ended: it runs to its reply or to `NODE_REPLY_TIMEOUT` (TR-106), and the edge's stop waits for it, as
  Core's stop waits for its workers (TR-015).
  Verified by: `feature_shutdown.py`; the edge's spawn tests (`crates/rbw-edge/tests/node.rs`: a waiting call is
  answered with the fake node's tip when the edge is stopped).

## 2. Authentication

- **TR-020 Missing header.** No `Authorization` header answers 401 with `WWW-Authenticate: Basic
  realm="jsonrpc"`, an empty body, and no delay (`core:src/httprpc.cpp:33`, `:203-208`).
  Verified by: `interface_http.py` (`check_auth_required`).
- **TR-021 Bad credentials.** The header must start `Basic ` (case-sensitive); the rest is trimmed,
  base64-decoded and split at the first colon (`core:src/httprpc.cpp:83-101`). Any failure, or credentials that
  match no entry, logs `ThreadRPCServer incorrect password attempt from <peer>`, sleeps 250 ms, and answers 401
  with the same `WWW-Authenticate` and an empty body (`core:src/httprpc.cpp:210-226`). Core sets no
  `Connection` header on it, so persistence follows TR-009 (`probe:401-headers`).
  Verified by: `interface_http.py` (`check_wrong_credentials`, `check_malformed_auth_headers`); `rpc_users.py`;
  `probe:401-headers`.
- **TR-022 Credential check.** Credentials are entries (user, salt, hash). A request is authorized when an
  entry's user equals the given user under a timing-resistant compare and the lowercase hex of
  HMAC-SHA256(key = the salt string's bytes, message = password) equals the stored hash under a timing-resistant
  compare (`core:src/httprpc.cpp:62-81`). The hash is compared as a string, so an upper-case hash in `-rpcauth`
  is expected never to match.
  Verified by: `rpc_users.py`; `probe:rpcauth-uppercase-hex`.
- **TR-023 Cookie.** With `-rpcpassword` empty the launcher writes a cookie (`07` LA-212): 32 random bytes as lowercase hex, file
  content `__cookie__:<64 hex>` with no trailing newline, written to `<path>.tmp` and renamed over `<path>`
  (`core:src/rpc/request.cpp:86-88`, `:105-151`). `<path>` is `-rpccookiefile` (default `.cookie`); a relative
  path lands in the chain's data directory: `<datadir>` on main, `<datadir>/testnet3`, `/testnet4`, `/signet`,
  `/regtest` (`core:src/rpc/request.cpp:91-101`; `core:src/common/config.cpp:237-243`;
  `core:src/chainparamsbase.cpp:40-55`). `-norpccookiefile` disables it (`core:src/rpc/request.cpp:94-96`). The
  mode comes from umask 077 (`core:src/common/system.cpp:87`; `core:src/rpc/request.cpp:113-115`);
  `-rpccookieperms=owner|group|all` gives 0600, 0640, 0644 (`core:test/functional/rpc_users.py:86-119`), and any
  other value is the line `Invalid -rpccookieperms=%s; must be one of 'owner', 'group', or 'all'.` in the log
  (`core:src/httprpc.cpp:256-262`); the user sees `Unable to start HTTP server. See debug log for details.` A write failure fails startup (`core:src/rpc/request.cpp:117-131`). At stop
  the file is deleted only if this process wrote it (`core:src/rpc/server.cpp:667-677`;
  `core:src/rpc/request.cpp:169-179`). The datadir is our own Core-layout datadir, never the node's.
  Verified by: `rpc_users.py`; `probe:cookie-path-per-chain`.
- **TR-024 rpcuser/rpcpassword.** With `-rpcpassword` set no cookie is written; the pair is stored as an entry
  with a random 16-byte hex salt, and Core's warning about plain-text credentials is logged verbatim
  (`core:src/httprpc.cpp:276-295`).
  Verified by: `rpc_users.py`.
- **TR-025 rpcauth.** Each `-rpcauth` value split on `:` must give exactly two fields and the second split on
  `$` exactly two, else `Invalid -rpcauth argument.` and startup fails (`core:src/httprpc.cpp:297-310`). Entries
  from all sources accumulate. The format is what `core:share/rpcauth/rpcauth.py:20-22`, `:37`, `:45` produces.
  Verified by: `rpc_users.py`.
- **TR-026 Whitelist configuration.** `-rpcwhitelist=<user>:<m1>,<m2>` splits the list on any of `,` and space;
  repeated entries for one user intersect; an entry without a colon gives that user an empty set;
  `-rpcwhitelistdefault` defaults to true when any `-rpcwhitelist` is given (`core:src/httprpc.cpp:312-334`).
  Verified by: `rpc_whitelist.py`.
- **TR-027 Whitelist enforcement.**
  - An authorized user without a whitelist, while the default is on, gets 403 with an empty body for any body
    that is JSON, a top-level scalar and an empty batch included, before anything in it is looked at
    (`core:src/httprpc.cpp:107-112`). A body that is not JSON is refused before that, with TR-030's answer: Core
    reads the body as JSON first and enters this check only when that succeeded (`core:src/httprpc.cpp:232-236`).
    Each 403 is logged as a warning: `RPC User %s not allowed to call any methods` here, `RPC User %s not allowed
    to call method %s` in the two cases below (`:109`, `:117`, `:146`).
  - Singleton: the envelope is parsed first (its errors win, TR-032), then a method outside the user's set gets
    403 with an empty body (`core:src/httprpc.cpp:113-119`).
  - Batch, for a user with a whitelist, before anything executes: a non-object item fails the whole request
    with -32600 `Invalid Request object` (HTTP 400); an item whose `method` is missing or not a string fails the
    whole request with -32700 and the JSON type error's text (HTTP 500); any forbidden method gets 403 for the
    whole request and nothing runs (`core:src/httprpc.cpp:134-151`, `:186-191`).
    The type error's text is `JSON value of type <got> is not of expected type string`, `<got>` being `null` for
    a missing `method` (`core:src/httprpc.cpp:144`; `core:src/univalue/lib/univalue.cpp:209-215`), read from the
    source: the probe has not run. Both error replies are built before any item was parsed as a request, so they
    are version 1 replies with `"id":null` (`core:src/rpc/request.h:57`, `:65`).

  Verified by: `rpc_whitelist.py`; `probe:whitelist-batch-missing-method`; the edge's unit tests
  (`crates/rbw-edge-core/src/rpc/tests.rs`: the three places and what comes before each).
- **TR-028 Credentials stay at the edge.** The `Authorization` header and client credentials are never passed
  to `rbw-walletd` or the node. The wallet process gets the identity envelope (`06-security.md` SE-010); the
  node link uses its own credential (section 6.3).
  Verified by: `probe:node-link-credentials` *(edge)*.
- **TR-029 The graphical interface's own way in.** A graphical interface that has started the launcher (`07` §10.2)
  calls the same endpoint as every other client, with the same bytes. Core's interface calls inside the node, so no
  option of the RPC server holds for it, and none MUST stand between ours and the endpoint:
  - The launcher MUST bind one more listener for it, on `127.0.0.1` at a port that the kernel picks, also with
    `-server=0`, which is Bitcoin-Qt's default. It is the last of the edge's addresses. With `-server=0` the edge
    knows no other credential than the interface's, so that the listener is a way in for nobody else: no cookie is
    made, and `-rpcauth` and `-rpcuser` are not read.
  - The edge MUST take the user `__gui__` with a password of 256 random bits that is drawn at each start and told to the
    interface over its control channel alone (`06` SE-019); the edge gets its salted hash, as the cookie's (`07`
    LA-212). It is never written to a file. The
    entries of the operator are looked at first, so that one of that name goes on working as it does in Core.
  - No whitelist (TR-026) holds for that credential, whatever `-rpcwhitelist` says of a user of that name.

  *Different from Core:* the interface shares the edge's worker threads, its work queue and its sixteen connections with
  the other clients, so that a client that fills them delays the window as well. In Bitcoin-Qt the console alone uses
  the RPC tables, and no queue.
  Verified by: the edge's unit tests (`crates/rbw-edge-core/src/auth.rs`, `crates/rbw-edge-core/src/rpc/tests.rs`);
  `crates/rbw-launcher/tests/gui.rs`.

**What a holder of credentials can do.** Authentication is Core's, and so is what it grants: everything (`06` §2,
adversary C). For the edge as built at step S13 of `docs/m0-plan.md`, a user with no whitelist (TR-026) can: call
`stop`; reach every `proxy` and `proxy-observed` method of the node, among them `setmocktime`,
`generatetoaddress`, `invalidateblock`, `addnode`, `disconnectnode`, and `importmempool` and
`savemempool`, which name a file on the node's side; occupy every worker for as long as it likes, with long polls
(TR-101) or with `stop`'s `wait`, which Core allows as well (`core:src/rpc/server.cpp:175-177`); fill the link's
budget with slow calls, so that other clients' forwarded calls wait (TR-101); and make the edge hold and spend
what `06` SE-074 counts, per request and per batch. A whitelist narrows the methods, not the cost of a permitted
one. None of this is new with the edge: the same credentials do the same to Core.

## 3. JSON-RPC layer

### 3.1 Envelope

- **TR-030 Unparseable body.** A body that is not JSON, an empty one included, answers HTTP 500 with
  `{"result":null,"error":{"code":-32700,"message":"Parse error"},"id":null}`
  (`core:src/httprpc.cpp:234-236`, `:41-58`; `core:src/rpc/request.h:57`).
  Verified by: `interface_rpc.py` (lines 186-193).
- **TR-031 Top-level scalar.** JSON that is neither object nor array answers -32700 `Top-level object parse
  error`, HTTP 500 (`core:src/httprpc.cpp:184-185`).
  Verified by: `probe:top-level-scalar`.
- **TR-032 Request object.** Parsed in Core's order (`core:src/rpc/request.cpp:201-257`). Other keys are
  ignored, such as the `"version":"1.1"` Core's own test client sends (`core:test/functional/interface_rpc.py:32-33`).

  | Step | Input | Outcome |
  |---|---|---|
  | 1 | item not an object | -32600 `Invalid Request object`; id and version are not reset (TR-035) |
  | 2 | `id` present, any JSON value including `null` | echoed in the reply; absent means no `id` in the reply |
  | 3 | `jsonrpc` absent or `null` | version 1 |
  |   | `jsonrpc` not a string | -32600 `jsonrpc field must be a string` |
  |   | `"1.0"` | version 1 |
  |   | `"2.0"` | version 2 |
  |   | any other string, `"1.1"` included | -32600 `JSON-RPC version not supported` |
  | 4 | `method` absent or `null` | -32600 `Missing method` |
  |   | `method` not a string | -32600 `Method must be a string` |
  | 5 | `params` array or object | as given |
  |   | `params` absent or `null` | `[]` |
  |   | `params` anything else | -32600 `Params must be an array or object` |

  Verified by: `interface_rpc.py`; `probe:envelope-errors`.
- **TR-033 Reply object.** Keys in order: `jsonrpc` (version 2 only, `"2.0"`), `result`, `error`, `id`.
  Version 1 always carries both `result` and `error`, one of them `null`; version 2 carries only the non-null
  one, `result` on success; `id` appears only when the request had one (`core:src/rpc/request.cpp:56-73`). An
  error object is `{"code":<int>,"message":<string>}` in that order (`core:src/rpc/request.cpp:75-81`).
  Verified by: `interface_rpc.py`; `differential`.
- **TR-034 Singleton status.** (`core:src/httprpc.cpp:113-130`, `:41-58`)

  | Case | HTTP | Body |
  |---|---|---|
  | version 1, success | 200 | version 1 reply |
  | version 1, error | -32600 → 400, -32601 → 404, any other code → 500 | version 1 reply |
  | version 2, error raised while executing | 200 | version 2 reply |
  | version 2, envelope error after the version is known (step 4 or 5 of TR-032) | by code as for version 1 | version 2 reply |
  | version 2 without `id` (notification) that parsed, success or failure | 204 | none |
  | whitelist refusal | 403 | empty |

  The fourth row follows from `JSONErrorReply` building the reply in the request's version while its guard
  against version 2 is an `Assume` (`core:src/httprpc.cpp:46`), so a release binary is expected to answer 400
  with a version 2 body; a notification that fails envelope parsing reaches the same path and gets that error
  body rather than 204.
  Verified by: `interface_rpc.py` (`test_http_status_codes`); `probe:v2-envelope-error-status`;
  `probe:v2-notification-envelope-error`.
- **TR-035 Batch.** (`core:src/httprpc.cpp:132-183`)
  - Items execute in array order, one at a time, each with errors captured into its reply whatever its
    version; HTTP 200.
  - An item that fails to parse gets a reply built with the id and version as they stand after the failed
    parse; any other exception becomes -32700 with its text.
  - An item that parsed as a notification gives no entry. A non-empty batch with no entries answers 204 with no
    body; an empty array answers `[]` with 200.
  - A non-object item fails at step 1 of TR-032 before id and version are reset, so its error carries the
    previous item's id and version. As the first item it carries `"id":null` and version 1
    (`core:src/rpc/request.h:57`, `:66`). After a version 2 notification it counts as a notification and is
    dropped. The edge MUST reproduce this.

  Verified by: `interface_rpc.py` (`test_batch_requests`); `probe:batch-stale-id`;
  `probe:batch-nonobject-after-notification`.
- **TR-044 Batch reply bound.** The edge MUST NOT let the reply of one batch grow without bound. Core has no such
  bound: it builds any batch's reply in memory (`core:src/httprpc.cpp:155-171`), and a batch of small requests
  can ask for many large replies. After each item the edge compares the bytes of the entries made so far with
  `BATCH_REPLY_MAX`, 256 MiB, which is `NODE_REPLY_MAX` (TR-106), so that a batch may carry whatever one call
  may. Once they are more, no further item runs and the whole request is answered HTTP 500 with
  `{"result":null,"error":{"code":-32603,"message":"Batch reply too large"},"id":null}`: a request that failed
  while some of its calls may have run, which is what TR-103 says of a lost reply. An array with fewer entries
  than items would look like a success. The reply under construction is therefore at most `BATCH_REPLY_MAX` and
  one entry. A singleton needs no such rule: its reply is one entry. The text and the number are the edge's own.
  Verified by: the edge's unit tests (`crates/rbw-edge-core/src/rpc/tests.rs`, with a small bound).
- **TR-036 Execution errors.** An error a method raises passes through unchanged; a JSON type error becomes -3
  with its text; any other exception becomes -1 with its text (`core:src/rpc/server.cpp:723-739`, `:879-894`).
  Verified by: `differential`.
- **TR-037 Warmup comes first.** While in warmup every method, unknown names, `help` and `stop` included,
  answers -28 with the current status string (`core:src/rpc/server.cpp:859-866`).
  Verified by: `probe:warmup-unknown-method`; `probe:warmup-status-strings`.
- **TR-038 Unknown method.** -32601 `Method not found` (`core:src/rpc/server.cpp:868-877`), answered by the
  edge and never forwarded (TR-080). btcd's rpcclient relies on this answer to `getinfo`
  (`btcd:rpcclient/infrastructure.go:1643-1665`).
  Verified by: `interface_rpc.py`; `probe:getinfo-32601`.
- **TR-039 Processing order.** Peer filter (TR-002), HTTP parse (TR-003 to TR-005), HTTP method and path (TR-006,
  TR-007), work queue (TR-013); then, on a worker: the 405 for anything but POST (TR-006), authentication
  (TR-020, TR-021), the body read as JSON (TR-030), default-deny whitelist (TR-027), the top-level type (TR-031);
  then per item: envelope (TR-032), whitelist method (TR-027), warmup (TR-037), method lookup (TR-038),
  parameters (section 3.2), execution. For a batch of a user with a whitelist, the method of every item is
  checked before the first item is parsed as a request (TR-027). This is Core's order
  (`core:src/httpserver.cpp:136-199`; `core:src/httprpc.cpp:196-246`, `:103-194`;
  `core:src/rpc/server.cpp:859-894`). This requirement used to put the default-deny check before the reading of
  the body; Core reads the body first (`core:src/httprpc.cpp:232-236`, then `:107-112`), so a user who is refused
  everything still gets `Parse error` for a body that is not JSON. For a forwarded method "parameters" comes
  before the node: a call with a wrong count or type of arguments gets Core's answer whether or not the node is
  serving (TR-071, TR-083).
  Verified by: `probe:order-whitelist-vs-warmup`; the edge's unit tests
  (`crates/rbw-edge-core/src/rpc/tests.rs`).

### 3.2 Parameters

- **TR-040 Named parameters.** A `params` object is converted to positional values exactly as Core's
  `transformNamedArguments` does (`core:src/rpc/server.cpp:745-847`); a `params` array is passed on as it is
  (`:884-888`). The component that answers applies it: `rbw-walletd` for wallet methods (the edge forwards their
  params unparsed, SE-010), the edge for gap-fill, rewritten and forwarded methods (TR-083). The conversion
  walks the method's parameters in declared order:
  - A parameter is found under its name or under an alias: the first of its declared names that the object has
    (`:773-780`). At the pin two parameters have an alias, both `verbosity|verbose`
    (`core:src/rpc/blockchain.cpp:845`; `core:src/rpc/rawtransaction.cpp:274`). Giving both names is not a
    conflict: the first is taken and the second is an unknown name (row 4 below).
  - The members of an options object (`RPCArg::Type::OBJ_NAMED_PARAMS`, `core:src/rpc/util.h:193-199`) are
    named-only parameters and come before their object in the walk (`core:src/rpc/util.cpp:754-767`). Those
    given by name are collected, in declared order and under the keys the request used, into one object that
    takes the position of the options object (`core:src/rpc/server.cpp:785-793`, `:820-823`). An options object
    given by name is copied as it is, whatever its members.
  - A name that a positional parameter shares with a member of an options object (`also_positional`,
    `core:src/rpc/util.h:174-182`) is claimed by whichever comes first in the walk. In `send` and `sendall`
    that is the positional `conf_target`, `estimate_mode` and `fee_rate`
    (`core:src/wallet/rpc/spend.cpp:1192-1196`, `:1321-1326`). `fundrawtransaction` and
    `walletcreatefundedpsbt` carry the flag on members that have no positional twin (`:441-443`), and there the
    value goes into the options object.
  - A gap before a given parameter is filled with `null`. Gaps after the last given parameter are left out, so
    the result can be shorter than the declared list (`core:src/rpc/server.cpp:796-808`).
  - A member named `args` that no parameter claimed supplies the leading positional values when it is an
    array, and named values follow from its length on (`:829-840`). It may be longer than the declared list,
    in which case TR-042 answers. An `args` that is not an array is dropped without an error (`:830`).

  The errors are -8, in the order Core finds them:

  | Order | Condition | Message |
  |---|---|---|
  | 1 | the object has a key twice, whatever the key: a parameter, an unknown name or `args` (`core:src/rpc/server.cpp:754-759`; `core:test/functional/interface_bitcoin_cli.py:136`) | `Parameter <key> specified multiple times` |
  | 2 | a named-only parameter is given by name and its options object is given too (`core:src/rpc/server.cpp:813-816`) | `Parameter <key of the options object> conflicts with parameter <key>`, the second key being that of the first named-only parameter given, in declared order |
  | 3 | `args` is an array with more elements than the method has leading parameters not given by name, and a parameter is given by name (`:831-833`) | `Parameter <names> specified twice both as positional and named argument` |
  | 4 | a key is left that no parameter claimed (`:842-844`) | `Unknown named parameter <key>` |

  In row 3 `<names>` is the whole declared name pattern of the first parameter given by name, aliases included
  (`Parameter verbosity|verbose specified twice ...`), or that of the options object when a named-only
  parameter is the first one given. Keys go into the messages as the bytes they are.

  **Known difference from Core.** With two or more unclaimed keys Core names the first element of an
  `std::unordered_map` (`core:src/rpc/server.cpp:753`, `:843`), which depends on the hash function and bucket
  order of the C++ standard library the binary was built with, not on the request alone. The front MUST name
  the unclaimed key that comes last in the request. With one unclaimed key, the only case Core's tests have,
  the two answers are the same; a `differential` request carries at most one unknown name.
  Verified by: `rpc_named_arguments.py`; `differential`.
- **TR-041 Explicit null.** `null` given for an optional argument passes the type check as if the argument had
  been left out (`core:src/rpc/util.cpp:911`); optional means a default, a default hint or
  `RPCArg::Optional::OMITTED` (`:932-939`). An optional argument may stand before a required one, and `null` is
  accepted there (`prioritisetransaction`'s `dummy`, `core:src/rpc/mining.cpp:538`). For an argument that is
  not optional, `null` is a mismatch like any other, `JSON value of type null is not of expected type <want>`
  (`core:test/functional/rpc_invalid_address_message.py:105`), unless its kind is one TR-042 does not check.
  Every value counts toward the argument count, `null` included (`core:src/rpc/util.cpp:653`, `:742-752`):
  more values than the method declares is a count error. A hidden argument counts as declared: `stop` takes one
  value, `wait`, though its help shows none (`core:src/rpc/server.cpp:166`).
  Verified by: `probe:null-trailing-positional-count`; `differential`.
- **TR-042 Arity and type errors.** After TR-040 and before the method body, Core checks the positional values
  against the method's declared arguments (`RPCMethod::HandleRequest`, `core:src/rpc/util.cpp:644-666`).
  - *Count.* Fewer values than the position of the last argument that is not optional, or more values than the
    method declares, hidden arguments included (`:742-752`), answers -1 with the method's whole help text as
    the message (`:653-655`; the help result is a `std::runtime_error`, `core:src/rpc/util.h:66-68`, mapped at
    `core:src/rpc/server.cpp:891-892`). The text is the one `help <method>` returns (TR-073), its final newline
    included.
  - *Types.* Each declared argument is matched against the value at its position, a missing trailing value
    counting as `null` (`core:src/rpc/util.cpp:657-663`). All mismatches are reported in one error: -3 with
    `Wrong type passed:\n` followed by a JSON object printed with an indent of 4, one member per mismatch in
    argument order. A member's key is `Position <n> (<names>)`, `n` counted from 1 and `<names>` the
    argument's whole declared name pattern, aliases included (`Position 2 (verbosity|verbose)`). Its value is
    `JSON value of type <got> is not of expected type <want>` (`:661`, `:665`, `:916`), the type names being
    `null`, `bool`, `object`, `array`, `string` and `number` (`core:src/univalue/lib/univalue.cpp:217-230`).
  - *What is matched.* Core matches by its own argument kinds (`RPCArg::Type`, `core:src/rpc/util.h:187-204`),
    not by JSON type: `STR` and `STR_HEX` expect a string, `NUM` a number, `BOOL` a bool, `ARR` an array, and
    `OBJ`, `OBJ_NAMED_PARAMS` and `OBJ_USER_KEYS` an object (`core:src/rpc/util.cpp:874-906`). `AMOUNT` and
    `RANGE` have no expected type and pass whatever they are (`:885-892`). So does every argument declared
    with `skip_type_check` (`:910`): at the pin 29 arguments of 11 methods, among them the `verbosity` of
    `getblock` and `getrawtransaction`, the `outputs` of `createrawtransaction`, `createpsbt`, `send` and
    `walletcreatefundedpsbt`, the `hash_or_height` of `getblockstats` and `gettxoutsetinfo`, and every argument
    of `echo` and `echojson`. For these the method body is the only check, and its error has another text:
    for `getblock`'s `verbosity` the bare `JSON value of type string is not of expected type number`
    (`core:test/functional/rpc_blockchain.py:722`).

  No recording of the binary carries the kinds, aliases, hidden arguments and `skip_type_check` flags in full.
  The table of `rbw-rpc-model` takes them from Core's source and checks them against the recorded help, the
  recorded OpenRPC document and Core's client conversion table (`conformance/tools/gen_rpc_model.py`).
  Verified by: `differential`.

### 3.3 Error codes

- **TR-043** For a condition Core reports, the front MUST use Core's code and message text.
  Verified by: `differential`.

Codes at the pin (`core:src/rpc/protocol.h:49-116`):

| Group | Code | Name |
|---|---|---|
| JSON-RPC | -32600 / -32601 / -32602 / -32603 / -32700 | INVALID_REQUEST / METHOD_NOT_FOUND / INVALID_PARAMS / INTERNAL_ERROR / PARSE_ERROR |
| General | -1 | MISC_ERROR |
| | -3 | TYPE_ERROR |
| | -5 | INVALID_ADDRESS_OR_KEY |
| | -7 | OUT_OF_MEMORY |
| | -8 | INVALID_PARAMETER |
| | -20 | DATABASE_ERROR |
| | -22 | DESERIALIZATION_ERROR |
| | -25 | VERIFY_ERROR (alias TRANSACTION_ERROR) |
| | -26 | VERIFY_REJECTED (alias TRANSACTION_REJECTED) |
| | -27 | VERIFY_ALREADY_IN_UTXO_SET |
| | -28 | IN_WARMUP |
| | -32 | METHOD_DEPRECATED |
| | -37 | LIMIT_EXCEEDED |
| P2P client | -9 / -10 / -23 / -24 / -29 / -30 / -31 / -34 | CLIENT_NOT_CONNECTED / CLIENT_IN_INITIAL_DOWNLOAD / NODE_ALREADY_ADDED / NODE_NOT_ADDED / NODE_NOT_CONNECTED / INVALID_IP_OR_SUBNET / P2P_DISABLED / NODE_CAPACITY_REACHED |
| Chain | -33 | CLIENT_MEMPOOL_DISABLED |
| Wallet | -4 | WALLET_ERROR |
| | -6 | WALLET_INSUFFICIENT_FUNDS |
| | -11 | WALLET_INVALID_LABEL_NAME (alias INVALID_ACCOUNT_NAME) |
| | -12 | WALLET_KEYPOOL_RAN_OUT |
| | -13 | WALLET_UNLOCK_NEEDED |
| | -14 | WALLET_PASSPHRASE_INCORRECT |
| | -15 | WALLET_WRONG_ENC_STATE |
| | -16 | WALLET_ENCRYPTION_FAILED |
| | -17 | WALLET_ALREADY_UNLOCKED |
| | -18 | WALLET_NOT_FOUND |
| | -19 | WALLET_NOT_SPECIFIED |
| | -35 | WALLET_ALREADY_LOADED |
| | -36 | WALLET_ALREADY_EXISTS |
| Reserved | -2 | FORBIDDEN_BY_SAFE_MODE |

HTTP statuses Core uses: 200, 204, 400, 401, 403, 404, 405, 413, 500, 503 (`core:src/rpc/protocol.h:12-24`).

### 3.4 Wallet resolution

- **TR-050 Name from the path.** The wallet name is everything after `/wallet/` in the request-target, query
  string included, URL-decoded by Core's rule: `%XX` is decoded only when two hex digits follow, otherwise `%`
  stays; `+` is not decoded (`core:src/wallet/rpc/util.cpp:53-60`; `core:src/common/url.cpp:13-40`). `/wallet/`
  gives the empty name. The edge decodes; `rbw-walletd` receives the decoded name in the envelope.
  Verified by: `wallet_multiwallet.py`; `probe:wallet-url-decoding`.
- **TR-051 Resolution for wallet methods.** (`core:src/wallet/rpc/util.cpp:62-83`)

  | Situation | Code | Message |
  |---|---|---|
  | the path names a wallet that is not loaded | -18 | `Requested wallet does not exist or is not loaded` |
  | `/`, no wallet loaded | -18 | `No wallet is loaded. Load a wallet using loadwallet or create a new one with createwallet. (Note: A default wallet is no longer automatically created)` |
  | `/`, several loaded | -19 | `Multiple wallets are loaded. Please select which wallet to use by requesting the RPC through the /wallet/<walletname> URI path.` |
  | `/`, exactly one loaded | | that wallet |

  Verified by: `wallet_multiwallet.py`.
- **TR-052 Name in path and parameter.** Methods that take a wallet name and also accept the path (`unloadwallet`
  among them, `core:src/wallet/rpc/wallet.cpp:464`) answer -8 `The RPC endpoint wallet and the wallet name
  parameter specify different wallets` or -8 `Either the RPC endpoint wallet or the wallet name parameter must be
  provided` (`core:src/wallet/rpc/util.cpp:33-51`).
  Verified by: `wallet_multiwallet.py`.
- **TR-053 Load, create and unload texts.** Clients match these (section 7), so they are emitted exactly. Error
  kinds map to codes by `core:src/wallet/rpc/util.cpp:124-154`.

  | Case | Code | Message | Source |
  |---|---|---|---|
  | `loadwallet` of a loaded wallet | -35 | `Wallet "<name>" is already loaded.` | `core:src/wallet/rpc/wallet.cpp:270` |
  | load while the same wallet is loading | -4 | `Wallet already loading.` | `core:src/wallet/wallet.cpp:374-385` |
  | load of a missing wallet | -18 | `Failed to load database path '<path>'. Path does not exist.`, after Core's prefixes | `core:src/wallet/walletdb.cpp:1354`; `core:src/wallet/wallet.cpp:286-316` |
  | create over an existing wallet | -36 | `... Database already exists.` | `core:src/wallet/walletdb.cpp:1366` |
  | create with an empty name | -8 | `Wallet name cannot be empty` | `core:src/wallet/wallet.cpp:390-392` |
  | `createwallet` with `descriptors=false` | -4 | `descriptors argument must be set to "true"; it is no longer possible to create a legacy wallet.` | `core:src/wallet/rpc/wallet.cpp:413` |
  | unload during a rescan | -4 | `Wallet is currently rescanning. Abort existing rescan or wait.` | `core:src/wallet/rpc/wallet.cpp:476` |
  | unload of an unloaded wallet | -1 | `Requested wallet already unloaded` | `core:src/wallet/rpc/wallet.cpp:443-494` |
  | `rescanblockchain` while a rescan runs | -4 | `Wallet is currently rescanning. Abort existing rescan or wait.` | `core:src/wallet/rpc/transactions.cpp:885` |

  Verified by: `wallet_multiwallet.py` (asserts at lines 37, 280, 283, 309, 351); `wallet_createwallet.py`;
  `probe:loadwallet-missing-text`.
- **TR-054 Non-wallet methods on a wallet path.** A method that does not read the path answers on
  `/wallet/<name>` exactly as on `/`, whether `<name>` is loaded, exists, or not. Core registers one handler on
  both paths, and only wallet methods read it (`core:src/httprpc.cpp:340-349`;
  `core:src/wallet/rpc/util.cpp:53-60`); `listwallets`, `loadwallet` and `createwallet` do not read it
  (`core:src/wallet/rpc/wallet.cpp:191-441`). A forwarded method goes to the node at path `/`, because the node
  routes only `/` and `/rest/` (`rbitcoin:crates/rbitcoin-rpc/src/server.rs:500-515`). JoinMarket 0.9.12 depends
  on this (TR-112).
  Verified by: `probe:node-method-on-wallet-path`; `differential`.

## 4. Amounts

- **TR-060 Output.** Every amount the front builds is written as Core's `ValueFromAmount`: a JSON number, `-` when
  negative, the integer part, `.`, exactly eight digits, for example `0.00010000`, `-1.50000000`, `0.00000000`
  (`core:src/core_io.cpp:283-294`). Which fields are amounts is `02`'s business.
  Verified by: `differential`.
- **TR-061 Input.** An amount argument must be a JSON number or string, else -3 `Amount is not a number or
  string`. Its text, a number's source text or a string's bytes, is parsed with eight decimals, else -3
  `Invalid amount`; a parsed value below 0 or above 21 million BTC is -3 `Amount out of range`
  (`core:src/rpc/util.cpp:103-113`; `core:src/consensus/amount.h:26-27`). An amount is not looked at before the
  method body (TR-042), so all three come from the body. The grammar
  (`core:src/util/strencodings.cpp:270-360`): optional `-`; then `0` alone or digits starting 1-9 (so `01`
  fails); optional `.` and at least one digit; optional `e` or `E`, optional `+` or `-`, at least one digit;
  nothing else (no leading `+`, no spaces, no `.5`, no `5.`). Trailing zeros do not count toward precision; a
  value finer than 1e-8 fails (`:343-344`). The parser's own limits come before the range check: it holds 18
  significant digits (`:251-268`) and refuses a scaled exponent of 18 or more (`:345-346`). So a value of
  10^10 BTC or more (`1e10`, `92233720368.54775807`) is `Invalid amount`, and `Amount out of range` is what
  `-1`, `21000000.00000001` and `9999999999.99999999` get.
  Verified by: `probe:amount-parse-grid`; `differential`.
- **TR-062 Fee rates.** An argument read as a fee rate of 1 BTC/kvB or more is -8 `Fee rates larger than or equal
  to 1BTC/kvB are not accepted` (`core:src/rpc/util.cpp:115-120`).
  Verified by: `differential`.
- **TR-063 No floating point.** The front parses request JSON with a parser that keeps each number's source
  text, never routes an amount through binary floating point, and re-emits forwarded values with their source
  text unchanged.
  Verified by: `probe:amount-parse-grid`; `differential (node)`.
- **TR-064 Node amounts.** Results from the node pass through as bytes (TR-084); their amounts carry the node's
  formatting, which the node documents as 8-decimal BTC for mempool fees (`rbitcoin:docs/rpc.md:177`).
  Verified by: `differential (node)`.

## 5. Warmup, shutdown and control methods

- **TR-070 Edge warmup.** The RPC server is bound before anything loads, as Core binds before init loads
  (`core:src/init.cpp:1630-1636`; the launcher binds, TR-001), and the edge stays in warmup until `rbw-walletd`
  reports the startup wallets (`-wallet`, `settings.json`) verified and loaded and, when the node is serving,
  attached at its tip; then
  warmup ends for good (`core:src/init.cpp:2405-2411`). When the node is not serving, warmup ends after the
  files load and TR-071 covers the rest (Core has no such state). Status strings during warmup are Core's, in
  its order: `RPC server started` (`core:src/rpc/server.cpp:45`), `Verifying wallet(s)…`
  (`core:src/wallet/load.cpp:57`), `Loading wallet…` (`core:src/wallet/load.cpp:149`), `Rescanning…`
  (`core:src/wallet/wallet.cpp:3328`). The ellipsis is U+2026.
  As built at step S12 of `docs/m0-plan.md`, with no wallet process to wait for: the edge is in warmup, with the
  status `RPC server started`, from the moment its workers run, and it MUST end its warmup before it sends
  `listeners_bound` (`06` §3.1), not after: a client that has waited for the launcher's start must not meet `-28`
  from an edge that has nothing left to load. The cookie is in place earlier, from the bind on (`07` LA-212). The first build ended the warmup after the message; a spawn test that sent a request the moment it had
  read `listeners_bound` then got HTTP 500 in one gate run, which is what `-28` is for a version 1 call (TR-034).
  From M1 the wallet's report takes that place, and `listeners_bound` comes long before it. With wallets configured
  the launcher sends `warmup_finished` once the startup wallets are open and the edge ends its warmup, answering
  `warmup_ended` (`06` §3.1) only after no call can answer the warmup `-28` any more (`07` LA-211).
  Verified by: `wallet_startup.py`; `probe:warmup-status-strings`.
- **TR-071 Node not serving.** After edge warmup, a call that needs the node (forwarded methods; wallet and
  gap-fill calls that need chain data, per `04-chain-sync.md` section 8) answers -28. The message is
  `Waiting for the node: <phase>`, followed by `, <stage> <percent>%` when `/progress` reports a stage and a
  non-null percent; with no health address it is `Waiting for the node`. The node's phases and `/progress` body
  are `rbitcoin:docs/operator/operations.md:564-566`, `:609-633`. Calls that need no node answer normally. Core
  never answers -28 after its warmup; known clients look only at the code: `bitcoin-cli -rpcwait`
  (`core:src/bitcoin-cli.cpp:1305-1309`) and Core's test framework
  (`core:test/functional/test_framework/test_node.py:405-411`).
  As built at step S13 of `docs/m0-plan.md`: the edge does not read `/progress` yet, so the message is `Waiting
  for the node` in every case, with a health address or without; the phase and the stage come with step S24. "Not
  serving" is the state of TR-104, which only the edge's probe ends: while it lasts a forwarded call is answered
  without the node being asked. The parameters are checked first (TR-039), so a call Core would refuse for its
  arguments gets that refusal and not `-28`.
  Verified by: `probe:node-down-28` *(edge)*; the edge's spawn tests (`crates/rbw-edge/tests/node.rs`).
- **TR-072 stop.** The result is the string `Bitcoin Core stopping` (`core:src/rpc/server.cpp:158`;
  `core:CMakeLists.txt:29`). A hidden optional `wait` (milliseconds) delays the reply after shutdown is requested
  (`core:src/rpc/server.cpp:161-178`). The reply is written before the listener stops (TR-015). Which processes
  stop is `07`'s; in sidecar mode the edge never forwards `stop` to the node.
  In Core's source the string is `<CLIENT_NAME> stopping` (`core:src/rpc/server.cpp:158`), and the edge builds it
  from the `CLIENT_NAME` the launcher sends (`07` LA-009), so it is `Bitcoin Core stopping` where the
  configuration says so (`docs/m0-plan.md` D8). A `wait` that is a number is slept on the worker, a negative one
  not at all; a number that is no `int` is -1 `JSON integer out of range` (`:175-177`;
  `core:src/univalue/include/univalue.h:142-153`).

  **Known difference from Core.** Core asks for the shutdown first, then sleeps, then answers
  (`core:src/rpc/server.cpp:174-178`). Its main thread therefore starts to stop the server while the reply still
  waits: a request read during the wait is answered 503 (TR-015; `core:src/init.cpp:294-296`), long polls are
  ended (`core:src/rpc/server.cpp:656-665`), and the reply is written when the sleep is over, because the stop
  waits for its workers. The edge sleeps, answers, and only then tells the launcher, with `stop_requested` (`06`
  §3.1), once however many `stop` calls come; the launcher then stops it (`07` LA-010). The reason is who owns
  the shutdown. The edge cannot begin its own stop, and a message that means "the reply is written" lets the
  launcher act on it at once, with no rule about what the edge still owes its client. What a client can see of
  the difference: during a `wait`, and until the launcher's `shutdown` arrives, the edge serves every request and
  keeps its long polls, where Core answers 503 and returns them. The reply, its delay and the end of a waiting
  call (TR-016) are the same, and those are what Core's test asserts
  (`core:test/functional/feature_shutdown.py:21-32`).
  Verified by: `feature_shutdown.py`; `rpc_users.py`; `probe:stop-reply`; the edge's spawn tests (the reply, then
  `stop_requested` on the launcher's end, once).
- **TR-073 help.** Answered by the edge from the pinned binary's help dump (`02`), which `rbw-rpc-model` carries.
  - With no argument, or with an empty string: the methods sorted bytewise by the string `<category><name>`
    (`core:src/rpc/server.cpp:85-87`), which for Core's ten categories is by category, then name; the `hidden`
    category left out (`:95`); of each method the first line of its help (`:107-108`); a `== <Category> ==`
    header before the first listed method of each category, the category's first letter capitalized, and an
    empty line between categories (`:110-116`); the final newline removed (`:123`). A category with no listed
    method has no header.
  - With any other argument: that method's whole help text, hidden methods included (`:95`). It is
    `RPCMethod::ToString` (`core:src/rpc/util.cpp:779-840`) and keeps the newline its last section ends with:
    Core appends one newline and removes one (`core:src/rpc/server.cpp:118`, `:123`). An argument that names
    no method gives `help: unknown command: <name>`, the argument's bytes as they came and no final newline
    (`:121-123`). A listing in which nothing is listed gives the same text with an empty name.
  - With the argument `dump_all_command_conversions`: the argument map instead of text (`:146-149`,
    `:986-1001`), an array with a `[method, position, name, is_string]` row for every name and alias of every
    argument of every method, hidden arguments included, and for every member of an options object at the
    object's position (`core:src/rpc/util.cpp:842-872`); methods in bytewise order of name, `is_string` true
    for the kinds `STR` and `STR_HEX`. Core calls it testing-only and undocumented
    (`core:src/rpc/server.cpp:147`). `rpc_help.py` depends on it: where its configuration says the wallet is
    compiled, it requires the rows that are not strings to equal the client's conversion table without
    `echojson` (`core:test/functional/rpc_help.py:69-84`; `core:src/rpc/client.cpp:60-404`), and that table
    lists methods of every owner, `node-absent` ones such as `dumptxoutset` among them. So the map is not cut to
    the listener's methods as the listing is: it leaves out the wallet's methods where there is no wallet, as Core's
    does, and nothing else. A row says how an argument is converted, not that the method is answered.

  `help` goes through TR-042 like any method: `help foo bar` is the count error and `help 0` the type error
  (`core:test/functional/rpc_help.py:126-131`). The method set of the texts is the listener's profile set (6.2): a
  method that answers -32601 there is neither listed nor known by name, as in a Core build without it. The
  category titles `rpc_help.py` expects are those of its configuration: `Wallet` if the wallet is compiled,
  `Signer` if the external signer is, `Zmq` if ZMQ is (`:136-150`).

  The five methods that Core does not have (`08` §7) MUST be in neither the listing nor the argument map, nor in the
  OpenRPC document of TR-075: these are Core's, and clients compare them. `help <name>` gives the text of one, which
  says that it is not a method of Bitcoin Core, as it gives that of a hidden method of Core's.
  Verified by: `rpc_help.py`; `probe:rbw-methods`.
- **TR-074 getrpcinfo.** The result has exactly `active_commands` (objects with `method` and `duration` in
  microseconds) and `logpath` (`core:src/rpc/server.cpp:203-247`). `active_commands` lists every request the
  edge is executing, forwarded and wallet calls included, the `getrpcinfo` call itself among them
  (`core:test/functional/interface_rpc.py:96-105`; `core:test/functional/feature_shutdown.py:26` expects two
  entries while one `waitfornewblock` runs). `logpath` is the edge's debug log at
  `<datadir>/<chain directory>/debug.log` (`core:test/functional/interface_rpc.py:105`). The node's extra
  `uptime` and `methods` keys never appear (`rbitcoin:crates/rbitcoin-rpc/src/methods/mod.rs:1178-1198`).
  The edge has no log file and is told no datadir: `logpath` is the `log_path` of `edge_config` (`06` §3.1),
  which the launcher MUST set to what Core reports there, the path of its debug log
  (`core:src/rpc/server.cpp:240-242`). The edge answers with those bytes and never opens the file. (`log_ips`,
  the field added to `edge_config` with it, is TR-077's.) A command is in `active_commands` from the moment its
  method is found in the table until its reply is made, as in Core (`:62-75`, `:882`): a call for a method nobody
  answers (TR-080) is never listed, and one that fails its parameter check is listed while the check runs.
  Verified by: `interface_rpc.py`; `feature_shutdown.py`.
- **TR-075 getopenrpcinfo, rpc.discover.** Answered from the pinned binary's OpenRPC document, filtered to the
  profile's method set; `getopenrpcinfo` takes `show_hidden` (default false) (`core:src/rpc/server.cpp:571-608`,
  `:610-618`). The wire name is `rpc.discover` (the overlay key is `rpc_discover`).
  As built at step S12 of `docs/m0-plan.md`: the document is the recording
  `conformance/probes/core-32.1/results/openrpc.json` of `getopenrpcinfo` without `show_hidden`, compiled into
  the edge, with `methods` cut down to the methods this edge serves, itself or by forwarding (TR-080), and
  `openrpc` and `info` as the binary gave them. With `show_hidden` true Core adds the methods of the `hidden`
  category and the hidden arguments (`core:src/rpc/server.cpp:910`, `:922`), and no recording holds either: the
  157 recorded methods are the visible ones, and `stop`'s `wait` is not among its parameters there. Until that
  half is recorded, `getopenrpcinfo true` MUST be refused, not answered with the visible document: -1
  `getopenrpcinfo: the document with hidden commands and arguments is not available`, a text of the edge's own.
  Owed: one more call in `conformance/harness/record_core_rpc.py`, `getopenrpcinfo true`, and its file. Core's
  test asks for that half (`core:test/functional/rpc_openrpc.py:46-50`), so it stays in the inventory as it is.
  Verified by: `rpc_openrpc.py`; the edge's unit tests (the recorded document, cut down).
- **TR-076 -deprecatedrpc.** Matched exactly against each `-deprecatedrpc` value
  (`core:src/rpc/server.cpp:716-721`) and honoured for every result the front builds (section 6.2).
  Not built at steps S12 and S13 of `docs/m0-plan.md`: `edge_config` has no field for the option's values and the
  edge builds no result they change; no step of that plan names it, and the first result it changes is the
  wallet's (M1).
  Verified by: `rpc_deprecated.py`; `wallet_deprecated_rbf.py`.
- **TR-077 Log lines of the JSON-RPC layer.** The edge MUST write Core's lines for what it does in Core's place,
  on its standard error, which the launcher copies into `debug.log` (`07` §3.8). For every request object whose
  `method` is a string, at category `rpc`: `ThreadRPCServer method=%s user=%s id=%s`, and with `-logips`
  `ThreadRPCServer method=%s user=%s peeraddr=%s id=%s` (`core:src/rpc/request.cpp:241-247`). The method and the
  id pass Core's `SanitizeString`; the id is a string's bytes, a number's text, `1` for `true` and nothing for
  anything else, which is what Core's `getValStr` gives. `-logips` reaches the edge as the `log_ips` of
  `edge_config` (`06` §3.1). Core's test greps this line as `method=<name> `
  (`core:test/functional/interface_http.py:672-677`). For credentials that do not authorize, a warning with the
  peer and nothing of the header: `ThreadRPCServer incorrect password attempt from %s`
  (`core:src/httprpc.cpp:216`). For a whitelist refusal, the two warnings of TR-027. At category `rpc`, at start
  and stop: `Starting RPC`, `Starting HTTP RPC server`, `Interrupting HTTP RPC server`, `Interrupting RPC`,
  `Stopping HTTP RPC server`, `Stopping RPC`, `RPC stopped.` (`core:src/rpc/server.cpp:650-677`;
  `core:src/httprpc.cpp:339-365`). No line holds a password, an `Authorization` value, a parameter or anything of
  a reply; the user name of an authorized request and the method's name are in Core's lines and stay in them.
  Core's lines about which kind of credential is configured (`core:src/httprpc.cpp:270-299`) are the launcher's:
  only it reads the options.
  Verified by: `interface_http.py`; `rpc_users.py`; the edge's spawn tests (`crates/rbw-edge/tests/rpc.rs`).

`uptime` is forwarded (owner `proxy` in `02-rpc-overlay.toml`) and reports the node's uptime; Core reports
seconds since its own start (`core:src/rpc/server.cpp:183-201`). In sidecar mode the two differ.
Kept at step S13 of `docs/m0-plan.md`. Core's test asserts that the number is positive after a second and does
not jump with `setmocktime` (`core:test/functional/rpc_uptime.py:23-32`), and the node's is the time since its
start on a steady clock (`rbitcoin:crates/rbitcoin-rpc/src/methods/mod.rs:385-387`), read, not run.

## 6. What the front adds

### 6.1 Routing

- **TR-080 Closed routing table.** Generated from `02-rpc-overlay.toml` and the pinned dump: each Core 32.1
  method has one owner (`wallet`, `gapfill`, `local`, `rewrite`, `proxy`, `proxy-observed`, `node-absent`). The five
  methods of `08` §7 are the wallet's too, and are written by hand (`crates/rbw-rpc-model/src/own.rs`). Any other name
  that is not a Core 32.1 method, and one that is `node-absent` or outside the listener's profile set, answers -32601
  `Method not found` from the edge and is never forwarded. (The node's own text for many unsupported Core names is
  `<method> is not supported (see docs/rpc.md)`, `rbitcoin:crates/rbitcoin-rpc/src/methods/mod.rs:704-830`.)
  As built at steps S12, S13, S18 to S21, S30, S31, S34, S35 and S37 of `docs/m0-plan.md`, the edge's table is the owner
  column and 33 names (`route` in `crates/rbw-edge-core/src/rpc.rs`):

  | Methods | Owner in the overlay | Answer today |
  |---|---|---|
  | `help`, `getrpcinfo`, `stop`, `logging` | `local` | the edge (TR-072 to TR-074); `logging` from M1: Core's 30 categories, read and changed at run time (`core:src/rpc/node.cpp:247-310`). Open (2026-12-20): a change reaches only the edge's own lines (`http`, `rpc`); `rbw-walletd` takes its categories once, at start, and no message carries a later change, so `walletdb` and the other wallet categories answer what was asked, not what is written. A category that is on and whose `-loglevel` is `info` answers `true`, as Core's does, whose list reads the categories and not their levels (`core:src/logging.cpp:156-159`, `:287-295`), and the edge writes none of its debug lines (`:161-172`): the launcher tells the edge of it at level `info` (as built 2026-12-20; `rbw-launcher-core` `edge_config.rs`, `log_categories`). Open: the edge learns the levels of the categories that are on at start only, so one that is off then and whose level is `info`, its own or the global one, writes the edge's debug lines once `logging` turns it on, where Core writes none. The node's own `logging` is no longer reachable (`08` §4) |
  | `getopenrpcinfo`, `rpc.discover`, `getzmqnotifications`, `syncwithvalidationinterfacequeue` | `gapfill` | the edge: these four need nothing but the edge. TR-075; an empty list, there being no notifier (`core:src/zmq/zmqrpc.cpp:23-58`); `null`, after the barrier of every loaded wallet (`04` CS-062) |
  | `validateaddress` | `local` | `rbw-util` (TR-086) |
  | `signmessagewithprivkey`, `verifymessage`, `createrawtransaction`, `createmultisig`, `deriveaddresses`, `getdescriptorinfo`, `combinerawtransaction`, `signrawtransactionwithkey`, `gettxoutproof`, `verifytxoutproof`, `scantxoutset` | `gapfill` | `rbw-util`, which asks `rbw-chain` for what the last five need (`04` CS-085, CS-046) |
  | `createpsbt`, `converttopsbt`, `decodepsbt`, `combinepsbt`, `joinpsbts`, `finalizepsbt`, `analyzepsbt`, `utxoupdatepsbt`, `descriptorprocesspsbt` | `gapfill` | `rbw-util`, which asks `rbw-chain` for what the last two need |
  | `getdescriptoractivity`, `scanblocks` | `gapfill` | `rbw-util`, which asks `rbw-chain` for blocks, filters, the mempool and the transactions whose outputs are spent (`04` CS-046, CS-085) |
  | `enumeratesigners` | `gapfill` | `rbw-util`, which asks the launcher for the external signer (`03a` §8.3, `07` LA-121) |
  | 59 methods | `wallet` | the wallet's process, for the methods of `rbw_worker::WALLET_METHODS`; the edge and the launcher for `listwallets` and `listwalletdir`; -32601 for the others until they are built (`docs/m1-plan.md`), and for all of them with `-disablewallet` |
  | the five `rbw_` methods of `08` §7 | none, they are not Core's | the wallet's process; -32601 with `-disablewallet` |
  | 53 and 10 methods | `proxy`, `proxy-observed` | forwarded (TR-082); the answers of the 10 are held for the wallets (TR-086) |
  | `generatetodescriptor` | `proxy-observed` | forwarded with its descriptor converted by `rbw-util` (TR-081) |
  | 21 methods, and any other name | `node-absent` | -32601 |

  A method that answers -32601 here is, to a client, a method of a Core built without it: its parameters are not
  looked at, `help` neither lists nor knows it (TR-073), it is not in the OpenRPC document (TR-075), and a call
  of it makes no entry in `active_commands` (TR-074). `uptime` is `proxy` and forwarded (the paragraph after
  TR-077).
  A call for `rbw-util` passes the same checks up to the method table (warmup, whitelist, envelope) and has an
  entry in `active_commands` while it runs. Its `params` are handed over as the bytes the client sent, `[]` for
  none, and the edge reads nothing in them, not even their names or their number: they can be private keys (`06`
  SE-010, SE-013). `rbw-util` applies TR-040 to TR-042 and answers; its result's bytes, or its error's code and
  message, go into the client's reply under the client's own id and version. In a batch and in `help` these
  methods are like the edge's own. The launcher always runs `rbw-util` (`07` LA-218); an edge that was told there
  is none answers -32601 for its methods.

  **Without wallets: wallet methods and wallet paths.** With `-disablewallet` there is no wallet process. The edge registers
  `/wallet/` (TR-007) and decodes the name (TR-050). A method that is not the wallet's answers there as on `/` (TR-054). A
  wallet method answers -32601 `Method not found` on either path, HTTP 404 for a version 1 call, as Core does: the wallet's
  methods are not registered and the path is (`core:src/wallet/init.cpp:105-108`; `core:src/httprpc.cpp:347`;
  `core:test/functional/wallet_disable.py:18`, `:23`). Clients read that code as "wallet support is off" (joinmarket-ng,
  section 7). With wallets, and none loaded or a name that is not, it is -18 or -19 (TR-051).
  Verified by: `differential`; `probe:unknown-method-local` *(edge)*; the edge's unit tests (the routing of all
  176 methods).
- **TR-081 Never forwarded.** A call carrying descriptors or keys is never forwarded: the node can log every
  call with its parameters (`rbitcoin:docs/operator/operations.md:92`;
  `rbitcoin:crates/rbitcoin-rpc/src/server.rs:1680-1698`). `validateaddress` is answered locally (TR-086).
  `generatetodescriptor`, and `generateblock` with a descriptor output, MUST be converted before forwarding;
  `04` owns the conversion.
  As built at step S30 of `docs/m0-plan.md`: the edge hands a call of `generatetodescriptor` to `rbw-util` unread, as
  one of `rbw-util`'s own (TR-080), and one of `generateblock` whose `output` holds a `(`, which every descriptor has
  and no address has (`core:src/rpc/mining.cpp:365-376`). `rbw-util` answers with Core's error, or with the
  positional parameters to ask the node with, and the edge forwards these after it has checked that they are a JSON
  array and nothing else. An answer that is none is -32603 `Unexpected answer from rbw-util` and the node is not
  asked. An edge without `rbw-util` forwards neither: `generatetodescriptor` is -32601 there, `generateblock` with a
  descriptor is -1 `generateblock: a descriptor as output needs rbw-util`, a text of the edge's own. A descriptor with
  miniscript is refused until it is built (step S29): -5 `Miniscript is not supported by this build`. For a descriptor
  without a script (`unused()`) Core's check of an invariant fails, whose text names a place in Core's source; ours is
  -1 `Internal bug detected: the descriptor has no script`. `echo` and `echojson` forward whatever they are given:
  they are Core's test methods, and what a client passes them is the client's choice.
  Verified by: `rpc_generate.py`; `probe:node-api-log-clean` *(edge)*; the edge's unit tests (what reaches the link,
  with `rbw-util` and without); the tests of `rbw-util`.
- **TR-082 Forwarded item framing.** Each forwarded item is sent alone as
  `{"jsonrpc":"2.0","id":<link id>,"method":...,"params":[...]}` with `POST /` on the node link. The edge rebuilds
  the client's reply (TR-033) with the client's id and version around the node's `result` or `error` value
  bytes, and sets the HTTP status by TR-034. Envelope errors are decided by the edge first (TR-032), so the node
  never sees a request Core would reject at the envelope. A notification is forwarded too, since Core executes
  notifications (`core:test/functional/interface_rpc.py:220-222`), and its reply is dropped.
  As built at step S13 of `docs/m0-plan.md`: the link id is a counter of the edge, a JSON number, never the
  client's id; the method is the name from the method table; the request carries `Host`, `Content-Type:
  application/json`, `Content-Length` and, on TCP only, the token (TR-100), and of the client's request nothing
  but its parameters. Of the node's reply the edge reads this much and no more. It must be HTTP 200 with a body
  that is one JSON object whose `id` is the link id, byte for byte. A member `error` that is not `null` must be
  an object with a `code` that is a JSON integer of 32 bits: its bytes are the client's `error`, and the code
  decides the HTTP status of a version 1 reply (TR-034). Otherwise the bytes of `result` are the client's
  `result`. Anything else is TR-106. The node answers a version 2 request with 200 whatever the call came to
  (`rbitcoin:crates/rbitcoin-rpc/src/server.rs:1171-1185`).
  Verified by: `interface_rpc.py`; `differential`; the edge's spawn tests against the fake node (the request as
  the node gets it).
- **TR-083 Forwarded parameters.** The edge applies TR-040, TR-041 and TR-042 with the pinned argument list and
  types, then sends a positional array with trailing nulls removed and each value's source text unchanged
  (TR-063). The node accepts `args` mixing but lets the named value win on overlap instead of Core's -8
  (`rbitcoin:crates/rbitcoin-rpc/src/methods/mod.rs:497-532`), and reports a missing argument as -32602 `<name>
  required` and a wrong type as -32602 `<name> must be a string` or `an integer`
  (`rbitcoin:crates/rbitcoin-rpc/src/methods/mod.rs:534-580`), so these checks happen at the edge. Interior nulls
  are forwarded; how the node reads them is a per-method column in `02`.
  Two methods are excepted from the removal of trailing nulls: `echo` and `echojson`, whose result is their
  parameters (`core:src/rpc/node.cpp:286-320`). Core's test calls `echojson(arg9=None)` and expects ten nulls
  back (`core:test/functional/rpc_named_arguments.py:31`); with the nulls removed the node would be sent `[]` and
  would echo that. For these two the edge MUST forward every value, nulls included. The node returns its
  positional parameters as it got them (`rbitcoin:crates/rbitcoin-rpc/src/methods/mod.rs:855-914`, read, not
  run). "Source text unchanged", as built: each value is copied from the request's bytes by its span, the spacing
  inside it and its escapes included; the values of named-only parameters are copied the same way into an options
  object, of which only the keys are written again (TR-040).
  Verified by: `rpc_named_arguments.py`; `differential`.
- **TR-084 Byte pass-through.** The node's `result` and `error` value bytes are copied unchanged; nothing is
  re-serialized except by TR-086. Visible consequence: object keys inside node results are sorted, because the
  node writes `serde_json` maps (`rbitcoin:crates/rbitcoin-rpc/src/server.rs:1067-1068`), where Core keeps
  insertion order. This is recorded as inherited node dialect.
  Verified by: `differential (node)`.
- **TR-085 Batches across owners.** Items run in order, one at a time, whatever their owner. A forwarded item
  becomes its own node request: client traffic never uses node batches, which share one node slot and fail the
  rest of the batch with -32603 when the queue fills (`rbitcoin:crates/rbitcoin-rpc/src/server.rs:1355-1379`,
  `:1286-1302`). Consecutive wallet items may travel to `rbw-walletd` together but execute in order.
  Verified by: `interface_rpc.py`; `probe:mixed-owner-batch` *(edge)*.
- **TR-086 Rewrite list.** Closed; a change needs an edit here.

  | Method | Rule |
  |---|---|
  | `help` | answered locally, TR-073 |
  | `getrpcinfo` | answered locally, TR-074 |
  | `stop` | answered locally, TR-072; lifecycle in `07` |
  | `validateaddress` | answered locally with Core's result, `error` and `error_locations` included for invalid input; never forwarded (the node omits them, `rbitcoin:docs/rpc.md:182`) |

  The calls the wallet must observe (`proxy-observed` in the overlay: `sendrawtransaction`, `submitpackage`,
  `submitblock`, `generate`, `generateblock`, `generatetoaddress`, `generatetodescriptor`, `invalidateblock`,
  `reconsiderblock`, `setmocktime`, `mockscheduler`) are forwarded and their reply is held until the wallet has
  processed the effect (`04-chain-sync.md` CS-061); `syncwithvalidationinterfacequeue` is answered by the front
  (CS-062).
  As built at steps S12 and S13 of `docs/m0-plan.md`: the rows `help`, `getrpcinfo` and `stop` are built.
  `validateaddress` needs address decoding, which is `rbw-util`'s (step S18); the edge hands it over unread
  (TR-080). The `proxy-observed` calls are held at step W3 of `docs/m1-plan.md`: when the node has a result,
  the edge calls each wallet process, one after the other, with `rbw_sent` and the txids that the node's result names (none
  after a call that changes the chain), or with `setmocktime` or `mockscheduler` as the client gave it, and then the client
  has the node's result, also when a wallet could not. `rbw_sent` is between the edge and its processes: a client that calls
  it gets `Method not found`. A process
  that starts after a `setmocktime` gets it before its first call.
  Verified by: `differential`; `probe:getnetworkinfo-fields`.

### 6.2 Profiles

- **TR-090 Dialect profile; no identity of our own in RPC.** Each listener has a method set (Core 32.1's methods
  minus `node-absent`, optionally narrowed) and a whitelist. It has no version of its own: `getnetworkinfo` is
  not rewritten (owner's decision, 2026-11-26: our own name everywhere, the front poses as nothing). Clients
  therefore see the node's values: `version` 190000 by default, which the node chose as an RPC shape floor so that
  typed clients keep working, `subversion` `/rbitcoin:<semver>/`, `protocolversion` 70016
  (`rbitcoin:docs/rpc.md:18-50`, `:171`). Core 32.1 would report 320100, `/Satoshi:32.1.0/` and 70017
  (`core:CMakeLists.txt:30-32`; `core:src/clientversion.h:26-29`; `core:src/node/protocol_version.h:12`).
  Consequences, stated so nobody is surprised:
  - A client that requires a higher `version` (Liana's bitcoind backend, for example) needs the operator to raise
    the node's own `--rpc-client-version` (managed mode has no option for it yet, `08` §4.2), the mechanism the
    node documents for this (`rbitcoin:docs/rpc.md:46-50`, `:65`). Each such client is listed with its number in
    the user documentation.
  - btcd-based clients compare `subversion` as a string after trimming `/Satoshi:` and `/`
    (`btcd:rpcclient/backend_version.go:96-142`), so they treat this endpoint as they treat the node: as a
    pre-0.19 bitcoind (`rbitcoin:docs/rpc.md:183`).
  - Neither JoinMarket implementation gates on the version (`00-overview.md` §8), so goal G8 is unaffected.

  Not built at steps S12 and S13 of `docs/m0-plan.md` beyond one listener set with one method set, that of
  TR-080: no option makes a second listener or narrows a set, and no step of that plan names one.
  Verified by: `probe:getnetworkinfo-fields`; `differential (node)`.
- **TR-091 Response profile.** Each listener has one: *strict* or *compat* (the default; `11-open-questions.md`
  Q6). Strict: every result the front builds is Core 32.1 with its defaults. Compat: strict plus the deprecated
  fields below. Explicit `-deprecatedrpc` values apply on top of either. Results passed through from the node
  are the same in both (TR-084). The switches at the pin:

  | Switch | Effect when set in Core | Source | Owner | Strict | Compat |
  |---|---|---|---|---|---|
  | `bip125` | `bip125-replaceable` (`yes`/`no`/`unknown`) in wallet `gettransaction`, `listtransactions`, `listsinceblock` entries | `core:src/wallet/rpc/transactions.cpp:59` | wallet | absent | present |
  | `bip125` | `bip125-replaceable` in mempool entries (`getrawmempool` verbose, `getmempoolentry`, ancestors, descendants) | `core:src/rpc/mempool.cpp:520`, `:627` | proxy | the node always sends it (`rbitcoin:docs/rpc.md:177`) | same |
  | `fullrbf` | `fullrbf` in `getmempoolinfo` | `core:src/rpc/mempool.cpp:1128`, `:1159` | proxy | the node always sends `true` (`rbitcoin:docs/rpc.md:177`) | same |
  | `warnings` | `warnings` becomes one string instead of an array in `getblockchaininfo`, `getnetworkinfo`, `getmininginfo` | `core:src/rpc/blockchain.cpp:1434`, `:1500`; `core:src/rpc/net.cpp:726`, `:793`; `core:src/rpc/mining.cpp:474`, `:524` | proxy, rewrite | the node's form | the node's form: a type change, not an added field, and typed clients take both forms |
  | `removeprunedfunds` | without it, `removeprunedfunds` answers -32 `DEPRECATION WARNING: ...` | `core:src/wallet/rpc/backup.cpp:115-117` | wallet | Core's default | Core's default: a method gate, not a field |

  `create_bdb` occurs only in a test (`core:test/functional/wallet_migration.py:48`). Typed clients that need
  compat: bitcoincore-rpc-json requires `bip125-replaceable` in `WalletTxInfo`, flattened into
  `GetTransactionResult` and `ListTransactionResult` (`crate:bitcoincore-rpc-json-0.19.0/src/lib.rs:685-700`,
  `:702-704`, `:721-724`), and as a boolean in `GetMempoolEntryResult` (`:1100-1134`); it and btcd accept
  `warnings` as string or array (`crate:bitcoincore-rpc-json-0.19.0/src/lib.rs:1010-1016`;
  `btcd:btcjson/chainsvrresults.go:427`).
  Not built at steps S12 and S13 of `docs/m0-plan.md`: the edge builds no result that a profile changes, and what
  it forwards is the same in both. The switch comes with the first such result, the wallet's (M1).
  Verified by: `wallet_deprecated_rbf.py`; `rpc_deprecated.py`; `differential`.

Conformance mode (test-only dialect) is not a profile; it belongs to `07` and `09` and is never on for a product
listener.

### 6.3 The node link

| Node fact | Source | Would show as | Hidden by |
|---|---|---|---|
| RPC exists only with `--rpc`, `--rpc-socket` or `--rpc-listen`; unix socket `{datadir}/rpc.sock` mode 0600, or `--rpc-socket` mode 0660 | `rbitcoin:docs/rpc.md:56-58`; `rbitcoin:crates/rbitcoin-rpc/src/auth.rs:58-60` | no link | `07` starts or requires it; TR-100 |
| TCP needs `Authorization: Bearer` from `{datadir}/rpc.token` (0600, minted when missing or empty) | `rbitcoin:docs/rpc.md:59`, `:68-72`; `rbitcoin:crates/rbitcoin-rpc/src/auth.rs:54-56`, `:162-214` | 401 | TR-100, TR-105 |
| 401 body `Unauthorized\n`, `WWW-Authenticate: Bearer realm="jsonrpc"` (Basic when a cookie file is set), connection closed | `rbitcoin:crates/rbitcoin-rpc/src/server.rs:620-648` | 401 | TR-105 |
| 16 work-queue slots; full is HTTP 503 `Work queue depth exceeded\n`, before any call runs | `rbitcoin:crates/rbitcoin-rpc/src/server.rs:30`, `:1024-1033`, `:1404-1410`; `rbitcoin:docs/rpc.md:64` | 503 | TR-101, TR-102 |
| a batch is one slot and fails its remainder with -32603 on overload | `rbitcoin:crates/rbitcoin-rpc/src/server.rs:1355-1379`, `:1286-1302` | partial batch | TR-085 |
| 256 connections per listener, accepted then dropped at the cap | `rbitcoin:crates/rbitcoin-rpc/src/server.rs:33`, `:74-116`; `rbitcoin:docs/rpc.md:80-81` | connection reset | TR-103 |
| 30 s deadline for headers, body and the next keep-alive request | `rbitcoin:docs/rpc.md:81-86`; `rbitcoin:crates/rbitcoin-rpc/src/server.rs:44` | stale pooled connection | TR-103 |
| routes only `/` and `/rest/` | `rbitcoin:crates/rbitcoin-rpc/src/server.rs:500-515` | 404 on `/wallet/<name>` | TR-054 |
| unix socket and TCP bind together, after catch-up, or before it when catch-up waits for peers | `rbitcoin:crates/rbitcoin-node/src/run.rs:245-272`, `:1149-1173`, `:1507-1510`; `rbitcoin:docs/operator/operations.md:548-550` | connection refused | TR-104 |
| no warmup answer: no `-28` in `rbitcoin:crates/rbitcoin-rpc/src` | `git grep` at the pin | connection refused | TR-071 |
| `--api-log` writes every RPC call with its parameters | `rbitcoin:docs/operator/operations.md:92`; `rbitcoin:crates/rbitcoin-rpc/src/server.rs:1680-1698` | descriptors in a log | TR-081 |

- **TR-100 Link transport.** The unix socket when co-located, else TCP with `Authorization: Bearer <token>`. The
  edge reads the token from its file itself; it never appears in argv, environment or logs (`06-security.md`
  SE-041). A unix socket of mode 0600 needs the edge to run as the node's user; 0660 needs its group.
  As built at step S13 of `docs/m0-plan.md`: the edge reads the token file when it builds a request on a TCP link
  and holds no token, which is first at the probe's first try (TR-104), not at start. It reads at most 4096
  bytes, takes them without the whitespace around them, as the node does
  (`rbitcoin:crates/rbitcoin-rpc/src/auth.rs:186-214`), and uses them only if every byte is printable ASCII, so
  that nothing in the file can leave the header line it is written into. A file that cannot be read, or holds no
  such token, means a request without `Authorization`, which the node answers 401 (TR-105); the file is then read
  again before each request. On a unix socket the file is never read (`06` SE-040).
  Verified by: `probe:node-link-credentials` *(edge)*; the edge's spawn tests against the fake node on TCP.
- **TR-101 Budget.** At most `PROXY_INFLIGHT` (default 8) forwarded requests are in flight on the link; others
  wait in the edge, still holding their worker (TR-013). Wait calls (`waitforblock`, `waitforblockheight`,
  `waitfornewblock`, `getblocktemplate` with `longpollid`) stop counting once forwarded, since the node drops
  their slot while they wait (`rbitcoin:docs/rpc.md:64`). With `rbw-chain`'s `NODE_INFLIGHT` of 4
  (`04-chain-sync.md` CS-080) the front uses at most 12 of the node's 16 slots.
  As built: a call takes its place before its request is written and gives it back when its reply is read or the
  call has failed; a call that waits for a place holds its worker and nothing at the node. A wait call is known
  by its method's name, and `getblocktemplate` by a `longpollid` in its first parameter that is not `null`; these
  give their place back as soon as their request is written. A call that is sent again after the node's 503
  (TR-102) keeps its place meanwhile. The probe (TR-104) and the tip request of TR-016 take no place.
  Verified by: `probe:node-budget` *(edge)*; the edge's spawn tests (six calls at once, two with the fake node at
  a time; four long polls at once).
- **TR-102 Node 503.** The node refuses at admission, before any call runs (sources in the table above). The
  edge retries with backoff (50 ms, doubling, capped at 1 s) until `NODE_ADMIT_DEADLINE` (default 30 s) and never
  shows the node's 503. Past the deadline a singleton answers Core's own overload reply (TR-013 form). In a batch
  where an earlier item has run, that item and every later one answer -32603 `Work queue depth exceeded` and do
  not run; Core never fails part of a batch for overload, and the node does the same thing here. This is the
  overload answer `04-chain-sync.md` CS-064 asks for.
  As built: the time runs from the call's first try, and the edge gives up when the next pause would end past the
  deadline, so the answer comes within `NODE_ADMIT_DEADLINE`, not after it. "An earlier item has run" means that
  an earlier item of the batch reached a method: a method the edge answers ran, or a forwarded call got anything
  from the link but this refusal and the `-28` of TR-104. An item that failed at its envelope, at the method
  lookup or at the parameter check ran nothing. So a batch whose first call for the node is refused, with nothing
  run before it, is answered whole as a singleton is, with Core's 503. In a batch of which something ran, the
  refused item and every later item that parses answer -32603 `Work queue depth exceeded` in their own version
  and do not run, whoever owns them; a later item that fails its envelope still gets its envelope error, and a
  notification still gets no entry. A pause that the edge's stop interrupts ends the call as the deadline does.
  Verified by: `probe:node-503-retry` *(edge)*; the edge's unit and spawn tests.
- **TR-103 Node connections.** The edge pools at most 16 connections per link and retires an idle pooled
  connection after 20 s, before the node's 30 s deadline. A connect failure, or a failure before the request
  was fully written, is retried on a new connection. A failure after the request was written and before a reply
  is retried once for a method the matrix marks read-only; any other item answers -1 `Node RPC connection lost;
  the call may have run`.
  As built: "pooled" means idle. A connection in use is not counted, and the number open at once is bounded by
  the workers, one each, and the probe. A connection goes back to the pool only after a whole reply that keeps it
  open, with no byte behind it. What is sent again and what is lost:
  - a connect that fails otherwise than as TR-104 says is tried twice more, 50 ms apart, and then counts as
    TR-104's;
  - a request that could not be written whole is sent again on another connection, whatever the method: a node
    cannot run a request it did not get whole;
  - a method that is not read-only, and is none of those the node parks (TR-101), which change nothing, MUST have
    a new connection, never a pooled one. A pooled connection that ends
    with no reply may have been closed while it was idle, or by a node that ran the call and then died, and
    nothing tells the two apart; the first build sent such a call again on another connection;
  - a pooled connection that ends or is reset before one byte of a reply has come is taken as closed while it
    was idle: the request, one that changes nothing, is sent again on another connection (`ClosedBeforeReply` of
    `rbw_http::ReplyParser`); this and the case before it together at most `NODE_POOL_MAX` + 2 times for one
    call, after which it answers as lost;
  - a request that was written and whose reply did not come whole, the connection having ended or broken inside
    the reply, or before it on a connection that was new, is sent again once when the method is read-only; any
    other method, and a read-only one the second time, answers -1 `Node RPC connection lost; the call may have
    run`;
  - a reply that does not come within `NODE_REPLY_TIMEOUT` (TR-106) answers the same and is not sent again,
    whatever the method: a second try would hold the worker as long again.

  The read-only methods are a closed list in the edge (`READ_ONLY` in `crates/rbw-edge-core/src/rpc.rs`), because
  the matrix has no column for them yet: every forwarded method whose name begins with `get` but
  `getblocktemplate`, and `decoderawtransaction`, `decodescript`, `echo`, `echojson`, `estimaterawfee`,
  `estimatesmartfee`, `testmempoolaccept` and `uptime`, 39 in all. The wait calls are not on it: sent again, they
  would wait again. The column is owed in `02`.
  Verified by: `probe:node-link-drop` *(edge)*; the edge's spawn tests (the fake node closing before, inside and
  after a reply; the pool's reuse, its cap and its idle time).
- **TR-104 Node not reachable.** Connection refused or a missing socket means the node is not serving; the edge
  answers per TR-071.
  As built: "not serving" is a state of the link, not a test made for each call. It holds from the start, and
  again from any connect that is refused or finds no socket. While it holds, every forwarded call is answered
  `-28` at once and clients' calls ask the node nothing. It ends when the edge's probe gets an answer:
  `getblockchaininfo` on the link every `NODE_PROBE_INTERVAL`, whose `chain` must be the launcher's (`07`
  LA-067); the launcher is then told (`node_serving`, `06` §3.1). The first time, the node is also given what the
  options of the start leave to the edge (`07` LA-057), on calls that take no place of TR-101 either: the time of
  `-mocktime` before the launcher is told, the peers of `-addnode` after it. A node of another chain is never
  served: the
  probe goes on, and one warning is logged, `rbw-edge: the node on the link answers for chain <theirs>, not
  <ours>: not serving`.
  Verified by: `probe:node-down-28` *(edge)*; the edge's spawn tests (no node, a node that appears, goes and
  comes back, a node of another chain).
- **TR-105 Node 401.** The edge re-reads the token file once and retries. A second 401 answers -1 `Node RPC
  rejected the edge's credentials` and logs the token path, never the token. A node 401 is never passed to a
  client.
  As built: the second reading and the second try happen once in each call. The log line is a warning, `rbw-edge:
  the node refused the token of <path>`, or on a unix socket, where no token is sent, `rbw-edge: the node refused
  a request on its socket as unauthorized`; a client's call writes it each time, the probe once, and the probe
  goes on probing. A token file that cannot be read gives a client the same answer. The link does not stop
  serving for a 401: the first call after the file is right again succeeds.
  Verified by: `probe:node-401` *(edge)*; the edge's spawn tests (a token that changes, one the file does not
  have, a file that is gone).
- **TR-106 Other node replies.** A reply that is not a JSON-RPC reply to the link id (non-JSON, wrong id, 404,
  405, 413) answers -1 `Unexpected reply from node RPC (HTTP <status>)` and is logged.
  As built at step S13 of `docs/m0-plan.md`: every status but 200, 401 and 503 answers with that status in the
  text; a 200 whose body is not the reply TR-082 describes answers `(HTTP 200)`. Two cases have no status to
  name. Bytes that are no HTTP reply this client reads (the rules of `rbw_http::ReplyParser`) answer -1
  `Unexpected reply from node RPC (not HTTP)`. A body larger than `NODE_REPLY_MAX`, declared or reached while
  reading, answers -1 `Node RPC reply too large` and is not read to its end. After any of these the connection is
  given up. Not built: the log line; none of these answers is logged yet.

  **Timeouts and sizes.** `NODE_REPLY_TIMEOUT`, 900 s, is the time from a request written to its reply read
  whole, for a call that is no long poll; past it TR-103 answers. Core has no such limit: a call holds its worker
  for as long as it runs. The edge has one because the node is another process and can hang, and a worker held
  for good is a worker lost; 900 s is what stock `bitcoin-cli` waits by default (`core:src/bitcoin-cli.cpp:65`),
  so no stock client is still listening when it ends. A long poll (TR-101) has no limit: its caller chose its
  timeout, and the edge's stop ends it (TR-016). `NODE_REPLY_MAX`, 256 MiB, bounds what one call makes the edge
  hold (`06` SE-074). Core has no bound here either; the number is several times the largest reply a node gives
  in practice (`getrawmempool true` on a full mempool, `getblock` at verbosity 3 of a 4 MB block).
  Verified by: `probe:node-garbage` *(edge)*; the edge's spawn tests (each fault of the fake node).

**The link's numbers, as built at step S13 of `docs/m0-plan.md`.** They are constants of the edge (`LinkLimits`
in `crates/rbw-edge-core/src/link.rs`), not options. Only the first two had a name here before.

| Name | Field of `LinkLimits` | Value | Requirement |
|---|---|---|---|
| `PROXY_INFLIGHT` | `inflight` | 8 calls in flight | TR-101 |
| `NODE_ADMIT_DEADLINE` | `admit_deadline` | 30 s | TR-102 |
| admission backoff | | 50 ms, doubling, at most 1 s | TR-102 |
| `NODE_POOL_MAX` | `pool_max` | 16 idle connections | TR-103 |
| `NODE_IDLE_RETIRE` | `idle_retire` | 20 s | TR-103 |
| `NODE_IO_TIMEOUT` | `io_timeout` | 30 s, for a TCP connect and for the writing of a request | TR-103 |
| `NODE_REPLY_TIMEOUT` | `reply_timeout` | 900 s | TR-106 |
| `NODE_REPLY_MAX` | `reply_max` | 256 MiB | TR-106 |
| `NODE_PROBE_INTERVAL` | `probe_interval` | 1 s | TR-104 |
| `BATCH_REPLY_MAX` | (in `rpc.rs`) | 256 MiB | TR-044 |

**The link's answers.** Each but the first of TR-102 is a JSON-RPC error in the client's own version: HTTP 500
for a version 1 call, 200 for a version 2 call and for an item of a batch (TR-111).

| Case | Answer | Requirement |
|---|---|---|
| the node is not serving; the connection is refused; there is no socket | -28 `Waiting for the node` | TR-071, TR-104 |
| the node's 503 until the deadline, nothing of the request having run | HTTP 503 `Work queue depth exceeded`, `Cache-Control: no-store` | TR-102, TR-013 |
| the same, in a batch of which something ran | -32603 `Work queue depth exceeded`, for that item and every later one | TR-102 |
| the node's 401 twice | -1 `Node RPC rejected the edge's credentials` | TR-105 |
| the request written, the reply lost or late | -1 `Node RPC connection lost; the call may have run` | TR-103, TR-106 |
| a status other than 200, 401 and 503; a 200 that is not the reply | -1 `Unexpected reply from node RPC (HTTP <status>)` | TR-106 |
| no HTTP reply | -1 `Unexpected reply from node RPC (not HTTP)` | TR-106 |
| a body past `NODE_REPLY_MAX` | -1 `Node RPC reply too large` | TR-106 |
| a wait call ended by the edge's stop | the node's tip, as a result | TR-016 |
| another long poll ended by the edge's stop | -9 `Shutting down` | TR-016 |

### 6.4 What a whole-body pass-through would have exposed

Each row is a difference between the node's envelope and Core's; TR-082 rebuilds the envelope, so none reaches
a client unless the last column says "inherited".

| Case | Core | Node | Handled by |
|---|---|---|---|
| `"jsonrpc":"1.1"` | -32600 `JSON-RPC version not supported` (`core:src/rpc/request.cpp:224-231`) | version 1 (`rbitcoin:crates/rbitcoin-rpc/src/server.rs:1145-1153`) | TR-032 |
| `"jsonrpc":null` | version 1 (`core:src/rpc/request.cpp:217-219`) | -32600 `jsonrpc field must be a string` (`rbitcoin:crates/rbitcoin-rpc/src/server.rs:1151`) | TR-032 |
| `method` not a string | `Method must be a string` (`core:src/rpc/request.cpp:236-237`) | `Missing method` (`rbitcoin:crates/rbitcoin-rpc/src/server.rs:1668-1676`) | TR-032 |
| bad `params` | -32600 `Params must be an array or object`, version 1 HTTP 400 | -32602 `params must be array or object`, version 1 HTTP 500 (`rbitcoin:crates/rbitcoin-rpc/src/server.rs:1503-1513`, `:1188-1194`) | TR-032 |
| version 2 envelope error | HTTP 400, version 2 body (TR-034) | HTTP 200 (`rbitcoin:crates/rbitcoin-rpc/src/server.rs:1410-1414`, `:1620-1621`) | TR-034 |
| version 2 notification with an envelope error | error body (TR-034) | no reply (`rbitcoin:crates/rbitcoin-rpc/src/server.rs:1650-1651`) | TR-034 |
| batch item with a bad version and no `id` | reply without `id` (`core:src/rpc/request.cpp:71`) | `"id":null` (`rbitcoin:crates/rbitcoin-rpc/src/server.rs:1382-1387`) | TR-035 |
| non-object batch item after another item | previous item's id and version | `"id":null`, version 1 (`rbitcoin:crates/rbitcoin-rpc/src/server.rs:1658-1665`) | TR-035 |
| top-level scalar | `Top-level object parse error` | `Parse error` (`rbitcoin:crates/rbitcoin-rpc/src/server.rs:1345-1352`) | TR-031 |
| overload | 503, `Work queue depth exceeded`, default content type, `no-store` | 503 `Work queue depth exceeded\n`; -32603 per remaining batch item | TR-102 |
| 401 | empty body, `Basic`, 250 ms delay on bad credentials | `Unauthorized\n`, `Bearer`, `Connection: close` | section 2, TR-105 |
| `/wallet/<name>` | routed | 404 | TR-054 |
| connection cap | 16, kernel backlog | 256, accept then drop | TR-012, TR-103 |
| missing argument | -1 with help text | -32602 `<name> required` (`rbitcoin:crates/rbitcoin-rpc/src/methods/mod.rs:534-538`) | TR-083 |
| wrong argument type | -3 `Wrong type passed:` | -32602 `<name> must be ...` (`rbitcoin:crates/rbitcoin-rpc/src/methods/mod.rs:541-580`) | TR-083 |
| named and positional overlap | -8 | named wins (`rbitcoin:crates/rbitcoin-rpc/src/methods/mod.rs:521-532`) | TR-083 |
| warmup | -28 | connection refused | TR-071, TR-104 |
| `stop` | `Bitcoin Core stopping` | `rbitcoin stopping` (`rbitcoin:crates/rbitcoin-rpc/src/methods/mod.rs:704-830`) | TR-072 |
| `help` | categorized | flat list (`rbitcoin:crates/rbitcoin-rpc/src/methods/mod.rs:834-843`) | TR-073 |
| `getrpcinfo` | two keys | adds `uptime`, `methods` (`rbitcoin:crates/rbitcoin-rpc/src/methods/mod.rs:1178-1198`) | TR-074 |
| `getnetworkinfo` | 320100, `/Satoshi:32.1.0/`, 70017 | 190000, `/rbitcoin:<v>/`, 70016 | not hidden, by decision (TR-090): clients see the node's values |
| invalid `validateaddress` | `error`, `error_locations` | `{isvalid:false}` only | TR-086 |
| key order inside results | insertion order | sorted | inherited (TR-084) |
| unknown Core name | `Method not found` | often `<m> is not supported (see docs/rpc.md)` | TR-080 |

## 7. Client habits

### JoinMarket 0.9.12

- One persistent `http.client.HTTPConnection`; requests are `{"method","params","id"}` with no `jsonrpc` field and
  HTTP Basic (`jm:src/jmclient/jsonrpc.py:60-66`, `:79-82`, `:136-144`).
- 401 raises a connection error (`:91-94`); any status but 200, 404 and 500 raises `unknown error in JSON-RPC`
  (`:96-99`), and `_rpc` then stops the reactor (`jm:src/jmclient/blockchaininterface.py:416-446`). A 400, 403 or
  503 ends the process.
- The body is parsed with floats as `Decimal` (`jm:src/jmclient/jsonrpc.py:103`); the reply's `id` must equal the
  request's (`:160-161`) and `error` is read as a key (`:163-165`).
- `BadStatusLine`, `RemoteDisconnected` among them, makes it reconnect and resend, up to 100 times (`:107-108`,
  `:150-156`); ECONNRESET and EPIPE reconnect and retry (`:110-118`).
- First calls go to an empty URL, which `http.client` sends as `/` (`cpython:Lib/http/client.py:1211`): it calls
  `getblockchaininfo` (`jm:src/jmclient/blockchaininterface.py:334`), then sets `/wallet/` + name with no
  encoding (`:352`) and sends `listwallets`, `loadwallet` and `getwalletinfo` (`:354-363`) and every later call,
  node methods included (`getblockcount` `:624`, `sendrawtransaction` `:542`, `gettxoutproof` `:655`), to that
  path.
- `rescanblockchain` runs on a second connection in its own thread and blocks until done (`:373-398`).
- The cookie is split on `:` (`jm:src/jmclient/configure.py:830-839`).

Requirements:

- **TR-110** A version 1 reply carries `result`, `error` and the request's `id` (TR-033).
  Verified by: `interface_rpc.py`.
- **TR-111** For a well-formed version 1 request from an authorized user, the front answers only 200, 404 or 500,
  apart from Core's own overload 503 (TR-013) and whitelist 403 (TR-027). Node-link faults become -1 with HTTP
  500 (TR-103, TR-105, TR-106).
  Verified by: `probe:jm-status-set` *(edge)*.
- **TR-112** Node methods and `listwallets`/`loadwallet` work on `/wallet/<name>` before the wallet is loaded
  (TR-054).
  Verified by: `probe:node-method-on-wallet-path`.
- **TR-113** A long call on one connection does not stall calls on another (TR-013 worker pool).
  Verified by: `probe:concurrent-long-call`.
- **TR-114** The edge never closes a connection after reading a complete request without writing its reply,
  except where Core does (TR-003 to TR-005, TR-014). JoinMarket, jsonrpc 0.18 and btcd all resend after such a
  close, which would run a send call twice.
  Verified by: `probe:no-silent-close` *(edge)*.

### joinmarket-ng

- Version 2 requests with integer ids (`jmng:descriptor_wallet.py:418-423`); wallet-scoped calls always go to
  `<rpc_url>/wallet/<name>` (`:264`, `:426-433`).
- It parses the JSON whatever the status, raises on `error`, then checks the status (`:436-453`). Batches are
  version 2, 500 calls per POST, ids are chunk offsets, replies are mapped by id, foreign ids ignored, missing
  ones turned into errors, a non-list reply raised (`:496-601`).
- Error matching on the lowercased string `RPC error <code>: <message>`: `RPC error -18` triggers a reload
  (`:267-270`); `already loading` or `wallet is already being loaded` means wait and poll `listwallets`
  (`:273-283`, `:100-107`); `rpc error -4` with `rescan` means a rescan is running (`:286-289`); `-32601` or
  `method not found` means wallet support is off (`:292-307`); `not found`, `does not exist` or `-18` during load
  means create (`:699-703`); `private keys disabled` on `getnewaddress` (`:2312-2324`).
- Timeouts: connect 10 s, read 600 s (`:44-66`); imports 1800 s (`:82-89`); recovery rescans unbounded
  (`:68-76`). The rescan kick uses a 2 s client timeout and treats the timeout as success, expecting the server
  to keep scanning (`:1296-1316`).

Requirements:

- **TR-115** A client disconnect never cancels or rolls back a call already dispatched. Core has no
  cancellation: it drops the connection while the handler keeps its request, and the reply finds no client
  (`core:src/httpserver.cpp:1176-1200`, `:601-603`). This covers wallet calls (`rescanblockchain`,
  `importdescriptors`, `loadwallet`, `createwallet`) and forwarded calls.
  Verified by: `probe:disconnect-mid-call`.
- **TR-116** The texts of TR-051 and TR-053 are emitted exactly. `wallet is already being loaded` does not exist
  in Core; joinmarket-ng also accepts Core's `Wallet already loading.`. Core's `getnewaddress` on a wallet without
  keys says `Error: This wallet has no available keys` (`core:src/wallet/rpc/addresses.cpp:46-47`), so the
  `private keys disabled` branch stays dead on Core and on the front.
  Verified by: `wallet_multiwallet.py`; `differential`.

### bitcoincore-rpc 0.19 (jsonrpc 0.18)

- Every request is version 2 with an integer nonce (`crate:jsonrpc-0.18.0/src/client.rs:52-60`); the reply's
  `jsonrpc` must be absent or `"2.0"` and its `id` must match (`:122-128`).
- The path is taken verbatim from the configured URL (`crate:jsonrpc-0.18.0/src/http/simple_http.rs:286-340`).
- Request line `POST <path> HTTP/1.1` with `Content-Type`, `Content-Length` and Basic auth (`:144-166`) on a
  persistent socket, resent once on a fresh socket when the write fails or the first read is empty (`:168-191`).
- The status line must start `HTTP/1.1 ` (`:203-208`); headers are lowercased and matched on the prefix
  `content-length: ` with one space (`:213-238`); a chunked reply is refused (`:231-236`); 401 is an error
  without reading the body (`:240-243`); the body is parsed before the status, and a non-200 with an unparseable
  body is an HTTP error (`:245-276`). Default timeout 15 s (`:27`).
- `handle_defaults` drops trailing nulls and fills interior ones
  (`crate:bitcoincore-rpc-0.19.0/src/client.rs:101-147`), but some calls send explicit nulls: `getnewaddress`
  (`:891`), `getrawchangeaddress` (`:896`), `generate` (`:917`).
- The cookie's first line is split at the first `:` (`:205-216`); `version()` reads `getnetworkinfo.version`
  (`:245-252`).

Requirements:

- **TR-117** An HTTP/1.1 request gets an HTTP/1.1 status line, `Content-Length` with one space after the colon,
  and no chunked encoding (TR-008).
  Verified by: `probe:response-headers`; `differential`.
- **TR-118** `getnewaddress` with `[null, null]` and similar explicit nulls are accepted (TR-041); the typed
  fields of TR-091 are present in compat.
  Verified by: `probe:null-trailing-positional-count`; `differential`.

### btcd rpcclient (HTTP POST mode)

- Singletons carry `"jsonrpc":"1.0"`, batches `"2.0"` (`btcd:rpcclient/infrastructure.go:1016-1018`;
  `btcd:btcjson/jsonrpc.go:17-18`), so singletons get version 1 replies.
- Each request uses a new connection (`httpReq.Close = true`, `btcd:rpcclient/infrastructure.go:794`); transport errors are
  retried up to 10 times with backoff (`:784-830`).
- The body is parsed whatever the status; an unparseable one becomes `status code: %d, response: %q`
  (`:863-878`).
- Backend detection calls `getinfo`; error code -32601 means bitcoind, and then `getnetworkinfo.subversion` is
  parsed (`:1634-1684`; `btcd:rpcclient/backend_version.go:96-142`). A unix socket address is supported
  (`infrastructure.go:1376-1399`).

Requirements:

- **TR-119** `getinfo` answers -32601 `Method not found` (TR-038, TR-080; it is not a Core 32.1 method).
  Verified by: `probe:getinfo-32601`.
- **TR-120** `subversion` is the node's, unrewritten (TR-090): btcd-based clients behave toward this endpoint as
  they do toward the node.
  Verified by: `probe:getnetworkinfo-fields`.

### Core's own client code and harnesses

- `AuthServiceProxy` sends version 2 with ids and sends mixed calls as `{"args":[...], <named>}`
  (`core:test/functional/test_framework/authproxy.py:107-124`). It requires `Content-Type` to be exactly
  `application/json`, else -342 `non-JSON HTTP response with '<status> <reason>' from server: <body>`
  (`:186-190`); a 204 must have an empty body (`:181-184`); a version 2 reply with a non-200 status is -342
  (`:141-145`); a reply without `jsonrpc` is accepted (`:129-139`).
- `wait_for_rpc_connection` tolerates -28, -342, ECONNREFUSED, ECONNRESET, ETIMEDOUT, ECONNABORTED and a missing
  cookie, treats a successful `getblockcount` as up, then waits for `getmempoolinfo.loaded`
  (`core:test/functional/test_framework/test_node.py:370-374`, `:405-440`).
- The cookie is read from `<datadir>/<chain>/.cookie` and split on `:`
  (`core:test/functional/test_framework/util.py:604-626`).
- Wallet paths: the test framework uses `urllib.parse.quote`, which keeps `/`
  (`core:test/functional/test_framework/test_node.py:484-490`); `bitcoin-cli` percent-encodes everything but
  unreserved characters (`core:src/bitcoin-cli.cpp:1292-1295`; `core:src/common/url.cpp:42-62`).
- `bitcoin-cli`: 401 gives `Authorization failed: ...`; 503 prints `Server response: <body>`; any other status
  of 400 or more except 400, 404 and 500 gives `server returned HTTP error <n>`; an empty body gives `no response
  from server` (`core:src/bitcoin-cli.cpp:1237-1261`).

Requirements:

- **TR-121** The 503 bodies are Core's exact text (`bitcoin-cli` prints them;
  `core:test/functional/interface_rpc.py:86` asserts one).
  Verified by: `interface_rpc.py`.
- **TR-122** `getblockcount` does not succeed before the startup wallets are loaded, since harnesses take it as
  ready (TR-070 covers it).
  Verified by: `wallet_startup.py`.

## 8. Facts to confirm on the 32.1 binary

Each probe records status line, all headers in order, and body bytes. *(edge)* probes have no Core run.

| Probe | Send | Record |
|---|---|---|
| `rpcallowip-reject` | connect from an address outside the allow list, then send a valid POST | whether any byte is answered before close |
| `header-name-case` | `authorization:` and `AUTHORIZATION:` instead of `Authorization:` | status |
| `head-put-405` | HEAD and PUT on `/` and `/wallet/x` | status, headers, whether a body is sent for HEAD |
| `path-edge-cases` | POST to `/wallet`, `/?x`, `//`, `http://host/`, `/wallet/` | status per target |
| `response-headers` | HTTP/1.1 and HTTP/1.0 POSTs: success, -32601, 401, 404, 405, 413, 503 | header names and order, `Date` format |
| `http10-keepalive` | HTTP/1.0 with and without `Connection: keep-alive` | `Connection`, `Content-Length`, whether the socket stays open |
| `edge-internal-fault` *(edge)* | fault injected in the edge handler | 500, `Connection: close`, body text |
| `shutdown-503` | a POST sent right after `stop` replies | status, body (empty or `Request rejected during server shutdown`) |
| `401-headers` | no header; bad password; malformed base64 | headers, body, delay, whether the connection stays open |
| `rpcauth-uppercase-hex` | `-rpcauth` with the hash in upper case | status |
| `cookie-path-per-chain` | start on main, testnet3, testnet4, signet, regtest; stop | cookie path, mode, contents shape (never the value), deletion |
| `whitelist-batch-missing-method` | whitelisted user, batch with an item lacking `method` | status, error code and message |
| `node-link-credentials` *(edge)* | traffic between edge and node during a client call | no client `Authorization` on the link |
| `top-level-scalar` | bodies `1`, `"x"`, `null`, `true` | status and body |
| `envelope-errors` | each row of TR-032 as a singleton, versions 1 and 2, with and without `id` | status and body |
| `v2-envelope-error-status` | `{"jsonrpc":"2.0","id":1}` and `{"jsonrpc":"2.0","id":1,"method":"x","params":1}` | status and body |
| `v2-notification-envelope-error` | the same without `id` | status and body |
| `batch-stale-id` | `[{"id":7,"method":"getblockcount"}, 5]`, and with a `jsonrpc":"2.0"` first item | the second entry |
| `batch-nonobject-after-notification` | `[{"jsonrpc":"2.0","method":"getblockcount"}, 5]` | status, entries |
| `warmup-unknown-method` | during warmup: `nosuchmethod`, `help`, `stop` | code and message |
| `warmup-status-strings` | poll during startup with wallets in `-wallet` and `settings.json` | each distinct -28 message, bytes |
| `order-whitelist-vs-warmup` | during warmup, a whitelisted user calling a method outside its set | 403 or -28 |
| `named-arg-errors` | each error of TR-040 | message bytes |
| `null-trailing-positional-count` | `getnewaddress` with `[null, null]`, `[null, null, null]`; `getblockhash` with `[0, null]` | status and body |
| `wallet-url-decoding` | wallets named `a/b`, `a b`, `a+b`, `a%`, `a?x`; paths `%2F`, `%2f`, `+`, trailing `%`, `%4` | resolved name or -18 |
| `loadwallet-missing-text` | `loadwallet` of a name with no directory | full message |
| `node-method-on-wallet-path` | `getblockcount`, `listwallets`, `loadwallet` on `/wallet/<not loaded>` | result |
| `amount-parse-grid` | `sendtoaddress` amounts: `1e-8`, `0.000000010`, `0.000000001`, `01`, `.5`, `5.`, `+1`, `"1"`, `1E+2`, `-0`, `21000001` | code and message per value |
| `node-down-28` *(edge)* | wallet and forwarded calls while the node is in each phase | -28 message |
| `stop-reply` | `stop`, `stop 1000` | result bytes, time to reply |
| `getnetworkinfo-fields` | `getnetworkinfo` with and without `-uacomment` | `version`, `subversion`, `protocolversion`, `warnings` type |
| `unknown-method-local` *(edge)* | `getinfo`, `gettxoutsetinfo`, `nosuchmethod` | answered without a node request |
| `node-api-log-clean` *(edge)* | every gap-fill and rewrite call with `<xpub>`-style test descriptors, node `--api-log` on | no descriptor or key in the log |
| `mixed-owner-batch` *(edge)* | batch mixing wallet, forwarded, gap-fill and unknown items | order of execution and entries |
| `node-budget` *(edge)* | 40 concurrent forwarded calls | peak in-flight on the link |
| `node-503-retry` *(edge)* | fault proxy answers 503 for 1 s, then for 40 s | client sees success, then TR-102's answer |
| `node-link-drop` *(edge)* | fault proxy drops the connection after the request, for a read-only and a send call | retry or -1 |
| `node-401` *(edge)* | rotate the token file under a running edge | retry succeeds; with an unreadable file, -1 |
| `node-garbage` *(edge)* | fault proxy returns HTML, a wrong id, 404 | -1 message |
| `jm-status-set` *(edge)* | JoinMarket's request shape across fault cases | status set is 200, 404, 500 |
| `concurrent-long-call` | `waitfornewblock` on one connection, `getblockcount` on another | second reply time |
| `no-silent-close` *(edge)* | idle-timeout and shutdown races around a pipelined request | every read request answered or rejected per Core |
| `disconnect-mid-call` | `rescanblockchain` with the client closing after 2 s | `getwalletinfo.scanning` continues; scan completes |
| `getinfo-32601` | `getinfo`, version 1 | status and body |

## 9. Corrections and cross-spec notes

Statements in the plan that source contradicts:

1. "joinmarket-ng matches `already being loaded`": no Core string contains it. A concurrent load is -4 `Wallet
   already loading.` (`core:src/wallet/wallet.cpp:378`); an already loaded wallet is -35 `Wallet "<name>" is
   already loaded.` (`core:src/wallet/rpc/wallet.cpp:270`). joinmarket-ng matches both `already loading` and the
   longer form (`jmng:descriptor_wallet.py:283`), so Core's text suffices.
2. "TCP RPC binds only after catch-up": the unix socket and TCP bind together in `start_rpc_listener`
   (`rbitcoin:crates/rbitcoin-node/src/run.rs:245-272`), after catch-up, or before it when the catch-up waits for
   peers (`rbitcoin:crates/rbitcoin-node/src/run.rs:1149-1173`; `rbitcoin:docs/operator/operations.md:548-550`). The unix link is absent too.
3. "`.cookie` at `<datadir>/<chain>/`": mainnet's chain directory is empty, so its cookie is `<datadir>/.cookie`
   (`core:src/chainparamsbase.cpp:44`).
4. Node-bound calls arriving on `/wallet/<name>` must be sent to `/`; the node routes nothing else
   (`rbitcoin:crates/rbitcoin-rpc/src/server.rs:500-515`).

Notes for sibling specs (this file does not edit them):

5. `02-rpc-overlay.toml` says a `node-absent` client gets "the node's Method not found"; TR-080 answers locally
   with Core's text.
6. The overlay's `rewrite` means "forwarded, reply rewritten"; TR-086 answers `help`, `getrpcinfo`, `stop` and
   `validateaddress` without forwarding.
7. The overlay's `generatetodescriptor = proxy-observed` must still meet TR-081 (no descriptor to the node).
8. The overlay key `rpc_discover` names the wire method `rpc.discover`.
9. `02-rpc-matrix` has no read-only column, which TR-103 needs; until it has one the list is in the edge.
10. The overlay says of a `gapfill` method that the front answers it "itself". Four are answered by the edge and
    the others by `rbw-util` (TR-080); the overlay has one word for both.

## Unverified

Not normative until the named probe or a source read settles it.

- The node's 503 `Content-Type` (axum's default for a string body) and its 405 body for a non-POST.
- Whether the node's 16 work-queue slots are shared by the unix and TCP listeners.
- The node's `warnings` form (string or array) in `getblockchaininfo` and `getnetworkinfo`.
- How the node reads interior `null` arguments, per method.
- What the node's `--api-log` line holds for `generatetodescriptor`. (That it accepts the call is read, not run:
  `rbitcoin:crates/rbitcoin-rpc/src/methods/mine.rs:236-247`.)
- Settled by `conformance/oracles/transport.py`, which asks the released 32.1 and then ours the same bytes
  (`conformance/probes/core-32.1/results/http.json`): the order of the response headers, the case of header names,
  the body of a 405 to HEAD, a connection after 401, HTTP/1.0 keep-alive, the paths, the answers to a version 2
  envelope error and to a malformed version 2 notification, the ids of batch items that are no object, the
  whitelist's answers to a batch, and which texts and numbers are an amount. Ours gave the same answers.
- That `bitcoind` emits the warmup strings untranslated with U+2026, and the order they appear in
  (`probe:warmup-status-strings`); whether `Rescanning…` appears during warmup for a startup wallet.
- The full message assembly for `loadwallet` of a missing wallet (`probe:loadwallet-missing-text`).
- Whether `rpc_help.py` passes when `help` lists fewer methods than Core.
- Whether any client gates on `protocolversion` (node 70016, Core 70017).
- Settled by a source read at step S11, and stated in TR-010: Core's HTTP layer runs a dispatched call to its end
  after the client has gone and discards the reply. What `probe:disconnect-mid-call` still has to show is the
  wallet's side: that a rescan goes on.
- For a forwarded `waitfornewblock` pending at edge shutdown in sidecar mode, that answering from the current tip
  is what `feature_shutdown.py` accepts.
- That the real node's `echo` and `echojson` return trailing nulls as they got them (TR-083), and how it reads an
  interior null of each forwarded method: read in its source, never run.
- Every answer of section 6.3 against a real node. Step S13 of `docs/m0-plan.md` proved them against the fake
  node of `rbw-testkit`, which follows the node's source and was itself never compared with a running node. Among
  what that leaves open: what the node's HTTP library does with the edge's `Host: rbitcoin-node`, and how it
  frames a reply of several megabytes.
- `NODE_REPLY_TIMEOUT`, `NODE_REPLY_MAX`, `BATCH_REPLY_MAX` and the pool's and the probe's numbers at their
  product values: the tests reach each rule with small values (a test build's link numbers, a small batch bound
  in a unit test), and unit tests hold the product's numbers to this document, `NODE_IO_TIMEOUT` excepted.
