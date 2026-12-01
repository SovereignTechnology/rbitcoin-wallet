//! The real `rbw-edge` binary with the test as its launcher: the control channel, binding, the allow
//! list, and the stop. The checks that mirror Core's tests name the file and line.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::net::{SocketAddr, TcpListener};
use std::time::{Duration, Instant};

use common::{
    Binary, Edge, End, Http, PATIENCE, assert_reply, config, get, has_ipv6_loopback, header, note,
    own_address, subnet,
};
use rbw_edge_core::BUILD_IDENTITY;
use rbw_ipc::{Hello, Message, PROTOCOL_VERSION, RecvError, Role};

/// Core's text for the user when its HTTP server cannot start (`core:src/init.cpp:1635-1636`).
const INIT_ERROR: &str = "Unable to start HTTP server. See debug log for details.";

fn index_of(log: &[String], what: &str) -> usize {
    log.iter()
        .position(|line| line.contains(what))
        .unwrap_or_else(|| panic!("no log line with {what:?}\n{}", log.join("\n")))
}

/// Hello both ways, the configuration, `listeners_bound` with the kernel's port, a request, `shutdown`,
/// exit status 0, and Core's start and stop lines in Core's order (`core:src/httpserver.cpp:1367`,
/// `:1389-1400`, `:1407`, `:1419-1449`).
#[test]
fn an_edge_starts_serves_and_stops_on_shutdown() {
    let (edge, addr) = Edge::start_one(Binary::Product, config());
    assert!(addr.ip().is_loopback() && addr.port() != 0, "{addr}");

    // A path nobody registered is Core's 404.
    let mut client = Http::connect(addr);
    let reply = client.request(get("/none"));
    assert_reply(&reply, 404, b"");
    assert_eq!(header(&reply, "Cache-Control"), Some("no-store"));

    let log = edge.shutdown();
    let order = [
        "http debug Allowing HTTP connections from: 127.0.0.0/8 ::1/128 ",
        "all info Binding RPC on address 127.0.0.1 port 0",
        "http debug Initialized HTTP server",
        "http debug set work queue of depth 16",
        "all info Starting HTTP server with 4 worker threads",
        "http debug Interrupting HTTP server",
        "http debug Stopping HTTP server",
        "http debug Waiting for HTTP worker threads to exit",
        "http debug Waiting for HTTP clients to disconnect gracefully",
        "http debug Stopped HTTP server",
    ];
    let positions: Vec<usize> = order.iter().map(|what| index_of(&log, what)).collect();
    assert!(positions.is_sorted(), "{positions:?}\n{}", log.join("\n"));
    // The keep-alive client was dropped by the stop.
    assert_eq!(client.end(), End::Closed);
}

/// Core's default binds, `::1` and `127.0.0.1` (`core:src/httpserver.cpp:219-220`): one that cannot
/// be bound is a warning, and start-up goes on with the other (`:1373-1378`).
#[test]
fn the_default_binds_need_only_one_to_succeed() {
    let mut config = config();
    config.binds = vec!["[::1]:0".parse().unwrap(), "127.0.0.1:0".parse().unwrap()];
    let (edge, addrs) = Edge::start(Binary::Product, config);
    if has_ipv6_loopback() {
        note("the_default_binds_need_only_one_to_succeed: ::1 is here, both addresses must bind");
        assert_eq!(addrs.len(), 2, "{addrs:?}");
        assert!(addrs[0].is_ipv6() && addrs[1].is_ipv4(), "{addrs:?}");
    } else {
        note("the_default_binds_need_only_one_to_succeed: no ::1 here, its bind must fail");
        assert_eq!(addrs.len(), 1, "{addrs:?}");
        edge.wait_log("all warning Binding RPC on address [::1]:0 failed: ");
    }
    for &addr in &addrs {
        assert_reply(&Http::connect(addr).request(get("/none")), 404, b"");
    }
    let log = edge.shutdown();
    index_of(&log, "all info Binding RPC on address ::1 port 0");
    index_of(&log, "all info Binding RPC on address 127.0.0.1 port 0");
}

/// No address can be bound: Core's warning for the address, its error
/// (`core:src/httpserver.cpp:778`, `:1375`, `:1385`), `init_error` with the text Core gives the user,
/// and a failing exit status.
#[test]
fn no_bind_possible_is_an_init_error() {
    let mut config = config();
    // TEST-NET-1: not an address of this machine.
    config.binds = vec!["192.0.2.1:0".parse().unwrap()];
    let mut edge = Edge::configure(Binary::Product, config);
    match edge.recv() {
        Ok(Message::InitError { text }) => assert_eq!(text, INIT_ERROR),
        other => panic!("{other:?}\n{}", edge.log_text()),
    }
    let status = edge.wait_exit();
    assert_eq!(status.code(), Some(1), "{}", edge.log_text());
    let log = edge.checked_log();
    let warning = &log[index_of(
        &log,
        "all warning Binding RPC on address 192.0.2.1:0 failed: ",
    )];
    assert!(
        warning.contains(
            "failed: Unable to bind to 192.0.2.1:0 on this computer (bind returned error "
        ),
        "{warning}"
    );
    index_of(&log, "all error Unable to bind any endpoint for RPC server");
    assert!(matches!(edge.recv(), Err(RecvError::Closed)));
}

/// `check_socket_exclusivity` (`core:test/functional/interface_http.py:186-195`): nobody else can
/// bind the edge's port. A second edge told to bind it fails with Core's text
/// (`core:src/httpserver.cpp:774`), and the first goes on serving.
#[test]
fn a_second_edge_on_a_taken_port_is_refused() {
    let (first, addr) = Edge::start_one(Binary::Product, config());
    let competing = TcpListener::bind(addr);
    assert!(competing.is_err(), "another socket bound {addr}");

    let mut config = config();
    config.binds = vec![addr];
    let mut second = Edge::configure(Binary::Product, config);
    match second.recv() {
        Ok(Message::InitError { text }) => assert_eq!(text, INIT_ERROR),
        other => panic!("{other:?}\n{}", second.log_text()),
    }
    assert_eq!(second.wait_exit().code(), Some(1));
    let log = second.checked_log();
    index_of(
        &log,
        &format!(
            "all warning Binding RPC on address {addr} failed: Unable to bind to {addr} on this \
             computer. Test Core is probably already running."
        ),
    );

    assert_reply(&Http::connect(addr).request(get("/none")), 404, b"");
    first.shutdown();
}

/// `-server=0`: the launcher names no address and the edge serves nothing until it is stopped.
#[test]
fn no_bind_address_means_no_server() {
    let mut config = config();
    config.binds = Vec::new();
    let (edge, addrs) = Edge::start(Binary::Product, config);
    assert!(addrs.is_empty(), "{addrs:?}");
    let log = edge.shutdown();
    assert!(log.is_empty(), "{log:?}");
}

/// `spec/06-security.md` SE-018: a hello of another build, of another program or of another protocol
/// version ends the channel before the edge says anything.
#[test]
fn a_wrong_hello_ends_the_edge() {
    // `spec/07-launcher.md` LA-217: the edge's identity is the one every binary takes from `rbw-ipc`.
    assert_eq!(BUILD_IDENTITY, rbw_ipc::BUILD_IDENTITY);
    let wrong = [
        Hello::new(Role::Launcher, "another build"),
        Hello::new(Role::Chain, BUILD_IDENTITY),
        Hello {
            protocol: PROTOCOL_VERSION + 1,
            role: Role::Launcher,
            build: BUILD_IDENTITY.into(),
        },
    ];
    for hello in wrong {
        let mut edge = Edge::spawn(Binary::Product);
        edge.send(&Message::Hello(hello.clone()));
        assert!(
            matches!(edge.recv(), Err(RecvError::Closed)),
            "{hello:?}\n{}",
            edge.log_text()
        );
        assert_eq!(edge.wait_exit().code(), Some(1), "{hello:?}");
        let log = edge.checked_log();
        assert_eq!(log.len(), 1, "{log:?}");
        assert!(
            log[0].starts_with("all error rbw-edge: control channel: "),
            "{log:?}"
        );
    }
    // Anything but a hello first is refused too.
    let mut edge = Edge::spawn(Binary::Product);
    edge.send(&Message::Shutdown);
    assert!(matches!(edge.recv(), Err(RecvError::Closed)));
    assert_eq!(edge.wait_exit().code(), Some(1));
}

/// The launcher is gone: before the configuration that is a failed start; while serving it is
/// `shutdown` (`spec/06-security.md` SE-018), with exit status 0 and the listener closed.
#[test]
fn a_launcher_that_goes_away_stops_the_edge() {
    let mut edge = Edge::spawn(Binary::Product);
    edge.launcher_goes_away();
    assert_eq!(edge.wait_exit().code(), Some(1));
    assert_eq!(
        edge.checked_log(),
        ["all error rbw-edge: control channel closed"]
    );

    let (mut edge, addr) = Edge::start_one(Binary::Product, config());
    let mut client = Http::connect(addr);
    assert_reply(&client.request(get("/none")), 404, b"");
    edge.launcher_goes_away();
    let status = edge.wait_exit();
    assert!(status.success(), "{status:?}\n{}", edge.log_text());
    let log = edge.checked_log();
    index_of(&log, "http debug Stopped HTTP server");
    assert_eq!(client.end(), End::Closed);
}

/// A message that makes no sense while serving stops the edge with a failing status, after the same
/// orderly stop.
#[test]
fn an_unexpected_control_message_stops_the_edge() {
    let (mut edge, _addr) = Edge::start_one(Binary::Product, config());
    edge.send(&Message::NodeServing);
    assert_eq!(edge.wait_exit().code(), Some(1));
    let log = edge.checked_log();
    index_of(&log, "http debug Stopped HTTP server");
    index_of(
        &log,
        "all error rbw-edge: control channel: unexpected node_serving",
    );
}

/// `http_server_rejects_disallowed_client_before_read`
/// (`core:src/test/httpserver_tests.cpp:1063-1106`) and `spec/01-transport.md` TR-002, over a real
/// socket: a peer outside the allow list is closed with nothing read and nothing answered
/// (`core:src/httpserver.cpp:847-853`), a loopback peer on the same listener is served, and with the
/// peer's address in `-rpcallowip` it is served too. The peer here is this machine's own address that
/// is not loopback.
#[test]
fn a_peer_outside_the_allow_list_is_closed_unanswered() {
    let Some(own) = own_address() else {
        note("SKIPPED a_peer_outside_the_allow_list_is_closed_unanswered: no address but loopback");
        return;
    };
    let mut closed = config();
    closed.binds = vec!["0.0.0.0:0".parse().unwrap()];
    let (edge, bound) = Edge::start_one(Binary::Product, closed.clone());
    let from_outside = SocketAddr::new(own, bound.port());
    let from_loopback = SocketAddr::new("127.0.0.1".parse().unwrap(), bound.port());

    // The kernel answers the connect; if it cannot be reached at all, that is this machine's
    // filtering and no fault of the edge.
    let Some(mut stranger) = Http::try_connect(from_outside, Duration::from_secs(10)) else {
        note("SKIPPED a_peer_outside_the_allow_list_is_closed_unanswered: own address unreachable");
        return;
    };
    let port = stranger.port();
    edge.wait_log(&format!(
        "http debug Connection from {own}:{port} rejected: Client network is not allowed HTTP access"
    ));
    // The request may be refused by the system already; what matters is that nothing is answered.
    let _ = std::io::Write::write_all(&mut stranger.stream, get("/none").as_bytes());
    assert!(matches!(
        stranger.try_reply(),
        Err(rbw_http::ReplyError::ClosedBeforeReply)
    ));
    assert_eq!(edge.count_log("HTTP Connection accepted from"), 0);

    assert_reply(
        &Http::connect(from_loopback).request(get("/none")),
        404,
        b"",
    );
    let log = edge.shutdown();
    // `core:src/httpserver.cpp:1370-1372`: the warning for a bind to every address.
    index_of(
        &log,
        "all warning The RPC server is not safe to expose to untrusted networks such as the public internet",
    );
    // Nothing was read from the stranger: its one log line is the refusal.
    let stranger = format!("{own}:{port}");
    assert_eq!(
        log.iter().filter(|l| l.contains(&stranger)).count(),
        1,
        "{}",
        log.join("\n")
    );

    let mut open = closed;
    open.allow = vec![subnet(own, if own.is_ipv4() { 32 } else { 128 })];
    let (edge, bound) = Edge::start_one(Binary::Product, open);
    let mut friend = Http::connect(SocketAddr::new(own, bound.port()));
    assert_reply(&friend.request(get("/none")), 404, b"");
    let log = edge.shutdown();
    index_of(
        &log,
        &format!("http debug Allowing HTTP connections from: 127.0.0.0/8 ::1/128 {own}/"),
    );
    note("a_peer_outside_the_allow_list_is_closed_unanswered ran with a peer that is not loopback");
}

/// `StopHTTPServer` with clients connected (`core:src/httpserver.cpp:1417-1450`): clients that were
/// answered are dropped at once, and the edge exits without waiting.
#[test]
fn the_stop_drops_answered_clients_at_once() {
    let (edge, addr) = Edge::start_one(Binary::Product, config());
    let mut clients: Vec<Http> = (0..3).map(|_| Http::connect(addr)).collect();
    for client in &mut clients {
        assert_reply(&client.request(get("/none")), 404, b"");
    }
    let started = Instant::now();
    let log = edge.shutdown();
    assert!(
        started.elapsed() < Duration::from_secs(20),
        "{:?}",
        started.elapsed()
    );
    for client in &mut clients {
        assert_eq!(client.end(), End::Closed);
    }
    assert_eq!(
        log.iter()
            .filter(|l| l.contains("http debug Disconnecting HTTP client"))
            .count(),
        3,
        "{}",
        log.join("\n")
    );
    assert!(
        !log.iter().any(|l| l.contains("Force-disconnecting")),
        "{}",
        log.join("\n")
    );
}

/// `spec/01-transport.md` TR-015 with a request in flight: the stop waits for the worker
/// (`core:src/httpserver.cpp:1421-1422`), the reply is written out before its client is dropped
/// (`:1189-1195`), and a request read after the stop began is answered 503 with an empty body
/// (`:202-206`, `:1410`).
#[test]
fn the_stop_finishes_a_request_in_flight_and_refuses_new_ones() {
    let (edge, addr) = Edge::start_one(Binary::TestHandlers, config());
    let mut slow = Http::connect(addr);
    let mut late = Http::connect(addr);
    slow.send(get("/sleep/1500"));
    edge.wait_log("rpc debug test handler started for /sleep/1500");

    edge.send(&Message::Shutdown);
    // This line comes after the switch to refusing; the stop then waits for the worker.
    edge.wait_log("http debug Stopping HTTP server");
    let refused = late.request(get("/echo"));
    assert_reply(&refused, 503, b"");
    assert_eq!(header(&refused, "Cache-Control"), Some("no-store"));

    assert_reply(&slow.reply(), 200, b"slept\n");
    assert_eq!(slow.end(), End::Closed);
    assert_eq!(late.end(), End::Closed);

    let mut edge = edge;
    let status = edge.wait_exit();
    assert!(status.success(), "{status:?}\n{}", edge.log_text());
    let log = edge.checked_log();
    index_of(&log, "http debug Rejecting request while shutting down");
    index_of(&log, "http debug Stopped HTTP server");
}

/// A client that connected and never sent a byte counts as busy (`core:src/httpserver.h:614-620`,
/// `core:src/httpserver.cpp:1191`): the stop waits for it until the grace period ends (Core's 30 s,
/// 2 s in the test build), then drops it with Core's two warnings (`:1435`, `:1217`).
#[test]
fn a_silent_client_holds_the_stop_until_the_grace_period_ends() {
    let (mut edge, addr) = Edge::start_one(Binary::TestHandlers, config());
    let mut silent = Http::connect(addr);
    edge.wait_log("http debug HTTP Connection accepted from");
    let started = Instant::now();
    edge.send(&Message::Shutdown);
    let status = edge.wait_exit();
    let took = started.elapsed();
    assert!(status.success(), "{status:?}\n{}", edge.log_text());
    assert!(
        took >= Duration::from_secs(2) && took < PATIENCE,
        "{took:?}"
    );
    let log = edge.checked_log();
    index_of(
        &log,
        "all warning Timeout waiting for HTTP clients to disconnect gracefully, continuing shutdown",
    );
    index_of(
        &log,
        "all warning Force-disconnecting 1 HTTP client(s) that did not disconnect gracefully",
    );
    assert_eq!(silent.end(), End::Closed);
}

/// The same client with `-rpcservertimeout` set: its idle timeout ends the wait
/// (`core:src/httpserver.cpp:1173-1185`).
#[test]
fn a_silent_client_leaves_the_stop_at_its_idle_timeout() {
    let mut config = config();
    config.limits.rpc_server_timeout = 1;
    let (edge, addr) = Edge::start_one(Binary::Product, config);
    let mut silent = Http::connect(addr);
    edge.wait_log("http debug HTTP Connection accepted from");
    let log = edge.shutdown();
    index_of(&log, "http debug HTTP client idle timeout 127.0.0.1:");
    assert!(
        !log.iter().any(|l| l.contains("Force-disconnecting")),
        "{}",
        log.join("\n")
    );
    assert_eq!(silent.end(), End::Closed);
}
