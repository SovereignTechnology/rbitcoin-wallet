//! The real `rbw-edge` binary with the test as its launcher: the control channel, the listeners it is
//! handed, the allow list, and the stop. The checks that mirror Core's tests name the file and line.
//! The bind itself and its lines are the launcher's (`spec/01-transport.md` TR-001), tested in
//! `rbw-launcher-core` and `rbw-launcher`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::io::ErrorKind;
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::os::fd::AsFd;
use std::time::{Duration, Instant};

use common::{
    Binary, Edge, End, Http, PATIENCE, assert_reply, config, get, has_ipv6_loopback, header, note,
    own_address, subnet,
};
use rbw_edge_core::BUILD_IDENTITY;
use rbw_ipc::{Hello, Message, PROTOCOL_VERSION, RecvError, Role};
use rbw_testkit::free_port;

fn index_of(log: &[String], what: &str) -> usize {
    log.iter()
        .position(|line| line.contains(what))
        .unwrap_or_else(|| panic!("no log line with {what:?}\n{}", log.join("\n")))
}

/// Hello both ways, the configuration, the listener, `listeners_bound` with its address, a request,
/// `shutdown`, exit status 0, and Core's start and stop lines in Core's order
/// (`core:src/httpserver.cpp:1389-1400`, `:1407`, `:1419-1449`). The edge binds nothing and says
/// nothing about binding.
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
    assert!(
        !log.iter().any(|l| l.contains("Bind")),
        "{}",
        log.join("\n")
    );
    // The keep-alive client was dropped by the stop.
    assert_eq!(client.end(), End::Closed);
}

/// Core's default binds, `::1` and `127.0.0.1` (`core:src/httpserver.cpp:219-220`), as the launcher
/// hands them: each listener is served, in the order of `binds`.
#[test]
fn every_listener_handed_is_served() {
    let mut config = config();
    config.binds = vec!["[::1]:0".parse().unwrap(), "127.0.0.1:0".parse().unwrap()];
    let (edge, addrs) = Edge::start(Binary::Product, config);
    if has_ipv6_loopback() {
        note("every_listener_handed_is_served: ::1 is here, both addresses are served");
        assert_eq!(addrs.len(), 2, "{addrs:?}");
        assert!(addrs[0].is_ipv6() && addrs[1].is_ipv4(), "{addrs:?}");
    } else {
        note("every_listener_handed_is_served: no ::1 here, one address is served");
        assert_eq!(addrs.len(), 1, "{addrs:?}");
    }
    let held: Vec<SocketAddr> = edge.held.iter().map(|l| l.local_addr().unwrap()).collect();
    assert_eq!(addrs, held);
    for &addr in &addrs {
        assert_reply(&Http::connect(addr).request(get("/none")), 404, b"");
    }
    edge.shutdown();
}

/// What the edge reads after `edge_config` must be a `listener` for each address of `binds`, in
/// order, with a socket bound there (`spec/01-transport.md` TR-001). Anything else is a fault of the
/// control channel: the edge ends with a failing status, and serves nothing.
#[test]
fn a_missing_or_wrong_listener_ends_the_edge() {
    let ours = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = ours.local_addr().unwrap();
    let elsewhere = TcpListener::bind("127.0.0.1:0").unwrap();
    let other = elsewhere.local_addr().unwrap();
    let mut config = config();
    config.binds = vec![addr];
    type Sends<'a> = dyn Fn(&Edge) + 'a;
    let cases: [(&str, &Sends<'_>); 4] = [
        ("unexpected node_serving, not the listener for", &|edge| {
            edge.send(&Message::NodeServing);
        }),
        ("unexpected listener, not the listener for", &|edge| {
            edge.send_listener(other, &elsewhere)
        }),
        ("control channel: the listener for", &|edge| {
            rbw_ipc::write_listener(edge.launcher.as_ref().unwrap(), addr, elsewhere.as_fd())
                .unwrap();
        }),
        (
            "a control message and its descriptor do not match",
            &|edge| {
                edge.send(&Message::Listener { addr });
            },
        ),
    ];
    for (why, send) in cases {
        let mut edge = Edge::configure_only(Binary::Product, config.clone());
        send(&edge);
        assert!(
            matches!(edge.recv(), Err(RecvError::Closed)),
            "{why}\n{}",
            edge.log_text()
        );
        assert_eq!(edge.wait_exit().code(), Some(1), "{why}");
        let log = edge.checked_log();
        assert_eq!(log.len(), 1, "{log:?}");
        assert!(log[0].starts_with("all error rbw-edge: "), "{log:?}");
        assert!(log[0].contains(why), "{why}: {log:?}");
    }
    // The edges closed their copies when they ended; the test's own still listens.
    drop(TcpStream::connect(addr).unwrap());
    drop(ours);
}

/// `check_socket_exclusivity` (`core:test/functional/interface_http.py:186-195`): nobody else can
/// bind the port the edge serves. The launcher's copy keeps the port held after the edge has stopped
/// (`spec/07-launcher.md` LA-010 closes it next); with the copy closed nothing listens there.
#[test]
fn nobody_else_binds_the_port_of_the_edge() {
    let mut config = config();
    // Not one that the kernel gives to another test's listener as soon as this one is closed.
    config.binds = vec![(Ipv4Addr::LOCALHOST, free_port().unwrap()).into()];
    let (edge, addr) = Edge::start_one(Binary::Product, config);
    let competing = TcpListener::bind(addr);
    assert!(competing.is_err(), "another socket bound {addr}");
    assert_reply(&Http::connect(addr).request(get("/none")), 404, b"");
    let mut edge = edge;
    let held = std::mem::take(&mut edge.held);
    edge.shutdown();
    assert!(TcpListener::bind(addr).is_err(), "{addr} free while held");
    drop(held);
    // A process that another test starts just now has a copy of every descriptor until it runs its program.
    let deadline = Instant::now() + PATIENCE;
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        assert!(!left.is_zero(), "{addr} still listened on");
        match TcpStream::connect_timeout(&addr, left) {
            // A full queue of connections that nobody takes is a listener too.
            Err(error) if error.kind() != ErrorKind::TimedOut => break,
            _ => std::thread::sleep(Duration::from_millis(5)),
        }
    }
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
