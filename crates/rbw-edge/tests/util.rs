//! The real `rbw-edge` with a link to `rbw-util`: the test is the launcher and that process too.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::net::SocketAddr;
use std::num::NonZeroUsize;
use std::os::unix::net::UnixStream;
use std::sync::mpsc::{Receiver, Sender, channel};
use std::sync::{Arc, Mutex};
use std::thread;

use common::{Binary, Edge, Http, cookie_auth, post, rpc, rpc_config};
use rbw_ipc::{EdgeConfig, Message, RecvError, Role};
use rbw_rpc_model::{RpcError, RpcErrorCode};
use rbw_worker::{Call, serve};

fn util_config() -> EdgeConfig {
    let mut config = rpc_config();
    config.util = true;
    config
}

fn bound(edge: &mut Edge) -> SocketAddr {
    match edge.recv() {
        Ok(Message::ListenersBound { addrs }) => addrs[0],
        other => panic!("no listeners_bound: {other:?}\n{}", edge.log_text()),
    }
}

/// An edge whose `rbw-util` is `handler`, the calls it saw, and the process's end of the link, to be dropped for
/// the process's end.
fn start<F>(handler: F) -> (Edge, SocketAddr, Arc<Mutex<Vec<Call>>>, UnixStream)
where
    F: Fn(&Call) -> Result<Vec<u8>, RpcError> + Send + Sync + 'static,
{
    let mut edge = Edge::configure(Binary::Product, util_config());
    let (edge_end, util_end) = UnixStream::pair().unwrap();
    edge.send_link(Role::Util, edge_end);
    let calls = Arc::new(Mutex::new(Vec::new()));
    let kept = util_end.try_clone().unwrap();
    {
        let calls = Arc::clone(&calls);
        let handler = move |call: &Call| {
            calls.lock().unwrap().push(call.clone());
            handler(call)
        };
        thread::spawn(move || serve(&util_end, NonZeroUsize::new(4).unwrap(), &handler));
    }
    let addr = bound(&mut edge);
    (edge, addr, calls, kept)
}

/// TR-080, SE-013: the parameters as the client wrote them, the user, the wallet of the path, the result's bytes.
#[test]
fn a_call_crosses_and_its_outcome_comes_back() {
    let (edge, addr, calls, _link) = start(|call| match call.method.as_slice() {
        b"validateaddress" => Ok(b"{\"n\":1.10}".to_vec()),
        _ => Err(RpcError::new(RpcErrorCode::TypeError, "no")),
    });
    let reply = rpc(
        addr,
        r#"{"method":"validateaddress","params":{ "address" : "\u0061" },"id":"x"}"#,
    );
    assert_eq!(reply.status, 200);
    assert_eq!(
        reply.body,
        b"{\"result\":{\"n\":1.10},\"error\":null,\"id\":\"x\"}\n"
    );
    let reply = Http::connect(addr).request(post(
        "/wallet/a%2Fb",
        Some(&cookie_auth()),
        r#"{"method":"verifymessage","params":[1,2,3],"id":1}"#,
    ));
    assert_eq!(reply.status, 500);
    assert_eq!(
        reply.body,
        b"{\"result\":null,\"error\":{\"code\":-3,\"message\":\"no\"},\"id\":1}\n"
    );
    {
        let calls = calls.lock().unwrap();
        assert_eq!(calls.len(), 2);
        assert_eq!(calls[0].params, br#"{ "address" : "\u0061" }"#);
        assert_eq!(calls[0].wallet, None);
        assert_eq!(calls[0].peer, None);
        assert_eq!(calls[0].user, b"__cookie__");
        assert_eq!(calls[1].wallet.as_deref(), Some(b"a/b".as_slice()));
        assert_eq!(calls[1].params, b"[1,2,3]");
    }
    edge.shutdown();
}

/// Without `rbw-util` its methods do not exist.
#[test]
fn without_the_process_there_is_no_method() {
    let (edge, addr) = Edge::start_one(Binary::Product, rpc_config());
    let reply = rpc(
        addr,
        r#"{"method":"validateaddress","params":["x"],"id":1}"#,
    );
    assert_eq!(reply.status, 404);
    edge.shutdown();
}

/// The process ends: its calls are errors, the edge's own go on, and the edge stops in order.
#[test]
fn an_edge_whose_rbw_util_ends_goes_on() {
    let (edge, addr, _calls, link) = start(|call| Ok(call.params.clone()));
    let call = r#"{"method":"validateaddress","params":["x"],"id":1}"#;
    assert_eq!(rpc(addr, call).status, 200);
    link.shutdown(std::net::Shutdown::Both).unwrap();
    let reply = rpc(addr, call);
    assert_eq!(reply.status, 500);
    assert_eq!(
        reply.body,
        b"{\"result\":null,\"error\":{\"code\":-1,\"message\":\"rbw-util has stopped\"},\"id\":1}\n"
    );
    assert_eq!(rpc(addr, r#"{"method":"getrpcinfo","id":1}"#).status, 200);
    edge.shutdown();
}

/// `shutdown` while a call is with the process: the client gets its reply (TR-015).
#[test]
fn a_call_in_progress_is_finished_at_the_stop() {
    let (started, has_started): (Sender<()>, Receiver<()>) = channel();
    let (release, released): (Sender<()>, Receiver<()>) = channel();
    let (started, released) = (Mutex::new(started), Mutex::new(released));
    let (mut edge, addr, _calls, _link) = start(move |call| {
        started.lock().unwrap().send(()).unwrap();
        released.lock().unwrap().recv().unwrap();
        Ok(call.params.clone())
    });
    let client = thread::spawn(move || {
        rpc(
            addr,
            r#"{"method":"validateaddress","params":["x"],"id":1}"#,
        )
    });
    has_started.recv().unwrap();
    edge.send(&Message::Shutdown);
    edge.wait_log("http debug Waiting for HTTP worker threads to exit");
    release.send(()).unwrap();
    assert_eq!(
        client.join().unwrap().body,
        b"{\"result\":[\"x\"],\"error\":null,\"id\":1}\n"
    );
    assert_eq!(edge.wait_exit().code(), Some(0));
}

/// SE-023: after a configuration with `rbw-util` comes the link, with its socket, and nothing else; nothing is
/// bound before.
#[test]
fn a_missing_link_ends_the_edge() {
    let wrong: [fn(&Edge); 4] = [
        |edge| edge.send(&Message::Shutdown),
        |edge| edge.send(&Message::WorkerLink { peer: Role::Util }),
        |edge| {
            let (_kept, link) = UnixStream::pair().unwrap();
            edge.send_link(Role::Wallet, link);
        },
        |edge| {
            let (_kept, link) = UnixStream::pair().unwrap();
            edge.send_link(Role::Util, link);
            edge.send(&Message::NodeServing);
        },
    ];
    for (n, send) in wrong.into_iter().enumerate() {
        let mut edge = Edge::configure(Binary::Product, util_config());
        send(&edge);
        if n == 3 {
            bound(&mut edge);
        }
        assert!(matches!(edge.recv(), Err(RecvError::Closed)), "{n}");
        assert_eq!(edge.wait_exit().code(), Some(1), "{n}");
        let log = edge.checked_log();
        assert!(
            log.iter().any(|line| line.contains("control ")),
            "{n} {log:?}"
        );
    }
    // A link that was not announced.
    let mut edge = Edge::configure(Binary::Product, rpc_config());
    bound(&mut edge);
    let (_kept, link) = UnixStream::pair().unwrap();
    edge.send_link(Role::Util, link);
    assert_eq!(edge.wait_exit().code(), Some(1));
}
