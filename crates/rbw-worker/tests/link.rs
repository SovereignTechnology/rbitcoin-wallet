//! The two ends over a real socket pair: many calls at once, replies in any order, a handler that fails, and
//! what each end does when the other goes away or sends something else.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::io::{Read, Write};
use std::net::Shutdown;
use std::num::NonZeroUsize;
use std::os::unix::net::UnixStream;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::channel;
use std::sync::{Arc, Barrier};
use std::thread;
use std::time::{Duration, Instant};

use rbw_rpc_model::{RpcError, RpcErrorCode};
use rbw_worker::{
    Call, CallError, Client, FrameError, Handler, MAX_CALL_LEN, Reply, ServeError, serve,
};

const THREADS: NonZeroUsize = NonZeroUsize::new(4).unwrap();

fn call(method: &str, params: &str) -> Call {
    Call {
        method: method.into(),
        user: b"user".to_vec(),
        peer: None,
        wallet: None,
        file: None,
        params: params.into(),
    }
}

fn result(text: &str) -> Result<Reply, CallError> {
    Ok(Reply::Result(text.into()))
}

/// A served connection and the thread that serves it.
fn connect<F>(
    threads: NonZeroUsize,
    handler: F,
) -> (Client, thread::JoinHandle<Result<(), ServeError>>)
where
    F: Fn(&Call) -> Result<Vec<u8>, RpcError> + Send + Sync + 'static,
{
    let (edge, worker) = UnixStream::pair().unwrap();
    let serving = thread::spawn(move || serve(&worker, threads, &handler));
    (Client::new(edge).unwrap(), serving)
}

#[test]
fn a_call_arrives_whole_and_its_outcome_comes_back() {
    let (client, serving) = connect(THREADS, |call: &Call| {
        assert_eq!(call.user, b"us\xffer");
        assert_eq!(call.peer.as_deref(), Some(b"[::1]:1".as_slice()));
        assert_eq!(call.wallet.as_deref(), Some(b"a/\xfe".as_slice()));
        match call.method.as_slice() {
            b"echo" => Ok(call.params.clone()),
            _ => Err(RpcError::new(
                RpcErrorCode::MethodNotFound,
                b"no \xff".to_vec(),
            )),
        }
    });
    let mut call = Call {
        method: b"echo".to_vec(),
        user: b"us\xffer".to_vec(),
        peer: Some(b"[::1]:1".to_vec()),
        wallet: Some(b"a/\xfe".to_vec()),
        file: None,
        params: b"{ \"a\" : 1.10 }".to_vec(),
    };
    assert_eq!(client.call(&call), result("{ \"a\" : 1.10 }"));
    call.method = b"other".to_vec();
    assert_eq!(
        client.call(&call),
        Ok(Reply::Error {
            code: -32601,
            message: b"no \xff".to_vec()
        })
    );
    client.close();
    serving.join().unwrap().unwrap();
}

/// The first call is answered only after the second is.
#[test]
fn replies_come_in_any_order() {
    let (release, released) = channel::<()>();
    let released = std::sync::Mutex::new(released);
    let (client, _serving) = connect(THREADS, move |call: &Call| {
        if call.method == b"slow" {
            released.lock().unwrap().recv().unwrap();
        }
        Ok(call.method.clone())
    });
    let slow = {
        let client = client.clone();
        thread::spawn(move || client.call(&call("slow", "[]")))
    };
    assert_eq!(client.call(&call("fast", "[]")), result("fast"));
    release.send(()).unwrap();
    assert_eq!(slow.join().unwrap(), result("slow"));
}

/// Many more callers than threads; every caller gets its own reply, and no more handlers run than threads.
#[test]
fn calls_wait_for_a_thread() {
    let running = Arc::new(AtomicUsize::new(0));
    let most = Arc::new(AtomicUsize::new(0));
    let (client, serving) = connect(NonZeroUsize::new(3).unwrap(), {
        let (running, most) = (Arc::clone(&running), Arc::clone(&most));
        move |call: &Call| {
            let now = running.fetch_add(1, Ordering::SeqCst) + 1;
            most.fetch_max(now, Ordering::SeqCst);
            thread::sleep(Duration::from_millis(1));
            running.fetch_sub(1, Ordering::SeqCst);
            Ok(call.params.clone())
        }
    });
    let start = Arc::new(Barrier::new(24));
    let callers: Vec<_> = (0..24)
        .map(|n| {
            let (client, start) = (client.clone(), Arc::clone(&start));
            thread::spawn(move || {
                start.wait();
                for i in 0..20 {
                    let params = format!("[{n},{i}]{}", " ".repeat(n * 1000));
                    assert_eq!(client.call(&call("echo", &params)), result(&params));
                }
            })
        })
        .collect();
    for caller in callers {
        caller.join().unwrap();
    }
    assert!(most.load(Ordering::SeqCst) <= 3);
    client.close();
    serving.join().unwrap().unwrap();
}

#[test]
fn a_large_call_and_reply_cross() {
    let (client, _serving) = connect(THREADS, |call: &Call| Ok(call.params.clone()));
    let params = "7".repeat(20 * 1024 * 1024);
    assert_eq!(client.call(&call("echo", &params)), result(&params));
}

#[test]
fn a_call_that_is_too_long_is_not_sent() {
    let (client, _serving) = connect(THREADS, |call: &Call| Ok(call.method.clone()));
    let params = " ".repeat(MAX_CALL_LEN);
    assert_eq!(client.call(&call("m", &params)), Err(CallError::TooLong));
    assert_eq!(client.call(&call("m", "[]")), result("m"));
}

#[test]
fn a_handler_that_panics_is_an_error_and_the_next_call_is_served() {
    let (client, _serving) = connect(NonZeroUsize::MIN, |call: &Call| {
        assert_ne!(call.method, b"bad");
        Ok(call.method.clone())
    });
    for _ in 0..3 {
        assert_eq!(
            client.call(&call("bad", "[]")),
            Ok(Reply::Error {
                code: -32603,
                message: b"Internal error".to_vec()
            })
        );
        assert_eq!(client.call(&call("good", "[]")), result("good"));
    }
}

/// The process ends: the callers that wait are answered, and so is every later one.
#[test]
fn a_process_that_ends_is_gone() {
    let (edge, mut worker) = UnixStream::pair().unwrap();
    let client = Client::new(edge).unwrap();
    let waiting: Vec<_> = (0..3)
        .map(|_| {
            let client = client.clone();
            thread::spawn(move || client.call(&call("m", "[]")))
        })
        .collect();
    // All three calls are in before the end.
    let frame = 4 + 8 + 4 + 1 + 4 + 4 + 1 + 1 + 2;
    worker.read_exact(&mut vec![0; frame * 3]).unwrap();
    drop(worker);
    for caller in waiting {
        assert_eq!(caller.join().unwrap(), Err(CallError::Gone));
    }
    assert_eq!(client.call(&call("m", "[]")), Err(CallError::Gone));
}

#[test]
fn closing_answers_the_callers_that_wait() {
    let (edge, mut worker) = UnixStream::pair().unwrap();
    let client = Client::new(edge).unwrap();
    let caller = {
        let client = client.clone();
        thread::spawn(move || client.call(&call("m", "[]")))
    };
    worker.read_exact(&mut [0; 4]).unwrap();
    client.close();
    assert_eq!(caller.join().unwrap(), Err(CallError::Gone));
    // The process reads what was sent and then the end.
    worker.read_to_end(&mut Vec::new()).unwrap();
    assert_eq!(client.call(&call("m", "[]")), Err(CallError::Gone));
}

/// A caller that is blocked in its write: the process reads nothing.
#[test]
fn closing_frees_a_caller_that_is_writing() {
    let (edge, worker) = UnixStream::pair().unwrap();
    let client = Client::new(edge).unwrap();
    let caller = {
        let client = client.clone();
        thread::spawn(move || client.call(&call("m", &" ".repeat(8 << 20))))
    };
    // The frame's first bytes are in the socket, whose buffer is far smaller than the frame.
    (&worker).read_exact(&mut [0; 4]).unwrap();
    client.close();
    assert_eq!(caller.join().unwrap(), Err(CallError::Gone));
}

/// Replies that are none, or are for nobody, end the connection.
#[test]
fn a_bad_reply_ends_the_connection() {
    let no_such_call = b"\0\0\0\x09\0\0\0\0\0\0\0\x63\0".as_slice();
    let short = b"\0\0\0\x03abc";
    let bad_tag = b"\0\0\0\x09\0\0\0\0\0\0\0\x01\x07";
    let too_long = b"\xff\xff\xff\xff";
    for reply in [no_such_call, short, bad_tag, too_long] {
        let (edge, mut worker) = UnixStream::pair().unwrap();
        let client = Client::new(edge).unwrap();
        let caller = {
            let client = client.clone();
            thread::spawn(move || client.call(&call("m", "[]")))
        };
        worker.read_exact(&mut [0; 4]).unwrap();
        worker.write_all(reply).unwrap();
        assert_eq!(caller.join().unwrap(), Err(CallError::Gone), "{reply:?}");
        // The socket is ended, so a process that goes on is told.
        worker.read_to_end(&mut Vec::new()).unwrap();
    }
}

/// An id is answered once: the second reply to it is for nobody.
#[test]
fn a_second_reply_to_a_call_ends_the_connection() {
    let (edge, mut worker) = UnixStream::pair().unwrap();
    let client = Client::new(edge).unwrap();
    let caller = {
        let client = client.clone();
        thread::spawn(move || client.call(&call("m", "[]")))
    };
    let mut head = [0; 12];
    worker.read_exact(&mut head).unwrap();
    let mut reply = b"\0\0\0\x09".to_vec();
    reply.extend_from_slice(&head[4..]);
    reply.push(0);
    worker.write_all(&reply).unwrap();
    assert_eq!(caller.join().unwrap(), result(""));
    worker.write_all(&reply).unwrap();
    worker.read_to_end(&mut Vec::new()).unwrap();
    assert_eq!(client.call(&call("m", "[]")), Err(CallError::Gone));
}

#[test]
fn a_bad_call_ends_the_serving() {
    type Expected = fn(&FrameError) -> bool;
    let cases: [(&[u8], Expected); 3] = [
        (b"\0\0\0\x03abc", |e| matches!(e, FrameError::Malformed)),
        (b"\xff\xff\xff\xff", |e| matches!(e, FrameError::TooLong)),
        (b"\0\0\0\x05ab", |e| matches!(e, FrameError::Truncated)),
    ];
    for (bytes, expected) in cases {
        let (mut edge, worker) = UnixStream::pair().unwrap();
        let serving =
            thread::spawn(move || serve(&worker, THREADS, &|call: &Call| Ok(call.params.clone())));
        edge.write_all(bytes).unwrap();
        edge.shutdown(Shutdown::Write).unwrap();
        match serving.join().unwrap() {
            Err(ServeError::Frame(error)) => assert!(expected(&error), "{bytes:?}: {error:?}"),
            other => panic!("{bytes:?}: {other:?}"),
        }
        // The peer is not left waiting.
        edge.read_to_end(&mut Vec::new()).unwrap();
    }
}

/// The peer goes away while a call runs: the call ends, its reply goes nowhere, and serving ends in order.
#[test]
fn serving_ends_when_the_peer_goes() {
    let (started, has_started) = channel();
    let started = std::sync::Mutex::new(started);
    let (edge, worker) = UnixStream::pair().unwrap();
    let serving = thread::spawn(move || {
        serve(&worker, THREADS, &|call: &Call| {
            started.lock().unwrap().send(()).unwrap();
            thread::sleep(Duration::from_millis(50));
            Ok(call.params.clone())
        })
    });
    let client = Client::new(edge).unwrap();
    let caller = {
        let client = client.clone();
        thread::spawn(move || client.call(&call("m", "[]")))
    };
    has_started.recv().unwrap();
    client.close();
    assert_eq!(caller.join().unwrap(), Err(CallError::Gone));
    serving.join().unwrap().unwrap();
}

/// A call that runs until it is told to end.
struct UntilInterrupted {
    started: std::sync::Mutex<std::sync::mpsc::Sender<()>>,
    interrupted: AtomicBool,
}

impl Handler for UntilInterrupted {
    fn call(&self, call: &Call) -> Result<Vec<u8>, RpcError> {
        if call.method == b"long" {
            self.started.lock().unwrap().send(()).unwrap();
            while !self.interrupted.load(Ordering::Acquire) {
                thread::sleep(Duration::from_millis(1));
            }
        }
        Ok(call.params.clone())
    }

    fn interrupt(&self) {
        self.interrupted.store(true, Ordering::Release);
    }
}

/// The call that runs ends and is answered, and others can follow; the end of the stream says the same.
#[test]
fn an_interruption_ends_the_calls_that_run() {
    for by_closing in [false, true] {
        let (started, has_started) = channel();
        let (edge, worker) = UnixStream::pair().unwrap();
        let serving = thread::spawn(move || {
            let handler = UntilInterrupted {
                started: std::sync::Mutex::new(started),
                interrupted: AtomicBool::new(false),
            };
            serve(&worker, THREADS, &handler)
        });
        let client = Client::new(edge).unwrap();
        let caller = thread::spawn({
            let client = client.clone();
            move || client.call(&call("long", "[1]"))
        });
        has_started.recv().unwrap();
        assert_eq!(client.call(&call("short", "[2]")), result("[2]"));
        if by_closing {
            client.close();
            assert_eq!(caller.join().unwrap(), Err(CallError::Gone));
        } else {
            client.interrupt();
            assert_eq!(caller.join().unwrap(), result("[1]"));
            assert_eq!(client.call(&call("short", "[3]")), result("[3]"));
            client.close();
        }
        serving.join().unwrap().unwrap();
        // With nobody there it does nothing.
        client.interrupt();
    }
}

/// A caller that waits no longer: the process goes on with its call, the reply is nobody's, and the connection stays.
#[test]
fn a_call_that_is_given_up() {
    let (go, gate) = channel::<()>();
    let gate = std::sync::Mutex::new(gate);
    let (client, serving) = connect(THREADS, move |call: &Call| {
        if call.method == b"slow" {
            gate.lock().unwrap().recv().unwrap();
        }
        Ok(call.method.clone())
    });
    let short = Duration::from_millis(50);
    let given_up = client.begin(&call("slow", "[]")).unwrap();
    assert_eq!(given_up.wait_for(short), None);
    drop(given_up);
    let kept = client.begin_within(&call("slow", "[]"), short).unwrap();
    assert_eq!(kept.wait_for(Duration::ZERO), None);
    assert_eq!(client.call(&call("other", "[]")), result("other"));
    go.send(()).unwrap();
    go.send(()).unwrap();
    assert_eq!(kept.wait(), result("slow"));
    assert_eq!(client.call(&call("other", "[]")), result("other"));
    // Of a connection that is gone there is nothing to wait for.
    go.send(()).unwrap();
    client.close();
    let gone = client.begin_within(&call("other", "[]"), short);
    assert_eq!(gone.unwrap_err(), CallError::Gone);
    serving.join().unwrap().unwrap();
}

/// A process that takes only the beginning of a call: nobody waits for the rest of it but who wants to, and once the process
/// reads on, it has every call whole.
#[test]
fn a_call_that_is_taken_in_part() {
    let (edge, worker) = UnixStream::pair().unwrap();
    let client = Client::new(edge).unwrap();
    let short = Duration::from_millis(50);
    let large = format!("[{}]", " ".repeat(8 << 20));
    let began = Instant::now();
    let half = client.begin_within(&call("large", &large), short).unwrap();
    assert_eq!(half.wait_for(Duration::ZERO), None);
    // Nothing of what is left is in what the client says about itself (32 is the space).
    assert!(!format!("{client:?}").contains("32, 32"));
    // The next one is behind it.
    let refused = client.begin_within(&call("refused", "[]"), short);
    assert_eq!(refused.unwrap_err(), CallError::NotTaken);
    // One without a limit in time that is called off.
    let is_off = AtomicBool::new(false);
    thread::scope(|scope| {
        let begins = scope.spawn(|| {
            let called_off = || is_off.load(Ordering::SeqCst);
            client.begin_while(&call("refused", "[]"), None, Some(&called_off))
        });
        thread::sleep(short);
        assert!(!begins.is_finished());
        is_off.store(true, Ordering::SeqCst);
        assert_eq!(begins.join().unwrap().unwrap_err(), CallError::NotTaken);
    });
    assert!(began.elapsed() < Duration::from_secs(20));
    let writing = {
        let client = client.clone();
        thread::spawn(move || client.call(&call("waits", "[]")))
    };

    let serving = thread::spawn(move || {
        serve(&worker, THREADS, &|call: &Call| {
            assert_ne!(call.method, b"refused");
            Ok(call.params.len().to_string().into_bytes())
        })
    });
    assert_eq!(half.wait(), result(&large.len().to_string()));
    assert_eq!(writing.join().unwrap(), result("2"));
    client.close();
    serving.join().unwrap().unwrap();
}

/// One that is called off while the process takes it is given up, and a connection that ends in it is gone for all.
#[test]
fn a_large_call_that_is_called_off() {
    let (edge, mut worker) = UnixStream::pair().unwrap();
    let client = Client::new(edge).unwrap();
    let large = call("large", &" ".repeat(8 << 20));
    let is_off = AtomicBool::new(false);
    let half = thread::scope(|scope| {
        let begins = scope.spawn(|| {
            let called_off = || is_off.load(Ordering::SeqCst);
            client.begin_while(&large, None, Some(&called_off))
        });
        worker.read_exact(&mut [0; 4]).unwrap();
        assert!(!begins.is_finished());
        is_off.store(true, Ordering::SeqCst);
        begins.join().unwrap().unwrap()
    });
    assert_eq!(half.wait_for(Duration::ZERO), None);
    drop(worker);
    assert_eq!(half.wait(), Err(CallError::Gone));
    assert_eq!(client.call(&call("m", "[]")), Err(CallError::Gone));
}

/// A process that does not read: a call with a limit is not sent, an interruption is not waited for, and once it reads
/// again it has every call that was taken and no other.
#[test]
fn a_process_that_takes_nothing() {
    let (edge, worker) = UnixStream::pair().unwrap();
    let client = Client::new(edge).unwrap();
    let short = Duration::from_millis(50);
    let began = Instant::now();
    let mut taken = Vec::new();
    let refused = loop {
        match client.begin_within(&call("taken", "[]"), short) {
            Ok(pending) => taken.push(pending),
            Err(error) => break error,
        }
        assert!(taken.len() < 1_000_000);
    };
    assert_eq!(refused, CallError::NotTaken);
    client.interrupt();
    let refused = client.begin_within(&call("refused", "[]"), Duration::ZERO);
    assert_eq!(refused.unwrap_err(), CallError::NotTaken);
    // Behind one that writes without a limit.
    let writing = {
        let client = client.clone();
        thread::spawn(move || client.call(&call("waits", "[]")))
    };
    thread::sleep(short);
    let refused = client.begin_within(&call("refused", "[]"), short);
    assert_eq!(refused.unwrap_err(), CallError::NotTaken);
    assert!(began.elapsed() < Duration::from_secs(60));

    let serving = thread::spawn(move || {
        serve(&worker, THREADS, &|call: &Call| {
            assert_ne!(call.method, b"refused");
            Ok(call.method.clone())
        })
    });
    for pending in taken {
        assert_eq!(pending.wait(), result("taken"));
    }
    assert_eq!(writing.join().unwrap(), result("waits"));
    client.close();
    serving.join().unwrap().unwrap();
}
