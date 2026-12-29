//! The blocking helpers over a real socket pair: messages both ways, a reader in its own thread, a
//! read that times out and goes on, and a peer that closes between frames and inside one.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::io::{ErrorKind, Write};
use std::net::Shutdown;
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::thread;
use std::time::{Duration, Instant};

use rbw_ipc::{
    AuthEntry, BUILD_IDENTITY, CHILD_FRAME_LIMIT, Chain, DecodeError, EdgeConfig, HEADER_LEN,
    Hello, HelloMismatch, Limits, MAX_FRAME_LEN, Message, MessageReader, NodeLink, RecvError, Role,
    Secret, SendError, write_message, write_message_now, write_to_launcher,
};

/// Long enough that a loaded machine does not trip it, short enough that a hang fails the test.
const PATIENCE: Option<Duration> = Some(Duration::from_secs(30));

fn config(auth_entries: usize) -> Message {
    Message::EdgeConfig(Box::new(EdgeConfig {
        chain: Chain::Signet,
        client_name: "rbitcoin-wallet".into(),
        binds: vec!["127.0.0.1:38332".parse().unwrap()],
        allow: Vec::new(),
        auth: (0..auth_entries)
            .map(|i| AuthEntry {
                user: Secret::new(format!("user{i}")),
                salt: Secret::new(vec![0xa5; 16]),
                hash: Secret::new(vec![0x5a; 64]),
            })
            .collect(),
        cookie: Some(Secret::new(vec![b'c'; 64])),
        whitelist: Vec::new(),
        whitelist_default: false,
        limits: Limits {
            rpc_threads: 16,
            rpc_work_queue: 64,
            rpc_server_timeout: 30,
            rpc_max_connections: 16,
        },
        node: NodeLink::Unix {
            path: PathBuf::from("/data/signet/rbitcoin/rpc.sock"),
        },
        node_health: None,
        util: true,
        wallets: false,
        log: Vec::new(),
        log_path: PathBuf::from("/data/signet/debug.log"),
        log_ips: false,
        mock_time: None,
        add_nodes: Vec::new(),
    }))
}

#[test]
fn messages_cross_in_both_directions() {
    let (launcher, child) = UnixStream::pair().unwrap();
    let mut from_child = MessageReader::new(launcher.try_clone().unwrap(), CHILD_FRAME_LIMIT);
    let mut from_launcher = MessageReader::new(child.try_clone().unwrap(), MAX_FRAME_LEN);

    // The start of every channel: hello, hello, configuration, the answer.
    write_message(&launcher, &Message::Hello(Hello::new(Role::Launcher, "b"))).unwrap();
    let Message::Hello(hello) = from_launcher.read_message(PATIENCE).unwrap() else {
        panic!("not a hello");
    };
    hello.check(Role::Launcher, "b").unwrap();
    write_message(&child, &Message::Hello(Hello::new(Role::Edge, "b"))).unwrap();
    let Message::Hello(hello) = from_child.read_message(PATIENCE).unwrap() else {
        panic!("not a hello");
    };
    hello.check(Role::Edge, "b").unwrap();

    write_message(&launcher, &config(3)).unwrap();
    assert_eq!(from_launcher.read_message(PATIENCE).unwrap(), config(3));
    let bound = Message::ListenersBound {
        addrs: vec!["127.0.0.1:38332".parse().unwrap()],
    };
    write_message(&child, &bound).unwrap();
    assert_eq!(from_child.read_message(PATIENCE).unwrap(), bound);
}

#[test]
fn frames_written_together_are_read_one_at_a_time() {
    let (mut a, b) = UnixStream::pair().unwrap();
    let messages = [
        Message::NodeServing,
        Message::Warning { text: "w".into() },
        Message::StopRequested,
    ];
    let mut bytes = Vec::new();
    for message in &messages {
        bytes.extend_from_slice(&message.encode().unwrap());
    }
    a.write_all(&bytes).unwrap();

    let mut reader = MessageReader::new(b, CHILD_FRAME_LIMIT);
    for message in &messages {
        assert_eq!(&reader.read_message(PATIENCE).unwrap(), message);
    }
    drop(a);
    assert!(matches!(
        reader.read_message(PATIENCE),
        Err(RecvError::Closed)
    ));
}

/// A message far larger than a socket buffer, while the reader runs in another thread and the writer
/// blocks until it is read.
#[test]
fn a_large_message_crosses_between_threads() {
    let (launcher, child) = UnixStream::pair().unwrap();
    let big = config(20_000);
    assert!(big.encode().unwrap().len() > 1 << 20);

    let expected = big.clone();
    let reader = thread::spawn(move || {
        let mut reader = MessageReader::new(child, MAX_FRAME_LEN);
        let first = reader.read_message(None).unwrap();
        let second = reader.read_message(None).unwrap();
        (first == expected, second)
    });
    write_message(&launcher, &big).unwrap();
    write_message(&launcher, &Message::Shutdown).unwrap();
    let (first_matches, second) = reader.join().unwrap();
    assert!(first_matches);
    assert_eq!(second, Message::Shutdown);
}

#[test]
fn a_read_times_out_and_the_next_one_goes_on() {
    let (mut a, b) = UnixStream::pair().unwrap();
    let mut reader = MessageReader::new(b, CHILD_FRAME_LIMIT);

    // Nothing at all.
    let start = Instant::now();
    let result = reader.read_message(Some(Duration::from_millis(100)));
    let waited = start.elapsed();
    assert!(matches!(result, Err(RecvError::TimedOut)), "{result:?}");
    assert!(
        waited >= Duration::from_millis(100),
        "returned after {waited:?}"
    );
    assert!(
        waited < Duration::from_secs(20),
        "returned after {waited:?}"
    );

    // A zero timeout does not block and does not fail in the socket call.
    let result = reader.read_message(Some(Duration::ZERO));
    assert!(matches!(result, Err(RecvError::TimedOut)), "{result:?}");

    // Half a frame, then the timeout, then the rest: the first half was kept.
    let warning = Message::Warning {
        text: "late".into(),
    };
    let bytes = warning.encode().unwrap();
    let (first, rest) = bytes.split_at(bytes.len() / 2);
    a.write_all(first).unwrap();
    let result = reader.read_message(Some(Duration::from_millis(100)));
    assert!(matches!(result, Err(RecvError::TimedOut)), "{result:?}");
    a.write_all(rest).unwrap();
    assert_eq!(reader.read_message(PATIENCE).unwrap(), warning);

    // A message that is already in the reader is returned even with no time left: two frames in one
    // write arrive in one read, and the second waits in the reader.
    let mut two = Message::StopRequested.encode().unwrap();
    two.extend_from_slice(&Message::NodeServing.encode().unwrap());
    a.write_all(&two).unwrap();
    assert_eq!(
        reader.read_message(PATIENCE).unwrap(),
        Message::StopRequested
    );
    assert_eq!(
        reader.read_message(Some(Duration::ZERO)).unwrap(),
        Message::NodeServing
    );

    // Without a timeout the read waits for a writer that takes its time.
    let writer = thread::spawn(move || {
        thread::sleep(Duration::from_millis(150));
        write_message(&a, &Message::Shutdown).unwrap();
        a
    });
    assert_eq!(reader.read_message(None).unwrap(), Message::Shutdown);
    drop(writer.join().unwrap());
}

#[test]
fn a_peer_that_closes_between_frames_is_a_clean_end() {
    let (a, b) = UnixStream::pair().unwrap();
    let mut reader = MessageReader::new(b, CHILD_FRAME_LIMIT);
    write_message(&a, &Message::StopRequested).unwrap();
    drop(a);
    assert_eq!(
        reader.read_message(PATIENCE).unwrap(),
        Message::StopRequested
    );
    assert!(matches!(
        reader.read_message(PATIENCE),
        Err(RecvError::Closed)
    ));
    assert!(matches!(reader.read_message(None), Err(RecvError::Closed)));

    // Closing only the writing half is the same to the reader.
    let (a, b) = UnixStream::pair().unwrap();
    let mut reader = MessageReader::new(b, CHILD_FRAME_LIMIT);
    a.shutdown(Shutdown::Write).unwrap();
    assert!(matches!(
        reader.read_message(PATIENCE),
        Err(RecvError::Closed)
    ));
}

#[test]
fn a_peer_that_closes_inside_a_frame_is_an_error() {
    let bytes = Message::InitError {
        text: "Unable to bind any endpoint for RPC server".into(),
    }
    .encode()
    .unwrap();
    for have in [1, 3, 4, 5, bytes.len() - 1] {
        let (mut a, b) = UnixStream::pair().unwrap();
        let mut reader = MessageReader::new(b, CHILD_FRAME_LIMIT);
        a.write_all(&bytes[..have]).unwrap();
        drop(a);
        let result = reader.read_message(PATIENCE);
        assert!(
            matches!(
                &result,
                Err(RecvError::Decode(DecodeError::Truncated { have: got })) if *got == have
            ),
            "{have} bytes: {result:?}"
        );
        // The channel stays dead.
        assert!(matches!(
            reader.read_message(PATIENCE),
            Err(RecvError::Decode(DecodeError::Truncated { .. }))
        ));
    }
}

/// A child does not send what the launcher would end for: the longest payload goes, and of one more nothing is written.
#[test]
fn a_child_sends_no_more_than_the_launcher_takes() {
    let of = |text: usize| Message::InitError {
        text: "a".repeat(text),
    };
    let around = of(0).encode().unwrap().len() - HEADER_LEN;
    let (child, launcher) = UnixStream::pair().unwrap();
    let mut reader = MessageReader::new(launcher, CHILD_FRAME_LIMIT);
    let most = CHILD_FRAME_LIMIT - around;
    let error = write_to_launcher(&child, &of(most + 1)).unwrap_err();
    assert_eq!(
        error.to_string(),
        "control message of 262145 bytes is over the frame limit of 262144"
    );
    let writer = thread::spawn(move || write_to_launcher(&child, &of(most)));
    assert_eq!(reader.read_message(PATIENCE).unwrap(), of(most));
    writer.join().unwrap().unwrap();
}

#[test]
fn the_launcher_refuses_a_child_frame_over_its_limit_at_the_prefix() {
    let (mut child, launcher) = UnixStream::pair().unwrap();
    let mut reader = MessageReader::new(launcher, CHILD_FRAME_LIMIT);
    // Only the prefix is sent and the stream stays open: the refusal must not wait for a payload.
    let announced = u32::try_from(CHILD_FRAME_LIMIT + 1).unwrap();
    child.write_all(&announced.to_be_bytes()).unwrap();
    let result = reader.read_message(PATIENCE);
    assert!(
        matches!(
            &result,
            Err(RecvError::Decode(DecodeError::FrameTooLarge { len, max }))
                if *len == u64::from(announced) && *max == CHILD_FRAME_LIMIT
        ),
        "{result:?}"
    );

    // What a child may send to the launcher fits with room to spare.
    for message in [
        Message::ListenersBound {
            addrs: vec![
                "[2001:db8:ffff:ffff:ffff:ffff:ffff:ffff]:65535"
                    .parse()
                    .unwrap();
                1000
            ],
        },
        Message::InitError {
            text: "x".repeat(4096),
        },
    ] {
        assert!(message.encode().unwrap().len() < CHILD_FRAME_LIMIT);
    }
}

#[test]
fn garbage_from_the_peer_is_a_decode_error() {
    let (mut a, b) = UnixStream::pair().unwrap();
    let mut reader = MessageReader::new(b, CHILD_FRAME_LIMIT);
    a.write_all(b"\x00\x00\x00\x02[]").unwrap();
    let result = reader.read_message(PATIENCE);
    assert!(
        matches!(result, Err(RecvError::Decode(DecodeError::NotAnObject))),
        "{result:?}"
    );
    assert!(!format!("{}", result.unwrap_err()).is_empty());
}

#[test]
fn writing_to_a_peer_that_is_gone_fails() {
    let (a, b) = UnixStream::pair().unwrap();
    drop(b);
    let result = write_message(&a, &Message::Shutdown);
    assert!(
        matches!(&result, Err(SendError::Io(error)) if error.kind() == ErrorKind::BrokenPipe),
        "{result:?}"
    );
    assert!(!result.unwrap_err().to_string().is_empty());
}

/// `spec/07-launcher.md` LA-217: the build identity is one constant, the value the build was given
/// in `RBW_BUILD_ID` and else the package version, and a hello made with another one is refused.
#[test]
fn the_build_identity_is_one_constant_for_every_binary() {
    let given = option_env!("RBW_BUILD_ID").unwrap_or(env!("CARGO_PKG_VERSION"));
    assert_eq!(BUILD_IDENTITY, given);
    let hello = Hello::new(Role::Edge, BUILD_IDENTITY);
    assert_eq!(hello.check(Role::Edge, BUILD_IDENTITY), Ok(()));
    assert_eq!(
        Hello::new(Role::Edge, "another build").check(Role::Edge, BUILD_IDENTITY),
        Err(HelloMismatch::Build {
            theirs: "another build".into()
        })
    );
}

/// An answer goes at once to a peer that reads, and is refused, without waiting, once the peer has left its channel full.
#[test]
fn an_answer_does_not_wait_for_a_peer_that_does_not_read() {
    let (ours, theirs) = UnixStream::pair().unwrap();
    let answer = Message::LogSynced { seq: 7 };
    assert!(matches!(write_message_now(&ours, &answer), Ok(true)));
    let mut reader = MessageReader::new(theirs.try_clone().unwrap(), MAX_FRAME_LEN);
    assert_eq!(reader.read_message(PATIENCE).unwrap(), answer);
    let begun = Instant::now();
    let mut written = 0_u32;
    while matches!(write_message_now(&ours, &answer), Ok(true)) {
        written += 1;
        assert!(written < 10_000_000, "the channel never filled");
    }
    assert!(
        written > 2,
        "room for the answers a peer that reads can have open"
    );
    assert!(begun.elapsed() < Duration::from_secs(10));
    drop(theirs);
}
