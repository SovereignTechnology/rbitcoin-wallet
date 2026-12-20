//! Sockets and files handed over with a message: each arrives with its own message however the frames are cut,
//! and a message and a descriptor that do not belong together end the channel.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::fs::File;
use std::io::{IoSlice, Read, Seek, SeekFrom, Write};
use std::mem::MaybeUninit;
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::time::Duration;

use rbw_ipc::{
    CHILD_FRAME_LIMIT, DecodeError, FileStage, Hello, LinkReader, MAX_FRAME_LEN, Message,
    MessageReader, RecvError, Role, write_file_handle, write_listener, write_message,
    write_worker_link,
};
use rustix::cmsg_space;
use rustix::net::{SendAncillaryBuffer, SendAncillaryMessage, SendFlags, sendmsg};

/// Long enough that a loaded machine does not trip it, short enough that a hang fails the test.
const PATIENCE: Option<Duration> = Some(Duration::from_secs(30));

fn channel() -> (UnixStream, LinkReader) {
    let (launcher, child) = UnixStream::pair().unwrap();
    (launcher, LinkReader::new(child, MAX_FRAME_LEN))
}

/// A pair: the end to hand over and the one the test keeps.
fn pair() -> (UnixStream, UnixStream) {
    UnixStream::pair().unwrap()
}

/// Whether the two are the ends of one pair.
fn connected(mut a: &UnixStream, mut b: &UnixStream, mark: u8) -> bool {
    b.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let mut got = [0u8];
    a.write_all(&[mark]).is_ok() && b.read_exact(&mut got).is_ok() && got == [mark]
}

/// Whether nobody holds the other end.
fn is_orphan(mut kept: &UnixStream) -> bool {
    kept.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    matches!(kept.read(&mut [0u8]), Ok(0))
}

/// Writes bytes with these descriptors attached, as only the launcher should.
fn send_with(stream: &UnixStream, bytes: &[u8], descriptors: &[BorrowedFd<'_>]) {
    let mut space = [MaybeUninit::uninit(); cmsg_space!(ScmRights(8))];
    let mut control = SendAncillaryBuffer::new(&mut space);
    assert!(control.push(SendAncillaryMessage::ScmRights(descriptors)));
    let sent = sendmsg(
        stream,
        &[IoSlice::new(bytes)],
        &mut control,
        SendFlags::NOSIGNAL,
    );
    assert_eq!(sent.unwrap(), bytes.len());
}

fn is_mismatch(result: Result<(Message, Option<OwnedFd>), RecvError>) -> bool {
    matches!(result, Err(RecvError::Descriptor))
}

#[test]
fn a_worker_link_comes_with_its_socket() {
    let (launcher, mut child) = channel();
    let hello = Message::Hello(Hello::new(Role::Launcher, "b"));
    write_message(&launcher, &hello).unwrap();
    let (handed, kept) = pair();
    write_worker_link(&launcher, Role::Util, handed).unwrap();
    write_message(&launcher, &Message::Shutdown).unwrap();

    let (first, none) = child.read_message(PATIENCE).unwrap();
    assert_eq!(first, hello);
    assert!(none.is_none());
    let (second, link) = child.read_message(PATIENCE).unwrap();
    assert_eq!(second, Message::WorkerLink { peer: Role::Util });
    let link = UnixStream::from(link.unwrap());
    assert!(connected(&link, &kept, 7) && connected(&kept, &link, 8));
    let (third, none) = child.read_message(PATIENCE).unwrap();
    assert_eq!(third, Message::Shutdown);
    assert!(none.is_none());

    // The launcher kept no copy: the child's end is the only one.
    drop(link);
    assert!(is_orphan(&kept));
    launcher.shutdown(Shutdown::Both).unwrap();
    assert!(matches!(
        child.read_message(PATIENCE),
        Err(RecvError::Closed)
    ));
}

/// Everything is in the socket before the child reads, so that frames are glued and cut by the reads; one
/// frame is larger than a read.
#[test]
fn every_socket_arrives_with_its_own_message() {
    let (launcher, mut child) = channel();
    let large = Message::Warning {
        text: "x".repeat(60 * 1024),
    };
    assert!(large.encode().unwrap().len() > 3 * 16 * 1024);
    let (a, kept_a) = pair();
    let (b, kept_b) = pair();
    let (c, kept_c) = pair();
    let writer = std::thread::spawn(move || {
        write_message(&launcher, &Message::NodeServing).unwrap();
        write_worker_link(&launcher, Role::Util, a).unwrap();
        write_worker_link(&launcher, Role::Edge, b).unwrap();
        write_message(&launcher, &large).unwrap();
        write_worker_link(&launcher, Role::Wallet, c).unwrap();
        write_message(&launcher, &Message::Shutdown).unwrap();
        launcher
    });
    let mut links = Vec::new();
    let mut tags = Vec::new();
    for _ in 0..6 {
        let (message, link) = child.read_message(PATIENCE).unwrap();
        tags.push(message.tag());
        links.extend(link.map(UnixStream::from));
    }
    assert_eq!(
        tags,
        [
            "node_serving",
            "worker_link",
            "worker_link",
            "warning",
            "worker_link",
            "shutdown"
        ]
    );
    for (mark, (link, kept)) in links.iter().zip([&kept_a, &kept_b, &kept_c]).enumerate() {
        assert!(connected(link, kept, u8::try_from(mark).unwrap()));
    }
    assert_eq!(links.len(), 3);
    drop(writer.join().unwrap());
}

/// A frame whose end comes in a later write than its descriptor.
#[test]
fn a_cut_frame_keeps_its_socket() {
    let (mut launcher, mut child) = channel();
    let (handed, kept) = pair();
    let frame = Message::WorkerLink { peer: Role::Edge }.encode().unwrap();
    let (head, tail) = frame.split_at(1);
    send_with(&launcher, head, &[handed.as_fd()]);
    drop(handed);
    assert!(matches!(
        child.read_message(Some(Duration::from_millis(50))),
        Err(RecvError::TimedOut)
    ));
    launcher.write_all(tail).unwrap();
    let (message, link) = child.read_message(PATIENCE).unwrap();
    assert_eq!(message, Message::WorkerLink { peer: Role::Edge });
    assert!(connected(&UnixStream::from(link.unwrap()), &kept, 3));
}

#[test]
fn a_link_without_a_socket_is_refused() {
    let (launcher, mut child) = channel();
    write_message(&launcher, &Message::WorkerLink { peer: Role::Util }).unwrap();
    write_message(&launcher, &Message::Shutdown).unwrap();
    assert!(is_mismatch(child.read_message(PATIENCE)));
    // For good: what follows is not read as if nothing had happened.
    assert!(is_mismatch(child.read_message(PATIENCE)));
}

#[test]
fn a_socket_without_a_link_is_refused_and_closed() {
    let (launcher, mut child) = channel();
    let (handed, kept) = pair();
    send_with(
        &launcher,
        &Message::Shutdown.encode().unwrap(),
        &[handed.as_fd()],
    );
    drop(handed);
    assert!(is_mismatch(child.read_message(PATIENCE)));
    assert!(is_orphan(&kept));
    assert!(is_mismatch(child.read_message(PATIENCE)));
}

#[test]
fn more_than_one_socket_is_refused() {
    for count in [2usize, 3, 8] {
        let (launcher, mut child) = channel();
        let pairs: Vec<_> = (0..count).map(|_| pair()).collect();
        let handed: Vec<_> = pairs.iter().map(|(handed, _)| handed.as_fd()).collect();
        let frame = Message::WorkerLink { peer: Role::Util }.encode().unwrap();
        send_with(&launcher, &frame, &handed);
        assert!(is_mismatch(child.read_message(PATIENCE)), "{count}");
        let kept: Vec<_> = pairs.into_iter().map(|(_, kept)| kept).collect();
        assert!(kept.iter().all(is_orphan), "{count}");
    }
}

/// A descriptor with a frame that cannot be read goes with it.
#[test]
fn a_broken_frame_keeps_no_socket() {
    let (launcher, mut child) = channel();
    let (handed, kept) = pair();
    send_with(&launcher, b"\0\0\0\x02[]", &[handed.as_fd()]);
    drop(handed);
    assert!(matches!(
        child.read_message(PATIENCE),
        Err(RecvError::Decode(DecodeError::NotAnObject))
    ));
    assert!(is_orphan(&kept));
}

/// The launcher takes no descriptor from a child: its reads make the kernel close what a child attaches.
#[test]
fn the_launchers_reader_takes_no_socket() {
    let (launcher, child) = UnixStream::pair().unwrap();
    let mut reader = MessageReader::new(launcher, CHILD_FRAME_LIMIT);
    let (handed, kept) = pair();
    write_worker_link(&child, Role::Util, handed).unwrap();
    let message = reader.read_message(PATIENCE).unwrap();
    assert_eq!(message, Message::WorkerLink { peer: Role::Util });
    assert!(is_orphan(&kept));
}

/// A file that only this test has: an unnamed temporary one.
fn file(content: &[u8]) -> File {
    let dir = std::env::temp_dir();
    let mut file = tempfile_in(&dir);
    file.write_all(content).unwrap();
    file
}

/// A new file, removed at once from its directory so that only its descriptors hold it.
fn tempfile_in(dir: &std::path::Path) -> File {
    for n in 0..100u32 {
        let path = dir.join(format!("rbw-ipc-link-{}-{n}", std::process::id()));
        if let Ok(file) = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(&path)
        {
            std::fs::remove_file(&path).unwrap();
            return file;
        }
    }
    panic!("no temporary file");
}

/// What a handed file holds, read from its start.
fn content(file: OwnedFd) -> Vec<u8> {
    let mut file = File::from(file);
    file.seek(SeekFrom::Start(0)).unwrap();
    let mut out = Vec::new();
    file.read_to_end(&mut out).unwrap();
    out
}

/// A file the launcher opened for a call comes with its `file_handle`, between messages that have none, and is the
/// same open file: what the child reads is what the launcher wrote.
#[test]
fn a_file_handle_comes_with_its_file() {
    let (launcher, mut child) = channel();
    let (a, b) = (file(b"first"), file(b"second"));
    let (handed, kept) = pair();
    let refused = Message::FileRefused {
        id: 2,
        errno: 2,
        stage: FileStage::Status,
    };
    write_file_handle(&launcher, 1, a.into()).unwrap();
    write_message(&launcher, &refused).unwrap();
    write_worker_link(&launcher, Role::Chain, handed).unwrap();
    write_file_handle(&launcher, 3, b.into()).unwrap();
    write_message(&launcher, &Message::Shutdown).unwrap();

    let (first, descriptor) = child.read_message(PATIENCE).unwrap();
    assert_eq!(first, Message::FileHandle { id: 1 });
    assert_eq!(content(descriptor.unwrap()), b"first");
    let (second, none) = child.read_message(PATIENCE).unwrap();
    assert_eq!(second, refused);
    assert!(none.is_none());
    let (third, link) = child.read_message(PATIENCE).unwrap();
    assert_eq!(third, Message::WorkerLink { peer: Role::Chain });
    assert!(connected(&UnixStream::from(link.unwrap()), &kept, 9));
    let (fourth, descriptor) = child.read_message(PATIENCE).unwrap();
    assert_eq!(fourth, Message::FileHandle { id: 3 });
    assert_eq!(content(descriptor.unwrap()), b"second");
    let (fifth, none) = child.read_message(PATIENCE).unwrap();
    assert_eq!(fifth, Message::Shutdown);
    assert!(none.is_none());
}

/// A `file_handle` without its file is refused, and so is every message after it.
#[test]
fn a_file_handle_without_a_file_is_refused() {
    let (launcher, mut child) = channel();
    write_message(&launcher, &Message::FileHandle { id: 1 }).unwrap();
    write_message(&launcher, &Message::Shutdown).unwrap();
    assert!(is_mismatch(child.read_message(PATIENCE)));
    assert!(is_mismatch(child.read_message(PATIENCE)));
}

/// A file attached to a message that has none, `file_refused` among them, is refused and closed.
#[test]
fn a_file_on_another_message_is_refused_and_closed() {
    for message in [
        Message::FileRefused {
            id: 1,
            errno: 13,
            stage: FileStage::Open,
        },
        Message::FileReady { id: 1 },
        Message::Shutdown,
    ] {
        let (launcher, mut child) = channel();
        let (handed, kept) = pair();
        send_with(&launcher, &message.encode().unwrap(), &[handed.as_fd()]);
        drop(handed);
        assert!(is_mismatch(child.read_message(PATIENCE)), "{message:?}");
        assert!(is_orphan(&kept), "{message:?}");
    }
}

/// Two descriptors on one `file_handle`, and a second `file_handle` frame that carries the first one's extra
/// descriptor: both end the channel, and every descriptor is closed.
#[test]
fn a_second_descriptor_on_a_file_handle_is_refused() {
    for count in [2usize, 3] {
        let (launcher, mut child) = channel();
        let pairs: Vec<_> = (0..count).map(|_| pair()).collect();
        let handed: Vec<_> = pairs.iter().map(|(handed, _)| handed.as_fd()).collect();
        let frame = Message::FileHandle { id: 1 }.encode().unwrap();
        send_with(&launcher, &frame, &handed);
        assert!(is_mismatch(child.read_message(PATIENCE)), "{count}");
        let kept: Vec<_> = pairs.into_iter().map(|(_, kept)| kept).collect();
        assert!(kept.iter().all(is_orphan), "{count}");
    }
    // One descriptor too many over two frames: the first `file_handle` takes the first, and the message after it, which
    // takes none, finds the second waiting.
    let (launcher, mut child) = channel();
    let (a, kept_a) = pair();
    let (b, kept_b) = pair();
    let two = [
        Message::FileHandle { id: 1 }.encode().unwrap(),
        Message::Shutdown.encode().unwrap(),
    ]
    .concat();
    send_with(&launcher, &two, &[a.as_fd(), b.as_fd()]);
    drop((a, b));
    let (message, file) = child.read_message(PATIENCE).unwrap();
    assert_eq!(message, Message::FileHandle { id: 1 });
    drop(file);
    assert!(is_orphan(&kept_a));
    assert!(is_mismatch(child.read_message(PATIENCE)));
    assert!(is_orphan(&kept_b));
}

/// The edge's listeners, one `listener` each, back to back as the launcher writes them after `edge_config`, more of them
/// than the reader queues descriptors: each comes with its own socket, which is the launcher's listening socket itself.
/// The launcher keeps its copy, and a connection to the address waits for whoever accepts; the child's copy accepts it.
#[test]
fn listeners_come_each_with_its_socket_and_the_launcher_keeps_its_own() {
    let (launcher, mut child) = channel();
    let ours: Vec<TcpListener> = (0..6)
        .map(|_| TcpListener::bind("127.0.0.1:0").unwrap())
        .collect();
    let addrs: Vec<SocketAddr> = ours.iter().map(|l| l.local_addr().unwrap()).collect();
    write_message(&launcher, &Message::Shutdown).unwrap();
    for (listener, &addr) in ours.iter().zip(&addrs) {
        write_listener(&launcher, addr, listener.as_fd()).unwrap();
    }
    write_message(&launcher, &Message::NodeServing).unwrap();

    let (first, none) = child.read_message(PATIENCE).unwrap();
    assert_eq!(first, Message::Shutdown);
    assert!(none.is_none());
    for &addr in &addrs {
        let (message, socket) = child.read_message(PATIENCE).unwrap();
        assert_eq!(message, Message::Listener { addr });
        let theirs = TcpListener::from(socket.unwrap());
        assert_eq!(theirs.local_addr().unwrap(), addr);
        // The launcher's copy is still open, and the child's accepts what comes.
        let client = TcpStream::connect(addr).unwrap();
        let (accepted, peer) = theirs.accept().unwrap();
        assert_eq!(peer, client.local_addr().unwrap());
        drop((accepted, client, theirs));
        // Its own copy closed, the child leaves the socket listening: the launcher holds it.
        assert!(TcpStream::connect(addr).is_ok(), "{addr}");
    }
    let (last, none) = child.read_message(PATIENCE).unwrap();
    assert_eq!(last, Message::NodeServing);
    assert!(none.is_none());
    // The launcher's copies are the last: with them closed nothing listens there.
    drop(ours);
    for addr in addrs {
        assert!(TcpStream::connect(addr).is_err(), "{addr}");
    }
}

/// A `listener` without its socket is refused, and so is every message after it; a socket on a message that has none
/// is refused and closed.
#[test]
fn a_listener_without_its_socket_is_refused() {
    let addr: SocketAddr = "127.0.0.1:8332".parse().unwrap();
    let (launcher, mut child) = channel();
    write_message(&launcher, &Message::Listener { addr }).unwrap();
    write_message(&launcher, &Message::Shutdown).unwrap();
    assert!(is_mismatch(child.read_message(PATIENCE)));
    assert!(is_mismatch(child.read_message(PATIENCE)));

    let (launcher, mut child) = channel();
    let (handed, kept) = pair();
    let frame = Message::ListenersBound { addrs: vec![addr] }
        .encode()
        .unwrap();
    send_with(&launcher, &frame, &[handed.as_fd()]);
    drop(handed);
    assert!(is_mismatch(child.read_message(PATIENCE)));
    assert!(is_orphan(&kept));
}
