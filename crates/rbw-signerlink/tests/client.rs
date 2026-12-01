//! The asker's end against a launcher that is a thread.
#![allow(clippy::unwrap_used)]

use std::io::{Read, Write};
use std::net::Shutdown;
use std::os::unix::net::UnixStream;
use std::sync::Arc;
use std::thread;

use rbw_signerlink::{
    AskError, Fingerprint, Received, Reply, Request, RequestReader, Signer, SignerClient,
    reply_frame,
};

fn read_request(stream: &mut UnixStream) -> Option<Request> {
    let mut reader = RequestReader::new();
    loop {
        match reader.read(stream).unwrap() {
            Received::Request(request) => return Some(request),
            Received::End => return None,
            Received::Part | Received::Nothing => {}
        }
    }
}

fn sign(psbt: &[u8]) -> Request {
    Request::SignTransaction {
        fingerprint: Fingerprint::new(b"00000001").unwrap(),
        psbt: psbt.to_vec(),
    }
}

fn line(text: &[u8]) -> Reply {
    Reply::Line(text.to_vec())
}

#[test]
fn many_threads_ask_one_after_the_other() {
    let (ours, mut theirs) = UnixStream::pair().unwrap();
    let launcher = thread::spawn(move || {
        let mut count = 0;
        while let Some(request) = read_request(&mut theirs) {
            // Nobody asks before the answer is there.
            theirs.set_nonblocking(true).unwrap();
            assert!(theirs.read(&mut [0]).is_err());
            theirs.set_nonblocking(false).unwrap();
            let Request::SignTransaction { psbt, .. } = request else {
                panic!("another request");
            };
            theirs
                .write_all(&reply_frame(&Reply::Line(psbt)).unwrap())
                .unwrap();
            count += 1;
        }
        count
    });
    let client = Arc::new(SignerClient::new(ours));
    let threads: Vec<_> = (0..8_u8)
        .map(|n| {
            let client = Arc::clone(&client);
            thread::spawn(move || {
                // More than a socket holds.
                let psbt = vec![n; 1_000_000];
                assert!(client.ask(&sign(&psbt)) == Ok(line(&psbt)));
            })
        })
        .collect();
    for one in threads {
        one.join().unwrap();
    }
    drop(client);
    assert_eq!(launcher.join().unwrap(), 8);
}

#[test]
fn a_launcher_that_goes_away() {
    // Before the request, and between the request and its reply.
    for answers in [0, 1] {
        let (ours, mut theirs) = UnixStream::pair().unwrap();
        let launcher = thread::spawn(move || {
            for _ in 0..answers {
                read_request(&mut theirs).unwrap();
                theirs
                    .write_all(&reply_frame(&line(b"{}")).unwrap())
                    .unwrap();
            }
            if answers == 1 {
                read_request(&mut theirs).unwrap();
            }
            theirs.shutdown(Shutdown::Both).unwrap();
        });
        let client = SignerClient::new(ours);
        for _ in 0..answers {
            assert!(client.ask(&sign(b"x")) == Ok(line(b"{}")));
        }
        assert_eq!(client.ask(&sign(b"x")), Err(AskError::Gone));
        launcher.join().unwrap();
        // It stays so.
        assert_eq!(client.ask(&Request::Enumerate), Err(AskError::Gone));
    }
}

#[test]
fn replies_that_are_none() {
    let enumerated = reply_frame(&Reply::Enumerated {
        command: b"c".to_vec(),
        line: b"[]".to_vec(),
    })
    .unwrap();
    let lines = reply_frame(&line(b"[]")).unwrap();
    for (request, bytes) in [
        // Too long, cut, unknown, and the kind of another request.
        (sign(b"x"), vec![0xff; 4]),
        (sign(b"x"), b"\0\0\0\x02\x01".to_vec()),
        (sign(b"x"), b"\0\0\0\0".to_vec()),
        (sign(b"x"), b"\0\0\0\x01\x09".to_vec()),
        (sign(b"x"), enumerated),
        (Request::Enumerate, lines),
    ] {
        let (ours, mut theirs) = UnixStream::pair().unwrap();
        theirs.write_all(&bytes).unwrap();
        theirs.shutdown(Shutdown::Write).unwrap();
        let client = SignerClient::new(ours);
        assert_eq!(client.ask(&request), Err(AskError::Gone));
        assert_eq!(client.ask(&request), Err(AskError::Gone));
    }
}

#[test]
fn what_is_not_sent_leaves_the_link_as_it_was() {
    let (ours, mut theirs) = UnixStream::pair().unwrap();
    let client = SignerClient::new(ours);
    let request = Request::DisplayAddress {
        fingerprint: Fingerprint::new(b"00000001").unwrap(),
        descriptor: "a\nb".to_owned(),
    };
    assert_eq!(client.ask(&request), Err(AskError::NotSent));
    theirs
        .write_all(&reply_frame(&Reply::Failed(b"no".to_vec())).unwrap())
        .unwrap();
    assert!(client.ask(&Request::Enumerate) == Ok(Reply::Failed(b"no".to_vec())));
}
