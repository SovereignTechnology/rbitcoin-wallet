//! What an asker could send the launcher instead of requests (`spec/07-launcher.md` LA-121): no bytes make the reader
//! panic, and what it finds is exactly what the bytes say.

#![allow(clippy::unwrap_used)]

use std::io::{self, Read};

use rbw_signerlink::{Fingerprint, LinkError, Received, Request, RequestReader, request_frame};

/// SplitMix64: the same seed gives the same numbers on every run.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn below(&mut self, bound: usize) -> usize {
        usize::try_from(self.next() % u64::try_from(bound).unwrap()).unwrap()
    }

    fn byte(&mut self) -> u8 {
        self.next().to_le_bytes()[3]
    }

    fn bytes(&mut self, len: usize) -> Vec<u8> {
        (0..len).map(|_| self.byte()).collect()
    }

    fn request(&mut self) -> Request {
        let hex: Vec<u8> = (0..8)
            .map(|_| b"0123456789abcdefABCDEF"[self.below(22)])
            .collect();
        let fingerprint = Fingerprint::new(&hex).unwrap();
        match self.below(4) {
            0 => Request::Enumerate,
            1 => Request::DisplayAddress {
                fingerprint,
                descriptor: (0..=self.below(200))
                    .map(|_| char::from(b' ' + u8::try_from(self.below(95)).unwrap()))
                    .collect(),
            },
            2 => Request::GetDescriptors {
                fingerprint,
                account: u32::try_from(self.next() >> 32).unwrap(),
            },
            _ => {
                // Now and then one that takes several reads.
                let most = if self.below(100) == 0 { 200_000 } else { 300 };
                let len = self.below(most);
                Request::SignTransaction {
                    fingerprint,
                    psbt: self.bytes(len),
                }
            }
        }
    }

    /// One byte changed, taken out or put in, or the end cut off.
    fn damage(&mut self, bytes: &mut Vec<u8>) {
        if bytes.is_empty() {
            return;
        }
        // The front of a frame, where its length and its kind are, is hit as often as the rest.
        let at = if self.below(2) == 0 {
            self.below(bytes.len().min(16))
        } else {
            self.below(bytes.len())
        };
        match self.below(4) {
            0 => bytes[at] ^= 1 << self.below(8),
            1 => {
                bytes.remove(at);
            }
            2 => {
                let byte = self.byte();
                bytes.insert(at, byte);
            }
            _ => bytes.truncate(at),
        }
    }
}

/// A socket that gives what it has in pieces of any size, and at times nothing.
struct Pieces<'a> {
    left: &'a [u8],
    rng: &'a mut Rng,
}

impl Read for Pieces<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self.rng.below(8) {
            0 => return Err(io::ErrorKind::WouldBlock.into()),
            1 => return Err(io::ErrorKind::Interrupted.into()),
            _ => {}
        }
        let most = if self.rng.below(2) == 0 { 9 } else { buf.len() };
        let len = 1 + self.rng.below(most.clamp(1, buf.len()));
        self.left.read(&mut buf[..len])
    }
}

/// The requests that are found, and how the link ended.
fn read_all(bytes: &[u8], rng: &mut Rng) -> (Vec<Request>, Result<(), LinkError>) {
    let (mut stream, mut reader) = (Pieces { left: bytes, rng }, RequestReader::new());
    let mut found = Vec::new();
    loop {
        match reader.read(&mut stream) {
            Ok(Received::Request(request)) => found.push(request),
            Ok(Received::Nothing | Received::Part) => {}
            Ok(Received::End) => return (found, Ok(())),
            Err(error) => return (found, Err(error)),
        }
    }
}

/// What was found, written again, is what the bytes begin with, and all of them when the link ended well.
fn assert_exact(bytes: &[u8], rng: &mut Rng) -> bool {
    let (found, end) = read_all(bytes, rng);
    let written: Vec<u8> = found
        .iter()
        .flat_map(|request| request_frame(request).unwrap())
        .collect();
    assert!(bytes.starts_with(&written));
    assert!(end.is_err() || written.len() == bytes.len());
    end.is_ok()
}

#[test]
fn damaged_requests_are_never_read_as_others() {
    let mut rng = Rng(1);
    let (mut well, mut ill) = (0, 0);
    for round in 0..20_000 {
        let requests: Vec<Request> = (0..=rng.below(4)).map(|_| rng.request()).collect();
        let mut bytes: Vec<u8> = requests
            .iter()
            .flat_map(|request| request_frame(request).unwrap())
            .collect();
        if round % 4 == 0 {
            let (found, end) = read_all(&bytes, &mut rng);
            assert!(end.is_ok() && found == requests);
            continue;
        }
        for _ in 0..=rng.below(3) {
            rng.damage(&mut bytes);
        }
        if assert_exact(&bytes, &mut rng) {
            well += 1;
        } else {
            ill += 1;
        }
    }
    // Both ends are met often: a changed byte of a PSBT leaves a request, a changed length does not.
    assert!(well > 1000 && ill > 1000, "{well} {ill}");
}

#[test]
fn any_bytes_are_borne() {
    let mut rng = Rng(2);
    for _ in 0..20_000 {
        let len = rng.below(80);
        let mut bytes = rng.bytes(len);
        // Most lengths would be too long, so that nothing behind them were looked at.
        for byte in bytes.iter_mut().take(3) {
            *byte = 0;
        }
        if let Some(low) = bytes.get_mut(3) {
            *low %= 40;
        }
        if let Some(kind) = bytes.get_mut(4) {
            *kind %= 6;
        }
        assert_exact(&bytes, &mut rng);
    }
}
