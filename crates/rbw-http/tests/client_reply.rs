//! The client-side reply reader. It is this crate's own design (Core has nothing to port here), so these
//! are its own cases: one test per rule of `ReplyParser`, the replies this crate writes read back, and
//! every way of cutting a reply into pieces.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use rbw_http::{
    BodyFraming, LineReader, MAX_HEADERS_SIZE, ParseError, ReceivedReply, ReplyError, ReplyParser,
    ReplyProgress, Request, StatusCode, Version,
};

/// The body limit most cases use.
const MAX: u64 = 1 << 20;
const NOW: i64 = 1_733_878_029;

/// Feeds the pieces in turn; if the reply is not complete after the last one, reports the end of the
/// connection. Gives the reply and how many bytes of the pieces belong to it.
fn parse_pieces(
    pieces: &[&[u8]],
    max: u64,
    head_request: bool,
) -> Result<(ReceivedReply, usize), ReplyError> {
    let mut parser = ReplyParser::new(max, head_request);
    let mut before = 0;
    for piece in pieces {
        match parser.feed(piece)? {
            ReplyProgress::NeedMore => before += piece.len(),
            ReplyProgress::Complete { reply, consumed } => return Ok((reply, before + consumed)),
        }
    }
    Ok((parser.finish()?, before))
}

fn parse(input: &[u8]) -> Result<(ReceivedReply, usize), ReplyError> {
    parse_pieces(&[input], MAX, false)
}

/// The error `input` is refused with.
#[track_caller]
fn error_of(input: &[u8]) -> ReplyError {
    parse(input).expect_err("refused")
}

/// A reply with these header lines and this body.
fn reply(status_line: &str, headers: &[&str], body: &[u8]) -> Vec<u8> {
    let mut out = format!("{status_line}\r\n").into_bytes();
    for header in headers {
        out.extend_from_slice(format!("{header}\r\n").as_bytes());
    }
    out.extend_from_slice(b"\r\n");
    out.extend_from_slice(body);
    out
}

fn chunked(body: &[u8]) -> Vec<u8> {
    reply("HTTP/1.1 200 OK", &["Transfer-Encoding: chunked"], body)
}

/// A request read with Core's loaders.
fn request(head: &[u8]) -> Request {
    let mut req = Request::new();
    let mut reader = LineReader::new(head, MAX_HEADERS_SIZE);
    assert_eq!(req.load_control_data(&mut reader), Ok(true));
    assert_eq!(req.load_headers(&mut reader), Ok(true));
    assert_eq!(req.load_body(&mut reader), Ok(true));
    req
}

/// Every reply `Request::write_reply` builds is read back as it was written, and the client's view of
/// whether the connection stays open is the server's.
#[test]
fn replies_written_by_this_crate_are_read_back() {
    use BodyFraming::{ContentLength, None as NoBody, UntilClose};
    let cases: [(&[u8], StatusCode, &[u8], BodyFraming); 12] = [
        (
            b"POST / HTTP/1.1\n\n",
            StatusCode::OK,
            b"{\"result\":1}\n",
            ContentLength(13),
        ),
        (
            b"POST / HTTP/1.1\nConnection: close\n\n",
            StatusCode::OK,
            b"x",
            ContentLength(1),
        ),
        (
            b"POST / HTTP/1.0\n\n",
            StatusCode::OK,
            b"until the end",
            UntilClose,
        ),
        (
            b"POST / HTTP/1.0\nConnection: close\n\n",
            StatusCode::OK,
            b"x",
            UntilClose,
        ),
        (
            b"POST / HTTP/1.0\nConnection: keep-alive\n\n",
            StatusCode::OK,
            b"x",
            ContentLength(1),
        ),
        (
            b"POST / HTTP/1.9\n\n",
            StatusCode::NOT_FOUND,
            b"",
            ContentLength(0),
        ),
        (b"POST / HTTP/1.1\n\n", StatusCode::NO_CONTENT, b"", NoBody),
        (b"POST / HTTP/1.0\n\n", StatusCode::NO_CONTENT, b"", NoBody),
        (
            b"POST / HTTP/1.1\n\n",
            StatusCode::UNAUTHORIZED,
            b"",
            ContentLength(0),
        ),
        (
            b"POST / HTTP/1.1\n\n",
            StatusCode::CONTENT_TOO_LARGE,
            b"",
            ContentLength(0),
        ),
        (
            b"POST / HTTP/1.1\n\n",
            StatusCode::SERVICE_UNAVAILABLE,
            b"Work queue depth exceeded",
            ContentLength(25),
        ),
        (
            b"POST / HTTP/1.1\n\n",
            StatusCode(299),
            b"no reason phrase",
            ContentLength(16),
        ),
    ];
    for (head, status, body, framing) in cases {
        let mut req = request(head);
        req.write_header("X-Handler", "set first");
        let written = req.write_reply(status, body.len(), NOW);
        let bytes = written.to_bytes(body);

        let (read, consumed) = parse(&bytes).unwrap();
        assert_eq!(consumed, bytes.len());
        assert_eq!(i32::from(read.status), status.0);
        assert_eq!(read.reason, status.reason().as_bytes());
        assert_eq!(read.version, req.version());
        assert_eq!(
            read.headers.stringify(),
            written.response.headers.stringify()
        );
        assert_eq!(read.body, body);
        assert_eq!(
            read.framing,
            framing,
            "{:?}",
            String::from_utf8_lossy(&bytes)
        );
        assert_eq!(read.keep_alive(), written.keep_alive);
    }

    // The one reply where the two views differ: Core's 500 says `Connection: close` and leaves the
    // connection open (core:src/httpserver.cpp:185). A client that believes the header is right to.
    let mut req = request(b"POST / HTTP/1.1\n\n");
    req.write_header("Connection", "close");
    let written = req.write_no_store_error_reply(StatusCode::INTERNAL_SERVER_ERROR, 4, NOW);
    let (read, _) = parse(&written.to_bytes(b"oops")).unwrap();
    assert_eq!(read.status, 500);
    assert!(written.keep_alive);
    assert!(!read.keep_alive());
}

/// Rule 2.
#[test]
fn status_line() {
    let with_line = |line: &[u8]| [line, b"\r\nContent-Length: 0\r\n\r\n"].concat();
    for (line, version, status, reason) in [
        (&b"HTTP/1.1 200 OK"[..], (1, 1), 200, &b"OK"[..]),
        (b"HTTP/1.0 404 Not Found", (1, 0), 404, b"Not Found"),
        (b"HTTP/1.9 200", (1, 9), 200, b""),
        (b"HTTP/1.1 418 ", (1, 1), 418, b""),
        (b"HTTP/1.1 200  two  spaces ", (1, 1), 200, b" two  spaces "),
        (b"HTTP/1.1 599 \xff\xfe\ttab", (1, 1), 599, b"\xff\xfe\ttab"),
        (
            b"HTTP/1.5 503 Service Unavailable",
            (1, 5),
            503,
            b"Service Unavailable",
        ),
    ] {
        let (read, _) = parse(&with_line(line)).unwrap();
        let (major, minor) = version;
        assert_eq!(read.version, Version { major, minor });
        assert_eq!(read.status, status);
        assert_eq!(read.reason, reason);
    }
    for line in [
        &b""[..],
        b"HTTP/1.1",
        b"HTTP/1.1 ",
        b"HTTP/1.1 20",
        b"HTTP/1.1 20 OK",
        b"HTTP/1.1 2000 OK",
        b"HTTP/1.1 200OK",
        b"HTTP/1.1  200 OK",
        b"HTTP/1.1\t200 OK",
        b"HTTP/1.1 +20 OK",
        b"HTTP/1.1 2x0 OK",
        b" HTTP/1.1 200 OK",
        b"http/1.1 200 OK",
        b"HTTP/1.x 200 OK",
        b"HTTP/2.0 200 OK",
        b"HTTP/0.9 200 OK",
        b"HTTP/11.1 200 OK",
        b"HTTP/1 200 OK",
        b"ICY 200 OK",
        b"HTTP/1.1 200 O\0K",
        b"HTTP/1.1 200 O\rK",
    ] {
        assert_eq!(
            error_of(&with_line(line)),
            ReplyError::BadStatusLine,
            "{:?}",
            String::from_utf8_lossy(line)
        );
    }
    for status in ["000", "099", "100", "101", "199", "600", "999"] {
        let line = format!("HTTP/1.1 {status} X");
        assert_eq!(
            error_of(&with_line(line.as_bytes())),
            ReplyError::UnsupportedStatus
        );
    }
    for status in [200u16, 304, 400, 599] {
        let line = format!("HTTP/1.1 {status} X");
        assert_eq!(parse(&with_line(line.as_bytes())).unwrap().0.status, status);
    }
}

/// Rule 1: CR LF only.
#[test]
fn line_ends() {
    let good = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1\r\nx\r\n0\r\nT: 1\r\n\r\n";
    assert_eq!(parse(good).unwrap().0.body, b"x");
    // The same reply with one CR taken away, at each of its line ends.
    let line_ends: Vec<usize> = (0..good.len()).filter(|&i| good[i] == b'\r').collect();
    assert_eq!(line_ends.len(), 8);
    for at in line_ends {
        let mut bad = good.to_vec();
        bad.remove(at);
        assert_eq!(error_of(&bad), ReplyError::BareLf, "CR {at} removed");
        // ... and it is noticed as soon as the line is complete, whatever comes later.
        let mut parser = ReplyParser::new(MAX, false);
        assert_eq!(
            parser.feed(&bad[..=at]),
            Err(ReplyError::BareLf),
            "CR {at} removed"
        );
    }
    // A header block in pieces is checked piece by piece.
    assert_eq!(
        parse_pieces(&[b"HTTP/1.1 200 OK\r\nA: 1\n", b"B: 2\r\n\r\n"], MAX, false),
        Err(ReplyError::BareLf)
    );
    assert_eq!(
        parse_pieces(
            &[
                b"HTTP/1.1 200 OK\r\nA: 1\r",
                b"\nContent-Length: 0\r",
                b"\n\r",
                b"\n"
            ],
            MAX,
            false
        )
        .unwrap()
        .1,
        44
    );
    // A CR alone does not end a line.
    assert_eq!(
        error_of(b"HTTP/1.1 200 OK\rContent-Length: 0\r\n\r\n"),
        ReplyError::BadStatusLine
    );
    assert_eq!(
        error_of(b"HTTP/1.1 200 OK\r\nA: 1\rContent-Length: 0\r\n\r\n"),
        ReplyError::Header(ParseError::HeaderInvalidCharacter)
    );
    // A body is bytes.
    let (read, _) = parse(&reply(
        "HTTP/1.1 200 OK",
        &["Content-Length: 5"],
        b"a\nb\r\0",
    ))
    .unwrap();
    assert_eq!(read.body, b"a\nb\r\0");
}

/// Rule 3: Core's header rules, with Core's limit.
#[test]
fn header_rules_and_limits() {
    use ParseError::{
        HeaderInvalidCharacter, HeaderMissingColon, HeaderNameEmpty, HeaderNameWhitespace,
        HeadersTooLarge,
    };
    for (header, error) in [
        ("no colon", HeaderMissingColon),
        ("Name : v", HeaderNameWhitespace),
        (" folded: v", HeaderNameWhitespace),
        (": v", HeaderNameEmpty),
        ("Name: \0", HeaderInvalidCharacter),
    ] {
        let input = reply("HTTP/1.1 200 OK", &[header, "Content-Length: 0"], b"");
        assert_eq!(error_of(&input), ReplyError::Header(error), "{header:?}");
    }
    // Values are trimmed, names keep their case, order and duplicates are kept.
    let input = reply(
        "HTTP/1.1 200 OK",
        &["B:  2 ", "a:1", "B:3", "Content-Length: 0"],
        b"",
    );
    let (read, _) = parse(&input).unwrap();
    assert_eq!(read.headers.find_all(b"b"), vec![&b"2"[..], b"3"]);
    assert_eq!(read.headers.len(), 4);
    assert_eq!(
        read.headers.stringify(),
        b"B: 2\r\na: 1\r\nB: 3\r\nContent-Length: 0\r\n\r\n"
    );

    // One header line: 8188 bytes, its CR LF and the empty line make 8192.
    let one_header = |len: usize| {
        let line = format!("X: {}", "v".repeat(len - 3));
        reply("HTTP/1.1 204 No Content", &[&line], b"")
    };
    assert_eq!(parse(&one_header(8188)).unwrap().0.headers.len(), 1);
    assert_eq!(
        error_of(&one_header(8189)),
        ReplyError::Header(HeadersTooLarge)
    );
    assert_eq!(
        error_of(&one_header(8191)),
        ReplyError::Header(HeadersTooLarge)
    );
    // From 8192 bytes on, the line with its CR is longer than a line may be.
    assert_eq!(error_of(&one_header(8192)), ReplyError::LineTooLong);

    // The status line: 8192 bytes before the LF, the CR among them.
    let long_status =
        |reason: usize| reply(&format!("HTTP/1.1 204 {}", "r".repeat(reason)), &[], b"");
    assert_eq!(parse(&long_status(8178)).unwrap().0.reason.len(), 8178);
    assert_eq!(error_of(&long_status(8179)), ReplyError::LineTooLong);
    // An unfinished line waits until it is one byte too long.
    let mut parser = ReplyParser::new(MAX, false);
    assert_eq!(parser.feed(&[b'H'; 8192]), Ok(ReplyProgress::NeedMore));
    assert_eq!(parser.feed(b"H"), Err(ReplyError::LineTooLong));

    // Trailers count against the same 8192 bytes as the headers.
    let filler = format!("X: {}", "v".repeat(8000));
    let head = reply(
        "HTTP/1.1 200 OK",
        &["Transfer-Encoding: chunked", &filler],
        b"",
    );
    // 28 + 8005 + 2 bytes of headers are in; 157 are left.
    let trailer = |len: usize| format!("0\r\nT: {}\r\n\r\n", "t".repeat(len - 3));
    let fits = [&head[..], trailer(153).as_bytes()].concat();
    assert_eq!(parse(&fits).unwrap().1, fits.len());
    let over = [&head[..], trailer(154).as_bytes()].concat();
    assert_eq!(error_of(&over), ReplyError::Header(HeadersTooLarge));
}

/// Rule 4.
#[test]
fn which_body() {
    let ok = "HTTP/1.1 200 OK";
    // More than one statement of the length.
    for headers in [
        ["Content-Length: 3", "Transfer-Encoding: chunked"],
        ["Transfer-Encoding: chunked", "Content-Length: 3"],
        ["Content-Length: 3", "Content-Length: 3"],
        ["Content-Length: 3", "content-length: 4"],
        ["Transfer-Encoding: chunked", "transfer-encoding: chunked"],
        ["Transfer-Encoding: gzip", "Transfer-Encoding: chunked"],
    ] {
        let input = reply(ok, &headers, b"3\r\nabc\r\n0\r\n\r\n");
        assert_eq!(error_of(&input), ReplyError::AmbiguousLength, "{headers:?}");
        // ... also where there is no body to delimit.
        assert_eq!(
            parse_pieces(&[&input], MAX, true),
            Err(ReplyError::AmbiguousLength)
        );
        let no_content = reply("HTTP/1.1 204 No Content", &headers, b"");
        assert_eq!(error_of(&no_content), ReplyError::AmbiguousLength);
    }

    // Replies without a body: complete with the headers; what follows is not theirs.
    for (status_line, headers, head_request) in [
        ("HTTP/1.1 204 No Content", &[][..], false),
        ("HTTP/1.1 204 No Content", &["Content-Length: 5"], false),
        ("HTTP/1.1 304 Not Modified", &["Content-Length: 5"], false),
        (
            "HTTP/1.1 304 Not Modified",
            &["Transfer-Encoding: chunked"],
            false,
        ),
        ("HTTP/1.1 200 OK", &["Content-Length: 5"], true),
        ("HTTP/1.1 200 OK", &["Content-Length: banana"], true),
        ("HTTP/1.1 200 OK", &["Transfer-Encoding: gzip"], true),
        ("HTTP/1.0 200 OK", &[], true),
        ("HTTP/1.1 404 Not Found", &[], true),
    ] {
        let head = reply(status_line, headers, b"");
        let input = [&head[..], b"hello"].concat();
        let (read, consumed) = parse_pieces(&[&input], MAX, head_request).unwrap();
        assert_eq!(consumed, head.len(), "{status_line} {headers:?}");
        assert_eq!(read.framing, BodyFraming::None);
        assert_eq!(read.body, b"");
    }

    // Transfer-Encoding: exactly `chunked`, on HTTP/1.1 or later.
    for value in ["chunked", "Chunked", "CHUNKED", "  chunked\t"] {
        let input = reply(
            ok,
            &[&format!("Transfer-Encoding:{value}")],
            b"1\r\nx\r\n0\r\n\r\n",
        );
        let (read, _) = parse(&input).unwrap();
        assert_eq!(
            (read.framing, &read.body[..]),
            (BodyFraming::Chunked, &b"x"[..])
        );
    }
    for value in [
        "gzip",
        "gzip, chunked",
        "chunked, gzip",
        "identity",
        "chunked;q=1",
        "",
    ] {
        let input = reply(
            ok,
            &[&format!("Transfer-Encoding: {value}")],
            b"1\r\nx\r\n0\r\n\r\n",
        );
        assert_eq!(
            error_of(&input),
            ReplyError::UnsupportedTransferEncoding,
            "{value:?}"
        );
    }
    let input = reply(
        "HTTP/1.0 200 OK",
        &["Transfer-Encoding: chunked"],
        b"1\r\nx\r\n0\r\n\r\n",
    );
    assert_eq!(error_of(&input), ReplyError::UnsupportedTransferEncoding);

    // Content-Length: decimal digits, nothing else.
    for (value, length) in [("3", 3), (" 3 ", 3), ("03", 3), ("0", 0), ("00", 0)] {
        let input = reply(ok, &[&format!("Content-Length:{value}")], b"abcdef");
        let (read, consumed) = parse(&input).unwrap();
        assert_eq!(read.framing, BodyFraming::ContentLength(length));
        assert_eq!(read.body, &b"abcdef"[..usize::try_from(length).unwrap()]);
        assert_eq!(consumed, input.len() - 6 + read.body.len());
    }
    for value in [
        "",
        "+3",
        "-3",
        "-0",
        "3 3",
        "0x3",
        "3.0",
        "three",
        "18446744073709551616",
    ] {
        let input = reply(ok, &[&format!("Content-Length: {value}")], b"abcdef");
        assert_eq!(error_of(&input), ReplyError::BadContentLength, "{value:?}");
    }

    // Neither: the body is what comes before the end of the connection.
    let input = reply(ok, &["Content-Type: text/plain"], b"all of this");
    let (read, consumed) = parse(&input).unwrap();
    assert_eq!(
        (read.framing, &read.body[..]),
        (BodyFraming::UntilClose, &b"all of this"[..])
    );
    assert_eq!(consumed, input.len());
    let (read, _) = parse(&reply(ok, &[], b"")).unwrap();
    assert_eq!(
        (read.framing, &read.body[..]),
        (BodyFraming::UntilClose, &b""[..])
    );
}

/// Rule 5.
#[test]
fn chunks() {
    let input =
        chunked(b"5\r\nhello\r\nA;ext=1\r\n0123456789\r\n0;last\r\nTrailer: dropped\r\n\r\nNEXT");
    let (read, consumed) = parse(&input).unwrap();
    assert_eq!(read.body, b"hello0123456789");
    assert_eq!(read.framing, BodyFraming::Chunked);
    assert_eq!(consumed, input.len() - 4);
    assert_eq!(read.headers.len(), 1);
    assert_eq!(read.headers.find_first(b"Trailer"), None);

    for size in [
        "a",
        "A",
        "00a",
        "0000000000000000000000a",
        "a;x",
        "a;x=\"y z\"",
        "a;",
    ] {
        let input = chunked(format!("{size}\r\n0123456789\r\n0\r\n\r\n").as_bytes());
        assert_eq!(parse(&input).unwrap().0.body, b"0123456789", "{size:?}");
    }
    // Chunk data is bytes.
    let (read, _) = parse(&chunked(b"7\r\n\r\n0\r\n\r\n\r\n0\r\n\r\n")).unwrap();
    assert_eq!(read.body, b"\r\n0\r\n\r\n");
    // An empty body.
    assert_eq!(parse(&chunked(b"0\r\n\r\n")).unwrap().0.body, b"");

    for size in [
        "",
        " a",
        "a ",
        "a ;x",
        "\ta",
        "0x1",
        "+1",
        "-1",
        "g",
        ";x",
        "10000000000000000",
    ] {
        let input = chunked(format!("{size}\r\n0123456789\r\n0\r\n\r\n").as_bytes());
        assert_eq!(error_of(&input), ReplyError::BadChunk, "{size:?}");
    }
    // The line after the data must be empty.
    assert_eq!(
        error_of(&chunked(b"1\r\nxy\r\n0\r\n\r\n")),
        ReplyError::BadChunk
    );
    assert_eq!(
        error_of(&chunked(b"1\r\nx \r\n0\r\n\r\n")),
        ReplyError::BadChunk
    );
    assert_eq!(
        error_of(&chunked(b"2\r\nxyz\r\n0\r\n\r\n")),
        ReplyError::BadChunk
    );
    // (Data that swallows the CR of its own line end leaves a bare LF behind.)
    assert_eq!(
        error_of(&chunked(b"2\r\nx\r\n0\r\n\r\n")),
        ReplyError::BareLf
    );
    // An empty line where a size is due.
    assert_eq!(
        error_of(&chunked(b"1\r\nx\r\n\r\n0\r\n\r\n")),
        ReplyError::BadChunk
    );
    // Trailers follow the header rules.
    assert_eq!(
        error_of(&chunked(b"0\r\nno colon\r\n\r\n")),
        ReplyError::Header(ParseError::HeaderMissingColon)
    );
}

/// Rule 6.
#[test]
fn body_size_limit() {
    let ok = "HTTP/1.1 200 OK";
    let with_max = |input: &[u8], max: u64| parse_pieces(&[input], max, false);

    // Content-Length: refused when the headers end, before any byte of the body.
    let head = |length: u64| reply(ok, &[&format!("Content-Length: {length}")], b"");
    for (max, length, fits) in [
        (0, 0, true),
        (0, 1, false),
        (5, 4, true),
        (5, 5, true),
        (5, 6, false),
        (5, u64::MAX, false),
    ] {
        let mut parser = ReplyParser::new(max, false);
        let progress = parser.feed(&head(length));
        if !fits {
            assert_eq!(progress, Err(ReplyError::BodyTooLarge), "{length} of {max}");
        } else if length == 0 {
            assert!(matches!(progress, Ok(ReplyProgress::Complete { .. })));
        } else {
            assert_eq!(progress, Ok(ReplyProgress::NeedMore), "{length} of {max}");
        }
    }
    assert_eq!(
        with_max(&reply(ok, &["Content-Length: 5"], b"abcde"), 5)
            .unwrap()
            .0
            .body,
        b"abcde"
    );

    // Chunked: refused at the size line of the chunk that would pass the limit.
    assert_eq!(
        with_max(&chunked(b"5\r\nabcde\r\n5\r\nfghij\r\n0\r\n\r\n"), 10)
            .unwrap()
            .0
            .body,
        b"abcdefghij"
    );
    let mut parser = ReplyParser::new(10, false);
    assert_eq!(
        parser.feed(&chunked(b"5\r\nabcde\r\n6\r\n")),
        Err(ReplyError::BodyTooLarge)
    );
    let mut parser = ReplyParser::new(10, false);
    assert_eq!(
        parser.feed(&chunked(b"b\r\n")),
        Err(ReplyError::BodyTooLarge)
    );
    let mut parser = ReplyParser::new(MAX, false);
    assert_eq!(
        parser.feed(&chunked(b"ffffffffffffffff\r\n")),
        Err(ReplyError::BodyTooLarge)
    );
    let mut parser = ReplyParser::new(0, false);
    assert!(matches!(
        parser.feed(&chunked(b"0\r\n\r\n")),
        Ok(ReplyProgress::Complete { .. })
    ));

    // To the end of the connection: refused at the byte that passes the limit.
    let mut parser = ReplyParser::new(4, false);
    assert_eq!(
        parser.feed(&reply(ok, &[], b"ab")),
        Ok(ReplyProgress::NeedMore)
    );
    assert_eq!(parser.feed(b"cd"), Ok(ReplyProgress::NeedMore));
    let at_limit = parser.clone();
    assert_eq!(at_limit.finish().unwrap().body, b"abcd");
    assert_eq!(parser.feed(b"e"), Err(ReplyError::BodyTooLarge));
    assert_eq!(parser.finish(), Err(ReplyError::BodyTooLarge));
}

/// Rule 7, and what the parser does after its work is done.
#[test]
fn end_of_connection_and_after() {
    let ok = "HTTP/1.1 200 OK";
    // Nothing at all: the server closed an idle connection.
    assert_eq!(
        ReplyParser::new(MAX, false).finish(),
        Err(ReplyError::ClosedBeforeReply)
    );
    assert_eq!(
        parse_pieces(&[b""], MAX, false),
        Err(ReplyError::ClosedBeforeReply)
    );
    // Inside a reply.
    let length = reply(ok, &["Content-Length: 5"], b"abcd");
    let chunks = chunked(b"5\r\nabcde\r\n0\r\nT: 1\r\n");
    for partial in [
        &b"H"[..],
        b"HTTP/1.1 200 OK",
        b"HTTP/1.1 200 OK\r\n",
        b"HTTP/1.1 200 OK\r\nContent-Length: 5",
        b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n",
        &length[..length.len() - 4],
        &length,
        &chunks[..chunks.len() - 16],
        &chunks[..chunks.len() - 9],
        &chunks,
    ] {
        assert_eq!(
            error_of(partial),
            ReplyError::Truncated,
            "{:?}",
            String::from_utf8_lossy(partial)
        );
    }
    // A body that runs to the end of the connection ends there, in any number of pieces.
    let until_close = reply(
        "HTTP/1.0 200 OK",
        &["Content-Type: text/plain"],
        b"part one, ",
    );
    let (read, consumed) = parse_pieces(&[&until_close, b"", b"part two"], MAX, false).unwrap();
    assert_eq!(read.body, b"part one, part two");
    assert_eq!(consumed, until_close.len() + 8);
    assert!(!read.keep_alive());

    // After a complete reply the parser takes nothing more.
    let mut parser = ReplyParser::new(MAX, false);
    let complete = reply(ok, &["Content-Length: 1"], b"x");
    assert!(matches!(
        parser.feed(&complete),
        Ok(ReplyProgress::Complete { consumed, .. }) if consumed == complete.len()
    ));
    assert_eq!(parser.feed(b"more"), Err(ReplyError::AlreadyComplete));
    assert_eq!(parser.feed(b""), Err(ReplyError::AlreadyComplete));
    assert_eq!(parser.finish(), Err(ReplyError::AlreadyComplete));

    // An error is final.
    let mut parser = ReplyParser::new(MAX, false);
    assert_eq!(parser.feed(b"garbage\r\n"), Err(ReplyError::BadStatusLine));
    assert_eq!(parser.feed(&complete), Err(ReplyError::BadStatusLine));
    assert_eq!(parser.finish(), Err(ReplyError::BadStatusLine));
}

/// A reply read in two pieces cut at any position, or one byte at a time, is the reply read in one piece.
#[test]
fn every_split() {
    let by_length = reply(
        "HTTP/1.1 200 OK",
        &["Content-Type: application/json", "Content-Length: 14"],
        b"{\"result\":1}\r\nNEXT",
    );
    let by_chunks =
        chunked(b"3;ext\r\nabc\r\n10\r\n0123456789abcdef\r\n0\r\nA: 1\r\nB: 2\r\n\r\nNEXT");
    let no_body = reply("HTTP/1.1 204 No Content", &["X: y"], b"NEXT");
    let until_close = reply("HTTP/1.0 200 OK", &["X: y"], b"to the\r\nvery end");
    let refused = reply("HTTP/1.1 200 OK", &["Content-Length: 1", "no colon"], b"x");

    for (input, next) in [
        (&by_length, 4),
        (&by_chunks, 4),
        (&no_body, 4),
        (&until_close, 0),
        (&refused, 0),
    ] {
        let whole = parse(input);
        if let Ok((_, consumed)) = &whole {
            assert_eq!(*consumed, input.len() - next);
        }
        for cut in 0..=input.len() {
            let (first, second) = input.split_at(cut);
            assert_eq!(
                parse_pieces(&[first, second], MAX, false),
                whole,
                "cut at {cut}"
            );
        }
        let bytes: Vec<&[u8]> = input.chunks(1).collect();
        assert_eq!(parse_pieces(&bytes, MAX, false), whole);
        for size in 2..=16 {
            let pieces: Vec<&[u8]> = input.chunks(size).collect();
            assert_eq!(parse_pieces(&pieces, MAX, false), whole, "pieces of {size}");
        }
    }
    assert_eq!(parse(&by_length).unwrap().0.body, b"{\"result\":1}\r\n");
    assert_eq!(parse(&by_chunks).unwrap().0.body, b"abc0123456789abcdef");
    assert_eq!(parse(&until_close).unwrap().0.body, b"to the\r\nvery end");
    assert_eq!(
        parse(&refused),
        Err(ReplyError::Header(ParseError::HeaderMissingColon))
    );
}

#[test]
fn keep_alive() {
    let keep_alive = |status_line: &str, headers: &[&str]| {
        let mut headers = headers.to_vec();
        headers.push("Content-Length: 0");
        parse(&reply(status_line, &headers, b""))
            .unwrap()
            .0
            .keep_alive()
    };
    let v11 = "HTTP/1.1 200 OK";
    let v10 = "HTTP/1.0 200 OK";
    // HTTP/1.1 and later: open unless the server says close.
    assert!(keep_alive(v11, &[]));
    assert!(keep_alive("HTTP/1.9 200 OK", &[]));
    assert!(keep_alive(v11, &["Connection: keep-alive"]));
    assert!(keep_alive(v11, &["Connection: upgrade"]));
    assert!(!keep_alive(v11, &["Connection: close"]));
    assert!(!keep_alive(v11, &["connection: CLOSE"]));
    assert!(!keep_alive(v11, &["Connection: keep-alive, close"]));
    assert!(!keep_alive(
        v11,
        &["Connection: keep-alive", "Connection: x ,close "]
    ));
    assert!(keep_alive(v11, &["Connection: closed"]));
    // HTTP/1.0: closed unless the server says keep-alive.
    assert!(!keep_alive(v10, &[]));
    assert!(keep_alive(v10, &["Connection: keep-alive"]));
    assert!(keep_alive(v10, &["Connection: x, Keep-Alive"]));
    assert!(!keep_alive(v10, &["Connection: keep-alive, close"]));
    // A body that ran to the end of the connection used the connection up.
    let (read, _) = parse(&reply(v11, &["Connection: keep-alive"], b"body")).unwrap();
    assert_eq!(read.framing, BodyFraming::UntilClose);
    assert!(!read.keep_alive());
}

#[test]
fn errors_print() {
    for (error, text) in [
        (ReplyError::LineTooLong, "HTTP reply line too long"),
        (ReplyError::BareLf, "HTTP reply line ends without CR"),
        (
            ReplyError::BadStatusLine,
            "HTTP reply status line malformed",
        ),
        (
            ReplyError::UnsupportedStatus,
            "HTTP reply status not between 200 and 599",
        ),
        (
            ReplyError::Header(ParseError::HeaderMissingColon),
            "HTTP reply header: HTTP header missing colon (:)",
        ),
        (
            ReplyError::AmbiguousLength,
            "HTTP reply states its body length more than once",
        ),
        (
            ReplyError::UnsupportedTransferEncoding,
            "HTTP reply transfer coding not supported",
        ),
        (
            ReplyError::BadContentLength,
            "HTTP reply Content-Length malformed",
        ),
        (ReplyError::BadChunk, "HTTP reply chunk malformed"),
        (ReplyError::BodyTooLarge, "HTTP reply body too large"),
        (
            ReplyError::Truncated,
            "connection closed inside an HTTP reply",
        ),
        (
            ReplyError::ClosedBeforeReply,
            "connection closed before an HTTP reply",
        ),
        (ReplyError::AlreadyComplete, "HTTP reply already complete"),
    ] {
        assert_eq!(error.to_string(), text);
    }
    assert_eq!(
        ReplyError::from(ParseError::LineTooLong),
        ReplyError::LineTooLong
    );
    assert_eq!(
        ReplyError::from(ParseError::HeadersTooLarge),
        ReplyError::Header(ParseError::HeadersTooLarge)
    );
}
