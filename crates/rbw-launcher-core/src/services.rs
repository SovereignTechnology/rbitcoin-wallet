//! Whether Tor and the SOCKS proxies let the node in, asked once before it starts (`spec/07-launcher.md` LA-053,
//! LA-054; `spec/06-security.md` SE-075).
//!
//! The node signs in to each of them in fewer ways than Bitcoin Core does. When Tor's control port does not answer or
//! does not let it in, its start ends (`rbitcoin:crates/rbitcoin-node/src/run.rs:886-928`), and it looks for Tor's
//! cookie only where it is told to (`rbitcoin:crates/rbitcoin-node/src/tor_control.rs:95-102`); Core asks Tor where the
//! cookie is, and does without Tor until Tor is there. At a SOCKS proxy the node always gives a user name and a
//! password (`rbitcoin:crates/rbitcoin-net/src/socks.rs:183-209`, `:324-350`); Core can do without, too. So the
//! launcher asks each of them the same first question that the node will, tells the node what it needs to know, and
//! says what will not work.
//!
//! What answers is another program, perhaps on another machine. The one secret that the launcher sends is the password
//! of `-torpassword`, to a control port that says it takes one. It reads [`MAX_ANSWER`] bytes at most and waits
//! [`TIMEOUT`], and it shows nothing of what it reads but the path of the cookie file, which must be printable.

use std::fs::{self, File, Metadata};
use std::io::{self, ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::Path;
use std::time::{Duration, Instant};

use rustix::fs::{Mode, OFlags};

use crate::files::sys_error_string;
use crate::node_conf::ConfLine;

/// How long one of them may take for all that it is asked, connecting included.
const TIMEOUT: Duration = Duration::from_secs(2);

/// The most that is read of its answers. Those of Tor's are a few short lines.
const MAX_ANSWER: usize = 16 * 1024;

/// The size of Tor's cookie (`core:src/torcontrol.cpp:46`, `rbitcoin:crates/rbitcoin-node/src/tor_control.rs:129`).
const COOKIE_SIZE: u64 = 32;

/// One conversation with a service, with an end to its time and to its size.
struct Talk {
    stream: TcpStream,
    deadline: Instant,
    /// What has come and is not used yet.
    pending: Vec<u8>,
    /// How much may still come.
    room: usize,
}

impl Talk {
    fn start(with: SocketAddr) -> io::Result<Self> {
        let now = Instant::now();
        Ok(Self {
            stream: TcpStream::connect_timeout(&with, TIMEOUT)?,
            deadline: now.checked_add(TIMEOUT).unwrap_or(now),
            pending: Vec::new(),
            room: MAX_ANSWER,
        })
    }

    /// The time that is left; an error when there is none.
    fn left(&self) -> io::Result<Duration> {
        let left = self.deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(ErrorKind::TimedOut.into());
        }
        Ok(left)
    }

    fn send(&mut self, mut bytes: &[u8]) -> io::Result<()> {
        while !bytes.is_empty() {
            self.stream.set_write_timeout(Some(self.left()?))?;
            match self.stream.write(bytes) {
                Ok(0) => return Err(ErrorKind::WriteZero.into()),
                Ok(sent) => bytes = bytes.get(sent..).unwrap_or_default(),
                Err(error) if error.kind() == ErrorKind::Interrupted => {}
                Err(error) => return Err(error),
            }
        }
        Ok(())
    }

    /// Waits for more; an [`ErrorKind::UnexpectedEof`] when nothing more comes, or too much. Of too much, no more is
    /// read than [`MAX_ANSWER`].
    fn receive(&mut self) -> io::Result<()> {
        let mut chunk = [0_u8; 1024];
        let part = chunk.len().min(self.room);
        let part = chunk.get_mut(..part).unwrap_or_default();
        let read = loop {
            self.stream.set_read_timeout(Some(self.left()?))?;
            match self.stream.read(part) {
                Err(error) if error.kind() == ErrorKind::Interrupted => {}
                read => break read?,
            }
        };
        self.room = self.room.saturating_sub(read);
        if read == 0 || self.room == 0 {
            return Err(ErrorKind::UnexpectedEof.into());
        }
        self.pending
            .extend_from_slice(chunk.get(..read).unwrap_or_default());
        Ok(())
    }

    /// The next line, without its line break.
    fn line(&mut self) -> io::Result<Vec<u8>> {
        loop {
            if let Some(end) = self.pending.iter().position(|byte| *byte == b'\n') {
                let line: Vec<u8> = self.pending.drain(..=end).collect();
                return Ok(line.trim_ascii_end().to_vec());
            }
            self.receive()?;
        }
    }

    /// Gives Tor's control port one command, and gives the lines of its answer without their code; `None` when the code
    /// is not 250, "OK". A line with a space after the code is the last one (Tor's control-spec, section 2.3).
    fn ask(&mut self, command: &[u8]) -> io::Result<Option<Vec<Vec<u8>>>> {
        self.send(&[command, b"\r\n"].concat())?;
        let mut lines = Vec::new();
        loop {
            let line = self.line()?;
            let (Some((code, rest)), Some(kind)) = (line.split_at_checked(3), line.get(3)) else {
                return Err(ErrorKind::InvalidData.into());
            };
            if !code.iter().all(u8::is_ascii_digit) || !matches!(kind, b'-' | b'+' | b' ') {
                return Err(ErrorKind::InvalidData.into());
            }
            lines.push(rest.get(1..).unwrap_or_default().to_vec());
            if *kind == b' ' {
                return Ok((code == b"250").then_some(lines));
            }
        }
    }
}

/// The text in double quotes at the start of `text`, read as Core reads one of Tor's
/// (`core:src/torcontrol.cpp:273-337`): `\n`, `\t`, `\r` and `\0` to `\377` as in C, and a backslash before anything
/// else is dropped.
fn quoted(text: &[u8]) -> Option<Vec<u8>> {
    let mut rest = text.strip_prefix(b"\"")?.iter().copied().peekable();
    let mut out = Vec::new();
    loop {
        out.push(match rest.next()? {
            b'"' => return Some(out),
            b'\\' => match rest.next()? {
                b'n' => b'\n',
                b't' => b'\t',
                b'r' => b'\r',
                first @ b'0'..=b'7' => {
                    // Three digits at most, and two where three would be more than a byte.
                    let more = if first > b'3' { 1 } else { 2 };
                    let mut value = first & 7;
                    for _ in 0..more {
                        let Some(next) = rest.next_if(|byte| matches!(byte, b'0'..=b'7')) else {
                            break;
                        };
                        value = (value << 3) | (next & 7);
                    }
                    value
                }
                other => other,
            },
            byte => byte,
        });
    }
}

/// How Tor lets somebody sign in, by its answer to `PROTOCOLINFO`.
struct WaysIn<'a> {
    methods: Vec<&'a [u8]>,
    /// The file that its cookie is in, as Tor writes the path.
    cookie_file: Option<Vec<u8>>,
}

/// Reads that answer (`core:src/torcontrol.cpp:626-657`):
/// `AUTH METHODS=COOKIE,SAFECOOKIE COOKIEFILE="/run/tor/control.authcookie"`. `None` when it is not one of Tor's.
fn ways_in(answer: &[Vec<u8>]) -> Option<WaysIn<'_>> {
    let auth = answer.iter().find_map(|line| line.strip_prefix(b"AUTH "))?;
    let methods = auth.strip_prefix(b"METHODS=")?;
    let end = methods.iter().position(|byte| *byte == b' ');
    let (methods, rest) = methods.split_at_checked(end.unwrap_or(methods.len()))?;
    Some(WaysIn {
        methods: methods.split(|byte| *byte == b',').collect(),
        cookie_file: rest.strip_prefix(b" COOKIEFILE=").and_then(quoted),
    })
}

/// Whether the file at `path` can be read and looks like Tor's cookie: a regular file of its size.
fn is_cookie(path: &str) -> io::Result<bool> {
    // Another kind of file is not opened: that can do something.
    if !looks_like_cookie(&fs::metadata(path)?) {
        return Ok(false);
    }
    opens_cookie(path)
}

/// The same of the file that `path` opens. That can be another one than was there a moment before, a pipe for example,
/// and the open of a pipe is not to wait for somebody who writes to it.
fn opens_cookie(path: &str) -> io::Result<bool> {
    let flags = OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOCTTY | OFlags::NONBLOCK;
    let file = File::from(rustix::fs::open(path, flags, Mode::empty())?);
    Ok(looks_like_cookie(&file.metadata()?))
}

fn looks_like_cookie(found: &Metadata) -> bool {
    found.is_file() && found.len() == COOKIE_SIZE
}

/// The path of Tor's cookie for the node's conf file, or why the node cannot use it. The launcher runs as the user that
/// the node will run as; it does not read the cookie.
fn cookie_file(file: Option<Vec<u8>>, tor: &str) -> Result<String, String> {
    let printable = |path: &String| !path.chars().any(char::is_control) && path.trim() == path;
    let path = file
        .and_then(|file| String::from_utf8(file).ok())
        .filter(|path| Path::new(path).is_absolute() && printable(path));
    let Some(path) = path else {
        return Err(format!("{tor} names no cookie file that the node can use"));
    };
    match is_cookie(&path) {
        Ok(true) => Ok(path),
        Ok(false) => Err(format!(
            "the cookie file that {tor} names, {path}, is not a file of 32 bytes"
        )),
        Err(error) => {
            let reason = sys_error_string(&error);
            let hint = match error.kind() {
                ErrorKind::PermissionDenied => {
                    ". The user who runs this needs the right to read it, which on Debian the group debian-tor gives"
                }
                _ => "",
            };
            Err(format!(
                "the node cannot read the cookie file that {tor} names, {path} ({reason}){hint}"
            ))
        }
    }
}

/// Signs in to Tor's control port as the node will, and gives the conf line that the node needs for it beyond those it
/// has, if any; or why Tor does not let the node in. The order is Core's (`core:src/torcontrol.cpp:658-696`): a
/// password if there is one, else none if Tor asks for none, else the cookie.
fn sign_in(control: SocketAddr, password: &[u8]) -> Result<Option<ConfLine>, String> {
    let tor = format!("Tor at {control}");
    let failed = |error: io::Error| match error.kind() {
        ErrorKind::TimedOut | ErrorKind::WouldBlock => {
            format!("Tor's control port {control} does not answer in time")
        }
        ErrorKind::UnexpectedEof | ErrorKind::InvalidData => {
            format!("what answers at {control} is not Tor's control port")
        }
        _ => {
            let reason = sys_error_string(&error);
            format!("Tor's control port {control} does not answer ({reason})")
        }
    };
    let line = |key: &'static str, value: String| ConfLine {
        key,
        value: value.into_bytes(),
        source: "the sign-in to Tor",
    };
    let mut talk = Talk::start(control).map_err(failed)?;
    let answer = talk.ask(b"PROTOCOLINFO 1").map_err(failed)?;
    let answer = answer.unwrap_or_default();
    let ways = ways_in(&answer).ok_or_else(|| failed(ErrorKind::InvalidData.into()))?;
    let takes = |method: &str| ways.methods.contains(&method.as_bytes());
    if !password.is_empty() {
        if !takes("HASHEDPASSWORD") && !takes("NULL") {
            return Err(format!(
                "{tor} takes no password, and -torpassword gives one"
            ));
        }
        // rbitcoin:crates/rbitcoin-node/src/tor_control.rs:106-111, :506-518
        let mut command = b"AUTHENTICATE \"".to_vec();
        for &byte in password {
            command.extend(matches!(byte, b'\\' | b'"').then_some(b'\\'));
            command.push(byte);
        }
        command.push(b'"');
        // Tor closes the connection after a wrong one.
        return match talk.ask(&command) {
            Ok(Some(_)) => Ok(None),
            Ok(None) => Err(format!("{tor} does not take the password of -torpassword")),
            Err(error) => Err(failed(error)),
        };
    }
    if takes("NULL") {
        // Tor then takes whatever it is given, and with a password the node asks for no cookie.
        return Ok(Some(line("tor_control_password", "none".to_owned())));
    }
    if takes("SAFECOOKIE") {
        let path = cookie_file(ways.cookie_file, &tor)?;
        return Ok(Some(line("tor_control_cookie", path)));
    }
    Err(if takes("HASHEDPASSWORD") {
        format!("{tor} wants a password, which -torpassword gives")
    } else {
        format!("{tor} offers no way to sign in that the node knows: a password, or SAFECOOKIE")
    })
}

/// The services that the node has Tor make, by its key, and the option that asks for each.
const SERVICES: [(&str, &str); 3] = [
    ("listen_onion", "-listenonion=1"),
    ("electrum_onion", "-rbwnode-electrum_onion=1"),
    ("esplora_onion", "-rbwnode-esplora_onion=1"),
];

/// Sees whether Tor lets the node in, if `lines` have it ask Tor for an onion service, and adds the line that the node
/// needs to sign in (LA-053). Where it does not, the node would end its start, so the lines of the service are taken
/// out for this run, and the text of a warning is returned.
pub(crate) fn settle_tor(lines: &mut Vec<ConfLine>) -> Option<String> {
    let value = |key: &str| {
        let line = lines.iter().find(|line| line.key == key)?;
        Some(line.value.clone())
    };
    let control: SocketAddr = String::from_utf8(value("tor_control")?)
        .ok()?
        .parse()
        .ok()?;
    let password = value("tor_control_password").unwrap_or_default();
    match sign_in(control, &password) {
        Ok(None) => None,
        Ok(Some(line)) => {
            lines.retain(|line| line.key != "tor_control_password");
            lines.push(line);
            None
        }
        Err(reason) => {
            let is_asked_for = |(key, _): &(&str, &'static str)| {
                let line = lines.iter().find(|line| line.key == *key);
                line.is_some_and(|line| line.value == b"1")
            };
            let services = SERVICES.into_iter().filter(is_asked_for);
            let asked: Vec<&str> = services.map(|(_, option)| option).collect();
            let ask = if asked.len() == 1 { "asks" } else { "ask" };
            let asked = asked.join(" and ");
            let of_tor = ["tor_control", "tor_control_password"];
            lines.retain(|line| {
                !of_tor.contains(&line.key) && !SERVICES.iter().any(|(key, _)| *key == line.key)
            });
            Some(format!(
                "There is no onion service in this run, although {asked} {ask} for one: {reason}. The node asks Tor only when it starts, so once this is put right a new start is needed."
            ))
        }
    }
}

/// Whether the SOCKS5 proxy at `proxy` takes a user name and a password, the one way that the node signs in; `None`
/// when it does not say in time. `ssh -D` closes the connection without an answer.
fn takes_a_password(proxy: SocketAddr) -> Option<bool> {
    let mut talk = Talk::start(proxy).ok()?;
    talk.send(&[5, 1, 2]).ok()?;
    while talk.pending.len() < 2 {
        match talk.receive() {
            Ok(()) => {}
            Err(error) => {
                let closed = [ErrorKind::UnexpectedEof, ErrorKind::ConnectionReset];
                return closed.contains(&error.kind()).then_some(false);
            }
        }
    }
    Some(talk.pending.starts_with(&[5, 2]))
}

/// The text of a warning for each SOCKS proxy in `lines` that will not let the node in (LA-054). One that cannot be
/// asked now is none: it may be there later, and the node tries it with every connection.
pub(crate) fn proxies_that_refuse(lines: &[ConfLine]) -> Vec<String> {
    let mut proxies: Vec<SocketAddr> = Vec::new();
    for line in lines {
        let addr = std::str::from_utf8(&line.value).ok();
        let addr = addr.map(str::parse::<SocketAddr>);
        if let ("proxy" | "onion", Some(Ok(addr))) = (line.key, addr)
            && !proxies.contains(&addr)
        {
            proxies.push(addr);
        }
    }
    proxies.retain(|proxy| takes_a_password(*proxy) == Some(false));
    let text = |proxy: SocketAddr| {
        format!(
            "The proxy {proxy} does not take a user name and a password. The node always gives a proxy both, made up by itself, and cannot do without as Bitcoin Core can, so it connects to nobody through this one. Tor's SOCKS port takes them."
        )
    };
    proxies.into_iter().map(text).collect()
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use std::net::TcpListener;
    use std::path::PathBuf;
    use std::sync::mpsc::channel;
    use std::thread::JoinHandle;

    use rustix::fs::{CWD, FileType};

    use super::*;
    use crate::node_conf::nonce;

    /// A service on a loopback port for one connection: after each command it sends the next answer, and closes the
    /// connection after the last. Joining gives what it was sent.
    fn service(answers: &[&str]) -> (SocketAddr, JoinHandle<Vec<u8>>) {
        let answers: Vec<String> = answers.iter().map(|&answer| answer.to_owned()).collect();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let thread = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut got = Vec::new();
            for answer in answers {
                let mut buf = [0_u8; 512];
                let read = stream.read(&mut buf).unwrap();
                got.extend_from_slice(&buf[..read]);
                // The launcher may have heard enough.
                let _ = stream.write_all(answer.as_bytes());
            }
            got
        });
        (addr, thread)
    }

    /// Tor's answer to `PROTOCOLINFO 1` with this `AUTH` line.
    fn protocol_info(auth: &str) -> String {
        format!(
            "250-PROTOCOLINFO 1\r\n250-AUTH {auth}\r\n250-VERSION Tor=\"0.4.8.16\"\r\n250 OK\r\n"
        )
    }

    fn conf(key: &'static str, value: &str) -> ConfLine {
        ConfLine {
            key,
            value: value.as_bytes().to_vec(),
            source: "a test",
        }
    }

    /// The conf lines after Tor was asked, as `key=value`, and the warning with `TOR` for its address.
    fn settled(tor: SocketAddr, password: Option<&str>) -> (Vec<String>, Option<String>) {
        let mut lines = vec![conf("listen_onion", "1"), conf("max_inbound", "9")];
        lines.push(conf("tor_control", &tor.to_string()));
        lines.extend(password.map(|password| conf("tor_control_password", password)));
        let warning = settle_tor(&mut lines);
        let shown = |line: &ConfLine| {
            let value = String::from_utf8(line.value.clone()).unwrap();
            format!("{}={}", line.key, value).replace(&tor.to_string(), "TOR")
        };
        let warning = warning.map(|text| {
            let text = text.replace(&tor.to_string(), "TOR");
            let start = "There is no onion service in this run, although -listenonion=1 asks for one: ";
            let end = ". The node asks Tor only when it starts, so once this is put right a new start is needed.";
            let reason = text.strip_prefix(start).unwrap();
            reason.strip_suffix(end).unwrap().to_owned()
        });
        (lines.iter().map(shown).collect(), warning)
    }

    /// What is left without an onion service, and why there is none.
    #[track_caller]
    fn check_without(found: (Vec<String>, Option<String>), reason: &str) {
        assert_eq!(
            found,
            (vec!["max_inbound=9".to_owned()], Some(reason.to_owned()))
        );
    }

    /// A file of the temporary directory, removed at the end.
    struct TempFile(PathBuf);

    impl TempFile {
        fn new(name: &str, content: &[u8]) -> Self {
            let name = format!("rbw-services-{}-{name}", std::process::id());
            let path = std::env::temp_dir().join(name);
            fs::write(&path, content).unwrap();
            Self(path)
        }
    }

    impl Drop for TempFile {
        fn drop(&mut self) {
            let _ = fs::remove_file(&self.0);
        }
    }

    #[test]
    fn the_node_is_told_where_the_cookie_is() {
        let cookie = TempFile::new("cookie \"1\"", &[7; 32]);
        let path = cookie.0.to_str().unwrap();
        // Tor writes a quote in it as `\"`, and any byte as three octal digits.
        let quoted = path.replace('"', "\\\"").replace("cookie", "\\143ookie");
        let auth = format!("METHODS=COOKIE,SAFECOOKIE,HASHEDPASSWORD COOKIEFILE=\"{quoted}\"");
        let (tor, thread) = service(&[&protocol_info(&auth)]);
        let expected = [
            "listen_onion=1".to_owned(),
            "max_inbound=9".to_owned(),
            "tor_control=TOR".to_owned(),
            format!("tor_control_cookie={path}"),
        ];
        assert_eq!(settled(tor, None), (expected.to_vec(), None));
        assert_eq!(thread.join().unwrap(), b"PROTOCOLINFO 1\r\n");
    }

    #[test]
    fn a_tor_that_asks_for_nothing_is_given_a_password_that_it_does_not_look_at() {
        let info = protocol_info("METHODS=NULL");
        for password in [None, Some("")] {
            let (tor, thread) = service(&[&info]);
            let (lines, warning) = settled(tor, password);
            assert_eq!(lines[2..], ["tor_control=TOR", "tor_control_password=none"]);
            assert_eq!(warning, None);
            thread.join().unwrap();
        }
    }

    #[test]
    fn a_password_is_tried_as_the_node_will_give_it() {
        let info = protocol_info("METHODS=HASHEDPASSWORD");
        let (tor, thread) = service(&[&info, "250 OK\r\n"]);
        // With a blank, quotes and a backslash, and made up when the test runs.
        let word = nonce(0);
        let password = format!("{word} \"{word}\" \\{word}");
        let (lines, warning) = settled(tor, Some(&password));
        assert_eq!(lines[3..], [format!("tor_control_password={password}")]);
        assert_eq!(warning, None);
        let given = format!("{word} \\\"{word}\\\" \\\\{word}");
        assert_eq!(
            String::from_utf8(thread.join().unwrap()).unwrap(),
            format!("PROTOCOLINFO 1\r\nAUTHENTICATE \"{given}\"\r\n")
        );
        // Tor's own text for a wrong one is not shown, and never the password.
        let wrong =
            "515 Authentication failed: Password did not match HashedControlPassword value\r\n";
        let (tor, thread) = service(&[&info, wrong]);
        let reason = "Tor at TOR does not take the password of -torpassword";
        check_without(settled(tor, Some(&word)), reason);
        thread.join().unwrap();
        // A Tor that asks for nothing takes any.
        let (tor, thread) = service(&[&protocol_info("METHODS=NULL"), "250 OK\r\n"]);
        assert_eq!(settled(tor, Some(&word)).1, None);
        thread.join().unwrap();
    }

    #[test]
    fn without_a_way_in_the_run_has_no_onion_service() {
        let missing = std::env::temp_dir().join("rbw-services-no-such-file");
        let missing = missing.to_str().unwrap();
        let short = TempFile::new("short", &[7; 31]);
        let short = short.0.to_str().unwrap();
        let cookie = |path: &str| format!("METHODS=COOKIE,SAFECOOKIE COOKIEFILE=\"{path}\"");
        let cases = [
            (
                cookie(missing),
                format!(
                    "the node cannot read the cookie file that Tor at TOR names, {missing} (No such file or directory (2))"
                ),
            ),
            (
                cookie(short),
                format!("the cookie file that Tor at TOR names, {short}, is not a file of 32 bytes"),
            ),
            (
                cookie("/dev/zero"),
                "the cookie file that Tor at TOR names, /dev/zero, is not a file of 32 bytes".to_owned(),
            ),
            (
                "METHODS=HASHEDPASSWORD".to_owned(),
                "Tor at TOR wants a password, which -torpassword gives".to_owned(),
            ),
            (
                "METHODS=COOKIE COOKIEFILE=\"/run/tor/control.authcookie\"".to_owned(),
                "Tor at TOR offers no way to sign in that the node knows: a password, or SAFECOOKIE"
                    .to_owned(),
            ),
        ];
        for (auth, reason) in cases {
            let (tor, thread) = service(&[&protocol_info(&auth)]);
            check_without(settled(tor, None), &reason);
            thread.join().unwrap();
        }
        // None at all, one that is not absolute, one with a line break, one without an end, and one cut inside an
        // escape.
        for file in [
            "",
            " COOKIEFILE=\"cookie\"",
            " COOKIEFILE=\"/run/a\\nb\"",
            " COOKIEFILE=\"/run/a",
            " COOKIEFILE=\"/run/a\\",
        ] {
            let (tor, thread) = service(&[&protocol_info(&format!("METHODS=SAFECOOKIE{file}"))]);
            let reason = "Tor at TOR names no cookie file that the node can use";
            check_without(settled(tor, None), reason);
            thread.join().unwrap();
        }
        let (tor, thread) = service(&[&protocol_info("METHODS=COOKIE,SAFECOOKIE")]);
        let reason = "Tor at TOR takes no password, and -torpassword gives one";
        check_without(settled(tor, Some(&nonce(0))), reason);
        thread.join().unwrap();
    }

    /// The path can come to mean a pipe after it was looked at.
    #[test]
    fn a_pipe_in_the_place_of_the_cookie_holds_nobody() {
        let pipe = TempFile::new("pipe", &[]);
        fs::remove_file(&pipe.0).unwrap();
        rustix::fs::mknodat(CWD, &pipe.0, FileType::Fifo, Mode::RUSR | Mode::WUSR, 0).unwrap();
        let path = pipe.0.to_str().unwrap().to_owned();
        let (sender, answer) = channel();
        std::thread::spawn(move || sender.send(opens_cookie(&path).unwrap()));
        let found = answer.recv_timeout(Duration::from_secs(30));
        assert_eq!(found, Ok(false), "the open waits, or takes a pipe");
    }

    /// A service that reads nothing takes what fits into the buffers, and the rest has to wait.
    #[test]
    fn a_long_command_has_the_same_time_as_a_short_one() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut talk = Talk::start(listener.local_addr().unwrap()).unwrap();
        let started = Instant::now();
        talk.send(&vec![b' '; 64 << 20]).unwrap_err();
        let took = started.elapsed();
        assert!(took < TIMEOUT.saturating_mul(3) / 2, "{took:?}");
    }

    #[test]
    fn no_more_is_read_than_the_limit() {
        // The first answer is of one byte, so that the pieces that are read do not end at the limit by themselves.
        let long = "a".repeat(2 * MAX_ANSWER);
        let (addr, thread) = service(&["a", &long]);
        let mut talk = Talk::start(addr).unwrap();
        talk.send(b"1").unwrap();
        talk.receive().unwrap();
        talk.send(b"2").unwrap();
        while talk.receive().is_ok() {}
        thread.join().unwrap();
        let mut rest = Vec::new();
        talk.stream.read_to_end(&mut rest).unwrap();
        assert_eq!(rest.len(), 1 + long.len() - MAX_ANSWER);
    }

    #[test]
    fn what_is_not_tor_is_not_taken_for_it() {
        let long = format!("250-{}\r\n", "a".repeat(2 * MAX_ANSWER));
        for answer in [
            "HTTP/1.1 400 Bad Request\r\n\r\n",
            "250 OK\r\n",
            "510 Unrecognized command\r\n",
            "250-AUTH METHODS=NULL\r\n",
            "250\r\n",
            "",
            &long,
        ] {
            let (tor, thread) = service(&[answer]);
            let reason = "what answers at TOR is not Tor's control port";
            check_without(settled(tor, None), reason);
            thread.join().unwrap();
        }
        // Nobody there.
        let tor = TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap();
        let reason = "Tor's control port TOR does not answer (Connection refused (111))";
        check_without(settled(tor, None), reason);
        // Somebody who says nothing.
        let silent = TcpListener::bind("127.0.0.1:0").unwrap();
        let reason = "Tor's control port TOR does not answer in time";
        check_without(settled(silent.local_addr().unwrap(), None), reason);
        // Tor is asked only for the onion service.
        let mut lines = vec![conf("tor_control_password", &nonce(0))];
        assert_eq!(settle_tor(&mut lines), None);
        assert_eq!(lines.len(), 1);
    }

    #[test]
    fn a_proxy_that_takes_no_password_is_reported() {
        let refused = |proxy: SocketAddr| {
            vec![format!(
                "The proxy {proxy} does not take a user name and a password. The node always gives a proxy both, made up by itself, and cannot do without as Bitcoin Core can, so it connects to nobody through this one. Tor's SOCKS port takes them."
            )]
        };
        let asked = |key, proxy: SocketAddr| proxies_that_refuse(&[conf(key, &proxy.to_string())]);
        // Tor's; the same proxy in both lines is asked once.
        let (proxy, thread) = service(&["\u{5}\u{2}"]);
        let both = ["proxy", "onion"].map(|key| conf(key, &proxy.to_string()));
        assert_eq!(proxies_that_refuse(&both), Vec::<String>::new());
        assert_eq!(thread.join().unwrap(), [5, 1, 2]);
        // One that wants no sign-in, one that is no SOCKS proxy, and `ssh -D`, which closes the connection.
        for answer in ["\u{5}\u{0}", "HTTP/1.1 400 Bad Request\r\n\r\n", ""] {
            let (proxy, thread) = service(&[answer]);
            assert_eq!(asked("onion", proxy), refused(proxy), "{answer:?}");
            thread.join().unwrap();
        }
        // Nobody there, and somebody who says nothing: that shows by itself later.
        let gone = TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap();
        assert_eq!(asked("proxy", gone), Vec::<String>::new());
        let silent = TcpListener::bind("127.0.0.1:0").unwrap();
        assert_eq!(
            asked("proxy", silent.local_addr().unwrap()),
            Vec::<String>::new()
        );
        // Another line with an address is none of a proxy's.
        assert_eq!(asked("i2p_sam", gone), Vec::<String>::new());
    }
}
