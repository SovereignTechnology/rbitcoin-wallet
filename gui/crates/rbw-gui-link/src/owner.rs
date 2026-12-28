//! Whose program is at the other end of a connection on this machine, from the kernel's tables of connections
//! (`linux:Documentation/networking/proc_net_tcp.rst`).
//!
//! Any user of a machine can listen at a port that is free. The tables name the user of each socket, and nobody but
//! root can make them say something else.

use std::fs;
use std::io::{self, ErrorKind};
use std::net::{IpAddr, SocketAddr, TcpStream};

/// The tables, each with the listeners before the connections. A machine without IPv6 lacks the second one.
const TABLES: [&str; 2] = ["/proc/net/tcp", "/proc/net/tcp6"];

/// The user that root is.
const ROOT: u32 = 0;

/// The users at the two ends of a connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Users {
    ours: Option<u32>,
    /// `None` when the other end is not on this machine's own network: then a rule of the system's leads the
    /// connection on, into a container for example, and only root makes such rules.
    theirs: Option<u32>,
}

impl Users {
    /// Of a connection that was just made to an address of this machine.
    pub fn of(stream: &TcpStream) -> io::Result<Users> {
        let (here, there) = (stream.local_addr()?, stream.peer_addr()?);
        let [four, six] = TABLES.map(fs::read_to_string);
        let six = match six {
            Err(error) if error.kind() == ErrorKind::NotFound => String::new(),
            six => six?,
        };
        Users::find([&four?, &six], here, there)
    }

    /// The same from the tables' text, which has to be newer than the connection.
    fn find(tables: [&str; 2], here: SocketAddr, there: SocketAddr) -> io::Result<Users> {
        let [here, there] =
            [here, there].map(|at| SocketAddr::new(at.ip().to_canonical(), at.port()));
        let mut users = Users {
            ours: None,
            theirs: None,
        };
        for table in tables {
            let rows: Vec<Row> = table.lines().filter_map(Row::read).collect();
            let between = |local, remote| {
                rows.iter()
                    .find(|row| !row.listens && row.local == local && row.remote == remote)
            };
            if let Some(row) = between(here, there) {
                users.ours = Some(row.user);
            }
            let Some(row) = between(there, here) else {
                continue;
            };
            // As long as no program has taken the connection it has no user. It is the listener's then: the kernel
            // ends it together with the listener, so that is still there, in the same table.
            let taker = if row.is_taken {
                Some(row)
            } else {
                let listens = |ip: IpAddr| {
                    rows.iter().find(|row| {
                        row.listens && row.local.ip() == ip && row.local.port() == there.port()
                    })
                };
                let any = rows.iter().find(|row| {
                    row.listens
                        && row.local.ip().is_unspecified()
                        && row.local.port() == there.port()
                });
                listens(there.ip()).or(any)
            };
            // Without one the other end was closed meanwhile.
            let taker = taker.ok_or_else(|| io::Error::from(ErrorKind::ConnectionReset))?;
            users.theirs = Some(taker.user);
        }
        Ok(users)
    }

    /// The user at the other end when it is a stranger: not root, who can read everything here, not us, and none of
    /// those that are known to keep the node.
    pub fn stranger(self, known: &[Option<u32>]) -> Option<u32> {
        self.theirs.filter(|theirs| {
            *theirs != ROOT && self.ours != Some(*theirs) && !known.contains(&Some(*theirs))
        })
    }
}

/// One socket.
struct Row {
    local: SocketAddr,
    remote: SocketAddr,
    listens: bool,
    user: u32,
    /// A program has it.
    is_taken: bool,
}

impl Row {
    /// `sl local_address rem_address st tx_queue:rx_queue tr:tm->when retrnsmt uid timeout inode …`. The heading is no
    /// row.
    fn read(line: &str) -> Option<Row> {
        const LISTEN: &str = "0A";
        let mut words = line.split_ascii_whitespace().skip(1);
        Some(Row {
            local: address(words.next()?)?,
            remote: address(words.next()?)?,
            listens: words.next()? == LISTEN,
            user: words.nth(3)?.parse().ok()?,
            is_taken: words.nth(1)? != "0",
        })
    }
}

/// `0100007F:20C8`: each four bytes of the address as one number of this machine's, and the port.
fn address(text: &str) -> Option<SocketAddr> {
    let (ip, port) = text.split_once(':')?;
    let port = u16::from_str_radix(port, 16).ok()?;
    let mut bytes = Vec::with_capacity(16);
    for word in ip.as_bytes().chunks(8) {
        let word = u32::from_str_radix(std::str::from_utf8(word).ok()?, 16).ok()?;
        bytes.extend_from_slice(&word.to_ne_bytes());
    }
    let ip = match <[u8; 4]>::try_from(bytes.as_slice()) {
        Ok(four) => IpAddr::from(four),
        Err(_) => IpAddr::from(<[u8; 16]>::try_from(bytes.as_slice()).ok()?),
    };
    Some(SocketAddr::new(ip.to_canonical(), port))
}

#[cfg(test)]
mod tests {
    use std::net::TcpListener;

    use super::*;

    const US: u32 = 1000;
    const NODE: u32 = 990;
    const OTHER: u32 = 1001;

    fn at(text: &str) -> SocketAddr {
        text.parse().expect("an address")
    }

    /// An address as the kernel writes it, in the table of IPv6 when it has sixteen bytes.
    fn shown(address: SocketAddr, wide: bool) -> String {
        let bytes = match address.ip() {
            IpAddr::V4(ip) if wide => ip.to_ipv6_mapped().octets().to_vec(),
            IpAddr::V4(ip) => ip.octets().to_vec(),
            IpAddr::V6(ip) => ip.octets().to_vec(),
        };
        let words = bytes.chunks(4).map(|word| {
            let word: [u8; 4] = word.try_into().expect("four bytes");
            format!("{:08X}", u32::from_ne_bytes(word))
        });
        format!("{}:{:04X}", words.collect::<String>(), address.port())
    }

    /// A table with these sockets: from, to, state, user and inode.
    fn table(wide: bool, rows: &[(&str, &str, &str, u32, u32)]) -> String {
        let mut table =
            "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  \
                         timeout inode\n"
                .to_owned();
        for (number, (local, remote, state, user, inode)) in rows.iter().enumerate() {
            let [local, remote] = [local, remote].map(|address| shown(at(address), wide));
            table.push_str(&format!(
                "{number:4}: {local} {remote} {state} 00000000:00000000 00:00000000 00000000 {user:5}        0 \
                 {inode} 1 0000000000000000 20 4 30 10 -1\n"
            ));
        }
        table
    }

    const HERE: &str = "127.0.0.1:40000";
    const THERE: &str = "127.0.0.1:8332";
    const NOBODY: &str = "0.0.0.0:0";
    const OUR_END: (&str, &str, &str, u32, u32) = (HERE, THERE, "01", US, 7);

    fn find(four: &str, six: &str) -> io::Result<Option<u32>> {
        let users = Users::find([four, six], at(HERE), at(THERE))?;
        assert_eq!(users.ours, Some(US));
        Ok(users.theirs)
    }

    #[test]
    fn the_one_who_took_the_connection_counts() {
        // Whoever listens there by now.
        let rows = [
            (THERE, NOBODY, "0A", US, 5),
            ("127.0.0.1:8332", "127.0.0.1:40001", "01", US, 6),
            OUR_END,
            (THERE, HERE, "01", OTHER, 8),
        ];
        assert_eq!(
            find(&table(false, &rows), "").expect("both ends"),
            Some(OTHER)
        );
    }

    #[test]
    fn until_it_is_taken_the_listener_counts() {
        let waits = (THERE, HERE, "01", 0, 0);
        let elsewhere = ("127.0.0.2:8332", NOBODY, "0A", 1, 3);
        let port = ("127.0.0.1:8333", NOBODY, "0A", 1, 4);
        let rows = [
            elsewhere,
            port,
            (THERE, NOBODY, "0A", OTHER, 5),
            OUR_END,
            waits,
        ];
        assert_eq!(
            find(&table(false, &rows), "").expect("both ends"),
            Some(OTHER)
        );
        let any = ("0.0.0.0:8332", NOBODY, "0A", NODE, 5);
        let rows = [elsewhere, port, any, OUR_END, waits];
        assert_eq!(
            find(&table(false, &rows), "").expect("both ends"),
            Some(NODE)
        );
        // The listener is gone, and so is the connection.
        let rows = [elsewhere, port, OUR_END, waits];
        let error = find(&table(false, &rows), "").expect_err("no listener");
        assert_eq!(error.kind(), ErrorKind::ConnectionReset);
    }

    #[test]
    fn a_listener_of_both_kinds_of_addresses_has_its_rows_in_the_other_table() {
        let four = table(false, &[OUR_END]);
        let any = ("[::]:8332", "[::]:0", "0A", OTHER, 5);
        let six = table(true, &[any, (THERE, HERE, "01", 0, 0)]);
        assert_eq!(find(&four, &six).expect("both ends"), Some(OTHER));
        let six = table(true, &[any, (THERE, HERE, "01", NODE, 9)]);
        assert_eq!(find(&four, &six).expect("both ends"), Some(NODE));
    }

    #[test]
    fn an_end_that_is_not_here_has_no_user() {
        let four = table(false, &[(THERE, NOBODY, "0A", OTHER, 5), OUR_END]);
        assert_eq!(find(&four, "").expect("our end"), None);
    }

    #[test]
    fn a_stranger_is_neither_root_nor_we_nor_the_nodes_keeper() {
        let users = |theirs| Users {
            ours: Some(US),
            theirs,
        };
        let known = [Some(NODE), None];
        for theirs in [None, Some(ROOT), Some(US), Some(NODE)] {
            assert_eq!(users(theirs).stranger(&known), None, "{theirs:?}");
        }
        assert_eq!(users(Some(OTHER)).stranger(&known), Some(OTHER));
        assert_eq!(users(Some(NODE)).stranger(&[]), Some(NODE));
        // Not knowing who we are is no reason to trust.
        let unknown = Users {
            ours: None,
            theirs: Some(US),
        };
        assert_eq!(unknown.stranger(&known), Some(US));
    }

    #[test]
    fn the_kernels_tables_are_read() {
        const FOUR: &str = "127.0.0.1";
        const SIX: &str = "::1";
        for (host, to) in [
            (FOUR, FOUR),
            ("0.0.0.0", FOUR),
            (SIX, SIX),
            ("::", SIX),
            ("::", FOUR),
        ] {
            let Ok(listener) = TcpListener::bind((host, 0)) else {
                // A machine may have no IPv6.
                assert!(host.contains(':'), "{host}");
                continue;
            };
            let port = listener.local_addr().expect("its address").port();
            let Ok(stream) = TcpStream::connect((to, port)) else {
                // Or one that keeps to itself (`net.ipv6.bindv6only`).
                assert!(host == "::" && to == FOUR, "{host} {to}");
                continue;
            };
            let waiting = Users::of(&stream).expect("the tables");
            assert!(waiting.ours.is_some(), "{host} {to}");
            assert_eq!(waiting.theirs, waiting.ours, "{host} {to}");
            let _taken = listener.accept().expect("the connection");
            let taken = Users::of(&stream).expect("the tables");
            assert_eq!(taken, waiting, "{host} {to}");
        }
    }
}
