//! The node log map of conformance mode (`conformance/conformance-mode.toml` CM-020): for each line of the node's
//! own log, the lines Core's functional tests look for in `debug.log`, as rbitcoin's adapter adds them
//! (`rbitcoin:scripts/core-functional/map_debuglog.py:23-35`, called at
//! `rbitcoin:scripts/core-functional/bitcoind:959-977`).
//! The launcher copies the node's line itself first; this module only says what follows it.
//!
//! Every added line is a translation of a line the node logged, into the words Core logs the same event with
//! (LA-142): the map has no rule that fires without a line of the node's.

use regex::Regex;

use crate::debuglog_map::RULES;

/// The rules of [`RULES`], compiled.
#[derive(Clone, Debug)]
pub struct NodeLogMap {
    rules: Vec<Compiled>,
}

#[derive(Clone, Debug)]
struct Compiled {
    /// [`crate::debuglog_map::Rule::needs`].
    needs: &'static str,
    pattern: Regex,
    emit: &'static [&'static str],
}

impl NodeLogMap {
    /// Every rule compiled, or the first that does not compile, with the compiler's reason (the tests prove that
    /// all of them do).
    pub fn new() -> Result<Self, String> {
        let compile = |rule: &crate::debuglog_map::Rule| {
            Regex::new(rule.pattern)
                .map(|pattern| Compiled {
                    needs: rule.needs,
                    pattern,
                    emit: rule.emit,
                })
                .map_err(|error| format!("{}: {error}", rule.pattern))
        };
        let rules = RULES.iter().map(compile).collect::<Result<_, _>>()?;
        Ok(Self { rules })
    }

    /// The lines that follow `line`, a line of the node's log without its line feed: for every rule whose pattern
    /// is found in it, in the map's order, that rule's lines with `{n}` replaced by the text of group `n`, or by
    /// nothing for a group that took no part, one group after the other, as `apply_line` does. A line that is not
    /// UTF-8 is read with U+FFFD for what is not, as the adapter decodes the node's output.
    pub fn needles(&self, line: &[u8]) -> Vec<Vec<u8>> {
        let text = String::from_utf8_lossy(line);
        let mut lines = Vec::new();
        for rule in &self.rules {
            // Hardly any line has it, and the patterns are slow: the crate is built without what makes it fast.
            if !text.contains(rule.needs) {
                continue;
            }
            let Some(groups) = rule.pattern.captures(&text) else {
                continue;
            };
            for template in rule.emit {
                let mut needle = (*template).to_owned();
                for index in 1..groups.len() {
                    let group = groups.get(index).map_or("", |found| found.as_str());
                    needle = needle.replace(&format!("{{{index}}}"), group);
                }
                lines.push(needle.into_bytes());
            }
        }
        lines
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    /// rbitcoin's own cases for its map, every one of them (`rbitcoin:scripts/core-functional/map_debuglog_test.sh`
    /// at the node pin): a line of the node's, and what the map adds after it.
    const RBITCOIN_CASES: [(&str, &[&str]); 28] = [
        // listen maps to Bound to
        (
            r"2026-01-01T00:00:00Z INFO rbitcoin-node listening on 127.0.0.1:18444 (regtest)",
            &[r"Bound to 127.0.0.1:18444"],
        ),
        // 0.0.0.0 listen maps to Bound to
        (
            r"2026-01-01T00:00:00Z INFO rbitcoin-node listening on 0.0.0.0:18555 (regtest)",
            &[r"Bound to 0.0.0.0:18555"],
        ),
        // p2p dial maps to Core trying v1 needle
        (
            r"2026-01-01T00:00:00Z DEBUG p2p: trying connection (outbound-full-relay) to 25.0.0.1:8333",
            &[r"trying v1 connection (outbound-full-relay) to 25.0.0.1:8333"],
        ),
        // received tx TRACE maps to Core needle
        (
            r"2026-01-01T00:00:00Z TRACE txrelay: received tx",
            &[r"received: tx"],
        ),
        // tip best maps to Core UpdateTip
        (
            r"2026-01-01T00:00:00Z INFO tip: best=aabbccdd11223344556677889900aabbccddeeff00112233445566778899aabb height=1 version=4 tx=1 date=1296688602",
            &[
                r"UpdateTip: new best=aabbccdd11223344556677889900aabbccddeeff00112233445566778899aabb height=1 version=4 tx=1 date=1296688602 progress=tip",
            ],
        ),
        // header missing pow maps to AcceptBlockHeader
        (
            r"2026-01-01T00:00:00Z INFO p2p: header aabbccdd11223344556677889900aabbccddeeff00112233445566778899aabb missing pow proof — not stored",
            &[
                r"AcceptBlockHeader: not adding new block header aabbccdd11223344556677889900aabbccddeeff00112233445566778899aabb, missing anti-dos proof-of-work validation",
            ],
        ),
        // accept prev not found maps to AcceptBlock FAILED
        (
            r"2026-01-01T00:00:00Z INFO p2p: accept dropped aabbccdd11223344556677889900aabbccddeeff00112233445566778899aabb (prev not found)",
            &[r"AcceptBlock FAILED (prev-blk-not-found)"],
        ),
        // ignore low-work headers maps to Core [net] needle
        (
            r"2026-01-01T00:00:00Z INFO p2p: ignore low-work headers height=14",
            &[r"[net] Ignoring low-work chain (height=14)"],
        ),
        // headers sync height maps to Synchronizing blockheaders
        (
            r"2026-01-01T00:00:00Z INFO p2p: headers sync height=14",
            &[r"Synchronizing blockheaders, height: 14"],
        ),
        // initial getheaders maps to Core needle
        (
            r"2026-01-01T00:00:00Z INFO p2p: initial getheaders height=0 peer=0",
            &[r"initial getheaders (0) to peer=0"],
        ),
        // headers timeout disconnect maps to Core needle
        (
            r"2026-01-01T00:00:00Z INFO p2p: headers sync timeout, disconnect peer=0",
            &[r"Timeout downloading headers, disconnecting peer=0"],
        ),
        // headers timeout keep peer maps to Core noban needle
        (
            r"2026-01-01T00:00:00Z INFO p2p: headers sync timeout, keep peer=0",
            &[r"Timeout downloading headers from noban peer, not disconnecting peer=0"],
        ),
        // getdata wtx TRACE maps to Core needle
        (
            r"2026-01-01T00:00:00Z TRACE txrelay: getdata wtx aabbccdd peer=3",
            &[r"received getdata for: wtx aabbccdd peer"],
        ),
        // future tip maps to Core InitError needle
        (
            r"Store tip time is more than two hours ahead of the node clock. Check the clock (or --mock-time). Wipe the datadir and redo IBD only if you are sure the clock is correct.",
            &[r"The block database contains a block which appears to be from the future."],
        ),
        // parked orphan DEBUG maps to Core was-not-accepted and missingorspent
        (
            r"2026-01-01T00:00:00Z DEBUG txrelay: park 1111111111111111111111111111111111111111111111111111111111111111 missingorspent",
            &[r"was not accepted", r"missingorspent"],
        ),
        // combined reject info is already the Core needle
        (
            r"2026-01-01T00:00:00Z INFO txrelay: reject aabb (wtxid=ccdd) from peer=0 was not accepted: dust",
            &[],
        ),
        // CLI InitError maps peer-timeout to Core peertimeout
        (
            r"Error: peer-timeout must be a positive integer.",
            &[r"Error: peertimeout must be a positive integer."],
        ),
        // CLI InitError minchainwork already Core-shaped
        (
            r"Error: Invalid minimum work specified (test), must be up to 64 hex digits",
            &[],
        ),
        // datadir flock maps rbitcoin to Bitcoin Core
        (
            r"Error: Cannot obtain a lock on directory /tmp/dd. rbitcoin is probably already running.",
            &[
                r"Error: Cannot obtain a lock on directory /tmp/dd. Bitcoin Core is probably already running.",
            ],
        ),
        // net-permission-bind CIDR maps to Core -whitebind
        (
            r"Error: Cannot resolve --net-permission-bind address: '127.0.0.1/10'",
            &[r"Cannot resolve -whitebind address"],
        ),
        // net-permission-bind missing port maps to Core -whitebind
        (
            r"Error: Need to specify a port with --net-permission-bind: '127.0.0.1'",
            &[r"Need to specify a port with -whitebind"],
        ),
        // net-permission netmask maps to Core -whitelist
        (
            r"Error: Invalid netmask specified in --net-permission: '127.0.0.1:230'",
            &[r"Invalid netmask specified in -whitelist"],
        ),
        // net-permission-bind out maps to Core whitebind
        (
            r#"Error: --net-permission-bind may only be used for incoming connections ("out" was passed)"#,
            &[r"whitebind may only be used for incoming connections"],
        ),
        // compact low-work maps to Core [net] needle
        (
            r"2026-01-01T00:00:00Z INFO p2p: ignore low-work compact block from peer 0",
            &[r"[net] Ignoring low-work compact block from peer 0"],
        ),
        // rolling minimum fee bump maps to Core needle
        (
            r"2026-01-01T00:00:00Z INFO mempool: rolling minimum fee bumped",
            &[r"rolling minimum fee bumped"],
        ),
        // pre-segwit witness block maps to Core unexpected-witness
        (
            r"2026-10-06T22:32:43.054Z INFO Block validation error: unexpected witness before segwit",
            &[
                r"Block validation error: unexpected witness before segwit",
                r"unexpected-witness",
            ],
        ),
        // p2wsh empty witness maps to Core witness-program sentence
        (
            r"2026-10-06T22:34:52.158Z INFO Block validation error: block-script-verify-flag-failed (p2wsh empty witness)",
            &[
                r"Block validation error: block-script-verify-flag-failed (p2wsh empty witness)",
                r"block-script-verify-flag-failed (Witness program was passed an empty witness)",
            ],
        ),
        // unmapped is empty
        (r"2026-01-01T00:00:00Z INFO something else", &[]),
    ];

    #[test]
    fn every_rule_of_the_map_compiles() {
        let map = NodeLogMap::new().unwrap();
        assert_eq!(map.rules.len(), RULES.len());
    }

    #[test]
    fn the_map_gives_what_rbitcoins_own_cases_expect() {
        let map = NodeLogMap::new().unwrap();
        for (line, expected) in RBITCOIN_CASES {
            let got = map.needles(line.as_bytes());
            let expected: Vec<Vec<u8>> = expected
                .iter()
                .map(|needle| needle.as_bytes().to_vec())
                .collect();
            assert_eq!(got, expected, "{line}");
        }
    }

    /// A group that took no part leaves nothing, and the groups are put in one after the other, as Python's
    /// `str.replace` in `apply_line` does: a group whose text is `{2}` is itself replaced by the second group.
    /// What is looked for first keeps no line from its pattern.
    #[test]
    fn a_line_has_the_fixed_text_of_every_pattern_found_in_it() {
        let map = NodeLogMap::new().unwrap();
        let mut found = 0;
        for (line, _) in RBITCOIN_CASES {
            for rule in &map.rules {
                assert!(!rule.needs.is_empty());
                if rule.pattern.is_match(line) {
                    found += 1;
                    assert!(line.contains(rule.needs), "{line}: {}", rule.needs);
                }
            }
        }
        assert!(found >= 20, "{found}");
    }

    #[test]
    fn groups_are_put_in_as_the_adapter_does() {
        let map = NodeLogMap {
            rules: vec![Compiled {
                needs: " c=",
                pattern: Regex::new(r"a=(\S+)(?: b=(\S+))? c=(\S+)").unwrap(),
                emit: &["{1}|{2}|{3}"],
            }],
        };
        assert_eq!(map.needles(b"x a=1 c=3"), [b"1||3".to_vec()]);
        assert_eq!(map.needles(b"a={2} b=two c=3"), [b"two|two|3".to_vec()]);
        assert_eq!(map.needles(b"nothing here"), Vec::<Vec<u8>>::new());
        // Bytes that are not UTF-8 are read as U+FFFD.
        assert_eq!(
            map.needles(b"a=\xff c=3"),
            ["\u{fffd}||3".as_bytes().to_vec()]
        );
    }
}
