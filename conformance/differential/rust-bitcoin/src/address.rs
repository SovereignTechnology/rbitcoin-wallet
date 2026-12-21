//! Addresses on the five chains: the address of a script or destination, and whether a text is an address and of what
//! script. Error texts are Core's and ours alone, and are not compared.

use bitcoin::address::NetworkUnchecked;
use bitcoin::{Address, Network, ScriptBuf};
use rbw_keys::bech32::{self, Encoding};
use rbw_keys::destination::WitnessUnknown;
use rbw_keys::key_io::{decode_destination, encode_destination};
use rbw_keys::params::{self, AddressParams};
use rbw_keys::{Destination, Script, XOnlyPubKey, extract_destination, script_for_destination};

use crate::draw::{Ctx, Rng};
use crate::known::BASE58_SPACES;
use crate::report::{Area, h};

pub const NETWORKS: [(&str, &AddressParams, Network); 5] = [
    ("main", &params::MAIN, Network::Bitcoin),
    ("test", &params::TESTNET, Network::Testnet),
    ("testnet4", &params::TESTNET4, Network::Testnet4),
    ("signet", &params::SIGNET, Network::Signet),
    ("regtest", &params::REGTEST, Network::Regtest),
];

/// A destination of any kind, a witness program of any version and size among them.
fn destination(rng: &mut Rng) -> Destination {
    match rng.below(10) {
        0 => Destination::PubKeyHash(rng.array()),
        1 => Destination::ScriptHash(rng.array()),
        2 => Destination::WitnessV0KeyHash(rng.array()),
        3 => Destination::WitnessV0ScriptHash(rng.array()),
        4 => Destination::WitnessV1Taproot(XOnlyPubKey(rng.array())),
        5 => Destination::PayToAnchor,
        _ => {
            // Version 0 is only ever P2WPKH or P2WSH: Core's `WitnessUnknown` of version 0 has no address, and
            // its script is that of one of the two. Scripts of version 0 with other sizes are in `script`.
            let version = rng.range(1, 16) as u8;
            let len = if rng.chance(1, 4) {
                rng.pick(&[0, 1, 2, 20, 32, 40, 41, 42])
            } else {
                rng.range(2, 40)
            };
            Destination::WitnessUnknown(
                WitnessUnknown::new(version, rng.bytes(len)).expect("at most 16"),
            )
        }
    }
}

/// A script that may or may not have an address.
fn script(rng: &mut Rng) -> Vec<u8> {
    match rng.below(4) {
        0 => {
            // Pay to a key: found, and no address.
            let compressed = rng.chance(1, 2);
            let key = rng.key(compressed).pub_key();
            Script::new().data(key.as_bytes()).op(0xac).into_bytes()
        }
        1 => {
            // A witness program's shape with a push of another size, or a version byte that is no version.
            let mut out = vec![rng.pick(&[0x00, 0x51, 0x60, 0x61, 0x4f, 0x50])];
            let len = rng.range(0, 42);
            out.push(rng.pick(&[len as u8, len as u8 + 1, 0x4c]));
            out.extend(rng.bytes(len));
            out
        }
        _ => script_for_destination(&destination(rng)).into_bytes(),
    }
}

pub fn encode_case(area: &mut Area, ctx: &Ctx, case: u64) {
    let mut rng = ctx.rng("address-encode", case);
    let (name, params, network) = rng.pick(&NETWORKS);
    let destination = destination(&mut rng);
    let ours = encode_destination(&destination, params);
    let written = script_for_destination(&destination).into_bytes();
    let theirs = Address::from_script(&ScriptBuf::from_bytes(written), network)
        .map(|address| address.to_string())
        .unwrap_or_default();
    area.eq(&format!("address of a destination on {name}"), ours, theirs);

    let script = script(&mut rng);
    let (found, destination) = extract_destination(&Script::from(script.clone()));
    let ours = if found {
        encode_destination(&destination, params)
    } else {
        String::new()
    };
    let theirs = Address::from_script(&ScriptBuf::from_bytes(script.clone()), network)
        .map(|address| address.to_string())
        .unwrap_or_default();
    area.check(ours == theirs, || {
        format!(
            "address of script {:?} on {name}: ours {ours:?}, rust-bitcoin {theirs:?}",
            h(&script)
        )
    });
}

/// The characters of bech32's data part.
const CHARSET: &[u8; 32] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";

/// A text that is an address, or nearly one, or not one at all.
fn text(rng: &mut Rng) -> String {
    let (_, params, network) = rng.pick(&NETWORKS);
    match rng.below(12) {
        0..=3 => {
            // A valid address, then perhaps a change of one character.
            let script = script_for_destination(&destination(rng)).into_bytes();
            let mut text = Address::from_script(&ScriptBuf::from_bytes(script), network)
                .map(|address| address.to_string())
                .unwrap_or_default();
            if !text.is_empty() {
                match rng.below(8) {
                    0 => {}
                    1 => text = text.to_uppercase(),
                    2 => {
                        // Mixed case.
                        let at = rng.below(text.len());
                        let mut bytes = text.into_bytes();
                        bytes[at] = if bytes[at].is_ascii_lowercase() {
                            bytes[at].to_ascii_uppercase()
                        } else {
                            bytes[at].to_ascii_lowercase()
                        };
                        text = String::from_utf8(bytes).expect("ASCII");
                    }
                    3 => {
                        let at = rng.below(text.len());
                        let mut bytes = text.into_bytes();
                        bytes[at] = CHARSET[rng.below(32)];
                        text = String::from_utf8(bytes).expect("ASCII");
                    }
                    4 => {
                        let keep = rng.below(text.len());
                        text.truncate(keep);
                    }
                    5 => {
                        let at = rng.below(text.len() + 1);
                        text.insert(at, char::from(CHARSET[rng.below(32)]));
                    }
                    6 => {
                        // The text of another chain's prefix, with this one's checksum.
                        let (_, other, _) = rng.pick(&NETWORKS);
                        if let Some(rest) = text.strip_prefix(params.bech32_hrp) {
                            text = format!("{}{rest}", other.bech32_hrp);
                        }
                    }
                    _ => {
                        // White space around: Core's base58 reader skips it.
                        let before = " ".repeat(rng.range(0, 2));
                        let after = ["", " ", "\t", "\n"][rng.below(4)];
                        text = format!("{before}{text}{after}");
                    }
                }
            }
            text
        }
        4..=6 => {
            // Any version and program, with either checksum.
            let version = if rng.chance(1, 8) {
                rng.range(17, 31) as u8
            } else {
                rng.range(0, 16) as u8
            };
            let len = if rng.chance(1, 3) {
                rng.pick(&[0, 1, 2, 19, 20, 21, 31, 32, 33, 40, 41, 50])
            } else {
                rng.range(2, 40)
            };
            let mut data = vec![version];
            data.extend(bech32::to_groups(&rng.bytes(len)));
            if rng.chance(1, 6) {
                // A group more or less, which breaks the padding or adds five bits.
                if rng.chance(1, 2) {
                    data.push(rng.u8() & 31);
                } else if data.len() > 1 {
                    data.pop();
                }
            }
            let encoding = if rng.chance(1, 2) {
                Encoding::Bech32
            } else {
                Encoding::Bech32m
            };
            let hrp = if rng.chance(1, 10) {
                rng.pick(&["bc", "tb", "bcrt", "bcr", "b", "tc", "bc1", "xyz"])
            } else {
                params.bech32_hrp
            };
            bech32::encode(encoding, hrp, &data).unwrap_or_default()
        }
        7..=9 => {
            // A base58 payload with a good checksum, of a version byte and a length that may be right.
            let prefix = if rng.chance(3, 4) {
                rng.pick(&[0, 5, 111, 196])
            } else {
                rng.u8()
            };
            let len = if rng.chance(3, 4) {
                20
            } else {
                rng.range(0, 25)
            };
            let mut payload = vec![prefix];
            payload.extend(rng.bytes(len));
            let mut text = bitcoin::base58::encode_check(&payload);
            if rng.chance(1, 8) {
                text = format!(" {text} ");
            } else if rng.chance(1, 8) {
                text = format!("1{text}");
            }
            text
        }
        10 => {
            // Bytes of the two alphabets and a few others.
            let alphabet: &[u8] = concat!(
                "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz",
                "0OIl qpzry9x8gf2tvdw0s3jn54khce6mua7lQPZRY"
            )
            .as_bytes();
            let len = rng.range(0, 95);
            let mut text: String = (0..len)
                .map(|_| char::from(alphabet[rng.below(alphabet.len())]))
                .collect();
            if rng.chance(1, 2) {
                text = format!("{}1{text}", params.bech32_hrp);
            }
            text
        }
        _ => {
            // A valid address, then the separator, or an extra character past the length limit.
            let script = script_for_destination(&destination(rng)).into_bytes();
            let text = Address::from_script(&ScriptBuf::from_bytes(script), network)
                .map(|address| address.to_string())
                .unwrap_or_default();
            if rng.chance(1, 2) {
                text.replacen('1', "", 1)
            } else {
                format!("{text}{}", "q".repeat(rng.range(1, 40)))
            }
        }
    }
}

/// Core's `IsSpace` (`core:src/util/strencodings.h:166-168`).
fn is_space(c: char) -> bool {
    matches!(c, ' ' | '\t' | '\n' | '\x0b' | '\x0c' | '\r')
}

pub fn decode_case(area: &mut Area, ctx: &Ctx, case: u64) {
    let mut rng = ctx.rng("address-decode", case);
    let text = text(&mut rng);
    let spaces = text.starts_with(is_space) || text.ends_with(is_space);
    let parsed = text.parse::<Address<NetworkUnchecked>>().ok();
    for (name, params, network) in NETWORKS {
        let ours = decode_destination(text.as_bytes(), params);
        let theirs = parsed
            .as_ref()
            .filter(|address| address.is_valid_for_network(network));
        if spaces && ours.is_ok() {
            area.skip(BASE58_SPACES);
            area.confirm(BASE58_SPACES, theirs.is_none());
            continue;
        }
        match (&ours, theirs) {
            (Ok(destination), Some(address)) => area.eq(
                &format!("script of {text:?} on {name}"),
                h(script_for_destination(destination).as_bytes()),
                h(address.assume_checked_ref().script_pubkey().as_bytes()),
            ),
            (Err(_), None) => area.check(true, String::new),
            _ => area.check(false, || {
                format!(
                    "{text:?} on {name}: ours {}, rust-bitcoin {}",
                    if ours.is_ok() { "valid" } else { "invalid" },
                    if theirs.is_some() { "valid" } else { "invalid" }
                )
            }),
        }
    }
}
