//! BIP32: master keys from seeds, private and public derivation, fingerprints, the 78-byte form and its text, and
//! which texts are extended keys. The keys are random, from the seed of the run; a mismatch names the position where
//! two texts differ, never a key.

use bitcoin::NetworkKind;
use bitcoin::bip32::{ChildNumber, Xpriv, Xpub};
use rbw_keys::bip32::ExtKey;
use rbw_keys::key_io::{decode_ext_key, decode_ext_pub_key, encode_ext_key, encode_ext_pub_key};
use rbw_keys::params::{self, AddressParams};

use crate::draw::{Ctx, Rng};
use crate::known::{BASE58_SPACES, XKEY_MASTER_NONZERO, XPRV_PAD_BYTE};
use crate::report::Area;

/// Where two texts of keys first differ, without either.
fn same(area: &mut Area, what: &str, ours: &[u8], theirs: &[u8]) {
    area.check(ours == theirs, || {
        let at = ours
            .iter()
            .zip(theirs)
            .position(|(a, b)| a != b)
            .unwrap_or(ours.len().min(theirs.len()));
        format!(
            "{what}: {} and {} bytes, first difference at {at}",
            ours.len(),
            theirs.len()
        )
    });
}

const CHAINS: [(&AddressParams, NetworkKind); 2] = [
    (&params::MAIN, NetworkKind::Main),
    (&params::TESTNET, NetworkKind::Test),
];

/// Everything about one private key, and its public key.
fn compare(area: &mut Area, ctx: &Ctx, ours: &ExtKey, theirs: &Xpriv) {
    same(
        area,
        "74 bytes",
        ours.encode().expose(),
        &theirs.encode()[4..],
    );
    for (params, network) in CHAINS {
        let theirs = Xpriv { network, ..*theirs };
        same(
            area,
            "private text",
            encode_ext_key(ours, params).expose().as_bytes(),
            theirs.to_string().as_bytes(),
        );
        let public = Xpub::from_priv(&ctx.secp, &theirs);
        let ours_public = encode_ext_pub_key(&ours.neuter(), params);
        same(
            area,
            "public text",
            ours_public
                .as_ref()
                .map(|text| text.expose().as_bytes())
                .unwrap_or_default(),
            public.to_string().as_bytes(),
        );
    }
    let public = Xpub::from_priv(&ctx.secp, theirs);
    area.eq(
        "fingerprint",
        ours.id_key_fingerprint(),
        theirs.fingerprint(&ctx.secp).to_bytes(),
    );
    area.eq(
        "fingerprint of the public key",
        ours.neuter().id_key_fingerprint(),
        public.fingerprint().to_bytes(),
    );
    area.eq(
        "parent fingerprint",
        ours.fingerprint,
        theirs.parent_fingerprint.to_bytes(),
    );
    area.eq("child number", ours.child, u32::from(theirs.child_number));
    area.eq("depth", ours.depth, theirs.depth);
}

/// An index: hardened or not, often at an edge.
fn child(rng: &mut Rng) -> u32 {
    match rng.below(4) {
        0 => rng.u32() | 0x8000_0000,
        1 => rng.u32() & 0x7fff_ffff,
        _ => rng.edgy_u32(),
    }
}

pub fn case(area: &mut Area, ctx: &Ctx, case: u64) {
    let mut rng = ctx.rng("bip32", case);
    let len = rng.range(16, 64);
    let seed = rng.bytes(len);
    let (Some(mut ours), Ok(mut theirs)) = (
        ExtKey::from_seed(&seed),
        Xpriv::new_master(NetworkKind::Main, &seed),
    ) else {
        area.check(false, || "no master key".to_owned());
        return;
    };
    compare(area, ctx, &ours, &theirs);
    if case % 50 == 1 {
        // Near the deepest key: the child at 255 is the last.
        ours.depth = 253;
        theirs.depth = 253;
    }

    for _ in 0..rng.range(1, 5) {
        let index = child(&mut rng);
        let number = ChildNumber::from(index);

        // From the public key, which has no hardened children.
        let ours_public = ours.neuter().derive(index);
        let theirs_public = Xpub::from_priv(&ctx.secp, &theirs).ckd_pub(&ctx.secp, number);
        area.eq(
            "public child exists",
            ours_public.is_some(),
            theirs_public.is_ok(),
        );

        let ours_next = ours.derive(index);
        let theirs_next = theirs.derive_priv(&ctx.secp, &[number]);
        area.eq(
            "private child exists",
            ours_next.is_some(),
            theirs_next.is_ok(),
        );
        let (Some(next), Ok(theirs_next)) = (ours_next, theirs_next) else {
            break;
        };
        compare(area, ctx, &next, &theirs_next);
        if let (Some(ours_public), Ok(theirs_public)) = (ours_public, theirs_public) {
            same(
                area,
                "public child",
                &ours_public.encode().unwrap_or([0; 74]),
                &theirs_public.encode()[4..],
            );
            same(
                area,
                "public child of the private child",
                &ours_public.encode().unwrap_or([0; 74]),
                &next.neuter().encode().unwrap_or([0; 74]),
            );
        }
        ours = next;
        theirs = theirs_next;
    }
}

/// The text of an extended key, private or public, valid or changed in one way. Some of the changes are what Core
/// and rust-bitcoin read differently (`known_of`).
fn text(rng: &mut Rng) -> String {
    let private = rng.chance(1, 2);
    let (params, _) = rng.pick(&CHAINS);
    let mut data = Vec::with_capacity(78);
    data.extend_from_slice(if private {
        &params.ext_secret_key
    } else {
        &params.ext_public_key
    });
    data.push(rng.pick(&[0, 0, 1, 2, 254, 255]));
    if data[4] == 0 {
        data.extend([0; 8]);
    } else {
        data.extend(rng.bytes(8));
    }
    data.extend(rng.bytes(32));
    if private {
        data.push(0);
        data.extend_from_slice(rng.key(true).expose_secret());
    } else {
        data.extend_from_slice(rng.key(true).pub_key().as_bytes());
    }

    let mut changed = true;
    match rng.below(14) {
        // The version of the other kind or chain, or of another kind of key.
        0 => data[..4].copy_from_slice(&rng.pick(&[
            [0x04, 0x88, 0xb2, 0x1e],
            [0x04, 0x88, 0xad, 0xe4],
            [0x04, 0x35, 0x87, 0xcf],
            [0x04, 0x35, 0x83, 0x94],
            [0x04, 0xb2, 0x47, 0x46],
            [0x04, 0x5f, 0x1c, 0xf6],
        ])),
        // A master key with a parent's fingerprint or a child number.
        1 => {
            data[4] = 0;
            let first = if rng.chance(1, 2) { 5 } else { 9 };
            let at = first + rng.below(4);
            data[at] = rng.u8() | 1;
        }
        // A private key whose byte before the key is not 0.
        2 if private => data[45] = rng.u8() | 1,
        // A key that is not one.
        3 => {
            if private {
                let bad = rng.pick(&[[0; 32], [0xff; 32]]);
                data[46..].copy_from_slice(&bad);
            } else {
                data[45] = rng.pick(&[0x00, 0x04, 0x05, 0x06, 0x07]);
                if rng.chance(1, 2) {
                    data[46..].copy_from_slice(&[0xff; 32]);
                }
            }
        }
        4 => {
            if rng.chance(1, 2) {
                data.pop();
            } else {
                data.push(rng.u8());
            }
        }
        _ => changed = false,
    }
    let mut text = bitcoin::base58::encode_check(&data);
    if !changed {
        match rng.below(12) {
            // A bad checksum.
            0 => {
                let at = rng.below(text.len());
                let mut bytes = text.into_bytes();
                bytes[at] = if bytes[at] == b'z' { b'y' } else { b'z' };
                text = String::from_utf8(bytes).expect("ASCII");
            }
            // White space around.
            1 => text = format!(" {text}\n"),
            _ => {}
        }
    }
    text
}

/// Which KNOWN difference, if any, a text falls under for a private or a public key: decided from its bytes, as a
/// change of version can turn a public key's bytes into those of a private key whose pad byte is not 0.
fn known_of(text: &str, private: bool) -> Option<&'static str> {
    let trimmed = text.trim_matches(|c| matches!(c, ' ' | '\t' | '\n' | '\x0b' | '\x0c' | '\r'));
    if trimmed.len() != text.len() {
        return Some(BASE58_SPACES);
    }
    let data = bitcoin::base58::decode_check(text).ok()?;
    if data.len() != 78 {
        return None;
    }
    if data[4] == 0 && data[5..13].iter().any(|&byte| byte != 0) {
        Some(XKEY_MASTER_NONZERO)
    } else if private
        && [[0x04, 0x88, 0xad, 0xe4], [0x04, 0x35, 0x83, 0x94]]
            .contains(&[data[0], data[1], data[2], data[3]])
        && data[45] != 0
    {
        Some(XPRV_PAD_BYTE)
    } else {
        None
    }
}

pub fn decode_case(area: &mut Area, ctx: &Ctx, case: u64) {
    let mut rng = ctx.rng("bip32-decode", case);
    let text = text(&mut rng);
    let theirs_private = text.parse::<Xpriv>().ok();
    let theirs_public = text.parse::<Xpub>().ok();
    for (params, network) in CHAINS {
        let ours_private = decode_ext_key(&text, params);
        let ours_public = decode_ext_pub_key(&text, params);
        let theirs_private = theirs_private.filter(|key| key.network == network);
        let theirs_public = theirs_public.filter(|key| key.network == network);
        for (private, ours, theirs) in [
            (true, ours_private.is_some(), theirs_private.is_some()),
            (false, ours_public.is_some(), theirs_public.is_some()),
        ] {
            let what = if private {
                "private text is a key"
            } else {
                "public text is a key"
            };
            match known_of(&text, private) {
                Some(known) => {
                    // Core and ours refuse what rust-bitcoin reads, or read it where rust-bitcoin does not; where
                    // both refuse, something else is wrong with the key too.
                    area.skip(known);
                    if ours || theirs {
                        area.confirm(known, ours != theirs);
                    }
                }
                None => area.eq(what, ours, theirs),
            }
        }
        if let (Some(ours), Some(theirs)) = (&ours_private, theirs_private) {
            same(
                area,
                "private text again",
                encode_ext_key(ours, params).expose().as_bytes(),
                theirs.to_string().as_bytes(),
            );
        }
        if let (Some(ours), Some(theirs)) = (&ours_public, theirs_public) {
            same(
                area,
                "public text again",
                encode_ext_pub_key(ours, params)
                    .as_ref()
                    .map(|text| text.expose().as_bytes())
                    .unwrap_or_default(),
                theirs.to_string().as_bytes(),
            );
            same(
                area,
                "public key",
                ours.pub_key.as_bytes(),
                &theirs.public_key.serialize(),
            );
            same(
                area,
                "chain code",
                &ours.chain_code.0,
                theirs.chain_code.as_bytes(),
            );
        }
    }
}
