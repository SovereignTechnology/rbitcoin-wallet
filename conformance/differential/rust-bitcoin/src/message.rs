//! Signed messages (the hash, compact signatures and the key they recover) and the signatures under them: ECDSA ground
//! to a low R, ECDSA with a test case's entropy, lax DER verification, and BIP340 signatures with the taproot tweak.

use bitcoin::TapNodeHash;
use bitcoin::hashes::{Hash as _, sha256d};
use bitcoin::key::TapTweak as _;
use bitcoin::secp256k1::{Keypair, Message, PublicKey, SecretKey, ecdsa, schnorr};
use bitcoin::sign_message::{MessageSignature, signed_msg_hash};
use rbw_keys::signmessage::message_hash;
use rbw_keys::{PubKey, XOnlyPubKey};

use crate::draw::{Ctx, Rng};
use crate::known::{COMPACT_HEADER_LOW, MESSAGE_NON_UTF8};
use crate::report::{Area, h, oh};

/// A message: text of one or more bytes a character, or any bytes, sometimes of a length at a `CompactSize` boundary.
fn message(rng: &mut Rng) -> Vec<u8> {
    match rng.below(8) {
        0 => {
            let len = rng.length(100);
            rng.bytes(len)
        }
        1..=3 => {
            let len = rng.length(100);
            (0..len).map(|_| rng.range(0x20, 0x7e) as u8).collect()
        }
        4..=6 => {
            let len = rng.range(0, 60);
            let text: String = (0..len)
                .map(|_| {
                    let code = match rng.below(4) {
                        0 => rng.range(0, 0x7f),
                        1 => rng.range(0x80, 0x7ff),
                        2 => rng.range(0x800, 0xffff),
                        _ => rng.range(0x1_0000, 0x10_ffff),
                    };
                    char::from_u32(code as u32).unwrap_or('\u{fffd}')
                })
                .collect();
            text.into_bytes()
        }
        _ => vec![b'a'; rng.pick(&[252, 253, 254, 0xffff, 0x1_0000])],
    }
}

pub fn case(area: &mut Area, ctx: &Ctx, case: u64) {
    let mut rng = ctx.rng("message", case);
    let message = message(&mut rng);
    let hash = message_hash(&message);
    match std::str::from_utf8(&message) {
        Ok(text) => area.eq(
            "message hash",
            h(hash),
            h(signed_msg_hash(text).to_byte_array()),
        ),
        Err(_) => area.skip(MESSAGE_NON_UTF8),
    }

    let compressed = rng.chance(3, 4);
    let key = rng.key(compressed);
    let secret = SecretKey::from_slice(key.expose_secret()).expect("a key");
    let digest = Message::from_digest(hash);
    let theirs = MessageSignature::new(
        ctx.secp.sign_ecdsa_recoverable(&digest, &secret),
        compressed,
    )
    .serialize();
    area.eq(
        "compact signature",
        oh(key.sign_compact(&hash).ok()),
        Some(h(theirs)),
    );

    // The key of the signature, or of one changed.
    let mut signature = theirs;
    match rng.below(5) {
        0 => signature[0] = rng.u8(),
        1 => signature[0] = rng.range(27, 34) as u8,
        2 => {
            let at = rng.range(1, 64);
            signature[at] ^= 1 << rng.below(8);
        }
        3 => signature[1..33].copy_from_slice(&[0xff; 32]),
        _ => {}
    }
    let ours = PubKey::recover_compact(&hash, &signature).map(|key| key.as_bytes().to_vec());
    let theirs = MessageSignature::from_slice(&signature)
        .ok()
        .and_then(|signature| {
            signature
                .recover_pubkey(&ctx.secp, sha256d::Hash::from_byte_array(hash))
                .ok()
        })
        .map(|key| key.to_bytes());
    if signature[0] < 27 {
        area.skip(COMPACT_HEADER_LOW);
        if ours.is_some() {
            area.confirm(COMPACT_HEADER_LOW, theirs.is_none());
        }
        return;
    }
    area.eq("recovered key", oh(ours), oh(theirs));
}

/// The order of the group, for a signature with the other S.
const ORDER: [u8; 32] = [
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe,
    0xba, 0xae, 0xdc, 0xe6, 0xaf, 0x48, 0xa0, 0x3b, 0xbf, 0xd2, 0x5e, 0x8c, 0xd0, 0x36, 0x41, 0x41,
];

/// `ORDER - s`, big-endian.
fn negate(s: &[u8; 32]) -> [u8; 32] {
    let mut out = [0; 32];
    let mut borrow = 0i16;
    for i in (0..32).rev() {
        let mut digit = i16::from(ORDER[i]) - i16::from(s[i]) - borrow;
        borrow = i16::from(digit < 0);
        if digit < 0 {
            digit += 256;
        }
        out[i] = digit as u8;
    }
    out
}

/// A DER signature, or one changed in a way lax parsing may or may not take.
fn changed_der(rng: &mut Rng, compact: &[u8; 64]) -> Vec<u8> {
    let plain = ecdsa::Signature::from_compact(compact)
        .expect("a signature")
        .serialize_der()
        .to_vec();
    let mut der = plain.clone();
    match rng.below(10) {
        0 => {}
        1 => {
            // The same R with the other S, which is high.
            let mut other = *compact;
            let s: [u8; 32] = compact[32..].try_into().expect("32 bytes");
            other[32..].copy_from_slice(&negate(&s));
            der = ecdsa::Signature::from_compact(&other)
                .expect("a signature")
                .serialize_der()
                .to_vec();
        }
        2 => {
            let at = rng.below(der.len());
            der[at] ^= 1 << rng.below(8);
        }
        3 => {
            let keep = rng.below(der.len());
            der.truncate(keep);
        }
        4 => {
            let len = rng.range(1, 3);
            der.extend(rng.bytes(len));
        }
        5 => {
            // Zeros in front of R: lax parsing skips them.
            let zeros = rng.range(1, 3);
            der.splice(4..4, std::iter::repeat_n(0, zeros));
            der[3] = der[3].wrapping_add(zeros as u8);
            der[1] = der[1].wrapping_add(zeros as u8);
        }
        6 => {
            let at = rng.pick(&[1, 3]);
            der[at] = rng.u8();
        }
        7 => {
            // A length in long form.
            let len = der[1];
            der.splice(1..2, [0x81, len]);
        }
        8 => der[0] = rng.pick(&[0x31, 0x00, 0x30]),
        _ => {
            let len = rng.range(0, 80);
            der = rng.bytes(len);
        }
    }
    der
}

pub fn signing_case(area: &mut Area, ctx: &Ctx, case: u64) {
    let mut rng = ctx.rng("signing", case);
    let compressed = rng.chance(3, 4);
    let key = rng.key(compressed);
    let secret = SecretKey::from_slice(key.expose_secret()).expect("a key");
    let hash = rng.array::<32>();
    let digest = Message::from_digest(hash);

    let theirs = ctx.secp.sign_ecdsa_low_r(&digest, &secret);
    area.eq(
        "ECDSA signature, low R",
        oh(key.sign(&hash).ok()),
        Some(h(theirs.serialize_der())),
    );
    let test_case = rng.range(1, 1000) as u32;
    let mut entropy = [0; 32];
    entropy[..4].copy_from_slice(&test_case.to_le_bytes());
    area.eq(
        "ECDSA signature with a test case",
        oh(key.sign_with(&hash, false, test_case).ok()),
        Some(h(ctx
            .secp
            .sign_ecdsa_with_noncedata(&digest, &secret, &entropy)
            .serialize_der())),
    );

    let pub_key = key.pub_key();
    let point = PublicKey::from_slice(pub_key.as_bytes()).expect("a key");
    let der = changed_der(&mut rng, &theirs.serialize_compact());
    let ours = pub_key.verify(&hash, &der);
    let theirs = ecdsa::Signature::from_der_lax(&der).is_ok_and(|mut signature| {
        signature.normalize_s();
        ctx.secp.verify_ecdsa(&digest, &signature, &point).is_ok()
    });
    area.check(ours == theirs, || {
        format!(
            "ECDSA verification of {:?}: ours {ours}, rust-bitcoin {theirs}",
            h(&der)
        )
    });

    // BIP340, with no tweak, the tweak of no tree, and the tweak of a tree's root.
    let aux = rng.array::<32>();
    let root = match rng.below(3) {
        0 => None,
        1 => Some([0; 32]),
        _ => Some(rng.array()),
    };
    let pair = Keypair::from_secret_key(&ctx.secp, &secret);
    let pair = match root {
        None => pair,
        Some(root) => pair
            .tap_tweak(
                &ctx.secp,
                (root != [0; 32]).then(|| TapNodeHash::from_byte_array(root)),
            )
            .to_keypair(),
    };
    let theirs = ctx
        .secp
        .sign_schnorr_with_aux_rand(&digest, &pair, &aux)
        .serialize();
    area.eq(
        "BIP340 signature",
        oh(key.sign_schnorr(&hash, root.as_ref(), &aux).ok()),
        Some(h(theirs)),
    );

    let (x_only, _) = pair.x_only_public_key();
    let mut signature = theirs;
    if rng.chance(1, 2) {
        let at = rng.below(64);
        signature[at] ^= 1 << rng.below(8);
    }
    let ours = XOnlyPubKey(x_only.serialize()).verify_schnorr(&hash, &signature);
    let theirs = schnorr::Signature::from_slice(&signature).is_ok_and(|signature| {
        ctx.secp
            .verify_schnorr(&signature, &digest, &x_only)
            .is_ok()
    });
    area.eq("BIP340 verification", ours, theirs);
}
