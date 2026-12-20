//! AES-256 in CBC mode: a port of Core's `src/crypto/aes.cpp` and of the bit-sliced `ctaes` below it.
//!
//! No table is looked up by a secret byte and nothing branches on one, as far as the compiler leaves it so. Only the key
//! size of a wallet is here.

use zeroize::{Zeroize, Zeroizing};

/// `AES_BLOCKSIZE` (`core:src/crypto/aes.h:15`).
pub(crate) const BLOCK_SIZE: usize = 16;
/// `AES256_KEYSIZE` (`core:src/crypto/aes.h:16`).
pub(crate) const KEY_SIZE: usize = 32;

const ROUNDS: usize = 14;
const KEY_WORDS: usize = KEY_SIZE / 4;
const SCHEDULE_WORDS: usize = 4 * (ROUNDS + 1);

/// `AES_state` (`core:src/crypto/ctaes/ctaes.h:13-15`): slice `i` has bit `i` of the 16 bytes. Byte `row`, `column` is at bit
/// `row * 4 + column`.
type Slices = [u16; 8];

/// The bits of column 0.
const COLUMN: u16 = 0x1111;

/// `LoadByte` (`core:src/crypto/ctaes/ctaes.c:25-31`).
fn load_byte(slices: &mut Slices, byte: u8, position: u32) {
    for (bit, slice) in slices.iter_mut().enumerate() {
        *slice |= u16::from((byte >> bit) & 1) << position;
    }
}

/// `LoadBytes` (`core:src/crypto/ctaes/ctaes.c:34-42`): the bytes go down the columns.
fn load_bytes(block: &[u8; BLOCK_SIZE]) -> Zeroizing<Slices> {
    let mut slices = Zeroizing::new([0; 8]);
    for (column, bytes) in (0..4).zip(block.as_chunks::<4>().0) {
        for (row, &byte) in (0..4).zip(bytes) {
            load_byte(&mut slices, byte, row * 4 + column);
        }
    }
    slices
}

/// `SaveBytes` (`core:src/crypto/ctaes/ctaes.c:45-58`).
fn save_bytes(slices: &Slices, block: &mut [u8; BLOCK_SIZE]) {
    for (column, bytes) in (0..4_u32).zip(block.as_chunks_mut::<4>().0) {
        for (row, byte) in (0..4_u32).zip(bytes) {
            *byte = 0;
            for (bit, slice) in slices.iter().enumerate() {
                if let Ok(value) = u8::try_from((slice >> (row * 4 + column)) & 1) {
                    *byte |= value << bit;
                }
            }
        }
    }
}

/// `SubBytes` (`core:src/crypto/ctaes/ctaes.c:64-256`): the gates of Boyar and Peralta, "A depth-16 circuit for the AES S-box".
fn sub_bytes(slices: &mut Slices, inverse: bool) {
    let [u7, u6, u5, u4, u3, u2, u1, u0] = *slices;
    let t1;
    let t2;
    let t3;
    let t4;
    let t6;
    let t8;
    let t9;
    let t10;
    let t13;
    let t14;
    let t15;
    let t16;
    let t17;
    let t19;
    let t20;
    let t22;
    let t23;
    let t24;
    let t25;
    let t26;
    let t27;
    let d;
    if inverse {
        // Undo linear postprocessing.
        t23 = u0 ^ u3;
        t22 = !(u1 ^ u3);
        t2 = !(u0 ^ u1);
        t1 = u3 ^ u4;
        t24 = !(u4 ^ u7);
        let r5 = u6 ^ u7;
        t8 = !(u1 ^ t23);
        t19 = t22 ^ r5;
        t9 = !(u7 ^ t1);
        t10 = t2 ^ t24;
        t13 = t2 ^ r5;
        t3 = t1 ^ r5;
        t25 = !(u2 ^ t1);
        let r13 = u1 ^ u6;
        t17 = !(u2 ^ t19);
        t20 = t24 ^ r13;
        t4 = u4 ^ t8;
        let r17 = !(u2 ^ u5);
        let r18 = !(u5 ^ u6);
        let r19 = !(u2 ^ u4);
        d = u0 ^ r17;
        t6 = t22 ^ r17;
        t16 = r13 ^ r19;
        t27 = t1 ^ r18;
        t15 = t10 ^ t27;
        t14 = t10 ^ r18;
        t26 = t3 ^ t16;
    } else {
        // Linear preprocessing.
        t1 = u0 ^ u3;
        t2 = u0 ^ u5;
        t3 = u0 ^ u6;
        t4 = u3 ^ u5;
        let t5 = u4 ^ u6;
        t6 = t1 ^ t5;
        let t7 = u1 ^ u2;
        t8 = u7 ^ t6;
        t9 = u7 ^ t7;
        t10 = t6 ^ t7;
        let t11 = u1 ^ u5;
        let t12 = u2 ^ u5;
        t13 = t3 ^ t4;
        t14 = t6 ^ t11;
        t15 = t5 ^ t11;
        t16 = t5 ^ t12;
        t17 = t9 ^ t16;
        let t18 = u3 ^ u7;
        t19 = t7 ^ t18;
        t20 = t1 ^ t19;
        let t21 = u6 ^ u7;
        t22 = t7 ^ t21;
        t23 = t2 ^ t22;
        t24 = t2 ^ t10;
        t25 = t20 ^ t17;
        t26 = t3 ^ t16;
        t27 = t1 ^ t12;
        d = u7;
    }

    // Non-linear transformation (shared between the forward and backward case).
    let m1 = t13 & t6;
    let m6 = t3 & t16;
    let m11 = t1 & t15;
    let m13 = (t4 & t27) ^ m11;
    let m15 = (t2 & t10) ^ m11;
    let m20 = t14 ^ m1 ^ (t23 & t8) ^ m13;
    let m21 = (t19 & d) ^ m1 ^ t24 ^ m15;
    let m22 = t26 ^ m6 ^ (t22 & t9) ^ m13;
    let m23 = (t20 & t17) ^ m6 ^ m15 ^ t25;
    let m25 = m22 & m20;
    let m37 = m21 ^ ((m20 ^ m21) & (m23 ^ m25));
    let m38 = m20 ^ m25 ^ (m21 | (m20 & m23));
    let m39 = m23 ^ ((m22 ^ m23) & (m21 ^ m25));
    let m40 = m22 ^ m25 ^ (m23 | (m21 & m22));
    let m41 = m38 ^ m40;
    let m42 = m37 ^ m39;
    let m43 = m37 ^ m38;
    let m44 = m39 ^ m40;
    let m45 = m42 ^ m41;
    let m46 = m44 & t6;
    let m47 = m40 & t8;
    let m48 = m39 & d;
    let m49 = m43 & t16;
    let m50 = m38 & t9;
    let m51 = m37 & t17;
    let m52 = m42 & t15;
    let m53 = m45 & t27;
    let m54 = m41 & t10;
    let m55 = m44 & t13;
    let m56 = m40 & t23;
    let m57 = m39 & t19;
    let m58 = m43 & t3;
    let m59 = m38 & t22;
    let m60 = m37 & t20;
    let m61 = m42 & t1;
    let m62 = m45 & t4;
    let m63 = m41 & t2;

    *slices = if inverse {
        // Undo linear preprocessing.
        let p0 = m52 ^ m61;
        let p1 = m58 ^ m59;
        let p2 = m54 ^ m62;
        let p3 = m47 ^ m50;
        let p4 = m48 ^ m56;
        let p5 = m46 ^ m51;
        let p6 = m49 ^ m60;
        let p7 = p0 ^ p1;
        let p8 = m50 ^ m53;
        let p9 = m55 ^ m63;
        let p10 = m57 ^ p4;
        let p11 = p0 ^ p3;
        let p12 = m46 ^ m48;
        let p13 = m49 ^ m51;
        let p14 = m49 ^ m62;
        let p15 = m54 ^ m59;
        let p16 = m57 ^ m61;
        let p17 = m58 ^ p2;
        let p18 = m63 ^ p5;
        let p19 = p2 ^ p3;
        let p20 = p4 ^ p6;
        let p22 = p2 ^ p7;
        let p23 = p7 ^ p8;
        let p24 = p5 ^ p7;
        let p25 = p6 ^ p10;
        let p26 = p9 ^ p11;
        let p27 = p10 ^ p18;
        let p28 = p11 ^ p25;
        let p29 = p15 ^ p20;
        [
            p9 ^ p16,
            p14 ^ p23,
            p19 ^ p24,
            p23 ^ p27,
            p12 ^ p22,
            p17 ^ p28,
            p26 ^ p29,
            p13 ^ p22,
        ]
    } else {
        // Linear postprocessing.
        let l0 = m61 ^ m62;
        let l1 = m50 ^ m56;
        let l2 = m46 ^ m48;
        let l3 = m47 ^ m55;
        let l4 = m54 ^ m58;
        let l5 = m49 ^ m61;
        let l6 = m62 ^ l5;
        let l7 = m46 ^ l3;
        let l8 = m51 ^ m59;
        let l9 = m52 ^ m53;
        let l10 = m53 ^ l4;
        let l11 = m60 ^ l2;
        let l12 = m48 ^ m51;
        let l13 = m50 ^ l0;
        let l14 = m52 ^ m61;
        let l15 = m55 ^ l1;
        let l16 = m56 ^ l0;
        let l17 = m57 ^ l1;
        let l18 = m58 ^ l8;
        let l19 = m63 ^ l4;
        let l20 = l0 ^ l1;
        let l21 = l1 ^ l7;
        let l22 = l3 ^ l12;
        let l23 = l18 ^ l2;
        let l24 = l15 ^ l9;
        let l25 = l6 ^ l10;
        let l26 = l7 ^ l9;
        let l27 = l8 ^ l10;
        let l28 = l11 ^ l14;
        let l29 = l11 ^ l17;
        [
            !(l6 ^ l23),
            !(l13 ^ l27),
            l25 ^ l29,
            l20 ^ l22,
            l6 ^ l21,
            !(l19 ^ l28),
            !(l16 ^ l26),
            l6 ^ l24,
        ]
    };
}

/// `ShiftRows` (`core:src/crypto/ctaes/ctaes.c:263-273`).
fn shift_rows(slices: &mut Slices) {
    for slice in slices {
        let v = *slice;
        *slice = (v & 0x000f)
            | ((v & 0x0010) << 3)
            | ((v & 0x00e0) >> 1)
            | ((v & 0x0300) << 2)
            | ((v & 0x0c00) >> 2)
            | ((v & 0x7000) << 1)
            | ((v & 0x8000) >> 3);
    }
}

/// `InvShiftRows` (`core:src/crypto/ctaes/ctaes.c:275-285`).
fn inv_shift_rows(slices: &mut Slices) {
    for slice in slices {
        let v = *slice;
        *slice = (v & 0x000f)
            | ((v & 0x0070) << 1)
            | ((v & 0x0080) >> 3)
            | ((v & 0x0300) << 2)
            | ((v & 0x0c00) >> 2)
            | ((v & 0x1000) << 3)
            | ((v & 0xe000) >> 1);
    }
}

/// `MixColumns` (`core:src/crypto/ctaes/ctaes.c:289-352`). Core's comments say why this is the multiplication.
fn mix_columns(slices: &mut Slices, inverse: bool) {
    let a = slices.map(|s| s ^ s.rotate_right(4));
    let [a0, a1, a2, a3, a4, a5, a6, a7] = a;
    let mut b = [0; 8];
    for ((b, a), s) in b.iter_mut().zip(a).zip(*slices) {
        *b = a.rotate_right(4) ^ s.rotate_right(12);
    }
    let [b0, b1, b2, b3, b4, b5, b6, b7] = b;
    *slices = [
        a7 ^ b0,
        a7 ^ a0 ^ b1,
        a1 ^ b2,
        a7 ^ a2 ^ b3,
        a7 ^ a3 ^ b4,
        a4 ^ b5,
        a5 ^ b6,
        a6 ^ b7,
    ];
    if inverse {
        let [t0, t1, t2, t3, t4, t5, t6, t7] = slices.map(|s| s ^ s.rotate_right(8));
        let more = [t6, t6 ^ t7, t0 ^ t7, t1 ^ t6, t2 ^ t6 ^ t7, t3 ^ t7, t4, t5];
        add_round_key(slices, &more);
    }
}

/// `AddRoundKey` (`core:src/crypto/ctaes/ctaes.c:354-359`).
fn add_round_key(slices: &mut Slices, round: &Slices) {
    for (slice, key) in slices.iter_mut().zip(round) {
        *slice ^= key;
    }
}

/// `MultX` (`core:src/crypto/ctaes/ctaes.c:386-396`).
fn mult_x(slices: &mut Slices) {
    let [s0, s1, s2, s3, s4, s5, s6, top] = *slices;
    *slices = [top, s0 ^ top, s1, s2 ^ top, s3 ^ top, s4, s5, s6];
}

/// `AES256_ctx`: the key schedule, wiped when it is dropped.
struct Aes256 {
    rounds: Box<[Slices; ROUNDS + 1]>,
}

impl Drop for Aes256 {
    fn drop(&mut self) {
        for round in self.rounds.iter_mut() {
            round.zeroize();
        }
    }
}

impl Aes256 {
    /// `AES_setup` (`core:src/crypto/ctaes/ctaes.c:407-447`). Core keeps the words of the schedule in the rounds they belong to;
    /// here each one is in column 0 of its own slices first.
    fn new(key: &[u8; KEY_SIZE]) -> Self {
        let mut words: Zeroizing<Vec<Slices>> = Zeroizing::new(Vec::with_capacity(SCHEDULE_WORDS));
        let mut column: Zeroizing<Slices> = Zeroizing::new([0; 8]);
        for bytes in key.as_chunks::<4>().0 {
            *column = [0; 8];
            for (row, &byte) in (0..4).zip(bytes) {
                load_byte(&mut column, byte, row * 4);
            }
            words.push(*column);
        }
        let mut rcon: Slices = [1, 0, 0, 0, 0, 0, 0, 0];
        for index in KEY_WORDS..SCHEDULE_WORDS {
            match index % KEY_WORDS {
                0 => {
                    sub_bytes(&mut column, false);
                    for (slice, constant) in column.iter_mut().zip(rcon) {
                        *slice = slice.rotate_right(4) ^ constant;
                    }
                    mult_x(&mut rcon);
                }
                4 => sub_bytes(&mut column, false),
                _ => {}
            }
            if let Some(earlier) = words.get(index - KEY_WORDS) {
                for (slice, word) in column.iter_mut().zip(earlier) {
                    *slice = (*slice ^ word) & COLUMN;
                }
            }
            words.push(*column);
        }
        let mut own = Self {
            rounds: Box::new([[0; 8]; ROUNDS + 1]),
        };
        for (round, words) in own.rounds.iter_mut().zip(words.as_chunks::<4>().0) {
            for (column, word) in (0..4).zip(words) {
                for (slice, bits) in round.iter_mut().zip(word) {
                    *slice |= bits << column;
                }
            }
        }
        own
    }

    /// `AES_encrypt` (`core:src/crypto/ctaes/ctaes.c:449-468`), of a block in place.
    fn encrypt(&self, block: &mut [u8; BLOCK_SIZE]) {
        let [first, middle @ .., last] = &*self.rounds;
        let mut state = load_bytes(block);
        add_round_key(&mut state, first);
        for round in middle {
            sub_bytes(&mut state, false);
            shift_rows(&mut state);
            mix_columns(&mut state, false);
            add_round_key(&mut state, round);
        }
        sub_bytes(&mut state, false);
        shift_rows(&mut state);
        add_round_key(&mut state, last);
        save_bytes(&state, block);
    }

    /// `AES_decrypt` (`core:src/crypto/ctaes/ctaes.c:470-495`), of a block in place.
    fn decrypt(&self, block: &mut [u8; BLOCK_SIZE]) {
        let [first, middle @ .., last] = &*self.rounds;
        let mut state = load_bytes(block);
        add_round_key(&mut state, last);
        for round in middle.iter().rev() {
            inv_shift_rows(&mut state);
            sub_bytes(&mut state, true);
            add_round_key(&mut state, round);
            mix_columns(&mut state, true);
        }
        inv_shift_rows(&mut state);
        sub_bytes(&mut state, true);
        add_round_key(&mut state, first);
        save_bytes(&state, block);
    }
}

fn xor(block: &mut [u8; BLOCK_SIZE], other: &[u8]) {
    for (byte, other) in block.iter_mut().zip(other) {
        *byte ^= other;
    }
}

/// `CBCEncrypt` (`core:src/crypto/aes.cpp:47-81`). Empty, where Core answers 0, for no data, and without padding for data that
/// is not whole blocks.
pub(crate) fn cbc_encrypt(
    key: &[u8; KEY_SIZE],
    iv: &[u8; BLOCK_SIZE],
    data: &[u8],
    pad: bool,
) -> Vec<u8> {
    let (blocks, rest) = data.as_chunks::<BLOCK_SIZE>();
    if data.is_empty() || (!pad && !rest.is_empty()) {
        return Vec::new();
    }
    let cipher = Aes256::new(key);
    let mut out = Vec::with_capacity(data.len().saturating_add(BLOCK_SIZE));
    let mut mixed = Zeroizing::new(*iv);
    for block in blocks {
        xor(&mut mixed, block);
        cipher.encrypt(&mut mixed);
        out.extend_from_slice(&*mixed);
    }
    if pad {
        // "Pad each byte with the value of the remaining space. If there is none, pad by a full block."
        let (text, padding) = mixed.split_at_mut(rest.len());
        for (byte, other) in text.iter_mut().zip(rest) {
            *byte ^= other;
        }
        let size = u8::try_from(padding.len()).unwrap_or_default();
        for byte in padding {
            *byte ^= size;
        }
        cipher.encrypt(&mut mixed);
        out.extend_from_slice(&*mixed);
    }
    out
}

/// `CBCDecrypt` (`core:src/crypto/aes.cpp:83-122`). Empty, where Core answers 0, for no data, for data that is not whole blocks,
/// for wrong padding and for nothing but padding.
pub(crate) fn cbc_decrypt(
    key: &[u8; KEY_SIZE],
    iv: &[u8; BLOCK_SIZE],
    data: &[u8],
    pad: bool,
) -> Zeroizing<Vec<u8>> {
    let mut out = Zeroizing::new(Vec::with_capacity(data.len()));
    let (blocks, rest) = data.as_chunks::<BLOCK_SIZE>();
    if !rest.is_empty() {
        return out;
    }
    let cipher = Aes256::new(key);
    let mut previous = iv;
    let mut block = Zeroizing::new([0; BLOCK_SIZE]);
    for encrypted in blocks {
        block.copy_from_slice(encrypted);
        cipher.decrypt(&mut block);
        xor(&mut block, previous);
        out.extend_from_slice(&*block);
        previous = encrypted;
    }
    if pad {
        // The last block is in `block`. No branch before the answer, as in Core.
        let [.., last] = *block;
        let mut fail = (last == 0) | (usize::from(last) > BLOCK_SIZE);
        let size = usize::from(last) * usize::from(!fail);
        for (distance, &byte) in block.iter().rev().enumerate() {
            fail |= (distance < size) & (byte != last);
        }
        let size = out.len().saturating_sub(size) * usize::from(!fail);
        // `truncate` leaves the bytes in the buffer, which is wiped with all it can hold.
        out.truncate(size);
    }
    out
}

#[cfg(test)]
mod tests {
    use rbw_coreutil::{hex_str, try_parse_hex};

    use super::*;

    fn bytes<const N: usize>(hex: &str) -> [u8; N] {
        try_parse_hex(hex)
            .expect("hex")
            .try_into()
            .expect("the length")
    }

    /// `TestAES256` (`core:src/test/crypto_tests.cpp:79-96`).
    fn block(key: &str, text: &str, cipher: &str) {
        let aes = Aes256::new(&bytes(key));
        let mut block: [u8; 16] = bytes(text);
        aes.encrypt(&mut block);
        assert_eq!(hex_str(&block), cipher);
        aes.decrypt(&mut block);
        assert_eq!(hex_str(&block), text);
    }

    /// `TestAES256CBC` (`core:src/test/crypto_tests.cpp:98-137`).
    fn cbc(key: &str, iv: &str, pad: bool, text: &str, cipher: &str) {
        let (key, iv) = (bytes(key), bytes(iv));
        let text = try_parse_hex(text).expect("hex");
        assert_eq!(hex_str(&cbc_encrypt(&key, &iv, &text, pad)), cipher);
        let decrypted = cbc_decrypt(&key, &iv, &try_parse_hex(cipher).expect("hex"), pad);
        assert_eq!(*decrypted, text);
        for start in 0..text.len() {
            let part = text.get(start..).expect("a part");
            let encrypted = cbc_encrypt(&key, &iv, part, pad);
            if !encrypted.is_empty() {
                assert_eq!(*cbc_decrypt(&key, &iv, &encrypted, pad), part);
            }
        }
    }

    /// `aes_testvectors` (`core:src/test/crypto_tests.cpp:591-600`), the 256-bit ones.
    #[test]
    fn aes_testvectors() {
        block(
            "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
            "00112233445566778899aabbccddeeff",
            "8ea2b7ca516745bfeafc49904b496089",
        );
        for (text, cipher) in [
            (
                "6bc1bee22e409f96e93d7e117393172a",
                "f3eed1bdb5d2a03c064b5a7e3db181f8",
            ),
            (
                "ae2d8a571e03ac9c9eb76fac45af8e51",
                "591ccb10d410ed26dc5ba74a31362870",
            ),
            (
                "30c81c46a35ce411e5fbc1191a0a52ef",
                "b6ed21b99ca6f4f9f153e7b1beafed1d",
            ),
            (
                "f69f2445df4f9b17ad2b417be66c3710",
                "23304b7a39f9f3ff067d8d8f9e24ecc7",
            ),
        ] {
            block(
                "603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4",
                text,
                cipher,
            );
        }
    }

    /// `aes_cbc_testvectors` (`core:src/test/crypto_tests.cpp:602-630`): iv, text, cipher, the cipher of the padding.
    #[test]
    fn aes_cbc_testvectors() {
        let key = "603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4"; // gitleaks:allow (Core AES-CBC test vector key)
        for (iv, text, cipher, padding) in [
            (
                "000102030405060708090A0B0C0D0E0F",
                "6bc1bee22e409f96e93d7e117393172a",
                "f58c4c04d6e5f1ba779eabfb5f7bfbd6",
                "485a5c81519cf378fa36d42b8547edc0",
            ),
            (
                "F58C4C04D6E5F1BA779EABFB5F7BFBD6",
                "ae2d8a571e03ac9c9eb76fac45af8e51",
                "9cfc4e967edb808d679f777bc6702c7d",
                "3a3aa5e0213db1a9901f9036cf5102d2",
            ),
            (
                "9CFC4E967EDB808D679F777BC6702C7D",
                "30c81c46a35ce411e5fbc1191a0a52ef",
                "39f23369a9d9bacfa530e26304231461",
                "2f8da707643c90a6f732b3de1d3f5cee",
            ),
            (
                "39F23369A9D9BACFA530E26304231461",
                "f69f2445df4f9b17ad2b417be66c3710",
                "b2eb05e2c39be9fcda6c19078c6a9d1b",
                "3f461796d6b0d6b2e0c2a72b4d80e644",
            ),
        ] {
            cbc(key, iv, false, text, cipher);
            cbc(key, iv, true, text, &format!("{cipher}{padding}"));
        }
    }

    #[test]
    fn sizes_and_padding() {
        let (key, iv) = ([7; 32], [9; 16]);
        assert!(cbc_encrypt(&key, &iv, b"", true).is_empty());
        assert!(cbc_encrypt(&key, &iv, b"fifteen bytes..", false).is_empty());
        assert!(cbc_decrypt(&key, &iv, b"", true).is_empty());
        assert!(cbc_decrypt(&key, &iv, b"fifteen bytes..", true).is_empty());
        // Every last block as a padding: only the sixteen right ones are accepted, and of them the one that leaves nothing
        // is an empty answer.
        for size in 0..=255_u8 {
            let mut last = [size; 16];
            let encrypted = cbc_encrypt(&key, &iv, &last, false);
            let decrypted = cbc_decrypt(&key, &iv, &encrypted, true);
            let want = if (1..=16).contains(&size) {
                16 - usize::from(size)
            } else {
                0
            };
            assert_eq!(decrypted.len(), want, "{size}");
            // One byte of the padding altered.
            if (2..=16).contains(&size) {
                let altered = 16 - usize::from(size);
                if let Some(byte) = last.get_mut(altered) {
                    *byte ^= 1;
                }
                let encrypted = cbc_encrypt(&key, &iv, &last, false);
                assert!(
                    cbc_decrypt(&key, &iv, &encrypted, true).is_empty(),
                    "{size}"
                );
            }
        }
    }
}
