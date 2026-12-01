//! The ChaCha20 key stream: `ChaCha20` (`core:src/crypto/chacha20.h`, `core:src/crypto/chacha20.cpp`).
//!
//! It is here because Core's random numbers are its bytes, and only for that. It encrypts nothing, is not written for
//! speed or against side channels, and its state is not erased.

use std::fmt;

/// The bytes of a key: `KEYLEN` (`core:src/crypto/chacha20.h:30`).
pub const KEY_LENGTH: usize = 32;

/// The bytes of a block: `BLOCKLEN` (`core:src/crypto/chacha20.h:33`).
pub const BLOCK_LENGTH: usize = 64;

/// The four words every block starts from (`core:src/crypto/chacha20.cpp:84-87`).
const CONSTANTS: [u32; 4] = [0x6170_7865, 0x3320_646e, 0x7962_2d32, 0x6b20_6574];

/// A key stream (`core:src/crypto/chacha20.h:75-116`).
pub struct ChaCha20 {
    /// Eight words of key, the block counter, three words of nonce.
    input: [u32; 12],
    /// The last block that was made for a piece shorter than a block.
    buffer: [u8; BLOCK_LENGTH],
    /// How many bytes at the end of `buffer` are not used yet.
    left: usize,
}

impl ChaCha20 {
    /// The stream of a key, with nonce 0, from block 0 (`SetKey`, `core:src/crypto/chacha20.cpp:24-39`).
    pub fn new(key: &[u8; KEY_LENGTH]) -> Self {
        let mut input = [0; 12];
        for (word, bytes) in input.iter_mut().zip(key.as_chunks().0) {
            *word = u32::from_le_bytes(*bytes);
        }
        Self {
            input,
            buffer: [0; BLOCK_LENGTH],
            left: 0,
        }
    }

    /// For the tests: `Seek` (`core:src/crypto/chacha20.cpp:51-57`): goes to a block under a nonce, which is its first four bytes as a
    /// number and the other eight as one.
    #[cfg(test)]
    fn seek(&mut self, nonce: (u32, u64), block_counter: u32) {
        let [a, b, c, d, e, f, g, h] = nonce.1.to_le_bytes();
        self.input[8] = block_counter;
        self.input[9] = nonce.0;
        self.input[10] = u32::from_le_bytes([a, b, c, d]);
        self.input[11] = u32::from_le_bytes([e, f, g, h]);
        self.left = 0;
    }

    /// `Keystream` (`core:src/crypto/chacha20.cpp:281-300`): the next bytes of the stream.
    pub fn keystream(&mut self, out: &mut [u8]) {
        for byte in out {
            if self.left == 0 {
                self.buffer = self.next_block();
                self.left = BLOCK_LENGTH;
            }
            *byte = self.buffer[BLOCK_LENGTH - self.left];
            self.left -= 1;
        }
    }

    /// One block, and the step to the next (`core:src/crypto/chacha20.cpp:59-158`). After the last value of the block
    /// counter the first word of the nonce goes up, as if the counter had 64 bits.
    fn next_block(&mut self) -> [u8; BLOCK_LENGTH] {
        let mut start = [0; 16];
        start[..4].copy_from_slice(&CONSTANTS);
        start[4..].copy_from_slice(&self.input);
        let mut x = start;
        for _ in 0..10 {
            quarter_round(&mut x, 0, 4, 8, 12);
            quarter_round(&mut x, 1, 5, 9, 13);
            quarter_round(&mut x, 2, 6, 10, 14);
            quarter_round(&mut x, 3, 7, 11, 15);
            quarter_round(&mut x, 0, 5, 10, 15);
            quarter_round(&mut x, 1, 6, 11, 12);
            quarter_round(&mut x, 2, 7, 8, 13);
            quarter_round(&mut x, 3, 4, 9, 14);
        }
        self.input[8] = self.input[8].wrapping_add(1);
        if self.input[8] == 0 {
            self.input[9] = self.input[9].wrapping_add(1);
        }
        let mut block = [0; BLOCK_LENGTH];
        for (bytes, (word, first)) in block
            .as_chunks_mut()
            .0
            .iter_mut()
            .zip(x.into_iter().zip(start))
        {
            *bytes = word.wrapping_add(first).to_le_bytes();
        }
        block
    }
}

impl fmt::Debug for ChaCha20 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ChaCha20(<redacted>)")
    }
}

/// `QUARTERROUND` (`core:src/crypto/chacha20.cpp:16-20`).
fn quarter_round(x: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    x[a] = x[a].wrapping_add(x[b]);
    x[d] = (x[d] ^ x[a]).rotate_left(16);
    x[c] = x[c].wrapping_add(x[d]);
    x[b] = (x[b] ^ x[c]).rotate_left(12);
    x[a] = x[a].wrapping_add(x[b]);
    x[d] = (x[d] ^ x[a]).rotate_left(8);
    x[c] = x[c].wrapping_add(x[d]);
    x[b] = (x[b] ^ x[c]).rotate_left(7);
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use rbw_coreutil::try_parse_hex;

    use super::*;

    /// A message or nothing, the key, the nonce, the block, and the encrypted message or the key stream.
    type Case = (&'static str, &'static str, (u32, u64), u32, &'static str);

    /// The calls of `chacha20_testvector` (`core:src/test/crypto_tests.cpp:633-818`), made from its text by a script.
    /// Most are of RFC 8439.
    const CASES: &[Case] = &[
        (
            "",
            "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
            (0x9000000, 0x4a000000),
            0x1,
            "10f1e7e4d13b5915500fdd1fa32071c4c7d1f4c733c068030422aa9ac3d46c4ed2826446079faa0914c2d705\
             d98b02a2b5129cd1de164eb9cbd083e8a2503c4e",
        ),
        (
            "4c616469657320616e642047656e746c656d656e206f662074686520636c617373206f66202739393a204966\
             204920636f756c64206f6666657220796f75206f6e6c79206f6e652074697020666f72207468652066757475\
             72652c2073756e73637265656e20776f756c642062652069742e",
            "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
            (0x0, 0x4a000000),
            0x1,
            "6e2e359a2568f98041ba0728dd0d6981e97e7aec1d4360c20a27afccfd9fae0bf91b65c5524733ab8f593dab\
             cd62b3571639d624e65152ab8f530c359f0861d807ca0dbf500d6a6156a38e088a22b65e52bc514d16ccf806\
             818ce91ab77937365af90bbf74a35be6b40b8eedf2785e42874d",
        ),
        (
            "",
            "0000000000000000000000000000000000000000000000000000000000000000",
            (0x0, 0x0),
            0x0,
            "76b8e0ada0f13d90405d6ae55386bd28bdd219b8a08ded1aa836efcc8b770dc7da41597c5157488d7724e03f\
             b8d84a376a43b8f41518a11cc387b669b2ee6586",
        ),
        (
            "",
            "0000000000000000000000000000000000000000000000000000000000000000",
            (0x0, 0x0),
            0x1,
            "9f07e7be5551387a98ba977c732d080dcb0f29a048e3656912c6533e32ee7aed29b721769ce64e43d57133b0\
             74d839d531ed1f28510afb45ace10a1f4b794d6f",
        ),
        (
            "",
            "0000000000000000000000000000000000000000000000000000000000000001",
            (0x0, 0x0),
            0x1,
            "3aeb5224ecf849929b9d828db1ced4dd832025e8018b8160b82284f3c949aa5a8eca00bbb4a73bdad192b5c4\
             2f73f2fd4e273644c8b36125a64addeb006c13a0",
        ),
        (
            "",
            "00ff000000000000000000000000000000000000000000000000000000000000",
            (0x0, 0x0),
            0x2,
            "72d54dfbf12ec44b362692df94137f328fea8da73990265ec1bbbea1ae9af0ca13b25aa26cb4a648cb9b9d1b\
             e65b2c0924a66c54d545ec1b7374f4872e99f096",
        ),
        (
            "",
            "0000000000000000000000000000000000000000000000000000000000000000",
            (0x0, 0x200000000000000),
            0x0,
            "c2c64d378cd536374ae204b9ef933fcd1a8b2288b3dfa49672ab765b54ee27c78a970e0e955c14f3a88e741b\
             97c286f75f8fc299e8148362fa198a39531bed6d",
        ),
        (
            "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000\
             0000000000000000000000000000000000000000",
            "0000000000000000000000000000000000000000000000000000000000000000",
            (0x0, 0x0),
            0x0,
            "76b8e0ada0f13d90405d6ae55386bd28bdd219b8a08ded1aa836efcc8b770dc7da41597c5157488d7724e03f\
             b8d84a376a43b8f41518a11cc387b669b2ee6586",
        ),
        (
            "416e79207375626d697373696f6e20746f20746865204945544620696e74656e646564206279207468652043\
             6f6e7472696275746f7220666f72207075626c69636174696f6e20617320616c6c206f722070617274206f66\
             20616e204945544620496e7465726e65742d4472616674206f722052464320616e6420616e79207374617465\
             6d656e74206d6164652077697468696e2074686520636f6e74657874206f6620616e20494554462061637469\
             7669747920697320636f6e7369646572656420616e20224945544620436f6e747269627574696f6e222e2053\
             7563682073746174656d656e747320696e636c756465206f72616c2073746174656d656e747320696e204945\
             54462073657373696f6e732c2061732077656c6c206173207772697474656e20616e6420656c656374726f6e\
             696320636f6d6d756e69636174696f6e73206d61646520617420616e792074696d65206f7220706c6163652c\
             207768696368206172652061646472657373656420746f",
            "0000000000000000000000000000000000000000000000000000000000000001",
            (0x0, 0x200000000000000),
            0x1,
            "a3fbf07df3fa2fde4f376ca23e82737041605d9f4f4f57bd8cff2c1d4b7955ec2a97948bd3722915c8f3d337\
             f7d370050e9e96d647b7c39f56e031ca5eb6250d4042e02785ececfa4b4bb5e8ead0440e20b6e8db09d881a7\
             c6132f420e52795042bdfa7773d8a9051447b3291ce1411c680465552aa6c405b7764d5e87bea85ad00f8449\
             ed8f72d0d662ab052691ca66424bc86d2df80ea41f43abf937d3259dc4b2d0dfb48a6c9139ddd7f76966e928\
             e635553ba76c5c879d7b35d49eb2e62b0871cdac638939e25e8a1e0ef9d5280fa8ca328b351c3c765989cbcf\
             3daa8b6ccc3aaf9f3979c92b3720fc88dc95ed84a1be059c6499b9fda236e7e818b04b0bc39c1e876b193bfe\
             5569753f88128cc08aaa9b63d1a16f80ef2554d7189c411f5869ca52c5b83fa36ff216b9c1d30062bebcfd2d\
             c5bce0911934fda79a86f6e698ced759c3ff9b6477338f3da4f9cd8514ea9982ccafb341b2384dd902f3d1ab\
             7ac61dd29c6f21ba5b862f3730e37cfdc4fd806c22f221",
        ),
        (
            "2754776173206272696c6c69672c20616e642074686520736c6974687920746f7665730a4469642067797265\
             20616e642067696d626c6520696e2074686520776162653a0a416c6c206d696d737920776572652074686520\
             626f726f676f7665732c0a416e6420746865206d6f6d65207261746873206f757467726162652e",
            "1c9240a5eb55d38af333888604f6b5f0473917c1402b80099dca5cbc207075c0",
            (0x0, 0x200000000000000),
            0x2a,
            "62e6347f95ed87a45ffae7426f27a1df5fb69110044c0d73118effa95b01e5cf166d3df2d721caf9b21e5fb1\
             4c616871fd84c54f9d65b283196c7fe4f60553ebf39c6402c42234e32a356b3e764312a61a5532055716ead6\
             962568f87d3f3f7704c6a8d1bcd1bf4d50d6154b6da731b187b58dfd728afa36757a797ac188d1",
        ),
        (
            "",
            "0000000000000000000000000000000000000000000000000000000000000000",
            (0x0, 0x0),
            0x0,
            "76b8e0ada0f13d90405d6ae55386bd28bdd219b8a08ded1aa836efcc8b770dc7",
        ),
        (
            "",
            "0000000000000000000000000000000000000000000000000000000000000001",
            (0x0, 0x200000000000000),
            0x0,
            "ecfa254f845f647473d3cb140da9e87606cb33066c447b87bc2666dde3fbb739",
        ),
        (
            "",
            "1c9240a5eb55d38af333888604f6b5f0473917c1402b80099dca5cbc207075c0",
            (0x0, 0x200000000000000),
            0x0,
            "965e3bc6f9ec7ed9560808f4d229f94b137ff275ca9b3fcbdd59deaad23310ae",
        ),
        (
            "4c616469657320616e642047656e746c656d656e206f662074686520636c617373206f66202739393a204966\
             204920636f756c64206f6666657220796f75206f6e6c79206f6e652074697020666f72207468652066757475\
             72652c2073756e73637265656e20776f756c642062652069742e",
            "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
            (0x0, 0x4a000000),
            0x1,
            "6e2e359a2568f98041ba0728dd0d6981e97e7aec1d4360c20a27afccfd9fae0bf91b65c5524733ab8f593dab\
             cd62b3571639d624e65152ab8f530c359f0861d807ca0dbf500d6a6156a38e088a22b65e52bc514d16ccf806\
             818ce91ab77937365af90bbf74a35be6b40b8eedf2785e42874d",
        ),
        (
            "",
            "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
            (0x0, 0x4a000000),
            0x1,
            "224f51f3401bd9e12fde276fb8631ded8c131f823d2c06e27e4fcaec9ef3cf788a3b0aa372600a92b57974cd\
             ed2b9334794cba40c63e34cdea212c4cf07d41b769a6749f3f630f4122cafe28ec4dc47e26d4346d70b98c73\
             f3e9c53ac40c5945398b6eda1a832c89c167eacd901d7e2bf363",
        ),
        (
            "",
            "0000000000000000000000000000000000000000000000000000000000000000",
            (0x0, 0x0),
            0x0,
            "76b8e0ada0f13d90405d6ae55386bd28bdd219b8a08ded1aa836efcc8b770dc7da41597c5157488d7724e03f\
             b8d84a376a43b8f41518a11cc387b669b2ee6586",
        ),
        (
            "",
            "0000000000000000000000000000000000000000000000000000000000000001",
            (0x0, 0x0),
            0x0,
            "4540f05a9f1fb296d7736e7b208e3c96eb4fe1834688d2604f450952ed432d41bbe2a0b6ea7566d2a5d1e7e2\
             0d42af2c53d792b1c43fea817e9ad275ae546963",
        ),
        (
            "",
            "0000000000000000000000000000000000000000000000000000000000000000",
            (0x0, 0x100000000000000),
            0x0,
            "de9cba7bf3d69ef5e786dc63973f653a0b49e015adbff7134fcb7df137821031e85a050278a7084527214f73\
             efc7fa5b5277062eb7a0433e445f41e3",
        ),
        (
            "",
            "0000000000000000000000000000000000000000000000000000000000000000",
            (0x0, 0x1),
            0x0,
            "ef3fdfd6c61578fbf5cf35bd3dd33b8009631634d21e42ac33960bd138e50d32111e4caf237ee53ca8ad6426\
             194a88545ddc497a0b466e7d6bbdb0041b2f586b",
        ),
        (
            "",
            "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
            (0x0, 0x706050403020100),
            0x0,
            "f798a189f195e66982105ffb640bb7757f579da31602fc93ec01ac56f85ac3c134a4547b733b46413042c944\
             0049176905d3be59ea1c53f15916155c2be8241a38008b9a26bc35941e2444177c8ade6689de95264986d958\
             89fb60e84629c9bd9a5acb1cc118be563eb9b3a4a472f82e09a7e778492b562ef7130e88dfe031c79db9d4f7\
             c7a899151b9a475032b63fc385245fe054e3dd5a97a5f576fe064025d3ce042c566ab2c507b138db853e3d69\
             59660996546cc9c4a6eafdc777c040d70eaf46f76dad3979e5c5360c3317166a1c894c94a371876a94df7628\
             fe4eaaf2ccb27d5aaae0ad7ad0f9d4b6ad3b54098746d4524d38407a6deb3ab78fab78c9",
        ),
        (
            "",
            "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
            (0x0, 0xdeadbeef12345678),
            0xffffffff,
            "2d292c880513397b91221c3a647cfb0765a4815894715f411e3df5e0dd0ba9dffd565dea5addbdb914208fde\
             7950f23e0385f9a727143f6a6ac51d84b1c0fb3e2e3b00b63d6841a1cc6d1538b1d3a74bef1eb2f54c7b7281\
             e36e484dba89b351c8f572617e61e342879f211b0e4c515df50ea9d0771518fad96cd0baee62deb6",
        ),
    ];

    fn stream(key: &str) -> ChaCha20 {
        ChaCha20::new(&try_parse_hex(key).unwrap().try_into().unwrap())
    }

    #[test]
    fn chacha20_testvector() {
        for (message, key, nonce, seek, expected) in CASES {
            let message = try_parse_hex(message).unwrap();
            let expected = try_parse_hex(expected).unwrap();
            let check = |key_stream: &[u8]| {
                let mut out = key_stream.to_vec();
                for (byte, plain) in out.iter_mut().zip(&message) {
                    *byte ^= plain;
                }
                assert_eq!(out, expected);
            };

            let mut rng = stream(key);
            rng.seek(*nonce, *seek);
            let mut key_stream = vec![0; expected.len()];
            rng.keystream(&mut key_stream);
            check(&key_stream);

            // In two pieces, after a seek in the middle of a block.
            for cut in 0..=expected.len() {
                rng.seek(*nonce, *seek);
                let (first, second) = key_stream.split_at_mut(cut);
                rng.keystream(first);
                rng.keystream(second);
                check(&key_stream);
            }
        }
    }

    /// `chacha20_midblock` (`core:src/test/crypto_tests.cpp:834-850`).
    #[test]
    fn chacha20_midblock() {
        let key = [0; KEY_LENGTH];
        let mut block = [0; BLOCK_LENGTH];
        ChaCha20::new(&key).keystream(&mut block);

        let mut rng = ChaCha20::new(&key);
        let (mut b1, mut b2, mut b3) = ([0; 5], [0; 7], [0; 52]);
        rng.keystream(&mut b1);
        rng.keystream(&mut b2);
        rng.keystream(&mut b3);
        assert_eq!(block[..5], b1);
        assert_eq!(block[5..12], b2);
        assert_eq!(block[12..], b3);
    }

    #[test]
    fn a_stream_shows_nothing() {
        assert_eq!(
            format!("{:?}", ChaCha20::new(&[7; KEY_LENGTH])),
            "ChaCha20(<redacted>)"
        );
    }
}
