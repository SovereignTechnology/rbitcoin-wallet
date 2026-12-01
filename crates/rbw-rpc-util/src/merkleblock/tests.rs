//! Core's `pmt_tests.cpp` and `merkleblock_tests.cpp`, and what they leave out.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use rbw_coreutil::try_parse_hex;
use rbw_keys::Transaction;
use rbw_keys::serialize::Reader as KeysReader;

use super::*;

/// A block of 9 transactions, 0000000000013b8ab2cd513b0261a14096412195a72a0c4827d229dcc7e0f7af
/// (`core:src/test/util/setup_common.cpp:666-677`).
const BLOCK_13B8A: &str = concat!(
    "0100000090f0a9f110702f808219ebea1173056042a714bad51b916cb6800000000000005275289558f51c9966699404",
    "ae2294730c3c9f9bda53523ce50e9b95e558da2fdb261b4d4c86041b1ab1bf9309010000000100000000000000000000",
    "00000000000000000000000000000000000000000000ffffffff07044c86041b0146ffffffff0100f2052a0100000043",
    "4104e18f7afbe4721580e81e8414fc8c24d7cfacf254bb5c7b949450c3e997c2dc1242487a8169507b631eb3771f2b42",
    "5483fb13102c4eb5d858eef260fe70fbfae0ac00000000010000000196608ccbafa16abada902780da4dc35dafd7af05",
    "fa0da08cf833575f8cf9e836000000004a493046022100dab24889213caf43ae6adc41cf1c9396c08240c199f5225acf",
    "45416330fd7dbd022100fe37900e0644bf574493a07fc5edba06dbc07c311b947520c2d514bc5725dcb401ffffffff01",
    "00f2052a010000001976a914f15d1921f52e4007b146dfa60f369ed2fc393ce288ac000000000100000001fb766c1288",
    "458c2bafcfec81e48b24d98ec706de6b8af7c4e3c29419bfacb56d000000008c493046022100f268ba165ce0ad2e6d93",
    "f089cfcd3785de5c963bb5ea6b8c1b23f1ce3e517b9f022100da7c0f21adc6c401887f2bfd1922f11d76159cbc597fbd",
    "756a23dcbb00f4d7290141042b4e8625a96127826915a5b109852636ad0da753c9e1d5606a50480cd0c40f1f8b8d8982",
    "35e571fe9357d9ec842bc4bba1827daaf4de06d71844d0057707966affffffff0280969800000000001976a914696390",
    "7531db72d0ed1a0cfb471ccb63923446f388ac80d6e34c000000001976a914f0688ba1c0d1ce182c7af6741e02658c7d",
    "4dfcd388ac000000000100000002c40297f730dd7b5a99567eb8d27b78758f607507c52292d02d4031895b52f2ff0100",
    "00008b483045022100f7edfd4b0aac404e5bab4fd3889e0c6c41aa8d0e6fa122316f68eddd0a65013902205b09cc8b2d",
    "56e1cd1f7f2fafd60a129ed94504c4ac7bdc67b56fe67512658b3e014104732012cb962afa90d31b25d8fb0e32c94e51",
    "3ab7a17805c14ca4c3423e18b4fb5d0e676841733cb83abaf975845c9f6f2a8097b7d04f4908b18368d6fc2d68ecffff",
    "ffffca5065ff9617cbcba45eb23726df6498a9b9cafed4f54cbab9d227b0035ddefb000000008a473044022068010362",
    "a13c7f9919fa832b2dee4e788f61f6f5d344a7c2a0da6ae740605658022006d1af525b9a14a35c003b78b72bd59738cd",
    "676f845d1ff3fc25049e01003614014104732012cb962afa90d31b25d8fb0e32c94e513ab7a17805c14ca4c3423e18b4",
    "fb5d0e676841733cb83abaf975845c9f6f2a8097b7d04f4908b18368d6fc2d68ecffffffff01001ec411020000004341",
    "0469ab4181eceb28985b9b4e895c13fa5e68d85761b7eee311db5addef76fa8621865134a221bd01f28ec9999ee3e021",
    "e60766e9d1f3458c115fb28650605f11c9ac000000000100000001cdaf2f758e91c514655e2dc50633d1e4c84989f8aa",
    "90a0dbc883f0d23ed5c2fa010000008b48304502207ab51be6f12a1962ba0aaaf24a20e0b69b27a94fac5adf45aa7d2d",
    "18ffd9236102210086ae728b370e5329eead9accd880d0cb070aea0c96255fae6c4f1ddcce1fd56e014104462e76fd40",
    "67b3a0aa42070082dcb0bf2f388b6495cf33d789904f07d0f55c40fbd4b82963c69b3dc31895d0c772c812b1d5fbcade",
    "15312ef1c0e8ebbb12dcd4ffffffff02404b4c00000000001976a9142b6ba7c9d796b75eef7942fc9288edd37c32f5c3",
    "88ac002d3101000000001976a9141befba0cdc1ad56529371864d9f6cb042faa06b588ac000000000100000001b4a476",
    "03e71b61bc3326efd90111bf02d2f549b067f4c4a8fa183b57a0f800cb010000008a4730440220177c37f9a505c3f1a1",
    "f0ce2da777c339bd8339ffa02c7cb41f0a5804f473c9230220585b25a2ee80eb59292e52b987dad92acb0c64eced92ed",
    "9ee105ad153cdb12d001410443bd44f683467e549dae7d20d1d79cbdb6df985c6e9c029c8d0c6cb46cc1a4d3cf7923c5",
    "021b27f7a0b562ada113bc85d5fda5a1b41e87fe6e8802817cf69996ffffffff0280651406000000001976a914550561",
    "4859643ab7b547cd7f1f5e7e2a12322d3788ac00aa0271000000001976a914ea4720a7a52fc166c55ff2298e07baf70a",
    "e67e1b88ac00000000010000000586c62cd602d219bb60edb14a3e204de0705176f9022fe49a538054fb14abb49e0100",
    "00008c493046022100f2bc2aba2534becbdf062eb993853a42bbbc282083d0daf9b4b585bd401aa8c9022100b1d7fd7e",
    "e0b95600db8535bbf331b19eed8d961f7a8e54159c53675d5f69df8c014104462e76fd4067b3a0aa42070082dcb0bf2f",
    "388b6495cf33d789904f07d0f55c40fbd4b82963c69b3dc31895d0c772c812b1d5fbcade15312ef1c0e8ebbb12dcd4ff",
    "ffffff03ad0e58ccdac3df9dc28a218bcf6f1997b0a93306faaa4b3a28ae83447b2179010000008b483045022100be12",
    "b2937179da88599e27bb31c3525097a07cdb52422d165b3ca2f2020ffcf702200971b51f853a53d644ebae9ec8f3512e",
    "442b1bcb6c315a5b491d119d10624c83014104462e76fd4067b3a0aa42070082dcb0bf2f388b6495cf33d789904f07d0",
    "f55c40fbd4b82963c69b3dc31895d0c772c812b1d5fbcade15312ef1c0e8ebbb12dcd4ffffffff2acfcab629bbc86857",
    "92603762c921580030ba144af553d271716a95089e107b010000008b483045022100fa579a840ac258871365dd48cd75",
    "52f96c8eea69bd00d84f05b283a0dab311e102207e3c0ee9234814cfbb1b659b83671618f45abc1326b9edcc77d552a4",
    "f2a805c0014104462e76fd4067b3a0aa42070082dcb0bf2f388b6495cf33d789904f07d0f55c40fbd4b82963c69b3dc3",
    "1895d0c772c812b1d5fbcade15312ef1c0e8ebbb12dcd4ffffffffdcdc6023bbc9944a658ddc588e61eacb737ddf0a3c",
    "d24f113b5a8634c517fcd2000000008b4830450221008d6df731df5d32267954bd7d2dda2302b74c6c2a6aa5c0ca64ec",
    "babc1af03c75022010e55c571d65da7701ae2da1956c442df81bbf076cdbac25133f99d98a9ed34c014104462e76fd40",
    "67b3a0aa42070082dcb0bf2f388b6495cf33d789904f07d0f55c40fbd4b82963c69b3dc31895d0c772c812b1d5fbcade",
    "15312ef1c0e8ebbb12dcd4ffffffffe15557cd5ce258f479dfd6dc6514edf6d7ed5b21fcfa4a038fd69f06b83ac76e01",
    "0000008b483045022023b3e0ab071eb11de2eb1cc3a67261b866f86bf6867d4558165f7c8c8aca2d86022100dc6e1f53",
    "a91de3efe8f63512850811f26284b62f850c70ca73ed5de8771fb451014104462e76fd4067b3a0aa42070082dcb0bf2f",
    "388b6495cf33d789904f07d0f55c40fbd4b82963c69b3dc31895d0c772c812b1d5fbcade15312ef1c0e8ebbb12dcd4ff",
    "ffffff01404b4c00000000001976a9142b6ba7c9d796b75eef7942fc9288edd37c32f5c388ac00000000010000000166",
    "d7577163c932b4f9690ca6a80b6e4eb001f0a2fa9023df5595602aae96ed8d000000008a4730440220262b42546302df",
    "b654a229cefc86432b89628ff259dc87edd1154535b16a67e102207b4634c020a97c3e7bbd0d4d19da6aa2269ad9dded",
    "4026e896b213d73ca4b63f014104979b82d02226b3a4597523845754d44f13639e3bf2df5e82c6aab2bdc79687368b01",
    "b1ab8b19875ae3c90d661a3d0a33161dab29934edeb36aa01976be3baf8affffffff02404b4c00000000001976a91448",
    "54e695a02af0aeacb823ccbc272134561e0a1688ac40420f00000000001976a914abee93376d6b37b5c2940655a6fcaf",
    "1c8e74237988ac0000000001000000014e3f8ef2e91349a9059cb4f01e54ab2597c1387161d3da89919f7ea6acdbb371",
    "010000008c49304602210081f3183471a5ca22307c0800226f3ef9c353069e0773ac76bb580654d56aa523022100d4c5",
    "6465bdc069060846f4fbf2f6b20520b2a80b08b168b31e66ddb9c694e240014104976c79848e18251612f8940875b2b0",
    "8d06e6dc73b9840e8860c066b7e87432c477e9a59a453e71e6d76d5fe34058b800a098fc1740ce3012e8fc8a00c96af9",
    "66ffffffff02c0e1e400000000001976a9144134e75a6fcb6042034aab5e18570cf1f844f54788ac404b4c0000000000",
    "1976a9142b6ba7c9d796b75eef7942fc9288edd37c32f5c388ac00000000",
);

/// A small generator, so that the subsets are the same every time (splitmix64).
struct Random(u64);

impl Random {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn below(&mut self, n: usize) -> usize {
        usize::try_from(self.next() % u64::try_from(n).unwrap()).unwrap()
    }
}

fn txid(n: u32) -> Txid {
    Txid(hash256(&n.to_le_bytes()))
}

/// The merkle root of these, computed the plain way.
fn merkle_root(txids: &[Txid]) -> Hash {
    let mut level: Vec<Hash> = txids.iter().map(|txid| txid.0).collect();
    while level.len() > 1 {
        level = level
            .chunks(2)
            .map(|pair| hash_of_two(&pair[0], pair.last().unwrap()))
            .collect();
    }
    level[0]
}

fn round_trip(tree: &PartialMerkleTree) -> (PartialMerkleTree, usize) {
    let mut bytes = Vec::new();
    tree.serialize(&mut bytes);
    let mut reader = Reader(&bytes);
    let read = PartialMerkleTree::unserialize(&mut reader).unwrap();
    assert!(reader.0.is_empty());
    (read, bytes.len())
}

/// `core:src/test/pmt_tests.cpp:36-109`. The transactions are any txids: the tree sees nothing else of them.
#[test]
fn pmt_test1() {
    let mut random = Random(1);
    for count in [1u32, 4, 7, 17, 56, 100, 127, 256, 312, 513, 1000, 4095] {
        let txids: Vec<Txid> = (0..count).map(txid).collect();
        let root = merkle_root(&txids);
        let mut levels = 1;
        let mut nodes = count;
        while nodes > 1 {
            nodes = nodes.div_ceil(2);
            levels += 1;
        }
        // Random subsets with chances of 1, 1/2, 1/4, ..., 1/128.
        for attempt in 1..15u32 {
            let leaves: Vec<_> = txids
                .iter()
                .map(|txid| (*txid, random.next().trailing_zeros() >= attempt / 2))
                .collect();
            let asked: Vec<_> = leaves
                .iter()
                .zip(0..)
                .filter(|((_, asked), _)| *asked)
                .map(|((txid, _), index)| (index, *txid))
                .collect();
            let tree = PartialMerkleTree::new(&leaves).unwrap();
            let (read, size) = round_trip(&tree);
            let most = usize::try_from(count)
                .unwrap()
                .min(1 + asked.len() * levels);
            assert!(size <= 10 + (258 * most).div_ceil(8));
            // The bits are padded to whole bytes.
            assert_eq!(read.bits[..tree.bits.len()], tree.bits);
            assert_eq!(read.extract_matches(), (root, asked));
            for _ in 0..4 {
                let mut damaged = read.clone();
                let which = random.below(damaged.hashes.len());
                let bit = random.below(256);
                damaged.hashes[which][bit / 8] ^= 1 << (bit % 8);
                assert_ne!(damaged.extract_matches().0, root);
            }
        }
    }
}

/// `core:src/test/pmt_tests.cpp:111-125`: CVE-2012-2459.
#[test]
fn pmt_malleability() {
    let leaves: Vec<_> = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 9, 10]
        .into_iter()
        .enumerate()
        .map(|(index, n)| {
            let mut bytes = [0; 32];
            bytes[0] = n;
            (Txid(bytes), index == 9 || index == 10)
        })
        .collect();
    let tree = PartialMerkleTree::new(&leaves).unwrap();
    assert_eq!(tree.extract_matches().0, [0; 32]);
}

const BLOCK_HASH: &str = "0000000000013b8ab2cd513b0261a14096412195a72a0c4827d229dcc7e0f7af";

fn block() -> (Vec<u8>, Vec<Txid>) {
    let raw = try_parse_hex(BLOCK_13B8A).unwrap();
    let (header, body) = raw.split_at(80);
    assert_eq!(Txid(hash256(header)).to_string(), BLOCK_HASH);
    let mut reader = KeysReader::new(&body[1..]);
    let txids = (0..body[0])
        .map(|_| Transaction::unserialize(&mut reader, true).unwrap().txid())
        .collect();
    (header.to_vec(), txids)
}

/// `core:src/test/merkleblock_tests.cpp:17-51`.
#[test]
fn merkleblock_construct_from_txids_found() {
    let (header, txids) = block();
    assert_eq!(txids.len(), 9);
    let last = Txid::from_hex("74d681e0e03bafa802c8aa084379aa98d9fcd632ddc2ed9782b586ec87451f20");
    let second = Txid::from_hex("f9fc751cb7dc372406a9f8d738d5e6f8f63bab71986a39cf36ee70ee17036d07");
    let (last, second) = (last.unwrap(), second.unwrap());
    let proof = MerkleBlock::new(&header, &txids, |txid| *txid == last || *txid == second).unwrap();
    assert_eq!(Txid(proof.hash()).to_string(), BLOCK_HASH);
    let (root, matches) = proof.tree().extract_matches();
    assert_eq!(root, proof.merkle_root());
    assert_eq!(matches, [(1, second), (8, last)]);
    assert_eq!(proof.tree().transactions(), 9);
    // As it is sent and read.
    let bytes = proof.to_bytes();
    let read = MerkleBlock::from_bytes(&bytes).unwrap();
    assert_eq!(read.tree().extract_matches(), (root, matches));
    assert_eq!((read.hash(), read.merkle_root()), (proof.hash(), root));
    assert_eq!(
        MerkleBlock::from_bytes(&[&bytes[..], b"more"].concat()),
        Ok(read)
    );
}

/// `core:src/test/merkleblock_tests.cpp:54-75`.
#[test]
fn merkleblock_construct_from_txids_not_found() {
    let (header, txids) = block();
    let absent = Txid::from_hex("c0ffee00003bafa802c8aa084379aa98d9fcd632ddc2ed9782b586ec87451f20");
    let proof = MerkleBlock::new(&header, &txids, |txid| Some(*txid) == absent).unwrap();
    assert_eq!(
        proof.tree().extract_matches(),
        (proof.merkle_root(), Vec::new())
    );
}

/// A block that is not the header's is not proved.
#[test]
fn transactions_that_are_not_the_headers() {
    let (header, mut txids) = block();
    assert!(MerkleBlock::new(&header, &txids, |_| true).is_some());
    assert!(MerkleBlock::new(&header[1..], &txids, |_| true).is_none());
    assert!(MerkleBlock::new(&header, &[], |_| true).is_none());
    txids.swap(1, 2);
    assert!(MerkleBlock::new(&header, &txids, |_| true).is_none());
    assert!(MerkleBlock::new(&header, &txids[..8], |_| false).is_none());
}

/// The limits of `ExtractMatches` (`core:src/merkleblock.cpp:148-163`), each just met and just not.
#[test]
fn trees_that_cannot_be() {
    let root_only = |transactions| PartialMerkleTree {
        transactions,
        bits: vec![false; 8],
        hashes: vec![[7; 32]],
    };
    // A tree whose root alone is there says what its root is, for any number of transactions a block can have.
    assert_eq!(root_only(1).extract_matches().0, [7; 32]);
    assert_eq!(root_only(16_666).extract_matches().0, [7; 32]);
    assert_eq!(root_only(0).extract_matches().0, [0; 32]);
    assert_eq!(root_only(16_667).extract_matches().0, [0; 32]);
    assert_eq!(root_only(u32::MAX).extract_matches().0, [0; 32]);
    // More hashes than transactions; a hash that is not used; a byte of bits that is not; fewer bits than hashes.
    let mut more = root_only(1);
    more.hashes.push([8; 32]);
    assert_eq!(more.extract_matches().0, [0; 32]);
    more.transactions = 2;
    assert_eq!(more.extract_matches().0, [0; 32]);
    let mut longer = root_only(1);
    longer.bits.push(false);
    assert_eq!(longer.extract_matches().0, [0; 32]);
    let mut none = root_only(2);
    none.bits.clear();
    assert_eq!(none.extract_matches().0, [0; 32]);
    // Neither hashes nor bits enough for what the bits say.
    let mut deep = root_only(2);
    deep.bits = vec![true; 8];
    assert_eq!(deep.extract_matches().0, [0; 32]);
    deep.bits = vec![true];
    assert_eq!(deep.extract_matches().0, [0; 32]);
    // The two halves are the same.
    deep.bits = vec![true, true, true, false, false, false, false, false];
    deep.hashes = vec![[7; 32]; 2];
    assert_eq!(deep.extract_matches().0, [0; 32]);
    deep.hashes[1] = [8; 32];
    assert_eq!(deep.extract_matches().0, hash_of_two(&[7; 32], &[8; 32]));
    assert_eq!(MAX_TRANSACTIONS, 16_666);
    assert!(PartialMerkleTree::new(&vec![(txid(0), false); 16_667]).is_none());
}

#[test]
fn bytes_that_are_no_merkle_block() {
    let (header, txids) = block();
    let whole = MerkleBlock::new(&header, &txids, |_| true)
        .unwrap()
        .to_bytes();
    for len in 0..whole.len() {
        assert_eq!(
            MerkleBlock::from_bytes(&whole[..len]),
            Err(StreamError::EndOfData),
            "{len}"
        );
    }
    let with = |hex: &str| {
        let tail = try_parse_hex(hex).unwrap();
        MerkleBlock::from_bytes(&[&header[..], &tail].concat()).map(|_| ())
    };
    let one = "01000000";
    assert_eq!(with(&format!("{one}0000")), Ok(()));
    assert_eq!(
        with(&format!("{one}fdfc00")),
        Err(StreamError::NonCanonicalSize)
    );
    assert_eq!(
        with(&format!("{one}feffff0000")),
        Err(StreamError::NonCanonicalSize)
    );
    assert_eq!(
        with(&format!("{one}ffffffffff00000000")),
        Err(StreamError::NonCanonicalSize)
    );
    assert_eq!(
        with(&format!("{one}fe01000002")),
        Err(StreamError::SizeTooLarge)
    );
    assert_eq!(
        with(&format!("{one}fe00000002")),
        Err(StreamError::EndOfData)
    );
    assert_eq!(
        with(&format!("{one}00ff0000000001000000")),
        Err(StreamError::SizeTooLarge)
    );
    assert_eq!(with(&format!("{one}00fdfd00")), Err(StreamError::EndOfData));
    for error in [
        StreamError::EndOfData,
        StreamError::NonCanonicalSize,
        StreamError::SizeTooLarge,
    ] {
        assert!(error.text().ends_with(": iostream error"));
    }
}

/// The sizes in front of the lists, in their three forms.
#[test]
fn sizes() {
    for size in [0, 1, 252, 253, 254, 255, 256, 0xffff, 0x1_0000, 0x0200_0000] {
        let mut out = Vec::new();
        put_compact_size(&mut out, size);
        let mut reader = Reader(&out);
        assert_eq!(reader.compact_size(), Ok(size));
        assert!(reader.0.is_empty());
    }
}
