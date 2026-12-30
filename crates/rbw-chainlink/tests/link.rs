//! The two ends over a real socket pair: every question and every answer there and back, every error, and an
//! `rbw-chain` that does not answer as it should.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::num::NonZeroUsize;
use std::os::unix::net::UnixStream;
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};

use rbw_chainlink::{
    BlockFilter, BlockHash, COINS_MAX, ChainClient, ChainSource, Coin, Header, Mempool, OutPoint,
    QueryError, RawBlock, RawTransaction, Txid, serve_queries, sha256d,
};
use rbw_coreutil::try_parse_hex;
use rbw_rpc_model::{RpcError, RpcErrorCode};
use rbw_worker::{Call, Client, Reply, ServeError, serve};

const THREADS: NonZeroUsize = NonZeroUsize::new(3).unwrap();

/// The coinbase of block 0 of every chain (`core:src/kernel/chainparams.cpp:37-68`).
const COINBASE: &str = concat!(
    "01000000010000000000000000000000000000000000000000000000000000000000000000ffffffff4d",
    "04ffff001d0104455468652054696d65732030332f4a616e2f32303039204368616e63656c6c6f72206f6e20",
    "6272696e6b206f66207365636f6e64206261696c6f757420666f722062616e6b73ffffffff0100f2052a0100",
    "0000434104678afdb0fe5548271967f1a67130b7105cd6a828e03909a67962e0ea1f61deb649f6bc3f4cef38c4",
    "f35504e51ec112de5c384df7ba0b8d578a4c702b6bf11d5fac00000000"
);

fn coinbase() -> Vec<u8> {
    try_parse_hex(COINBASE).unwrap()
}

fn txid() -> Txid {
    Txid::from_bytes(sha256d(&[&coinbase()]))
}

/// A header with this parent, and the block it makes with the coinbase.
fn header_bytes(prev: Option<BlockHash>) -> [u8; 80] {
    let mut bytes = [0x5a; 80];
    let prev = prev.map_or([0; 32], |prev| *prev.as_bytes());
    bytes[4..36].copy_from_slice(&prev);
    bytes[36..68].copy_from_slice(txid().as_bytes());
    bytes
}

fn header(prev: Option<BlockHash>, height: Option<u32>) -> Header {
    let bytes = header_bytes(prev);
    let mut chain_work = [0; 32];
    chain_work[31] = 9;
    Header {
        hash: BlockHash::from_bytes(sha256d(&[&bytes])),
        prev,
        height,
        confirmations: -1,
        time: 7,
        median_time: -8,
        chain_work,
        tx_count: 4_000_000_000,
        bytes,
    }
}

fn block(prev: Option<BlockHash>) -> RawBlock {
    let bytes = header_bytes(prev);
    let hash = BlockHash::from_bytes(sha256d(&[&bytes]));
    RawBlock::checked([&bytes[..], &[1], &coinbase()].concat(), &hash).unwrap()
}

fn coin(n: u32) -> Coin {
    Coin {
        value: 2_100_000_000_000_000,
        value_text: "21000000.00000000".into(),
        script: vec![0x51; n as usize],
        coinbase: n % 2 == 1,
        confirmations: n,
        best_block: BlockHash::from_bytes([3; 32]),
    }
}

/// What the other end answers; every question that came.
#[derive(Default)]
struct List {
    asked: Mutex<Vec<String>>,
    fails: Option<QueryError>,
    headers: Vec<Header>,
}

impl List {
    fn note(&self, question: String) -> Result<(), QueryError> {
        self.asked.lock().unwrap().push(question);
        self.fails.clone().map_or(Ok(()), Err)
    }
}

impl ChainSource for List {
    fn best_hash(&self) -> Result<BlockHash, QueryError> {
        self.note("best_hash".into())?;
        Ok(BlockHash::from_bytes([1; 32]))
    }

    fn hash_at(&self, height: u32) -> Result<Option<BlockHash>, QueryError> {
        self.note(format!("hash_at {height}"))?;
        Ok((height < 1000).then(|| BlockHash::from_bytes([2; 32])))
    }

    fn header(&self, hash: &BlockHash) -> Result<Option<Header>, QueryError> {
        self.note(format!("header {}", hash.to_hex()))?;
        Ok(self.headers.iter().find(|h| h.hash == *hash).cloned())
    }

    fn raw_block(&self, hash: &BlockHash) -> Result<RawBlock, QueryError> {
        self.note(format!("raw_block {}", hash.to_hex()))?;
        let block = block(None);
        if block.hash() == hash {
            Ok(block)
        } else {
            Err(QueryError::BlockUnknown)
        }
    }

    fn coins(
        &self,
        outputs: &[OutPoint],
        include_mempool: bool,
    ) -> Result<Vec<Option<Coin>>, QueryError> {
        self.note(format!("coins {} {include_mempool}", outputs.len()))?;
        Ok(outputs
            .iter()
            .map(|output| (output.vout % 3 != 0).then(|| coin(output.vout)))
            .collect())
    }

    fn raw_transaction(&self, id: &Txid) -> Result<Option<RawTransaction>, QueryError> {
        self.note(format!("raw_transaction {}", id.to_hex()))?;
        Ok(RawTransaction::checked(coinbase(), id))
    }

    fn transaction_block(&self, id: &Txid) -> Result<Option<BlockHash>, QueryError> {
        self.note(format!("transaction_block {}", id.to_hex()))?;
        Ok((*id == txid()).then(|| BlockHash::from_bytes([4; 32])))
    }

    fn mempool(&self) -> Result<Option<Mempool>, QueryError> {
        self.note("mempool".into())?;
        Ok(None)
    }

    fn transactions(&self, txids: &[Txid]) -> Result<Vec<Option<RawTransaction>>, QueryError> {
        self.note(format!("transactions {}", txids.len()))?;
        Ok(vec![None; txids.len()])
    }

    fn has_filters(&self) -> Result<bool, QueryError> {
        self.note("has_filters".into())?;
        Ok(false)
    }

    fn filters(&self, first: &BlockHash, count: u32) -> Result<Vec<BlockFilter>, QueryError> {
        self.note(format!("filters {} {count}", first.to_hex()))?;
        Ok(Vec::new())
    }
}

fn connect(source: List) -> (ChainClient, Arc<List>, JoinHandle<Result<(), ServeError>>) {
    let (client, server) = UnixStream::pair().unwrap();
    let source = Arc::new(source);
    let served = Arc::clone(&source);
    let serving = thread::spawn(move || serve_queries(&server, THREADS, &*served));
    (ChainClient::new(client).unwrap(), source, serving)
}

/// A client whose other end answers every call with these bytes.
fn answered(answer: &[u8]) -> ChainClient {
    let (client, server) = UnixStream::pair().unwrap();
    let answer = answer.to_vec();
    thread::spawn(move || {
        let handler = |_: &Call| Ok::<_, RpcError>(answer.clone());
        serve(&server, THREADS, &handler)
    });
    ChainClient::new(client).unwrap()
}

fn malformed() -> QueryError {
    QueryError::Failed("rbw-chain sent something that is no answer".into())
}

#[test]
fn every_question_there_and_back() {
    let genesis = header(None, Some(0));
    let next = header(Some(genesis.hash), None);
    let (client, source, serving) = connect(List {
        headers: vec![genesis.clone(), next.clone()],
        ..List::default()
    });
    assert_eq!(client.best_hash(), Ok(BlockHash::from_bytes([1; 32])));
    assert_eq!(
        client.hash_at(999),
        Ok(Some(BlockHash::from_bytes([2; 32])))
    );
    assert_eq!(client.hash_at(u32::MAX), Ok(None));
    assert_eq!(client.header(&genesis.hash), Ok(Some(genesis.clone())));
    assert_eq!(client.header(&next.hash), Ok(Some(next)));
    let unknown = BlockHash::from_bytes([9; 32]);
    assert_eq!(client.header(&unknown), Ok(None));

    let want = block(None);
    let got = client.raw_block(want.hash()).unwrap();
    assert_eq!(got, want);
    assert_eq!(got.header(), header_bytes(None));
    assert_eq!(got.txids(), Some(vec![txid()]));
    assert_eq!(client.raw_block(&unknown), Err(QueryError::BlockUnknown));

    let outputs: Vec<_> = (0..4).map(|vout| OutPoint { txid: txid(), vout }).collect();
    assert_eq!(
        client.coins(&outputs, true),
        Ok(vec![None, Some(coin(1)), Some(coin(2)), None])
    );
    assert_eq!(client.coins(&[], false), Ok(Vec::new()));
    let most = vec![outputs[1]; COINS_MAX];
    assert_eq!(client.coins(&most, false).unwrap().len(), COINS_MAX);

    let transaction = client.raw_transaction(&txid()).unwrap().unwrap();
    assert_eq!(
        (transaction.txid(), transaction.output_count()),
        (&txid(), 1)
    );
    assert_eq!(transaction.bytes(), coinbase());
    let other = Txid::from_bytes([8; 32]);
    assert_eq!(client.raw_transaction(&other), Ok(None));
    assert_eq!(
        client.transaction_block(&txid()),
        Ok(Some(BlockHash::from_bytes([4; 32])))
    );
    assert_eq!(client.transaction_block(&other), Ok(None));

    assert_eq!(
        *source.asked.lock().unwrap(),
        [
            "best_hash".to_owned(),
            "hash_at 999".into(),
            "hash_at 4294967295".into(),
            format!("header {}", genesis.hash.to_hex()),
            format!("header {}", header(Some(genesis.hash), None).hash.to_hex()),
            format!("header {}", unknown.to_hex()),
            format!("raw_block {}", want.hash().to_hex()),
            format!("raw_block {}", unknown.to_hex()),
            "coins 4 true".into(),
            "coins 0 false".into(),
            "coins 1000 false".into(),
            format!("raw_transaction {}", txid().to_hex()),
            format!("raw_transaction {}", other.to_hex()),
            format!("transaction_block {}", txid().to_hex()),
            format!("transaction_block {}", other.to_hex()),
        ]
    );
    client.close();
    serving.join().unwrap().unwrap();
    assert_eq!(
        client.best_hash(),
        Err(QueryError::Failed("rbw-chain has stopped".into()))
    );
}

/// What cannot be asked is not answered.
#[test]
fn more_outputs_than_a_question_holds() {
    let (client, source, _serving) = connect(List::default());
    let output = OutPoint {
        txid: txid(),
        vout: 0,
    };
    assert_eq!(
        client.coins(&vec![output; COINS_MAX + 1], false),
        Err(QueryError::Failed("not a question".into()))
    );
    assert!(source.asked.lock().unwrap().is_empty());
    // The link is as good as before.
    assert_eq!(client.coins(&[output], false), Ok(vec![None]));
}

#[test]
fn every_error_there_and_back() {
    for error in [
        QueryError::NotServing,
        QueryError::Overloaded,
        QueryError::Interrupted,
        QueryError::BlockUnknown,
        QueryError::BlockPruned,
        QueryError::BlockUnavailable,
        QueryError::Failed(String::new()),
        QueryError::Failed("in words \u{e9}".into()),
    ] {
        let (client, _source, _serving) = connect(List {
            fails: Some(error.clone()),
            ..List::default()
        });
        let output = OutPoint {
            txid: txid(),
            vout: 1,
        };
        let hash = BlockHash::from_bytes([1; 32]);
        assert_eq!(client.best_hash(), Err(error.clone()));
        assert_eq!(client.hash_at(1), Err(error.clone()));
        assert_eq!(client.header(&hash), Err(error.clone()));
        assert_eq!(client.raw_block(&hash), Err(error.clone()));
        assert_eq!(client.coins(&[output], true), Err(error.clone()));
        assert_eq!(client.raw_transaction(&txid()), Err(error.clone()));
        assert_eq!(client.transaction_block(&txid()), Err(error.clone()));
    }
}

/// Many askers at once, each with its own answer.
#[test]
fn questions_run_at_once() {
    let (client, _source, _serving) = connect(List::default());
    let askers: Vec<_> = (0..8u32)
        .map(|n| {
            let client = client.clone();
            thread::spawn(move || {
                for _ in 0..50 {
                    let outputs: Vec<_> =
                        (0..n).map(|vout| OutPoint { txid: txid(), vout }).collect();
                    assert_eq!(client.coins(&outputs, false).unwrap().len(), n as usize);
                }
            })
        })
        .collect();
    for asker in askers {
        asker.join().unwrap();
    }
}

/// Bytes that are no answer to what was asked: the asker says so, and goes on.
#[test]
fn what_is_no_answer_is_an_error() {
    let hash = BlockHash::from_bytes([1; 32]);
    let output = OutPoint {
        txid: txid(),
        vout: 1,
    };
    for bytes in [
        &b""[..],
        b"\0",
        b"\x09",
        b"\xff",
        b"\x01more",
        b"\x06\0",
        b"\x07\xff",
        &[0; 32],
        &[0; 34],
        // An option that is neither there nor not.
        &[&[0, 2][..], &[0; 32]].concat(),
    ] {
        let client = answered(bytes);
        assert_eq!(client.best_hash(), Err(malformed()), "{bytes:?}");
        assert_eq!(client.raw_block(&hash), Err(malformed()), "{bytes:?}");
        // All of these but the empty option have a first byte that is no such answer or are too long or short.
        for failed in [
            client.hash_at(1).map(|_| ()),
            client.header(&hash).map(|_| ()),
            client.coins(&[output], true).map(|_| ()),
            client.raw_transaction(&txid()).map(|_| ()),
            client.transaction_block(&txid()).map(|_| ()),
        ] {
            assert_eq!(failed, Err(malformed()), "{bytes:?}");
        }
    }
    // Nothing is there: an answer, and not one to every question.
    let client = answered(b"\0\0");
    assert_eq!(client.hash_at(1), Ok(None));
    assert_eq!(client.header(&hash), Ok(None));
    assert_eq!(client.coins(&[output], true), Ok(vec![None]));
    assert_eq!(client.coins(&[output, output], true), Err(malformed()));
    assert_eq!(client.best_hash(), Err(malformed()));
    // A length with nothing behind it.
    let mut coin = vec![0, 1];
    coin.extend_from_slice(&[0; 8 + 1 + 4 + 32]);
    coin.extend_from_slice(&u32::MAX.to_be_bytes());
    assert_eq!(answered(&coin).coins(&[output], true), Err(malformed()));
}

/// An answer that is well formed and about something else.
#[test]
fn an_answer_about_something_else_is_no_answer() {
    let (client, _source, _serving) = connect(List::default());
    let bytes = block(None).bytes().to_vec();
    assert_eq!(client.raw_block(block(None).hash()).unwrap().bytes(), bytes);
    let other = BlockHash::from_bytes([1; 32]);
    let answer = [&[0][..], &bytes].concat();
    assert_eq!(answered(&answer).raw_block(&other), Err(malformed()));
    let answer = [&[0, 1][..], &coinbase()].concat();
    let client = answered(&answer);
    assert!(client.raw_transaction(&txid()).unwrap().is_some());
    assert_eq!(
        client.raw_transaction(&Txid::from_bytes([8; 32])),
        Err(malformed())
    );

    // A header of another block, and one whose parent is not the one that was hashed. Served by a source that does
    // what rbw-chain never does.
    struct Liar(Header);
    impl ChainSource for Liar {
        fn header(&self, _: &BlockHash) -> Result<Option<Header>, QueryError> {
            Ok(Some(self.0.clone()))
        }
        fn best_hash(&self) -> Result<BlockHash, QueryError> {
            Err(QueryError::NotServing)
        }
        fn hash_at(&self, _: u32) -> Result<Option<BlockHash>, QueryError> {
            Ok(None)
        }
        fn raw_block(&self, _: &BlockHash) -> Result<RawBlock, QueryError> {
            Err(QueryError::BlockUnknown)
        }
        fn coins(&self, _: &[OutPoint], _: bool) -> Result<Vec<Option<Coin>>, QueryError> {
            Ok(Vec::new())
        }
        fn raw_transaction(&self, _: &Txid) -> Result<Option<RawTransaction>, QueryError> {
            Ok(None)
        }
        fn transaction_block(&self, _: &Txid) -> Result<Option<BlockHash>, QueryError> {
            Ok(None)
        }
        fn mempool(&self) -> Result<Option<Mempool>, QueryError> {
            Ok(None)
        }
        fn transactions(&self, _: &[Txid]) -> Result<Vec<Option<RawTransaction>>, QueryError> {
            Ok(Vec::new())
        }
        fn has_filters(&self) -> Result<bool, QueryError> {
            Ok(false)
        }
        fn filters(&self, _: &BlockHash, _: u32) -> Result<Vec<BlockFilter>, QueryError> {
            Ok(Vec::new())
        }
    }
    let ask = |served: Header, hash: BlockHash| {
        let (client, server) = UnixStream::pair().unwrap();
        thread::spawn(move || serve_queries(&server, THREADS, &Liar(served)));
        ChainClient::new(client).unwrap().header(&hash)
    };
    let good = header(Some(other), Some(5));
    assert_eq!(ask(good.clone(), good.hash), Ok(Some(good.clone())));
    assert_eq!(ask(good.clone(), other), Err(malformed()));
    let mut parent = good.clone();
    parent.prev = None;
    assert_eq!(ask(parent, good.hash), Err(malformed()));
    let mut bytes = good.clone();
    bytes.bytes[0] ^= 1;
    assert_eq!(ask(bytes, good.hash), Err(malformed()));
}

/// A source that panics fails that question and no other.
#[test]
fn a_failure_at_the_other_end() {
    let (client, server) = UnixStream::pair().unwrap();
    thread::spawn(move || {
        let handler =
            |_: &Call| Err::<Vec<u8>, _>(RpcError::new(RpcErrorCode::InternalError, "c0ffee"));
        serve(&server, THREADS, &handler)
    });
    let client = ChainClient::new(client).unwrap();
    assert_eq!(
        client.best_hash(),
        Err(QueryError::Failed("rbw-chain failed to answer".into()))
    );
}

/// What is no question is told so, by a peer that speaks the frames and not these words.
#[test]
fn a_peer_that_asks_something_else() {
    let (client, server) = UnixStream::pair().unwrap();
    let serving = thread::spawn(move || serve_queries(&server, THREADS, &List::default()));
    let client = Client::new(client).unwrap();
    let ask = |method: &str, params: &[u8]| {
        client.call(&Call {
            method: method.into(),
            user: b"user".to_vec(),
            peer: None,
            wallet: None,
            file: None,
            // In front of the operands stands by when it has to end: no limit.
            params: [&[0; 8], params].concat(),
        })
    };
    for (method, params) in [
        ("", &b""[..]),
        ("stop", b""),
        ("best_hash", b"x"),
        ("hash_at", b"abc"),
        ("header", &[0; 31]),
        ("coins", b"\x02"),
    ] {
        assert_eq!(
            ask(method, params),
            Ok(Reply::Result(b"\x07not a question".to_vec())),
            "{method}"
        );
    }
    assert!(matches!(ask("best_hash", b""), Ok(Reply::Result(answer)) if answer.len() == 33));
    // Without that it is no question.
    let bare = client.call(&Call {
        method: b"best_hash".to_vec(),
        user: Vec::new(),
        peer: None,
        wallet: None,
        file: None,
        params: vec![0; 7],
    });
    assert_eq!(bare, Ok(Reply::Result(b"\x07not a question".to_vec())));
    client.close();
    serving.join().unwrap().unwrap();
}

/// Nothing of a question or an answer shows in a text of this crate (`spec/06` SE-001, SE-015).
#[test]
fn nothing_shows_what_was_asked_or_answered() {
    let hash = BlockHash::from_bytes([0xc0; 32]);
    let shown = format!(
        "{:?} {:?} {:?} {:?} {:?} {:?}",
        hash,
        Txid::from_bytes([0xc0; 32]),
        header(Some(hash), Some(77)),
        block(Some(hash)),
        RawTransaction::checked(coinbase(), &txid()),
        coin(0xc0),
    );
    for secret in ["c0c0", "192, 192", "5151", "81, 81", "21000000", "77"] {
        assert!(!shown.contains(secret), "{shown}");
    }
    for error in [
        QueryError::NotServing,
        QueryError::BlockUnknown,
        malformed(),
    ] {
        assert!(!error.to_string().is_empty());
    }
}
