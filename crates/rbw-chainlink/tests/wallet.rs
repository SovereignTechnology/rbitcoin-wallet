//! The questions of a wallet process over a real socket pair.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::num::NonZeroUsize;
use std::os::unix::net::UnixStream;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use rbw_chainlink::limit::{self, Stop};
use rbw_chainlink::{
    ANCESTORS_MAX, Ancestor, BasicFilter, BlockFilter, BlockHash, Broadcast, COINS_MAX,
    ChainClient, ChainSource, ChainState, Coin, ENTRIES_MAX, FILTERS_MAX, FeeEstimate, Header,
    Mempool, MempoolEntry, OutPoint, Policy, QueryError, REASON_MAX, RawBlock, RawTransaction,
    TRANSACTIONS_MAX, Txid, WAIT_MAX, WalletChain, serve_queries, serve_wallet_queries, txid_of,
};
use rbw_coreutil::try_parse_hex;
use rbw_rpc_model::RpcError;
use rbw_worker::{Call, Client, Reply, serve};

const THREADS: NonZeroUsize = NonZeroUsize::new(3).unwrap();

/// The coinbase of block 0 of every chain (`core:src/kernel/chainparams.cpp:37-68`).
const COINBASE: &str = concat!(
    "01000000010000000000000000000000000000000000000000000000000000000000000000ffffffff4d",
    "04ffff001d0104455468652054696d65732030332f4a616e2f32303039204368616e63656c6c6f72206f6e20",
    "6272696e6b206f66207365636f6e64206261696c6f757420666f722062616e6b73ffffffff0100f2052a0100",
    "0000434104678afdb0fe5548271967f1a67130b7105cd6a828e03909a67962e0ea1f61deb649f6bc3f4cef38c4",
    "f35504e51ec112de5c384df7ba0b8d578a4c702b6bf11d5fac00000000"
);

fn transaction() -> RawTransaction {
    let bytes = try_parse_hex(COINBASE).unwrap();
    let txid = txid_of(&bytes).unwrap();
    RawTransaction::checked(bytes, &txid).unwrap()
}

fn hash(n: u8) -> BlockHash {
    BlockHash::from_bytes([n; 32])
}

fn id(n: u8) -> Txid {
    Txid::from_bytes([n; 32])
}

fn output(n: u8) -> OutPoint {
    OutPoint {
        txid: id(n),
        vout: u32::from(n),
    }
}

const STATE: ChainState = ChainState {
    blocks: 7,
    headers: u32::MAX,
    initial_download: true,
    pruned: true,
    prune_height: Some(3),
};

const POLICY: Policy = Policy {
    mempool_min_fee: 100,
    min_relay_fee: 100,
    incremental_relay_fee: i64::MAX,
    cluster_count: 64,
    cluster_size: 101_000,
};

fn entry() -> MempoolEntry {
    MempoolEntry {
        size: 110,
        fee: 1,
        modified_fee: -2,
        ancestor_count: 3,
        ancestor_size: 4,
        ancestor_fees: -5,
        descendant_count: 6,
        descendant_size: 7,
        descendant_fees: -8,
        time: 9,
        replaceable: true,
        depends: vec![id(1), id(2)],
        spent_by: vec![id(3)],
    }
}

fn refused(reason: &str) -> Broadcast {
    Broadcast::Refused {
        code: -26,
        reason: reason.into(),
    }
}

fn ancestor(n: u8) -> Ancestor {
    Ancestor {
        hash: hash(n),
        max_time: -i64::from(n),
    }
}

/// What the other end answers; every question that came.
#[derive(Default)]
struct Played {
    asked: Mutex<Vec<String>>,
    fails: Option<QueryError>,
    reason: Option<String>,
    filters: Vec<BlockFilter>,
    /// What `ancestors` answers, whatever was asked.
    ancestors: Option<Vec<Ancestor>>,
    /// `state` is not answered while somebody holds it.
    hold: Mutex<()>,
    /// Whether the thread that was asked for the policy had a deadline.
    had_deadline: Mutex<Vec<bool>>,
}

impl Played {
    fn note(&self, question: String) -> Result<(), QueryError> {
        self.asked.lock().unwrap().push(question);
        self.fails.clone().map_or(Ok(()), Err)
    }
}

impl ChainSource for Played {
    fn best_hash(&self) -> Result<BlockHash, QueryError> {
        self.note("best_hash".into()).map(|()| hash(1))
    }
    fn hash_at(&self, _: u32) -> Result<Option<BlockHash>, QueryError> {
        Ok(None)
    }
    fn header(&self, _: &BlockHash) -> Result<Option<Header>, QueryError> {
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
        self.note("mempool".into())?;
        Ok(Some(Mempool {
            sequence: u64::MAX,
            txids: vec![id(5), id(4)],
        }))
    }
    fn transactions(&self, txids: &[Txid]) -> Result<Vec<Option<RawTransaction>>, QueryError> {
        self.note(format!("transactions {}", txids.len()))?;
        Ok(txids
            .iter()
            .map(|txid| Some(transaction()).filter(|it| it.txid() == txid))
            .collect())
    }
    fn has_filters(&self) -> Result<bool, QueryError> {
        self.note("has_filters".into()).map(|()| true)
    }
    fn filters(&self, first: &BlockHash, count: u32) -> Result<Vec<BlockFilter>, QueryError> {
        self.note(format!("filters {} {count}", first.to_hex()))?;
        Ok(self.filters.clone())
    }
}

impl WalletChain for Played {
    fn wait_for_tip(&self, known: &BlockHash, wait: Duration) -> Result<(), QueryError> {
        self.note(format!("wait_for_tip {} {wait:?}", known.to_hex()))
    }
    fn state(&self) -> Result<ChainState, QueryError> {
        self.note("state".into())?;
        drop(self.hold.lock());
        Ok(STATE)
    }
    fn max_time(&self, block: &BlockHash) -> Result<Option<i64>, QueryError> {
        self.note(format!("max_time {}", block.to_hex()))?;
        Ok((*block == hash(1)).then_some(-1))
    }
    fn first_at_least(&self, time: i64, height: u32) -> Result<Option<BlockHash>, QueryError> {
        self.note(format!("first_at_least {time} {height}"))?;
        Ok((height == 0).then(|| hash(2)))
    }
    fn ancestors(
        &self,
        block: &BlockHash,
        from: u32,
        count: u32,
    ) -> Result<Option<Vec<Ancestor>>, QueryError> {
        self.note(format!("ancestors {} {from} {count}", block.to_hex()))?;
        Ok(self.ancestors.clone())
    }
    fn mempool_entries(&self, txids: &[Txid]) -> Result<Vec<Option<MempoolEntry>>, QueryError> {
        self.note(format!("mempool_entries {}", txids.len()))?;
        Ok(txids
            .iter()
            .map(|txid| (*txid == id(1)).then(entry))
            .collect())
    }
    fn mempool_cluster(&self, txid: &Txid) -> Result<Option<Vec<Txid>>, QueryError> {
        self.note(format!("mempool_cluster {}", txid.to_hex()))?;
        Ok((*txid == id(1)).then(|| vec![id(1), id(2)]))
    }
    fn spenders(&self, outputs: &[OutPoint]) -> Result<Vec<Option<Txid>>, QueryError> {
        self.note(format!("spenders {}", outputs.len()))?;
        Ok(outputs
            .iter()
            .map(|it| (*it == output(1)).then(|| id(9)))
            .collect())
    }
    fn policy(&self) -> Result<Policy, QueryError> {
        let has_deadline = limit::deadline().is_some();
        self.had_deadline.lock().unwrap().push(has_deadline);
        self.note("policy".into()).map(|()| POLICY)
    }
    fn fee_estimate(&self, target: u32, conservative: bool) -> Result<FeeEstimate, QueryError> {
        self.note(format!("fee_estimate {target} {conservative}"))?;
        Ok(FeeEstimate {
            rate: conservative.then_some(1234),
            blocks: target,
        })
    }
    fn broadcast(&self, it: &RawTransaction, any_fee: bool) -> Result<Broadcast, QueryError> {
        self.note(format!("broadcast {} {any_fee}", it.bytes().len()))?;
        Ok(self.reason.as_deref().map_or(Broadcast::Accepted, refused))
    }
}

fn connect(source: Played) -> (ChainClient, Arc<Played>) {
    let (client, server) = UnixStream::pair().unwrap();
    let source = Arc::new(source);
    let served = Arc::clone(&source);
    thread::spawn(move || serve_wallet_queries(&server, THREADS, &*served));
    (ChainClient::new(client).unwrap(), source)
}

/// The questions that `rbw-util` may ask as well, and are tested here: as what they came to without the value.
fn ask_shared(client: &ChainClient) -> Vec<Result<(), QueryError>> {
    vec![
        client.mempool().map(|_| ()),
        client.transactions(&[id(1)]).map(|_| ()),
        client.has_filters().map(|_| ()),
        client.filters(&hash(1), 1).map(|_| ()),
    ]
}

/// Every question of a wallet's, as what it came to without the value.
fn ask_own(client: &ChainClient) -> Vec<Result<(), QueryError>> {
    vec![
        client.wait_for_tip(&hash(1), Duration::ZERO),
        client.state().map(|_| ()),
        client.max_time(&hash(1)).map(|_| ()),
        client.first_at_least(0, 0).map(|_| ()),
        client.ancestors(&hash(1), 0, 1).map(|_| ()),
        client.mempool_entries(&[id(1)]).map(|_| ()),
        client.mempool_cluster(&id(1)).map(|_| ()),
        client.spenders(&[output(1)]).map(|_| ()),
        client.policy().map(|_| ()),
        client.fee_estimate(1, true).map(|_| ()),
        client.broadcast(&transaction(), true).map(|_| ()),
    ]
}

fn ask_all(client: &ChainClient) -> Vec<Result<(), QueryError>> {
    [ask_shared(client), ask_own(client)].concat()
}

#[test]
fn every_question_there_and_back() {
    let (client, source) = connect(Played::default());
    // A wallet process asks what the others ask, too.
    assert_eq!(client.best_hash(), Ok(hash(1)));
    assert_eq!(
        client.wait_for_tip(&hash(7), Duration::from_millis(1500)),
        Ok(())
    );
    assert_eq!(client.wait_for_tip(&hash(7), Duration::MAX), Ok(()));
    assert_eq!(client.state(), Ok(STATE));
    assert_eq!(client.max_time(&hash(1)), Ok(Some(-1)));
    assert_eq!(client.max_time(&hash(2)), Ok(None));
    assert_eq!(client.first_at_least(-7200, 0), Ok(Some(hash(2))));
    assert_eq!(client.first_at_least(i64::MAX, 5), Ok(None));
    assert_eq!(client.ancestors(&hash(1), 7, 2), Ok(None));
    assert_eq!(client.ancestors(&hash(1), 0, u32::MAX), Ok(None));
    let mempool = client.mempool().unwrap().unwrap();
    assert_eq!(
        (mempool.sequence, mempool.txids),
        (u64::MAX, vec![id(5), id(4)])
    );
    let wanted = [*transaction().txid(), id(1), *transaction().txid()];
    assert_eq!(
        client.transactions(&wanted),
        Ok(vec![Some(transaction()), None, Some(transaction())])
    );
    assert_eq!(
        client.mempool_entries(&[id(1), id(2)]),
        Ok(vec![Some(entry()), None])
    );
    assert_eq!(client.mempool_cluster(&id(1)), Ok(Some(vec![id(1), id(2)])));
    assert_eq!(client.mempool_cluster(&id(2)), Ok(None));
    assert_eq!(
        client.spenders(&[output(1), output(2)]),
        Ok(vec![Some(id(9)), None])
    );
    assert_eq!(client.policy(), Ok(POLICY));
    let estimate = |rate, blocks| FeeEstimate { rate, blocks };
    assert_eq!(client.fee_estimate(6, true), Ok(estimate(Some(1234), 6)));
    assert_eq!(client.fee_estimate(1008, false), Ok(estimate(None, 1008)));
    assert_eq!(client.has_filters(), Ok(true));
    assert_eq!(client.filters(&hash(1), 9), Ok(Vec::new()));
    assert_eq!(client.filters(&hash(1), u32::MAX), Ok(Vec::new()));
    assert_eq!(
        client.broadcast(&transaction(), false),
        Ok(Broadcast::Accepted)
    );
    assert_eq!(
        *source.asked.lock().unwrap(),
        [
            "best_hash".to_owned(),
            format!("wait_for_tip {} 1.5s", hash(7).to_hex()),
            format!("wait_for_tip {} {WAIT_MAX:?}", hash(7).to_hex()),
            "state".into(),
            format!("max_time {}", hash(1).to_hex()),
            format!("max_time {}", hash(2).to_hex()),
            "first_at_least -7200 0".into(),
            format!("first_at_least {} 5", i64::MAX),
            format!("ancestors {} 7 2", hash(1).to_hex()),
            format!("ancestors {} 0 {ANCESTORS_MAX}", hash(1).to_hex()),
            "mempool".into(),
            "transactions 3".into(),
            "mempool_entries 2".into(),
            format!("mempool_cluster {}", id(1).to_hex()),
            format!("mempool_cluster {}", id(2).to_hex()),
            "spenders 2".into(),
            "policy".into(),
            "fee_estimate 6 true".into(),
            "fee_estimate 1008 false".into(),
            "has_filters".into(),
            format!("filters {} 9", hash(1).to_hex()),
            format!("filters {} {FILTERS_MAX}", hash(1).to_hex()),
            "broadcast 204 false".into(),
        ]
    );
}

/// The answer is of the block that was asked for, and no longer than what was asked for.
#[test]
fn filters() {
    let row = |n: u8, scripts: &[&[u8]]| BlockFilter {
        block: hash(n),
        filter: Some(BasicFilter::of_scripts(scripts.iter().copied(), &hash(n))),
    };
    let none = BlockFilter {
        block: hash(2),
        filter: None,
    };
    let rows = vec![row(1, &[b"a", b"b"]), none, row(3, &[])];
    let (client, _source) = connect(Played {
        filters: rows.clone(),
        ..Played::default()
    });
    assert_eq!(client.filters(&hash(1), 3), Ok(rows.clone()));
    assert_eq!(client.filters(&hash(1), 9), Ok(rows));
    for (first, count) in [(1, 2), (2, 3)] {
        assert!(matches!(
            client.filters(&hash(first), count),
            Err(QueryError::Failed(_))
        ));
    }
}

/// The ancestors of the block that was asked for, and no more than were asked for: a list that is shorter ends with the
/// block itself, which is last if it is among them.
#[test]
fn ancestors() {
    let answered = |ancestors: Vec<Ancestor>| {
        connect(Played {
            ancestors: Some(ancestors),
            ..Played::default()
        })
        .0
    };
    let malformed = Err(QueryError::Failed(
        "rbw-chain sent something that is no answer".into(),
    ));
    let full = vec![ancestor(3), ancestor(4), ancestor(5)];
    let client = answered(full.clone());
    assert_eq!(client.ancestors(&hash(5), 3, 3), Ok(Some(full.clone())));
    assert_eq!(client.ancestors(&hash(9), 3, 3), Ok(Some(full.clone())));
    assert_eq!(client.ancestors(&hash(5), 3, 4), Ok(Some(full.clone())));
    // One more than was asked for; one that stops before the block it is of.
    assert_eq!(client.ancestors(&hash(5), 3, 2), malformed);
    assert_eq!(client.ancestors(&hash(9), 3, 4), malformed);
    // The block in the middle.
    assert_eq!(client.ancestors(&hash(4), 3, 3), malformed);
    let client = answered(Vec::new());
    assert_eq!(client.ancestors(&hash(5), 9, 3), Ok(Some(Vec::new())));
    assert_eq!(client.ancestors(&hash(5), 0, 0), Ok(Some(Vec::new())));
    // The most there may be, and what the question takes.
    let most: Vec<Ancestor> = (0..ANCESTORS_MAX)
        .map(|n| ancestor((n % 200) as u8))
        .collect();
    let client = answered(most.clone());
    assert_eq!(client.ancestors(&hash(250), 0, u32::MAX), Ok(Some(most)));
    // `Debug` shows nothing of them.
    assert!(!format!("{:?}", ancestor(7)).contains('7'));
}

#[test]
fn the_longest_lists() {
    let (client, _source) = connect(Played::default());
    let most = vec![*transaction().txid(); TRANSACTIONS_MAX];
    assert_eq!(client.transactions(&most).unwrap().len(), most.len());
    let most = vec![id(1); ENTRIES_MAX];
    assert_eq!(client.mempool_entries(&most).unwrap().len(), most.len());
    let most = vec![output(1); COINS_MAX];
    assert_eq!(client.spenders(&most).unwrap().len(), most.len());
    assert_eq!(client.transactions(&[]), Ok(Vec::new()));
    assert_eq!(client.mempool_entries(&[]), Ok(Vec::new()));
    assert_eq!(client.spenders(&[]), Ok(Vec::new()));
    let no_question = Err(QueryError::Failed("not a question".into()));
    let more = vec![id(1); ENTRIES_MAX + 1];
    assert_eq!(client.mempool_entries(&more).map(|_| ()), no_question);
    let more = vec![id(1); TRANSACTIONS_MAX + 1];
    assert_eq!(client.transactions(&more).map(|_| ()), no_question);
    let more = vec![output(1); COINS_MAX + 1];
    assert_eq!(client.spenders(&more).map(|_| ()), no_question);
}

/// A reason comes as the node gave it, in what can be printed, and not longer than it may be.
#[test]
fn a_refusal_and_its_reason() {
    for (said, heard) in [
        ("", String::new()),
        (
            "min relay fee not met, 1 < 2",
            "min relay fee not met, 1 < 2".into(),
        ),
        ("a\nb\u{e9}\x7f\0", "a?b???".into()),
        (&"x".repeat(REASON_MAX + 1), "x".repeat(REASON_MAX)),
    ] {
        let (client, _source) = connect(Played {
            reason: Some(said.into()),
            ..Played::default()
        });
        let answer = client.broadcast(&transaction(), true).unwrap();
        assert_eq!(answer, refused(&heard));
        assert!(!format!("{answer:?}").contains("met"));
    }
}

#[test]
fn every_error_there_and_back() {
    for error in [
        QueryError::NotServing,
        QueryError::Overloaded,
        QueryError::Interrupted,
        QueryError::Late,
        QueryError::Failed("in words".into()),
    ] {
        let (client, _source) = connect(Played {
            fails: Some(error.clone()),
            ..Played::default()
        });
        for (n, asked) in ask_all(&client).into_iter().enumerate() {
            assert_eq!(asked, Err(error.clone()), "{n}");
        }
    }
}

/// Another process than a wallet's gets no answer to any of them, and the source does not hear of it.
#[test]
fn only_a_wallet_may_ask_them() {
    let (client, server) = UnixStream::pair().unwrap();
    let source = Arc::new(Played::default());
    let served = Arc::clone(&source);
    thread::spawn(move || serve_queries(&server, THREADS, &*served));
    let client = ChainClient::new(client).unwrap();
    for (n, asked) in ask_own(&client).into_iter().enumerate() {
        assert_eq!(
            asked,
            Err(QueryError::Failed("not a question".into())),
            "{n}"
        );
    }
    assert!(source.asked.lock().unwrap().is_empty());
    assert_eq!(client.best_hash(), Ok(hash(1)));
    assert!(ask_shared(&client).iter().all(Result::is_ok));
}

/// Bytes that are no answer: the asker says so, and never panics or reserves what is not there.
#[test]
fn what_is_no_answer_is_an_error() {
    let malformed = QueryError::Failed("rbw-chain sent something that is no answer".into());
    for bytes in [
        &b""[..],
        b"\x09",
        b"\xff",
        b"\x01more",
        // Too short for any, or with a length that has nothing behind it.
        &[&[0, 1][..], &[0xff; 3]].concat(),
        &[&[0, 1][..], &[0xff; 10]].concat(),
        &[&[0, 2][..], &[0; 100]].concat(),
    ] {
        let (client, server) = UnixStream::pair().unwrap();
        let answer = bytes.to_vec();
        thread::spawn(move || {
            let handler = |_: &Call| Ok::<_, RpcError>(answer.clone());
            serve(&server, THREADS, &handler)
        });
        let client = ChainClient::new(client).unwrap();
        for (n, asked) in ask_all(&client).into_iter().enumerate() {
            assert_eq!(asked, Err(malformed.clone()), "{n} {bytes:?}");
        }
    }
    // Another transaction than the one that was asked for.
    let (client, server) = UnixStream::pair().unwrap();
    let transaction = transaction();
    let len = u32::try_from(transaction.bytes().len()).unwrap();
    let answer = [&[0, 1][..], &len.to_be_bytes(), transaction.bytes()].concat();
    thread::spawn(move || {
        let handler = |_: &Call| Ok::<_, RpcError>(answer.clone());
        serve(&server, THREADS, &handler)
    });
    let client = ChainClient::new(client).unwrap();
    let txid = *transaction.txid();
    assert_eq!(client.transactions(&[txid]), Ok(vec![Some(transaction)]));
    assert_eq!(client.transactions(&[id(1)]), Err(malformed));
}

/// `spec/04` CS-064: a question ends by its asker's deadline, and the connection goes on.
#[test]
fn an_answer_that_does_not_come() {
    let (client, source) = connect(Played::default());
    let held = source.hold.lock().unwrap();
    let began = Instant::now();
    let soon = began + Duration::from_millis(100);
    limit::by(soon, || {
        assert_eq!(client.state(), Err(QueryError::Late));
        // The next one of the same call is not even asked.
        assert_eq!(client.best_hash(), Err(QueryError::Late));
    });
    assert!(began.elapsed() < limit::USUAL);
    assert_eq!(*source.asked.lock().unwrap(), ["state"]);
    // Others are answered meanwhile, and what comes late is nobody's.
    assert_eq!(client.best_hash(), Ok(hash(1)));
    drop(held);
    assert_eq!(client.state(), Ok(STATE));
}

/// What takes as long as it takes ends all the same when its thread is told to stop.
#[test]
fn a_question_that_is_called_off() {
    let (client, source) = connect(Played::default());
    let stop = Stop::default();
    let held = source.hold.lock().unwrap();
    thread::scope(|scope| {
        let asked =
            scope.spawn(|| limit::called_off_by(&stop, || limit::at_length(|| client.state())));
        while source.asked.lock().unwrap().is_empty() {
            thread::yield_now();
        }
        assert!(!asked.is_finished());
        stop.set();
        assert_eq!(asked.join().unwrap(), Err(QueryError::Interrupted));
    });
    // Nothing more is asked until the word is taken back.
    let ask = || limit::called_off_by(&stop, || client.best_hash());
    assert_eq!(ask(), Err(QueryError::Interrupted));
    assert_eq!(*source.asked.lock().unwrap(), ["state"]);
    stop.unset();
    assert_eq!(ask(), Ok(hash(1)));
    drop(held);
}

/// The same while the other end reads no questions: one that is larger than the socket holds is on its way only in part.
#[test]
fn a_question_that_is_called_off_on_its_way() {
    let (client, server) = UnixStream::pair().unwrap();
    let client = ChainClient::new(client).unwrap();
    let many = vec![id(1); 200_000];
    let stop = Stop::default();
    thread::scope(|scope| {
        let asked = scope.spawn(|| {
            limit::called_off_by(&stop, || limit::at_length(|| client.transactions(&many)))
        });
        thread::sleep(Duration::from_millis(50));
        assert!(!asked.is_finished());
        stop.set();
        assert_eq!(asked.join().unwrap(), Err(QueryError::Interrupted));
    });
    // Nobody waits behind it for longer than for an answer.
    let began = Instant::now();
    limit::by(began + Duration::from_millis(100), || {
        assert_eq!(client.best_hash(), Err(QueryError::Late));
        assert_eq!(client.transactions(&many), Err(QueryError::Late));
    });
    assert!(began.elapsed() < limit::USUAL);
    drop(server);
    let gone = QueryError::Failed("rbw-chain has stopped".into());
    assert_eq!(client.best_hash(), Err(gone));
}

/// The other end works under the asker's deadline, or without one.
#[test]
fn the_deadline_goes_with_the_question() {
    let (client, source) = connect(Played::default());
    client.policy().unwrap();
    limit::at_length(|| client.policy()).unwrap();
    let later = Instant::now() + Duration::from_secs(20);
    limit::by(later, || limit::at_length(|| client.policy())).unwrap();
    // An asker that holds nothing others wait for.
    let client = client.at_length();
    client.policy().unwrap();
    limit::by(later, || client.policy()).unwrap();
    let had = source.had_deadline.lock().unwrap().clone();
    assert_eq!(had, [true, false, true, false, true]);
}

/// A question that lay in the socket for longer than its asker waits is not begun. Above all nothing is sent any more for
/// somebody who was told that nobody knows.
#[test]
fn a_question_that_is_too_late_is_not_begun() {
    let (client, server) = UnixStream::pair().unwrap();
    let source = Arc::new(Played::default());
    let served = Arc::clone(&source);
    thread::spawn(move || serve_wallet_queries(&server, THREADS, &*served));
    let client = Client::new(client).unwrap();
    let ask = |method: &str, at: u64, operands: &[u8]| {
        let answer = client.call(&Call {
            method: method.into(),
            user: Vec::new(),
            peer: None,
            wallet: None,
            file: None,
            params: [&at.to_be_bytes()[..], operands].concat(),
        });
        match answer.unwrap() {
            Reply::Result(answer) => answer,
            Reply::Error { .. } => panic!("the handler failed"),
        }
    };
    // The clock began when the machine did.
    let send = [&[1][..], transaction().bytes()].concat();
    let late = ask("broadcast", 1, &send);
    assert_eq!(late, ask("best_hash", 1, b""));
    assert_ne!(late.first(), Some(&0));
    assert!(source.asked.lock().unwrap().is_empty());
    assert_eq!(ask("best_hash", 0, b"").first(), Some(&0));
}
