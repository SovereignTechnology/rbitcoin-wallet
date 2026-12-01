//! `core:test/functional/wallet_importprunedfunds.py` and `core:test/functional/wallet_simulaterawtx.py`, without what
//! sends.

use rbw_coreutil::hex_str;
use rbw_keys::transaction::{decode_hex_tx, encode_hex_tx};
use rbw_keys::{Script, Transaction, Txid};
use rbw_rpc_util::MerkleBlock;

use super::{COIN, Fixture, combo, done, js, key, len, new_address, refused, st, text};
use crate::played::{PlayedChain, foreign, out, tx};
use crate::process::Process;

/// `gettxoutproof` for one transaction of the block on the tip.
fn proof(chain: &PlayedChain, txid: &Txid) -> MerkleBlock {
    let height = usize::try_from(chain.tip().1).unwrap();
    let (header, txs) = chain.block_at(height);
    let txids: Vec<Txid> = txs.iter().map(Transaction::txid).collect();
    MerkleBlock::new(&header, &txids, |other| other == txid).unwrap()
}

fn params(transaction: &Transaction, proof: &MerkleBlock) -> String {
    format!(
        "[{:?},{:?}]",
        encode_hex_tx(transaction),
        hex_str(&proof.to_bytes())
    )
}

/// A process whose wallet watches these descriptors from now on.
fn watching(fixture: &Fixture, name: &str, private_keys: bool, descriptors: &[String]) -> Process {
    let mut config = fixture.config_of(name);
    config.deprecated_rpc = vec![b"removeprunedfunds".to_vec()];
    let process = fixture.process_with(config);
    done(
        &process,
        "createwallet",
        &format!("[{name:?},{}]", !private_keys),
    );
    for descriptor in descriptors {
        let result = done(
            &process,
            "importdescriptors",
            &format!(r#"[[{{"desc":{descriptor:?},"timestamp":"now"}}]]"#),
        );
        assert_eq!(js(&result, "0.success"), "true");
    }
    process
}

fn descriptor(process: &Process, address: &str) -> String {
    st(
        &done(process, "getaddressinfo", &format!("[{address:?}]")),
        "desc",
    )
}

fn lists(process: &Process, txid: &Txid) -> bool {
    let list = done(process, "listtransactions", "[]");
    (0..len(&list)).any(|index| st(&list, &format!("{index}.txid")) == txid.to_string())
}

/// `core:test/functional/wallet_importprunedfunds.py:34-132`.
#[test]
fn funds_are_imported_and_removed() {
    let fixture = Fixture::new();
    let payer = fixture.wallet();
    let (_, script1) = new_address(&payer, "");
    let (address2, script2) = new_address(&payer, "");
    let private = super::with_checksum(&combo(&key(5)));
    let script3 = Script::new().op(0).data(&key(5).pub_key().id().0);
    let watcher = watching(&fixture, "wwatch", false, &[descriptor(&payer, &address2)]);
    let holder = watching(&fixture, "w1", true, &[private]);
    let mut paid = Vec::new();
    for (n, script) in (1..).zip([&script1, &script2, &script3]) {
        let funding = fixture.chain.mine(&foreign(n), &[]);
        let payment = tx(
            &[out(&funding, 0)],
            &[(COIN / 40, script.clone()), (COIN, foreign(9))],
        );
        let other = tx(&[out(&payment, 1)], &[(COIN, foreign(9))]);
        fixture
            .chain
            .mine(&foreign(n), &[payment.clone(), other.clone()]);
        let proved = proof(&fixture.chain, &payment.txid());
        assert_eq!(proved.tree().transactions(), 3);
        paid.push((payment, proved));
    }
    // Core looks in the chain the wallet knows of.
    assert_eq!(
        refused(
            &watcher,
            "importprunedfunds",
            &params(&paid[1].0, &paid[1].1)
        ),
        "-5: Block not found in chain"
    );
    // The wallets saw them, unlike those of the functional test, so they are removed first.
    fixture.chain.deliver();
    for (process, (payment, _)) in [(&watcher, &paid[1]), (&holder, &paid[2])] {
        done(
            process,
            "removeprunedfunds",
            &format!("[\"{}\"]", payment.txid()),
        );
        assert!(!lists(process, &payment.txid()));
    }

    let import = "importprunedfunds";
    assert_eq!(
        refused(&holder, import, &params(&paid[0].0, &paid[0].1)),
        "-5: No addresses in wallet correspond to included transaction"
    );
    assert_eq!(text(&holder, "getbalance", "[]"), "0.00000000");
    assert_eq!(
        text(&watcher, import, &params(&paid[1].0, &paid[1].1)),
        "null"
    );
    assert!(lists(&watcher, &paid[1].0.txid()));
    assert_eq!(
        text(&holder, import, &params(&paid[2].0, &paid[2].1)),
        "null"
    );
    assert!(lists(&holder, &paid[2].0.txid()));
    assert_eq!(text(&holder, "getbalance", "[]"), "0.02500000");
    let details = done(
        &holder,
        "gettransaction",
        &format!("[\"{}\"]", paid[2].0.txid()),
    );
    assert_eq!(js(&details, "blockindex"), "1");
    assert_eq!(js(&details, "blockheight"), "6");
    assert_eq!(js(&details, "confirmations"), "1");
    // It is written: it is there when the wallet is loaded again.
    done(&holder, "unloadwallet", r#"["w1"]"#);
    done(&holder, "loadwallet", r#"["w1"]"#);
    assert!(lists(&holder, &paid[2].0.txid()));

    let txid = |n: usize| format!("[\"{}\"]", paid[n].0.txid());
    assert_eq!(
        refused(&holder, "removeprunedfunds", &txid(0)),
        format!(
            "-4: Transaction {} does not belong to this wallet",
            paid[0].0.txid()
        )
    );
    assert_eq!(text(&watcher, "removeprunedfunds", &txid(1)), "null");
    assert!(!lists(&watcher, &paid[1].0.txid()));
    assert_eq!(text(&holder, "removeprunedfunds", &txid(2)), "null");
    assert!(!lists(&holder, &paid[2].0.txid()));
    assert_eq!(text(&holder, "getbalance", "[]"), "0.00000000");

    let (first, second) = (&paid[0], &paid[1]);
    let hex = |proof: &[u8]| format!("[{:?},{:?}]", encode_hex_tx(&first.0), hex_str(proof));
    assert_eq!(
        refused(
            &holder,
            import,
            &format!(
                "[{:?},{:?}]",
                hex_str(b"invalid tx"),
                hex_str(&first.1.to_bytes())
            )
        ),
        "-22: TX decode failed. Make sure the tx has at least one input."
    );
    assert_eq!(
        refused(&holder, import, &params(&second.0, &first.1)),
        "-5: Transaction given doesn't exist in proof"
    );
    let whole = first.1.to_bytes();
    let mut damaged = whole.clone();
    damaged[36..68].fill(0xde);
    assert_eq!(
        refused(&holder, import, &hex(&damaged)),
        "-5: Something wrong with merkleblock"
    );
    let mut later = whole.clone();
    later[68] ^= 1;
    assert_eq!(
        refused(&holder, import, &hex(&later)),
        "-5: Block not found in chain"
    );
    // What the functional test leaves out: no hex, and less than a merkle block.
    assert_eq!(
        refused(
            &holder,
            import,
            &format!("[{:?},\"zz\"]", encode_hex_tx(&first.0))
        ),
        "-8: proof must be hexadecimal string (not 'zz')"
    );
    assert_eq!(
        refused(&holder, import, &hex(&whole[..whole.len() - 1])),
        "-1: SpanReader::read(): end of data: iostream error"
    );
}

/// `core:src/wallet/rpc/backup.cpp:113-115`, before the txid is looked at.
#[test]
fn removing_is_deprecated() {
    let fixture = Fixture::new();
    let process = fixture.wallet();
    assert_eq!(
        refused(&process, "removeprunedfunds", r#"["zz"]"#),
        "-32: DEPRECATION WARNING: This feature will be removed in the next major release. Start bitcoind with the `-deprecatedrpc=removeprunedfunds` option in order to use this."
    );
}

/// `core:test/functional/wallet_importprunedfunds.py:134-159`: what a transaction that conflicts with the one that is
/// removed spends is still spent.
#[test]
fn a_conflict_is_still_there() {
    let fixture = Fixture::new();
    let process = watching(&fixture, "w", true, &[]);
    let (_, script) = new_address(&process, "");
    let coinbase = fixture.chain.mine(&script, &[]);
    fixture.mine(100);
    assert_eq!(text(&process, "getbalance", "[]"), "50.00000000");
    let (_, mine) = new_address(&process, "");
    let one = tx(&[out(&coinbase, 0)], &[(COIN, mine.clone())]);
    let two = tx(&[out(&coinbase, 0)], &[(2 * COIN, mine)]);
    for transaction in [&one, &two] {
        fixture.chain.add_to_mempool(transaction);
        fixture.chain.deliver();
        assert!(lists(&process, &transaction.txid()));
    }
    done(
        &process,
        "removeprunedfunds",
        &format!("[\"{}\"]", one.txid()),
    );
    let wallet = process.wallet().unwrap();
    let mut guard = wallet.lock();
    let (_, state) = guard.split();
    assert!(state.is_spent(&out(&coinbase, 0)));
}

fn change(process: &Process, transactions: &[&Transaction]) -> String {
    js(
        &done(process, "simulaterawtransaction", &list(transactions)),
        "balance_change",
    )
}

fn list(transactions: &[&Transaction]) -> String {
    let texts: Vec<_> = transactions
        .iter()
        .map(|tx| format!("{:?}", encode_hex_tx(tx)))
        .collect();
    format!("[[{}]]", texts.join(","))
}

/// `core:test/functional/wallet_simulaterawtx.py:31-127`, with transactions made by hand.
#[test]
fn what_transactions_change() {
    let fixture = Fixture::new();
    let w0 = watching(&fixture, "w0", true, &[]);
    let w1 = watching(&fixture, "w1", true, &[]);
    let (_, script0) = new_address(&w0, "");
    let coinbase = fixture.chain.mine(&script0, &[]);
    fixture.mine(100);
    assert_eq!(text(&w0, "getbalance", "[]"), "50.00000000");
    let (address1, script1) = new_address(&w1, "");
    let (_, script2) = new_address(&w1, "");
    let w2 = watching(&fixture, "w2", false, &[descriptor(&w1, &address1)]);

    let tx1 = tx(&[], &[(5 * COIN, script1.clone())]);
    let tx2 = tx(&[], &[(10 * COIN, script2)]);
    assert_eq!(change(&w0, &[&tx1]), "0.00000000");
    assert_eq!(change(&w2, &[&tx1]), "5.00000000");
    assert_eq!(change(&w1, &[&tx1]), "5.00000000");
    assert_eq!(change(&w0, &[&tx1, &tx2]), "0.00000000");
    assert_eq!(change(&w2, &[&tx1, &tx2]), "5.00000000");
    assert_eq!(change(&w1, &[&tx1, &tx2]), "15.00000000");
    assert_eq!(change(&w1, &[]), "0.00000000");

    let (_, back) = new_address(&w0, "");
    let tx1 = tx(
        &[out(&coinbase, 0)],
        &[(5 * COIN, script1.clone()), (45 * COIN - 1000, back)],
    );
    assert_eq!(change(&w0, &[&tx1]), "-5.00001000");
    assert_eq!(change(&w2, &[&tx1]), "5.00000000");
    assert_eq!(change(&w1, &[&tx1]), "5.00000000");
    let twice = "-8: Transaction(s) are spending the same output more than once";
    let missing = "-8: One or more transaction inputs are missing or have been spent already";
    let no = |process: &Process, transactions: &[&Transaction]| {
        refused(process, "simulaterawtransaction", &list(transactions))
    };
    assert_eq!(no(&w0, &[&tx1, &tx1]), twice);

    let tx3 = tx(&[out(&tx1, 0)], &[(499_990_000, script0)]);
    let tx4 = tx(&[out(&tx1, 0)], &[(499_990_000, script1)]);
    for process in [&w0, &w1] {
        assert_eq!(no(process, &[&tx3]), missing);
        assert_eq!(no(process, &[&tx4]), missing);
        assert_eq!(no(process, &[&tx1, &tx3, &tx4]), twice);
    }
    assert_eq!(change(&w0, &[&tx1, &tx3]), "-0.00011000");
    assert_eq!(change(&w1, &[&tx1, &tx3]), "0.00000000");
    assert_eq!(change(&w0, &[&tx1, &tx4]), "-5.00001000");
    assert_eq!(change(&w1, &[&tx1, &tx4]), "4.99990000");

    // Once the first is mined, it spends what was spent.
    fixture.chain.mine(&foreign(1), std::slice::from_ref(&tx1));
    fixture.chain.deliver();
    for process in [&w0, &w1, &w2] {
        assert_eq!(no(process, &[&tx1, &tx2]), missing);
    }
    assert_eq!(change(&w1, &[&tx3]), "-5.00000000");
    assert_eq!(change(&w0, &[&tx3]), "4.99990000");
}

/// `core:src/wallet/rpc/wallet.cpp:528-540`, and what the arguments have to be.
#[test]
fn errors_of_a_simulation() {
    let fixture = Fixture::new();
    let process = fixture.wallet();
    let method = "simulaterawtransaction";
    assert_eq!(
        refused(&process, method, r#"[["00"]]"#),
        "-22: Transaction hex string decoding failure."
    );
    assert_eq!(
        js(&done(&process, method, "[[]]"), "balance_change"),
        "0.00000000"
    );
    let none = tx(&[], &[(1, foreign(1))]);
    let read = decode_hex_tx(&encode_hex_tx(&none), true, true).unwrap();
    assert_eq!(read, none);
}
