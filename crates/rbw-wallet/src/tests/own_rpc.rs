//! The methods that Core does not have (`spec/08-gui.md` section 7), on a chain that is played.

use rbw_coreutil::hex_str;
use rbw_json::Value;
use rbw_keys::amount::MAX_MONEY;
use rbw_keys::{OutPoint, Script, Transaction, Txid};
use rbw_rpc_model::own_methods;
use rbw_walletdb::records::ReceiveRequest;

use super::spend_rpc::foreign_address;
use super::{
    COIN, Fixture, at, call_on, done, js, json, new_address, refused, script_of, st, string, text,
};
use crate::chain::RemovalReason;
use crate::played::{foreign, out, tx};
use crate::process::Process;

const NOT_IN_WALLET: &str = "-5: Invalid or non-wallet transaction id";

fn entry(id: i64, address: &str) -> ReceiveRequest {
    ReceiveRequest {
        version: 1,
        id,
        date: 1_700_000_000,
        recipient_version: 1,
        address: address.as_bytes().to_vec(),
        label: "Café".into(),
        amount: 12_345,
        message: b"two chairs".to_vec(),
        payment_request: Vec::new(),
        authenticated_merchant: Vec::new(),
    }
}

fn request(id: i64, address: &str) -> String {
    hex_str(&entry(id, address).encode())
}

fn set(address: &str, id: impl ToString, value: &str) -> String {
    format!("[{address:?},{:?},{value:?}]", id.to_string())
}

fn reload(process: &Process) {
    done(process, "unloadwallet", r#"["w"]"#);
    done(process, "loadwallet", r#"["w"]"#);
}

fn details(process: &Process, txid: &Txid) -> Value {
    done(process, "rbw_gettxdetails", &format!(r#"["{txid}"]"#))
}

fn mempool(fixture: &Fixture, tx: &Transaction) {
    fixture.chain.add_to_mempool(tx);
    fixture.chain.deliver();
}

/// Pays this from a coin that the wallet does not know.
fn pay(script: &Script, value: i64, n: u8) -> Transaction {
    let coin = OutPoint {
        txid: Txid([n; 32]),
        index: 0,
    };
    tx(&[coin], &[(value, script.clone())])
}

#[test]
fn receive_requests() {
    let fixture = Fixture::new();
    let process = fixture.wallet();
    let (one, _) = new_address(&process, "");
    let (two, _) = new_address(&process, "");
    let list = || {
        let mut list: Vec<String> = done(&process, "rbw_listreceiverequests", "[]")
            .values()
            .iter()
            .map(|value| value.get_str().unwrap().to_owned())
            .collect();
        list.sort_unstable();
        list
    };
    let sorted = |mut list: Vec<String>| {
        list.sort_unstable();
        list
    };
    assert_eq!(list(), [""; 0]);
    let all = [
        (&one, 1, request(1, &one)),
        (&two, 2, request(2, &two)),
        (&one, 10, request(10, &one)),
    ];
    for (address, id, value) in &all {
        let params = set(address, id, value);
        assert_eq!(text(&process, "rbw_setreceiverequest", &params), "true");
    }
    let values = sorted(all.iter().map(|(_, _, value)| value.clone()).collect());
    assert_eq!(list(), values);
    // What is stored is the bytes that were given, and they are in the file.
    reload(&process);
    assert_eq!(list(), values);
    // The label of the request is not the address's.
    assert_eq!(
        st(
            &done(&process, "getaddressinfo", &format!("[{one:?}]")),
            "labels.0"
        ),
        ""
    );

    // One in the place of another.
    let mut changed = entry(2, &two);
    changed.message = b"three chairs".to_vec();
    let changed = hex_str(&changed.encode());
    let params = set(&two, 2, &changed);
    assert_eq!(text(&process, "rbw_setreceiverequest", &params), "true");
    assert_eq!(
        list(),
        sorted(vec![all[0].2.clone(), changed.clone(), all[2].2.clone()])
    );

    // Nothing in its place takes it out, also when it is not there.
    for id in ["1", "1", "7", "no number"] {
        let params = set(&one, id, "");
        assert_eq!(text(&process, "rbw_setreceiverequest", &params), "true");
    }
    let params = set(&foreign_address(3), 1, "");
    assert_eq!(text(&process, "rbw_setreceiverequest", &params), "true");
    let left = sorted(vec![changed, all[2].2.clone()]);
    assert_eq!(list(), left);
    reload(&process);
    assert_eq!(list(), left);
}

/// All of them go into one answer, so there are never more than it can hold.
#[test]
fn receive_requests_stay_few_enough_to_be_listed() {
    let fixture = Fixture::new();
    let process = fixture.wallet();
    let (address, _) = new_address(&process, "");
    let long = |id: i64| {
        let mut request = entry(id, &address);
        request.message = vec![b'x'; 600];
        set(&address, id, &hex_str(&request.encode()))
    };
    let add = |id| text(&process, "rbw_setreceiverequest", &long(id));
    let count = || {
        done(&process, "rbw_listreceiverequests", "[]")
            .values()
            .len()
    };
    assert_eq!((add(1), add(2)), ("true".into(), "true".into()));
    assert_eq!(
        refused(&process, "rbw_setreceiverequest", &long(3)),
        "-4: The wallet has too many payment requests: take some out first"
    );
    assert_eq!(count(), 2);
    // One that takes the place of another needs no more room than that had.
    assert_eq!((add(2), count()), ("true".into(), 2));
    let params = set(&address, 1, "");
    assert_eq!(text(&process, "rbw_setreceiverequest", &params), "true");
    assert_eq!((add(3), count()), ("true".into(), 2));
}

#[test]
fn receive_requests_that_bitcoin_qt_could_not_read() {
    let fixture = Fixture::new();
    let process = fixture.wallet();
    let (one, _) = new_address(&process, "");
    let (two, _) = new_address(&process, "");
    let other = foreign_address(3);
    let good = request(5, &one);
    let unlike = "-8: The value is not a payment request with this address and id";
    let shorter = &good[..good.len() - 2];
    let longer = format!("{good}00");
    for (params, error) in [
        (
            set("nothing", 5, &good),
            "-5: Invalid Bitcoin address".to_owned(),
        ),
        (
            set(&other, 5, &request(5, &other)),
            "-8: The address does not belong to this wallet".to_owned(),
        ),
        (
            set(&one, 5, "xy"),
            "-8: value must be hexadecimal string (not 'xy')".to_owned(),
        ),
        (set(&one, 5, "00"), unlike.to_owned()),
        (set(&one, 5, shorter), unlike.to_owned()),
        (set(&one, 5, &longer), unlike.to_owned()),
        // The key and the value say different things.
        (set(&one, 6, &good), unlike.to_owned()),
        (set(&one, "05", &good), unlike.to_owned()),
        (set(&two, 5, &good), unlike.to_owned()),
        // Bitcoin-Qt numbers them from 1, and leaves out one that has none.
        (set(&one, 0, &request(0, &one)), unlike.to_owned()),
        (set(&one, -1, &request(-1, &one)), unlike.to_owned()),
        // There have to be numbers left for those that come after it.
        (
            set(&one, 1_i64 << 53, &request(1 << 53, &one)),
            unlike.to_owned(),
        ),
        (
            set(&one, i64::MAX, &request(i64::MAX, &one)),
            unlike.to_owned(),
        ),
    ] {
        assert_eq!(refused(&process, "rbw_setreceiverequest", &params), error);
    }
    let of = |amount| {
        let entry = ReceiveRequest {
            amount,
            ..entry(5, &one)
        };
        set(&one, 5, &hex_str(&entry.encode()))
    };
    for amount in [-1, i64::MIN, MAX_MONEY + 1, i64::MAX] {
        let error = refused(&process, "rbw_setreceiverequest", &of(amount));
        assert_eq!(error, unlike, "{amount}");
    }
    assert_eq!(text(&process, "rbw_listreceiverequests", "[]"), "[]");
    let last = (1 << 53) - 1;
    let last = set(&one, last, &request(last, &one));
    for params in [of(0), of(MAX_MONEY), last] {
        assert_eq!(text(&process, "rbw_setreceiverequest", &params), "true");
    }
}

#[test]
fn an_entry_of_the_address_book() {
    let fixture = Fixture::new();
    let process = fixture.wallet();
    let (mine, _) = new_address(&process, "mine");
    let change = string(&process, "getrawchangeaddress", "[]");
    let (one, two) = (foreign_address(3), foreign_address(4));
    for (address, label) in [(&one, "shop"), (&two, "shop")] {
        done(&process, "setlabel", &format!("[{address:?},{label:?}]"));
    }
    let method = "rbw_deleteaddressbookentry";
    let delete = |address: &str| text(&process, method, &format!("[{address:?}]"));
    let refuse = |address: &str| refused(&process, method, &format!("[{address:?}]"));
    let sending = || text(&process, "listlabels", r#"["send"]"#);

    assert_eq!(delete(&one), "null");
    assert_eq!(sending(), r#"["shop"]"#);
    let unknown = "-8: The address is not in the address book";
    assert_eq!(refuse(&one), unknown);
    assert_eq!(refuse(&change), unknown);
    assert_eq!(refuse("nothing"), "-5: Invalid Bitcoin address");
    assert_eq!(refuse(&mine), "-8: A receiving address cannot be deleted");

    reload(&process);
    assert_eq!(refuse(&one), unknown);
    assert_eq!(delete(&two), "null");
    assert_eq!(sending(), "[]");
    assert_eq!(text(&process, "listlabels", "[]"), r#"["mine"]"#);
}

#[test]
fn details_of_a_transaction() {
    let fixture = Fixture::new();
    let process = fixture.wallet();
    let (address, script) = new_address(&process, "shop");
    let coinbase = fixture.chain.mine(&script, &[]);
    fixture.chain.deliver();
    let height = fixture.chain.tip().1;
    // A coinbase counts for nothing until it can be spent.
    let young = details(&process, &coinbase.txid());
    assert_eq!(
        json(&young),
        format!(
            r#"{{"credit":0.00000000,"debit":0.00000000,"change":0.00000000,"txin_is_mine":[false],"txout_is_mine":[true],"txout_is_change":[false],"txout_address_is_mine":[true],"inputs":[{{"is_mine":false}}],"messages":[],"payment_requests":[],"confirmations":1,"block_height":{height},"blocks_to_maturity":100,"in_mempool":false,"is_trusted":true,"is_abandoned":false,"can_abandon":false,"can_bump":false}}"#
        )
    );
    fixture.mine(100);
    let ripe = details(&process, &coinbase.txid());
    assert_eq!(js(&ripe, "credit"), "50.00000000");
    assert_eq!(js(&ripe, "blocks_to_maturity"), "0");

    // Ten coins to somebody else, the rest but a tenth to a change address.
    let rest = string(&process, "getrawchangeaddress", "[]");
    let change = script_of(&process, &rest);
    let spending = tx(
        &[out(&coinbase, 0)],
        &[(10 * COIN, foreign(3)), (40 * COIN - COIN / 10, change)],
    );
    mempool(&fixture, &spending);
    let sent = details(&process, &spending.txid());
    assert_eq!(
        json(&sent),
        format!(
            r#"{{"credit":39.90000000,"debit":50.00000000,"change":39.90000000,"txin_is_mine":[true],"txout_is_mine":[false,true],"txout_is_change":[false,true],"txout_address_is_mine":[false,true],"inputs":[{{"amount":50.00000000,"address":"{address}","is_mine":true}}],"messages":[],"payment_requests":[],"confirmations":0,"blocks_to_maturity":0,"in_mempool":true,"is_trusted":true,"is_abandoned":false,"can_abandon":false,"can_bump":true}}"#
        )
    );

    // An address with a label is none for change.
    done(&process, "setlabel", &format!(r#"[{rest:?},"kept"]"#));
    let labelled = details(&process, &spending.txid());
    assert_eq!(js(&labelled, "change"), "0.00000000");
    assert_eq!(js(&labelled, "txout_is_change"), "[false,false]");

    // Out of the mempool it can be given up, and then it is.
    fixture
        .chain
        .remove_from_mempool(&spending.txid(), RemovalReason::SizeLimit);
    fixture.chain.deliver();
    let states = |txid: &Txid| {
        let details = details(&process, txid);
        ["in_mempool", "can_abandon", "is_abandoned"].map(|name| js(&details, name))
    };
    assert_eq!(states(&spending.txid()), ["false", "true", "false"]);
    let params = format!(r#"["{}"]"#, spending.txid());
    done(&process, "abandontransaction", &params);
    assert_eq!(states(&spending.txid()), ["false", "false", "true"]);

    // Somebody else spends the coin in a block: the block is that of the conflict.
    let instead = tx(&[out(&coinbase, 0)], &[(49 * COIN, foreign(4))]);
    fixture.chain.mine(&foreign(1), &[instead]);
    fixture.chain.deliver();
    let height = fixture.chain.tip().1;
    fixture.mine(2);
    let lost = details(&process, &spending.txid());
    assert_eq!(js(&lost, "confirmations"), "-3");
    assert_eq!(js(&lost, "block_height"), height.to_string());
    assert_eq!(js(&lost, "can_bump"), "false");
}

#[test]
fn details_of_what_others_sent() {
    let fixture = Fixture::new();
    let process = fixture.wallet();
    let (_, script) = new_address(&process, "");
    let received = pay(&script, 2 * COIN, 9);
    mempool(&fixture, &received);
    let details = details(&process, &received.txid());
    assert_eq!(js(&details, "credit"), "2.00000000");
    assert_eq!(js(&details, "debit"), "0.00000000");
    assert_eq!(js(&details, "inputs"), r#"[{"is_mine":false}]"#);
    assert_eq!(js(&details, "is_trusted"), "false");
    // Its inputs are not the wallet's to pay a fee from.
    assert_eq!(js(&details, "can_bump"), "false");
    assert!(at(&details, "block_height").is_null());

    let none = format!(r#"["{}"]"#, "00".repeat(32));
    assert_eq!(refused(&process, "rbw_gettxdetails", &none), NOT_IN_WALLET);
    assert_eq!(
        refused(&process, "rbw_gettxdetails", r#"["00"]"#),
        "-8: txid must be of length 64 (not 2, for '00')"
    );
}

#[test]
fn messages_of_a_transaction() {
    let fixture = Fixture::new();
    let process = fixture.wallet();
    let (_, script) = new_address(&process, "");
    let first = pay(&script, COIN, 9);
    let mut second = first.clone();
    second.inputs[0].script_sig = Script::new().op(0x51);
    let other = pay(&script, COIN, 8);
    mempool(&fixture, &first);
    mempool(&fixture, &other);
    let messages = |tx: &Transaction| js(&details(&process, &tx.txid()), "messages");
    let set = |tx: &Transaction, messages: &str| {
        let params = format!(r#"["{}",{messages}]"#, tx.txid());
        assert_eq!(text(&process, "rbw_settxmessages", &params), "null");
    };
    let two = r#"["two chairs","Café"]"#;
    set(&first, two);
    assert_eq!(messages(&first), two);
    assert_eq!(messages(&other), "[]");
    reload(&process);
    assert_eq!(messages(&first), two);

    // The same payment with another signature has the same.
    fixture.chain.mine(&foreign(1), &[second.clone()]);
    fixture.chain.deliver();
    assert_ne!(first.txid(), second.txid());
    assert_eq!(messages(&second), two);
    let one = r#"["a table"]"#;
    set(&second, one);
    assert_eq!(
        (messages(&first), messages(&second)),
        (one.into(), one.into())
    );
    reload(&process);
    assert_eq!(
        (messages(&first), messages(&second)),
        (one.into(), one.into())
    );
    set(&first, "[]");
    assert_eq!(messages(&second), "[]");

    let txid = other.txid();
    for (params, error) in [
        (format!(r#"["{}",[]]"#, "00".repeat(32)), NOT_IN_WALLET),
        (
            format!(r#"["{txid}",["a",1]]"#),
            "-3: JSON value of type number is not of expected type string",
        ),
    ] {
        assert_eq!(refused(&process, "rbw_settxmessages", &params), error);
    }
    assert_eq!(messages(&other), "[]");
}

/// None of them needs the keys, and each is about one wallet.
#[test]
fn a_locked_wallet_and_none() {
    let fixture = Fixture::new();
    let process = fixture.wallet();
    let (address, script) = new_address(&process, "");
    let received = pay(&script, COIN, 9);
    mempool(&fixture, &received);
    let txid = received.txid();
    let to = foreign_address(3);
    done(&process, "setlabel", &format!("[{to:?},\"\"]"));
    let passphrase = format!("of process {}", std::process::id());
    done(&process, "encryptwallet", &format!("[{passphrase:?}]"));
    let calls = [
        format!("[{to:?}]"),
        format!(r#"["{txid}"]"#),
        "[]".to_owned(),
        set(&address, 1, &request(1, &address)),
        format!(r#"["{txid}",["a table"]]"#),
    ];
    let calls = || own_methods().iter().zip(&calls);
    for (method, params) in calls() {
        done(&process, method.name, params);
    }
    let code = |wallet, method: &str, params: &str| {
        let error = call_on(&process, wallet, method, params).unwrap_err();
        error.to_string().split(':').next().unwrap().to_owned()
    };
    for (method, params) in calls() {
        assert_eq!(code(Some("x"), method.name, params), "-18");
    }
    done(&process, "unloadwallet", r#"["w"]"#);
    for (method, params) in calls() {
        assert_eq!(code(None, method.name, params), "-18");
    }
}
