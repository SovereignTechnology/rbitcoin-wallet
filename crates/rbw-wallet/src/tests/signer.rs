//! Wallets of an external signer: `core:test/functional/wallet_signer.py`, and signers that say what they should not.

use std::collections::BTreeMap;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};

use rbw_coinselect::FeeRate;
use rbw_ipc::WalletOption;
use rbw_json::Value;
use rbw_keys::{ExtKey, Transaction, derive_ext_key, extract_destination, key_io, params};
use rbw_psbt::{PartiallySignedTransaction, PsbtVersion, decode_base64_psbt, decode_raw_psbt};
use rbw_rpc_util::encode_psbt;
use rbw_signerlink::{AskError, Reply, Request};
use rbw_spkm::{PsbtFillOptions, ScriptPubKeyMan};
use rbw_walletdb::flags::WalletFlags;

use super::{
    COIN, Fixture, NOW, call, done, import, js, json, key, mock_wallet, new_address, refused,
    set_flag, st, string, text,
};
use crate::coincontrol::CoinControl;
use crate::played::{PlayedChain, PlayedHost, foreign, out, tx};
use crate::process::Process;
use crate::spend::{MAX_FEE_EXCEEDED, Recipient, SpendError, create_transaction};
use crate::wallet::Wallet;

const HARDENED: u32 = 0x8000_0000;

const CREATE: &str = r#"{"wallet_name":"w","disable_private_keys":true,"external_signer":true}"#;

const ONE: &str = r#"[{"fingerprint":"00000001","type":"trezor","model":"trezor_t"}]"#;

const TWO: &str = r#"[{"fingerprint":"00000001","type":"trezor","model":"trezor_t"},{"fingerprint":"00000002","type":"trezor","model":"trezor_one"}]"#;

/// What a signer does instead of what it should.
#[derive(Clone)]
enum Answer {
    Line(Vec<u8>),
    Failed(&'static [u8]),
    Gone,
}

fn line(text: impl Into<Vec<u8>>) -> Answer {
    Answer::Line(text.into())
}

/// A signer with throwaway keys. It is asked for nothing but what Core asks.
struct Device {
    wallet: Arc<Wallet>,
    descriptors: String,
    answers: Mutex<BTreeMap<&'static str, Answer>>,
    asked: Mutex<Vec<Request>>,
}

impl Device {
    /// The fixture's `-signer`.
    fn plug(fixture: &Fixture) -> Arc<Self> {
        let wallet = mock_wallet(&PlayedChain::new(0), &PlayedHost::new(NOW));
        set_flag(&wallet, WalletFlags::DESCRIPTORS);
        let master = ExtKey::from_seed(&[42; 32]).unwrap();
        let mut given: [Vec<String>; 2] = Default::default();
        for (kind, purpose) in [("wpkh", 84), ("tr", 86)] {
            let path = [purpose | HARDENED, 1 | HARDENED, HARDENED];
            let (account, _) = derive_ext_key(&master, &path).unwrap();
            let origin = format!("[00000001/{purpose}h/1h/0h]");
            let secret = key_io::encode_ext_key(&account, &params::REGTEST);
            let public = key_io::encode_ext_pub_key(&account.neuter(), &params::REGTEST).unwrap();
            for (chain, list) in given.iter_mut().enumerate() {
                let secret = format!("{kind}({origin}{}/{chain}/*)", secret.expose());
                import(&wallet, &secret, (0, 20, 0));
                list.push(format!("\"{kind}({origin}{}/{chain}/*)\"", public.expose()));
            }
        }
        let device = Arc::new(Self {
            wallet,
            descriptors: format!(
                r#"{{"receive":[{}],"internal":[{}]}}"#,
                given[0].join(","),
                given[1].join(",")
            ),
            answers: Mutex::default(),
            asked: Mutex::default(),
        });
        let own = Arc::clone(&device);
        let signer = move |request: &Request| own.answer(request);
        assert!(fixture.host.signer.set(Box::new(signer)).is_ok());
        device
    }

    /// From now on it answers this call so.
    fn says(&self, name: &'static str, answer: Answer) {
        self.answers.lock().unwrap().insert(name, answer);
    }

    /// And again as it should.
    fn behaves(&self) {
        self.answers.lock().unwrap().clear();
    }

    /// What it was asked since the last time.
    fn asked(&self) -> Vec<Request> {
        std::mem::take(&mut *self.asked.lock().unwrap())
    }

    /// The names of it.
    fn calls(&self) -> Vec<&'static str> {
        self.asked().iter().map(Request::name).collect()
    }

    fn answer(&self, request: &Request) -> Result<Reply, AskError> {
        self.asked.lock().unwrap().push(request.clone());
        let given = self.answers.lock().unwrap().get(request.name()).cloned();
        let line = match given {
            Some(Answer::Line(line)) => line,
            Some(Answer::Failed(text)) => return Ok(Reply::Failed(text.to_vec())),
            Some(Answer::Gone) => return Err(AskError::Gone),
            None => self.behave(request),
        };
        Ok(match request {
            Request::Enumerate => Reply::Enumerated {
                command: b"signer".to_vec(),
                line,
            },
            _ => Reply::Line(line),
        })
    }

    fn behave(&self, request: &Request) -> Vec<u8> {
        match request {
            Request::Enumerate => ONE.into(),
            Request::GetDescriptors {
                fingerprint,
                account,
            } => {
                assert_eq!((fingerprint.as_str(), *account), ("00000001", 0));
                self.descriptors.clone().into()
            }
            Request::DisplayAddress { .. } => panic!("no address was given to show"),
            Request::SignTransaction { fingerprint, psbt } => {
                assert_eq!(fingerprint.as_str(), "00000001");
                signed(&self.sign(psbt))
            }
        }
    }

    /// Signs all there is to sign, and leaves the rest of it to the wallet. It is as wrong about version 2 as HWI 3.2.0
    /// is, and signs another transaction then.
    fn sign(&self, psbt: &[u8]) -> PartiallySignedTransaction {
        let mut psbt = decode_raw_psbt(psbt).unwrap();
        if psbt.version() == PsbtVersion::V2 {
            (psbt.tx_version, psbt.fallback_locktime) = (1, Some(0));
        }
        let options = PsbtFillOptions {
            sign: true,
            sighash_type: None,
            finalize: false,
            bip32_derivs: true,
        };
        self.wallet
            .lock_and(|st, state| state.fill_psbt(st, &mut psbt, &options))
            .unwrap();
        psbt
    }
}

fn signed(psbt: &PartiallySignedTransaction) -> Vec<u8> {
    let mut reply = Value::object();
    rbw_rpc_util::put(&mut reply, "psbt", encode_psbt(psbt).unwrap());
    rbw_rpc_util::put(&mut reply, "complete", Value::bool(true));
    reply.write()
}

fn fixture() -> Fixture {
    let fixture = Fixture::new();
    fixture.chain.relay_min_fee.store(100, Ordering::Relaxed);
    fixture
}

fn process(fixture: &Fixture, name: &str) -> Process {
    process_of(fixture, name, &[])
}

/// [`process`], with more options.
fn process_of(fixture: &Fixture, name: &str, options: &[(&str, &str)]) -> Process {
    let mut config = fixture.config_of(name);
    for (option, value) in [("-fallbackfee", "0.0002")].iter().chain(options) {
        config.options.push(WalletOption {
            name: (*option).to_owned(),
            value: value.as_bytes().to_vec(),
        });
    }
    fixture.process_with(config)
}

/// A wallet of the signer with this many coins of one bitcoin.
fn wallet(fixture: &Fixture, coins: usize) -> Process {
    wallet_of(fixture, coins, &[])
}

/// [`wallet`], with more options.
fn wallet_of(fixture: &Fixture, coins: usize, options: &[(&str, &str)]) -> Process {
    let process = process_of(fixture, "w", options);
    done(&process, "createwallet", CREATE);
    for _ in 0..coins {
        let (_, script) = new_address(&process, "");
        let coinbase = fixture.chain.mine(&foreign(2), &[]);
        fixture.chain.deliver();
        let outputs = [(COIN, script), (49 * COIN - 1000, foreign(2))];
        let payment = tx(&[out(&coinbase, 0)], &outputs);
        fixture.chain.mine(&foreign(1), &[payment]);
        fixture.chain.deliver();
    }
    process
}

fn foreign_address(n: u8) -> String {
    let (_, destination) = rbw_keys::extract_destination(&foreign(n));
    key_io::encode_destination(&destination, &params::REGTEST)
}

/// `send` of a tenth of a bitcoin.
fn send(process: &Process) -> String {
    let to = foreign_address(9);
    match call(process, "send", &format!(r#"[{{{to:?}:0.1}}]"#)) {
        Ok(result) => json(&result),
        Err(error) => error.to_string(),
    }
}

/// `core:test/functional/wallet_signer.py:64-133`.
#[test]
fn a_wallet_of_a_signer() {
    let fixture = fixture();
    let device = Device::plug(&fixture);
    let hww = wallet(&fixture, 0);
    assert_eq!(device.calls(), ["enumerate", "getdescriptors"]);
    let info = done(&hww, "getwalletinfo", "[]");
    assert_eq!(js(&info, "external_signer"), "true");
    assert_eq!(js(&info, "private_keys_enabled"), "false");
    assert_eq!(js(&info, "blank"), "false");
    assert_eq!(js(&info, "keypoolsize"), "20");
    assert_eq!(
        js(&info, "flags"),
        r#"["last_hardened_xpub_cached","disable_private_keys","descriptor_wallet","external_signer"]"#
    );
    let listed = done(&hww, "listdescriptors", "[]");
    let listed = listed
        .find_value("descriptors")
        .get_values()
        .unwrap()
        .to_vec();
    assert_eq!(listed.len(), 4);
    for one in &listed {
        assert_eq!(js(one, "active"), "true");
        assert_eq!(js(one, "timestamp"), NOW.to_string());
        assert_eq!(js(one, "range"), "[0,9]");
    }
    let address = string(&hww, "getnewaddress", r#"["","bech32"]"#);
    let about = done(&hww, "getaddressinfo", &format!("[{address:?}]"));
    assert_eq!(st(&about, "hdkeypath"), "m/84h/1h/0h/0/0");
    assert_eq!(js(&about, "solvable"), "true");
    assert_eq!(js(&about, "ismine"), "true");
    for (method, params) in [
        ("sendtoaddress", format!("[{:?},0.1]", foreign_address(9))),
        (
            "sendmany",
            format!(r#"["",{{{:?}:0.1}}]"#, foreign_address(9)),
        ),
    ] {
        assert_eq!(
            refused(&hww, method, &params),
            "-4: Error: sendtoaddress and sendmany are not supported for wallets with external signers; use send instead"
        );
    }
    assert!(device.asked().is_empty());

    // Loaded again it is the same, and still of the signer.
    hww.stop();
    let hww = process(&fixture, "w");
    done(&hww, "loadwallet", r#"["w"]"#);
    let again = done(&hww, "getwalletinfo", "[]");
    for member in ["external_signer", "private_keys_enabled", "blank", "flags"] {
        assert_eq!(js(&again, member), js(&info, member), "{member}");
    }
    assert!(device.asked().is_empty());
    device.says(
        "displayaddress",
        line(format!(r#"{{"address":{address:?}}}"#)),
    );
    assert_eq!(
        text(&hww, "walletdisplayaddress", &format!("[{address:?}]")),
        format!(r#"{{"address":{address:?}}}"#)
    );
    assert_eq!(device.calls(), ["enumerate", "displayaddress"]);
}

/// `core:test/functional/wallet_signer.py:52-62`, `:148-164`, `:259-279`.
#[test]
fn what_no_wallet_is_made_of() {
    let fixture = fixture();
    let mut count = 0;
    let mut create = |fixture: &Fixture| {
        count += 1;
        let name = format!("w{count}");
        let process = process(fixture, &name);
        let params = CREATE.replace("\"w\"", &format!("{name:?}"));
        match call(&process, "createwallet", &params) {
            Ok(_) => js(&done(&process, "getwalletinfo", "[]"), "keypoolsize"),
            Err(error) => {
                assert!(process.wallet().is_none());
                error.to_string()
            }
        }
    };
    assert_eq!(create(&fixture), "-1: restart bitcoind with -signer=<cmd>");
    let device = Device::plug(&fixture);
    for (answer, error) in [
        (line("[]"), "-1: No external signers found"),
        (
            line(TWO),
            "-1: More than one external signer found. Please connect only one at a time.",
        ),
        (
            line("{\"invalid json\"}"),
            "-1: Unable to parse JSON: {\"invalid json\"}",
        ),
        (
            line(b"\xff\xfe".as_slice()),
            "-1: Unable to parse JSON: \u{fffd}\u{fffd}",
        ),
        (
            line("{}"),
            "-1: 'signer' received invalid response, expected array of signers",
        ),
        (
            line(r#"[{"fingerprint":1}]"#),
            "-3: JSON value of type number is not of expected type string",
        ),
        (
            Answer::Failed(b"RunCommandParseJSON error: process(signer enumerate) returned 2: \n"),
            "-1: RunCommandParseJSON error: process(signer enumerate) returned 2: \n",
        ),
        (Answer::Gone, "-1: The external signer cannot be reached"),
    ] {
        device.says("enumerate", answer);
        assert_eq!(create(&fixture), error);
        assert_eq!(device.calls(), ["enumerate"]);
    }
    device.behaves();

    let unexpected = "-1: SetupDescriptorScriptPubKeyMans: Unexpected result";
    for answer in [
        "[]",
        "1",
        "\"receive\"",
        "null",
        "{}",
        r#"{"error":"device is locked"}"#,
        r#"{"receive":[]}"#,
        r#"{"internal":[]}"#,
        r#"{"receive":{},"internal":[]}"#,
        r#"{"receive":[],"internal":"a"}"#,
        r#"{"receive":[],"internal":null}"#,
    ] {
        device.says("getdescriptors", line(answer));
        assert_eq!(create(&fixture), unexpected, "{answer}");
    }
    for (one, shown) in [
        ("\"nonsense\"", "nonsense"),
        ("\"\"", ""),
        ("5", "5"),
        ("{}", ""),
        ("null", ""),
        ("[\"pkh()\"]", ""),
        ("\"wpkh(\\u0000)\"", "wpkh(\0)"),
        (
            "\"pkh([d34db33f/44'/0'/0']xpub6ERApfZwUNrhLCkDtcHTcxd75RbzS1ed54G1LkBUHQVHQKqhMkhgbmJbZRkrgZw4koxb5JaHWkY4ALHY2grBGRjaDMzQLcgJvLJuZZvRcEL/*)\"",
            "pkh([d34db33f/44'/0'/0']xpub6ERApfZwUNrhLCkDtcHTcxd75RbzS1ed54G1LkBUHQVHQKqhMkhgbmJbZRkrgZw4koxb5JaHWkY4ALHY2grBGRjaDMzQLcgJvLJuZZvRcEL/*)",
        ),
    ] {
        let lists = format!(r#"{{"receive":[{one}],"internal":[]}}"#);
        device.says("getdescriptors", line(lists));
        let error = create(&fixture);
        let start =
            format!("-1: SetupDescriptorScriptPubKeyMans: Invalid descriptor \"{shown}\" (");
        assert!(error.starts_with(&start) && error.ends_with(')'), "{error}");
    }
    // A text of megabytes is cut, and nothing of it is logged.
    let long = "q".repeat(4 * 1024 * 1024);
    device.says(
        "getdescriptors",
        line(format!(r#"{{"receive":["{long}"],"internal":[]}}"#)),
    );
    assert!(create(&fixture).len() < 3 * 1024 * 1024);

    // Lists without one a wallet pays to.
    let combo = r#"{"receive":["combo(02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5)"],"internal":[]}"#;
    for lists in [r#"{"receive":[],"internal":[]}"#, combo] {
        device.says("getdescriptors", line(lists));
        assert_eq!(create(&fixture), "0");
    }
    // What comes after one that was taken takes that back too.
    let half = device
        .descriptors
        .replace(r#""internal":["#, r#""internal":["nonsense","#);
    device.says("getdescriptors", line(half));
    let error = create(&fixture);
    assert!(error.starts_with("-1: SetupDescriptorScriptPubKeyMans: Invalid descriptor"));
    let half = process(&fixture, &format!("w{count}"));
    let params = format!("[\"w{count}\"]");
    done(&half, "loadwallet", &params);
    assert_eq!(len_of(&half), 0);

    let log = fixture.lines.public();
    for text in ["tpub", "xpub", "nonsense", "qqqq", "combo("] {
        assert!(!log.contains(text), "{text}");
    }
}

fn len_of(process: &Process) -> usize {
    let listed = done(process, "listdescriptors", "[]");
    listed.find_value("descriptors").get_values().unwrap().len()
}

/// `core:test/functional/wallet_signer.py:118-128`.
#[test]
fn an_address_is_shown() {
    let fixture = fixture();
    let device = Device::plug(&fixture);
    let hww = wallet(&fixture, 0);
    let address = string(&hww, "getnewaddress", r#"["","bech32"]"#);
    let params = format!("[{address:?}]");
    let echo = format!(r#"{{"address":{address:?}}}"#);
    device.asked();

    device.says("displayaddress", line(echo.clone()));
    assert_eq!(text(&hww, "walletdisplayaddress", &params), echo);
    let asked = device.asked();
    let [
        Request::Enumerate,
        Request::DisplayAddress {
            fingerprint,
            descriptor,
        },
    ] = &asked[..]
    else {
        panic!("{asked:?}");
    };
    assert_eq!(fingerprint.as_str(), "00000001");
    assert!(descriptor.starts_with("wpkh([00000001/84h/1h/0h/0/0]0"));
    let (text_of, checksum) = descriptor.split_once('#').unwrap();
    assert_eq!(rbw_descriptor::descriptor_checksum(text_of), checksum);

    let other = string(&hww, "getnewaddress", r#"["","bech32m"]"#);
    for (answer, error) in [
        (
            line(r#"{"error":"the button was not pressed"}"#),
            "-1: Signer returned error: the button was not pressed".to_owned(),
        ),
        (line("{}"), "-1: Signer did not echo address".to_owned()),
        (line("[]"), "-1: Signer did not echo address".to_owned()),
        (line("7"), "-1: Signer did not echo address".to_owned()),
        (
            line(r#"{"error":7,"address":["a"]}"#),
            "-1: Signer did not echo address".to_owned(),
        ),
        (
            line(r#"{"address":"wrong_address"}"#),
            "-1: Signer echoed unexpected address wrong_address".to_owned(),
        ),
        (
            line(format!(r#"{{"address":{other:?}}}"#)),
            format!("-1: Signer echoed unexpected address {other}"),
        ),
        // Core compares texts, and has one for each address.
        (
            line(format!(r#"{{"address":{:?}}}"#, address.to_uppercase())),
            format!(
                "-1: Signer echoed unexpected address {}",
                address.to_uppercase()
            ),
        ),
        (
            line("nothing"),
            "-1: Unable to parse JSON: nothing".to_owned(),
        ),
        (
            Answer::Failed(b"RunCommandParseJSON error: x"),
            "-1: RunCommandParseJSON error: x".to_owned(),
        ),
    ] {
        device.says("displayaddress", answer);
        assert_eq!(refused(&hww, "walletdisplayaddress", &params), error);
    }
    device.says("enumerate", line("[]"));
    assert_eq!(
        refused(&hww, "walletdisplayaddress", &params),
        "-1: No external signers found"
    );
    device.behaves();
    device.asked();

    // One that is in upper case is the same address, and what is answered is what was given.
    device.says("displayaddress", line(echo));
    let upper = address.to_uppercase();
    assert_eq!(
        text(&hww, "walletdisplayaddress", &format!("[{upper:?}]")),
        format!(r#"{{"address":{upper:?}}}"#)
    );
    device.asked();
    for (params, error) in [
        (r#"["nonsense"]"#.to_owned(), "-5: Invalid address"),
        (
            format!("[{:?}]", foreign_address(3)),
            "-1: There is no ScriptPubKeyManager for this address",
        ),
    ] {
        assert_eq!(refused(&hww, "walletdisplayaddress", &params), error);
    }
    // A descriptor that was imported is none of the signer's, until the wallet is loaded again.
    let script = {
        let wallet = hww.wallet().unwrap();
        let public = rbw_coreutil::hex_str(key(7).pub_key().as_bytes());
        let manager = import(&wallet, &format!("wpkh({public})"), (0, 1, 1));
        manager.get_script_pub_keys().into_iter().next().unwrap()
    };
    let (_, destination) = rbw_keys::extract_destination(&script);
    let imported = key_io::encode_destination(&destination, &params::REGTEST);
    let params = format!("[{imported:?}]");
    assert_eq!(
        refused(&hww, "walletdisplayaddress", &params),
        "-1: There is no ScriptPubKeyManager for this address"
    );
    assert!(device.asked().is_empty());
    hww.stop();
    let hww = process(&fixture, "w");
    done(&hww, "loadwallet", r#"["w"]"#);
    device.says(
        "displayaddress",
        line(format!(r#"{{"address":{imported:?}}}"#)),
    );
    done(&hww, "walletdisplayaddress", &params);
    let log = fixture.lines.public();
    for text in [&address, &imported, &other] {
        assert!(!log.contains(text.as_str()), "{text}");
    }
    assert!(!log.contains("button") && !log.contains("wrong_address"));
    // A wallet without a signer.
    let plain = process(&fixture, "plain");
    done(&plain, "createwallet", r#"["plain"]"#);
    let own = string(&plain, "getnewaddress", "[]");
    assert_eq!(
        refused(&plain, "walletdisplayaddress", &format!("[{own:?}]")),
        "-1: There is no ScriptPubKeyManager for this address"
    );
}

/// `core:test/functional/wallet_signer.py:166-246`.
#[test]
fn the_signer_signs() {
    let fixture = fixture();
    let device = Device::plug(&fixture);
    let hww = wallet(&fixture, 3);
    device.asked();
    let to = foreign_address(9);

    let funded = done(
        &hww,
        "walletcreatefundedpsbt",
        &format!(r#"[[],[{{{to:?}:0.1}}]]"#),
    );
    let psbt = st(&funded, "psbt");
    let unsigned = done(&hww, "walletprocesspsbt", &format!("[{psbt:?},false]"));
    assert_eq!(js(&unsigned, "complete"), "false");
    assert!(device.asked().is_empty());
    let processed = done(&hww, "walletprocesspsbt", &format!("[{psbt:?}]"));
    assert_eq!(js(&processed, "complete"), "true");
    assert!(!st(&processed, "hex").is_empty());
    // Once for all four managers: the others find it signed.
    assert_eq!(device.calls(), ["enumerate", "signtx"]);
    // The caller gets the version that it gave (`spec/03a` WK-809).
    let version = |psbt: &str| decode_base64_psbt(psbt).unwrap().version();
    assert_eq!(version(&psbt), PsbtVersion::V2);
    assert_eq!(version(&st(&processed, "psbt")), PsbtVersion::V2);
    let old = done(
        &hww,
        "walletcreatefundedpsbt",
        &format!(r#"[[],[{{{to:?}:0.1}}],0,{{}},true,null,0]"#),
    );
    let old = done(
        &hww,
        "walletprocesspsbt",
        &format!("[{:?}]", st(&old, "psbt")),
    );
    assert_eq!(js(&old, "complete"), "true");
    assert_eq!(version(&st(&old, "psbt")), PsbtVersion::V0);
    assert_eq!(device.calls(), ["enumerate", "signtx"]);
    // One that is signed is not signed again.
    let again = st(&processed, "psbt");
    let again = done(&hww, "walletprocesspsbt", &format!("[{again:?}]"));
    assert_eq!(js(&again, "complete"), "true");
    assert!(device.asked().is_empty());
    // Without the final scripts, which are the wallet's to make. Each of the managers asks.
    let partly = done(
        &hww,
        "walletprocesspsbt",
        &format!(r#"[{psbt:?},true,"DEFAULT",true,false]"#),
    );
    assert_eq!(js(&partly, "complete"), "false");
    assert_eq!(device.calls(), ["enumerate", "signtx"].repeat(4));

    for params in [
        format!(r#"[{{{to:?}:0.1}},null,"unset",null,{{"add_to_wallet":false}}]"#),
        format!(r#"[{{{to:?}:0.1}},null,"unset",null,{{"psbt":true}}]"#),
    ] {
        let result = done(&hww, "send", &params);
        assert_eq!(js(&result, "complete"), "true");
        assert!(fixture.chain.mempool().is_empty());
    }
    assert_eq!(device.calls(), ["enumerate", "signtx"].repeat(2));
    let result = done(&hww, "send", &format!(r#"[{{{to:?}:0.1}}]"#));
    assert_eq!(js(&result, "complete"), "true");
    let txid = st(&result, "txid");
    assert_eq!(device.calls(), ["enumerate", "signtx"]);
    assert_eq!(fixture.chain.mempool()[0].txid().to_string(), txid);

    let bumped = done(
        &hww,
        "psbtbumpfee",
        &format!(r#"[{txid:?},{{"fee_rate":40}}]"#),
    );
    assert!(!st(&bumped, "psbt").is_empty());
    assert!(device.asked().is_empty());
    device.says("signtx", line(r#"{"error":"no"}"#));
    assert_eq!(
        refused(&hww, "bumpfee", &format!(r#"[{txid:?},{{"fee_rate":40}}]"#)),
        "-4: Transaction incomplete. Try psbtbumpfee instead."
    );
    device.says("signtx", line("nonsense"));
    assert_eq!(
        refused(&hww, "bumpfee", &format!(r#"[{txid:?},{{"fee_rate":40}}]"#)),
        "-1: Unable to parse JSON: nonsense"
    );
    device.behaves();
    device.asked();
    let bumped = done(&hww, "bumpfee", &format!(r#"[{txid:?},{{"fee_rate":40}}]"#));
    assert_eq!(device.calls(), ["enumerate", "signtx"]);
    assert_ne!(st(&bumped, "txid"), txid);

    let all = done(&hww, "sendall", &format!("[[{to:?}]]"));
    assert_eq!(js(&all, "complete"), "true");
    assert_eq!(device.calls(), ["enumerate", "signtx"]);
    assert!(!fixture.lines.public().contains("cHNi"));
}

/// `spec/03b` WT-609: `-maxtxfee` is checked before anything is signed. What is above it is refused, and the signer is
/// never asked.
#[test]
fn nothing_above_maxtxfee_is_signed() {
    let fixture = fixture();
    let device = Device::plug(&fixture);
    let hww = wallet_of(&fixture, 3, &[("-maxtxfee", "0.001")]);
    device.asked();
    let to = foreign_address(9);

    // Under the limit the signer signs.
    let result = done(&hww, "send", &format!(r#"[{{{to:?}:0.1}}]"#));
    assert_eq!(js(&result, "complete"), "true");
    assert_eq!(device.calls(), ["enumerate", "signtx"]);
    let txid = st(&result, "txid");

    // At 1000 sat/vB each of these pays more than 0.001.
    for (method, params) in [
        ("send", format!(r#"[{{{to:?}:0.1}},null,"unset",1000]"#)),
        ("sendall", format!(r#"[[{to:?}],null,"unset",1000]"#)),
    ] {
        let error = refused(&hww, method, &params);
        assert!(error.ends_with(MAX_FEE_EXCEEDED), "{method}: {error}");
    }
    let error = refused(
        &hww,
        "bumpfee",
        &format!(r#"[{txid:?},{{"fee_rate":1000}}]"#),
    );
    assert!(
        error.contains("is too high (cannot be higher than -maxtxfee 0.001)"),
        "{error}"
    );
    assert!(device.asked().is_empty());
    assert_eq!(fixture.chain.mempool().len(), 1);

    // `CreateTransaction` with a signature, as `sendtoaddress` and `sendmany` call it: the keys of this wallet are at
    // the signer, so where signing is tried it fails. Under the limit it is tried; above it, it is not.
    let wallet = hww.wallet().unwrap();
    let create = |rate: i64| {
        wallet.lock_and(|st, state| {
            let mut control = CoinControl::new(&st.args);
            control.fee_rate = Some(FeeRate::from_sat_per_kvb(rate));
            let recipient = Recipient {
                destination: extract_destination(&foreign(9)).1,
                amount: COIN / 10,
                subtract_fee: false,
            };
            match create_transaction(st, state, &[recipient], None, &control, true) {
                Err(SpendError::Refused(text)) => text,
                _ => panic!("a transaction at {rate} sat/kvB"),
            }
        })
    };
    assert_eq!(create(20_000), "Signing transaction failed");
    assert_eq!(create(1_000_000), MAX_FEE_EXCEEDED);
    assert!(device.asked().is_empty());
}

/// Whatever a signer says: nothing is sent, and the log has none of it.
#[test]
fn what_a_signer_does_not_sign() {
    let fixture = fixture();
    let device = Device::plug(&fixture);
    let hww = wallet(&fixture, 1);
    let spent: Transaction = {
        let payment = tx(&[], &[(COIN, foreign(4))]);
        tx(&[out(&payment, 0)], &[(COIN / 2, foreign(5))])
    };
    let other = PartiallySignedTransaction::new(&spent, PsbtVersion::V2);
    let huge = format!(r#"{{"psbt":"{}"}}"#, "A".repeat(8 * 1024 * 1024));
    let deep = format!("{}{}", "[".repeat(500), "]".repeat(500));
    let failed = "-25: External signer failed to sign";
    for (answer, why) in [
        (line(signed(&other)), "Signer returned another transaction"),
        (line("{}"), "Unexpected result from signer"),
        (line("[]"), "Unexpected result from signer"),
        (line("null"), "Unexpected result from signer"),
        (line("5"), "Unexpected result from signer"),
        (line(deep), "Unexpected result from signer"),
        (line(r#"{"psbt":5}"#), "Unexpected result from signer"),
        (
            line(r#"{"psbt":{"psbt":""}}"#),
            "Unexpected result from signer",
        ),
        (line(r#"{"psbt":""}"#), "TX decode failed"),
        (line(r#"{"psbt":"secret answer"}"#), "TX decode failed"),
        (line(r#"{"psbt":"\u0000"}"#), "TX decode failed"),
        (line(huge), "TX decode failed"),
        (
            line(r#"{"error":"secret answer"}"#),
            "Signer returned an error",
        ),
    ] {
        device.says("signtx", answer);
        fixture.lines.clear();
        assert_eq!(send(&hww), failed, "{why}");
        assert_eq!(fixture.lines.count(&format!("Failed to sign: {why}")), 1);
        assert!(!fixture.lines.public().contains("secret answer"));
    }
    for (name, answer, error) in [
        (
            "signtx",
            line("secret answer"),
            "-1: Unable to parse JSON: secret answer",
        ),
        (
            "signtx",
            line(b"\xc3".as_slice()),
            "-1: Unable to parse JSON: \u{fffd}",
        ),
        (
            "signtx",
            line("[".repeat(100_000)),
            "-1: Unable to parse JSON: [",
        ),
        ("signtx", line(""), "-1: Unable to parse JSON: "),
        (
            "signtx",
            Answer::Failed(b"RunCommandParseJSON error: process(signer --stdin) returned 1: \n"),
            "-1: RunCommandParseJSON error: process(signer --stdin) returned 1: \n",
        ),
        (
            "signtx",
            Answer::Gone,
            "-1: The external signer cannot be reached",
        ),
        (
            "enumerate",
            line("secret answer"),
            "-1: Unable to parse JSON: secret answer",
        ),
    ] {
        device.says(name, answer);
        let given = send(&hww);
        assert!(given.starts_with(error), "{error}");
    }
    device.behaves();
    for (answer, why) in [
        (line("[]"), "No external signers found"),
        (
            line(TWO),
            "More than one external signer found. Please connect only one at a time.",
        ),
    ] {
        device.says("enumerate", answer);
        fixture.lines.clear();
        assert_eq!(send(&hww), "-25: External signer not found");
        assert_eq!(fixture.lines.count(why), 1);
    }
    // Another signer than the one the keys are of is asked for nothing.
    device.behaves();
    device.asked();
    device.says("enumerate", line(ONE.replace("00000001", "00000002")));
    assert_eq!(send(&hww), failed);
    assert_eq!(device.calls(), ["enumerate"]);

    // One that signs with nothing: the transaction is not complete, and is given as it is.
    device.behaves();
    device.asked();
    let honest = {
        assert!(send(&hww).contains(r#""complete":true"#));
        let sent = fixture.chain.mempool().len();
        let Some(Request::SignTransaction { psbt, .. }) = device.asked().pop() else {
            panic!("the signer was not asked");
        };
        (sent, psbt)
    };
    assert_eq!(honest.0, 1);
    let text = json(&encode_psbt(&decode_raw_psbt(&honest.1).unwrap()).unwrap());
    device.says("signtx", line(format!(r#"{{"psbt":{text}}}"#)));
    // It is the PSBT of another transaction by now.
    assert_eq!(send(&hww), failed);
    let result = done(&hww, "walletprocesspsbt", &format!("[{text}]"));
    assert_eq!(js(&result, "complete"), "false");
    assert_eq!(fixture.chain.mempool().len(), 1);

    // The conformance build takes any: Core's test has a signer that always answers with the same.
    fixture.host.any_transaction.store(true, Ordering::Relaxed);
    let result = send(&hww);
    assert!(result.contains(r#""complete":false"#), "{result}");
    assert_eq!(fixture.chain.mempool().len(), 1);
}

/// A signature that is wrong completes nothing.
#[test]
fn a_signature_is_looked_at() {
    let fixture = fixture();
    let device = Device::plug(&fixture);
    let hww = wallet(&fixture, 1);
    let to = foreign_address(9);
    let funded = done(
        &hww,
        "walletcreatefundedpsbt",
        &format!(r#"[[],[{{{to:?}:0.1}}]]"#),
    );
    let psbt = st(&funded, "psbt");
    device.asked();
    done(&hww, "walletprocesspsbt", &format!("[{psbt:?}]"));
    let Some(Request::SignTransaction { psbt: given, .. }) = device.asked().pop() else {
        panic!("the signer was not asked");
    };
    let mut wrong = device.sign(&given);
    for input in &mut wrong.inputs {
        for pair in input.partial_sigs.values_mut() {
            let last = pair.signature.len() - 2;
            pair.signature[last] ^= 1;
        }
        for byte in &mut input.tap_key_sig {
            *byte ^= 1;
        }
    }
    device.says("signtx", line(signed(&wrong)));
    let result = done(&hww, "walletprocesspsbt", &format!("[{psbt:?}]"));
    assert_eq!(js(&result, "complete"), "false");
    assert!(result.find_value("hex").is_null());
}

/// `core:src/wallet/export.cpp:47-86`: the copy has the flag too, and is made as a wallet is made.
#[test]
fn an_export_asks_the_signer() {
    let fixture = fixture();
    let device = Device::plug(&fixture);
    let hww = wallet(&fixture, 1);
    device.asked();
    let file = fixture.dir.path().join("exported.dat");
    let shown = file.to_str().unwrap().to_owned();
    assert_eq!(
        text(&hww, "exportwatchonlywallet", &format!("[{shown:?}]")),
        format!(r#"{{"exported_file":{shown:?}}}"#)
    );
    assert_eq!(device.calls(), ["enumerate", "getdescriptors"]);
    let copy = fixture.restoring("copy");
    done(&copy, "restorewallet", &format!(r#"["copy",{shown:?}]"#));
    assert_eq!(
        js(&done(&copy, "getwalletinfo", "[]"), "external_signer"),
        "true"
    );
    assert_eq!(len_of(&copy), len_of(&hww));

    device.says("enumerate", line("[]"));
    let params = format!("[\"{shown}.2\"]");
    assert_eq!(
        refused(&hww, "exportwatchonlywallet", &params),
        "-1: No external signers found"
    );
    assert!(!std::path::Path::new(&format!("{shown}.2")).exists());
}
