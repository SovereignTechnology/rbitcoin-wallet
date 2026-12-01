//! `addhdkey` and `derivehdkey`: `core:test/functional/wallet_derivehdkey.py`, and what `core:test/functional/wallet_hd.py` has of
//! them.

use rbw_json::Value;
use rbw_keys::{ExtKey, key_io, params};

use super::{Fixture, at, call, done, js, json, len, refused, st, string, with_checksum};
use crate::process::Process;

/// A process whose wallet was made with these arguments after the name.
fn made(fixture: &Fixture, name: &str, arguments: &str) -> Process {
    let process = fixture.process_with(fixture.config_of(name));
    done(&process, "createwallet", &format!("[{name:?}{arguments}]"));
    process
}

fn blank(fixture: &Fixture, name: &str) -> Process {
    made(fixture, name, ",false,true")
}

fn xpub(process: &Process, params: &str) -> String {
    st(&done(process, "addhdkey", params), "xpub")
}

fn derived(process: &Process, path: &str, options: &str) -> Value {
    done(process, "derivehdkey", &format!("[{path:?},{options}]"))
}

fn members(value: &Value) -> Vec<String> {
    value
        .get_keys()
        .unwrap()
        .iter()
        .map(|key| String::from_utf8_lossy(key).into_owned())
        .collect()
}

/// The descriptor of the addresses of the old kind that are given out.
fn legacy(process: &Process) -> String {
    let listed = done(process, "listdescriptors", "[]");
    (0..len(at(&listed, "descriptors")))
        .map(|index| format!("descriptors.{index}"))
        .filter(|one| {
            js(&listed, &format!("{one}.active")) == "true"
                && js(&listed, &format!("{one}.internal")) == "false"
        })
        .map(|one| st(&listed, &format!("{one}.desc")))
        .find(|text| text.starts_with("pkh"))
        .unwrap()
}

const LOCKED: &str = "-13: Error: Please enter the wallet passphrase with walletpassphrase first.";

/// `test_basic_derivehdkey` (`core:test/functional/wallet_derivehdkey.py:31-109`).
#[test]
fn what_is_derived() {
    let fixture = Fixture::new();
    let process = blank(&fixture, "basic");
    for path in ["m", "m/87/0/0", ""] {
        assert_eq!(
            refused(&process, "derivehdkey", &format!("[{path:?}]")),
            "-8: Derivation path requires at least one hardened step"
        );
    }
    for path in [
        "m/2147483648",
        "m/2147483648h",
        "m/2147483648'",
        "m//0h",
        "x",
    ] {
        assert_eq!(
            refused(&process, "derivehdkey", &format!("[{path:?}]")),
            "-8: Invalid BIP32 keypath"
        );
    }
    assert_eq!(
        refused(&process, "derivehdkey", r#"["m/87h"]"#),
        "-5: No active or unused(KEY) descriptor found"
    );
    let root = xpub(&process, "[]");
    let info = done(&process, "derivehdkey", r#"["m/87h"]"#);
    assert_eq!(members(&info), ["origin", "xpub"]);
    let fingerprint = st(&done(&process, "derivehdkey", r#"["m/87'/0h"]"#), "origin");
    assert_eq!(&fingerprint[9..], "/87h/0h]");
    assert_eq!(st(&info, "origin"), format!("{}/87h]", &fingerprint[..9]));
    let too_deep = format!("m{}", "/0h".repeat(256));
    assert_eq!(
        refused(&process, "derivehdkey", &format!("[{too_deep:?}]")),
        "-8: Unable to derive HD key at the requested path"
    );
    // One less than that is what there can be.
    let deepest = format!("m{}", "/0h".repeat(255));
    derived(&process, &deepest, "{}");

    let public = derived(&process, "m/87h/0h/0h/0", "{}");
    let private = derived(&process, "m/87h/0h/0h/0", r#"{"private":true}"#);
    assert_eq!(members(&private), ["origin", "xpub", "xprv"]);
    assert_eq!(st(&private, "xpub"), st(&public, "xpub"));
    // It is the key the wallet says it has.
    let keys = done(&process, "gethdkeys", r#"[{"private":true}]"#);
    assert_eq!(st(&keys, "0.xpub"), root);
    let master = key_io::decode_ext_key(st(&keys, "0.xprv"), &params::REGTEST).unwrap();
    let path = [0x8000_0057, 0x8000_0000, 0x8000_0000, 0];
    let (child, _) = rbw_keys::derive_ext_key(&master, &path).unwrap();
    assert_eq!(
        st(&private, "xprv"),
        key_io::encode_ext_key(&child, &params::REGTEST).expose()
    );
    // What is wrong with the options.
    let params = |options: &str| format!(r#"["m/87h",{options}]"#);
    for options in [r#"{"private":1}"#, r#"{"private":null}"#, r#"{"hdkey":1}"#] {
        assert!(refused(&process, "derivehdkey", &params(options)).starts_with("-3: "));
    }

    done(&process, "encryptwallet", r#"["pass"]"#);
    assert_eq!(refused(&process, "derivehdkey", r#"["m/87h"]"#), LOCKED);
    assert_eq!(
        refused(
            &process,
            "derivehdkey",
            r#"["m/87h/0h/0h/0",{"private":true}]"#
        ),
        LOCKED
    );
    assert_eq!(refused(&process, "addhdkey", "[]"), LOCKED);
    // The path is looked at before that.
    assert_eq!(
        refused(&process, "derivehdkey", r#"["m"]"#),
        "-8: Derivation path requires at least one hardened step"
    );
    done(&process, "walletpassphrase", r#"["pass",1000]"#);
    assert_eq!(
        json(&done(&process, "derivehdkey", r#"["m/87h"]"#)),
        json(&info)
    );
    assert_eq!(
        json(&derived(&process, "m/87h/0h/0h/0", r#"{"private":true}"#)),
        json(&private)
    );
    // A key that is added now is encrypted.
    let second = xpub(&process, "[]");
    derived(&process, "m/1h", &format!(r#"{{"hdkey":{second:?}}}"#));
    done(&process, "walletlock", "[]");
    done(&process, "unloadwallet", r#"["basic"]"#);
    done(&process, "loadwallet", r#"["basic"]"#);
    done(&process, "walletpassphrase", r#"["pass",1000]"#);
    let keys = done(&process, "gethdkeys", r#"[{"private":true}]"#);
    assert_eq!(len(&keys), 2);
}

/// `test_multiple_unused_keys`, `test_active_descriptor`, `test_noprivs_blank` and `test_compare`
/// (`core:test/functional/wallet_derivehdkey.py:111-158`, `:189-231`).
#[test]
fn which_key_it_is() {
    let fixture = Fixture::new();
    let process = blank(&fixture, "multiple_unused_keys");
    let first = xpub(&process, "[]");
    let second = xpub(&process, "[]");
    assert_eq!(
        refused(&process, "derivehdkey", r#"["m/87h"]"#),
        "-5: Unable to determine which HD key to use. Please specify with 'hdkey'"
    );
    let of = |key: &str| {
        st(
            &derived(&process, "m/87h", &format!(r#"{{"hdkey":{key:?}}}"#)),
            "xpub",
        )
    };
    assert_ne!(of(&first), of(&second));
    assert_eq!(
        refused(&process, "derivehdkey", r#"["m/87h",{"hdkey":"bad"}]"#),
        "-5: Unable to parse HD key. Please provide a valid xpub"
    );
    // One the wallet does not know.
    let other = ExtKey::from_seed(&[8; 32]).unwrap();
    let other = key_io::encode_ext_pub_key(&other.neuter(), &params::REGTEST).unwrap();
    assert_eq!(
        refused(
            &process,
            "derivehdkey",
            &format!(r#"["m/87h",{{"hdkey":{:?}}}]"#, other.expose())
        ),
        "-5: HD key is not used by an active or unused(KEY) descriptor"
    );

    let process = made(&fixture, "active_descriptor", "");
    let info = derived(&process, "m/44h/1h/0h", "{}");
    let active = st(
        &done(&process, "gethdkeys", r#"[{"active_only":true}]"#),
        "0.xpub",
    );
    assert_eq!(
        json(&derived(
            &process,
            "m/44h/1h/0h",
            &format!(r#"{{"hdkey":{active:?}}}"#)
        )),
        json(&info)
    );
    let text = legacy(&process);
    assert!(text.contains(&st(&info, "origin")) && text.contains(&st(&info, "xpub")));
    // An unused key comes first.
    let added = xpub(&process, "[]");
    assert_eq!(
        json(&derived(
            &process,
            "m/87h",
            &format!(r#"{{"hdkey":{added:?}}}"#)
        )),
        json(&derived(&process, "m/87h", "{}"))
    );

    let process = made(&fixture, "noprivs", ",true");
    assert_eq!(
        refused(&process, "derivehdkey", r#"["m/87h"]"#),
        "-4: derivehdkey is not available for watch-only wallets"
    );

    // The key of the descriptor that is made of it.
    let process = blank(&fixture, "w1");
    let master = xpub(&process, "[]");
    let info = derived(&process, "m/44h/1h/0h", "{}");
    done(
        &process,
        "createwalletdescriptor",
        &format!(r#"["legacy",{{"hdkey":{master:?}}}]"#),
    );
    let text = legacy(&process);
    assert!(text.contains(&st(&info, "origin")) && text.contains(&st(&info, "xpub")));
}

/// `test_inactive_descriptor` (`core:test/functional/wallet_derivehdkey.py:160-187`), and two active keys.
#[test]
fn active_and_not() {
    let fixture = Fixture::new();
    let process = blank(&fixture, "inactive_descriptor");
    let descriptor = |seed: u8| {
        let master = ExtKey::from_seed(&[seed; 32]).unwrap();
        let text = key_io::encode_ext_key(&master, &params::REGTEST);
        with_checksum(&format!("pkh({}/44h/1h/0h/0/*)", text.expose()))
    };
    let import = |seed: u8, active: bool, internal: bool| {
        let request = format!(
            r#"[[{{"desc":{:?},"range":[0,9],"timestamp":"now","internal":{internal},"active":{active}}}]]"#,
            descriptor(seed)
        );
        let result = done(&process, "importdescriptors", &request);
        assert_eq!(js(&result, "0.success"), "true");
    };
    import(6, true, false);
    let key = st(
        &done(&process, "gethdkeys", r#"[{"active_only":true}]"#),
        "0.xpub",
    );
    let options = format!(r#"{{"hdkey":{key:?}}}"#);
    derived(&process, "m/87h", &options);
    import(7, true, true);
    assert_eq!(
        refused(&process, "derivehdkey", r#"["m/87h"]"#),
        "-5: Unable to determine which HD key to use from active descriptors. Please specify with 'hdkey'"
    );
    import(6, false, false);
    assert_eq!(
        refused(&process, "derivehdkey", &format!(r#"["m/87h",{options}]"#)),
        "-5: HD key is not used by an active or unused(KEY) descriptor"
    );
    derived(&process, "m/87h", "{}");
}

/// A key the wallet has no private key of.
#[test]
fn a_key_that_is_not_known() {
    let fixture = Fixture::new();
    let process = blank(&fixture, "w");
    let seed = |seed: u8| ExtKey::from_seed(&[seed; 32]).unwrap();
    let public = |n: u8| key_io::encode_ext_pub_key(&seed(n).neuter(), &params::REGTEST).unwrap();
    let text = with_checksum(&format!(
        "wsh(multi(1,{}/*,{}/*))",
        key_io::encode_ext_key(&seed(6), &params::REGTEST).expose(),
        public(7).expose()
    ));
    let result = done(
        &process,
        "importdescriptors",
        &format!(r#"[[{{"desc":{text:?},"range":[0,9],"timestamp":"now","active":true}}]]"#),
    );
    assert_eq!(js(&result, "0.success"), "true");
    let params = |n: u8| format!(r#"["m/87h",{{"hdkey":{:?}}}]"#, public(n).expose());
    done(&process, "derivehdkey", &params(6));
    assert_eq!(
        refused(&process, "derivehdkey", &params(7)),
        format!("-5: Private key for {} is not known", public(7).expose())
    );
}

/// `test_addhdkey` and `test_addhdkey_noprivs` (`core:test/functional/wallet_hd.py:30-78`).
#[test]
fn a_key_is_added() {
    let fixture = Fixture::new();
    let process = made(&fixture, "hdkey", "");
    assert_eq!(len(&done(&process, "gethdkeys", "[]")), 1);
    let added = xpub(&process, "[]");
    let keys = done(&process, "gethdkeys", "[]");
    assert_eq!(len(&keys), 2);
    let of = |keys: &Value, key: &str| {
        (0..len(keys))
            .find(|index| st(keys, &format!("{index}.xpub")) == key)
            .map(|index| at(keys, &format!("{index}.descriptors")).clone())
            .unwrap()
    };
    let descriptors = of(&keys, &added);
    assert_eq!(len(&descriptors), 1);
    assert_eq!(
        st(&descriptors, "0.desc"),
        with_checksum(&format!("unused({added})"))
    );
    assert_eq!(js(&descriptors, "0.active"), "false");

    let given = ExtKey::from_seed(&[9; 32]).unwrap();
    let private = key_io::encode_ext_key(&given, &params::REGTEST);
    let public = key_io::encode_ext_pub_key(&given.neuter(), &params::REGTEST).unwrap();
    let (private, public) = (private.expose(), public.expose());
    assert_eq!(
        refused(&process, "addhdkey", &format!("[{public:?}]")),
        "-5: Extended public key (xpub) provided, but extended private key (xprv) is required"
    );
    for text in ["", "x", "tprv"] {
        assert_eq!(
            refused(&process, "addhdkey", &format!("[{text:?}]")),
            "-5: Could not parse HD key"
        );
    }
    // Of another chain.
    let main = key_io::encode_ext_key(&given, &params::MAIN);
    assert_eq!(
        refused(&process, "addhdkey", &format!("[{:?}]", main.expose())),
        "-5: Could not parse HD key"
    );
    assert_eq!(
        json(&done(&process, "addhdkey", &format!("[{private:?}]"))),
        format!(r#"{{"xpub":{public:?}}}"#)
    );
    let keys = done(&process, "gethdkeys", "[]");
    assert_eq!(len(&keys), 3);
    assert_eq!(
        st(&of(&keys, public), "0.desc"),
        with_checksum(&format!("unused({public})"))
    );
    let listed = done(&process, "listdescriptors", "[]");
    assert!((0..len(at(&listed, "descriptors"))).any(|index| {
        st(&listed, &format!("descriptors.{index}.desc")).starts_with(&format!("unused({public})"))
    }));
    assert_eq!(
        refused(&process, "addhdkey", &format!("[{private:?}]")),
        "-4: HD key already exists"
    );
    // It is in the file.
    done(&process, "unloadwallet", r#"["hdkey"]"#);
    done(&process, "loadwallet", r#"["hdkey"]"#);
    let listed = done(&process, "gethdkeys", r#"[{"private":true}]"#);
    assert_eq!(len(&listed), 3);
    assert!((0..3).any(|index| st(&listed, &format!("{index}.xprv")) == private));
    // The addresses are still of the first key, and the wallet is as blank as it was.
    string(&process, "getnewaddress", "[]");

    let process = made(&fixture, "hdkey_noprivs", ",true");
    assert_eq!(
        refused(&process, "addhdkey", "[]"),
        "-4: addhdkey is not available for wallets without private keys"
    );
    // SE-001: no key is in a line that is for everybody.
    let lines = fixture.lines.public();
    assert!(!lines.contains(private) && !lines.contains(public) && !lines.contains(&added));
}

/// A blank wallet of the main chain gets no key, made or given.
#[test]
fn no_keys_on_main() {
    let fixture = Fixture::on(&params::MAIN);
    let process = blank(&fixture, "w");
    let given = ExtKey::from_seed(&[9; 32]).unwrap();
    let private = key_io::encode_ext_key(&given, &params::MAIN);
    for arguments in ["[]".to_owned(), format!("[{:?}]", private.expose())] {
        assert_eq!(
            refused(&process, "addhdkey", &arguments),
            "-4: Private keys are not created or imported on the main chain by this version"
        );
    }
    assert_eq!(json(&done(&process, "gethdkeys", "[]")), "[]");
    assert_eq!(
        json(at(&done(&process, "listdescriptors", "[]"), "descriptors")),
        "[]"
    );
    assert!(call(&process, "derivehdkey", r#"["m/87h"]"#).is_err());
    done(&process, "unloadwallet", r#"["w"]"#);
    done(&process, "loadwallet", r#"["w"]"#);
    assert_eq!(json(&done(&process, "gethdkeys", "[]")), "[]");
}
