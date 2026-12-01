//! Nothing the crate can print by itself holds key material: no `Debug`, no error text, no panic message.

use std::fmt::Debug;
use std::panic::{AssertUnwindSafe, catch_unwind};

use rbw_coreutil::hex_str;
use rbw_keys::bech32;
use rbw_keys::destination::WitnessUnknown;
use rbw_keys::key_io::{
    decode_destination, decode_ext_key, decode_ext_pub_key, decode_secret, encode_destination,
    encode_ext_key, encode_ext_pub_key, encode_secret,
};
use rbw_keys::params::{MAIN, REGTEST};
use rbw_keys::serialize::Reader;
use rbw_keys::sighash::{PrecomputedTransactionData, Tapscript};
use rbw_keys::solver::solve;
use rbw_keys::{
    Destination, ExtKey, Key, KeyOriginInfo, OutPoint, PubKey, Script, SecretBytes, SignError,
    Transaction, TxIn, TxOut, XOnlyPubKey, extract_destination,
};

/// What must not be seen: pieces of the values in the forms a formatter would write them in.
struct Needles(Vec<String>);

impl Needles {
    fn new() -> Self {
        Self(Vec::new())
    }

    /// Four bytes in a row as hexadecimal digits, and two as a list of numbers where both are above any length or index.
    fn bytes(mut self, bytes: &[u8]) -> Self {
        for window in bytes.windows(4) {
            let text = hex_str(window);
            self.0.push(text.to_uppercase());
            self.0.push(text);
        }
        for window in bytes.windows(2) {
            if window.iter().all(|&byte| byte >= 0x80) {
                self.0.push(format!("{}, {}", window[0], window[1]));
                self.0.push(format!("{:02x}, {:02x}", window[0], window[1]));
            }
        }
        self
    }

    /// Eight characters in a row.
    fn text(mut self, text: &str) -> Self {
        assert!(text.len() >= 8);
        for start in 0..=text.len() - 8 {
            self.0.push(text[start..start + 8].to_owned());
        }
        self
    }

    fn absent_from(&self, text: &str, what: &str) {
        // `{:#?}` writes one number a line.
        let text = text.split_whitespace().collect::<Vec<_>>().join(" ");
        for needle in &self.0 {
            assert!(
                !text.contains(needle.as_str()),
                "{what} shows a part of a key"
            );
        }
    }

    fn hidden_by<T: Debug>(&self, value: &T, what: &str) {
        self.absent_from(&format!("{value:?}"), what);
        self.absent_from(&format!("{value:#?}"), what);
        self.absent_from(&format!("{value:x?}"), what);
        self.absent_from(&format!("{:?}", Some(value)), what);
    }
}

/// Bytes without small numbers, so that a length or a count is never taken for one of them.
fn secret_bytes() -> [u8; 32] {
    let mut out = [0; 32];
    let mut value = 0x9du8;
    for byte in &mut out {
        value = value.wrapping_mul(5).wrapping_add(29) | 0x80;
        *byte = value;
    }
    out
}

struct Material {
    key: Key,
    public: PubKey,
    extended: ExtKey,
    needles: Needles,
}

fn material() -> Material {
    let secret = secret_bytes();
    let key = Key::from_slice(&secret, true).unwrap();
    let public = key.pub_key();
    let extended = ExtKey::from_seed(&secret).unwrap();
    let wif = encode_secret(&key, &MAIN);
    let xprv = encode_ext_key(&extended, &MAIN);
    let xpub = encode_ext_pub_key(&extended.neuter(), &MAIN).unwrap();
    let mut needles = Needles::new()
        .bytes(&secret)
        .bytes(public.as_bytes())
        .bytes(&public.id().0)
        .bytes(extended.key.expose_secret())
        .bytes(&extended.chain_code.0)
        .bytes(extended.neuter().pub_key.as_bytes())
        .text(wif.expose())
        .text(xprv.expose())
        .text(xpub.expose());
    for destination in destinations(&public) {
        needles = needles.text(&encode_destination(&destination, &MAIN));
    }
    Material {
        key,
        public,
        extended,
        needles,
    }
}

fn destinations(public: &PubKey) -> [Destination; 5] {
    let x_only = XOnlyPubKey::from_pub_key(public).unwrap();
    [
        Destination::pub_key_hash(public),
        Destination::witness_v0_key_hash(public),
        Destination::witness_v0_script_hash(&Script::new().data(public.as_bytes())),
        Destination::WitnessV1Taproot(x_only),
        Destination::WitnessUnknown(WitnessUnknown::new(3, x_only.0.to_vec()).unwrap()),
    ]
}

#[test]
fn the_needles_are_found_where_there_is_something() {
    let material = material();
    for text in [
        format!("{:?}", secret_bytes()),
        format!("{:#?}", secret_bytes()),
        format!("{:x?}", secret_bytes()),
        hex_str(&secret_bytes()),
        hex_str(material.public.as_bytes()).to_uppercase(),
        encode_secret(&material.key, &MAIN).expose().to_owned(),
        format!(
            "not {}",
            encode_destination(&Destination::pub_key_hash(&material.public), &MAIN)
        ),
    ] {
        assert!(
            catch_unwind(|| material.needles.absent_from(&text, "this")).is_err(),
            "the check is blind"
        );
    }
}

#[test]
fn debug() {
    let Material {
        key,
        public,
        extended,
        needles,
    } = material();
    let x_only = XOnlyPubKey::from_pub_key(&public).unwrap();
    needles.hidden_by(&key, "Key");
    needles.hidden_by(&key.key_pair(None).unwrap(), "KeyPair");
    needles.hidden_by(&key.to_der(), "SecretBytes");
    needles.hidden_by(&SecretBytes::new(secret_bytes().to_vec()), "SecretBytes");
    needles.hidden_by(&encode_secret(&key, &MAIN), "SecretString");
    needles.hidden_by(&encode_ext_key(&extended, &MAIN), "SecretString");
    needles.hidden_by(&extended, "ExtKey");
    needles.hidden_by(&extended.encode(), "SecretBytes");
    needles.hidden_by(&extended.chain_code, "ChainCode");
    needles.hidden_by(&extended.neuter(), "ExtPubKey");
    needles.hidden_by(&public, "PubKey");
    needles.hidden_by(&public.id(), "KeyId");
    needles.hidden_by(&x_only, "XOnlyPubKey");
    needles.hidden_by(&x_only.key_ids(), "KeyId");
    needles.hidden_by(
        &KeyOriginInfo {
            fingerprint: public.id().fingerprint(),
            path: vec![1],
        },
        "KeyOriginInfo",
    );
    for destination in destinations(&public) {
        needles.hidden_by(&destination, "Destination");
        let script = rbw_keys::script_for_destination(&destination);
        needles.hidden_by(&script, "Script");
        needles.hidden_by(&extract_destination(&script), "Destination");
        let address = encode_destination(&destination, &MAIN);
        needles.hidden_by(&decode_destination(&address, &MAIN), "Destination");
        if let Some(decoded) = bech32::decode(&address) {
            needles.hidden_by(&decoded, "bech32::Decoded");
        }
    }
    let script = Script::new().data(public.as_bytes());
    let transaction = Transaction {
        inputs: vec![TxIn {
            prevout: OutPoint::default(),
            script_sig: script.clone(),
            sequence: 0,
            witness: vec![public.as_bytes().to_vec()],
        }],
        outputs: vec![TxOut {
            value: 1,
            script_pub_key: script.clone(),
        }],
        ..Transaction::default()
    };
    needles.hidden_by(&transaction, "Transaction");
    needles.hidden_by(&transaction.inputs, "TxIn");
    needles.hidden_by(&transaction.outputs, "TxOut");
    let cache =
        PrecomputedTransactionData::new(&transaction, transaction.outputs.clone(), true).unwrap();
    needles.hidden_by(&cache, "PrecomputedTransactionData");
    needles.hidden_by(&Tapscript::new(secret_bytes()), "Tapscript");
    needles.hidden_by(&solve(&script).0, "TxoutType");
}

#[test]
fn error_texts() {
    let Material {
        key,
        public,
        extended,
        needles,
    } = material();
    // Key material where an address or another key is expected, and with a character too many.
    let mut texts = vec![
        encode_secret(&key, &MAIN).expose().to_owned(),
        encode_secret(&key, &REGTEST).expose().to_owned(),
        encode_ext_key(&extended, &MAIN).expose().to_owned(),
        encode_ext_pub_key(&extended.neuter(), &MAIN)
            .unwrap()
            .expose()
            .to_owned(),
        hex_str(&secret_bytes()),
        hex_str(public.as_bytes()),
    ];
    for destination in destinations(&public) {
        texts.push(encode_destination(&destination, &MAIN));
    }
    for text in &texts {
        for text in [
            text.clone(),
            format!("{text}q"),
            format!(" {text}"),
            text.replacen('1', "l", 1),
        ] {
            for params in [&MAIN, &REGTEST] {
                if let Err(error) = decode_destination(&text, params) {
                    needles.absent_from(&error.to_string(), "DestinationError");
                    needles.hidden_by(&error, "DestinationError");
                }
                needles.hidden_by(&decode_secret(&text, params), "decode_secret");
                needles.hidden_by(&decode_ext_key(&text, params), "decode_ext_key");
                needles.hidden_by(&decode_ext_pub_key(&text, params), "decode_ext_pub_key");
            }
            let (message, _) = bech32::locate_errors(&text);
            needles.absent_from(message, "locate_errors");
        }
    }
    for error in [SignError::SelfCheck, SignError::Tweak, SignError::Key] {
        needles.absent_from(&error.to_string(), "SignError");
        needles.hidden_by(&error, "SignError");
    }
    let transaction = Transaction {
        outputs: vec![TxOut {
            value: -1,
            script_pub_key: Script::new().data(public.as_bytes()),
        }],
        ..Transaction::default()
    };
    needles.absent_from(
        &transaction.value_out().unwrap_err().to_string(),
        "ValueOutOfRange",
    );
    let bytes = transaction.to_bytes();
    for len in 0..bytes.len() {
        if let Err(error) = Transaction::unserialize(&mut Reader::new(&bytes[..len]), false) {
            needles.absent_from(&error.to_string(), "DeserializeError");
            needles.hidden_by(&error, "DeserializeError");
        }
    }
}

#[test]
fn panic_messages() {
    // The crate does not panic (`no_input_panics`). A caller's failed assertion or `expect` prints `Debug`.
    let Material {
        key,
        public,
        extended,
        needles,
    } = material();
    let other = Key::from_slice(&[0x41; 32], true).unwrap();
    let message = |run: &dyn Fn()| {
        let payload = catch_unwind(AssertUnwindSafe(run)).expect_err("a panic");
        payload
            .downcast_ref::<String>()
            .cloned()
            .expect("a text message")
    };
    needles.absent_from(&message(&|| assert_eq!(key, other)), "assert_eq of keys");
    needles.absent_from(
        &message(&|| assert_eq!(public, other.pub_key())),
        "assert_eq of public keys",
    );
    needles.absent_from(
        &message(&|| assert_ne!(extended, extended.clone())),
        "assert_ne of extended keys",
    );
    needles.absent_from(
        &message(&|| {
            panic!("{:?}", extended.neuter());
        }),
        "a panic with an extended public key",
    );
    needles.absent_from(
        &message(&|| {
            let address = encode_destination(&Destination::pub_key_hash(&public), &MAIN);
            decode_destination(&address, &REGTEST).unwrap();
        }),
        "unwrap of a DestinationError",
    );
}
