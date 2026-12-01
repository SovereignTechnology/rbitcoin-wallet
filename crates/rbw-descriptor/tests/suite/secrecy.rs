//! Nothing the crate can print by itself holds key material, a script or a descriptor: no `Debug`, no `Display`, no panic
//! message. The one exception is the error text of the parser, which is Core's and can quote what was parsed.

use std::collections::BTreeSet;
use std::fmt::Debug;
use std::panic::{AssertUnwindSafe, catch_unwind};

use rbw_coreutil::hex_str;
use rbw_descriptor::{
    CacheMismatch, ControlBlock, Descriptor, DescriptorCache, DummySigningProvider, ExtPubKeySet,
    FlatSigningProvider, HidingSigningProvider, MultiSigningProvider, OutputType, TaprootBuilder,
    infer_descriptor, infer_taproot_tree, parse,
};
use rbw_keys::Key;
use rbw_keys::key_io::{decode_ext_key, decode_ext_pub_key, encode_ext_key, encode_secret};
use rbw_keys::params::MAIN;

use crate::material::{ext_key, key, parse_one, pub_hex, wif, x_only, xprv, xpub};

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

/// Every key the tests use, in every form.
fn needles() -> Needles {
    let mut needles = Needles::new();
    for n in 1..=4 {
        let extended = ext_key(n);
        needles = needles
            .bytes(key(n).expose_secret())
            .bytes(key(n).pub_key().as_bytes())
            .bytes(extended.key.expose_secret())
            .bytes(&extended.chain_code.0)
            .bytes(extended.neuter().pub_key.as_bytes())
            .text(&wif(n))
            .text(&xprv(n))
            .text(&xpub(n));
    }
    needles
}

fn descriptor_text() -> String {
    format!(
        "tr({},{{pk({}/1h/*),sortedmulti_a(1,{},musig({},{}))}})",
        wif(1),
        xprv(1),
        wif(2),
        pub_hex(3),
        xpub(4),
    )
}

#[test]
fn debug_output() {
    let needles = needles();
    let (descriptor, keys) = parse_one(&descriptor_text());
    needles.hidden_by(&descriptor, "Descriptor");
    needles.hidden_by(&vec![descriptor.clone()], "a list of Descriptor");
    needles.hidden_by(&keys, "FlatSigningProvider");
    for text in [
        descriptor.to_string(),
        descriptor.to_compat_string(),
        descriptor.to_canonical_string(),
        descriptor.to_normalized_string(&keys, None).unwrap(),
    ] {
        needles.hidden_by(&text, "a text");
    }
    needles.hidden_by(&descriptor.to_private_string(&keys), "PrivateString");

    let mut out = FlatSigningProvider::new();
    let mut cache = DescriptorCache::new();
    let scripts = descriptor
        .expand(3, &keys, &mut out, Some(&mut cache))
        .unwrap();
    descriptor.expand_private(3, &keys, &mut out);
    let needles = scripts
        .iter()
        .fold(needles, |needles, script| needles.bytes(script.as_bytes()));
    needles.hidden_by(&scripts, "scripts");
    needles.hidden_by(&out, "FlatSigningProvider");
    let mut nested = FlatSigningProvider::new();
    let (sh, _) = parse_one(&format!("sh(wpkh({}))", wif(3)));
    let inner = sh.expand(0, &keys, &mut nested, None).unwrap();
    let needles = needles.bytes(inner[0].as_bytes());
    needles.hidden_by(&nested.scripts, "the scripts of FlatSigningProvider");
    needles.hidden_by(&cache, "DescriptorCache");
    for builder in out.tr_trees.values() {
        needles.hidden_by(builder, "TaprootBuilder");
        let data = builder.spend_data().unwrap();
        needles.hidden_by(&data, "TaprootSpendData");
        needles.hidden_by(&data.scripts, "the scripts of TaprootSpendData");
        needles.hidden_by(&builder.tree_tuples(), "the leaves of TaprootBuilder");
        needles.hidden_by(
            &data.scripts.values().flatten().collect::<Vec<_>>(),
            "ControlBlock",
        );
    }
    let data = out.tr_trees.values().next().unwrap().spend_data().unwrap();
    let output = out.tr_trees.keys().next().unwrap();
    needles.hidden_by(&infer_taproot_tree(&data, output), "TaprootLeaf");
    let inferred = infer_descriptor(&scripts[0], &out, &MAIN);
    needles.hidden_by(&inferred, "an inferred Descriptor");
    needles.hidden_by(
        &HidingSigningProvider::new(&out, false, false),
        "HidingSigningProvider",
    );
    let mut multi = MultiSigningProvider::new();
    multi.add_provider(Box::new(out.clone()));
    needles.hidden_by(&multi, "MultiSigningProvider");
    needles.hidden_by(&DummySigningProvider, "DummySigningProvider");
    let mut pub_keys = BTreeSet::new();
    let mut ext_pub_keys = ExtPubKeySet::new();
    descriptor.pub_keys(&mut pub_keys, &mut ext_pub_keys);
    assert!(!pub_keys.is_empty() && !ext_pub_keys.as_slice().is_empty());
    needles.hidden_by(&pub_keys, "a set of PubKey");
    needles.hidden_by(&ext_pub_keys, "ExtPubKeySet");
    needles.hidden_by(&descriptor.output_type(), "OutputType");
    assert_eq!(format!("{descriptor:?}"), "Descriptor(<redacted>)");
    assert_eq!(format!("{cache:#?}"), "DescriptorCache(<redacted>)");
    assert_eq!(
        format!("{:?}", ControlBlock(vec![0xab; 33])),
        "ControlBlock(<redacted>)"
    );
}

#[test]
fn debug_output_of_miniscript() {
    let needles = needles();
    let (descriptor, keys) = parse_one(&format!(
        "wsh(andor(pk({}),older(5),thresh(1,pk({}),a:pkh({}/1h/*))))",
        wif(1),
        pub_hex(2),
        xprv(3),
    ));
    needles.hidden_by(&descriptor, "Descriptor");
    needles.hidden_by(&descriptor.to_private_string(&keys), "PrivateString");
    let mut out = FlatSigningProvider::new();
    let scripts = descriptor.expand(3, &keys, &mut out, None).unwrap();
    let needles = needles.bytes(scripts[0].as_bytes());
    let inferred = infer_descriptor(&scripts[0], &out, &MAIN);
    assert!(inferred.to_string().expose().starts_with("wsh(andor("));
    needles.hidden_by(&inferred, "an inferred Descriptor");
    needles.hidden_by(&out, "FlatSigningProvider");
    assert_eq!(format!("{descriptor:?}"), "Descriptor(<redacted>)");
}

#[test]
fn parse_errors() {
    let needles = needles();
    let good = descriptor_text();
    for text in [
        // The quoted input is a key in most of these.
        format!("pk({}x)", wif(1)),
        format!("wpkh({}z/0)", xprv(1)),
        format!("pk({} )", wif(2)),
        format!("tr({}", xprv(3)),
        format!("{good}#00000000"),
        format!("multi({},{})", wif(1), wif(2)),
        format!("pk([{}]{})", wif(1), wif(2)),
        format!("pk({}/{})", xpub(1), wif(2)),
        format!("raw({})", wif(1)),
        format!("addr({})", xprv(1)),
        format!("wsh(and_v(v:pk({}),older(0)))", wif(1)),
        format!("wsh(and_v(v:pk({}x),older(1)))", wif(1)),
        format!("wsh(and_v(v:pk({0}),pk({0})))", wif(1)),
    ] {
        let mut keys = FlatSigningProvider::new();
        let error = parse(&text, &MAIN, &mut keys, false).unwrap_err();
        needles.hidden_by(&error, "ParseError");
        needles.hidden_by(&keys, "the keys of a text that does not parse");
    }
    // The text itself is Core's, with the key in it.
    let text = format!("pk({}x)", wif(1));
    let error = parse(&text, &MAIN, &mut FlatSigningProvider::new(), false).unwrap_err();
    assert!(error.message().contains(&wif(1)));
    assert_eq!(format!("{error:?}"), "Invalid(<redacted>)");

    for error in [
        CacheMismatch::Parent,
        CacheMismatch::Derived,
        CacheMismatch::LastHardened,
    ] {
        needles.absent_from(&error.to_string(), "CacheMismatch");
        needles.hidden_by(&error, "CacheMismatch");
    }
    for output_type in OutputType::ALL {
        needles.absent_from(output_type.name(), "OutputType");
    }
}

fn failed(descriptor: Descriptor) -> Result<(), Box<Descriptor>> {
    Err(Box::new(descriptor))
}

#[test]
fn panic_messages() {
    // The crate does not panic (`no_input_panics`). A caller's failed assertion or `unwrap` prints `Debug`.
    let needles = needles();
    let (descriptor, keys) = parse_one(&descriptor_text());
    let message = |run: &dyn Fn()| {
        let payload = catch_unwind(AssertUnwindSafe(run)).expect_err("a panic");
        payload
            .downcast_ref::<String>()
            .cloned()
            .expect("a text message")
    };
    let failing = format!("pk({}x)", wif(1));
    needles.absent_from(
        &message(&|| {
            parse(&failing, &MAIN, &mut FlatSigningProvider::new(), false).unwrap();
        }),
        "unwrap of a ParseError",
    );
    needles.absent_from(
        &message(&|| {
            failed(descriptor.clone()).unwrap();
        }),
        "unwrap of a Descriptor",
    );
    needles.absent_from(
        &message(&|| {
            assert_eq!(descriptor.to_string(), descriptor.to_compat_string());
        }),
        "assert_eq of texts",
    );
    needles.absent_from(
        &message(&|| {
            assert_eq!(
                descriptor.to_private_string(&keys),
                descriptor.to_private_string(&FlatSigningProvider::new())
            );
        }),
        "assert_eq of PrivateString",
    );
    needles.absent_from(
        &message(&|| {
            let mut builder = TaprootBuilder::new();
            builder.add(0, key(1).pub_key().as_bytes(), 0xc0, true);
            builder.finalize(&x_only(2)).unwrap();
            assert_eq!(builder, TaprootBuilder::new());
        }),
        "assert_eq of TaprootBuilder",
    );
}

/// The wrapper is redacted without exception, also around what is no key.
#[test]
fn needles_are_found_where_they_are() {
    // A check of the check.
    let needles = needles();
    let shown = |text: String| {
        catch_unwind(AssertUnwindSafe(|| needles.absent_from(&text, "a text"))).is_err()
    };
    assert!(shown(xpub(1)));
    assert!(shown(encode_secret(&key(2), &MAIN).expose().to_owned()));
    assert!(shown(
        encode_ext_key(&ext_key(3), &MAIN).expose().to_owned()
    ));
    assert!(shown(pub_hex(4)));
    assert!(!shown("Descriptor(<redacted>)".to_owned()));
    // The texts are what they stand for.
    assert!(decode_ext_key(xprv(1), &MAIN).is_some());
    assert!(decode_ext_pub_key(xpub(1), &MAIN).is_some());
    assert!(Key::from_slice(key(1).expose_secret(), true) == Some(key(1)));
}
