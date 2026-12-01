//! Random descriptors of every form: printing and parsing again, the cache, normalizing and inferring.

use std::collections::BTreeSet;

use rbw_descriptor::{
    Descriptor, DescriptorCache, ExtPubKeySet, FlatSigningProvider, infer_descriptor, parse,
};
use rbw_keys::params::{MAIN, REGTEST, TESTNET};
use rbw_keys::{AddressParams, Script, SecretString};

use crate::material::{
    body, parse_all, parse_one, pub_hex, uncompressed, wif, x_only_hex, xprv, xpub,
};
use crate::rng::Rng;

/// Where a key is, for what it can be.
#[derive(Clone, Copy, PartialEq)]
enum Place {
    /// At the top or in `sh()`.
    Legacy,
    /// In a witness.
    Witness,
    /// In `tr()`.
    Taproot,
    /// In a `musig()` that has no path, or that has one and needs extended keys without wildcard.
    Participant { plain: bool },
}

/// One key expression, with and without private keys.
struct KeyText {
    private: String,
    public: String,
}

/// A path element.
fn element(rng: &mut Rng, hardened: bool) -> String {
    let number = match rng.below(4) {
        0 => 0,
        1 => 2_147_483_647,
        _ => rng.below(1000),
    };
    let mark = match (hardened && rng.one_in(2), rng.one_in(2)) {
        (false, _) => "",
        (true, true) => "h",
        (true, false) => "'",
    };
    format!("{number}{mark}")
}

/// A path, with its slashes.
fn path(rng: &mut Rng, hardened: bool) -> String {
    let mut out = String::new();
    for _ in 0..rng.below(4) {
        out.push('/');
        out.push_str(&element(rng, hardened));
    }
    out
}

fn key_text(rng: &mut Rng, place: Place) -> KeyText {
    if place == Place::Taproot && rng.one_in(5) {
        return musig_text(rng);
    }
    let number = u8::try_from(1 + rng.below(6)).unwrap();
    single_key_text(rng, place, number)
}

/// A key expression that is no `musig()`, with a key of a number.
fn single_key_text(rng: &mut Rng, place: Place, number: u8) -> KeyText {
    let origin = if rng.one_in(3) {
        format!("[0123{:04x}{}]", rng.below(0x1_0000), path(rng, true))
    } else {
        String::new()
    };
    let only_extended = place == Place::Participant { plain: true };
    let kind = if only_extended { 3 } else { rng.below(6) };
    let (private, public) = match kind {
        0 if place == Place::Legacy => {
            let key = uncompressed(number);
            let public = rbw_coreutil::hex_str(key.pub_key().as_bytes());
            let private = rbw_keys::key_io::encode_secret(&key, &MAIN);
            (private.expose().to_owned(), public)
        }
        0 if place == Place::Taproot => (wif(number), x_only_hex(number)),
        0 | 1 => {
            let public = if place == Place::Taproot {
                x_only_hex(number)
            } else {
                pub_hex(number)
            };
            (wif(number), public)
        }
        _ => {
            let path = path(rng, true);
            let wildcard = match rng.below(6) {
                _ if only_extended => "",
                0 | 1 => "/*",
                2 => "/*h",
                3 => "/*'",
                _ => "",
            };
            (
                format!("{}{path}{wildcard}", xprv(number)),
                format!("{}{path}{wildcard}", xpub(number)),
            )
        }
    };
    KeyText {
        private: format!("{origin}{private}"),
        public: format!("{origin}{public}"),
    }
}

fn join(keys: &[KeyText], of: impl Fn(&KeyText) -> &String) -> String {
    let texts: Vec<&str> = keys.iter().map(|key| of(key).as_str()).collect();
    texts.join(",")
}

fn musig_text(rng: &mut Rng) -> KeyText {
    let plain = rng.one_in(2);
    let keys: Vec<KeyText> = (0..1 + rng.below(3))
        .map(|_| key_text(rng, Place::Participant { plain }))
        .collect();
    let after = if plain {
        let path = path(rng, false);
        let wildcard = if rng.one_in(2) { "/*" } else { "" };
        format!("{path}{wildcard}")
    } else {
        String::new()
    };
    KeyText {
        private: format!("musig({}){after}", join(&keys, |key| &key.private)),
        public: format!("musig({}){after}", join(&keys, |key| &key.public)),
    }
}

fn around(name: &str, inner: KeyText) -> KeyText {
    KeyText {
        private: format!("{name}({})", inner.private),
        public: format!("{name}({})", inner.public),
    }
}

fn multi(rng: &mut Rng, name: &str, place: Place, most: usize) -> KeyText {
    let count = 1 + rng.below(most);
    let threshold = 1 + rng.below(count);
    let keys: Vec<KeyText> = (0..count).map(|_| key_text(rng, place)).collect();
    KeyText {
        private: format!("{name}({threshold},{})", join(&keys, |key| &key.private)),
        public: format!("{name}({threshold},{})", join(&keys, |key| &key.public)),
    }
}

fn leaf(rng: &mut Rng) -> KeyText {
    match rng.below(4) {
        0 => multi(rng, "multi_a", Place::Taproot, 3),
        1 => multi(rng, "sortedmulti_a", Place::Taproot, 3),
        _ => around("pk", key_text(rng, Place::Taproot)),
    }
}

fn tree(rng: &mut Rng, depth: usize) -> KeyText {
    if depth < 3 && rng.one_in(2) {
        let (left, right) = (tree(rng, depth + 1), tree(rng, depth + 1));
        KeyText {
            private: format!("{{{},{}}}", left.private, right.private),
            public: format!("{{{},{}}}", left.public, right.public),
        }
    } else {
        leaf(rng)
    }
}

fn descriptor_text(rng: &mut Rng) -> KeyText {
    let single = *rng.pick(&["pk", "pkh"]);
    let many = *rng.pick(&["multi", "sortedmulti"]);
    match rng.below(14) {
        0 => around(single, key_text(rng, Place::Legacy)),
        1 => around("wpkh", key_text(rng, Place::Witness)),
        2 => around("combo", key_text(rng, Place::Legacy)),
        3 => multi(rng, many, Place::Legacy, 3),
        4 => around("sh", around(single, key_text(rng, Place::Legacy))),
        5 => around("sh", around("wpkh", key_text(rng, Place::Witness))),
        6 => around("sh", multi(rng, many, Place::Legacy, 4)),
        7 => around("wsh", around(single, key_text(rng, Place::Witness))),
        8 => around("wsh", multi(rng, many, Place::Witness, 5)),
        9 => {
            let inner = multi(rng, many, Place::Witness, 3);
            around("sh", around("wsh", inner))
        }
        10 => around("rawtr", key_text(rng, Place::Taproot)),
        11 => around("tr", key_text(rng, Place::Taproot)),
        _ => {
            let key = key_text(rng, Place::Taproot);
            let tree = tree(rng, 0);
            KeyText {
                private: format!("tr({},{})", key.private, tree.private),
                public: format!("tr({},{})", key.public, tree.public),
            }
        }
    }
}

fn expand(
    descriptor: &Descriptor,
    position: u32,
    keys: &FlatSigningProvider,
) -> Option<(Vec<Script>, FlatSigningProvider, DescriptorCache)> {
    let mut out = FlatSigningProvider::new();
    let mut cache = DescriptorCache::new();
    let scripts = descriptor.expand(position, keys, &mut out, Some(&mut cache))?;
    Some((scripts, out, cache))
}

/// The same scripts, keys, origins and trees.
fn same(a: &FlatSigningProvider, b: &FlatSigningProvider) -> bool {
    a.scripts == b.scripts
        && a.pub_keys == b.pub_keys
        && a.origins == b.origins
        && a.keys == b.keys
        && a.tr_trees == b.tr_trees
        && a.aggregate_pub_keys == b.aggregate_pub_keys
}

/// `parse(print(d)) == d`, for a text, its checksum required.
fn reparsed(text: &SecretString) -> (Descriptor, FlatSigningProvider) {
    let mut keys = FlatSigningProvider::new();
    let parsed = parse(
        text.expose(),
        &MAIN,
        &mut keys,
        /* require_checksum */ true,
    );
    match parsed {
        Ok(mut list) => (list.remove(0), keys),
        Err(error) => panic!("{}: {}", text.expose(), error.message()),
    }
}

fn check(text: &KeyText) {
    let what = text.private.as_str();
    let (private, keys) = parse_one(&text.private);
    let (public, no_keys) = parse_one(&text.public);
    assert!(no_keys.keys.is_empty(), "{what}");

    // The private keys are not in the descriptor.
    assert!(private.to_string() == public.to_string(), "{what}");
    for printed in [
        |d: &Descriptor| d.to_string(),
        |d: &Descriptor| d.to_compat_string(),
        |d: &Descriptor| d.to_canonical_string(),
    ] {
        let text = printed(&private);
        let (again, _) = reparsed(&text);
        assert!(printed(&again) == text, "{what}");
        assert!(
            again.to_compat_string() == private.to_compat_string(),
            "{what}"
        );
        assert_eq!(again.compat_hash(), private.compat_hash(), "{what}");
    }
    let canonical = private.to_canonical_string();
    assert!(!canonical.expose().contains('\''), "{what}");
    let hidden = canonical.expose().replace('h', "'");
    let compat = private.to_compat_string();
    assert_eq!(
        body(&hidden),
        body(&compat.expose().replace('h', "'")),
        "{what}"
    );

    // With private keys.
    let answer = public.to_private_string(&keys);
    let full = answer.text.unwrap();
    assert!(answer.has_private_key, "{what}");
    let (again, again_keys) = reparsed(&full);
    assert!(again_keys.keys == keys.keys, "{what}");
    assert!(
        again.to_private_string(&again_keys).text.unwrap() == full,
        "{what}"
    );
    assert!(public.have_private_keys(&keys), "{what}");
    assert!(!public.have_private_keys(&no_keys), "{what}");
    let answer = public.to_private_string(&no_keys);
    assert!(!answer.has_private_key, "{what}");
    assert!(answer.text.unwrap() == public.to_string(), "{what}");

    let mut pub_keys = BTreeSet::new();
    let mut ext_pub_keys = ExtPubKeySet::new();
    public.pub_keys(&mut pub_keys, &mut ext_pub_keys);
    if !what.contains("musig") {
        let count = pub_keys.len() + ext_pub_keys.as_slice().len();
        assert!(count >= 1 && count <= public.key_count(), "{what}");
    }

    check_expansion(what, &private, &public, &keys);
}

fn check_expansion(
    what: &str,
    private: &Descriptor,
    public: &Descriptor,
    keys: &FlatSigningProvider,
) {
    let none = FlatSigningProvider::new();
    let mut merged = DescriptorCache::new();
    let positions: &[u32] = if private.is_range() {
        &[0, 1, 0x7fff_ffff]
    } else {
        &[0]
    };
    for &position in positions {
        let (scripts, out, cache) = expand(private, position, keys).expect(what);
        assert!(out.keys.is_empty(), "{what}");
        // Without private keys: exactly when nothing is hardened. What is put out is the same only for the same text: in
        // `tr()` a private key stands for its public key, and the 32 bytes of that for the one with an even coordinate.
        for (descriptor, same_text) in [(private, true), (public, false)] {
            let alone = expand(descriptor, position, &none);
            assert_eq!(alone.is_some(), private.can_self_expand(), "{what}");
            if let Some((alone, alone_out, alone_cache)) = alone {
                assert!(alone == scripts && alone_cache == cache, "{what}");
                assert!(!same_text || same(&alone_out, &out), "{what}");
            }
            // From the cache.
            let mut cached_out = FlatSigningProvider::new();
            let cached = descriptor.expand_from_cache(position, &cache, &mut cached_out);
            assert!(cached.as_ref() == Some(&scripts), "{what}");
            assert!(!same_text || same(&cached_out, &out), "{what}");
        }
        merged.merge_and_diff(&cache).expect(what);

        if let Some(size) = private.script_size() {
            let length = i64::try_from(scripts[0].len()).unwrap();
            assert_eq!(size, length, "{what}");
        }
        assert_eq!(scripts.len() == 1, private.is_single_type(), "{what}");

        // Every key has its private key, but for the aggregates of a musig().
        let mut private_out = FlatSigningProvider::new();
        private.expand_private(position, keys, &mut private_out);
        if !what.contains("musig") {
            for (id, key) in &out.pub_keys {
                let x_only = rbw_keys::XOnlyPubKey::from_pub_key(key).unwrap();
                assert!(
                    private_out.keys.contains_key(id)
                        || x_only
                            .key_ids()
                            .iter()
                            .any(|id| private_out.keys.contains_key(id)),
                    "{what}"
                );
            }
        }

        // Inferring gives back the scripts.
        for script in &scripts {
            let inferred = infer_descriptor(script, &out, &MAIN);
            assert!(inferred.is_solvable(), "{what}");
            let (again, _, _) = expand(&inferred, 0, &none).expect(what);
            assert!(again == [script.clone()], "{what}");
            let (reparsed, _) = reparsed(&inferred.to_string());
            assert!(reparsed.to_string() == inferred.to_string(), "{what}");
        }
    }
    // The cache of all positions is as good as that of each.
    for &position in positions {
        let (scripts, _, _) = expand(private, position, keys).expect(what);
        let cached = public.expand_from_cache(position, &merged, &mut FlatSigningProvider::new());
        assert!(cached == Some(scripts), "{what}");
    }

    // Normalized: the same scripts, without private keys where no wildcard is hardened.
    let normalized = private.to_normalized_string(keys, None).expect(what);
    let cached = public.to_normalized_string(&none, Some(&merged));
    let hardened_wildcard = what.contains("/*h") || what.contains("/*'");
    assert!(
        cached.as_ref() == Some(&normalized) || hardened_wildcard,
        "{what}"
    );
    let (again, _) = reparsed(&normalized);
    assert!(
        again.to_normalized_string(&none, None).as_ref() == Some(&normalized) || hardened_wildcard,
        "{what}"
    );
    if !hardened_wildcard {
        assert!(again.can_self_expand(), "{what}");
        for &position in positions {
            let (scripts, _, _) = expand(private, position, keys).expect(what);
            let (alone, _, _) = expand(&again, position, &none).expect(what);
            assert!(alone == scripts, "{what}");
        }
    }
}

#[test]
fn random_descriptors() {
    let mut rng = Rng::new(0xde5c);
    let mut seen = BTreeSet::new();
    for _ in 0..400 {
        let text = descriptor_text(&mut rng);
        check(&text);
        seen.insert(text.public.split('(').next().unwrap().to_owned());
    }
    // Every function at the top.
    let names: Vec<&str> = seen.iter().map(String::as_str).collect();
    assert_eq!(
        names,
        [
            "combo",
            "multi",
            "pk",
            "pkh",
            "rawtr",
            "sh",
            "sortedmulti",
            "tr",
            "wpkh",
            "wsh"
        ]
    );
}

fn pair(form: impl Fn(&str, &str) -> String, a: &KeyText, b: &KeyText) -> KeyText {
    KeyText {
        private: form(&a.private, &b.private),
        public: form(&a.public, &b.public),
    }
}

/// What the keys of a descriptor are numbered with, so that no two are one.
struct Numbers {
    next: u8,
    musig: bool,
}

impl Numbers {
    fn new(place: Place) -> Self {
        Self {
            next: 10,
            musig: place == Place::Taproot,
        }
    }

    fn single(&mut self, rng: &mut Rng, place: Place) -> KeyText {
        self.next += 1;
        single_key_text(rng, place, self.next)
    }

    fn key(&mut self, rng: &mut Rng, place: Place) -> KeyText {
        if self.musig && rng.one_in(5) {
            self.musig = false;
            return musig_text(rng);
        }
        self.single(rng, place)
    }
}

/// A sane miniscript.
fn miniscript(rng: &mut Rng, numbers: &mut Numbers, place: Place, depth: usize) -> KeyText {
    let single = *rng.pick(&["pk", "pkh"]);
    let time = 1 + rng.below(70_000);
    let kind = rng.below(if depth < 2 { 11 } else { 6 });
    if kind == 5 {
        // Without a `musig()`, whose comma is one too many.
        let name = if place == Place::Taproot {
            "multi_a"
        } else {
            "multi"
        };
        let count = 1 + rng.below(3);
        let threshold = 1 + rng.below(count);
        let keys: Vec<KeyText> = (0..count).map(|_| numbers.single(rng, place)).collect();
        return KeyText {
            private: format!("{name}({threshold},{})", join(&keys, |key| &key.private)),
            public: format!("{name}({threshold},{})", join(&keys, |key| &key.public)),
        };
    }
    let first = match kind {
        9 => miniscript(rng, numbers, place, depth + 1),
        _ => numbers.key(rng, place),
    };
    let second = match kind {
        4 => numbers.key(rng, place),
        6..=9 => miniscript(rng, numbers, place, depth + 1),
        10 => {
            let (a, b) = (
                miniscript(rng, numbers, place, depth + 1),
                miniscript(rng, numbers, place, depth + 1),
            );
            pair(|a, b| format!("{a},{b}"), &a, &b)
        }
        _ => pair(|_, _| String::new(), &first, &first),
    };
    let hash = "5a".repeat(20);
    let form = |a: &str, b: &str| match kind {
        0 => format!("{single}({a})"),
        1 => format!("and_v(v:{single}({a}),older({time}))"),
        2 => format!("and_v(v:{single}({a}),after({time}))"),
        3 => format!("and_v(v:{single}({a}),hash160({hash}))"),
        4 => format!("thresh(2,pk({a}),s:pk({b}),sln:older({time}))"),
        6 => format!("and_v(v:{single}({a}),{b})"),
        7 => format!("and_b(pk({a}),a:{b})"),
        8 => format!("or_d({single}({a}),{b})"),
        9 => format!("or_i({a},{b})"),
        _ => format!("andor(pk({a}),{b})"),
    };
    pair(form, &first, &second)
}

/// A descriptor with miniscript. Its hardened steps have `h`: the compatible text of a miniscript does not change the marks.
fn miniscript_descriptor(rng: &mut Rng) -> KeyText {
    let mut text = if rng.one_in(2) {
        let mut numbers = Numbers::new(Place::Witness);
        let inner = miniscript(rng, &mut numbers, Place::Witness, 0);
        let inner = around("wsh", inner);
        if rng.one_in(4) {
            around("sh", inner)
        } else {
            inner
        }
    } else {
        let key = key_text(rng, Place::Taproot);
        let mut sub = |depth| {
            let mut numbers = Numbers::new(Place::Taproot);
            miniscript(rng, &mut numbers, Place::Taproot, depth)
        };
        let (one, two) = (sub(0), sub(1));
        let three = leaf(rng);
        let tree = pair(|a, b| format!("{{{a},{b}}}"), &two, &three);
        let tree = pair(|a, b| format!("{{{a},{b}}}"), &one, &tree);
        pair(|a, b| format!("tr({a},{b})"), &key, &tree)
    };
    text.private = text.private.replace('\'', "h");
    text.public = text.public.replace('\'', "h");
    text
}

#[test]
fn random_miniscripts() {
    let mut rng = Rng::new(0x3151);
    let mut seen = BTreeSet::new();
    for _ in 0..250 {
        let text = miniscript_descriptor(&mut rng);
        check(&text);
        for name in [
            "and_v(", "and_b(", "or_d(", "or_i(", "andor(", "thresh(", "multi(",
        ] {
            if text.public.contains(name) {
                seen.insert(name);
            }
        }
    }
    assert_eq!(seen.len(), 7);
}

/// A multipath text is its branches.
#[test]
fn multipath_is_its_branches() {
    let (a, b, x) = (xprv(1), xpub(2), x_only_hex(3));
    for text in [
        format!("pkh({a}/@/*)"),
        format!("wpkh([01234567/1h]{a}/1h/@/2)"),
        format!("combo({b}/@)"),
        format!("sh(wsh(sortedmulti(2,{a}/@/*h,{b}/0)))"),
        format!("multi(1,{a}/@,{b}/@/*)"),
        format!("tr({x},{{pk({a}/@),multi_a(1,{b}/@/7,{x})}})"),
        format!("tr({b}/@/*,pk({x}))"),
        format!("tr(musig({a}/@/*,{b}/*))"),
        format!("rawtr(musig({a},{b})/5/@/*)"),
        format!("wsh(or_d(pk({a}/@/*),and_v(v:pkh({b}/@),older(9))))"),
        format!("tr({x},{{pk({a}/@),and_v(v:pk({b}/@/*),after(9))}})"),
        format!("unused({a}/@)"),
    ] {
        for values in [&["0", "1"][..], &["7", "3h", "2147483647'", "0"]] {
            if values.len() > 2 && text.contains(")/") {
                // Nothing hardened after a musig().
                continue;
            }
            let (parsed, keys) = parse_all(&text.replace('@', &format!("<{}>", values.join(";"))));
            let list = parsed.unwrap_or_else(|error| panic!("{text}: {}", error.message()));
            assert_eq!(list.len(), values.len(), "{text}");
            for (descriptor, value) in list.iter().zip(values) {
                let (single, single_keys) = parse_one(&text.replace('@', value));
                assert!(keys.keys == single_keys.keys, "{text}");
                // How all hardened steps are marked is taken from the last of them.
                assert!(
                    descriptor.to_canonical_string() == single.to_canonical_string(),
                    "{text}"
                );
                assert!(
                    expand(descriptor, 3, &keys).map(|(scripts, _, _)| scripts)
                        == expand(&single, 3, &keys).map(|(scripts, _, _)| scripts),
                    "{text}"
                );
            }
        }
    }
}

/// The marks of the hardened steps of a key expression are all printed as its last one, and those of another one are not
/// changed by it.
#[test]
fn marks_of_hardened_steps() {
    let (a, b) = (xpub(1), xpub(2));
    let text = format!("wsh(multi(1,[01234567/1'/2h]{a}/3/4'/5,[01234567/1h]{b}/*h))");
    let (descriptor, _) = parse_one(&text);
    assert_eq!(
        body(descriptor.to_string().expose()),
        format!("wsh(multi(1,[01234567/1'/2']{a}/3/4'/5,[01234567/1h]{b}/*h))")
    );
    assert_eq!(
        body(descriptor.to_canonical_string().expose()),
        format!("wsh(multi(1,[01234567/1h/2h]{a}/3/4h/5,[01234567/1h]{b}/*h))")
    );
    assert_eq!(
        body(descriptor.to_compat_string().expose()),
        format!("wsh(multi(1,[01234567/1'/2']{a}/3/4'/5,[01234567/1']{b}/*'))")
    );
    // The wildcard is read before the path.
    let (descriptor, _) = parse_one(&format!("pk({a}/1'/*h)"));
    assert_eq!(
        body(descriptor.to_string().expose()),
        format!("pk({a}/1'/*')")
    );
}

/// `addr()` and `raw()` have no keys.
#[test]
fn without_keys() {
    let program = script_text("0014", 20);
    for (params, text) in [
        (&MAIN, format!("raw({program})")),
        (&MAIN, address_text(&program, &MAIN)),
        (&TESTNET, address_text(&program, &TESTNET)),
        (&REGTEST, address_text(&program, &REGTEST)),
    ] {
        let mut keys = FlatSigningProvider::new();
        let descriptor = parse(&text, params, &mut keys, false).unwrap().remove(0);
        assert_eq!(body(descriptor.to_string().expose()), text);
        assert!(!descriptor.is_solvable() && descriptor.is_single_type());
        assert!(!descriptor.is_range() && descriptor.can_self_expand());
        assert!(!descriptor.have_private_keys(&keys));
        let answer = descriptor.to_private_string(&keys);
        assert!(answer.text.is_none() && !answer.has_private_key);
        assert!(descriptor.to_normalized_string(&keys, None) == Some(descriptor.to_string()));
        let (scripts, _, _) = expand(&descriptor, 0, &keys).unwrap();
        assert!(scripts == [Script::from(rbw_coreutil::try_parse_hex(&program).unwrap())]);
        assert_eq!(descriptor.key_count(), 0);
    }
    // An address of another chain is none.
    let text = address_text(&program, &REGTEST);
    assert_eq!(
        parse_all(&text).0.unwrap_err().message(),
        "Address is not valid"
    );
}

fn script_text(prefix: &str, len: usize) -> String {
    format!("{prefix}{}", "5a".repeat(len))
}

fn address_text(script: &str, params: &AddressParams) -> String {
    let script = Script::from(rbw_coreutil::try_parse_hex(script).unwrap());
    let (_, destination) = rbw_keys::extract_destination(&script);
    format!(
        "addr({})",
        rbw_keys::key_io::encode_destination(&destination, params)
    )
}

/// Random changes of good texts: no panic, and what parses is printed and parsed again.
fn mangled(
    rng: &mut Rng,
    pieces: &[&str],
    rounds: usize,
    good_text: impl Fn(&mut Rng) -> KeyText,
) -> usize {
    let mut good = 0;
    for _ in 0..rounds {
        let KeyText { private, public } = good_text(rng);
        let mut text = if rng.one_in(2) { private } else { public };
        for _ in 0..1 + rng.below(3) {
            let at = rng.below(text.len() + 1);
            if !text.is_char_boundary(at) {
                continue;
            }
            match rng.below(8) {
                0..4 => text.insert_str(at, rng.pick(pieces)),
                4 => text.truncate(at),
                _ => {
                    let end = (at + rng.below(8)).min(text.len());
                    if text.is_char_boundary(end) {
                        text.replace_range(at..end, "");
                    }
                }
            }
        }
        let (parsed, keys) = parse_all(&text);
        match parsed {
            Ok(list) => {
                good += 1;
                for descriptor in &list {
                    let printed = descriptor.to_string();
                    assert!(reparsed(&printed).0.to_string() == printed, "{text}");
                    expand(descriptor, 1, &keys);
                }
            }
            Err(error) => {
                // Core leaves the text empty only for what follows a whole expression.
                let _ = error.message();
            }
        }
    }
    good
}

#[test]
fn no_input_panics() {
    let mut rng = Rng::new(0xf022);
    let pieces = [
        "(",
        ")",
        "{",
        "}",
        ",",
        "/",
        "[",
        "]",
        "<",
        ">",
        ";",
        "*",
        "'",
        "h",
        "#",
        "0",
        "1",
        "2147483648",
        "musig(",
        "pk(",
        "tr(",
        "wsh(",
        "sh(",
        "multi(",
        "multi_a(",
        "and_v(",
        "v:",
        "older(",
        "\u{e9}",
        " ",
        "\0",
    ];
    let good = mangled(&mut rng, &pieces, 1500, descriptor_text);
    assert!(good > 20, "{good}");
}

#[test]
fn no_miniscript_panics() {
    let mut rng = Rng::new(0xf023);
    let pieces = [
        "(",
        ")",
        "{",
        "}",
        ",",
        ":",
        "/",
        "0",
        "1",
        "0,",
        "1,",
        "2147483648",
        "n:",
        "v:",
        "a:",
        "s:",
        "j:",
        "d:",
        "l:",
        "u:",
        "t:",
        "c:",
        "n",
        "v",
        "j",
        "u",
        "pk(",
        "pk_k(",
        "pk_h(",
        "pkh(",
        "older(",
        "after(",
        "thresh(",
        "multi(",
        "multi_a(",
        "and_v(",
        "and_n(",
        "andor(",
        "or_c(",
        "or_i(",
        "musig(",
        "<0;1>",
        "\u{e9}",
        "\0",
    ];
    let good = mangled(&mut rng, &pieces, 1500, miniscript_descriptor);
    assert!(good > 20, "{good}");
}
