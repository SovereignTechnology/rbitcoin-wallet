//! The test data and the contexts of Core's test: `core:src/test/miniscript_tests.cpp:30-291`.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::LazyLock;

use rbw_coreutil::{hex_str, try_parse_hex};
use rbw_keys::hash::{hash160, hash256, ripemd160, sha256};
use rbw_keys::{Key, PubKey, Script, XOnlyPubKey};
use rbw_miniscript::{
    Availability, Context, Fragment, FromScriptContext, FromStringContext, MiniscriptContext, Node,
    Satisfier, ToScriptContext, ToStringContext,
};
use rbw_script::{ExecutionData, ScriptError, SigVersion, SignatureChecker};

/// A node with the keys of these tests.
pub type TestNode = Node<PubKey>;

/// `TestData` (`core:src/test/miniscript_tests.cpp:30-104`).
pub struct TestData {
    pub pub_keys: Vec<PubKey>,
    by_hash: HashMap<[u8; 20], PubKey>,
    signatures: HashMap<PubKey, Vec<u8>>,
    schnorr_signatures: HashMap<XOnlyPubKey, Vec<u8>>,
    /// The preimages by the kind of hash and the hash.
    preimages: BTreeMap<(Challenge, Vec<u8>), Vec<u8>>,
    /// The hashes of each kind.
    pub hashes: BTreeMap<Challenge, Vec<Vec<u8>>>,
}

/// `ChallengeType`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Challenge {
    Sha256,
    Ripemd160,
    Hash256,
    Hash160,
    Older,
    After,
    Pk,
}

/// The data, made once.
pub static DATA: LazyLock<TestData> = LazyLock::new(|| {
    let mut message: [u8; 32] =
        hex("0000000000000000f5cd94e18b6fe77dd7aca9e35c2b0c9cbd86356c80a71065")
            .try_into()
            .unwrap();
    message.reverse();
    let mut data = TestData {
        pub_keys: Vec::new(),
        by_hash: HashMap::new(),
        signatures: HashMap::new(),
        schnorr_signatures: HashMap::new(),
        preimages: BTreeMap::new(),
        hashes: BTreeMap::new(),
    };
    for byte in 1..=255 {
        let mut secret = [0; 32];
        secret[31] = byte;
        let key = Key::from_slice(&secret, true).unwrap();
        let pub_key = key.pub_key();
        let x_only = XOnlyPubKey::from_pub_key(&pub_key).unwrap();
        data.pub_keys.push(pub_key);
        data.by_hash.insert(hash160(pub_key.as_bytes()), pub_key);
        data.by_hash.insert(hash160(&x_only.0), pub_key);
        let mut signature = key.sign(&message).unwrap();
        signature.push(1);
        data.signatures.insert(pub_key, signature);
        let mut schnorr = key.sign_schnorr(&message, None, &[0; 32]).unwrap().to_vec();
        schnorr.push(1);
        data.schnorr_signatures.insert(x_only, schnorr);
        for (challenge, hash) in [
            (Challenge::Sha256, sha256(&secret).to_vec()),
            (Challenge::Hash256, hash256(&secret).to_vec()),
            (Challenge::Ripemd160, ripemd160(&secret).to_vec()),
            (Challenge::Hash160, hash160(&secret).to_vec()),
        ] {
            data.hashes.entry(challenge).or_default().push(hash.clone());
            data.preimages.insert((challenge, hash), secret.to_vec());
        }
    }
    data
});

/// Bytes of hex.
pub fn hex(text: &str) -> Vec<u8> {
    try_parse_hex(text).expect("hex")
}

/// `ChallengeNumber`, with the kind.
pub type Condition = (Challenge, u32);

fn first_four(bytes: &[u8]) -> u32 {
    u32::from_le_bytes(*bytes.first_chunk().unwrap())
}

/// The condition of a key.
pub fn of_key(key: &PubKey) -> Condition {
    (Challenge::Pk, first_four(&key.as_bytes()[29..]))
}

/// `FindChallenges`.
pub fn find_conditions(root: &TestNode) -> BTreeSet<Condition> {
    let mut conditions = BTreeSet::new();
    root.for_each(|node| {
        conditions.extend(node.keys().iter().map(of_key));
        let of_hash = |challenge| (challenge, first_four(node.data()));
        conditions.extend(match node.fragment() {
            Fragment::Older => Some((Challenge::Older, node.k())),
            Fragment::After => Some((Challenge::After, node.k())),
            Fragment::Sha256 => Some(of_hash(Challenge::Sha256)),
            Fragment::Ripemd160 => Some(of_hash(Challenge::Ripemd160)),
            Fragment::Hash256 => Some(of_hash(Challenge::Hash256)),
            Fragment::Hash160 => Some(of_hash(Challenge::Hash160)),
            _ => None,
        });
    });
    conditions
}

/// `KeyConverter`.
#[derive(Clone, Copy)]
pub struct Converter(pub MiniscriptContext);

pub const WSH: Converter = Converter(MiniscriptContext::P2wsh);
pub const TAP: Converter = Converter(MiniscriptContext::Tapscript);

impl Converter {
    fn bytes(self, key: &PubKey) -> Vec<u8> {
        if self.0.is_tapscript() {
            XOnlyPubKey::from_pub_key(key).unwrap().0.to_vec()
        } else {
            key.as_bytes().to_vec()
        }
    }

    /// A miniscript that can be read.
    pub fn parse(mut self, text: &str) -> Option<TestNode> {
        rbw_miniscript::from_string(text, &mut self)
    }

    /// The miniscript of a script.
    pub fn decode(mut self, script: &Script) -> Option<TestNode> {
        rbw_miniscript::from_script(script, &mut self)
    }

    /// The script of a miniscript.
    pub fn script(self, node: &TestNode) -> Script {
        node.to_script(&self).expect("a script")
    }

    /// The text of a miniscript with its keys as they are in a script.
    pub fn text(self, node: &TestNode) -> String {
        let mut text = String::new();
        assert_eq!(
            node.write_string(&self, &mut |piece| text.push_str(piece)),
            Some(false)
        );
        text
    }

    /// The text of a miniscript with its keys in full, which can be read again.
    pub fn full_text(self, node: &TestNode) -> String {
        let mut text = String::new();
        node.write_string(&FullKeys, &mut |piece| text.push_str(piece))
            .unwrap();
        text
    }
}

impl Context for Converter {
    type Key = PubKey;

    fn ms_context(&self) -> MiniscriptContext {
        self.0
    }

    fn key_compare(&self, a: &PubKey, b: &PubKey) -> bool {
        a < b
    }
}

impl FromStringContext for Converter {
    fn key_from_string(&mut self, text: &str) -> Option<PubKey> {
        let key = PubKey::from_slice(&try_parse_hex(text)?);
        key.is_valid().then_some(key)
    }
}

impl FromScriptContext for Converter {
    fn key_from_pk_bytes(&mut self, bytes: &[u8]) -> Option<PubKey> {
        let key = if self.0.is_tapscript() {
            XOnlyPubKey(bytes.try_into().ok()?).even_pub_key()
        } else {
            PubKey::from_slice(bytes)
        };
        key.is_valid().then_some(key)
    }

    fn key_from_pkh_bytes(&mut self, hash: &[u8]) -> Option<PubKey> {
        assert_eq!(hash.len(), 20);
        DATA.by_hash.get(hash).copied()
    }
}

impl ToScriptContext for Converter {
    type Key = PubKey;

    fn to_pk_bytes(&self, key: &PubKey) -> Option<Vec<u8>> {
        Some(self.bytes(key))
    }

    fn to_pkh_bytes(&self, key: &PubKey) -> Option<Vec<u8>> {
        Some(hash160(&self.bytes(key)).to_vec())
    }
}

impl ToStringContext for Converter {
    type Key = PubKey;

    fn write_key(&self, key: &PubKey, out: &mut dyn FnMut(&str)) -> Option<bool> {
        out(&hex_str(&self.bytes(key)));
        Some(false)
    }
}

struct FullKeys;

impl ToStringContext for FullKeys {
    type Key = PubKey;

    fn write_key(&self, key: &PubKey, out: &mut dyn FnMut(&str)) -> Option<bool> {
        out(&hex_str(key.as_bytes()));
        Some(false)
    }
}

/// `Satisfier`.
pub struct TestSatisfier {
    pub kind: MiniscriptContext,
    /// What is available.
    pub supported: BTreeSet<Condition>,
    /// Every key that was asked for, in order.
    pub asked: Vec<PubKey>,
}

impl TestSatisfier {
    pub fn new(kind: MiniscriptContext) -> Self {
        Self {
            kind,
            supported: BTreeSet::new(),
            asked: Vec::new(),
        }
    }

    fn hash(&self, challenge: Challenge, hash: &[u8]) -> (Availability, Vec<u8>) {
        if !self.supported.contains(&(challenge, first_four(hash))) {
            return (Availability::No, Vec::new());
        }
        match DATA.preimages.get(&(challenge, hash.to_vec())) {
            Some(preimage) => (Availability::Yes, preimage.clone()),
            None => (Availability::No, Vec::new()),
        }
    }
}

impl Context for TestSatisfier {
    type Key = PubKey;

    fn ms_context(&self) -> MiniscriptContext {
        self.kind
    }

    fn key_compare(&self, a: &PubKey, b: &PubKey) -> bool {
        a < b
    }
}

impl Satisfier for TestSatisfier {
    fn to_pk_bytes(&self, key: &PubKey) -> Vec<u8> {
        Converter(self.kind).bytes(key)
    }

    fn sign(&mut self, key: &PubKey) -> (Availability, Vec<u8>) {
        self.asked.push(*key);
        let signature = if !self.supported.contains(&of_key(key)) {
            None
        } else if self.kind.is_tapscript() {
            DATA.schnorr_signatures
                .get(&XOnlyPubKey::from_pub_key(key).unwrap())
        } else {
            DATA.signatures.get(key)
        };
        match signature {
            Some(signature) => (Availability::Yes, signature.clone()),
            None => (Availability::No, Vec::new()),
        }
    }

    fn check_after(&mut self, value: u32) -> bool {
        self.supported.contains(&(Challenge::After, value))
    }

    fn check_older(&mut self, value: u32) -> bool {
        self.supported.contains(&(Challenge::Older, value))
    }

    fn sat_sha256(&mut self, hash: &[u8]) -> (Availability, Vec<u8>) {
        self.hash(Challenge::Sha256, hash)
    }

    fn sat_ripemd160(&mut self, hash: &[u8]) -> (Availability, Vec<u8>) {
        self.hash(Challenge::Ripemd160, hash)
    }

    fn sat_hash256(&mut self, hash: &[u8]) -> (Availability, Vec<u8>) {
        self.hash(Challenge::Hash256, hash)
    }

    fn sat_hash160(&mut self, hash: &[u8]) -> (Availability, Vec<u8>) {
        self.hash(Challenge::Hash160, hash)
    }
}

/// `TestSignatureChecker`: compares with the one signature of a key, and knows the times of the satisfier.
pub struct TestChecker<'a>(pub &'a TestSatisfier);

impl SignatureChecker for TestChecker<'_> {
    fn check_ecdsa_signature(
        &self,
        signature: &[u8],
        pub_key: &[u8],
        _script_code: &Script,
        _sig_version: SigVersion,
    ) -> bool {
        DATA.signatures
            .get(&PubKey::from_slice(pub_key))
            .is_some_and(|known| known == signature)
    }

    fn check_schnorr_signature(
        &self,
        signature: &[u8],
        pub_key: &XOnlyPubKey,
        _sig_version: SigVersion,
        _execution_data: &ExecutionData,
    ) -> Result<(), Option<ScriptError>> {
        match DATA.schnorr_signatures.get(pub_key) {
            Some(known) if known == signature => Ok(()),
            _ => Err(None),
        }
    }

    fn check_lock_time(&self, lock_time: i64) -> bool {
        u32::try_from(lock_time)
            .is_ok_and(|time| self.0.supported.contains(&(Challenge::After, time)))
    }

    fn check_sequence(&self, sequence: i64) -> bool {
        u32::try_from(sequence)
            .is_ok_and(|time| self.0.supported.contains(&(Challenge::Older, time)))
    }
}
