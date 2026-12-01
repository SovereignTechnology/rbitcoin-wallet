//! What makes signatures: `BaseSignatureCreator` and the classes derived from it (`core:src/script/sign.h:34-80`,
//! `core:src/script/sign.cpp:40-220`, `:940-1004`).

use std::fmt;

use rbw_descriptor::SigningProvider;
use rbw_keys::amount::money_range;
use rbw_keys::musig::{
    self, MuSig2Message, PUB_NONCE_SIZE, RandomSource, Tweak, create_aggregate_sig, create_nonce,
    create_partial_sig,
};
use rbw_keys::sighash::{
    PrecomputedTransactionData, SIGHASH_ALL, SIGHASH_DEFAULT, Tapscript, legacy_signature_hash,
    schnorr_signature_hash, witness_v0_signature_hash,
};
use rbw_keys::signature_data::SignatureData;
use rbw_keys::{Key, KeyId, PubKey, Script, Transaction, XOnlyPubKey};
use rbw_script::{
    ExecutionData, ScriptError, SigVersion, SignatureChecker, TransactionSignatureChecker,
};

use crate::redacted_debug;

/// How a taproot output is spent. Core passes a signature version and pointers to a leaf hash and a merkle root, of which
/// only these two pairs are used.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum TaprootSpend<'a> {
    /// `SigVersion::TAPROOT`: with a signature of the output key.
    KeyPath {
        /// What the key is tweaked with before it signs: `None` for no tweak, 32 zero bytes for the tweak of an output
        /// without scripts, anything else for the one with that root.
        merkle_root: Option<&'a [u8; 32]>,
    },
    /// `SigVersion::TAPSCRIPT`: with a script.
    ScriptPath {
        /// The hash of the leaf.
        leaf_hash: &'a [u8; 32],
    },
}

impl TaprootSpend<'_> {
    /// The leaf hash that MuSig2 data is kept under: zero for the key path.
    pub(crate) fn leaf_hash(&self) -> [u8; 32] {
        match self {
            Self::KeyPath { .. } => [0; 32],
            Self::ScriptPath { leaf_hash } => **leaf_hash,
        }
    }
}

/// The key of a MuSig2 signature.
#[derive(Clone, Copy)]
pub struct MuSig2Key<'a> {
    /// The aggregate of the participants.
    pub aggregate: &'a PubKey,
    /// The key that the signature is for: the aggregate, or what is derived from it and tweaked.
    pub script_pub_key: &'a PubKey,
    /// How it differs from the aggregate.
    pub tweaks: &'a [Tweak],
    /// How it is spent with.
    pub spend: TaprootSpend<'a>,
}

impl MuSig2Key<'_> {
    /// The key of `musig2_pub_nonces` and `musig2_partial_sigs`.
    pub(crate) fn lookup_key(&self) -> (PubKey, [u8; 32]) {
        (*self.script_pub_key, self.spend.leaf_hash())
    }
}

/// `BaseSignatureCreator` (`core:src/script/sign.h:38-50`). Where Core answers false or an empty vector, the answer is
/// `None`.
pub trait SignatureCreator {
    /// `Checker`: what the signatures are tried with.
    fn checker(&self) -> &dyn SignatureChecker;

    /// `CreateSig`: an ECDSA signature with its hash type. `None`, where Core asserts, for a taproot version.
    fn create_sig(
        &self,
        provider: &dyn SigningProvider,
        key_id: &KeyId,
        script_code: &Script,
        sig_version: SigVersion,
    ) -> Option<Vec<u8>>;

    /// `CreateSchnorrSig`: a BIP340 signature, with its hash type if that is not the default one.
    fn create_schnorr_sig(
        &self,
        provider: &dyn SigningProvider,
        pub_key: &XOnlyPubKey,
        spend: TaprootSpend<'_>,
    ) -> Option<Vec<u8>>;

    /// `CreateMuSig2Nonce`: the public nonce of a participant. The secret one goes to the provider.
    fn create_musig2_nonce(
        &self,
        provider: &dyn SigningProvider,
        key: &MuSig2Key<'_>,
        participant: &PubKey,
        data: &SignatureData,
    ) -> Option<Vec<u8>>;

    /// `CreateMuSig2PartialSig`: the partial signature of a participant.
    fn create_musig2_partial_sig(
        &self,
        provider: &dyn SigningProvider,
        key: &MuSig2Key<'_>,
        participant: &PubKey,
        data: &SignatureData,
    ) -> Option<[u8; 32]>;

    /// `CreateMuSig2AggregateSig`: the signature of all participants.
    fn create_musig2_aggregate_sig(
        &self,
        key: &MuSig2Key<'_>,
        participants: &[PubKey],
        data: &SignatureData,
    ) -> Option<Vec<u8>>;
}

/// `SignOptions` (`core:src/script/sign.h:34-36`).
#[derive(Clone, Copy, Default)]
pub struct SignOptions<'a> {
    /// The hash type. Any number; 0 is `SIGHASH_DEFAULT`. Only the low byte is in a Schnorr hash and in a signature.
    pub sighash_type: i32,
    /// Where the bytes of a MuSig2 nonce come from. Core draws them itself. Without it no nonce is made.
    pub random: Option<RandomSource<'a>>,
}

impl fmt::Debug for SignOptions<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SignOptions")
            .field("sighash_type", &self.sighash_type)
            .field("random", &self.random.is_some())
            .finish()
    }
}

impl SignOptions<'_> {
    /// Options with that hash type and nothing else.
    pub fn new(sighash_type: i32) -> Self {
        Self {
            sighash_type,
            random: None,
        }
    }
}

/// `MutableTransactionSignatureCreator` (`core:src/script/sign.h:52-73`): signs one input of a transaction.
#[derive(Clone, Copy)]
pub struct TransactionSignatureCreator<'a> {
    transaction: &'a Transaction,
    input_index: usize,
    amount: i64,
    data: Option<&'a PrecomputedTransactionData>,
    options: SignOptions<'a>,
    checker: TransactionSignatureChecker<'a>,
}

impl<'a> TransactionSignatureCreator<'a> {
    /// Both constructors (`core:src/script/sign.cpp:40-52`). `amount` is the value of the output that is spent. Without
    /// `data` nothing of taproot is signed.
    pub fn new(
        transaction: &'a Transaction,
        input_index: usize,
        amount: i64,
        data: Option<&'a PrecomputedTransactionData>,
        options: SignOptions<'a>,
    ) -> Self {
        Self {
            transaction,
            input_index,
            amount,
            data,
            options,
            checker: TransactionSignatureChecker::new(transaction, input_index, amount, data),
        }
    }

    /// The last byte of a signature: what is left of the hash type when it is put into a vector of bytes.
    fn sighash_byte(sighash_type: i32) -> u8 {
        let [low, ..] = sighash_type.to_le_bytes();
        low
    }

    /// `ComputeSchnorrSignatureHash` (`core:src/script/sign.cpp:79-101`). Without annex and `OP_CODESEPARATOR`, and only when
    /// all outputs that are spent are known.
    fn schnorr_hash(&self, spend: TaprootSpend<'_>) -> Option<[u8; 32]> {
        let data = self.data.filter(|data| data.is_bip341_ready())?;
        let tapscript = match spend {
            TaprootSpend::KeyPath { .. } => None,
            TaprootSpend::ScriptPath { leaf_hash } => Some(Tapscript::new(*leaf_hash)),
        };
        schnorr_signature_hash(
            self.transaction,
            self.input_index,
            Self::sighash_byte(self.options.sighash_type),
            data,
            None,
            tapscript.as_ref(),
        )
    }

    /// A Schnorr signature with its hash type. `SIGHASH_DEFAULT` has none.
    fn with_sighash_type(&self, signature: [u8; 64]) -> Vec<u8> {
        let mut signature = signature.to_vec();
        if self.options.sighash_type != i32::from(SIGHASH_DEFAULT) {
            signature.push(Self::sighash_byte(self.options.sighash_type));
        }
        signature
    }
}

/// The participants of an aggregate key, if this is one of them, and its private key (`core:src/script/sign.cpp:122-130`,
/// `:150-158`).
fn participant_key<'d>(
    provider: &dyn SigningProvider,
    aggregate: &PubKey,
    participant: &PubKey,
    data: &'d SignatureData,
) -> Option<(Key, &'d [PubKey])> {
    let key = provider.get_key(&participant.id())?;
    let participants = data.musig2_pub_keys.get(aggregate)?;
    participants
        .contains(participant)
        .then_some((key, participants.as_slice()))
}

impl SignatureCreator for TransactionSignatureCreator<'_> {
    fn checker(&self) -> &dyn SignatureChecker {
        &self.checker
    }

    /// `core:src/script/sign.cpp:54-77`.
    fn create_sig(
        &self,
        provider: &dyn SigningProvider,
        key_id: &KeyId,
        script_code: &Script,
        sig_version: SigVersion,
    ) -> Option<Vec<u8>> {
        let key = provider.get_key(key_id)?;
        // "BASE/WITNESS_V0 signatures don't support explicit SIGHASH_DEFAULT, use SIGHASH_ALL instead."
        let hash_type = match self.options.sighash_type {
            0 => i32::from(SIGHASH_ALL),
            other => other,
        };
        let hash = match sig_version {
            SigVersion::Base => {
                legacy_signature_hash(script_code, self.transaction, self.input_index, hash_type)
            }
            SigVersion::WitnessV0 => {
                // Neither with an uncompressed key nor without a known amount.
                if !key.is_compressed() || !money_range(self.amount) {
                    return None;
                }
                witness_v0_signature_hash(
                    script_code,
                    self.transaction,
                    self.input_index,
                    hash_type,
                    self.amount,
                    self.data,
                )
            }
            SigVersion::Taproot | SigVersion::Tapscript => None,
        }?;
        let mut signature = key.sign(&hash).ok()?;
        signature.push(Self::sighash_byte(hash_type));
        Some(signature)
    }

    /// `core:src/script/sign.cpp:103-116`.
    fn create_schnorr_sig(
        &self,
        provider: &dyn SigningProvider,
        pub_key: &XOnlyPubKey,
        spend: TaprootSpend<'_>,
    ) -> Option<Vec<u8>> {
        let key = provider.get_key_by_x_only(pub_key)?;
        let hash = self.schnorr_hash(spend)?;
        let merkle_root = match spend {
            TaprootSpend::KeyPath { merkle_root } => merkle_root,
            TaprootSpend::ScriptPath { .. } => None,
        };
        // "Use uint256{} as aux_rnd for now."
        let signature = key.sign_schnorr(&hash, merkle_root, &[0; 32]).ok()?;
        Some(self.with_sighash_type(signature))
    }

    /// `core:src/script/sign.cpp:118-144`.
    fn create_musig2_nonce(
        &self,
        provider: &dyn SigningProvider,
        key: &MuSig2Key<'_>,
        participant: &PubKey,
        data: &SignatureData,
    ) -> Option<Vec<u8>> {
        let (own, participants) = participant_key(provider, key.aggregate, participant, data)?;
        let hash = self.schnorr_hash(key.spend)?;
        let random = self.options.random?;
        let (sec_nonce, pub_nonce) =
            create_nonce(random, &hash, &own, key.aggregate, participants)?;
        let session = musig::session_id(key.script_pub_key, participant, &hash, &pub_nonce);
        provider.set_musig2_sec_nonce(&session, sec_nonce);
        Some(pub_nonce)
    }

    /// `core:src/script/sign.cpp:146-190`.
    fn create_musig2_partial_sig(
        &self,
        provider: &dyn SigningProvider,
        key: &MuSig2Key<'_>,
        participant: &PubKey,
        data: &SignatureData,
    ) -> Option<[u8; 32]> {
        let (own, participants) = participant_key(provider, key.aggregate, participant, data)?;
        let pub_nonces = data.musig2_pub_nonces.get(&key.lookup_key())?;
        if pub_nonces.len() != participants.len() {
            return None;
        }
        let hash = self.schnorr_hash(key.spend)?;
        let pub_nonce = pub_nonces.get(participant)?;
        let session = musig::session_id(key.script_pub_key, participant, &hash, pub_nonce);
        let mut sec_nonce = provider.take_musig2_sec_nonce(&session)?;
        let message = MuSig2Message {
            sighash: &hash,
            aggregate: key.aggregate,
            participants,
            tweaks: key.tweaks,
            pub_nonces,
        };
        let signature = create_partial_sig(&message, &own, &mut sec_nonce);
        // A nonce that has not signed may do so later, as in Core, where it is deleted only after it has.
        if sec_nonce.is_valid() {
            provider.set_musig2_sec_nonce(&session, sec_nonce);
        }
        signature
    }

    /// `core:src/script/sign.cpp:192-220`.
    fn create_musig2_aggregate_sig(
        &self,
        key: &MuSig2Key<'_>,
        participants: &[PubKey],
        data: &SignatureData,
    ) -> Option<Vec<u8>> {
        let lookup_key = key.lookup_key();
        let pub_nonces = data.musig2_pub_nonces.get(&lookup_key)?;
        let partial_sigs = data.musig2_partial_sigs.get(&lookup_key)?;
        let hash = self.schnorr_hash(key.spend)?;
        let message = MuSig2Message {
            sighash: &hash,
            aggregate: key.aggregate,
            participants,
            tweaks: key.tweaks,
            pub_nonces,
        };
        let signature = create_aggregate_sig(&message, partial_sigs)?;
        Some(self.with_sighash_type(signature))
    }
}

/// `DUMMY_CHECKER` (`core:src/script/sign.cpp:940-953`): accepts every signature that is not empty, and every lock time.
#[derive(Debug, Clone, Copy, Default)]
pub struct DummySignatureChecker;

impl SignatureChecker for DummySignatureChecker {
    fn check_ecdsa_signature(
        &self,
        signature: &[u8],
        _pub_key: &[u8],
        _script_code: &Script,
        _sig_version: SigVersion,
    ) -> bool {
        !signature.is_empty()
    }

    fn check_schnorr_signature(
        &self,
        signature: &[u8],
        _pub_key: &XOnlyPubKey,
        _sig_version: SigVersion,
        _execution_data: &ExecutionData,
    ) -> Result<(), Option<ScriptError>> {
        if signature.is_empty() {
            return Err(None);
        }
        Ok(())
    }

    fn check_lock_time(&self, _lock_time: i64) -> bool {
        true
    }

    fn check_sequence(&self, _sequence: i64) -> bool {
        true
    }
}

/// `DummySignatureCreator` (`core:src/script/sign.cpp:955-1004`): signatures of the right size and form, of no key. It asks
/// the provider for no private key. [`DUMMY_SIGNATURE_CREATOR`] and [`DUMMY_MAXIMUM_SIGNATURE_CREATOR`] are the two there
/// are.
#[derive(Debug, Clone, Copy)]
pub struct DummySignatureCreator {
    /// The size of R in an ECDSA signature. S has 32 bytes.
    r_len: u8,
}

/// `DUMMY_SIGNATURE_CREATOR` (`core:src/script/sign.cpp:1003`): ECDSA signatures of 71 bytes with their hash type, the
/// size of those that Core's keys make; Schnorr signatures of 64 bytes.
pub static DUMMY_SIGNATURE_CREATOR: DummySignatureCreator = DummySignatureCreator { r_len: 32 };

/// `DUMMY_MAXIMUM_SIGNATURE_CREATOR` (`core:src/script/sign.cpp:1004`): ECDSA signatures of 72 bytes, the size of those of
/// another signer, which may not make its R low.
pub static DUMMY_MAXIMUM_SIGNATURE_CREATOR: DummySignatureCreator =
    DummySignatureCreator { r_len: 33 };

impl SignatureCreator for DummySignatureCreator {
    fn checker(&self) -> &dyn SignatureChecker {
        &DummySignatureChecker
    }

    /// `core:src/script/sign.cpp:963-977`: a DER encoding.
    fn create_sig(
        &self,
        _provider: &dyn SigningProvider,
        _key_id: &KeyId,
        _script_code: &Script,
        _sig_version: SigVersion,
    ) -> Option<Vec<u8>> {
        const S_LEN: u8 = 32;
        // An integer: its tag, its size, and a number of that size that is not negative and needs no leading zero.
        let integer = |len: u8| {
            let zeros = usize::from(len).saturating_sub(1);
            let mut bytes = vec![0x02, len, 0x01];
            bytes.resize(bytes.len().saturating_add(zeros), 0);
            bytes
        };
        let body = [integer(self.r_len), integer(S_LEN)].concat();
        let mut signature = vec![0x30, u8::try_from(body.len()).ok()?];
        signature.extend_from_slice(&body);
        signature.push(SIGHASH_ALL);
        Some(signature)
    }

    fn create_schnorr_sig(
        &self,
        _provider: &dyn SigningProvider,
        _pub_key: &XOnlyPubKey,
        _spend: TaprootSpend<'_>,
    ) -> Option<Vec<u8>> {
        Some(vec![0; 64])
    }

    fn create_musig2_nonce(
        &self,
        _provider: &dyn SigningProvider,
        _key: &MuSig2Key<'_>,
        _participant: &PubKey,
        _data: &SignatureData,
    ) -> Option<Vec<u8>> {
        Some(vec![0; PUB_NONCE_SIZE])
    }

    /// `uint256::ONE`, whose bytes are in the order of a hash.
    fn create_musig2_partial_sig(
        &self,
        _provider: &dyn SigningProvider,
        _key: &MuSig2Key<'_>,
        _participant: &PubKey,
        _data: &SignatureData,
    ) -> Option<[u8; 32]> {
        let mut one = [0; 32];
        let [first, ..] = &mut one;
        *first = 1;
        Some(one)
    }

    fn create_musig2_aggregate_sig(
        &self,
        _key: &MuSig2Key<'_>,
        _participants: &[PubKey],
        _data: &SignatureData,
    ) -> Option<Vec<u8>> {
        Some(vec![0; 64])
    }
}

redacted_debug! {
    TaprootSpend<'_> => "TaprootSpend",
    MuSig2Key<'_> => "MuSig2Key",
    TransactionSignatureCreator<'_> => "TransactionSignatureCreator",
}
