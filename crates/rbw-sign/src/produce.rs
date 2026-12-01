//! `ProduceSignature` and what it is made of (`core:src/script/sign.cpp:222-281`, `:638-817`).

use rbw_descriptor::{ScriptId, SigningProvider};
use rbw_keys::hash::ripemd160;
use rbw_keys::opcode::{OP_1NEGATE, OP_CHECKSIG, OP_DUP, OP_EQUALVERIFY, OP_HASH160};
use rbw_keys::script::encode_op_n;
use rbw_keys::signature_data::{SigPair, SignatureData};
use rbw_keys::solver::{TxoutType, solve};
use rbw_keys::{KeyId, PubKey, Script, XOnlyPubKey};
use rbw_script::{SigVersion, VerifyFlags, verify_script};

use crate::creator::SignatureCreator;
use crate::miniscript::satisfy_witness_script;

/// The stack that satisfies a script.
pub(crate) type Stack = Vec<Vec<u8>>;

/// What the functions of `ProduceSignature` share.
pub(crate) struct Signing<'a> {
    pub(crate) provider: &'a dyn SigningProvider,
    pub(crate) creator: &'a dyn SignatureCreator,
    pub(crate) data: &'a mut SignatureData,
}

/// What `SignStep` found.
pub(crate) struct Step {
    /// The kind of the script.
    kind: TxoutType,
    /// Whether the script is completely satisfied; for a script or witness hash, whether what it hashes is known.
    solved: bool,
    /// What satisfies the script, as far as it goes: the signatures of a multisig that has too few are here, too.
    stack: Stack,
}

impl Signing<'_> {
    /// `GetCScript` (`core:src/script/sign.cpp:222-236`). A script that is not known is the empty one, which has an
    /// identifier as well.
    fn get_cscript(&self, id: &ScriptId) -> Option<Script> {
        if let Some(script) = self.provider.get_cscript(id) {
            return Some(script);
        }
        [&self.data.redeem_script, &self.data.witness_script]
            .into_iter()
            .find(|script| ScriptId::of(script) == *id)
            .cloned()
    }

    /// `GetPubKey` (`core:src/script/sign.cpp:238-259`).
    pub(crate) fn get_pub_key(&self, id: &KeyId) -> Option<PubKey> {
        if let Some(pair) = self.data.signatures.get(id) {
            return Some(pair.pub_key);
        }
        if let Some((key, _)) = self.data.misc_pub_keys.get(id) {
            return Some(*key);
        }
        if let Some(key) = self.data.tap_pub_keys.get(id) {
            return Some(key.even_pub_key());
        }
        self.provider.get_pub_key(id)
    }

    /// `CreateSig` (`core:src/script/sign.cpp:261-281`): the signature of a key, which is also put into the data.
    pub(crate) fn create_sig(
        &mut self,
        pub_key: &PubKey,
        script_code: &Script,
        sig_version: SigVersion,
    ) -> Option<Vec<u8>> {
        let id = pub_key.id();
        if let Some(pair) = self.data.signatures.get(&id) {
            return Some(pair.signature.clone());
        }
        if let Some(origin) = self.provider.get_key_origin(&id) {
            self.data
                .misc_pub_keys
                .entry(id)
                .or_insert((*pub_key, origin));
        }
        let signature = self
            .creator
            .create_sig(self.provider, &id, script_code, sig_version);
        match &signature {
            Some(signature) => {
                let pair = SigPair {
                    pub_key: *pub_key,
                    signature: signature.clone(),
                };
                self.data.signatures.insert(id, pair);
            }
            None => self.data.missing_sigs.push(id),
        }
        signature
    }

    /// The `MULTISIG` case of `SignStep` (`core:src/script/sign.cpp:686-705`). Every key signs, not only as many as are
    /// needed: a PSBT is to have all signatures that can be made.
    fn sign_multisig(
        &mut self,
        script: &Script,
        solutions: &[Vec<u8>],
        sig_version: SigVersion,
    ) -> Option<(bool, Stack)> {
        let (required, keys) = solutions.split_first()?;
        let (_, keys) = keys.split_last()?;
        // One element more: `OP_CHECKMULTISIG` takes one too many.
        let size = usize::from(*required.first()?).saturating_add(1);
        let mut stack = vec![Vec::new()];
        for key in keys {
            let signature = self.create_sig(&PubKey::from_slice(key), script, sig_version);
            stack.extend(signature.filter(|_| stack.len() < size));
        }
        let solved = stack.len() == size;
        // Core's loop runs `i + ret.size() < required + 1`, with both growing: it fills in half of what is missing.
        let mut round = 0usize;
        while round.saturating_add(stack.len()) < size {
            stack.push(Vec::new());
            round = round.saturating_add(1);
        }
        Some((solved, stack))
    }

    /// `SignStep` (`core:src/script/sign.cpp:638-726`).
    fn sign_step(&mut self, script: &Script, sig_version: SigVersion) -> Step {
        let (kind, solutions) = solve(script);
        let mut step = Step {
            kind,
            solved: false,
            stack: Vec::new(),
        };
        // Every kind that has a first solution gets here with one.
        let first = solutions.first().map(Vec::as_slice).unwrap_or_default();
        match kind {
            TxoutType::NonStandard | TxoutType::NullData | TxoutType::WitnessUnknown => {}
            TxoutType::PubKey => {
                let key = PubKey::from_slice(first);
                step.stack
                    .extend(self.create_sig(&key, script, sig_version));
                step.solved = !step.stack.is_empty();
            }
            TxoutType::PubKeyHash => {
                let Ok(id) = first.try_into().map(KeyId) else {
                    return step;
                };
                let Some(key) = self.get_pub_key(&id) else {
                    self.data.missing_pub_keys.push(id);
                    return step;
                };
                if let Some(signature) = self.create_sig(&key, script, sig_version) {
                    step.stack = vec![signature, key.as_bytes().to_vec()];
                    step.solved = true;
                }
            }
            TxoutType::ScriptHash => {
                let Ok(hash) = first.try_into() else {
                    return step;
                };
                if let Some(script) = self.get_cscript(&ScriptId(hash)) {
                    step.stack.push(script.into_bytes());
                    step.solved = true;
                } else {
                    self.data.missing_redeem_script = hash;
                }
            }
            TxoutType::Multisig => {
                if let Some((solved, stack)) = self.sign_multisig(script, &solutions, sig_version) {
                    step.solved = solved;
                    step.stack = stack;
                }
            }
            TxoutType::WitnessV0KeyHash => {
                step.stack.push(first.to_vec());
                step.solved = true;
            }
            TxoutType::WitnessV0ScriptHash => {
                let Ok(hash) = first.try_into() else {
                    return step;
                };
                if let Some(script) = self.get_cscript(&ScriptId(ripemd160(first))) {
                    step.stack.push(script.into_bytes());
                    step.solved = true;
                } else {
                    self.data.missing_witness_script = hash;
                }
            }
            TxoutType::WitnessV1Taproot => {
                let Ok(output) = first.try_into().map(XOnlyPubKey) else {
                    return step;
                };
                if let Some(stack) = self.sign_taproot(&output) {
                    step.stack = stack;
                    step.solved = true;
                }
            }
            TxoutType::Anchor => step.solved = true,
        }
        step
    }
}

/// `PushAll` (`core:src/script/sign.cpp:728-743`): a script that pushes these, each in its shortest form.
fn push_all(values: &[Vec<u8>]) -> Script {
    values
        .iter()
        .fold(Script::new(), |script, value| match value.as_slice() {
            [] => script.op(0),
            [0x81] => script.op(OP_1NEGATE),
            [n @ 1..=16] => match encode_op_n(*n) {
                Some(opcode) => script.op(opcode),
                None => script.data(value),
            },
            _ => script.data(value),
        })
}

/// `ProduceSignature` (`core:src/script/sign.cpp:745-817`): signs for `script_pub_key` with the keys of `provider` as far as
/// that goes, and puts what comes of it into `data`: the input's script and witness, the signatures by key, and what is
/// missing. Whether the input is complete: the result has passed [`verify_script`] with the standard flags and the
/// checker of `creator`.
///
/// What is in `data` already is used: signatures, scripts, preimages, MuSig2 nonces. Data that is complete is left as it
/// is.
pub fn produce_signature(
    provider: &dyn SigningProvider,
    creator: &dyn SignatureCreator,
    script_pub_key: &Script,
    data: &mut SignatureData,
) -> bool {
    if data.complete {
        return true;
    }
    let mut signing = Signing {
        provider,
        creator,
        data,
    };
    let mut step = signing.sign_step(script_pub_key, SigVersion::Base);
    let mut redeem_script = None;
    if step.solved && step.kind == TxoutType::ScriptHash {
        // The stack is the script that is to be satisfied in place of the hash.
        let script = Script::from(step.stack.pop().unwrap_or_default());
        signing.data.redeem_script = script.clone();
        step = signing.sign_step(&script, SigVersion::Base);
        step.solved &= step.kind != TxoutType::ScriptHash;
        redeem_script = Some(script);
    }

    if step.solved && step.kind == TxoutType::WitnessV0KeyHash {
        let hash = step.stack.pop().unwrap_or_default();
        let script = Script::new()
            .op(OP_DUP)
            .op(OP_HASH160)
            .data(&hash)
            .op(OP_EQUALVERIFY)
            .op(OP_CHECKSIG);
        let inner = signing.sign_step(&script, SigVersion::WitnessV0);
        step.solved = inner.solved;
        signing.data.script_witness = inner.stack;
        signing.data.witness = true;
        step.stack.clear();
    } else if step.solved && step.kind == TxoutType::WitnessV0ScriptHash {
        let script = Script::from(step.stack.pop().unwrap_or_default());
        signing.data.witness_script = script.clone();
        let mut inner = signing.sign_step(&script, SigVersion::WitnessV0);
        step.solved = inner.solved
            && !matches!(
                inner.kind,
                TxoutType::ScriptHash
                    | TxoutType::WitnessV0ScriptHash
                    | TxoutType::WitnessV0KeyHash
            );
        // Not when there is something on the stack: the signatures of an incomplete multisig are kept there, for
        // `data_from_transaction` to find them.
        if !step.solved
            && inner.stack.is_empty()
            && let Some(stack) = satisfy_witness_script(&mut signing, &script)
        {
            inner.stack = stack;
            step.solved = true;
        }
        inner.stack.push(script.into_bytes());
        signing.data.script_witness = inner.stack;
        signing.data.witness = true;
        step.stack.clear();
    } else if step.kind == TxoutType::WitnessV1Taproot && redeem_script.is_none() {
        signing.data.witness = true;
        if step.solved {
            signing.data.script_witness = std::mem::take(&mut step.stack);
        }
        step.stack.clear();
    }
    // Core's last case is an unknown witness program that is solved. `SignStep` solves none.

    let data = signing.data;
    if !data.witness {
        data.script_witness.clear();
    }
    if let Some(script) = redeem_script {
        step.stack.push(script.into_bytes());
    }
    data.script_sig = push_all(&step.stack);

    data.complete = step.solved
        && verify_script(
            &data.script_sig,
            script_pub_key,
            &data.script_witness,
            VerifyFlags::STANDARD,
            creator.checker(),
        )
        .is_ok();
    data.complete
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `core:src/script/sign.cpp:728-743`.
    #[test]
    fn pushes_are_the_shortest() {
        let values = [vec![], vec![1], vec![16], vec![17], vec![0], vec![0x81]];
        let script = push_all(&values);
        let expected = [0x00, 0x51, 0x60, 0x01, 17, 0x01, 0, 0x4f];
        assert_eq!(script.as_bytes(), expected);
        assert_eq!(push_all(&[vec![7; 76]]).as_bytes()[..2], [0x4c, 76]);
    }
}
