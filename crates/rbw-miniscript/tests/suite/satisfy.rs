//! `TestSatisfy` (`core:src/test/miniscript_tests.cpp:346-433`): satisfactions of a miniscript with more and more of its
//! conditions met, run by the interpreter.

use rbw_keys::serialize::{SizeCounter, write_bytes};
use rbw_keys::taproot_builder::TaprootBuilder;
use rbw_keys::{Script, XOnlyPubKey};
use rbw_miniscript::Availability;
use rbw_script::{ScriptError, VerifyFlags, verify_script};

use crate::rng::Rng;
use crate::support::{
    Challenge, Condition, Converter, TestChecker, TestNode, TestSatisfier, find_conditions,
};

/// `ScriptPubKey`, and what `SatisfactionToWitness` adds to a witness.
pub fn output(converter: Converter, script: &Script) -> (Script, Vec<Vec<u8>>) {
    let mut tail = vec![script.as_bytes().to_vec()];
    if !converter.0.is_tapscript() {
        return (Script::new().int(0).data(&script.witness_id()), tail);
    }
    let mut builder = TaprootBuilder::new();
    builder.add(0, script.as_bytes(), 0xc0, true);
    let key = builder.finalize(&XOnlyPubKey::NUMS_H).unwrap();
    let data = builder.spend_data().unwrap();
    let controls = data.scripts.values().next().unwrap();
    tail.push(controls.iter().next().unwrap().0.clone());
    (Script::new().int(1).data(&key.0), tail)
}

/// The size of a witness without the count of its elements.
fn serialized_size(stack: &[Vec<u8>]) -> usize {
    let mut counter = SizeCounter(0);
    for element in stack {
        write_bytes(&mut counter, element);
    }
    counter.0
}

/// The stack of a satisfaction, if there is one.
fn stack(
    node: &TestNode,
    satisfier: &mut TestSatisfier,
    nonmalleable: bool,
) -> Option<Vec<Vec<u8>>> {
    let satisfaction = node
        .satisfy(satisfier, nonmalleable)
        .expect("a consistent witness");
    (satisfaction.available == Availability::Yes).then_some(satisfaction.stack)
}

/// The test. `what` names the miniscript in a failure.
pub fn test_satisfy(converter: Converter, node: &TestNode, rng: &mut Rng, what: &str) {
    let script = converter.script(node);
    let (script_pub_key, tail) = output(converter, &script);
    let mut conditions: Vec<Condition> = find_conditions(node).into_iter().collect();
    for _ in 0..3 {
        for last in (1..conditions.len()).rev() {
            conditions.swap(last, rng.below(last + 1));
        }
        let mut satisfier = TestSatisfier::new(converter.0);
        let (mut before_mal, mut before_nonmal) = (false, false);
        for added in std::iter::once(None).chain(conditions.iter().map(Some)) {
            satisfier.supported.extend(added);
            let mal = stack(node, &mut satisfier, false);
            let nonmal = stack(node, &mut satisfier, true);
            let verify = |stack: &[Vec<u8>]| {
                verify_script(
                    &Script::new(),
                    &script_pub_key,
                    &[stack, &tail].concat(),
                    VerifyFlags::STANDARD,
                    &TestChecker(&satisfier),
                )
            };

            if let Some(nonmal) = &nonmal {
                // Bounded by the sizes of the node.
                let limit = node.stack_size().expect("a stack size");
                assert!(nonmal.len() <= usize::try_from(limit).unwrap(), "{what}");
                let limit = node.witness_size().expect("a witness size");
                assert!(
                    serialized_size(nonmal) <= usize::try_from(limit).unwrap(),
                    "{what}"
                );
                // The malleable one is the same.
                assert!(mal.as_ref() == Some(nonmal), "{what}");
                let result = verify(nonmal);
                if node.valid_satisfactions() {
                    assert_eq!(result, Ok(()), "{what}");
                }
                assert!(
                    match result {
                        Ok(()) => true,
                        Err(ScriptError::OpCount) => !node.check_ops_limit(),
                        Err(ScriptError::StackSize) => !node.check_stack_size(),
                        Err(_) => false,
                    },
                    "{what}: {result:?}"
                );
            }

            if let Some(mal) = &mal
                && nonmal.as_ref() != Some(mal)
            {
                let result = verify(mal);
                assert!(
                    matches!(
                        result,
                        Ok(()) | Err(ScriptError::OpCount | ScriptError::StackSize)
                    ),
                    "{what}: {result:?}"
                );
            }

            if node.is_sane() {
                assert_eq!(mal.is_some(), nonmal.is_some(), "{what}");
            }
            // A condition more never takes a satisfaction away, but it can make one malleable, unless it is a key.
            assert!(mal.is_some() >= before_mal, "{what}");
            if node.is_sane() || added.is_none_or(|(challenge, _)| *challenge == Challenge::Pk) {
                assert!(nonmal.is_some() >= before_nonmal, "{what}");
            }
            (before_mal, before_nonmal) = (mal.is_some(), nonmal.is_some());
        }

        let satisfiable = node.is_satisfiable(|_| true);
        assert_eq!(before_mal, satisfiable, "{what}");
        if node.is_sane() {
            assert_eq!(before_nonmal, satisfiable, "{what}");
        }
    }
}
