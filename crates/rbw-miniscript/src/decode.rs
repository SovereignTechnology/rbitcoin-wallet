//! Script to tree: `FromScript` (`core:src/script/miniscript.h:2213-2703`, `core:src/script/miniscript.cpp:368-419`).

use rbw_keys::Script;
use rbw_keys::opcode::{
    OP_0, OP_0NOTEQUAL, OP_1, OP_16, OP_ADD, OP_BOOLAND, OP_BOOLOR, OP_CHECKLOCKTIMEVERIFY,
    OP_CHECKMULTISIG, OP_CHECKMULTISIGVERIFY, OP_CHECKSEQUENCEVERIFY, OP_CHECKSIG, OP_CHECKSIGADD,
    OP_CHECKSIGVERIFY, OP_DUP, OP_ELSE, OP_ENDIF, OP_EQUAL, OP_EQUALVERIFY, OP_FROMALTSTACK,
    OP_HASH160, OP_HASH256, OP_IF, OP_IFDUP, OP_NOTIF, OP_NUMEQUAL, OP_NUMEQUALVERIFY,
    OP_PUSHDATA4, OP_RIPEMD160, OP_SHA256, OP_SIZE, OP_SWAP, OP_TOALTSTACK, OP_VERIFY,
};
use rbw_keys::script::{
    MAX_PUBKEYS_PER_MULTI_A, check_minimal_push, decode_op_n, script_num_from_bytes,
};

use crate::context::{FromScriptContext, MiniscriptContext};
use crate::node::{Fragment, Node, Own};

/// `Opcode` (`core:src/script/miniscript.h:193`): an opcode with what it pushes.
type Opcode = (u8, Vec<u8>);

/// `DecodeContext` (`core:src/script/miniscript.h:2226-2292`): what is expected next, or made of what was read. A script is read
/// from its end.
#[derive(Clone, Copy)]
enum Step {
    /// An expression of type B, K or V that is no `and_v`.
    SingleBkvExpr,
    /// Expressions of type B, K or V, as many as there are, in `and_v`s.
    BkvExpr,
    /// An expression of type W.
    WExpr,
    /// `OP_SWAP`, for an expression of type W that did not end with `OP_FROMALTSTACK`.
    Swap,
    /// `OP_TOALTSTACK`.
    Alt,
    /// The last expression gets this wrapper.
    Wrap(Fragment),
    /// Another expression before the last one, if there is one, and an `and_v` of them.
    MaybeAndV,
    /// This, of the last two expressions.
    Two(Fragment),
    /// `andor` of the last three expressions.
    Andor,
    /// The end of an expression of `thresh(k)` but the first, if there is one. `n` have been read.
    ThreshW { n: i64, k: i64 },
    /// `thresh(k)` of the last `n` expressions.
    ThreshE { n: i64, k: i64 },
    /// After the last expression before an `OP_ENDIF`.
    Endif,
    /// The same when an `OP_NOTIF` was before it.
    EndifNotif,
    /// After the expression before an `OP_ELSE`.
    EndifElse,
}

/// `DecomposeScript` (`core:src/script/miniscript.cpp:368-406`): the opcodes from the last to the first, the `VERIFY` forms as
/// two. `None` for a script with a push that is not minimal, or with an opcode and `OP_VERIFY` that should be one.
fn decompose(script: &Script) -> Option<Vec<Opcode>> {
    let mut out = Vec::new();
    let mut ops = script.ops();
    while !ops.is_at_end() {
        let (opcode, data) = ops.get_op()?;
        let mut data = data.to_vec();
        let mut kept = opcode;
        match opcode {
            OP_1..=OP_16 => data = vec![decode_op_n(opcode)?],
            OP_CHECKSIGVERIFY | OP_CHECKMULTISIGVERIFY | OP_EQUALVERIFY | OP_NUMEQUALVERIFY => {
                let first = match opcode {
                    OP_CHECKSIGVERIFY => OP_CHECKSIG,
                    OP_CHECKMULTISIGVERIFY => OP_CHECKMULTISIG,
                    OP_EQUALVERIFY => OP_EQUAL,
                    _ => OP_NUMEQUAL,
                };
                out.push((first, Vec::new()));
                kept = OP_VERIFY;
            }
            // `IsPushdataOp` (`core:src/script/solver.h:39-42`).
            1..=OP_PUSHDATA4 if !check_minimal_push(&data, opcode) => return None,
            OP_CHECKSIG | OP_CHECKMULTISIG | OP_EQUAL | OP_NUMEQUAL
                if ops.rest().first() == Some(&OP_VERIFY) =>
            {
                return None;
            }
            _ => {}
        }
        out.push((kept, data));
    }
    out.reverse();
    Some(out)
}

/// `ParseScriptNumber` (`core:src/script/miniscript.cpp:408-419`): the number that is pushed, if it is one.
fn number((opcode, data): &Opcode) -> Option<i64> {
    if *opcode == OP_0 {
        return Some(0);
    }
    if data.is_empty() {
        return None;
    }
    if (1..=OP_PUSHDATA4).contains(opcode) && !check_minimal_push(data, *opcode) {
        return None;
    }
    script_num_from_bytes(data, true).ok()
}

/// The opcodes not read yet, and what has been read.
struct Decoder<'a, C: FromScriptContext> {
    rest: &'a [Opcode],
    context: &'a mut C,
    kind: MiniscriptContext,
    todo: Vec<Step>,
    constructed: Vec<Node<C::Key>>,
}

/// `FromScript` (`core:src/script/miniscript.h:2690-2703`): the miniscript of a script. It is valid, and may not be sane. `None` for
/// a script that is none.
pub fn from_script<C: FromScriptContext>(script: &Script, context: &mut C) -> Option<Node<C::Key>> {
    let kind = context.ms_context();
    if script.len() > kind.max_script_size() {
        return None;
    }
    let opcodes = decompose(script)?;
    let decoder = Decoder {
        rest: &opcodes,
        context,
        kind,
        todo: vec![Step::BkvExpr],
        constructed: Vec::new(),
    };
    decoder.run()
}

impl<C: FromScriptContext> Decoder<'_, C> {
    /// `DecodeScript` (`core:src/script/miniscript.h:2294-2680`), and that nothing is left (`:2701`).
    fn run(mut self) -> Option<Node<C::Key>> {
        while let Some(step) = self.todo.pop() {
            // It is not going to be valid.
            if self.constructed.last().is_some_and(|last| !last.is_valid()) {
                return None;
            }
            self.step(step)?;
        }
        let mut top = self.constructed.pop()?;
        if !self.constructed.is_empty() {
            return None;
        }
        top.duplicate_key_check(&*self.context);
        (top.is_valid_top_level() && self.rest.is_empty()).then_some(top)
    }

    fn push(
        &mut self,
        fragment: Fragment,
        subs: Vec<Node<C::Key>>,
        own: Own<C::Key>,
    ) -> Option<()> {
        self.constructed
            .push(Node::new(self.kind, fragment, subs, own)?);
        Some(())
    }

    /// Replaces the last `count` expressions by a node of this kind. They were read backwards, so the last is the first.
    fn combine(&mut self, fragment: Fragment, count: usize, own: Own<C::Key>) -> Option<()> {
        let start = self.constructed.len().checked_sub(count)?;
        let mut subs = self.constructed.split_off(start);
        subs.reverse();
        self.push(fragment, subs, own)
    }

    /// Reads this opcode.
    fn take(&mut self, opcode: u8) -> bool {
        match self.rest {
            [(first, _), after @ ..] if *first == opcode => {
                self.rest = after;
                true
            }
            _ => false,
        }
    }

    fn step(&mut self, step: Step) -> Option<()> {
        match step {
            Step::SingleBkvExpr => return self.single(),
            Step::BkvExpr => self.todo.extend([Step::MaybeAndV, Step::SingleBkvExpr]),
            Step::WExpr => {
                if self.rest.is_empty() {
                    return None;
                }
                let end = if self.take(OP_FROMALTSTACK) {
                    Step::Alt
                } else {
                    Step::Swap
                };
                self.todo.extend([end, Step::BkvExpr]);
            }
            Step::MaybeAndV => {
                // No expression ends with one of these.
                let more = match self.rest {
                    [] => false,
                    [(opcode, _), ..] => !matches!(
                        *opcode,
                        OP_IF | OP_ELSE | OP_NOTIF | OP_TOALTSTACK | OP_SWAP
                    ),
                };
                if more {
                    self.todo.extend([Step::Two(Fragment::AndV), Step::BkvExpr]);
                }
            }
            Step::Swap => {
                if !self.take(OP_SWAP) {
                    return None;
                }
                return self.combine(Fragment::WrapS, 1, Own::nothing());
            }
            Step::Alt => {
                if !self.take(OP_TOALTSTACK) {
                    return None;
                }
                return self.combine(Fragment::WrapA, 1, Own::nothing());
            }
            Step::Wrap(fragment) => return self.combine(fragment, 1, Own::nothing()),
            Step::Two(fragment) => return self.combine(fragment, 2, Own::nothing()),
            Step::Andor => return self.andor(),
            Step::ThreshW { n, k } => {
                if self.rest.is_empty() {
                    return None;
                }
                let n = n.checked_add(1)?;
                if self.take(OP_ADD) {
                    self.todo.extend([Step::ThreshW { n, k }, Step::WExpr]);
                } else {
                    // The first one is dissatisfiable, so no `and_v`.
                    self.todo
                        .extend([Step::ThreshE { n, k }, Step::SingleBkvExpr]);
                }
            }
            Step::ThreshE { n, k } => {
                if k < 1 || k > n {
                    return None;
                }
                let count = usize::try_from(n).ok()?;
                let own = Own::number(u32::try_from(k).ok()?);
                return self.combine(Fragment::Thresh, count, own);
            }
            Step::Endif => {
                if self.take(OP_ELSE) {
                    // `andor` or `or_i`.
                    self.todo.extend([Step::EndifElse, Step::BkvExpr]);
                } else if self.take(OP_IF) {
                    if self.take(OP_DUP) {
                        self.todo.push(Step::Wrap(Fragment::WrapD));
                    } else if self.take(OP_0NOTEQUAL) && self.take(OP_SIZE) {
                        self.todo.push(Step::Wrap(Fragment::WrapJ));
                    } else {
                        return None;
                    }
                } else if self.take(OP_NOTIF) {
                    self.todo.push(Step::EndifNotif);
                } else {
                    return None;
                }
            }
            Step::EndifNotif => {
                if self.rest.is_empty() {
                    return None;
                }
                let end = if self.take(OP_IFDUP) {
                    Fragment::OrD
                } else {
                    Fragment::OrC
                };
                // The first one is dissatisfiable, so no `and_v`.
                self.todo.extend([Step::Two(end), Step::SingleBkvExpr]);
            }
            Step::EndifElse => {
                if self.take(OP_IF) {
                    return self.combine(Fragment::OrI, 2, Own::nothing());
                }
                if !self.take(OP_NOTIF) {
                    return None;
                }
                // The first one is dissatisfiable, so no `and_v`.
                self.todo.extend([Step::Andor, Step::SingleBkvExpr]);
            }
        }
        Some(())
    }

    /// `andor` (`core:src/script/miniscript.h:2579-2588`). In the script its third expression is before the second.
    fn andor(&mut self) -> Option<()> {
        let x = self.constructed.pop()?;
        let z = self.constructed.pop()?;
        let y = self.constructed.pop()?;
        self.push(Fragment::Andor, vec![x, y, z], Own::nothing())
    }

    /// `SINGLE_BKV_EXPR` (`core:src/script/miniscript.h:2315-2489`).
    fn single(&mut self) -> Option<()> {
        let rest = self.rest;
        let (opcode, data) = rest.first()?;
        let opcode = *opcode;
        let after_one = rest.get(1..)?;

        // Constants.
        if opcode == OP_1 || opcode == OP_0 {
            self.rest = after_one;
            let constant = if opcode == OP_1 {
                Fragment::Just1
            } else {
                Fragment::Just0
            };
            return self.push(constant, Vec::new(), Own::nothing());
        }
        // Keys.
        if data.len() == 33 || data.len() == 32 {
            let key = self.context.key_from_pk_bytes(data)?;
            self.rest = after_one;
            return self.push(Fragment::PkK, Vec::new(), Own::keys(vec![key], 0));
        }
        if let [
            (OP_VERIFY, _),
            (OP_EQUAL, _),
            (_, hash),
            (OP_HASH160, _),
            (OP_DUP, _),
            after @ ..,
        ] = rest
            && hash.len() == 20
        {
            let key = self.context.key_from_pkh_bytes(hash)?;
            self.rest = after;
            return self.push(Fragment::PkH, Vec::new(), Own::keys(vec![key], 0));
        }
        // Time locks.
        if let [
            (OP_CHECKSEQUENCEVERIFY | OP_CHECKLOCKTIMEVERIFY, _),
            pushed,
            after @ ..,
        ] = rest
            && let Some(time) = number(pushed)
        {
            self.rest = after;
            let time = u32::try_from(time)
                .ok()
                .filter(|time| (1..=0x7fff_ffff).contains(time))?;
            let fragment = if opcode == OP_CHECKSEQUENCEVERIFY {
                Fragment::Older
            } else {
                Fragment::After
            };
            return self.push(fragment, Vec::new(), Own::number(time));
        }
        // Hashes.
        if let [
            (OP_EQUAL, _),
            (_, hash),
            (hash_opcode, _),
            (OP_VERIFY, _),
            (OP_EQUAL, _),
            size,
            (OP_SIZE, _),
            after @ ..,
        ] = rest
            && number(size) == Some(32)
        {
            let fragment = match (*hash_opcode, hash.len()) {
                (OP_SHA256, 32) => Some(Fragment::Sha256),
                (OP_RIPEMD160, 20) => Some(Fragment::Ripemd160),
                (OP_HASH256, 32) => Some(Fragment::Hash256),
                (OP_HASH160, 20) => Some(Fragment::Hash160),
                _ => None,
            };
            if let Some(fragment) = fragment {
                self.rest = after;
                return self.push(fragment, Vec::new(), Own::data(hash.clone()));
            }
        }
        if rest.len() >= 3 && opcode == OP_CHECKMULTISIG {
            return self.multi();
        }
        if rest.len() >= 4 && opcode == OP_NUMEQUAL {
            return self.multi_a();
        }
        // The wrappers are read without `and_v`: `c:and_v(X,Y)` has the script of `and_v(X,c:Y)`.
        let wrapper = match opcode {
            OP_CHECKSIG => Some(Fragment::WrapC),
            OP_VERIFY => Some(Fragment::WrapV),
            OP_0NOTEQUAL => Some(Fragment::WrapN),
            _ => None,
        };
        if let Some(wrapper) = wrapper {
            self.rest = after_one;
            self.todo.extend([Step::Wrap(wrapper), Step::SingleBkvExpr]);
            return Some(());
        }
        if let [(OP_EQUAL, _), threshold, after @ ..] = rest
            && !after.is_empty()
            && let Some(k) = number(threshold)
        {
            if k < 1 {
                return None;
            }
            self.rest = after;
            self.todo.push(Step::ThreshW { n: 0, k });
            return Some(());
        }
        if opcode == OP_ENDIF {
            self.rest = after_one;
            self.todo.extend([Step::Endif, Step::BkvExpr]);
            return Some(());
        }
        // Without `and_v` as well: `or_b(and_v(X,Y),Z)` has the script of `and_v(X,or_b(Y,Z))`, and is not valid.
        let binary = match opcode {
            OP_BOOLAND => Fragment::AndB,
            OP_BOOLOR => Fragment::OrB,
            _ => return None,
        };
        self.rest = after_one;
        self.todo
            .extend([Step::Two(binary), Step::SingleBkvExpr, Step::WExpr]);
        Some(())
    }

    /// `multi` (`core:src/script/miniscript.h:2378-2397`).
    fn multi(&mut self) -> Option<()> {
        if self.kind.is_tapscript() {
            return None;
        }
        let [_, count, after @ ..] = self.rest else {
            return None;
        };
        let count = usize::try_from(number(count)?)
            .ok()
            .filter(|count| (1..=20).contains(count))?;
        let (pushes, after) = after.split_at_checked(count)?;
        let (threshold, after) = after.split_first()?;
        let mut keys = Vec::with_capacity(count);
        for (_, data) in pushes {
            if data.len() != 33 {
                return None;
            }
            keys.push(self.context.key_from_pk_bytes(data)?);
        }
        let k = number(threshold)?;
        let k = u32::try_from(k).ok()?;
        if k < 1 || usize::try_from(k).ok()? > count {
            return None;
        }
        self.rest = after;
        keys.reverse();
        self.push(Fragment::Multi, Vec::new(), Own::keys(keys, k))
    }

    /// `multi_a` (`core:src/script/miniscript.h:2398-2427`).
    fn multi_a(&mut self) -> Option<()> {
        if !self.kind.is_tapscript() {
            return None;
        }
        let [_, threshold, after @ ..] = self.rest else {
            return None;
        };
        let k = usize::try_from(number(threshold)?).ok()?;
        if !(1..=MAX_PUBKEYS_PER_MULTI_A).contains(&k) {
            return None;
        }
        if after.len() < k.checked_mul(2)? {
            return None;
        }
        let mut rest = after;
        let mut keys = Vec::with_capacity(k);
        loop {
            let [(check, _), (_, data), after @ ..] = rest else {
                return None;
            };
            if *check != OP_CHECKSIGADD && *check != OP_CHECKSIG {
                return None;
            }
            if data.len() != 32 {
                return None;
            }
            keys.push(self.context.key_from_pk_bytes(data)?);
            if keys.len() > MAX_PUBKEYS_PER_MULTI_A {
                return None;
            }
            rest = after;
            if *check == OP_CHECKSIG {
                break;
            }
        }
        if keys.len() < k {
            return None;
        }
        self.rest = rest;
        keys.reverse();
        let k = u32::try_from(k).ok()?;
        self.push(Fragment::MultiA, Vec::new(), Own::keys(keys, k))
    }
}
