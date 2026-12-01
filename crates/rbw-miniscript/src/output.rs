//! The script and the text of a tree: `ToScript` and `ToString` (`core:src/script/miniscript.h:797-1001`).
//!
//! Core puts together the results of the subexpressions at each node. Here the pieces are written from left to right, which
//! is the same without the copies.

use rbw_coreutil::hex_str;
use rbw_keys::Script;
use rbw_keys::opcode::{
    OP_0, OP_0NOTEQUAL, OP_1, OP_ADD, OP_BOOLAND, OP_BOOLOR, OP_CHECKLOCKTIMEVERIFY,
    OP_CHECKMULTISIG, OP_CHECKMULTISIGVERIFY, OP_CHECKSEQUENCEVERIFY, OP_CHECKSIG, OP_CHECKSIGADD,
    OP_CHECKSIGVERIFY, OP_DUP, OP_ELSE, OP_ENDIF, OP_EQUAL, OP_EQUALVERIFY, OP_FROMALTSTACK,
    OP_HASH160, OP_HASH256, OP_IF, OP_IFDUP, OP_NOTIF, OP_NUMEQUAL, OP_NUMEQUALVERIFY,
    OP_RIPEMD160, OP_SHA256, OP_SIZE, OP_SWAP, OP_TOALTSTACK, OP_VERIFY,
};

use crate::context::{ToScriptContext, ToStringContext};
use crate::node::{Fragment, Node};
use crate::types::mst;

/// What is still to be written of a script.
enum ScriptStep<'a, K> {
    /// A node, and whether an `OP_VERIFY` follows, which may become a part of its last opcode.
    Node(&'a Node<K>, bool),
    Op(u8),
    Int(i64),
}

/// What is still to be written of a text.
enum TextStep<'a, K> {
    /// A node, and whether its parent is a wrapper, after which a colon comes before what is none.
    Node(&'a Node<K>, bool),
    Text(&'static str),
}

/// A size as a number of a script.
fn size(n: usize) -> i64 {
    i64::try_from(n).unwrap_or(i64::MAX)
}

impl<K> Node<K> {
    /// `ToScript` (`core:src/script/miniscript.h:797-874`). `None` for a key that the context does not know, and for `multi` in a
    /// tapscript or `multi_a` elsewhere, for which Core throws; no parser makes one.
    pub fn to_script<C: ToScriptContext<Key = K>>(&self, context: &C) -> Option<Script> {
        use ScriptStep as Step;
        let tapscript = self.context.is_tapscript();
        let mut script = Script::new();
        let mut todo = vec![Step::Node(self, false)];
        while let Some(step) = todo.pop() {
            let (node, verify) = match step {
                Step::Op(opcode) => {
                    script = script.op(opcode);
                    continue;
                }
                Step::Int(n) => {
                    script = script.int(n);
                    continue;
                }
                Step::Node(node, verify) => (node, verify),
            };
            let or_verify = |opcode: u8, with_verify: u8| if verify { with_verify } else { opcode };
            let k = i64::from(node.k);
            // The subexpressions, with the steps after the first opcodes.
            let sub = |index: usize, verify: bool| {
                node.subs.get(index).map(|sub| Step::Node(sub, verify))
            };
            let (x, y, z) = (sub(0, false), sub(1, false), sub(2, false));
            match node.fragment {
                Fragment::PkK => script = script.data(&context.to_pk_bytes(node.keys.first()?)?),
                Fragment::PkH => {
                    let hash = context.to_pkh_bytes(node.keys.first()?)?;
                    script = script
                        .op(OP_DUP)
                        .op(OP_HASH160)
                        .data(&hash)
                        .op(OP_EQUALVERIFY);
                }
                Fragment::Older => script = script.int(k).op(OP_CHECKSEQUENCEVERIFY),
                Fragment::After => script = script.int(k).op(OP_CHECKLOCKTIMEVERIFY),
                Fragment::Sha256 | Fragment::Ripemd160 | Fragment::Hash256 | Fragment::Hash160 => {
                    let hash = match node.fragment {
                        Fragment::Sha256 => OP_SHA256,
                        Fragment::Ripemd160 => OP_RIPEMD160,
                        Fragment::Hash256 => OP_HASH256,
                        _ => OP_HASH160,
                    };
                    script = script
                        .op(OP_SIZE)
                        .int(32)
                        .op(OP_EQUALVERIFY)
                        .op(hash)
                        .data(&node.data)
                        .op(or_verify(OP_EQUAL, OP_EQUALVERIFY));
                }
                Fragment::Just1 => script = script.op(OP_1),
                Fragment::Just0 => script = script.op(OP_0),
                Fragment::WrapA => {
                    script = script.op(OP_TOALTSTACK);
                    todo.push(Step::Op(OP_FROMALTSTACK));
                    todo.extend(x);
                }
                Fragment::WrapS => {
                    script = script.op(OP_SWAP);
                    todo.extend(sub(0, verify));
                }
                Fragment::WrapC => {
                    todo.push(Step::Op(or_verify(OP_CHECKSIG, OP_CHECKSIGVERIFY)));
                    todo.extend(x);
                }
                Fragment::WrapD => {
                    script = script.op(OP_DUP).op(OP_IF);
                    todo.push(Step::Op(OP_ENDIF));
                    todo.extend(x);
                }
                Fragment::WrapV => {
                    if node.subs.first()?.typ.has(mst!("x")) {
                        todo.push(Step::Op(OP_VERIFY));
                    }
                    todo.extend(sub(0, true));
                }
                Fragment::WrapJ => {
                    script = script.op(OP_SIZE).op(OP_0NOTEQUAL).op(OP_IF);
                    todo.push(Step::Op(OP_ENDIF));
                    todo.extend(x);
                }
                Fragment::WrapN => {
                    todo.push(Step::Op(OP_0NOTEQUAL));
                    todo.extend(x);
                }
                Fragment::AndV => {
                    todo.extend(sub(1, verify));
                    todo.extend(x);
                }
                Fragment::AndB | Fragment::OrB => {
                    let and = node.fragment == Fragment::AndB;
                    todo.push(Step::Op(if and { OP_BOOLAND } else { OP_BOOLOR }));
                    todo.extend(y);
                    todo.extend(x);
                }
                Fragment::OrD | Fragment::OrC => {
                    todo.push(Step::Op(OP_ENDIF));
                    todo.extend(y);
                    todo.push(Step::Op(OP_NOTIF));
                    if node.fragment == Fragment::OrD {
                        todo.push(Step::Op(OP_IFDUP));
                    }
                    todo.extend(x);
                }
                Fragment::OrI => {
                    script = script.op(OP_IF);
                    todo.push(Step::Op(OP_ENDIF));
                    todo.extend(y);
                    todo.push(Step::Op(OP_ELSE));
                    todo.extend(x);
                }
                Fragment::Andor => {
                    todo.push(Step::Op(OP_ENDIF));
                    todo.extend(y);
                    todo.push(Step::Op(OP_ELSE));
                    todo.extend(z);
                    todo.push(Step::Op(OP_NOTIF));
                    todo.extend(x);
                }
                Fragment::Multi => {
                    if tapscript {
                        return None;
                    }
                    script = script.int(k);
                    for key in &node.keys {
                        script = script.data(&context.to_pk_bytes(key)?);
                    }
                    script = script
                        .int(size(node.keys.len()))
                        .op(or_verify(OP_CHECKMULTISIG, OP_CHECKMULTISIGVERIFY));
                }
                Fragment::MultiA => {
                    if !tapscript {
                        return None;
                    }
                    for (index, key) in node.keys.iter().enumerate() {
                        script = script.data(&context.to_pk_bytes(key)?).op(if index == 0 {
                            OP_CHECKSIG
                        } else {
                            OP_CHECKSIGADD
                        });
                    }
                    script = script.int(k).op(or_verify(OP_NUMEQUAL, OP_NUMEQUALVERIFY));
                }
                Fragment::Thresh => {
                    todo.push(Step::Op(or_verify(OP_EQUAL, OP_EQUALVERIFY)));
                    todo.push(Step::Int(k));
                    for sub in node.subs.iter().skip(1).rev() {
                        todo.push(Step::Op(OP_ADD));
                        todo.push(Step::Node(sub, false));
                    }
                    todo.extend(x);
                }
            }
        }
        Some(script)
    }

    /// `ToString` (`core:src/script/miniscript.h:876-1001`): gives the pieces of the text to `out`, and says whether one of its keys
    /// was a private one. `None`, perhaps in the middle of the text, for a key that has none, and where
    /// [`Node::to_script`] has none.
    pub fn write_string<C: ToStringContext<Key = K>>(
        &self,
        context: &C,
        out: &mut dyn FnMut(&str),
    ) -> Option<bool> {
        use TextStep as Step;
        let tapscript = self.context.is_tapscript();
        let mut private = false;
        let mut todo = vec![Step::Node(self, false)];
        while let Some(step) = todo.pop() {
            let (node, wrapped) = match step {
                Step::Text(text) => {
                    out(text);
                    continue;
                }
                Step::Node(node, wrapped) => (node, wrapped),
            };
            // The wrappers, and what is written as one.
            let is = |index: usize, fragment: Fragment| {
                node.subs
                    .get(index)
                    .is_some_and(|sub| sub.fragment == fragment)
            };
            let wrapper = match node.fragment {
                Fragment::WrapA => Some(("a", 0)),
                Fragment::WrapS => Some(("s", 0)),
                Fragment::WrapC if !is(0, Fragment::PkK) && !is(0, Fragment::PkH) => Some(("c", 0)),
                Fragment::WrapD => Some(("d", 0)),
                Fragment::WrapV => Some(("v", 0)),
                Fragment::WrapJ => Some(("j", 0)),
                Fragment::WrapN => Some(("n", 0)),
                Fragment::AndV if is(1, Fragment::Just1) => Some(("t", 0)),
                Fragment::OrI if is(0, Fragment::Just0) => Some(("l", 1)),
                Fragment::OrI if is(1, Fragment::Just0) => Some(("u", 0)),
                _ => None,
            };
            if let Some((letter, index)) = wrapper {
                out(letter);
                todo.push(Step::Node(node.subs.get(index)?, true));
                continue;
            }
            if wrapped {
                out(":");
            }
            // `pk()` and `pkh()` are written in the place of the wrapper and what is in it.
            let keys = match node.fragment {
                Fragment::WrapC => &node.subs.first()?.keys,
                _ => &node.keys,
            };
            let name = match node.fragment {
                Fragment::WrapC if is(0, Fragment::PkK) => "pk(",
                Fragment::WrapC => "pkh(",
                Fragment::PkK => "pk_k(",
                Fragment::PkH => "pk_h(",
                Fragment::After => "after(",
                Fragment::Older => "older(",
                Fragment::Hash256 => "hash256(",
                Fragment::Hash160 => "hash160(",
                Fragment::Sha256 => "sha256(",
                Fragment::Ripemd160 => "ripemd160(",
                Fragment::Just1 => "1",
                Fragment::Just0 => "0",
                Fragment::AndV => "and_v(",
                Fragment::AndB => "and_b(",
                Fragment::OrB => "or_b(",
                Fragment::OrD => "or_d(",
                Fragment::OrC => "or_c(",
                Fragment::OrI => "or_i(",
                Fragment::Andor if is(2, Fragment::Just0) => "and_n(",
                Fragment::Andor => "andor(",
                Fragment::Multi if tapscript => return None,
                Fragment::Multi => "multi(",
                Fragment::MultiA if !tapscript => return None,
                Fragment::MultiA => "multi_a(",
                Fragment::Thresh => "thresh(",
                // Written above.
                Fragment::WrapA
                | Fragment::WrapS
                | Fragment::WrapD
                | Fragment::WrapV
                | Fragment::WrapJ
                | Fragment::WrapN => return None,
            };
            out(name);
            match node.fragment {
                Fragment::Just0 | Fragment::Just1 => continue,
                Fragment::After
                | Fragment::Older
                | Fragment::Multi
                | Fragment::MultiA
                | Fragment::Thresh => out(&node.k.to_string()),
                Fragment::Hash256 | Fragment::Hash160 | Fragment::Sha256 | Fragment::Ripemd160 => {
                    out(&hex_str(&node.data))
                }
                _ => {}
            }
            let many = matches!(node.fragment, Fragment::Multi | Fragment::MultiA);
            for key in keys {
                if many {
                    out(",");
                }
                private |= context.write_key(key, out)?;
            }
            todo.push(Step::Text(")"));
            let shown = match node.fragment {
                Fragment::WrapC => 0,
                Fragment::Andor if is(2, Fragment::Just0) => 2,
                _ => node.subs.len(),
            };
            for (index, sub) in node.subs.iter().enumerate().take(shown).rev() {
                todo.push(Step::Node(sub, false));
                if index > 0 || node.fragment == Fragment::Thresh {
                    todo.push(Step::Text(","));
                }
            }
        }
        Some(private)
    }
}
