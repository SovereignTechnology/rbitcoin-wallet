//! Text to tree: `FromString` (`core:src/script/miniscript.h:1756-2211`, `:2684-2688`).

use rbw_coreutil::{is_hex, to_integral, try_parse_hex};
use rbw_keys::script::{MAX_PUBKEYS_PER_MULTI_A, MAX_PUBKEYS_PER_MULTISIG};

use crate::context::{FromStringContext, MiniscriptContext};
use crate::node::{Fragment, Node, Own};
use crate::parsing::{constant, expr, find_next_char, func};
use crate::sizes::number_size;
use crate::types::mst;

/// `ParseContext` (`core:src/script/miniscript.h:1758-1810`): what is expected next, or made of what was read.
#[derive(Clone, Copy)]
enum Step {
    /// An expression, perhaps with wrappers and a colon before it.
    WrappedExpr,
    /// An expression without wrappers.
    Expr,
    /// The last expression gets this wrapper.
    Wrap(Fragment),
    /// The last expression gets `v:`.
    Verify,
    /// `or_i(X,0)` of the last expression.
    WrapU,
    /// `and_v(X,1)` of the last expression.
    WrapT,
    /// `andor(X,Y,0)` of the last two expressions.
    AndN,
    /// This, of the last two expressions.
    Two(Fragment),
    /// `andor` of the last three expressions.
    Andor,
    /// After an expression of `thresh(k)`, of which `n` have been read.
    Thresh { n: i64, k: i64 },
    /// A `,`.
    Comma,
    /// A `)`.
    CloseBracket,
}

/// What has been read.
struct Parser<'a, C: FromStringContext> {
    rest: &'a str,
    context: &'a mut C,
    kind: MiniscriptContext,
    /// The script's size at the least. One byte of each expression is not counted with it but with the space for it
    /// (`core:src/script/miniscript.h:1858-1868`).
    script_size: usize,
    todo: Vec<Step>,
    constructed: Vec<Node<C::Key>>,
}

/// `FromString` (`core:src/script/miniscript.h:2684-2688`): reads the text form of a miniscript. It may be neither valid nor sane.
///
/// `None` is also the answer where Core would come to a failed check (`core:src/script/miniscript.h:2204-2206`) or assertion,
/// which no text leads to.
pub fn from_string<C: FromStringContext>(text: &str, context: &mut C) -> Option<Node<C::Key>> {
    let kind = context.ms_context();
    let parser = Parser {
        rest: text,
        context,
        kind,
        script_size: 1,
        todo: vec![Step::WrappedExpr],
        constructed: Vec::new(),
    };
    parser.run()
}

impl<'a, C: FromStringContext> Parser<'a, C> {
    /// `Parse` (`core:src/script/miniscript.h:1848-2211`).
    fn run(mut self) -> Option<Node<C::Key>> {
        while let Some(step) = self.todo.pop() {
            self.check_size()?;
            self.step(step)?;
        }
        let mut top = self.constructed.pop()?;
        if !self.constructed.is_empty() || top.scriptlen != self.script_size {
            return None;
        }
        if !self.rest.is_empty() {
            return None;
        }
        top.duplicate_key_check(&*self.context);
        Some(top)
    }

    fn check_size(&self) -> Option<()> {
        (self.script_size <= self.kind.max_script_size()).then_some(())
    }

    fn grow(&mut self, size: usize) {
        self.script_size = self.script_size.saturating_add(size);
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

    fn push_constant(&mut self, fragment: Fragment) -> Option<()> {
        self.push(fragment, Vec::new(), Own::nothing())
    }

    /// Replaces the last `count` expressions, and `after` them, by a node of this kind.
    fn combine(&mut self, fragment: Fragment, count: usize, after: Option<Fragment>) -> Option<()> {
        let start = self.constructed.len().checked_sub(count)?;
        let mut subs = self.constructed.split_off(start);
        if let Some(constant) = after {
            subs.push(Node::new(self.kind, constant, Vec::new(), Own::nothing())?);
        }
        self.push(fragment, subs, Own::nothing())
    }

    fn step(&mut self, step: Step) -> Option<()> {
        match step {
            Step::WrappedExpr => self.wrappers(),
            Step::Expr => self.expression(),
            Step::Wrap(fragment) => self.combine(fragment, 1, None),
            Step::Verify => {
                let last = self.constructed.last()?;
                let size = usize::from(last.typ.has(mst!("x")));
                self.grow(size);
                self.combine(Fragment::WrapV, 1, None)
            }
            Step::WrapU => self.combine(Fragment::OrI, 1, Some(Fragment::Just0)),
            Step::WrapT => self.combine(Fragment::AndV, 1, Some(Fragment::Just1)),
            Step::AndN => self.combine(Fragment::Andor, 2, Some(Fragment::Just0)),
            Step::Two(fragment) => self.combine(fragment, 2, None),
            Step::Andor => self.combine(Fragment::Andor, 3, None),
            Step::Thresh { n, k } => {
                if constant(&mut self.rest, ",") {
                    let n = n.checked_add(1)?;
                    self.todo.push(Step::Thresh { n, k });
                    self.todo.push(Step::WrappedExpr);
                    self.grow(2);
                    Some(())
                } else if constant(&mut self.rest, ")") && k <= n {
                    let count = usize::try_from(n).ok()?;
                    let start = self.constructed.len().checked_sub(count)?;
                    let subs = self.constructed.split_off(start);
                    let k = u32::try_from(k).ok()?;
                    self.push(Fragment::Thresh, subs, Own::number(k))
                } else {
                    None
                }
            }
            Step::Comma => constant(&mut self.rest, ",").then_some(()),
            Step::CloseBracket => constant(&mut self.rest, ")").then_some(()),
        }
    }

    /// The wrappers of an expression (`core:src/script/miniscript.h:1922-1977`): letters before a colon, at least one. The first of
    /// them is looked at only when there is a colon.
    fn wrappers(&mut self) -> Option<()> {
        let bytes = self.rest.as_bytes();
        let after_first = bytes.iter().skip(1);
        let letters = after_first
            .take_while(|byte| byte.is_ascii_lowercase())
            .count();
        let colon = letters.saturating_add(1);
        let text: &str = self.rest;
        let (wrappers, rest) = match bytes.get(colon) {
            Some(b':') => text.split_at_checked(colon)?,
            _ => ("", text),
        };
        let mut last_was_v = false;
        for letter in wrappers.bytes() {
            self.check_size()?;
            let (size, step) = match letter {
                b'a' => (2, Step::Wrap(Fragment::WrapA)),
                b's' => (1, Step::Wrap(Fragment::WrapS)),
                b'c' => (1, Step::Wrap(Fragment::WrapC)),
                b'd' => (3, Step::Wrap(Fragment::WrapD)),
                b'j' => (4, Step::Wrap(Fragment::WrapJ)),
                b'n' => (1, Step::Wrap(Fragment::WrapN)),
                // `vv` is not valid, and would not add to the size of the script.
                b'v' if last_was_v => return None,
                b'v' => (0, Step::Verify),
                b'u' => (4, Step::WrapU),
                b't' => (1, Step::WrapT),
                b'l' => {
                    // `or_i(0,X)`.
                    self.push_constant(Fragment::Just0)?;
                    (4, Step::Two(Fragment::OrI))
                }
                _ => return None,
            };
            self.grow(size);
            self.todo.push(step);
            last_was_v = letter == b'v';
        }
        self.todo.push(Step::Expr);
        self.rest = if wrappers.is_empty() {
            rest
        } else {
            rest.strip_prefix(':')?
        };
        Some(())
    }

    /// An expression without wrappers (`core:src/script/miniscript.h:1978-2091`).
    fn expression(&mut self) -> Option<()> {
        let key_size = if self.kind.is_tapscript() { 33 } else { 34 };
        if constant(&mut self.rest, "0") {
            return self.push_constant(Fragment::Just0);
        }
        if constant(&mut self.rest, "1") {
            return self.push_constant(Fragment::Just1);
        }
        for (name, fragment, checked, size) in [
            ("pk", Fragment::PkK, true, key_size),
            ("pkh", Fragment::PkH, true, 24),
            ("pk_k", Fragment::PkK, false, key_size - 1),
            ("pk_h", Fragment::PkH, false, 23),
        ] {
            if let Some(inside) = self.function(name)? {
                let key = self.context.key_from_string(inside)?;
                self.push(fragment, Vec::new(), Own::keys(vec![key], 0))?;
                if checked {
                    self.combine(Fragment::WrapC, 1, None)?;
                }
                self.grow(size);
                return Some(());
            }
        }
        for (name, fragment, hash_size, size) in [
            ("sha256", Fragment::Sha256, 32, 38),
            ("ripemd160", Fragment::Ripemd160, 20, 26),
            ("hash256", Fragment::Hash256, 32, 38),
            ("hash160", Fragment::Hash160, 20, 26),
        ] {
            if let Some(inside) = self.function(name)? {
                if !is_hex(inside) {
                    return None;
                }
                let hash = try_parse_hex(inside).filter(|hash| hash.len() == hash_size)?;
                self.push(fragment, Vec::new(), Own::data(hash))?;
                self.grow(size);
                return Some(());
            }
        }
        for (name, fragment) in [("after", Fragment::After), ("older", Fragment::Older)] {
            if let Some(inside) = self.function(name)? {
                let number = to_integral::<i64>(inside)?;
                let number = u32::try_from(number)
                    .ok()
                    .filter(|number| (1..0x8000_0000).contains(number))?;
                self.push(fragment, Vec::new(), Own::number(number))?;
                // As `BuildScript(number).size()`.
                self.grow(number_size(usize::try_from(number).ok()?));
                return Some(());
            }
        }
        if constant(&mut self.rest, "multi(") {
            return self.multi(false);
        }
        if constant(&mut self.rest, "multi_a(") {
            return self.multi(true);
        }
        if constant(&mut self.rest, "thresh(") {
            let k = self.threshold().filter(|k| *k >= 1)?;
            // 1 because an expression is read before it is come back to.
            self.todo.push(Step::Thresh { n: 1, k });
            self.todo.push(Step::WrappedExpr);
            let more = [16, 0x7f, 0x7fff, 0x7f_ffff]
                .into_iter()
                .filter(|limit| k > *limit)
                .count();
            self.grow(more.saturating_add(2));
            return Some(());
        }
        if constant(&mut self.rest, "andor(") {
            self.todo.extend([
                Step::Andor,
                Step::CloseBracket,
                Step::WrappedExpr,
                Step::Comma,
                Step::WrappedExpr,
                Step::Comma,
                Step::WrappedExpr,
            ]);
            self.grow(5);
            return Some(());
        }
        for (name, step, size) in [
            ("and_n(", Step::AndN, 5),
            ("and_b(", Step::Two(Fragment::AndB), 2),
            ("and_v(", Step::Two(Fragment::AndV), 1),
            ("or_b(", Step::Two(Fragment::OrB), 2),
            ("or_c(", Step::Two(Fragment::OrC), 3),
            ("or_d(", Step::Two(Fragment::OrD), 4),
            ("or_i(", Step::Two(Fragment::OrI), 4),
        ] {
            if constant(&mut self.rest, name) {
                self.todo.extend([
                    step,
                    Step::CloseBracket,
                    Step::WrappedExpr,
                    Step::Comma,
                    Step::WrappedExpr,
                ]);
                self.grow(size);
                return Some(());
            }
        }
        None
    }

    /// `ParseKey` and `ParseHexStr` up to what is between the parentheses (`core:src/script/miniscript.h:1814-1833`). The outer
    /// `None` is for a function of this name that ends elsewhere, and the inner one for another name.
    fn function(&mut self, name: &str) -> Option<Option<&'a str>> {
        let named = self
            .rest
            .strip_prefix(name)
            .is_some_and(|rest| rest.starts_with('('));
        if !named {
            return Some(None);
        }
        let mut inside = expr(&mut self.rest);
        func(&mut inside, name).then_some(Some(inside))
    }

    /// The number before the next comma, which is taken with it.
    fn threshold(&mut self) -> Option<i64> {
        let comma = find_next_char(self.rest, b',').filter(|comma| *comma >= 1)?;
        let (number, rest) = self.rest.split_at_checked(comma)?;
        let number = to_integral::<i64>(number)?;
        self.rest = rest.strip_prefix(',')?;
        Some(number)
    }

    /// `parse_multi_exp` (`core:src/script/miniscript.h:1877-1912`): the rest of a `multi()` or `multi_a()`.
    fn multi(&mut self, is_multi_a: bool) -> Option<()> {
        if self.kind.is_tapscript() != is_multi_a {
            return None;
        }
        let k = self.threshold()?;
        let mut keys = Vec::new();
        loop {
            let comma = find_next_char(self.rest, b',');
            let length = comma
                .or_else(|| find_next_char(self.rest, b')'))
                .filter(|length| *length >= 1)?;
            let (key, rest) = self.rest.split_at_checked(length)?;
            keys.push(self.context.key_from_string(key)?);
            // The comma or the parenthesis.
            self.rest = rest.get(1..)?;
            if comma.is_none() {
                break;
            }
        }
        let most = if is_multi_a {
            MAX_PUBKEYS_PER_MULTI_A
        } else {
            usize::try_from(MAX_PUBKEYS_PER_MULTISIG).ok()?
        };
        let threshold = usize::try_from(k).ok()?;
        if keys.len() > most || threshold < 1 || threshold > keys.len() {
            return None;
        }
        let (fragment, size) = if is_multi_a {
            let size = keys.len().saturating_mul(1 + 32 + 1);
            (
                Fragment::MultiA,
                size.saturating_add(number_size(threshold)),
            )
        } else {
            let size = keys.len().saturating_mul(34).saturating_add(2);
            let long = usize::from(keys.len() > 16) + usize::from(threshold > 16);
            (Fragment::Multi, size.saturating_add(long))
        };
        self.grow(size);
        let k = u32::try_from(threshold).ok()?;
        self.push(fragment, Vec::new(), Own::keys(keys, k))
    }
}
