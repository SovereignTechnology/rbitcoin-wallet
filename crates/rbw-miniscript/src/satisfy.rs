//! Witnesses: `InputStack`, `ProduceInput` and `Satisfy` (`core:src/script/miniscript.h:247-251`, `:307-361`, `:1246-1492`,
//! `:1704-1714`, `core:src/script/miniscript.cpp:298-366`).
//!
//! Core keeps the elements of each stack in a vector and copies them at each node. Here a stack is a tree of its parts, which
//! many stacks share, and is laid out once at the end.

use std::fmt;
use std::rc::Rc;

use crate::context::Satisfier;
use crate::node::{Fragment, Node};
use crate::types::mst;

/// `Availability` (`core:src/script/miniscript.h:247-251`): whether there is a satisfaction, or what is needed for one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Availability {
    /// There is none.
    No,
    /// There is one.
    Yes,
    /// There may be one later. The bytes given with it stand in for those, to estimate a size.
    Maybe,
}

/// What [`Node::satisfy`] answers. `Debug` does not show the elements.
#[derive(Clone, PartialEq, Eq)]
pub struct Satisfaction {
    /// Whether there is a satisfaction.
    pub available: Availability,
    /// The elements of the witness from the bottom to the top, without the script. None, if there is no satisfaction.
    pub stack: Vec<Vec<u8>>,
}

impl fmt::Debug for Satisfaction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Satisfaction")
            .field("available", &self.available)
            .finish_non_exhaustive()
    }
}

/// The witnesses that were made do not fit to the types of the expressions, for which Core throws
/// (`core:src/script/miniscript.h:1448-1489`). That would be a fault of this crate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConsistencyError;

impl fmt::Display for ConsistencyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the witness does not fit to the type of its miniscript")
    }
}

impl std::error::Error for ConsistencyError {}

/// Elements of a stack.
enum Elements {
    One(Vec<u8>),
    /// The elements of one after those of another. They are taken out when it is dropped.
    Both(Option<Rc<Elements>>, Option<Rc<Elements>>),
}

impl Drop for Elements {
    /// Without calling itself, as the parts can be deep.
    fn drop(&mut self) {
        fn parts(elements: &mut Elements) -> impl Iterator<Item = Rc<Elements>> {
            let (a, b) = match elements {
                Elements::One(_) => (None, None),
                Elements::Both(a, b) => (a.take(), b.take()),
            };
            a.into_iter().chain(b)
        }
        let mut todo: Vec<Rc<Elements>> = parts(self).collect();
        while let Some(next) = todo.pop() {
            if let Some(mut last) = Rc::into_inner(next) {
                todo.extend(parts(&mut last));
            }
        }
    }
}

/// `InputStack` (`core:src/script/miniscript.h:307-342`).
#[derive(Clone)]
struct InputStack {
    available: Availability,
    has_sig: bool,
    malleable: bool,
    /// Made in a way that is known not to be needed. This has no effect but in the checks.
    non_canon: bool,
    /// The size in a witness.
    size: usize,
    /// How many elements there are.
    count: usize,
    /// Whether the element at the top has no bytes.
    top_is_empty: bool,
    elements: Option<Rc<Elements>>,
}

impl InputStack {
    /// `EMPTY`.
    fn empty() -> Self {
        Self {
            available: Availability::Yes,
            has_sig: false,
            malleable: false,
            non_canon: false,
            size: 0,
            count: 0,
            top_is_empty: false,
            elements: None,
        }
    }

    /// One element, of up to 75 bytes.
    fn element(bytes: Vec<u8>) -> Self {
        Self {
            size: bytes.len().saturating_add(1),
            count: 1,
            top_is_empty: bytes.is_empty(),
            elements: Some(Rc::new(Elements::One(bytes))),
            ..Self::empty()
        }
    }

    /// `ZERO`.
    fn zero() -> Self {
        Self::element(Vec::new())
    }

    /// `ZERO32`.
    fn zero32() -> Self {
        Self::element(vec![0; 32]).set_malleable(true)
    }

    /// `ONE`.
    fn one() -> Self {
        Self::element(vec![1])
    }

    /// `INVALID`.
    fn invalid() -> Self {
        Self::empty().set_available(Availability::No)
    }

    fn is_available(&self) -> bool {
        self.available != Availability::No
    }

    /// `SetAvailable` (`core:src/script/miniscript.cpp:298-308`).
    fn set_available(self, available: Availability) -> Self {
        match available {
            Availability::No => Self {
                available,
                size: usize::MAX,
                ..Self::empty()
            },
            _ => Self { available, ..self },
        }
    }

    /// `SetWithSig`.
    fn set_with_sig(mut self) -> Self {
        self.has_sig = true;
        self
    }

    /// `SetNonCanon`.
    fn set_non_canon(mut self) -> Self {
        self.non_canon = true;
        self
    }

    /// `SetMalleable`.
    fn set_malleable(mut self, malleable: bool) -> Self {
        self.malleable = malleable;
        self
    }

    /// `operator+` (`core:src/script/miniscript.cpp:325-337`): the elements of `top` on those of this one.
    fn then(&self, top: &Self) -> Self {
        if !self.is_available() || !top.is_available() {
            return Self::invalid();
        }
        let maybe = [self.available, top.available].contains(&Availability::Maybe);
        Self {
            available: if maybe {
                Availability::Maybe
            } else {
                Availability::Yes
            },
            has_sig: self.has_sig | top.has_sig,
            malleable: self.malleable | top.malleable,
            non_canon: self.non_canon | top.non_canon,
            size: self.size.saturating_add(top.size),
            count: self.count.saturating_add(top.count),
            top_is_empty: if top.count == 0 {
                self.top_is_empty
            } else {
                top.top_is_empty
            },
            elements: match (&self.elements, &top.elements) {
                (one, None) | (None, one) => one.clone(),
                (below, above) => Some(Rc::new(Elements::Both(below.clone(), above.clone()))),
            },
        }
    }

    /// `operator|` (`core:src/script/miniscript.cpp:339-366`): the better one of two.
    fn or(mut self, mut other: Self) -> Self {
        if !self.is_available() {
            return other;
        }
        if !other.is_available() {
            return self;
        }
        // A third party can make the one without a signature of the other.
        if !self.has_sig && other.has_sig {
            return self;
        }
        if !other.has_sig && self.has_sig {
            return other;
        }
        if !self.has_sig && !other.has_sig {
            self.malleable = true;
            other.malleable = true;
        } else {
            if other.malleable && !self.malleable {
                return self;
            }
            if self.malleable && !other.malleable {
                return other;
            }
        }
        // The smaller one of what there is, and the larger one of what there may be.
        let first = match (self.available, other.available) {
            (Availability::Yes, Availability::Yes) => self.size <= other.size,
            (Availability::Maybe, Availability::Maybe) => self.size >= other.size,
            (available, _) => available == Availability::Yes,
        };
        if first { self } else { other }
    }

    /// The elements from the bottom to the top.
    fn into_elements(self) -> Vec<Vec<u8>> {
        let mut out = Vec::with_capacity(self.count);
        let mut todo: Vec<&Rc<Elements>> = self.elements.iter().collect();
        while let Some(next) = todo.pop() {
            match &**next {
                Elements::One(bytes) => out.push(bytes.clone()),
                Elements::Both(below, above) => todo.extend(above.iter().chain(below)),
            }
        }
        out
    }
}

/// `InputResult` (`core:src/script/miniscript.h:355-361`): a dissatisfaction and a satisfaction.
struct InputResult {
    nsat: InputStack,
    sat: InputStack,
}

impl InputResult {
    /// The dissatisfaction of a hash, and the satisfaction with a preimage.
    fn of_hash((available, preimage): (Availability, Vec<u8>)) -> Self {
        Self {
            nsat: InputStack::zero32(),
            sat: InputStack::element(preimage).set_available(available),
        }
    }

    /// The results for a timelock.
    fn of_lock(satisfied: bool) -> Self {
        Self {
            nsat: InputStack::invalid(),
            sat: if satisfied {
                InputStack::empty()
            } else {
                InputStack::invalid()
            },
        }
    }
}

/// The stack of a signature.
fn signature<S: Satisfier>(context: &mut S, key: &S::Key) -> InputStack {
    let (available, bytes) = context.sign(key);
    InputStack::element(bytes)
        .set_with_sig()
        .set_available(available)
}

/// A step of the tables of `multi`, `multi_a` and `thresh`: `sats` has the best stack for each number of satisfactions so far,
/// and the next part is satisfied with `sat` and dissatisfied with `nsat`.
fn next_sats(sats: &[InputStack], nsat: Option<&InputStack>, sat: &InputStack) -> Vec<InputStack> {
    let mut next = Vec::with_capacity(sats.len().saturating_add(1));
    let mut fewer: Option<&InputStack> = None;
    for same in sats {
        let kept = match nsat {
            Some(nsat) => same.then(nsat),
            None => same.clone(),
        };
        next.push(match fewer {
            None => kept,
            Some(fewer) => kept.or(fewer.then(sat)),
        });
        fewer = Some(same);
    }
    next.extend(fewer.map(|fewer| fewer.then(sat)));
    next
}

/// The entry for `k` of such a table, and the one for 0.
fn chosen(sats: &[InputStack], k: u32) -> Option<(InputStack, InputStack)> {
    let k = usize::try_from(k).ok()?;
    Some((sats.get(k)?.clone(), sats.first()?.clone()))
}

/// The function `helper` of `ProduceInput` (`core:src/script/miniscript.h:1250-1446`). `None` where Core asserts, for a node with too
/// few keys or subexpressions, which there is none of.
fn produce<S: Satisfier>(
    context: &mut S,
    node: &Node<S::Key>,
    subs: &[InputResult],
) -> Option<InputResult> {
    let sub = |index: usize| subs.get(index);
    Some(match node.fragment {
        Fragment::PkK => InputResult {
            nsat: InputStack::zero(),
            sat: signature(context, node.keys.first()?),
        },
        Fragment::PkH => {
            let key = node.keys.first()?;
            let pushed = InputStack::element(context.to_pk_bytes(key));
            InputResult {
                nsat: InputStack::zero().then(&pushed),
                sat: signature(context, key).then(&pushed),
            }
        }
        Fragment::MultiA => {
            let mut sats = vec![InputStack::empty()];
            // The signature of the first key is at the top.
            for key in node.keys.iter().rev() {
                let sat = signature(context, key);
                sats = next_sats(&sats, Some(&InputStack::zero()), &sat);
            }
            let (sat, nsat) = chosen(&sats, node.k)?;
            InputResult { nsat, sat }
        }
        Fragment::Multi => {
            // For the element that `OP_CHECKMULTISIG` takes too much.
            let mut sats = vec![InputStack::zero()];
            for key in &node.keys {
                let sat = signature(context, key);
                sats = next_sats(&sats, None, &sat);
            }
            let (sat, _) = chosen(&sats, node.k)?;
            let mut nsat = InputStack::zero();
            for _ in 0..node.k {
                nsat = nsat.then(&InputStack::zero());
            }
            InputResult { nsat, sat }
        }
        Fragment::Thresh => {
            // The first subexpression takes its input from the top.
            let mut sats = vec![InputStack::empty()];
            for sub in subs.iter().rev() {
                sats = next_sats(&sats, Some(&sub.nsat), &sub.sat);
            }
            let (sat, _) = chosen(&sats, node.k)?;
            let k = usize::try_from(node.k).ok()?;
            let mut nsat = InputStack::invalid();
            for (index, other) in sats.into_iter().enumerate() {
                if index == k {
                    continue;
                }
                // With other than no satisfactions it is more than needed, and malleable.
                let other = if index == 0 {
                    other
                } else {
                    other.set_malleable(true).set_non_canon()
                };
                nsat = nsat.or(other);
            }
            InputResult { nsat, sat }
        }
        Fragment::Older => InputResult::of_lock(context.check_older(node.k)),
        Fragment::After => InputResult::of_lock(context.check_after(node.k)),
        Fragment::Sha256 => InputResult::of_hash(context.sat_sha256(&node.data)),
        Fragment::Ripemd160 => InputResult::of_hash(context.sat_ripemd160(&node.data)),
        Fragment::Hash256 => InputResult::of_hash(context.sat_hash256(&node.data)),
        Fragment::Hash160 => InputResult::of_hash(context.sat_hash160(&node.data)),
        Fragment::AndV => {
            let (x, y) = (sub(0)?, sub(1)?);
            InputResult {
                nsat: y.nsat.then(&x.sat).set_non_canon(),
                sat: y.sat.then(&x.sat),
            }
        }
        Fragment::AndB => {
            let (x, y) = (sub(0)?, sub(1)?);
            let malleable = |stack: InputStack| stack.set_malleable(true).set_non_canon();
            InputResult {
                nsat: y
                    .nsat
                    .then(&x.nsat)
                    .or(malleable(y.sat.then(&x.nsat)))
                    .or(malleable(y.nsat.then(&x.sat))),
                sat: y.sat.then(&x.sat),
            }
        }
        Fragment::OrB => {
            let (x, z) = (sub(0)?, sub(1)?);
            // Either of two satisfactions can be made a dissatisfaction by anyone.
            let both = z.sat.then(&x.sat).set_malleable(true).set_non_canon();
            InputResult {
                nsat: z.nsat.then(&x.nsat),
                sat: z.nsat.then(&x.sat).or(z.sat.then(&x.nsat)).or(both),
            }
        }
        Fragment::OrC => {
            let (x, z) = (sub(0)?, sub(1)?);
            InputResult {
                nsat: InputStack::invalid(),
                sat: x.sat.clone().or(z.sat.then(&x.nsat)),
            }
        }
        Fragment::OrD => {
            let (x, z) = (sub(0)?, sub(1)?);
            InputResult {
                nsat: z.nsat.then(&x.nsat),
                sat: x.sat.clone().or(z.sat.then(&x.nsat)),
            }
        }
        Fragment::OrI => {
            let (x, z) = (sub(0)?, sub(1)?);
            let (one, zero) = (InputStack::one(), InputStack::zero());
            InputResult {
                nsat: x.nsat.then(&one).or(z.nsat.then(&zero)),
                sat: x.sat.then(&one).or(z.sat.then(&zero)),
            }
        }
        Fragment::Andor => {
            let (x, y, z) = (sub(0)?, sub(1)?, sub(2)?);
            InputResult {
                nsat: y.nsat.then(&x.sat).set_non_canon().or(z.nsat.then(&x.nsat)),
                sat: y.sat.then(&x.sat).or(z.sat.then(&x.nsat)),
            }
        }
        Fragment::WrapA | Fragment::WrapS | Fragment::WrapC | Fragment::WrapN => {
            let x = sub(0)?;
            InputResult {
                nsat: x.nsat.clone(),
                sat: x.sat.clone(),
            }
        }
        Fragment::WrapD => InputResult {
            nsat: InputStack::zero(),
            sat: sub(0)?.sat.then(&InputStack::one()),
        },
        Fragment::WrapJ => {
            let x = sub(0)?;
            // There may be another dissatisfaction, whose top element is not zero. It is taken that there is.
            let malleable = x.nsat.is_available() && !x.nsat.has_sig;
            InputResult {
                nsat: InputStack::zero().set_malleable(malleable),
                sat: x.sat.clone(),
            }
        }
        Fragment::WrapV => InputResult {
            nsat: InputStack::invalid(),
            sat: sub(0)?.sat.clone(),
        },
        Fragment::Just0 => InputResult {
            nsat: InputStack::empty(),
            sat: InputStack::invalid(),
        },
        Fragment::Just1 => InputResult {
            nsat: InputStack::invalid(),
            sat: InputStack::empty(),
        },
    })
}

/// The checks of `ProduceInput` (`core:src/script/miniscript.h:1451-1486`).
fn is_consistent<K>(node: &Node<K>, InputResult { nsat, sat }: &InputResult) -> bool {
    let typ = node.typ;
    let available = [nsat, sat].into_iter().filter(|stack| stack.is_available());
    for stack in available {
        if (typ.has(mst!("z")) && stack.count != 0)
            || (typ.has(mst!("o")) && stack.count != 1)
            || (typ.has(mst!("n")) && stack.count < 1)
        {
            return false;
        }
    }
    let good_n = !typ.has(mst!("n")) || !sat.is_available() || !sat.top_is_empty;
    let good_d = !typ.has(mst!("d"))
        || (nsat.is_available() && !nsat.has_sig && (nsat.malleable || !nsat.non_canon));
    let good_f = !typ.has(mst!("f")) || !nsat.is_available() || nsat.has_sig;
    let good_s = !typ.has(mst!("s")) || !sat.is_available() || sat.has_sig;
    let good_e = !typ.has(mst!("me")) || (nsat.is_available() && !nsat.malleable);
    let good_m = !typ.has(mst!("m")) || !sat.is_available() || !sat.malleable;
    let canonical = !sat.is_available() || sat.malleable || !sat.non_canon;
    good_n && good_d && good_f && good_s && good_e && good_m && canonical
}

impl<K> Node<K> {
    /// `Satisfy` (`core:src/script/miniscript.h:1704-1714`): a witness for this script, if there is one with what the context has.
    ///
    /// With `nonmalleable`, which is what Core passes everywhere but in its tests, there is an answer only if it has a
    /// signature and nobody else can make another valid witness of it. If [`Node::valid_satisfactions`], such a witness is
    /// valid. If [`Node::is_sane`], there is one as soon as the conditions are met.
    pub fn satisfy<S: Satisfier<Key = K>>(
        &self,
        context: &mut S,
        nonmalleable: bool,
    ) -> Result<Satisfaction, ConsistencyError> {
        let InputResult { sat, .. } = self.try_eval(|node, subs: Vec<InputResult>| {
            produce(context, node, &subs)
                .filter(|result| is_consistent(node, result))
                .ok_or(ConsistencyError)
        })?;
        if nonmalleable && (sat.malleable || !sat.has_sig) {
            return Ok(Satisfaction {
                available: Availability::No,
                stack: Vec::new(),
            });
        }
        Ok(Satisfaction {
            available: sat.available,
            stack: sat.into_elements(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn elements_in_order() {
        let of = |byte: u8| InputStack::element(vec![byte]);
        let left = of(1).then(&of(2)).then(&InputStack::empty());
        let right = InputStack::empty().then(&of(3)).then(&InputStack::zero());
        let all = left.then(&right);
        assert_eq!((all.count, all.size, all.top_is_empty), (4, 7, true));
        assert_eq!(all.into_elements(), [vec![1], vec![2], vec![3], vec![]]);
        assert!(InputStack::empty().into_elements().is_empty());
    }

    /// A stack of a depth that a recursive walk or drop would not come back from.
    #[test]
    fn deep_stacks() {
        let mut stack = InputStack::empty();
        let mut other = InputStack::empty();
        for _ in 0..300_000 {
            stack = stack.then(&InputStack::one());
            other = InputStack::one().then(&other);
        }
        let shared = stack.then(&other);
        assert_eq!(shared.count, 600_000);
        drop(stack);
        assert_eq!(shared.into_elements().len(), 600_000);
    }

    /// `operator|`, one row for each of its returns.
    #[test]
    fn the_better_one() {
        use Availability::{Maybe, No, Yes};
        let make = |available, has_sig, malleable, len: usize| {
            let mut stack = InputStack::element(vec![0; len]).set_malleable(malleable);
            stack.has_sig = has_sig;
            stack.set_available(available)
        };
        for (a, b, first) in [
            ((No, false, false, 1), (Yes, false, false, 2), false),
            ((Yes, false, false, 2), (No, false, false, 1), true),
            ((Yes, false, false, 2), (Yes, true, false, 1), true),
            ((Yes, true, false, 1), (Yes, false, false, 2), false),
            ((Yes, true, false, 2), (Yes, true, true, 1), true),
            ((Yes, true, true, 1), (Yes, true, false, 2), false),
            ((Yes, true, false, 1), (Yes, true, false, 1), true),
            ((Yes, true, false, 2), (Yes, true, false, 1), false),
            ((Maybe, true, false, 2), (Maybe, true, false, 1), true),
            ((Maybe, true, false, 1), (Maybe, true, false, 2), false),
            ((Yes, true, false, 2), (Maybe, true, false, 1), true),
            ((Maybe, true, false, 1), (Yes, true, false, 2), false),
        ] {
            let (left, right) = (make(a.0, a.1, a.2, a.3), make(b.0, b.1, b.2, b.3));
            let expected = if first { left.size } else { right.size };
            let got = left.or(right);
            assert_eq!(got.size, expected);
        }
        // Two without a signature are malleable.
        let both = make(Yes, false, false, 1).or(make(Yes, false, false, 2));
        assert!(both.malleable && both.size == 2);
        // Nothing is left of what is not available.
        let none = make(Yes, true, true, 5).set_non_canon().set_available(No);
        assert!(!none.has_sig && !none.malleable && !none.non_canon && none.count == 0);
    }
}
