//! The tree: `Fragment`, `Node` and what it says about itself (`core:src/script/miniscript.h:193-245`, `:532-1754`).

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::convert::Infallible;

use crate::context::{
    Context, MAX_OPS_PER_SCRIPT, MAX_STACK_SIZE, MAX_STANDARD_P2WSH_STACK_ITEMS, MiniscriptContext,
};
use crate::sizes::{Ops, Parts, StackSize, WitnessSize};
use crate::types::{self, Type, mst};

/// `Fragment` (`core:src/script/miniscript.h:212-245`): the kinds of nodes, each with its script.
///
/// `and_n(X,Y)` is `andor(X,Y,0)`, `t:X` is `and_v(X,1)`, `l:X` is `or_i(0,X)` and `u:X` is `or_i(X,0)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Fragment {
    /// `OP_0`
    Just0,
    /// `OP_1`
    Just1,
    /// `[key]`
    PkK,
    /// `OP_DUP OP_HASH160 [keyhash] OP_EQUALVERIFY`
    PkH,
    /// `[n] OP_CHECKSEQUENCEVERIFY`
    Older,
    /// `[n] OP_CHECKLOCKTIMEVERIFY`
    After,
    /// `OP_SIZE 32 OP_EQUALVERIFY OP_SHA256 [hash] OP_EQUAL`
    Sha256,
    /// `OP_SIZE 32 OP_EQUALVERIFY OP_HASH256 [hash] OP_EQUAL`
    Hash256,
    /// `OP_SIZE 32 OP_EQUALVERIFY OP_RIPEMD160 [hash] OP_EQUAL`
    Ripemd160,
    /// `OP_SIZE 32 OP_EQUALVERIFY OP_HASH160 [hash] OP_EQUAL`
    Hash160,
    /// `OP_TOALTSTACK [X] OP_FROMALTSTACK`
    WrapA,
    /// `OP_SWAP [X]`
    WrapS,
    /// `[X] OP_CHECKSIG`
    WrapC,
    /// `OP_DUP OP_IF [X] OP_ENDIF`
    WrapD,
    /// `[X] OP_VERIFY`, or the `VERIFY` form of the last opcode of X
    WrapV,
    /// `OP_SIZE OP_0NOTEQUAL OP_IF [X] OP_ENDIF`
    WrapJ,
    /// `[X] OP_0NOTEQUAL`
    WrapN,
    /// `[X] [Y]`
    AndV,
    /// `[X] [Y] OP_BOOLAND`
    AndB,
    /// `[X] [Y] OP_BOOLOR`
    OrB,
    /// `[X] OP_NOTIF [Y] OP_ENDIF`
    OrC,
    /// `[X] OP_IFDUP OP_NOTIF [Y] OP_ENDIF`
    OrD,
    /// `OP_IF [X] OP_ELSE [Y] OP_ENDIF`
    OrI,
    /// `[X] OP_NOTIF [Z] OP_ELSE [Y] OP_ENDIF`
    Andor,
    /// `[X1] ([Xn] OP_ADD)* [k] OP_EQUAL`
    Thresh,
    /// `[k] [key_n]* [n] OP_CHECKMULTISIG`, in P2WSH only
    Multi,
    /// `[key_0] OP_CHECKSIG ([key_n] OP_CHECKSIGADD)* [k] OP_NUMEQUAL`, in tapscript only
    MultiA,
}

/// What a node has beside its kind and its subexpressions: `keys`, `data` and `k`.
pub(crate) struct Own<K> {
    pub(crate) keys: Vec<K>,
    pub(crate) data: Vec<u8>,
    pub(crate) k: u32,
}

impl<K> Own<K> {
    pub(crate) fn nothing() -> Self {
        Self::number(0)
    }

    pub(crate) fn number(k: u32) -> Self {
        Self::keys(Vec::new(), k)
    }

    pub(crate) fn keys(keys: Vec<K>, k: u32) -> Self {
        let data = Vec::new();
        Self { keys, data, k }
    }

    pub(crate) fn data(data: Vec<u8>) -> Self {
        Self {
            data,
            ..Self::nothing()
        }
    }
}

/// A node of a miniscript, with everything below it: `Node` (`core:src/script/miniscript.h:532-1754`).
///
/// Nothing here calls itself, so a tree of any depth can be cloned, compared, walked and dropped. `Debug` shows nothing.
pub struct Node<K> {
    pub(crate) fragment: Fragment,
    /// The time of `older` and `after`, the threshold of `thresh`, `multi` and `multi_a`, 0 for the others.
    pub(crate) k: u32,
    pub(crate) keys: Vec<K>,
    /// The hash of the four hash fragments.
    pub(crate) data: Vec<u8>,
    pub(crate) subs: Vec<Node<K>>,
    pub(crate) context: MiniscriptContext,
    pub(crate) ops: Ops,
    pub(crate) ss: StackSize,
    pub(crate) ws: WitnessSize,
    pub(crate) typ: Type,
    pub(crate) scriptlen: usize,
    /// Whether a key is in here twice. `None` when nobody has looked.
    has_duplicate_keys: Option<bool>,
}

impl<K> std::fmt::Debug for Node<K> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Node(<redacted>)")
    }
}

impl<K> Drop for Node<K> {
    /// `~Node` (`core:src/script/miniscript.h:552-569`).
    fn drop(&mut self) {
        if self.subs.is_empty() {
            return;
        }
        let mut queue = vec![std::mem::take(&mut self.subs)];
        while let Some(mut nodes) = queue.pop() {
            for node in &mut nodes {
                if !node.subs.is_empty() {
                    queue.push(std::mem::take(&mut node.subs));
                }
            }
        }
    }
}

impl<K: Clone> Clone for Node<K> {
    /// `Clone` (`core:src/script/miniscript.h:572-585`). As in Core the copy does not know whether a key is in it twice, so it
    /// is not sane until [`Node::duplicate_key_check`] has looked.
    fn clone(&self) -> Self {
        self.eval(|node, subs| Self {
            fragment: node.fragment,
            k: node.k,
            keys: node.keys.clone(),
            data: node.data.clone(),
            subs,
            context: node.context,
            ops: node.ops,
            ss: node.ss,
            ws: node.ws,
            typ: node.typ,
            scriptlen: node.scriptlen,
            has_duplicate_keys: None,
        })
    }
}

impl<K: Ord> PartialEq for Node<K> {
    /// `operator==` (`core:src/script/miniscript.h:1716-1717`).
    fn eq(&self, other: &Self) -> bool {
        self.compare(other) == Ordering::Equal
    }
}

impl<K: Ord> Eq for Node<K> {}

impl<K: Ord> Node<K> {
    /// `Compare` (`core:src/script/miniscript.h:759-777`).
    pub fn compare(&self, other: &Self) -> Ordering {
        let mut queue = vec![(self, other)];
        while let Some((a, b)) = queue.pop() {
            let order = a
                .fragment
                .cmp(&b.fragment)
                .then_with(|| a.k.cmp(&b.k))
                .then_with(|| a.keys.cmp(&b.keys))
                .then_with(|| a.data.cmp(&b.data))
                .then_with(|| a.subs.len().cmp(&b.subs.len()));
            if order != Ordering::Equal {
                return order;
            }
            queue.extend(a.subs.iter().zip(&b.subs).rev());
        }
        Ordering::Equal
    }
}

/// A key in the order of a context.
struct Ordered<'a, C: Context>(&'a C, &'a C::Key);

impl<C: Context> PartialEq for Ordered<'_, C> {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other) == Ordering::Equal
    }
}

impl<C: Context> Eq for Ordered<'_, C> {}

impl<C: Context> PartialOrd for Ordered<'_, C> {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl<C: Context> Ord for Ordered<'_, C> {
    fn cmp(&self, other: &Self) -> Ordering {
        if self.0.key_compare(self.1, other.1) {
            Ordering::Less
        } else if self.0.key_compare(other.1, self.1) {
            Ordering::Greater
        } else {
            Ordering::Equal
        }
    }
}

impl<K> Node<K> {
    /// The constructors with `NoDupCheck` (`core:src/script/miniscript.h:1719-1731`). `None` where the checks of `ComputeType` or
    /// `SanitizeType` fail, for which Core throws.
    pub(crate) fn new(
        context: MiniscriptContext,
        fragment: Fragment,
        subs: Vec<Self>,
        own: Own<K>,
    ) -> Option<Self> {
        let sub_types: Vec<Type> = subs.iter().map(|sub| sub.typ).collect();
        let typ = types::compute_type(&types::Parts {
            fragment,
            context,
            k: own.k,
            data_size: own.data.len(),
            n_keys: own.keys.len(),
            subs: &sub_types,
        })?;
        let typ = types::sanitize_type(typ)?;
        let parts = Parts {
            fragment,
            context,
            k: own.k,
            n_keys: own.keys.len(),
            subs: &subs,
        };
        let (ops, ss, ws) = (parts.ops(), parts.stack_size(), parts.witness_size());
        let scriptlen = parts.script_len();
        Some(Self {
            fragment,
            k: own.k,
            keys: own.keys,
            data: own.data,
            subs,
            context,
            ops,
            ss,
            ws,
            typ,
            scriptlen,
            has_duplicate_keys: None,
        })
    }

    /// The kind of node.
    pub fn fragment(&self) -> Fragment {
        self.fragment
    }

    /// The time of `older` and `after`, the threshold of `thresh`, `multi` and `multi_a`, 0 for the others.
    pub fn k(&self) -> u32 {
        self.k
    }

    /// The keys of `pk_k`, `pk_h`, `multi` and `multi_a`.
    pub fn keys(&self) -> &[K] {
        &self.keys
    }

    /// The hash of `sha256`, `hash256`, `ripemd160` and `hash160`.
    pub fn data(&self) -> &[u8] {
        &self.data
    }

    /// The subexpressions.
    pub fn subs(&self) -> &[Self] {
        &self.subs
    }

    /// `GetMsCtx`: the kind of script.
    pub fn ms_context(&self) -> MiniscriptContext {
        self.context
    }

    /// `ForEachNode` (`core:src/script/miniscript.h:197-210`): each node, the one at the top first and of the subexpressions the
    /// last first.
    pub fn for_each(&self, mut f: impl FnMut(&Self)) {
        let mut stack = vec![self];
        while let Some(node) = stack.pop() {
            f(node);
            stack.extend(&node.subs);
        }
    }

    /// `TreeEvalMaybe` without states (`core:src/script/miniscript.h:628-727`): from the leaves up, with the results of the
    /// subexpressions. The nodes come in the order Core has.
    pub(crate) fn try_eval<'n, R, E>(
        &'n self,
        mut up: impl FnMut(&'n Self, Vec<R>) -> Result<R, E>,
    ) -> Result<R, E> {
        // Backwards: the parent before its subexpressions, and of those the last first.
        let mut order = Vec::new();
        let mut stack: Vec<&Self> = self.subs.iter().collect();
        while let Some(node) = stack.pop() {
            order.push(node);
            stack.extend(&node.subs);
        }
        let mut results = Vec::new();
        for node in order.into_iter().rev() {
            let subs = results.split_off(results.len().saturating_sub(node.subs.len()));
            results.push(up(node, subs)?);
        }
        up(self, results)
    }

    /// `TreeEval` without states (`core:src/script/miniscript.h:744-757`).
    pub(crate) fn eval<'n, R>(&'n self, mut up: impl FnMut(&'n Self, Vec<R>) -> R) -> R {
        match self.try_eval(|node, subs| Ok::<R, Infallible>(up(node, subs))) {
            Ok(result) => result,
            Err(never) => match never {},
        }
    }

    /// `DuplicateKeyCheck` (`core:src/script/miniscript.h:1495-1556`): looks whether a key is in this node twice, and in each node
    /// below. [`from_string`](crate::from_string) and [`from_script`](crate::from_script) have done it.
    pub fn duplicate_key_check<C: Context<Key = K>>(&mut self, context: &C) {
        let mut found = Vec::new();
        {
            // The same keys have the same number.
            let mut numbers: BTreeMap<Ordered<'_, C>, usize> = BTreeMap::new();
            self.eval(|node, subs: Vec<Option<BTreeSet<usize>>>| {
                let keys = node.distinct_keys(subs, |key| {
                    let next = numbers.len();
                    *numbers.entry(Ordered(context, key)).or_insert(next)
                });
                found.push(keys.is_none());
                keys
            });
        }
        let mut stack = vec![self];
        while let Some(node) = stack.pop() {
            node.has_duplicate_keys = found.pop();
            stack.extend(node.subs.iter_mut());
        }
    }

    /// The keys of a node and of everything below, `None` if one is there twice (`core:src/script/miniscript.h:1516-1553`).
    fn distinct_keys<'n>(
        &'n self,
        subs: Vec<Option<BTreeSet<usize>>>,
        mut number: impl FnMut(&'n K) -> usize,
    ) -> Option<BTreeSet<usize>> {
        // Also those of a node with duplicates get their numbers, which changes nothing.
        let mut all: BTreeSet<usize> = BTreeSet::new();
        let mut distinct = self.has_duplicate_keys != Some(true);
        for key in &self.keys {
            distinct &= all.insert(number(key));
        }
        for sub in subs {
            let mut sub = sub?;
            let count = all.len().saturating_add(sub.len());
            if all.len() < sub.len() {
                std::mem::swap(&mut all, &mut sub);
            }
            all.extend(sub);
            distinct &= all.len() == count;
        }
        distinct.then_some(all)
    }

    /// `ScriptSize`: the length of the script.
    pub fn script_size(&self) -> usize {
        self.scriptlen
    }

    /// `GetOps` (`core:src/script/miniscript.h:1561-1565`): the most opcodes that a satisfaction runs.
    pub fn ops(&self) -> Option<u32> {
        let keys = self.ops.sat.value()?;
        Some(self.ops.count.saturating_add(keys))
    }

    /// `GetStaticOps` (`core:src/script/miniscript.h:1567-1568`): the opcodes in the script, without those that depend on how it
    /// is run.
    pub fn static_ops(&self) -> u32 {
        self.ops.count
    }

    /// `CheckOpsLimit` (`core:src/script/miniscript.h:1570-1575`).
    pub fn check_ops_limit(&self) -> bool {
        self.context.is_tapscript() || self.ops().is_none_or(|ops| ops <= MAX_OPS_PER_SCRIPT)
    }

    /// `IsBKW` (`core:src/script/miniscript.h:1577-1580`).
    pub fn is_bkw(&self) -> bool {
        self.typ & mst!("BKW") != Type::NONE
    }

    /// A number of `SatInfo` with the element that is left at the end. It can be negative for what is badly typed, and is
    /// then a large one as in Core.
    fn with_result(&self, n: i32) -> u32 {
        n.saturating_add(i32::from(self.is_bkw())).cast_unsigned()
    }

    /// `GetStackSize` (`core:src/script/miniscript.h:1582-1586`): the most elements of the stack that satisfy it.
    pub fn stack_size(&self) -> Option<u32> {
        Some(self.with_result(self.ss.sat.net_diff()?))
    }

    /// `GetExecStackSize` (`core:src/script/miniscript.h:1588-1592`): the most elements of the stack while it is run.
    pub fn exec_stack_size(&self) -> Option<u32> {
        Some(self.with_result(self.ss.sat.exec()?))
    }

    /// `CheckStackSize` (`core:src/script/miniscript.h:1594-1604`).
    pub fn check_stack_size(&self) -> bool {
        if self.context.is_tapscript() {
            self.exec_stack_size()
                .is_none_or(|size| size <= MAX_STACK_SIZE)
        } else {
            self.stack_size()
                .is_none_or(|size| size <= MAX_STANDARD_P2WSH_STACK_ITEMS)
        }
    }

    /// `IsNotSatisfiable` (`core:src/script/miniscript.h:1606-1607`).
    pub fn is_not_satisfiable(&self) -> bool {
        self.stack_size().is_none()
    }

    /// `GetWitnessSize` (`core:src/script/miniscript.h:1609-1614`): the most bytes of a witness that satisfies it, without the
    /// script.
    pub fn witness_size(&self) -> Option<u32> {
        self.ws.sat.value()
    }

    /// `GetType`.
    pub fn typ(&self) -> Type {
        self.typ
    }

    /// `FindInsaneSub` (`core:src/script/miniscript.h:1622-1629`): a node that is not sane and has no such node below.
    pub fn find_insane_sub(&self) -> Option<&Self> {
        self.eval(|node, subs: Vec<Option<&Self>>| {
            subs.into_iter()
                .flatten()
                .next()
                .or((!node.is_sane_subexpression()).then_some(node))
        })
    }

    /// `IsSatisfiable` (`core:src/script/miniscript.h:1631-1672`), where `can` says it of the nodes with keys, times and hashes.
    pub fn is_satisfiable(&self, mut can: impl FnMut(&Self) -> bool) -> bool {
        use Fragment as F;
        self.eval(|node, subs: Vec<bool>| {
            let sub = |index: usize| subs.get(index).copied().unwrap_or(false);
            match node.fragment {
                F::Just0 => false,
                F::Just1 => true,
                F::PkK | F::PkH | F::Multi | F::MultiA | F::After | F::Older => can(node),
                F::Hash256 | F::Hash160 | F::Sha256 | F::Ripemd160 => can(node),
                F::Andor => (sub(0) && sub(1)) || sub(2),
                F::AndV | F::AndB => sub(0) && sub(1),
                F::OrB | F::OrC | F::OrD | F::OrI => sub(0) || sub(1),
                F::Thresh => {
                    let satisfied = subs.iter().filter(|sub| **sub).count();
                    u32::try_from(satisfied).unwrap_or(u32::MAX) >= node.k
                }
                F::WrapA | F::WrapS | F::WrapC | F::WrapD | F::WrapV | F::WrapJ | F::WrapN => {
                    sub(0)
                }
            }
        })
    }

    /// `IsValid` (`core:src/script/miniscript.h:1674-1678`): whether it is well typed and no script too large.
    pub fn is_valid(&self) -> bool {
        self.typ != Type::NONE && self.scriptlen <= self.context.max_script_size()
    }

    /// `IsValidTopLevel` (`core:src/script/miniscript.h:1680-1681`): whether it is a script on its own.
    pub fn is_valid_top_level(&self) -> bool {
        self.is_valid() && self.typ.has(mst!("B"))
    }

    /// `IsNonMalleable` (`core:src/script/miniscript.h:1683-1684`): whether there always is a satisfaction that is not malleable.
    pub fn is_non_malleable(&self) -> bool {
        self.typ.has(mst!("m"))
    }

    /// `NeedsSignature` (`core:src/script/miniscript.h:1686-1687`).
    pub fn needs_signature(&self) -> bool {
        self.typ.has(mst!("s"))
    }

    /// `CheckTimeLocksMix` (`core:src/script/miniscript.h:1689-1690`): whether no way to satisfy it has timelocks in both blocks
    /// and seconds.
    pub fn check_time_locks_mix(&self) -> bool {
        self.typ.has(mst!("k"))
    }

    /// `CheckDuplicateKey` (`core:src/script/miniscript.h:1692-1693`): whether it is known that no key is in it twice.
    pub fn check_duplicate_key(&self) -> bool {
        self.has_duplicate_keys == Some(false)
    }

    /// `ValidSatisfactions` (`core:src/script/miniscript.h:1695-1696`): whether the satisfactions that are not malleable are valid.
    pub fn valid_satisfactions(&self) -> bool {
        self.is_valid() && self.check_ops_limit() && self.check_stack_size()
    }

    /// `IsSaneSubexpression` (`core:src/script/miniscript.h:1698-1699`): whether it does what it seems to do.
    pub fn is_sane_subexpression(&self) -> bool {
        self.valid_satisfactions()
            && self.is_non_malleable()
            && self.check_time_locks_mix()
            && self.check_duplicate_key()
    }

    /// `IsSane` (`core:src/script/miniscript.h:1701-1702`): whether it is safe as a script on its own.
    pub fn is_sane(&self) -> bool {
        self.is_valid_top_level() && self.is_sane_subexpression() && self.needs_signature()
    }
}
