//! The orders Core leaves to the C++ library: `std::shuffle`, `std::sort` and `std::priority_queue`.
//!
//! The C++ standard says what these do, not which of several right answers they give. Core's Linux releases are built
//! with GCC 14 (`core:contrib/guix/manifest_build.scm:102-104`) and so with libstdc++, and what is here gives
//! libstdc++'s answers. The other libraries differ: libc++, which Core's macOS releases use, has another shuffle and
//! another sort, and libstdc++ before GCC 11 drew the numbers of a shuffle in another way. A Core built with one of those
//! gives another order for the same random numbers, so a comparison with a real Core holds only for a libstdc++ of GCC 11
//! or newer, and nothing promises it for a later one.
//!
//! * [`shuffle`]: the Fisher-Yates shuffle from the front, which swaps each element with one at or before it. Two
//!   positions come from one draw, so an even number of elements starts with a single one. A draw below a bound is
//!   Lemire's multiplication of 64 random bits by the bound ("Fast Random Integer Generation in an Interval", 2019).
//! * [`sort_by`]: Musser's introsort. Pieces of more than 16 elements are split around the median of their second, middle
//!   and last element; a piece that was split more than twice the logarithm of the length is sorted as a heap; an
//!   insertion sort ends it, which is a stable sort of what the splitting left.
//! * `Heap`: the binary heap of `std::priority_queue`. An element that takes the place of the top goes down to a leaf
//!   first and then up again.
//!
//! These are written from that description. Nothing is copied from libstdc++.

use std::cmp::Ordering;

use crate::random::FastRandomContext;

/// `std::shuffle`, with a [`FastRandomContext`] as the source.
pub fn shuffle<T>(items: &mut [T], rng: &mut FastRandomContext) {
    if items.len() < 2 {
        return;
    }
    let mut next = 1;
    if items.len().is_multiple_of(2) {
        items.swap(next, below(rng, 2));
        next += 1;
    }
    // The number of elements left is even.
    while next + 1 < items.len() {
        // `next + 1` places for the first of the two, `next + 2` for the second. No slice is so long that the product
        // needs more than 64 bits.
        let first = next + 1;
        let second = next + 2;
        let both = below(rng, first.saturating_mul(second));
        items.swap(next, both / second);
        items.swap(next + 1, both % second);
        next += 2;
    }
}

/// `std::uniform_int_distribution` from zero to below `bound`, for a source of 64 random bits.
fn below(rng: &mut FastRandomContext, bound: usize) -> usize {
    let bound = bound as u64;
    let mut product = u128::from(rng.rand64()) * u128::from(bound);
    // The low half decides whether the draw is one of those that would make some numbers more likely.
    if (product as u64) < bound {
        let threshold = bound.wrapping_neg() % bound;
        while (product as u64) < threshold {
            product = u128::from(rng.rand64()) * u128::from(bound);
        }
    }
    // Below `bound`, which was a `usize`.
    (product >> 64) as usize
}

/// The length up to which a piece is left to the insertion sort.
const THRESHOLD: usize = 16;

/// `std::sort`. The result is sorted as any sort would, and equal elements are in the order libstdc++ leaves them in.
pub(crate) fn sort_by<T>(items: &mut [T], compare: impl Fn(&T, &T) -> Ordering) {
    if items.len() < 2 {
        return;
    }
    let less = |a: &T, b: &T| compare(a, b) == Ordering::Less;
    split(items, 2 * items.len().ilog2(), &less);
    items.sort_by(&compare);
}

/// Splits until every piece is short or its turn is used up, so that no element is far from its place.
fn split<T>(items: &mut [T], mut depth: u32, less: &impl Fn(&T, &T) -> bool) {
    let mut end = items.len();
    while end > THRESHOLD {
        let piece = &mut items[..end];
        if depth == 0 {
            heap_sort(piece, less);
            return;
        }
        depth -= 1;
        let cut = partition(piece, less);
        split(&mut piece[cut..], depth, less);
        end = cut;
    }
}

/// Moves the median of three elements to the front and what is less than it before what is not. Gives the start of the
/// second part. The other two of the three stop both walks, so neither leaves the piece.
fn partition<T>(piece: &mut [T], less: &impl Fn(&T, &T) -> bool) -> usize {
    let (a, b, c) = (1, piece.len() / 2, piece.len() - 1);
    let median = if less(&piece[a], &piece[b]) {
        if less(&piece[b], &piece[c]) {
            b
        } else if less(&piece[a], &piece[c]) {
            c
        } else {
            a
        }
    } else if less(&piece[a], &piece[c]) {
        a
    } else if less(&piece[b], &piece[c]) {
        c
    } else {
        b
    };
    piece.swap(0, median);
    let (mut low, mut high) = (1, piece.len());
    loop {
        while less(&piece[low], &piece[0]) {
            low += 1;
        }
        high -= 1;
        while less(&piece[0], &piece[high]) {
            high -= 1;
        }
        if low >= high {
            return low;
        }
        piece.swap(low, high);
        low += 1;
    }
}

/// `std::make_heap` and `std::sort_heap`, which is what `std::partial_sort` of everything is.
fn heap_sort<T>(items: &mut [T], less: &impl Fn(&T, &T) -> bool) {
    for hole in (0..items.len() / 2).rev() {
        sift(items, hole, less);
    }
    for last in (1..items.len()).rev() {
        items.swap(0, last);
        sift(&mut items[..last], 0, less);
    }
}

/// Puts the element at `hole`, whose subtrees are heaps, in its place: down to a leaf along the greater children, then
/// up, at most to where it started.
fn sift<T>(items: &mut [T], mut hole: usize, less: &impl Fn(&T, &T) -> bool) {
    let top = hole;
    loop {
        let right = 2 * hole + 2;
        let child = if right < items.len() {
            if less(&items[right], &items[right - 1]) {
                right - 1
            } else {
                right
            }
        } else if right == items.len() {
            right - 1
        } else {
            break;
        };
        items.swap(hole, child);
        hole = child;
    }
    raise(items, hole, top, less);
}

/// Moves the element at `hole` up while its parent is less, not above `top`.
fn raise<T>(items: &mut [T], mut hole: usize, top: usize, less: &impl Fn(&T, &T) -> bool) {
    while hole > top {
        let parent = (hole - 1) / 2;
        if !less(&items[parent], &items[hole]) {
            return;
        }
        items.swap(parent, hole);
        hole = parent;
    }
}

/// `std::priority_queue`: gives up the greatest element first.
pub(crate) struct Heap<T, F> {
    items: Vec<T>,
    less: F,
}

impl<T, F: Fn(&T, &T) -> bool> Heap<T, F> {
    /// An empty one.
    pub(crate) fn new(less: F) -> Self {
        Self {
            items: Vec::new(),
            less,
        }
    }

    /// `push`.
    pub(crate) fn push(&mut self, item: T) {
        let hole = self.items.len();
        self.items.push(item);
        raise(&mut self.items, hole, 0, &self.less);
    }

    /// `top` and `pop`.
    pub(crate) fn pop(&mut self) -> Option<T> {
        let last = self.items.len().checked_sub(1)?;
        if last > 0 {
            self.items.swap(0, last);
            sift(&mut self.items[..last], 0, &self.less);
        }
        self.items.pop()
    }
}
