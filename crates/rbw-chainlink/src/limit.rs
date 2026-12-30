//! How long the questions of a thread may take (`spec/04` CS-064).
//!
//! A question that is asked with a wallet's lock held keeps everybody else from the wallet, `walletlock` too. So one that
//! nobody says anything of ends after [`USUAL`], and what may take longer has to say so: a rescan, a wallet that is being
//! opened, the thread that follows the chain ([`at_length`]). What a client waits for as a whole has one deadline for all
//! of its questions ([`by`]).
//!
//! It is the thread that asks which has the limit, not the question: what is called in between, the engine of the wallet,
//! knows nothing of it.

use std::cell::RefCell;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use rustix::time::{ClockId, clock_gettime};

/// How long a question may take when nothing else is said.
pub const USUAL: Duration = Duration::from_secs(30);

/// The furthest deadline that is taken for one. Who has a deadline goes first at the node (`spec/04` CS-080), so it is not
/// for a peer to choose freely.
const FURTHEST: Duration = Duration::from_secs(60);

/// A word to stop, shared by the one who gives it and the questions that wait. It is given as often as it is set, and
/// taken back as often as it is unset.
#[derive(Debug, Clone, Default)]
pub struct Stop(Arc<AtomicUsize>);

impl Stop {
    /// Gives it.
    pub fn set(&self) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }

    /// Takes back what one [`Stop::set`] gave.
    pub fn unset(&self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }

    /// Whether it is given.
    pub fn is_set(&self) -> bool {
        self.0.load(Ordering::SeqCst) > 0
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum Limit {
    /// Each question has [`USUAL`].
    #[default]
    Usual,
    /// All of them end by this.
    By(Instant),
    /// None has any.
    None,
}

#[derive(Debug, Clone, Default)]
struct Scope {
    limit: Limit,
    stop: Option<Stop>,
}

thread_local! {
    static SCOPE: RefCell<Scope> = RefCell::default();
}

/// Puts the scope back that was there before, also when a panic goes through.
struct Before(Scope);

impl Drop for Before {
    fn drop(&mut self) {
        let before = std::mem::take(&mut self.0);
        let _ = SCOPE.try_with(|scope| scope.replace(before));
    }
}

fn scoped<T>(change: impl FnOnce(&mut Scope), run: impl FnOnce() -> T) -> T {
    let _before = Before(SCOPE.with(|scope| {
        let before = scope.borrow().clone();
        change(&mut scope.borrow_mut());
        before
    }));
    run()
}

/// Every question of `run` on this thread ends by `deadline`, or by an earlier one that holds already.
pub fn by<T>(deadline: Instant, run: impl FnOnce() -> T) -> T {
    let change = |scope: &mut Scope| {
        scope.limit = match scope.limit {
            Limit::By(earlier) => Limit::By(earlier.min(deadline)),
            Limit::Usual | Limit::None => Limit::By(deadline),
        };
    };
    scoped(change, run)
}

/// The questions of `run` on this thread take as long as they take, unless a deadline holds already.
pub fn at_length<T>(run: impl FnOnce() -> T) -> T {
    let change = |scope: &mut Scope| {
        if scope.limit == Limit::Usual {
            scope.limit = Limit::None;
        }
    };
    scoped(change, run)
}

/// Each question of `run` on this thread has [`USUAL`] again, unless a deadline holds already: what a thread that asks
/// [`at_length`] does with something in its hands that others wait for.
pub fn usual<T>(run: impl FnOnce() -> T) -> T {
    let change = |scope: &mut Scope| {
        if scope.limit == Limit::None {
            scope.limit = Limit::Usual;
        }
    };
    scoped(change, run)
}

/// The questions of `run` on this thread end when `stop` is given, as [`crate::QueryError::Interrupted`].
pub fn called_off_by<T>(stop: &Stop, run: impl FnOnce() -> T) -> T {
    let stop = stop.clone();
    scoped(|scope| scope.stop = Some(stop), run)
}

/// By when a question that this thread asks now has to end; `None`: it takes as long as it takes.
pub fn deadline() -> Option<Instant> {
    match SCOPE.with(|scope| scope.borrow().limit) {
        Limit::Usual => Instant::now().checked_add(USUAL),
        Limit::By(deadline) => Some(deadline),
        Limit::None => None,
    }
}

/// Whether this thread was told that its questions take as long as they take, or nothing.
pub(crate) fn is_usual() -> bool {
    SCOPE.with(|scope| scope.borrow().limit == Limit::Usual)
}

/// What calls the questions of this thread off.
pub(crate) fn stop() -> Option<Stop> {
    SCOPE.with(|scope| scope.borrow().stop.clone())
}

/// The clock that all processes of a machine have in common, in milliseconds. Never 0.
fn clock() -> u64 {
    let now = clock_gettime(ClockId::Monotonic);
    let seconds = u64::try_from(now.tv_sec).unwrap_or_default();
    let millis = u64::try_from(now.tv_nsec / 1_000_000).unwrap_or_default();
    seconds
        .saturating_mul(1_000)
        .saturating_add(millis)
        .saturating_add(1)
}

/// A deadline as it goes over the link, in front of a question's operands: the time of the common clock, 0 for none. So a
/// question that lay in the socket for longer than its asker waits is not begun: a transaction is not sent for somebody who
/// was told already that nobody knows.
pub(crate) fn to_bytes(deadline: Option<Instant>) -> [u8; 8] {
    let at = deadline.map_or(0, |deadline| {
        // In this order, and the other way round in [`read`]: a pause in between brings the deadline nearer, not further away.
        let now = clock();
        let left = deadline.saturating_duration_since(Instant::now());
        now.saturating_add(u64::try_from(left.as_millis()).unwrap_or(u64::MAX))
    });
    at.to_be_bytes()
}

/// What stands in front of a question's operands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Asked {
    /// Nobody waits for the answer any more.
    TooLate,
    By(Instant),
    AtLength,
}

/// Reads what [`to_bytes`] wrote; `None` when it is not there. A deadline that is further away than any asker's of this
/// build is none.
pub(crate) fn read(params: &[u8]) -> Option<(Asked, &[u8])> {
    let (at, operands) = params.split_first_chunk::<8>()?;
    let at = u64::from_be_bytes(*at);
    if at == 0 {
        return Some((Asked::AtLength, operands));
    }
    let now = Instant::now();
    let left = Duration::from_millis(at.saturating_sub(clock()));
    let asked = if left.is_zero() {
        Asked::TooLate
    } else if left > FURTHEST {
        Asked::AtLength
    } else {
        now.checked_add(left).map_or(Asked::AtLength, Asked::By)
    };
    Some((asked, operands))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn limit() -> Limit {
        SCOPE.with(|scope| scope.borrow().limit)
    }

    #[test]
    fn what_holds_inside_of_what() {
        let now = Instant::now();
        let (soon, later) = (now + Duration::from_secs(1), now + Duration::from_secs(9));
        assert_eq!(limit(), Limit::Usual);
        assert!(deadline().is_some_and(|deadline| deadline >= now + USUAL));
        at_length(|| {
            assert_eq!(deadline(), None);
            // What is done with the wallet's lock.
            usual(|| assert_eq!(limit(), Limit::Usual));
            by(later, || {
                assert_eq!(deadline(), Some(later));
                // A deadline stays, and the earlier one of two.
                usual(|| assert_eq!(deadline(), Some(later)));
                at_length(|| assert_eq!(deadline(), Some(later)));
                by(soon, || assert_eq!(deadline(), Some(soon)));
                by(later, || assert_eq!(deadline(), Some(later)));
            });
            assert_eq!(deadline(), None);
        });
        by(soon, || by(later, || assert_eq!(deadline(), Some(soon))));
        assert_eq!(limit(), Limit::Usual);
        // Of this thread alone.
        at_length(|| {
            let other = std::thread::spawn(|| deadline().is_some());
            assert!(other.join().unwrap());
        });
        // A panic leaves nothing behind.
        assert!(std::panic::catch_unwind(|| at_length(|| panic!("inside"))).is_err());
        assert_eq!(limit(), Limit::Usual);
    }

    #[test]
    fn a_word_to_stop() {
        let word = Stop::default();
        assert!(stop().is_none());
        called_off_by(&word, || {
            let heard = stop().unwrap();
            assert!(!heard.is_set());
            word.set();
            word.set();
            word.unset();
            assert!(heard.is_set());
            word.unset();
            assert!(!heard.is_set());
        });
        assert!(stop().is_none());
    }

    #[test]
    fn a_deadline_on_the_link() {
        let read_back = |deadline: Option<Instant>| {
            let bytes = [&to_bytes(deadline)[..], b"operands"].concat();
            let (asked, operands) = read(&bytes).unwrap();
            assert_eq!(operands, b"operands");
            asked
        };
        let now = Instant::now();
        assert_eq!(read_back(None), Asked::AtLength);
        assert_eq!(read_back(Some(now)), Asked::TooLate);
        let wanted = now + Duration::from_secs(20);
        let Asked::By(got) = read_back(Some(wanted)) else {
            panic!("no deadline");
        };
        let off = got.max(wanted) - got.min(wanted);
        assert!(off < Duration::from_secs(5), "{off:?}");
        // No asker of this build has so much time.
        assert_eq!(
            read_back(Some(now + Duration::from_secs(3_600))),
            Asked::AtLength
        );
        assert_eq!(read(&[0; 7]), None);
        assert_eq!(read(&[0xff; 8]), Some((Asked::AtLength, &b""[..])));
        assert_eq!(read(&1u64.to_be_bytes()), Some((Asked::TooLate, &b""[..])));
    }
}
