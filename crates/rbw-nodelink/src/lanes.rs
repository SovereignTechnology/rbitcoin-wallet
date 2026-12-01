//! The budget: how many calls may be at the node at once, and on which connection each one goes.
//!
//! There are [`crate::Limits::inflight`] lanes, each with at most one connection, and one lane more for
//! the long poll. Lane 0 is for barrier calls alone (`spec/04` CS-080): a bulk call never takes it, so a
//! barrier call never waits for one to end. While a barrier call waits for a lane, or pauses after a 503
//! of the node, no bulk call starts (CS-045).

use std::sync::{Condvar, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use crate::target::Stream;

/// Who wants a lane.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Kind {
    /// Lane 0, or any free one of the budget.
    Barrier,
    /// Any free lane of the budget but lane 0, and none while a barrier call waits.
    Bulk,
    /// The lane outside the budget.
    LongPoll,
}

/// Why no lane was given.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Refused {
    /// [`Lanes::interrupt`] was called.
    Interrupted,
    /// The deadline passed.
    Deadline,
}

#[derive(Default)]
struct Lane {
    busy: bool,
    /// The connection left open by the lane's last call, and when that call ended.
    idle: Option<(Stream, Instant)>,
}

struct State {
    /// The budget's lanes, then the long poll's.
    lanes: Vec<Lane>,
    /// Barrier calls that wait for a lane or pause after a 503.
    barriers_waiting: usize,
    interrupted: bool,
}

pub(crate) struct Lanes {
    state: Mutex<State>,
    changed: Condvar,
    /// The budget: the index of the long poll's lane.
    budget: usize,
    idle_retire: Duration,
}

/// A lane in use. Dropping it frees the lane.
pub(crate) struct Held<'a> {
    lanes: &'a Lanes,
    index: usize,
    /// The lane's open connection: from its last call until it is used, and again once it is put back.
    stream: Option<Stream>,
}

impl Held<'_> {
    /// The connection left open by the lane's last call.
    pub(crate) fn take_stream(&mut self) -> Option<Stream> {
        self.stream.take()
    }

    /// Leaves a connection open for the lane's next call.
    pub(crate) fn put_stream(&mut self, stream: Stream) {
        self.stream = Some(stream);
    }
}

impl Drop for Held<'_> {
    fn drop(&mut self) {
        let mut state = self.lanes.lock();
        let idle = self.stream.take().map(|stream| (stream, Instant::now()));
        if let Some(lane) = state.lanes.get_mut(self.index) {
            lane.busy = false;
            lane.idle = idle;
        }
        drop(state);
        self.lanes.changed.notify_all();
    }
}

/// Counts a barrier call as waiting for as long as it lives.
struct Waiting<'a>(Option<&'a Lanes>);

impl Drop for Waiting<'_> {
    fn drop(&mut self) {
        if let Some(lanes) = self.0 {
            let mut state = lanes.lock();
            state.barriers_waiting = state.barriers_waiting.saturating_sub(1);
            drop(state);
            lanes.changed.notify_all();
        }
    }
}

impl State {
    /// The lane `kind` may take now. Among the free ones, one with an open connection.
    fn pick(&self, kind: Kind, budget: usize) -> Option<usize> {
        let free = |index: &usize| self.lanes.get(*index).is_some_and(|lane| !lane.busy);
        let shared = || {
            (1..budget).filter(free).max_by_key(|index| {
                self.lanes
                    .get(*index)
                    .is_some_and(|lane| lane.idle.is_some())
            })
        };
        match kind {
            Kind::LongPoll => Some(budget).filter(free),
            Kind::Barrier => Some(0).filter(free).or_else(shared),
            Kind::Bulk if self.barriers_waiting > 0 => None,
            Kind::Bulk => shared(),
        }
    }
}

impl Lanes {
    /// `inflight` lanes, two at least: the reserved one and one for everything else.
    pub(crate) fn new(inflight: usize, idle_retire: Duration) -> Self {
        let budget = inflight.max(2);
        Self {
            state: Mutex::new(State {
                lanes: (0..budget.saturating_add(1))
                    .map(|_| Lane::default())
                    .collect(),
                barriers_waiting: 0,
                interrupted: false,
            }),
            changed: Condvar::new(),
            budget,
            idle_retire,
        }
    }

    /// Locks the state whether or not a thread panicked while holding it: it is left consistent at each
    /// step.
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Counts a barrier call as waiting; nothing for any other.
    fn waiting(&self, kind: Kind) -> Waiting<'_> {
        if kind != Kind::Barrier {
            return Waiting(None);
        }
        let mut state = self.lock();
        state.barriers_waiting = state.barriers_waiting.saturating_add(1);
        drop(state);
        Waiting(Some(self))
    }

    /// Takes a lane, waiting for one until `deadline`.
    pub(crate) fn acquire(
        &self,
        kind: Kind,
        deadline: Option<Instant>,
    ) -> Result<Held<'_>, Refused> {
        let _waiting = self.waiting(kind);
        let mut state = self.lock();
        loop {
            if state.interrupted {
                return Err(Refused::Interrupted);
            }
            let left = deadline.map(|at| at.saturating_duration_since(Instant::now()));
            if left.is_some_and(|left| left.is_zero()) {
                return Err(Refused::Deadline);
            }
            let free = state.pick(kind, self.budget);
            if let Some((index, lane)) =
                free.and_then(|index| Some((index, state.lanes.get_mut(index)?)))
            {
                lane.busy = true;
                let stream = lane
                    .idle
                    .take()
                    .filter(|(_, since)| since.elapsed() < self.idle_retire)
                    .map(|(stream, _)| stream);
                return Ok(Held {
                    lanes: self,
                    index,
                    stream,
                });
            }
            state = match left {
                None => self
                    .changed
                    .wait(state)
                    .unwrap_or_else(PoisonError::into_inner),
                Some(left) => {
                    self.changed
                        .wait_timeout(state, left)
                        .unwrap_or_else(PoisonError::into_inner)
                        .0
                }
            };
        }
    }

    /// Sleeps without a lane. A barrier call counts as waiting meanwhile. False when interrupted.
    pub(crate) fn pause(&self, kind: Kind, time: Duration) -> bool {
        let _waiting = self.waiting(kind);
        let state = self.lock();
        let (state, _) = self
            .changed
            .wait_timeout_while(state, time, |state| !state.interrupted)
            .unwrap_or_else(PoisonError::into_inner);
        !state.interrupted
    }

    pub(crate) fn interrupt(&self) {
        self.lock().interrupted = true;
        self.changed.notify_all();
    }

    pub(crate) fn is_interrupted(&self) -> bool {
        self.lock().interrupted
    }
}

#[cfg(test)]
mod tests {
    use super::{Kind, Lanes, Refused};
    use std::sync::Arc;
    use std::thread;
    use std::time::{Duration, Instant};

    const PATIENCE: Duration = Duration::from_secs(60);

    fn lanes(inflight: usize) -> Lanes {
        Lanes::new(inflight, Duration::from_secs(20))
    }

    fn soon() -> Option<Instant> {
        Instant::now().checked_add(Duration::from_millis(20))
    }

    #[test]
    fn bulk_never_takes_the_reserved_lane() {
        let lanes = lanes(4);
        let bulk: Vec<_> = (0..3)
            .map(|_| lanes.acquire(Kind::Bulk, soon()).ok().unwrap())
            .collect();
        assert_eq!(
            lanes.acquire(Kind::Bulk, soon()).err(),
            Some(Refused::Deadline)
        );
        let barrier = lanes.acquire(Kind::Barrier, soon()).ok().unwrap();
        assert_eq!(barrier.index, 0);
        // The budget is full now, for barrier calls too; the long poll is outside of it.
        assert_eq!(
            lanes.acquire(Kind::Barrier, soon()).err(),
            Some(Refused::Deadline)
        );
        let poll = lanes.acquire(Kind::LongPoll, soon()).ok().unwrap();
        assert_eq!(
            lanes.acquire(Kind::LongPoll, soon()).err(),
            Some(Refused::Deadline)
        );
        drop((bulk, barrier, poll));
        // A second barrier call at once takes one of the others.
        let first = lanes.acquire(Kind::Barrier, soon()).ok().unwrap();
        let second = lanes.acquire(Kind::Barrier, soon()).ok().unwrap();
        assert_eq!(first.index, 0);
        assert_ne!(second.index, 0);
    }

    #[test]
    fn a_budget_of_one_is_two() {
        let lanes = lanes(1);
        let _bulk = lanes.acquire(Kind::Bulk, soon()).ok().unwrap();
        let _barrier = lanes.acquire(Kind::Barrier, soon()).ok().unwrap();
        assert_eq!(
            lanes.acquire(Kind::Barrier, soon()).err(),
            Some(Refused::Deadline)
        );
    }

    #[test]
    fn bulk_does_not_start_while_a_barrier_call_waits() {
        let lanes = Arc::new(lanes(4));
        // A pause of a barrier call after the node's 503, which only the interrupt ends.
        let pause = {
            let lanes = Arc::clone(&lanes);
            thread::spawn(move || lanes.pause(Kind::Barrier, PATIENCE))
        };
        let until = Instant::now().checked_add(PATIENCE).unwrap();
        while lanes.lock().barriers_waiting == 0 {
            assert!(Instant::now() < until, "the pause never counted");
            thread::yield_now();
        }
        assert_eq!(
            lanes.acquire(Kind::Bulk, soon()).err(),
            Some(Refused::Deadline)
        );
        // Another barrier call and the long poll are not held up by it.
        drop(lanes.acquire(Kind::Barrier, soon()).ok().unwrap());
        drop(lanes.acquire(Kind::LongPoll, soon()).ok().unwrap());
        lanes.interrupt();
        assert!(!pause.join().unwrap());
        assert_eq!(lanes.lock().barriers_waiting, 0);
    }

    #[test]
    fn bulk_starts_when_the_barrier_call_stops_waiting() {
        let lanes = Arc::new(lanes(4));
        let waiting = lanes.waiting(Kind::Barrier);
        let bulk = {
            let lanes = Arc::clone(&lanes);
            thread::spawn(move || lanes.acquire(Kind::Bulk, None).is_ok())
        };
        assert!(!bulk.is_finished());
        drop(waiting);
        assert!(bulk.join().unwrap());
    }

    #[test]
    fn interrupt_ends_every_wait() {
        let lanes = Arc::new(lanes(2));
        let held = lanes.acquire(Kind::Bulk, None).ok().unwrap();
        let waits: Vec<_> = [Kind::Bulk, Kind::Bulk]
            .into_iter()
            .map(|kind| {
                let lanes = Arc::clone(&lanes);
                thread::spawn(move || lanes.acquire(kind, None).err())
            })
            .collect();
        let pause = {
            let lanes = Arc::clone(&lanes);
            thread::spawn(move || lanes.pause(Kind::Bulk, PATIENCE))
        };
        lanes.interrupt();
        for wait in waits {
            assert_eq!(wait.join().unwrap(), Some(Refused::Interrupted));
        }
        assert!(!pause.join().unwrap());
        assert!(lanes.is_interrupted());
        drop(held);
        assert_eq!(
            lanes.acquire(Kind::Barrier, None).err(),
            Some(Refused::Interrupted)
        );
    }
}
