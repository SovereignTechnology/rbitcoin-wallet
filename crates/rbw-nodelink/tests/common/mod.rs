//! What the tests of the link share: a fake node, small limits, and a gate that holds calls at the node.

#![allow(dead_code)]

use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::time::{Duration, Instant};

use rbw_nodelink::{Limits, NodeLink, Params, Request, Target, Urgency};
use rbw_testkit::{FakeNode, TempDir};

/// Long enough that a loaded machine does not trip it, short enough that a hang fails the test.
pub const PATIENCE: Duration = Duration::from_secs(60);

/// Limits with short pauses, and time limits that only a hang meets.
pub fn limits() -> Limits {
    Limits {
        io_timeout: PATIENCE,
        reply_timeout: PATIENCE,
        backoff_start: Duration::from_millis(2),
        backoff_max: Duration::from_millis(8),
        ..Limits::default()
    }
}

/// A fake node on a unix socket of its own, and a link to it.
pub struct Node {
    /// The fake.
    pub fake: Arc<FakeNode>,
    dir: TempDir,
}

impl Node {
    pub fn start() -> Self {
        let dir = TempDir::short().unwrap();
        let fake = Arc::new(FakeNode::unix(dir.join("rpc.sock")).unwrap());
        Self { fake, dir }
    }

    pub fn target(&self) -> Target {
        Target::Unix(self.dir.join("rpc.sock"))
    }

    pub fn link(&self) -> NodeLink {
        self.link_with(limits())
    }

    pub fn link_with(&self, limits: Limits) -> NodeLink {
        NodeLink::new(self.target(), limits)
    }

    /// How many requests came.
    pub fn received(&self) -> usize {
        self.fake.requests().len()
    }

    /// The methods that came, in order.
    pub fn methods(&self) -> Vec<String> {
        self.fake
            .requests()
            .into_iter()
            .map(|request| request.method.unwrap_or_default())
            .collect()
    }
}

/// A read-only call without parameters.
pub fn get(method: &'static str) -> Request {
    Request::read(method, Params::new())
}

/// A barrier call with all the time there is.
pub fn barrier() -> Urgency {
    Urgency::barrier(Instant::now() + PATIENCE)
}

/// Polls until `done`.
#[track_caller]
pub fn wait_until(what: &str, done: impl Fn() -> bool) {
    let until = Instant::now() + PATIENCE;
    while !done() {
        assert!(Instant::now() < until, "timed out waiting until {what}");
        std::thread::sleep(Duration::from_millis(2));
    }
}

/// Something calls wait at until it is opened; it counts how many wait, and how many ever did at once.
#[derive(Clone, Default)]
pub struct Gate {
    inner: Arc<(Mutex<GateState>, Condvar)>,
}

#[derive(Default)]
struct GateState {
    open: bool,
    inside: usize,
    most: usize,
}

impl Gate {
    /// Waits here, no longer than a hang is waited for.
    pub fn pass(&self) {
        let (state, changed) = &*self.inner;
        let mut state = state.lock().unwrap_or_else(PoisonError::into_inner);
        state.inside += 1;
        state.most = state.most.max(state.inside);
        let (mut state, _) = changed
            .wait_timeout_while(state, PATIENCE, |state| !state.open)
            .unwrap_or_else(PoisonError::into_inner);
        state.inside -= 1;
    }

    pub fn open(&self) {
        let (state, changed) = &*self.inner;
        state.lock().unwrap_or_else(PoisonError::into_inner).open = true;
        changed.notify_all();
    }

    /// How many wait now.
    pub fn inside(&self) -> usize {
        self.inner
            .0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .inside
    }

    /// How many ever waited at once.
    pub fn most(&self) -> usize {
        self.inner
            .0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .most
    }
}

/// Opens the gate when the test ends, however it ends: a fake node waits for its calls when it stops.
pub struct OpenAtEnd(pub Gate);

impl Drop for OpenAtEnd {
    fn drop(&mut self) {
        self.0.open();
    }
}
