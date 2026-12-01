//! The watcher: keeps the follower at the node's tip and turns what it sees into events for the launcher's
//! notify hooks (`docs/m0-plan.md` D19; `spec/07` LA-124).

use std::time::{Duration, Instant};

use rbw_nodelink::{LinkError, Urgency};

use crate::error::ChainError;
use crate::follow::{BlockRef, Follower, RECENT};
use crate::hash::BlockHash;
use crate::query::{Chain, ChainInfo};

/// Something the launcher acts on. Typed; which command runs, and how its text is made safe for a shell,
/// is the launcher's (`spec/07` LA-121, LA-122).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChainEvent {
    /// The node answers on the link, for the expected network, and the follower is at its tip. The first
    /// event, and again after each [`ChainEvent::NodeGone`].
    NodeServing,
    /// The node stopped answering.
    NodeGone,
    /// The node on the link is of another network ([`Network`]). Said once until the right one serves; it
    /// counts as not serving.
    WrongNetwork,
    /// A new tip, for `-blocknotify`: one for each block Core would run the command for
    /// ([`crate::TipChange::notified`]).
    Tip {
        /// The block.
        hash: BlockHash,
        /// Its height.
        height: u32,
        /// Whether the node was in its initial block download when it was asked, just after the block was
        /// seen. Core does not run the command then (`core:src/init.cpp:2088`).
        initial_download: bool,
    },
    /// A warning that the node did not have when it was asked before, for `-alertnotify`: the node's text,
    /// to which the launcher applies Core's `SanitizeString`
    /// (`core:src/node/kernel_notifications.cpp:36-41`).
    Warning(String),
}

/// The network the node has to be of (`spec/04` CS-002). Two signets with different challenges have the
/// same genesis block and the same name, so this does not tell them apart.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Network {
    /// Its name as `getblockchaininfo` gives it: `main`, `test`, `testnet4`, `signet` or `regtest`
    /// (`rbitcoin:crates/rbitcoin-rpc/src/methods/mod.rs:1200-1209`).
    pub chain: String,
    /// Its genesis block.
    pub genesis: BlockHash,
}

/// The watcher's numbers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WatchLimits {
    /// How many blocks are remembered.
    pub recent: usize,
    /// The short timer of `spec/04` section 4.1: the longest time between two looks at the tip. It is the
    /// wait of `waitforblockheight`, so there is one request under way and not two.
    pub look_every: Duration,
    /// The longest time between two looks at the node's warnings. A look costs the node a
    /// `getblockchaininfo`, so it is made after a new tip and else at this pace.
    pub warnings_every: Duration,
    /// How long one look may take while all goes well. In it the follower is held, which a barrier may want,
    /// so it does not wait without limit for a node whose work queue is full (`spec/04` CS-080). The first
    /// look at a node, and the next one after a look that failed, has no such limit: a long walk at a slow
    /// node would else begin again and again and never end.
    pub look_deadline: Duration,
    /// The first pause before the node is tried again; it doubles up to [`WatchLimits::retry_max`].
    pub retry_start: Duration,
    /// The longest pause between two tries.
    pub retry_max: Duration,
    /// The pause after a wait that ended early and brought nothing new.
    pub early_pause: Duration,
}

impl Default for WatchLimits {
    fn default() -> Self {
        Self {
            recent: RECENT,
            look_every: Duration::from_secs(2),
            warnings_every: Duration::from_secs(30),
            look_deadline: Duration::from_secs(10),
            retry_start: Duration::from_millis(50),
            retry_max: Duration::from_secs(1),
            early_pause: Duration::from_millis(50),
        }
    }
}

/// Follows one node until its link is interrupted. Events go to `sink` in order, on the thread that calls
/// [`Watcher::run`].
pub struct Watcher<S> {
    chain: Chain,
    follower: Follower,
    network: Network,
    limits: WatchLimits,
    sink: S,
    /// Whether [`ChainEvent::NodeServing`] was the last word on it.
    serving: bool,
    /// Whether [`ChainEvent::WrongNetwork`] was said.
    wrong_network: bool,
    /// Whether [`WatchLimits::look_deadline`] applies to the next look.
    hurried: bool,
    /// Blocks to tell about, once it is known whether the node is in its initial block download.
    untold: Vec<BlockRef>,
    /// The node's warnings as last read.
    warnings: Vec<String>,
    /// When the warnings were last read.
    asked: Option<Instant>,
}

/// Whether a failed call means that the node is gone. A node that is overloaded, slow, or answers something
/// odd is there.
fn means_gone(error: &ChainError) -> bool {
    error.is_not_serving() || matches!(error.link(), Some(LinkError::Lost | LinkError::Credentials))
}

impl<S: FnMut(ChainEvent)> Watcher<S> {
    /// A watcher of `chain`, which has to be of `network`.
    pub fn new(chain: Chain, network: Network, limits: WatchLimits, sink: S) -> Self {
        Self {
            follower: Follower::new(chain.clone(), limits.recent),
            chain,
            network,
            limits,
            sink,
            serving: false,
            wrong_network: false,
            hurried: false,
            untold: Vec::new(),
            warnings: Vec::new(),
            asked: None,
        }
    }

    /// The recent chain.
    pub fn follower(&self) -> &Follower {
        &self.follower
    }

    /// Follows the node until [`rbw_nodelink::NodeLink::interrupt`].
    pub fn run(&mut self) {
        let mut pause = self.limits.retry_start;
        while !self.chain.link().is_interrupted() {
            let went = if self.serving {
                self.wait_and_look()
            } else {
                self.attach()
            };
            match went {
                Ok(()) => {
                    pause = self.limits.retry_start;
                    self.hurried = true;
                }
                Err(error) => {
                    self.hurried = false;
                    if self.serving && means_gone(&error) {
                        self.serving = false;
                        (self.sink)(ChainEvent::NodeGone);
                    }
                    if !self.chain.link().pause(pause) {
                        return;
                    }
                    pause = pause.saturating_mul(2).min(self.limits.retry_max);
                }
            }
        }
    }

    fn urgency(&self) -> Urgency {
        if !self.hurried {
            return Urgency::bulk();
        }
        let now = Instant::now();
        Urgency::bulk_until(now.checked_add(self.limits.look_deadline).unwrap_or(now))
    }

    /// The first look, and the first after the node was gone: whose node is it, where is its tip, and what
    /// does it warn of.
    fn attach(&mut self) -> Result<(), ChainError> {
        if self.chain.hash_at(0, self.urgency())? != Some(self.network.genesis) {
            return Err(self.other_network());
        }
        self.look()?;
        // Nothing is told before the node counts as serving, and it does when it answers this too.
        let info = self.chain.info(self.urgency())?;
        if info.chain != self.network.chain {
            return Err(self.other_network());
        }
        self.serving = true;
        self.wrong_network = false;
        (self.sink)(ChainEvent::NodeServing);
        self.tell(info);
        Ok(())
    }

    fn other_network(&mut self) -> ChainError {
        if !self.wrong_network {
            self.wrong_network = true;
            (self.sink)(ChainEvent::WrongNetwork);
        }
        ChainError::WrongNetwork
    }

    /// Waits for the next block, or for the short timer, and looks (`spec/04` section 4.1).
    fn wait_and_look(&mut self) -> Result<(), ChainError> {
        let next = self
            .follower
            .tip()
            .map_or(0, |tip| tip.height.saturating_add(1));
        let started = Instant::now();
        match self.chain.wait_for_height(next, self.limits.look_every) {
            // A wait the node did not answer in time is the timer.
            Ok(_) | Err(ChainError::Link(LinkError::TimedOut)) => {}
            Err(error) => return Err(error),
        }
        let moved = self.look()?;
        let warnings_due = self
            .asked
            .is_none_or(|asked| asked.elapsed() >= self.limits.warnings_every);
        if !self.untold.is_empty() || warnings_due {
            let info = self.chain.info(self.urgency())?;
            self.tell(info);
        } else if !moved && started.elapsed() < self.limits.look_every {
            // The node's wait sees a block a moment before `getbestblockhash` does.
            self.chain.link().pause(self.limits.early_pause);
        }
        Ok(())
    }

    /// Moves the follower to the node's tip. Says whether it moved.
    fn look(&mut self) -> Result<bool, ChainError> {
        let urgency = self.urgency();
        let Some(change) = self.follower.sync(urgency)? else {
            return Ok(false);
        };
        if let Some(tip) = self.follower.tip() {
            self.untold.extend(change.notified(tip));
        }
        Ok(true)
    }

    /// Tells about the blocks seen and about new warnings.
    fn tell(&mut self, info: ChainInfo) {
        self.asked = Some(Instant::now());
        for block in std::mem::take(&mut self.untold) {
            (self.sink)(ChainEvent::Tip {
                hash: block.hash,
                height: block.height,
                initial_download: info.initial_download,
            });
        }
        // Core alerts when a warning is set that was not set (`core:src/node/kernel_notifications.cpp:80-85`,
        // `core:src/node/warnings.cpp:29-34`): one that went away and comes back is new.
        for warning in &info.warnings {
            if !self.warnings.contains(warning) {
                (self.sink)(ChainEvent::Warning(warning.clone()));
            }
        }
        self.warnings = info.warnings;
    }
}
