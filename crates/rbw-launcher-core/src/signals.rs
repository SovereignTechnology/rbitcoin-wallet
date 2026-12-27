//! The signals the launcher takes (`spec/07-launcher.md` LA-006; `core:src/init.cpp:443-453`, `:931-940`).
//!
//! As in Core a handler does nothing but set a flag. SIGTERM and SIGINT each set one of their own, and either asks
//! for shutdown; SIGHUP sets the one that asks for `debug.log` to be opened anew. The launcher's loops read the
//! flags; nothing here starts a thread. SIGPIPE needs no handler: the Rust runtime sets it to "ignore"
//! before `main` runs, which is what Core does itself (`core:src/init.cpp:939`). No signal is ever passed
//! on to the node as it arrived: the node takes SIGHUP, SIGUSR1 and SIGUSR2 as a request to stop
//! (`rbitcoin:crates/rbitcoin-node/src/run.rs:182-241`), so it is only ever sent SIGTERM, and only by the
//! launcher's shutdown (LA-069).
//!
//! Which of the two asked is kept for one question: whether a child that a signal ended went with the shutdown
//! (LA-215, [`Signals::stop_signal_of`]).

use std::io;
use std::os::unix::process::ExitStatusExt;
use std::process::ExitStatus;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use signal_hook::consts::{SIGHUP, SIGINT, SIGTERM};

/// The flags the launcher's signal handlers set (LA-006).
#[derive(Debug)]
pub struct Signals {
    /// SIGTERM has arrived.
    terminate: Arc<AtomicBool>,
    /// SIGINT has arrived.
    interrupt: Arc<AtomicBool>,
    reopen: Arc<AtomicBool>,
    /// The graphical interface has asked for the shutdown, or is gone (LA-180). No signal, but asked and answered in the
    /// same places.
    gui: AtomicBool,
}

impl Signals {
    /// The flags, none of them set, and no handler.
    pub(crate) fn unset() -> Self {
        Signals {
            terminate: Arc::new(AtomicBool::new(false)),
            interrupt: Arc::new(AtomicBool::new(false)),
            reopen: Arc::new(AtomicBool::new(false)),
            gui: AtomicBool::new(false),
        }
    }

    /// Registers the handlers: SIGTERM and SIGINT (`HandleSIGTERM`, `core:src/init.cpp:443`), SIGHUP
    /// (`HandleSIGHUP`, `core:src/init.cpp:450`). From here on none of the three ends the process by
    /// itself.
    pub(crate) fn install() -> io::Result<Self> {
        let signals = Self::unset();
        signal_hook::flag::register(SIGTERM, Arc::clone(&signals.terminate))?;
        signal_hook::flag::register(SIGINT, Arc::clone(&signals.interrupt))?;
        signal_hook::flag::register(SIGHUP, Arc::clone(&signals.reopen))?;
        Ok(signals)
    }

    /// Whether SIGTERM or SIGINT has arrived, or the graphical interface has asked: shutdown is asked for (LA-006,
    /// LA-010). It stays true, so a second such signal changes nothing.
    pub fn stop_requested(&self) -> bool {
        self.terminate.load(Ordering::SeqCst)
            || self.interrupt.load(Ordering::SeqCst)
            || self.gui.load(Ordering::SeqCst)
    }

    /// The graphical interface asks for the shutdown, or has gone.
    pub(crate) fn stop_for_gui(&self) {
        self.gui.store(true, Ordering::SeqCst);
    }

    /// The name of the signal that ended a child with `status`, if it is SIGINT or SIGTERM and the same signal has
    /// asked the launcher to shut down; `None` for any other end. A signal that is sent to the launcher's process
    /// group reaches a child that is being started, before the child is in a group of its own (LA-215): that
    /// child went with the shutdown the signal asked for. The flag is set before the launcher sees such a child's
    /// end: `kill` puts the signal on every process of the group before any of them can be waited for, and the
    /// kernel gives a signal for the process to its main thread, the one that waits for the children, which runs
    /// the handler before a system call returns to it.
    pub(crate) fn stop_signal_of(&self, status: ExitStatus) -> Option<&'static str> {
        match status.signal()? {
            SIGINT if self.interrupt.load(Ordering::SeqCst) => Some("SIGINT"),
            SIGTERM if self.terminate.load(Ordering::SeqCst) => Some("SIGTERM"),
            _ => None,
        }
    }

    /// Whether SIGHUP has arrived since this was last asked. The caller then has the log reopened
    /// ([`StartContext::reopen_log`](crate::StartContext::reopen_log)) and does nothing else (LA-006).
    pub fn take_reopen(&self) -> bool {
        self.reopen.swap(false, Ordering::SeqCst)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ended_by(signal: i32) -> ExitStatus {
        ExitStatus::from_raw(signal)
    }

    #[test]
    fn a_childs_end_goes_with_the_stop_only_by_the_signal_that_asked_for_it() {
        let signals = Signals::unset();
        // Nothing asked for shutdown: no end is part of one.
        for signal in [SIGINT, SIGTERM, SIGHUP, 9] {
            assert_eq!(signals.stop_signal_of(ended_by(signal)), None, "{signal}");
        }
        signals.interrupt.store(true, Ordering::SeqCst);
        assert!(signals.stop_requested());
        assert_eq!(signals.stop_signal_of(ended_by(SIGINT)), Some("SIGINT"));
        // Not another signal, and not an exit status that has the signal's number.
        assert_eq!(signals.stop_signal_of(ended_by(SIGTERM)), None);
        assert_eq!(signals.stop_signal_of(ended_by(SIGHUP)), None);
        assert_eq!(signals.stop_signal_of(ended_by(9)), None);
        assert_eq!(
            signals.stop_signal_of(ExitStatus::from_raw(SIGINT << 8)),
            None
        );
        assert_eq!(signals.stop_signal_of(ExitStatus::from_raw(0)), None);
        signals.terminate.store(true, Ordering::SeqCst);
        assert_eq!(signals.stop_signal_of(ended_by(SIGTERM)), Some("SIGTERM"));
        assert_eq!(signals.stop_signal_of(ended_by(SIGINT)), Some("SIGINT"));

        let signals = Signals::unset();
        signals.terminate.store(true, Ordering::SeqCst);
        assert!(signals.stop_requested());
        assert_eq!(signals.stop_signal_of(ended_by(SIGINT)), None);
        assert_eq!(signals.stop_signal_of(ended_by(SIGTERM)), Some("SIGTERM"));
        assert!(!signals.take_reopen());

        // The graphical interface sends no signal: a child that one ended did not go with this stop.
        let signals = Signals::unset();
        signals.stop_for_gui();
        assert!(signals.stop_requested());
        for signal in [SIGINT, SIGTERM] {
            assert_eq!(signals.stop_signal_of(ended_by(signal)), None, "{signal}");
        }
    }
}
