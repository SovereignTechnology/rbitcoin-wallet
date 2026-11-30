//! The signals the launcher takes (`spec/07-launcher.md` LA-006; `core:src/init.cpp:443-453`, `:931-940`).
//!
//! As in Core a handler does nothing but set a flag. SIGTERM and SIGINT set the one that asks for
//! shutdown, SIGHUP the one that asks for `debug.log` to be opened anew. The launcher's loops read the
//! flags; nothing here starts a thread. SIGPIPE needs no handler: the Rust runtime sets it to "ignore"
//! before `main` runs, which is what Core does itself (`core:src/init.cpp:939`). No signal is ever passed
//! on to the node as it arrived: the node takes SIGHUP, SIGUSR1 and SIGUSR2 as a request to stop
//! (`rbitcoin:crates/rbitcoin-node/src/run.rs:170-229`), so it is only ever sent SIGTERM, and only by the
//! launcher's shutdown (LA-069).

use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use signal_hook::consts::{SIGHUP, SIGINT, SIGTERM};

/// The flags the launcher's signal handlers set (LA-006).
#[derive(Debug)]
pub struct Signals {
    stop: Arc<AtomicBool>,
    reopen: Arc<AtomicBool>,
}

impl Signals {
    /// Registers the handlers: SIGTERM and SIGINT (`HandleSIGTERM`, `core:src/init.cpp:443`), SIGHUP
    /// (`HandleSIGHUP`, `core:src/init.cpp:450`). From here on none of the three ends the process by
    /// itself.
    pub(crate) fn install() -> io::Result<Self> {
        let signals = Signals {
            stop: Arc::new(AtomicBool::new(false)),
            reopen: Arc::new(AtomicBool::new(false)),
        };
        signal_hook::flag::register(SIGTERM, Arc::clone(&signals.stop))?;
        signal_hook::flag::register(SIGINT, Arc::clone(&signals.stop))?;
        signal_hook::flag::register(SIGHUP, Arc::clone(&signals.reopen))?;
        Ok(signals)
    }

    /// Whether SIGTERM or SIGINT has arrived: shutdown is asked for (LA-006, LA-010). It stays true, so a
    /// second such signal changes nothing.
    pub fn stop_requested(&self) -> bool {
        self.stop.load(Ordering::SeqCst)
    }

    /// Whether SIGHUP has arrived since this was last asked. The caller then has the log reopened
    /// ([`StartContext::reopen_log`](crate::StartContext::reopen_log)) and does nothing else (LA-006).
    pub fn take_reopen(&self) -> bool {
        self.reopen.swap(false, Ordering::SeqCst)
    }
}
