//! The edge with test handlers, for the spawn tests in `tests/`: the product's `main` with hooks that
//! register a few paths, so that the server loop can be tested before the JSON-RPC handler exists
//! (step S12 of `docs/m0-plan.md`). It is an example so that no release build has it.
//!
//! | Path | Answer |
//! |---|---|
//! | `/echo` (exact) | 200, the request's body |
//! | `/bytes/<n>` | 200, `n` bytes |
//! | `/sleep/<ms>` | 200 `slept` after `ms` milliseconds |
//! | `/hold/<name>` | 200 `released` once `/release/<name>` was asked for, or after a minute |
//! | `/release/<name>` | 200 `ok` |
//! | `/fail` | the handler returns an error |
//! | `/panic` | the handler panics |
//! | `/silent` | the handler returns without a reply |
//! | `/twice` | the handler replies twice |
//!
//! Each handler writes one `rpc` debug line when it starts, so that a test can wait for a request to
//! be with a worker. The clock of the `Date` header stands still at the moment Core's own test fixes it
//! to, and the stop waits two seconds for its clients where the product waits thirty.
//!
//! The JSON-RPC handler is the product's, on a node link with numbers a test can reach
//! ([`TEST_LINK_LIMITS`]).

use std::collections::HashSet;
use std::process::ExitCode;
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::thread;
use std::time::Duration;

use rbw_edge_core::{
    BUILD_IDENTITY, Category, HandlerError, Handlers, Hooks, HttpRequest, LinkLimits, StatusCode,
    run,
};

/// The node link of this build: two calls in flight, two pooled connections that are retired
/// after three seconds, two seconds for the node to admit a call and two to answer it, replies of
/// at most 64 KiB, and a probe every 100 ms. `tests/common` has the same numbers.
const TEST_LINK_LIMITS: LinkLimits = LinkLimits {
    inflight: 2,
    admit_deadline: Duration::from_secs(2),
    pool_max: 2,
    idle_retire: Duration::from_secs(3),
    io_timeout: Duration::from_secs(10),
    reply_timeout: Duration::from_secs(2),
    reply_max: 64 * 1024,
    probe_interval: Duration::from_millis(100),
};

/// The names `/release/<name>` was asked for.
#[derive(Default)]
struct Gate {
    released: Mutex<HashSet<Vec<u8>>>,
    changed: Condvar,
}

struct TestHooks;

/// What a handler returns.
type Handled = Result<(), HandlerError>;

fn started(req: &HttpRequest) {
    req.log().debug(Category::Rpc, || {
        [b"test handler started for ".as_slice(), req.uri()].concat()
    });
}

fn number(path: &[u8]) -> Result<u64, HandlerError> {
    std::str::from_utf8(path)
        .ok()
        .and_then(|text| text.parse().ok())
        .ok_or_else(|| HandlerError("not a number".to_owned()))
}

impl Hooks for TestHooks {
    fn register_handlers(&self, handlers: &mut Handlers) {
        handlers.register(
            "/echo",
            true,
            |req: &mut HttpRequest, _: &[u8]| -> Handled {
                started(req);
                let body = req.take_body();
                req.write_reply(StatusCode::OK, &body);
                Ok(())
            },
        );
        handlers.register(
            "/bytes/",
            false,
            |req: &mut HttpRequest, path: &[u8]| -> Handled {
                started(req);
                let n = usize::try_from(number(path)?).map_err(|e| HandlerError(e.to_string()))?;
                req.write_reply(StatusCode::OK, &vec![b'x'; n]);
                Ok(())
            },
        );
        handlers.register(
            "/sleep/",
            false,
            |req: &mut HttpRequest, path: &[u8]| -> Handled {
                started(req);
                thread::sleep(Duration::from_millis(number(path)?));
                req.write_reply(StatusCode::OK, b"slept\n");
                Ok(())
            },
        );

        let gate = Arc::new(Gate::default());
        let holding = Arc::clone(&gate);
        handlers.register(
            "/hold/",
            false,
            move |req: &mut HttpRequest, path: &[u8]| -> Handled {
                started(req);
                let released = holding
                    .released
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                let _ = holding
                    .changed
                    .wait_timeout_while(released, Duration::from_secs(60), |released| {
                        !released.contains(path)
                    })
                    .unwrap_or_else(PoisonError::into_inner);
                req.write_reply(StatusCode::OK, b"released\n");
                Ok(())
            },
        );
        handlers.register(
            "/release/",
            false,
            move |req: &mut HttpRequest, path: &[u8]| -> Handled {
                started(req);
                gate.released
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .insert(path.to_vec());
                gate.changed.notify_all();
                req.write_reply(StatusCode::OK, b"ok\n");
                Ok(())
            },
        );

        handlers.register(
            "/fail",
            true,
            |req: &mut HttpRequest, _: &[u8]| -> Handled {
                started(req);
                Err(HandlerError("the handler failed".to_owned()))
            },
        );
        handlers.register(
            "/panic",
            true,
            |req: &mut HttpRequest, _: &[u8]| -> Handled {
                started(req);
                panic!("the handler panicked");
            },
        );
        handlers.register(
            "/silent",
            true,
            |req: &mut HttpRequest, _: &[u8]| -> Handled {
                started(req);
                Ok(())
            },
        );
        handlers.register(
            "/twice",
            true,
            |req: &mut HttpRequest, _: &[u8]| -> Handled {
                started(req);
                req.write_reply(StatusCode::OK, b"first\n");
                req.write_reply(StatusCode::OK, b"second\n");
                Err(HandlerError("failed after replying".to_owned()))
            },
        );
    }

    /// Wed Dec 11 00:47:09 2024 UTC, the time of Core's `http_server_socket_tests`
    /// (`core:src/test/httpserver_tests.cpp:782-784`), so that a whole reply can be compared.
    fn unix_time(&self) -> i64 {
        1_733_878_029
    }

    /// Short, so that a test can see what the stop does with a client that never goes away.
    fn graceful_shutdown(&self) -> Duration {
        Duration::from_secs(2)
    }

    fn link_limits(&self) -> LinkLimits {
        TEST_LINK_LIMITS
    }
}

fn main() -> ExitCode {
    run(TestHooks, BUILD_IDENTITY)
}
