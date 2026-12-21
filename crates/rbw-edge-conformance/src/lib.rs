//! The hooks of the edge's conformance build (`docs/m0-plan.md` decision D14; `spec/07-launcher.md`
//! section 8, LA-140, LA-141). The conformance launcher, `rbw-launcher-conformance`, starts the binary of
//! this crate, `rbw-edge-conformance`, where the product's launcher starts `rbw-edge`.
//!
//! Every difference of a conformance build from the product is a row of `conformance/conformance-mode.toml`
//! (`spec/09-conformance.md` CF-023). One is the edge's: it holds every result of the front's own against Core's
//! description of it (CM-030), so that every one of Core's tests is a test of the results' shapes too. The client name,
//! the one value of the RPC front that Core's tests see differently, comes from the launcher in `edge_config`. The
//! conformance launcher's test of the table checks that [`ConformanceHooks`] overrides what the rows say and nothing
//! else.

mod results;

use rbw_edge_core::{Hooks, ResultCheck};

use crate::results::Results;

/// The conformance edge's hooks (the crate documentation).
#[derive(Debug, Clone, Copy, Default)]
pub struct ConformanceHooks;

impl Hooks for ConformanceHooks {
    fn result_check(&self) -> Option<ResultCheck> {
        let results = Results::of_core();
        Some(Box::new(move |method, result| match &results {
            Some(results) => results.mismatch(method, result),
            // The document is compiled in, and a test reads it. A check that is not there must not look like one that
            // found nothing.
            None => Some("The stored descriptions of Core's results are not readable".to_owned()),
        }))
    }
}
