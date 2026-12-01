//! The hooks of the edge's conformance build (`docs/m0-plan.md` decision D14; `spec/07-launcher.md`
//! section 8, LA-140, LA-141). The conformance launcher, `rbw-launcher-conformance`, starts the binary of
//! this crate, `rbw-edge-conformance`, where the product's launcher starts `rbw-edge`.
//!
//! Every difference of a conformance build from the product is a row of `conformance/conformance-mode.toml`
//! (`spec/09-conformance.md` CF-023). None of the rows is the edge's today: the client name, the one
//! value of the RPC front that Core's tests see differently, comes from the launcher in `edge_config`.
//! So [`ConformanceHooks`] overrides no method of [`rbw_edge_core::Hooks`], and the conformance launcher's
//! test of the table checks that it stays so unless a row says otherwise. The crate exists so that a
//! difference of the edge has a place that is not the release binary (LA-140).

use rbw_edge_core::Hooks;

/// The conformance edge's hooks: today the product's in every method (the crate documentation).
#[derive(Debug, Clone, Copy, Default)]
pub struct ConformanceHooks;

impl Hooks for ConformanceHooks {}
