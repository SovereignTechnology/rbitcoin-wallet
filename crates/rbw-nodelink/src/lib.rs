//! The wallet's link to the node: a blocking JSON-RPC client for a stock `rbitcoin-node`, on its unix
//! socket or on TCP. Step S17 of `docs/m0-plan.md`. Nothing here is a port of Core, which has no such
//! link; facts about the node are cited as `rbitcoin:<path>:<line>` at the pin of the specification
//! (`05e86055e`).
//!
//! [`NodeLink::call`] makes one call, [`NodeLink::batch`] many in one request, [`NodeLink::long_poll`] one
//! that the node answers late on purpose. The bytes of a `result` are handed back as the node sent them;
//! an error keeps the node's code and message. Replies are read with `rbw-http` and `rbw-json`; there is
//! no parser here.
//!
//! # The budget (`spec/04` CS-080, CS-045)
//!
//! At most [`Limits::inflight`] calls (4) are at the node at once, each on a connection of its own that is
//! kept open for the next. One of the connections is for barrier calls ([`Urgency::barrier`]) alone, so
//! bulk calls ([`Urgency::bulk`]) have at most 3. While a barrier call waits for a connection or pauses
//! after a 503, no bulk call starts. The long poll has one connection more, outside the budget: the node
//! holds no slot for it while it waits.
//!
//! # What is tried again
//!
//! * **The node's 503** (its work queue is full, and nothing ran): after 50 ms, then twice that, up to 1 s.
//!   A call with a deadline gives up when the next pause would reach it ([`LinkError::Overloaded`]); bulk
//!   calls without one go on. The connection and its place in the budget are free during the pause.
//! * **Refused, or no socket**: [`LinkError::NotServing`] at once. The caller backs off and tries again
//!   (`spec/04` section 8, "Gone").
//! * **Any other failed connect**: twice more, 50 ms apart, then [`LinkError::NotServing`]; at once when the
//!   next pause would reach the call's deadline.
//! * **Not written, or a kept connection that was closed meanwhile**: sent again on a new connection. A
//!   call that is not read-only never goes on a kept connection, since one that ends with no reply may
//!   have been closed by a node that ran the call and then died.
//! * **Lost after it was written**: a read-only call is sent once more; any other is
//!   [`LinkError::Lost`]. No reply in time is [`LinkError::TimedOut`] and never sent again.
//! * **The node's 401**: the credential file is read again and the request sent again, once; then
//!   [`LinkError::Credentials`].
//! * **The node's own error `-28`**: not sent again; [`LinkError::is_not_serving`] says what it means. The
//!   pinned node never sends it.
//! * **A reply that is too large, not HTTP, or not the reply to the call**: not sent again.
//!
//! # What is never shown
//!
//! Nothing is logged here. No `Display` and no `Debug` of this crate shows a parameter, a reply, an error
//! text of the node or a credential (`spec/06` SE-001, SE-015); they show method names, codes, statuses
//! and the paths of the socket and of the credential file.

#![forbid(unsafe_code)]

mod error;
mod lanes;
mod link;
mod target;
mod wire;

pub use error::{LinkError, NodeError, RPC_IN_WARMUP};
pub use link::{Limits, NodeLink, Urgency};
pub use target::{Credential, Target};
pub use wire::{Answer, Params, Request};
