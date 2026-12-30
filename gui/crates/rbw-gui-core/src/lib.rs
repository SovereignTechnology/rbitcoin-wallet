//! What the GUI shows and why, without a toolkit, a clock or a socket.
//!
//! The screens are Bitcoin-Qt's (`spec/08-gui.md`), and so are the rules in this crate: each module ports the part of
//! `core:src/qt` it names. What it needs from outside it is given: replies of the endpoint as JSON, the bodies of the
//! node's health routes, the time. So every rule here is tested without a window.
//!
//! What comes from a peer or from the chain can be anything. Nothing here panics on it, and a text of theirs is shown
//! without the characters that change how the text around it is read.

pub mod console;
mod convert;
pub mod edit;
pub mod format;
pub mod health;
pub mod info;
pub mod peers;
pub mod rpc;
pub mod select;
pub mod status;
pub mod text;
pub mod texts;
pub mod traffic;
pub mod window;

/// A moment by two clocks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Now {
    /// The time of day, as Unix time in milliseconds: for what the user reads, and beside times the endpoint gives.
    pub unix_millis: i64,
    /// A clock that nobody sets, in milliseconds: for what is measured here.
    pub millis: i64,
}

impl Now {
    /// The time of day as Unix time.
    #[must_use]
    pub const fn unix(self) -> i64 {
        self.unix_millis.div_euclid(1000)
    }
}

/// A line of a list of values.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Field {
    /// Its label.
    pub label: &'static text::Msg,
    /// What the label's tooltip says.
    pub tip: Option<String>,
    /// Its value.
    pub value: String,
}
