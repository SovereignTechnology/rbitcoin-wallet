//! The desktop GUI: Bitcoin-Qt's windows over an RPC endpoint and nothing else (`spec/08-gui.md`).
//!
//! What a window shows and why is in `rbw-gui-core`, and how the endpoint is reached in `rbw-gui-link`. Here is what
//! needs a screen: the widgets, the windows made of them, and the program.

pub mod app;
mod ask;
mod bar;
pub mod button;
pub mod caption;
mod cli;
mod clock;
mod desktop;
pub mod field;
mod focus;
pub mod form;
pub mod graph;
pub mod icons;
pub mod keys;
mod list;
#[cfg(test)]
mod live;
mod look;
pub mod menu;
pub mod modal;
mod output;
mod panics;
#[cfg(test)]
mod played;
pub mod reader;
mod run;
#[cfg(test)]
mod screen;
pub mod settings;
pub mod slider;
pub mod split;
pub mod table;
pub mod tabs;
pub mod views;
pub mod whole;
pub mod words;

pub use run::program;
