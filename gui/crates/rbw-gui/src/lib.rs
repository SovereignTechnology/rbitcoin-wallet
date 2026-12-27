//! The desktop GUI: Bitcoin-Qt's windows over an RPC endpoint and nothing else (`spec/08-gui.md`).
//!
//! What a window shows and why is in `rbw-gui-core`, and how the endpoint is reached in `rbw-gui-link`. Here is what
//! needs a screen: the widgets, the windows made of them, and the program.

mod bar;
pub mod button;
pub mod caption;
pub mod field;
mod focus;
pub mod form;
pub mod graph;
pub mod icons;
pub mod keys;
mod list;
mod look;
pub mod menu;
pub mod modal;
pub mod reader;
#[cfg(test)]
mod screen;
pub mod slider;
pub mod split;
pub mod table;
pub mod tabs;
pub mod whole;
pub mod words;
