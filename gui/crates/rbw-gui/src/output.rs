//! What the program says where it was started from. Nothing else writes there.

use std::io::{self, Write};

/// Writes to the standard output.
pub(crate) fn say(text: &str) {
    write(io::stdout().lock(), text);
}

/// Writes a line to the standard error.
pub(crate) fn complain(text: &str) {
    write(io::stderr().lock(), &format!("{text}\n"));
}

fn write(mut to: impl Write, text: &str) {
    // Nobody reads it when this fails.
    let _ = to.write_all(text.as_bytes()).and_then(|()| to.flush());
}
