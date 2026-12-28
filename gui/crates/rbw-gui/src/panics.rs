//! What is said when the code breaks: one line, where the program catches it.

use std::any::Any;
use std::cell::RefCell;
use std::panic::{self, Location};
use std::thread;

use crate::output::complain;

thread_local! {
    /// What this thread broke with, and where.
    static LAST: RefCell<Option<String>> = const { RefCell::new(None) };
}

/// From now on this thread is silent when it breaks, since who catches that has [`said`] it. The others say it.
pub(crate) fn watch() {
    let here = thread::current().id();
    panic::set_hook(Box::new(move |panic| {
        let line = line(panic.payload(), panic.location());
        if thread::current().id() == here {
            LAST.set(Some(line));
        } else {
            complain(&format!("Error: {line}"));
        }
    }));
}

/// What the code said that broke in this thread.
pub(crate) fn said(panic: &(dyn Any + Send)) -> String {
    LAST.take().unwrap_or_else(|| line(panic, None))
}

fn line(panic: &(dyn Any + Send), place: Option<&Location<'_>>) -> String {
    let text = panic.downcast_ref::<&str>().copied();
    let text = text.or_else(|| panic.downcast_ref::<String>().map(String::as_str));
    let text = text.unwrap_or_default();
    match place {
        Some(place) => format!("{text} ({}:{})", short(place.file()), place.line()),
        None => text.to_owned(),
    }
}

/// The name of a file of the code from its package on: the folders before it are those of who built the program.
fn short(file: &str) -> &str {
    let package = file.rfind("/src/").and_then(|src| file.get(..src));
    let start = package.map_or(0, |package| {
        package
            .rfind('/')
            .map_or(usize::from(package.is_empty()), |at| at + 1)
    });
    file.get(start..).unwrap_or(file)
}

#[cfg(test)]
mod tests {
    use std::panic::catch_unwind;

    use super::*;

    #[test]
    fn it_is_said_what_broke() {
        let said = |broken: fn()| said(&*catch_unwind(broken).expect_err("a panic"));
        assert_eq!(said(|| panic!("this")), "this");
        assert_eq!(
            said(|| panic!("this {}", std::process::id() / u32::MAX)),
            "this 0"
        );
        assert_eq!(said(|| std::panic::panic_any(5)), "");
    }

    #[test]
    fn a_file_is_named_from_its_package_on() {
        for (file, named) in [
            (
                "/home/u/.cargo/registry/src/x-1/winit-0.30.0/src/lib.rs",
                "winit-0.30.0/src/lib.rs",
            ),
            (
                "crates/rbw-gui/src/views/peers.rs",
                "rbw-gui/src/views/peers.rs",
            ),
            ("/rustc/0/library/core/src/option.rs", "core/src/option.rs"),
            ("build.rs", "build.rs"),
            ("/src/a.rs", "src/a.rs"),
        ] {
            assert_eq!(short(file), named);
        }
        let place = Location::caller();
        let here = format!("a ({}:{})", short(place.file()), place.line());
        assert_eq!(line(&"a", Some(place)), here);
    }
}
