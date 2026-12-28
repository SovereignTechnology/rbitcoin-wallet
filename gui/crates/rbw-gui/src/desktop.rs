//! What the program asks of the desktop that it runs on.

use std::env;
use std::ffi::OsStr;
use std::fs;
use std::path::Path;
use std::process::{Command, Stdio};

use rbw_gui_core::text::Tr;
use rbw_gui_core::texts::own;

/// Whether there is a screen. The toolkit breaks without one, and this says it before.
pub(crate) fn has_a_screen() -> bool {
    let is_set = |name: &&str| env::var_os(name).is_some_and(|value| !value.is_empty());
    ["WAYLAND_DISPLAY", "WAYLAND_SOCKET", "DISPLAY"]
        .iter()
        .any(is_set)
}

/// Opens a file with the program that the desktop has for it (spec/08 GU-910). This comes back when `xdg-open` is done,
/// which on some desktops is when the user has closed that program.
///
/// # Errors
/// Why it was not opened, for the user.
pub(crate) fn open(tr: &Tr, file: &Path) -> Result<(), String> {
    open_with("xdg-open".as_ref(), tr, file)
}

fn open_with(opener: &OsStr, tr: &Tr, file: &Path) -> Result<(), String> {
    // The name comes from the node. One that the desktop would start instead of showing is no log.
    let starts = file
        .extension()
        .is_some_and(|end| end.eq_ignore_ascii_case("desktop"));
    let is_file = fs::metadata(file).is_ok_and(|file| file.is_file());
    if !file.is_absolute() || starts || !is_file {
        return Err(tr.plain(&own::NO_LOG, &[&file.display().to_string()]));
    }
    let done = Command::new(opener)
        .arg(file)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
    let why = match done {
        Ok(status) if status.success() => return Ok(()),
        Ok(status) => status.to_string(),
        Err(error) => error.to_string(),
    };
    Err(tr.plain(&own::NO_OPENER, &[&why]))
}

#[cfg(test)]
mod tests {
    use super::*;

    const EN: Tr = Tr::english();

    #[test]
    fn only_a_file_of_this_machine_is_opened() {
        let folder = env::temp_dir().join(format!("rbw-gui-open-{}", std::process::id()));
        fs::create_dir_all(&folder).expect("a folder");
        let there = |name: &str| {
            let file = folder.join(name);
            fs::write(&file, "").expect("a file");
            file
        };
        // `true` and `false` take any argument.
        let (log, trap) = (there("debug.log"), there("a.Desktop"));
        assert_eq!(open_with("true".as_ref(), &EN, &log), Ok(()));
        assert_eq!(
            open_with("false".as_ref(), &EN, &log),
            Err("xdg-open cannot open it (exit status: 1)".to_owned())
        );
        assert_eq!(
            open_with(folder.join("nobody").as_os_str(), &EN, &log),
            Err("xdg-open cannot open it (No such file or directory (os error 2))".to_owned())
        );
        let gone = folder.join("gone");
        for file in [&trap, &gone, &folder, Path::new("debug.log")] {
            let why = format!("{} is not a file of this machine", file.display());
            assert_eq!(open_with("true".as_ref(), &EN, file), Err(why));
        }
        fs::remove_dir_all(&folder).expect("the folder");
    }
}
