//! Where the fake `rbitcoin-node` binary is, for a test of any crate. The mechanism is described in
//! the crate documentation.

use std::ffi::OsString;
use std::fs;
use std::io::{self, ErrorKind};
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};

/// The path of the fake `rbitcoin-node` binary, for the integration test this is written in. See the
/// crate documentation for what the calling crate has to provide.
///
/// It expands in the calling crate, which is what lets it read that crate's name and, in this crate's
/// own tests, cargo's `CARGO_BIN_EXE_rbitcoin-node`.
#[macro_export]
macro_rules! fake_node_binary {
    () => {
        $crate::locate_fake_node(
            ::core::option_env!("CARGO_BIN_EXE_rbitcoin-node"),
            ::core::env!("CARGO_PKG_NAME"),
        )
    };
}

/// The name of the example a crate adds to have the fake node built for its tests.
pub fn fake_node_example_name(package: &str) -> String {
    format!("{package}-fake-node")
}

/// What [`fake_node_binary!`] calls. `bin_exe` is cargo's path to the binary when the caller is an
/// integration test of this crate; otherwise the binary is the example
/// `<package>-fake-node` of the calling crate, which cargo puts in the `examples` directory beside
/// the `deps` directory the running test is in.
pub fn locate_fake_node(bin_exe: Option<&str>, package: &str) -> io::Result<PathBuf> {
    if let Some(path) = bin_exe {
        return Ok(PathBuf::from(path));
    }
    let example = fake_node_example_name(package);
    let test = std::env::current_exe()?;
    let path = test
        .parent()
        .and_then(Path::parent)
        .map(|profile| profile.join("examples").join(&example));
    match path {
        Some(path) if path.is_file() => Ok(path),
        _ => Err(io::Error::new(
            ErrorKind::NotFound,
            format!(
                "the fake rbitcoin-node is not built: expected the example `{example}` beside {}. \
                 Add `examples/{example}.rs` with `fn main() -> std::process::ExitCode {{ \
                 rbw_testkit::fake_node_main() }}` to the crate `{package}`, and when running one \
                 test target with `--test`, pass `--example {example}` as well.",
                test.display()
            ),
        )),
    }
}

/// Puts the fake node into `dir` under the name `rbitcoin-node`, as a symbolic link to `binary`, and
/// with `version` makes its `--version` print `rbitcoin-node <version>` (a file `rbitcoin-node.version`
/// beside the link; without it the fake prints
/// [`FAKE_NODE_DEFAULT_VERSION`](crate::FAKE_NODE_DEFAULT_VERSION), which no launcher accepts). Gives
/// the link's path, to be started as it is: the fake finds the version file by the name it was
/// started under.
pub fn install_fake_node(binary: &Path, dir: &Path, version: Option<&str>) -> io::Result<PathBuf> {
    let link = dir.join("rbitcoin-node");
    symlink(binary, &link)?;
    if let Some(version) = version {
        let mut name = OsString::from(&link);
        name.push(".version");
        fs::write(name, format!("{version}\n"))?;
    }
    Ok(link)
}
