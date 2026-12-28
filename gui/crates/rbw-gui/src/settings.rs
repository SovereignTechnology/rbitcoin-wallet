//! What the program keeps from one start to the next: how its window lies and looks (`QSettings`).
//!
//! There is a file for each chain, as Qt has one, in a folder of our own (`spec/08-gui.md` D4). The names in it are
//! Qt's (GU-203) and the values are JSON, for what Qt writes there can only be read by Qt. What the console was told is
//! in no file (GU-212).

use std::fs::{self, DirBuilder, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use rbw_args::ChainType;
use rbw_json::Value;

/// How the main window lies on the screen.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Geometry {
    /// Its corner. Wayland neither says nor takes it.
    pub corner: Option<(i32, i32)>,
    /// Its width and height while it does not fill the screen.
    pub size: (i32, i32),
    /// It fills the screen.
    pub maximized: bool,
}

/// How a table looks.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Header {
    /// The number of the column that sorts it, and whether the largest comes first.
    pub order: Option<(usize, bool)>,
    /// How wide each column is, `None` when it is as wide as what is in it.
    pub widths: Vec<Option<i32>>,
}

/// All of it. What is `None` or empty is as the program has it by itself.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Kept {
    /// The main window.
    pub window: Option<Geometry>,
    /// How wide the part of the peers tab with a peer's detail is.
    pub detail: Option<i32>,
    /// The table of peers.
    pub peers: Header,
    /// The table of banned peers.
    pub bans: Header,
    /// The console's font, in points.
    pub font_size: Option<u16>,
}

/// A window's or a column's side that makes sense.
const SIDES: std::ops::RangeInclusive<i32> = 10..=32_767;
/// More columns than any table here has.
const COLUMNS: usize = 100;
/// A file of ours is much smaller.
const LARGEST: u64 = 1024 * 1024;

const WINDOW: &str = "MainWindowGeometry";
const DETAIL: &str = "RPCConsoleWidgetPeersTabSplitterSizes";
const PEERS: &str = "PeersTabPeerHeaderState";
const BANS: &str = "PeersTabBanlistHeaderState";
const FONT_SIZE: &str = "consoleFontSize";

impl Kept {
    /// What a file says. What makes no sense in it counts as absent: anybody can have written it.
    fn read(file: &Value) -> Kept {
        Kept {
            window: Geometry::read(file.find_value(WINDOW)),
            detail: side(file.find_value(DETAIL)),
            peers: Header::read(file.find_value(PEERS)),
            bans: Header::read(file.find_value(BANS)),
            font_size: file.find_value(FONT_SIZE).get_int().ok(),
        }
    }

    /// Puts it into what the file said before. Names that this version does not know stay.
    fn write(&self, file: &mut Value) {
        let window = self.window.map(|window| window.write());
        let detail = self.detail.map(|width| Value::int(width.into()));
        let font_size = self.font_size.map(|size| Value::int(size.into()));
        let values = [
            (WINDOW, window),
            (DETAIL, detail),
            (PEERS, self.peers.write()),
            (BANS, self.bans.write()),
            (FONT_SIZE, font_size),
        ];
        if !file.is_object() {
            *file = Value::object();
        }
        for (name, value) in values {
            if let Some(value) = value {
                put(file, name, value);
            }
        }
    }
}

impl Geometry {
    fn read(value: &Value) -> Option<Geometry> {
        let place = |name| {
            let at = value.find_value(name).get_int::<i32>().ok();
            at.filter(|at| at.unsigned_abs() <= SIDES.end().unsigned_abs())
        };
        let side = |name| side(value.find_value(name));
        Some(Geometry {
            corner: place("x").zip(place("y")),
            size: (side("width")?, side("height")?),
            maximized: value.find_value("maximized").is_true(),
        })
    }

    fn write(self) -> Value {
        let mut out = Value::object();
        if let Some((x, y)) = self.corner {
            put(&mut out, "x", Value::int(x.into()));
            put(&mut out, "y", Value::int(y.into()));
        }
        put(&mut out, "width", Value::int(self.size.0.into()));
        put(&mut out, "height", Value::int(self.size.1.into()));
        put(&mut out, "maximized", Value::bool(self.maximized));
        out
    }
}

impl Header {
    fn read(value: &Value) -> Header {
        let column = value.find_value("column").get_int::<u8>().ok();
        let widths = value.find_value("widths").values();
        Header {
            order: column.map(|column| (column.into(), value.find_value("descending").is_true())),
            widths: widths.iter().take(COLUMNS).map(side).collect(),
        }
    }

    fn write(&self) -> Option<Value> {
        let mut out = Value::object();
        if let Some((column, descending)) = self.order {
            put(&mut out, "column", Value::uint(column as u64));
            put(&mut out, "descending", Value::bool(descending));
        }
        if !self.widths.is_empty() {
            let widths = self.widths.iter().map(|width| match width {
                Some(width) => Value::int((*width).into()),
                None => Value::default(),
            });
            let mut list = Value::array();
            // It is a list, so this cannot fail.
            let _ = list.push_all(widths);
            put(&mut out, "widths", list);
        }
        (!out.is_empty()).then_some(out)
    }
}

/// A width or a height that makes sense.
fn side(value: &Value) -> Option<i32> {
    let side = value.get_int().ok();
    side.filter(|side| SIDES.contains(side))
}

fn put(object: &mut Value, name: &str, value: Value) {
    // It is an object, so this cannot fail.
    let _ = object.push_kv(name, value);
}

/// The file of one chain.
#[derive(Clone, Debug)]
pub struct File {
    /// Where it is. Without a home there is none, and nothing is kept.
    path: Option<PathBuf>,
    content: Value,
}

impl File {
    /// The file of this chain, and what it says. One that cannot be read is as good as none, as in Qt.
    #[must_use]
    pub fn open(product: &str, chain: ChainType) -> (File, Kept) {
        let folder = config_home(
            std::env::var_os("XDG_CONFIG_HOME"),
            std::env::var_os("HOME"),
        );
        File::at(folder.map(|folder| folder.join(product).join(name(chain))))
    }

    fn at(path: Option<PathBuf>) -> (File, Kept) {
        let content = path.as_deref().and_then(read).unwrap_or_default();
        let kept = Kept::read(&content);
        (File { path, content }, kept)
    }

    /// Writes what is to be kept. The file is there with all of it or as it was.
    ///
    /// # Errors
    /// Which file the system refuses, and why.
    pub fn write(&self, kept: &Kept) -> Result<(), String> {
        let Some(path) = &self.path else {
            return Ok(());
        };
        let mut content = self.content.clone();
        kept.write(&mut content);
        replace(path, &content).map_err(|error| format!("Cannot write {}: {error}", path.display()))
    }
}

fn replace(path: &Path, content: &Value) -> io::Result<()> {
    if let Some(folder) = path.parent() {
        DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(folder)?;
    }
    let new = path.with_extension("json.new");
    // One of a start that was cut short is in the way, whoever may read it.
    let _ = fs::remove_file(&new);
    let mut file = OpenOptions::new();
    let mut file = file.write(true).create_new(true).mode(0o600).open(&new)?;
    file.write_all(&content.write_pretty(2))?;
    file.write_all(b"\n")?;
    file.sync_all()?;
    fs::rename(&new, path)
}

fn read(path: &Path) -> Option<Value> {
    // Something else than a file, such as a pipe, would hold up the program.
    let meta = fs::metadata(path).ok()?;
    let is_ours = meta.is_file() && meta.len() <= LARGEST;
    Value::read(is_ours.then(|| fs::read(path))?.ok()?).ok()
}

/// `$XDG_CONFIG_HOME`, else `$HOME/.config`. One that is not a whole path counts as absent, as its specification says.
fn config_home(
    xdg: Option<std::ffi::OsString>,
    home: Option<std::ffi::OsString>,
) -> Option<PathBuf> {
    let whole =
        |path: std::ffi::OsString| Some(PathBuf::from(path)).filter(|path| path.is_absolute());
    let home = || Some(whole(home?)?.join(".config"));
    xdg.and_then(whole).or_else(home)
}

/// The name of a chain's file, with the endings that Qt has (`core:src/qt/guiconstants.h:49-55`).
fn name(chain: ChainType) -> &'static str {
    match chain {
        ChainType::Main => "gui.json",
        ChainType::Testnet => "gui-testnet.json",
        ChainType::Testnet4 => "gui-testnet4.json",
        ChainType::Signet => "gui-signet.json",
        ChainType::Regtest => "gui-regtest.json",
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use super::*;

    struct Folder(PathBuf);

    impl Folder {
        fn new(name: &str) -> Folder {
            let folder =
                std::env::temp_dir().join(format!("rbw-gui-{name}-{}", std::process::id()));
            let _ = fs::remove_dir_all(&folder);
            Folder(folder)
        }
    }

    impl Drop for Folder {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn some() -> Kept {
        Kept {
            window: Some(Geometry {
                corner: Some((-1280, 40)),
                size: (850, 550),
                maximized: true,
            }),
            detail: Some(330),
            peers: Header {
                order: Some((6, true)),
                widths: vec![Some(75), None, Some(200)],
            },
            bans: Header::default(),
            font_size: Some(12),
        }
    }

    fn mode(path: &Path) -> u32 {
        fs::metadata(path).unwrap().permissions().mode() & 0o777
    }

    #[test]
    fn what_was_kept_comes_back() {
        let folder = Folder::new("settings");
        let path = folder.0.join("config/product/gui.json");
        let (file, before) = File::at(Some(path.clone()));
        assert_eq!(before, Kept::default());
        file.write(&some()).unwrap();
        assert_eq!(File::at(Some(path.clone())).1, some());
        // Nobody else needs to know, and nothing is left beside it.
        assert_eq!(mode(&path), 0o600);
        assert_eq!(mode(path.parent().unwrap()), 0o700);
        assert_eq!(fs::read_dir(path.parent().unwrap()).unwrap().count(), 1);
        let text = fs::read_to_string(&path).unwrap();
        assert!(
            text.starts_with("{\n  \"MainWindowGeometry\": {\n"),
            "{text}"
        );
    }

    #[test]
    fn a_name_of_another_version_stays_in_the_file() {
        let folder = Folder::new("another");
        fs::create_dir_all(&folder.0).unwrap();
        let path = folder.0.join("gui.json");
        fs::write(&path, r#"{"consoleFontSize":9,"fromLater":[1]}"#).unwrap();
        // So does one that a start left behind which was cut short.
        fs::write(folder.0.join("gui.json.new"), "{").unwrap();
        let (file, before) = File::at(Some(path.clone()));
        assert_eq!(before.font_size, Some(9));
        file.write(&some()).unwrap();
        let after = read(&path).unwrap();
        assert_eq!(after.find_value("fromLater").len(), 1);
        assert_eq!(Kept::read(&after), some());
        assert_eq!(fs::read_dir(&folder.0).unwrap().count(), 1);
    }

    #[test]
    fn what_makes_no_sense_is_absent() {
        let read = |text: &str| Kept::read(&Value::read(text).unwrap());
        for text in [
            "7",
            "[]",
            r#"{"MainWindowGeometry":7,"consoleFontSize":"9"}"#,
            r#"{"MainWindowGeometry":{"width":850}}"#,
            r#"{"MainWindowGeometry":{"width":850,"height":-2}}"#,
            r#"{"MainWindowGeometry":{"width":850,"height":1e9}}"#,
            r#"{"RPCConsoleWidgetPeersTabSplitterSizes":[300]}"#,
            r#"{"RPCConsoleWidgetPeersTabSplitterSizes":0}"#,
            r#"{"PeersTabPeerHeaderState":{"column":-1}}"#,
            r#"{"consoleFontSize":70000}"#,
        ] {
            assert_eq!(read(text), Kept::default(), "{text}");
        }
        let window =
            read(r#"{"MainWindowGeometry":{"x":99999,"y":1,"width":850,"height":550}}"#).window;
        assert_eq!(window.unwrap().corner, None);
        let widths = read(r#"{"PeersTabPeerHeaderState":{"widths":[75,-3,null,"x"]}}"#)
            .peers
            .widths;
        assert_eq!(widths, [Some(75), None, None, None]);
    }

    #[test]
    fn a_file_that_cannot_be_read_or_written_is_none() {
        let folder = Folder::new("none");
        fs::create_dir_all(folder.0.join("gui.json")).unwrap();
        let (file, kept) = File::at(Some(folder.0.join("gui.json")));
        assert_eq!(kept, Kept::default());
        assert!(file.write(&some()).is_err());
        fs::write(folder.0.join("half.json"), r#"{"consoleFontSize":9"#).unwrap();
        assert_eq!(
            File::at(Some(folder.0.join("half.json"))).1,
            Kept::default()
        );
        let (nowhere, kept) = File::at(None);
        assert_eq!(kept, Kept::default());
        assert!(nowhere.write(&some()).is_ok());
    }

    #[test]
    fn each_chain_has_its_file_in_the_users_folder() {
        let os = |text: &str| Some(text.into());
        let path = |text: &str| Some(PathBuf::from(text));
        assert_eq!(config_home(os("/x"), os("/home/u")), path("/x"));
        assert_eq!(config_home(None, os("/home/u")), path("/home/u/.config"));
        assert_eq!(config_home(os("x"), os("/home/u")), path("/home/u/.config"));
        assert_eq!(config_home(os(""), None), None);
        let chains = [
            ChainType::Main,
            ChainType::Testnet,
            ChainType::Testnet4,
            ChainType::Signet,
            ChainType::Regtest,
        ];
        let mut names = chains.map(name).to_vec();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), chains.len());
    }
}
