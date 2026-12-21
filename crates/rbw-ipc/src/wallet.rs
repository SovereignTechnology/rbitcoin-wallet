//! What the messages about wallet processes carry (`docs/m1-plan.md` section 1).

use std::ffi::OsString;
use std::os::unix::ffi::OsStringExt;
use std::path::PathBuf;

use rbw_json::Value;

use crate::frame::{DecodeError, Problem};
use crate::message::{Chain, LogCategory, log_category_value, read_log_category};
use crate::wire::{self, Fields, Obj, path_value};

/// What a wallet process is started for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WalletPurpose {
    /// `createwallet`: the call follows on the link to the edge.
    Create,
    /// `loadwallet`: the call follows on the link to the edge.
    Load,
    /// `restorewallet`: the call follows on the link to the edge.
    Restore,
    /// The wallet is opened without a call (`core:src/wallet/load.cpp:123-162`).
    Startup,
}

impl WalletPurpose {
    /// The name on the wire.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Create => "create",
            Self::Load => "load",
            Self::Restore => "restore",
            Self::Startup => "startup",
        }
    }

    pub(crate) fn parse(name: &str) -> Option<Self> {
        [Self::Create, Self::Load, Self::Restore, Self::Startup]
            .into_iter()
            .find(|purpose| purpose.name() == name)
    }
}

/// How the launcher opens a path a client named, for the wallet process of the call (`spec/06-security.md` SE-053).
/// None truncates: what is in a file is the wallet process's to look at. Only a regular file is handed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileAccess {
    /// `restorewallet`'s backup file: `O_RDONLY`, after a `stat` of the path. Symbolic links are followed, as Core's are.
    Read,
    /// `backupwallet`'s destination: `O_RDWR | O_CREAT`, mode 0600, made when it is not there. Symbolic links are
    /// followed, as SQLite's open follows them.
    Write,
    /// `exportwatchonlywallet`'s destination: a `stat` of the path, which must find nothing, then
    /// `O_RDWR | O_CREAT | O_EXCL`, mode 0600, which makes the file at the path itself. The edge says after the call
    /// whether the file is to go ([`Message::FileClose`](crate::Message::FileClose)).
    Create,
}

impl FileAccess {
    /// The name on the wire.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Read => "read",
            Self::Write => "write",
            Self::Create => "create",
        }
    }

    pub(crate) fn parse(name: &str) -> Option<Self> {
        [Self::Read, Self::Write, Self::Create]
            .into_iter()
            .find(|access| access.name() == name)
    }
}

/// Where the launcher's attempt at a path stopped, which decides Core's text for it in the wallet process.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileStage {
    /// Looking at the path (`stat`, symbolic links followed): what Core's `fs::exists` and `fs::status` see. For
    /// [`FileAccess::Create`] a path that is there is refused here with `EEXIST`.
    Status,
    /// Opening it, or what was opened is not a regular file (`EINVAL`), or it is a file of the wallet's own (`EBUSY`).
    Open,
}

impl FileStage {
    /// The name on the wire.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Status => "status",
            Self::Open => "open",
        }
    }

    pub(crate) fn parse(name: &str) -> Option<Self> {
        [Self::Status, Self::Open]
            .into_iter()
            .find(|stage| stage.name() == name)
    }
}

/// The part of Core's `DatabaseStatus` that the launcher can find (`core:src/wallet/db.h:180-194`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WalletStatus {
    /// `FAILED_BAD_PATH`
    BadPath,
    /// `FAILED_BAD_FORMAT`
    BadFormat,
    /// `FAILED_LEGACY_DISABLED`
    LegacyDisabled,
    /// `FAILED_ALREADY_LOADED`
    AlreadyLoaded,
    /// `FAILED_ALREADY_EXISTS`
    AlreadyExists,
    /// `FAILED_NOT_FOUND`
    NotFound,
    /// `FAILED_LOAD`
    Load,
}

impl WalletStatus {
    const ALL: [Self; 7] = [
        Self::BadPath,
        Self::BadFormat,
        Self::LegacyDisabled,
        Self::AlreadyLoaded,
        Self::AlreadyExists,
        Self::NotFound,
        Self::Load,
    ];

    const fn name(self) -> &'static str {
        match self {
            Self::BadPath => "bad_path",
            Self::BadFormat => "bad_format",
            Self::LegacyDisabled => "legacy_disabled",
            Self::AlreadyLoaded => "already_loaded",
            Self::AlreadyExists => "already_exists",
            Self::NotFound => "not_found",
            Self::Load => "load",
        }
    }

    fn parse(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|status| status.name() == name)
    }
}

/// Where a wallet is, as the launcher resolved its name (`spec/07-launcher.md` LA-202).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WalletPlace {
    /// Its folder. For [`WalletPurpose::Create`] there is no wallet in it, and perhaps no folder. For
    /// [`WalletPurpose::Restore`] nobody has looked.
    Folder(PathBuf),
    /// There is no wallet to open or to make: what Core finds when it looks.
    Refused {
        /// Core's status.
        status: WalletStatus,
        /// Core's error.
        text: String,
    },
}

/// An option of the launcher's command line or configuration, as `rbw-walletd` gets it: Core's name with its dash,
/// and what `GetArg` gives for it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WalletOption {
    /// Such as `-fallbackfee`.
    pub name: String,
    /// Its value. An option that was negated is `0`.
    pub value: Vec<u8>,
}

/// Everything `rbw-walletd` is told at start. It reads no option or environment variable, and no file but those of
/// its wallet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WalletConfig {
    /// The chain the launcher runs.
    pub chain: Chain,
    /// The chain's message start, which is what a wallet file names its chain with; on signet it follows the challenge.
    pub magic: [u8; 4],
    /// `CLIENT_NAME`, for the texts Core builds from it.
    pub client_name: String,
    /// The wallet's name, bytes as in the call or the option.
    pub wallet: Vec<u8>,
    /// What for.
    pub purpose: WalletPurpose,
    /// Where it is.
    pub place: WalletPlace,
    /// For [`WalletPurpose::Restore`], where Core puts the file before it looks at the rules for names, whose result is the place:
    /// the wallet directory and the name (`core:src/wallet/wallet.cpp:473`).
    pub restore_to: Option<PathBuf>,
    /// The network data directory, under which the copy goes of a wallet that another program wrote last (`spec/05` WF-170).
    pub net_datadir: PathBuf,
    /// `-rbwallownetfs` (WF-174).
    pub allow_network_fs: bool,
    /// `-rbwallowfs`: the wallet process is not confined to its folders (`06` §7). A development
    /// escape hatch: the files of `backupwallet`, `restorewallet` and `exportwatchonlywallet` reach the
    /// process as descriptors the launcher opened (`06` SE-053) either way.
    pub allow_fs: bool,
    /// Whether `-rbwforcejournal` names this wallet (WF-171).
    pub force_journal: bool,
    /// How many calls run at once: the edge's `-rpcthreads`.
    pub threads: u32,
    /// Whether `-signer` is set. The link to the launcher then follows the other two.
    pub signer: bool,
    /// Whether what the signer returns is taken for another transaction than it was sent (`spec/06` SE-033). Only the
    /// conformance build says so.
    pub signer_any_transaction: bool,
    /// The wallet options that are set, and those of the node the wallet reads.
    pub options: Vec<WalletOption>,
    /// `-deprecatedrpc`.
    pub deprecated_rpc: Vec<Vec<u8>>,
    /// The logging categories whose debug lines are written: those that are on, but for any at
    /// [`LogLevel::Info`](crate::LogLevel::Info), which the launcher leaves out.
    pub log: Vec<LogCategory>,
}

/// One entry of `listwalletdir`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WalletDirEntry {
    /// The wallet's path under the wallet directory.
    pub name: Vec<u8>,
    /// Whether it is a Berkeley DB file.
    pub legacy: bool,
}

pub(crate) fn wallet_config_fields(obj: Obj, config: &WalletConfig) -> Obj {
    let place = match &config.place {
        WalletPlace::Folder(path) => Obj::new()
            .text("kind", "folder")
            .put("path", path_value(path)),
        WalletPlace::Refused { status, text } => Obj::new()
            .text("kind", "refused")
            .text("status", status.name())
            .text("text", text),
    };
    obj.text("chain", config.chain.name())
        .bytes("magic", &config.magic)
        .text("client_name", &config.client_name)
        .bytes("wallet", &config.wallet)
        .text("purpose", config.purpose.name())
        .put("place", place.done())
        .put(
            "restore_to",
            config.restore_to.as_deref().map_or(Value::NULL, path_value),
        )
        .put("net_datadir", path_value(&config.net_datadir))
        .flag("allow_network_fs", config.allow_network_fs)
        .flag("allow_fs", config.allow_fs)
        .flag("force_journal", config.force_journal)
        .uint("threads", config.threads)
        .flag("signer", config.signer)
        .flag("signer_any_transaction", config.signer_any_transaction)
        .list("options", &config.options, |option| {
            Obj::new()
                .text("name", &option.name)
                .bytes("value", &option.value)
                .done()
        })
        .list("deprecated_rpc", &config.deprecated_rpc, |name| {
            Value::str(wire::hex(name))
        })
        .list("log", &config.log, log_category_value)
}

pub(crate) fn read_wallet_config(f: &mut Fields<'_>) -> Result<WalletConfig, DecodeError> {
    let chain = f.parsed("chain", Chain::parse)?;
    let magic = <[u8; 4]>::try_from(f.bytes("magic")?)
        .map_err(|_| DecodeError::field("magic", Problem::BadValue))?;
    let client_name = f.text("client_name")?;
    let wallet = f.bytes("wallet")?;
    let purpose = f.parsed("purpose", WalletPurpose::parse)?;
    let mut p = f.object("place")?;
    let place = match p.text("kind")?.as_str() {
        "folder" => WalletPlace::Folder(p.path("path")?),
        "refused" => WalletPlace::Refused {
            status: p.parsed("status", WalletStatus::parse)?,
            text: p.text("text")?,
        },
        _ => return Err(DecodeError::field("kind", Problem::BadValue)),
    };
    p.finish()?;
    Ok(WalletConfig {
        chain,
        magic,
        client_name,
        wallet,
        purpose,
        place,
        restore_to: f.opt("restore_to", |value, field| {
            wire::bytes(value, field).map(|path| PathBuf::from(OsString::from_vec(path)))
        })?,
        net_datadir: f.path("net_datadir")?,
        allow_network_fs: f.flag("allow_network_fs")?,
        allow_fs: f.flag("allow_fs")?,
        force_journal: f.flag("force_journal")?,
        threads: f.uint("threads")?,
        signer: f.flag("signer")?,
        signer_any_transaction: f.flag("signer_any_transaction")?,
        options: f.list("options", |value, field| {
            let mut o = Fields::new(value, field)?;
            let option = WalletOption {
                name: o.text("name")?,
                value: o.bytes("value")?,
            };
            o.finish()?;
            Ok(option)
        })?,
        deprecated_rpc: f.list("deprecated_rpc", wire::bytes)?,
        log: f.list("log", read_log_category)?,
    })
}

pub(crate) fn dir_entry_value(entry: &WalletDirEntry) -> Value {
    Obj::new()
        .bytes("name", &entry.name)
        .flag("legacy", entry.legacy)
        .done()
}

pub(crate) fn read_dir_entry(
    value: &Value,
    field: &'static str,
) -> Result<WalletDirEntry, DecodeError> {
    let mut e = Fields::new(value, field)?;
    let entry = WalletDirEntry {
        name: e.bytes("name")?,
        legacy: e.flag("legacy")?,
    };
    e.finish()?;
    Ok(entry)
}

/// `load_on_startup`, three values.
pub(crate) fn opt_flag_value(flag: Option<bool>) -> Value {
    flag.map_or(Value::NULL, Value::bool)
}

pub(crate) fn read_opt_flag(
    f: &mut Fields<'_>,
    key: &'static str,
) -> Result<Option<bool>, DecodeError> {
    f.opt(key, |value, field| {
        value
            .get_bool()
            .map_err(|_| DecodeError::field(field, Problem::WrongType))
    })
}
