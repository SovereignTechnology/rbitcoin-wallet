//! How a wallet file is refused: Core's statuses and load results, and the rails of `spec/05` section 10.

use std::fmt;

/// `DatabaseStatus` without its `SUCCESS` (`core:src/wallet/db.h`). The RPC layer turns it into an error code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DatabaseStatus {
    /// `FAILED_BAD_PATH`.
    FailedBadPath,
    /// `FAILED_BAD_FORMAT`.
    FailedBadFormat,
    /// `FAILED_LEGACY_DISABLED`.
    FailedLegacyDisabled,
    /// `FAILED_ALREADY_LOADED`.
    FailedAlreadyLoaded,
    /// `FAILED_ALREADY_EXISTS`.
    FailedAlreadyExists,
    /// `FAILED_NOT_FOUND`.
    FailedNotFound,
    /// `FAILED_CREATE`.
    FailedCreate,
    /// `FAILED_LOAD`.
    FailedLoad,
    /// `FAILED_VERIFY`.
    FailedVerify,
    /// `FAILED_ENCRYPT`.
    FailedEncrypt,
    /// `FAILED_INVALID_BACKUP_FILE`.
    FailedInvalidBackupFile,
    /// `FAILED_NEW_UNNAMED`.
    FailedNewUnnamed,
}

/// `DBErrors` (`core:src/wallet/walletdb.h:45-57`), in order of severity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum DbErrors {
    /// `LOAD_OK`.
    LoadOk = 0,
    /// `NEED_RESCAN`. This crate never gives it: what Core answers with a rescan is refused here (WF-063).
    NeedRescan = 1,
    /// `EXTERNAL_SIGNER_SUPPORT_REQUIRED`.
    ExternalSignerSupportRequired = 3,
    /// `NONCRITICAL_ERROR`.
    NonCriticalError = 4,
    /// `TOO_NEW`.
    TooNew = 5,
    /// `UNKNOWN_DESCRIPTOR`.
    UnknownDescriptor = 6,
    /// `LOAD_FAIL`.
    LoadFail = 7,
    /// `UNEXPECTED_LEGACY_ENTRY`.
    UnexpectedLegacyEntry = 8,
    /// `LEGACY_WALLET`.
    LegacyWallet = 9,
    /// `CORRUPT`.
    Corrupt = 10,
}

/// What the user is told about a load result (`core:src/wallet/wallet.cpp:2416-2454`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LoadMessage {
    /// The wallet is loaded, with this warning.
    Warning(String),
    /// The wallet is not loaded.
    Error(String),
}

impl DbErrors {
    /// Whether the wallet loads (`core:src/wallet/wallet.cpp:2416-2454`).
    pub fn is_loadable(self) -> bool {
        matches!(
            self,
            Self::LoadOk | Self::NeedRescan | Self::NonCriticalError
        )
    }

    /// The text for the user, `None` for `LOAD_OK`. `wallet_file` is the path of `wallet.dat`
    /// (`Database::file_name` of `rbw-walletdb`), `client_name` is Core's `CLIENT_NAME`.
    pub fn message(self, wallet_file: &str, client_name: &str) -> Option<LoadMessage> {
        use LoadMessage::{Error, Warning};
        Some(match self {
            Self::LoadOk => return None,
            Self::NonCriticalError => Warning(format!(
                "Error reading {wallet_file}! All keys read correctly, but transaction data or address metadata may be missing or incorrect."
            )),
            Self::NeedRescan => Warning(format!(
                "Error reading {wallet_file}! Transaction data may be missing or incorrect. Rescanning wallet."
            )),
            Self::Corrupt => Error(format!("Error loading {wallet_file}: Wallet corrupted")),
            Self::TooNew => Error(format!(
                "Error loading {wallet_file}: Wallet requires newer version of {client_name}"
            )),
            Self::ExternalSignerSupportRequired => Error(format!(
                "Error loading {wallet_file}: External signer wallet being loaded without external signer support compiled"
            )),
            Self::UnknownDescriptor => Error(format!(
                "Unrecognized descriptor found. Loading wallet {wallet_file}\n\nThe wallet might have been created on a newer version.\nPlease try running the latest software version.\n"
            )),
            Self::UnexpectedLegacyEntry => Error(format!(
                "Unexpected legacy entry in descriptor wallet found. Loading wallet {wallet_file}\n\nThe wallet might have been tampered with or created with malicious intent.\n"
            )),
            Self::LegacyWallet => Error(format!(
                "Error loading {wallet_file}: Wallet is a legacy wallet. Please migrate to a descriptor wallet using the migration tool (migratewallet RPC)."
            )),
            Self::LoadFail => Error(format!("Error loading {wallet_file}")),
        })
    }
}

/// Which rule of ours refused a wallet, where Core has none (`spec/05` section 10).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Rail {
    /// The SQLite this program was built with has other options than WF-028 asks for.
    Build,
    /// The file is open in this process already, through another connection (WF-027, WF-177).
    OpenHere,
    /// The header says WAL (WF-024).
    Wal,
    /// `wallet.dat` is a symbolic link, or not a regular file (WF-177).
    NotAFile,
    /// A journal exists and nothing shows that it is our own (WF-171).
    Journal,
    /// The wallet directory is on a network or FUSE filesystem (WF-174), or the filesystem could not be asked.
    Filesystem,
    /// The file holds something else than Core's one table of byte strings (WF-173).
    Hostile,
    /// The copy before the first write could not be made or read (WF-170), or a restore could not list the copies (WF-007).
    Copy,
    /// The records of a wallet we did not last write do not load (WF-170). The result says why.
    Audit(DbErrors),
    /// The sidecar cannot be read or written (WF-172).
    Sidecar,
}

/// A refusal below the records: which status Core would give it, and the text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DatabaseError {
    /// Core's status.
    pub status: DatabaseStatus,
    /// The text. Core's where Core has one, else ours. It can hold the path of the file, never a record.
    pub text: String,
    /// Which rule of ours it was, `None` for a refusal of Core's.
    pub rail: Option<Rail>,
}

impl DatabaseError {
    /// A refusal Core makes too.
    pub fn core(status: DatabaseStatus, text: impl Into<String>) -> Self {
        Self {
            status,
            text: text.into(),
            rail: None,
        }
    }

    /// What `MakeSQLiteDatabase` makes of a `runtime_error` (`core:src/wallet/sqlite.cpp:717-721`).
    pub fn load(text: impl Into<String>) -> Self {
        Self::core(DatabaseStatus::FailedLoad, text)
    }

    /// A refusal of ours.
    pub fn rail(rail: Rail, text: impl Into<String>) -> Self {
        Self {
            status: DatabaseStatus::FailedVerify,
            text: text.into(),
            rail: Some(rail),
        }
    }
}

impl fmt::Display for DatabaseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.text)
    }
}

impl std::error::Error for DatabaseError {}
