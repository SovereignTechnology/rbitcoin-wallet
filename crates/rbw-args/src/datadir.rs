//! The data directory, the blocks directory and the configuration files on disk: the path half of
//! `core:src/common/args.cpp` and `ReadConfigFiles` of `core:src/common/config.cpp`.
//!
//! These functions look at the file system (through `fsx`), and where Core's `std::filesystem` calls would
//! throw they return the exception's text.

use std::ffi::OsStr;
use std::path::{Path, PathBuf};

use crate::args::{ArgsManager, PathCache};
use crate::config::{ConfigFileError, IncludeError};
use crate::error::ArgsError;
use crate::fsx;
use crate::path::{path_bytes, path_from_bytes, quoted};

/// `BITCOIN_CONF_FILENAME` (`core:src/common/args.cpp:35`).
pub const BITCOIN_CONF_FILENAME: &str = "bitcoin.conf";

/// Core's default data directory on a Unix that is not macOS: `$HOME/.bitcoin`, and `/.bitcoin` when `HOME`
/// is unset or empty. `home` is the value of `HOME`; this crate reads no environment variable.
///
/// Port of `GetDefaultDataDir` (`core:src/common/args.cpp:859`), its last branch. The Windows and macOS
/// branches are left out.
pub fn core_default_data_dir(home: Option<&OsStr>) -> PathBuf {
    let home = home.filter(|home| !home.is_empty());
    PathBuf::from(home.unwrap_or(OsStr::new("/"))).join(".bitcoin")
}

/// `fsbridge::AbsPathJoin` (`core:src/util/fs.cpp:32`). Core asserts that `base` is absolute; a base that
/// is not, which is what an unusable data directory gives, is an error here.
pub(crate) fn abs_path_join(base: &Path, path: &Path) -> Result<PathBuf, ArgsError> {
    if !base.is_absolute() {
        return Err(ArgsError::cat(&[
            b"data directory ",
            &quoted(path_bytes(base)),
            b" is not an absolute path of a directory",
        ]));
    }
    Ok(if path.as_os_str().is_empty() {
        base.to_path_buf()
    } else {
        base.join(path)
    })
}

impl ArgsManager {
    /// Sets the data directory used when `-datadir` is not given. It stands for Core's
    /// `GetDefaultDataDir()` (`core:src/common/args.cpp:859`), which reads `HOME`; see
    /// [`core_default_data_dir`] for Core's own choice. Until it is set, asking for the data directory
    /// without `-datadir` is an error.
    pub fn set_default_data_dir(&mut self, path: impl Into<PathBuf>) {
        self.default_datadir = Some(path.into());
    }

    /// `GetDataDir` (`core:src/common/args.cpp:333`).
    fn get_data_dir(&self, net_specific: bool) -> Result<PathBuf, ArgsError> {
        let cache = if net_specific {
            &self.path_cache.network_datadir
        } else {
            &self.path_cache.datadir
        };

        // Used cached path if available
        if let Some(path) = cache.get() {
            return Ok(path.clone());
        }

        let datadir = self.get_path_arg("-datadir", Path::new(""))?;
        let mut path = if datadir.as_os_str().is_empty() {
            match &self.default_datadir {
                Some(default) if !default.as_os_str().is_empty() => default.clone(),
                _ => return Err(ArgsError::new("no default data directory is set")),
            }
        } else {
            let path = fsx::absolute(&datadir)?;
            if !fsx::is_directory(&path)? {
                return Ok(PathBuf::new());
            }
            path
        };

        if net_specific {
            let Some(base_params) = self.base_params else {
                return Err(ArgsError::new("no chain is selected"));
            };
            if !base_params.data_dir().is_empty() {
                path.push(base_params.data_dir());
            }
        }

        // Only a later `clear_path_cache` empties the cell, so a failed `set` cannot happen here.
        let _ = cache.set(path.clone());
        Ok(path)
    }

    /// The data directory: `-datadir` made absolute, or the default one. The empty path if `-datadir` does
    /// not name a directory.
    ///
    /// Port of `GetDataDirBase` (`core:src/common/args.cpp:323`). As in Core the answer is cached until
    /// [`ArgsManager::clear_path_cache`], whatever happens to `-datadir` in between, and a default data
    /// directory is not checked to exist. Looks at the file system (one `stat`).
    pub fn get_data_dir_base(&self) -> Result<PathBuf, ArgsError> {
        self.get_data_dir(false)
    }

    /// The data directory with the chain's directory appended (`regtest`, `signet`, `testnet3`, `testnet4`;
    /// nothing for main). The empty path if `-datadir` does not name a directory.
    ///
    /// Port of `GetDataDirNet` (`core:src/common/args.cpp:328`). Needs a selected chain
    /// ([`ArgsManager::select_base_params`]); Core asserts that.
    pub fn get_data_dir_net(&self) -> Result<PathBuf, ArgsError> {
        self.get_data_dir(true)
    }

    /// The blocks directory, `<-blocksdir or data directory>/<chain directory>/blocks`, which this call
    /// CREATES if it is missing. The empty path if `-blocksdir` does not name a directory.
    ///
    /// Port of `GetBlocksDirPath` (`core:src/common/args.cpp:298`). A relative `-blocksdir` is relative to
    /// the current directory, not to the data directory. One difference: when `-blocksdir` is not set and
    /// the data directory is unusable, Core goes on with an empty base and creates `<chain>/blocks` under
    /// the current directory; this returns the empty path.
    pub fn get_blocks_dir_path(&self) -> Result<PathBuf, ArgsError> {
        // Cache the path to avoid calling fs::create_directories on every call of this function
        if let Some(path) = self.path_cache.blocks.get() {
            return Ok(path.clone());
        }

        let mut path = if self.get_setting("-blocksdir").is_null() {
            self.get_data_dir(false)?
        } else {
            let path = fsx::absolute(&self.get_path_arg("-blocksdir", Path::new(""))?)?;
            if !fsx::is_directory(&path)? {
                return Ok(PathBuf::new());
            }
            path
        };
        if path.as_os_str().is_empty() {
            return Ok(path);
        }

        self.push_blocks(&mut path)?;
        let _ = self.path_cache.blocks.set(path.clone());
        fsx::create_directories(&path)?;
        Ok(path)
    }

    /// Appends `<chain directory>/blocks` to the directory that holds it.
    fn push_blocks(&self, path: &mut PathBuf) -> Result<(), ArgsError> {
        let Some(base_params) = self.base_params else {
            return Err(ArgsError::new("no chain is selected"));
        };
        if !base_params.data_dir().is_empty() {
            path.push(base_params.data_dir());
        }
        path.push("blocks");
        Ok(())
    }

    /// The path that [`ArgsManager::get_blocks_dir_path`] gives when `-blocksdir` puts the blocks outside of the data
    /// directory; `None` without the option, when it names the data directory itself, and when it names no directory.
    /// Makes nothing. OURS: what a launcher does with the option depends on whether it changes anything.
    pub fn blocks_dir_elsewhere(&self) -> Result<Option<PathBuf>, ArgsError> {
        if self.get_setting("-blocksdir").is_null() {
            return Ok(None);
        }
        let mut path = fsx::absolute(&self.get_path_arg("-blocksdir", Path::new(""))?)?;
        let data = self.get_data_dir(false)?;
        if !fsx::is_directory(&path)?
            || (fsx::is_directory(&data)? && fsx::equivalent(&path, &data)?)
        {
            return Ok(None);
        }
        self.push_blocks(&mut path)?;
        Ok(Some(path))
    }

    /// Forgets the cached directory paths.
    ///
    /// Port of `ClearPathCache` (`core:src/common/args.cpp:359`).
    pub fn clear_path_cache(&mut self) {
        self.path_cache = PathCache::default();
    }

    /// The configuration file path that [`ArgsManager::read_config_files`] worked out: absolute, or empty
    /// with `-noconf`. `None` before the first call; Core asserts there.
    ///
    /// Port of `GetConfigFilePath` (`core:src/common/args.cpp:897`).
    pub fn get_config_file_path(&self) -> Option<&Path> {
        self.config_path.as_deref()
    }

    /// Whether the last [`ArgsManager::read_config_files`] took something from a pipe or from the standard input: a
    /// process that reads the configuration again may find less, without an error. OURS, for `-daemon`
    /// (`spec/07-launcher.md` LA-003).
    pub fn config_read_once(&self) -> bool {
        self.config_read_once
    }

    /// A path from a configuration value: as it is when absolute or empty, else relative to the data
    /// directory, the chain's (`net_specific`) or the base one.
    ///
    /// Port of `AbsPathForConfigVal` (`core:src/common/config.cpp:237`).
    pub fn abs_path_for_config_val(
        &self,
        path: &Path,
        net_specific: bool,
    ) -> Result<PathBuf, ArgsError> {
        if path.is_absolute() || path.as_os_str().is_empty() {
            return Ok(path.to_path_buf());
        }
        abs_path_join(&self.get_data_dir(net_specific)?, path)
    }

    /// Whether `-datadir` is unset or names a directory.
    ///
    /// Port of `CheckDataDirOption` (`core:src/common/args.cpp:891`).
    pub fn check_data_dir_option(&self) -> Result<bool, ArgsError> {
        let datadir = self.get_path_arg("-datadir", Path::new(""))?;
        Ok(datadir.as_os_str().is_empty() || fsx::is_directory(&fsx::absolute(&datadir)?)?)
    }

    /// Reads the configuration file and the files it includes from disk, replacing the config layer.
    ///
    /// Port of `ReadConfigFiles` (`core:src/common/config.cpp:132`):
    ///
    /// * the file is `-conf`, default `bitcoin.conf`, relative to the base data directory; `-noconf` reads
    ///   nothing;
    /// * a directory there is `Config file "%s" is a directory.`;
    /// * a file that cannot be opened is fine, unless `-conf` is set, an empty `-conf=` included:
    ///   `specified config file "%s" could not be opened.`;
    /// * the text is read by [`ArgsManager::read_config_with_includes`]; an included name is relative to
    ///   the base data directory as it was BEFORE the file changed `datadir`, when that was looked up
    ///   already, which `bitcoind` has done by then;
    /// * afterwards the path cache is cleared, since the file may have set `datadir`, and a `-datadir` that
    ///   is not a directory is `specified data directory "%s" does not exist.`
    ///
    /// `bitcoind` passes `ignore_invalid_keys` (`core:src/common/init.cpp:38`). The error says whether Core
    /// reports it or throws it, which decides how `bitcoind` words it.
    pub fn read_config_files(&mut self, ignore_invalid_keys: bool) -> Result<(), ConfigFileError> {
        self.settings.ro_config.clear();
        self.config_sections.clear();
        let conf_val = self.get_path_arg("-conf", Path::new(BITCOIN_CONF_FILENAME))?;
        let conf_path = if conf_val.is_absolute() || conf_val.as_os_str().is_empty() {
            conf_val
        } else {
            abs_path_join(&self.get_data_dir(false)?, &conf_val)?
        };
        self.config_path = Some(conf_path.clone());
        let mut read_once = false;

        // A stream that was never opened is `good()` and has nothing to read: that is `-noconf`.
        let mut stream = Some(Vec::new());
        // path is empty when -noconf is specified
        if !conf_path.as_os_str().is_empty() {
            if fsx::is_directory(&conf_path)? {
                return Err(ConfigFileError::Failed(ArgsError::cat(&[
                    b"Config file \"",
                    path_bytes(&conf_path),
                    b"\" is a directory.",
                ])));
            }
            let read = fsx::read_stream_once(&conf_path);
            stream = read.map(|(content, gone)| {
                read_once |= gone;
                content
            });
            // If the file is explicitly specified, it must be readable
            if self.is_arg_set("-conf") && stream.is_none() {
                return Err(ConfigFileError::Failed(ArgsError::cat(&[
                    b"specified config file \"",
                    path_bytes(&conf_path),
                    b"\" could not be opened.",
                ])));
            }
        }
        // ok to not have a config file
        if let Some(content) = stream {
            self.read_config_with_includes(
                &content,
                path_bytes(&conf_path),
                ignore_invalid_keys,
                &mut |args: &ArgsManager, conf_file_name: &[u8]| {
                    let include_conf_path = args
                        .abs_path_for_config_val(&path_from_bytes(conf_file_name), false)
                        .map_err(IncludeError::Other)?;
                    if fsx::is_directory(&include_conf_path).map_err(IncludeError::Other)? {
                        return Err(IncludeError::IsDirectory(
                            path_bytes(&include_conf_path).to_vec(),
                        ));
                    }
                    let (content, gone) = fsx::read_stream_once(&include_conf_path)
                        .ok_or(IncludeError::NotReadable)?;
                    read_once |= gone;
                    Ok(content)
                },
            )?;
        }
        self.config_read_once = read_once;

        // If datadir is changed in .conf file:
        self.clear_path_cache();
        if !self.check_data_dir_option()? {
            return Err(ConfigFileError::Failed(ArgsError::cat(&[
                b"specified data directory \"",
                &self.get_arg_or("-datadir", "")?,
                b"\" does not exist.",
            ])));
        }
        Ok(())
    }
}
