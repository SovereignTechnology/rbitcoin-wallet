//! A stand-in for `rbw-walletd` in the launcher's spawn tests: the real life of a wallet process
//! (`rbw_walletproc`) with an engine that keeps no wallet. Never installed, never released.
//!
//! Its wallet is a file that looks like one to the launcher, so that `loadwallet`, `listwalletdir` and the startup find
//! it. What it does beside that, it does by the wallet's name:
//!
//! * `slow`, and every name that begins with it: `createwallet` is not done before the edge asks that calls end.
//! * a name that ends with `refused`: `createwallet` fails before anything is made, as Core's checks of its
//!   parameters fail it.
//! * a name that ends with `half-made`: `createwallet` makes the wallet and then fails, as Core's
//!   `Wallet created but failed to encrypt` does.
//! * `vanished`: `createwallet` ends the process before it answers.
//! * `warned`: opening it gives a warning.
//! * `broken`: it cannot be opened at startup.
//! * `doomed`: `getnewaddress` ends the process.
//! * `paid's`: `getnewaddress` says that two transactions came in.
//!
//! `getnewaddress` answers with what the process was told at its start, and `walletdisplayaddress` asks the external signer for
//! the descriptors of account 5 and answers with what came of it. Every answer has the shape Core documents for its method: the
//! conformance build holds it against that (`spec/09-conformance.md` CF-050), and what the launcher said of
//! `settings.json` is therefore in the `warnings` of the calls that open a wallet.
//!
//! The files the launcher hands for `backupwallet`, `exportwatchonlywallet` and `restorewallet` (LA-205) are taken as the
//! real process takes them: `backupwallet` writes `played backup of <name>` into its file, `exportwatchonlywallet`
//! writes `played export`, or fails when its path has `fail` in it, and `restorewallet` puts what its file holds in
//! `restored-from` in the new folder. Where there is no file, the call fails with the launcher's errno and stage, and a
//! restore leaves its folder empty.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{Read, Seek, Write};
use std::os::fd::OwnedFd;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::{Condvar, Mutex};
use std::time::Duration;

use rbw_ipc::{FileStage, WalletPlace, WalletPurpose};
use rbw_json::Value;
use rbw_rpc_model::{RpcError, RpcErrorCode, method};
use rbw_signerlink::{Fingerprint, Reply, Request, Signer};
use rbw_walletproc::{Engine, Level, Setup, log_line, run};
use rbw_worker::Call;

/// What the launcher handed for a call.
type Handed = Result<OwnedFd, (u32, FileStage)>;

struct Played {
    setup: Setup,
    interrupted: Mutex<bool>,
    changed: Condvar,
    files: Mutex<HashMap<u64, Handed>>,
    handed: Condvar,
}

fn refuse(text: &str) -> RpcError {
    RpcError::new(RpcErrorCode::WalletError, text)
}

impl Played {
    fn name(&self) -> String {
        String::from_utf8(self.setup.config.wallet.clone()).unwrap()
    }

    fn folder(&self) -> Result<PathBuf, RpcError> {
        match &self.setup.config.place {
            WalletPlace::Folder(folder) => Ok(folder.clone()),
            WalletPlace::Refused { status, text } => Err(refuse(&format!("{status:?}: {text}"))),
        }
    }

    /// A file the launcher takes for a wallet of the chain (`rbw_walletdir::dir`).
    fn write(&self) -> Result<(), RpcError> {
        let folder = self.folder()?;
        fs::create_dir_all(&folder).unwrap();
        let mut file = vec![0; 512];
        file[..16].copy_from_slice(b"SQLite format 3\0");
        file[68..72].copy_from_slice(&self.setup.config.magic);
        fs::write(folder.join("wallet.dat"), file).unwrap();
        Ok(())
    }

    /// The file of the call, waited for as the real process waits.
    fn file(&self, call: &Call) -> Result<File, RpcError> {
        let id = call.file.ok_or_else(|| refuse("no file"))?;
        let files = self.files.lock().unwrap();
        let (mut files, _) = self
            .handed
            .wait_timeout_while(files, Duration::from_secs(10), |files| {
                !files.contains_key(&id)
            })
            .unwrap();
        match files.remove(&id) {
            Some(Ok(file)) => Ok(File::from(file)),
            Some(Err((errno, stage))) => Err(refuse(&format!("{errno} {}", stage.name()))),
            None => Err(refuse("the file did not come")),
        }
    }

    fn opened(&self, load_on_startup: Option<bool>) -> Vec<u8> {
        if self.name() == "warned" {
            self.setup.launcher.warning("The played wallet is warned.");
        }
        // Logged before the launcher is told, as walletd logs `Wallet completed loading` before its answer.
        log_line("all", Level::Info, "played: opened");
        let updated = self.setup.launcher.opened(load_on_startup);
        format!(
            r#"{{"name":"{}","warnings":["updated: {updated}"]}}"#,
            self.name()
        )
        .into_bytes()
    }

    /// What the process was told, as the text of an address.
    fn told(&self) -> Vec<u8> {
        let config = &self.setup.config;
        let options: Vec<String> = config
            .options
            .iter()
            .map(|option| {
                let value = String::from_utf8_lossy(&option.value).into_owned();
                format!("{}={value}", option.name)
            })
            .collect();
        format!(
            r#""{}; {}; {}; {}; {}""#,
            self.name(),
            config.chain.name(),
            config.client_name,
            config.threads,
            options.join(" ")
        )
        .into_bytes()
    }
}

impl Engine for Played {
    fn open(&self) -> Result<(), String> {
        if self.name() == "broken" {
            return Err("The played wallet is broken.".to_owned());
        }
        self.opened(None);
        Ok(())
    }

    fn call(&self, call: &Call) -> Result<Vec<u8>, RpcError> {
        let name = String::from_utf8(call.method.clone()).unwrap();
        let params = Value::read(&call.params).unwrap();
        let params = method(&name).unwrap().prepare(&params)?.into_owned();
        let load_on_startup = |index: usize| {
            let value: &Value = params.at(index);
            (!value.is_null()).then(|| value.is_true())
        };
        match name.as_str() {
            "createwallet" => {
                self.folder()?;
                let name = self.name();
                if name.starts_with("slow") {
                    // For the test, which stops the launcher now and not before the call is here.
                    log_line("all", Level::Info, "played: waits");
                    let interrupted = self.interrupted.lock().unwrap();
                    drop(
                        self.changed
                            .wait_while(interrupted, |interrupted| !*interrupted)
                            .unwrap(),
                    );
                }
                if name.ends_with("refused") {
                    return Err(refuse("The played wallet is refused."));
                }
                if name == "vanished" {
                    std::process::exit(7);
                }
                self.write()?;
                if name.ends_with("half-made") {
                    return Err(refuse("The played wallet is made but not opened."));
                }
                Ok(self.opened(load_on_startup(6)))
            }
            "loadwallet" => {
                assert_eq!(self.setup.config.purpose, WalletPurpose::Load);
                assert_eq!(self.setup.config.restore_to, None);
                self.folder()?;
                Ok(self.opened(load_on_startup(1)))
            }
            // What the launcher said, and no file is read.
            "restorewallet" => {
                let config = &self.setup.config;
                assert_eq!(config.purpose, WalletPurpose::Restore);
                let restore_to = config.restore_to.clone().unwrap();
                if let WalletPlace::Refused { status, text } = &config.place {
                    let shown = restore_to.display();
                    return Err(refuse(&format!("{status:?} for {shown}: {text}")));
                }
                let folder = self.folder()?;
                assert_eq!(folder, restore_to);
                if folder.join("wallet.dat").exists() {
                    return Err(refuse(&format!("{} is there", folder.display())));
                }
                let mut from = Vec::new();
                self.file(call)?.read_to_end(&mut from).unwrap();
                self.write()?;
                fs::write(folder.join("restored-from"), from).unwrap();
                Ok(self.opened(load_on_startup(2)))
            }
            "getnewaddress" => {
                if self.name() == "doomed" {
                    std::process::exit(7);
                }
                if self.name() == "paid's" {
                    let launcher = &self.setup.launcher;
                    launcher.transaction(&"0e".repeat(32), None);
                    launcher.transaction(&"0e".repeat(32), Some((&"0f".repeat(32), 7)));
                    // What is no hash is not said.
                    launcher.transaction("$(touch owned)", None);
                }
                Ok(self.told())
            }
            "walletdisplayaddress" => {
                let Some(signer) = &self.setup.signer else {
                    return Err(refuse("no signer"));
                };
                let request = Request::GetDescriptors {
                    fingerprint: Fingerprint::new(b"c0ffee0f").unwrap(),
                    account: 5,
                };
                match signer.ask(&request) {
                    Ok(Reply::Line(line)) => Ok(line),
                    Ok(Reply::Failed(text)) => Err(RpcError::new(RpcErrorCode::WalletError, text)),
                    Ok(Reply::Enumerated { .. }) => Err(refuse("another reply")),
                    Err(error) => Err(refuse(&error.to_string())),
                }
            }
            "backupwallet" => {
                let mut file = self.file(call)?;
                file.set_len(0).unwrap();
                file.rewind().unwrap();
                write!(file, "played backup of {}", self.name()).unwrap();
                Ok(b"null".to_vec())
            }
            "exportwatchonlywallet" => {
                let mut file = self.file(call)?;
                let path = params.at(0).get_str().unwrap().to_owned();
                if path.contains("fail") {
                    return Err(refuse("the played export failed"));
                }
                file.write_all(b"played export").unwrap();
                Ok(format!(r#"{{"exported_file":"{path}"}}"#).into_bytes())
            }
            "unloadwallet" => {
                self.setup.launcher.closed(load_on_startup(1));
                Ok(b"{}".to_vec())
            }
            other => Err(refuse(other)),
        }
    }

    fn interrupt(&self) {
        *self.interrupted.lock().unwrap() = true;
        self.changed.notify_all();
    }

    fn stop(&self) {
        log_line("all", Level::Info, "played: stopped");
    }

    fn file(&self, id: u64, file: Handed) {
        self.files.lock().unwrap().insert(id, file);
        self.handed.notify_all();
    }
}

/// The process.
pub fn main() -> ExitCode {
    run(rbw_ipc::BUILD_IDENTITY, |setup| {
        Ok(Played {
            setup,
            interrupted: Mutex::new(false),
            changed: Condvar::new(),
            files: Mutex::new(HashMap::new()),
            handed: Condvar::new(),
        })
    })
}
