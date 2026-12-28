//! Tests of a whole wallet on a chain that is played.

mod bump_rpc;
mod core_tests;
mod export;
mod fund_rpc;
mod hdkeys;
mod mini_miner;
mod node_rates;
mod own_rpc;
mod process;
mod pruned;
mod restore;
mod rpc;
mod send_rpc;
mod sign;
mod signer;
mod spend_rpc;
mod spend_tests;
mod sync;
mod unwritten;

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use rbw_descriptor::{FlatSigningProvider, descriptor_checksum, parse};
use rbw_ipc::{WalletOption, WalletPlace};
use rbw_json::Value;
use rbw_keys::{AddressParams, Key, Script, key_io, params, script_for_destination};
use rbw_rpc_model::RpcError;
use rbw_spkm::WalletDescriptor;
use rbw_walletdb::flags::WalletFlags;
use rbw_walletdb::log::{Log, LogLine};
use rbw_walletdb::network::MessageStart;
use rbw_walletdb::sqlite::{Database, Settings};
use rbw_walletdb::wallet_tx::BlockHash;
use rbw_walletdb::{Handed, HandedFile};
use rbw_worker::Call;

use crate::chain::{Chain, Host};
use crate::played::{PlayedChain, PlayedHost};
use crate::process::{Launcher, Process, ProcessConfig};
use crate::wallet::{Environment, FileOptions, Manager, Store, Wallet, WalletArgs};

pub(crate) const COIN: i64 = 100_000_000;

/// A directory of its own that is removed at the end. It is under `/tmp` by name: `std::env::temp_dir` reads `TMPDIR`,
/// and the product's sources read no environment variable outside the allow-list (spec/07 LA-140). In a guest whose
/// whole disk is shared, `/tmp` is virtiofs too, so the test configuration allows a network filesystem
/// (`allow_network_fs`); the filesystem rule has tests of its own.
pub(crate) struct TempDir(PathBuf);

impl TempDir {
    pub(crate) fn new() -> Self {
        static COUNT: AtomicU64 = AtomicU64::new(0);
        let path = PathBuf::from(format!(
            "/tmp/rbw-wallet-{}-{}",
            std::process::id(),
            COUNT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&path).unwrap();
        Self(std::fs::canonicalize(path).unwrap())
    }

    pub(crate) fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// The lines of a log.
#[derive(Clone, Default)]
pub(crate) struct Lines(Arc<Mutex<Vec<LogLine>>>);

impl Lines {
    pub(crate) fn log(&self) -> Log {
        let lines = self.0.clone();
        Log::new(move |line| lines.lock().unwrap().push(line))
    }

    /// How many there are that have this text in them.
    pub(crate) fn count(&self, text: &str) -> usize {
        let lines = self.0.lock().unwrap();
        lines.iter().filter(|line| line.text.contains(text)).count()
    }

    pub(crate) fn clear(&self) {
        self.0.lock().unwrap().clear();
    }

    /// What a log without record data has.
    pub(crate) fn public(&self) -> String {
        let lines = self.0.lock().unwrap();
        lines
            .iter()
            .filter(|line| !line.private)
            .map(|line| format!("{}\n", line.text))
            .collect()
    }
}

/// The `n`th throwaway key.
pub(crate) fn key(n: u8) -> Key {
    Key::from_slice(&[n; 32], true).unwrap()
}

/// `GetScriptForRawPubKey`.
pub(crate) fn raw_pub_key(key: &Key) -> Script {
    Script::new().data(key.pub_key().as_bytes()).op(0xac)
}

/// `CWallet wallet(chain, name, CreateMockableWalletDatabase())`, with a keypool of ten.
pub(crate) fn mock_wallet(chain: &Arc<PlayedChain>, host: &Arc<PlayedHost>) -> Arc<Wallet> {
    mock_wallet_on(chain, host, &params::REGTEST)
}

pub(crate) fn mock_wallet_on(
    chain: &Arc<PlayedChain>,
    host: &Arc<PlayedHost>,
    params: &'static AddressParams,
) -> Arc<Wallet> {
    let store = Database::in_memory(Settings {
        network: MessageStart::REGTEST,
        client_name: "Bitcoin Core".to_owned(),
        log: Log::none(),
    })
    .unwrap();
    wallet_on(chain, host, params, Store::Memory(Box::new(store)))
}

pub(crate) fn wallet_on(
    chain: &Arc<PlayedChain>,
    host: &Arc<PlayedHost>,
    params: &'static AddressParams,
    store: Store,
) -> Arc<Wallet> {
    let chain: Arc<dyn Chain> = chain.clone();
    let host: Arc<dyn Host> = host.clone();
    let args = WalletArgs {
        keypool_size: 10,
        ..WalletArgs::default()
    };
    Arc::new(Wallet::new(
        Environment {
            name: b"mock".to_vec(),
            chain,
            host,
            log: Log::none(),
            params,
            args,
            copies_dir: None,
        },
        store,
    ))
}

/// `SetWalletFlag`.
pub(crate) fn set_flag(wallet: &Wallet, flag: u64) {
    wallet
        .lock_and(|st, _| st.set_flag(&mut st.batch().unwrap(), flag))
        .unwrap();
}

/// [`mock_wallet`] with descriptors, which knows of the tip.
pub(crate) fn synced_wallet(chain: &Arc<PlayedChain>, host: &Arc<PlayedHost>) -> Arc<Wallet> {
    let wallet = mock_wallet(chain, host);
    set_flag(&wallet, WalletFlags::DESCRIPTORS);
    let (hash, height) = chain.tip();
    wallet
        .lock_and(|st, state| state.set_last_block_processed(st, height, hash))
        .unwrap();
    wallet
}

/// Imports a descriptor with a range, as `AddWalletDescriptor` does.
pub(crate) fn import(wallet: &Wallet, text: &str, range: (i32, i32, i32)) -> Manager {
    let mut provider = FlatSigningProvider::new();
    let descriptor = parse(text, wallet.params, &mut provider, false)
        .map_err(|error| error.message().to_owned())
        .unwrap()
        .remove(0);
    let descriptor = WalletDescriptor::new(Arc::new(descriptor), 0, range.0, range.1, range.2);
    wallet
        .lock_and(|st, state| state.add_wallet_descriptor(st, &descriptor, &provider, b"", false))
        .unwrap()
        .unwrap()
}

/// `AddKey` (`core:src/wallet/test/wallet_tests.cpp:62-72`).
pub(crate) fn add_key(wallet: &Wallet, key: &Key) -> Manager {
    import(wallet, &combo(key), (0, 1, 1))
}

pub(crate) fn combo(key: &Key) -> String {
    format!(
        "combo({})",
        key_io::encode_secret(key, &params::REGTEST).expose()
    )
}

/// A launcher whose settings can be read only.
#[derive(Default)]
pub(crate) struct PlayedLauncher {
    pub(crate) told: Mutex<Vec<String>>,
    pub(crate) read_only: AtomicBool,
}

impl PlayedLauncher {
    fn tell(&self, text: String) -> bool {
        self.told.lock().unwrap().push(text);
        !self.read_only.load(Ordering::Relaxed)
    }

    pub(crate) fn told(&self) -> Vec<String> {
        std::mem::take(&mut *self.told.lock().unwrap())
    }
}

impl Launcher for PlayedLauncher {
    fn opened(&self, load_on_startup: Option<bool>) -> bool {
        self.tell(format!("opened {load_on_startup:?}"))
    }

    fn closed(&self, load_on_startup: Option<bool>) -> bool {
        self.tell(format!("closed {load_on_startup:?}"))
    }

    fn warning(&self, text: &str) {
        self.tell(format!("warning {text}"));
    }
}

/// What the processes of a test share: a chain, a clock, a folder.
pub(crate) struct Fixture {
    pub(crate) chain: Arc<PlayedChain>,
    pub(crate) host: Arc<PlayedHost>,
    pub(crate) launcher: Arc<PlayedLauncher>,
    pub(crate) lines: Lines,
    pub(crate) dir: TempDir,
    pub(crate) params: &'static AddressParams,
}

/// The time of the fixture's clock. No block is so old that it is before the birthday of a wallet that is made now.
pub(crate) const NOW: i64 = 1_007_200;

impl Fixture {
    pub(crate) fn new() -> Self {
        Self::on(&params::REGTEST)
    }

    pub(crate) fn on(params: &'static AddressParams) -> Self {
        Self {
            chain: PlayedChain::new(0),
            host: PlayedHost::new(NOW),
            launcher: Arc::default(),
            lines: Lines::default(),
            dir: TempDir::new(),
            params,
        }
    }

    pub(crate) fn config(&self) -> ProcessConfig {
        ProcessConfig {
            wallet: b"w".to_vec(),
            params: self.params,
            options: vec![WalletOption {
                name: "-keypool".to_owned(),
                value: b"10".to_vec(),
            }],
            deprecated_rpc: Vec::new(),
            file: FileOptions {
                place: WalletPlace::Folder(self.dir.path().join("w")),
                restore_to: None,
                network: MessageStart::REGTEST,
                client_name: "Bitcoin Core".to_owned(),
                version: "test".to_owned(),
                copies_dir: self.dir.path().join("rbw-wallet-copies/w"),
                state_dir: self.dir.path().join("rbw-wallet-state"),
                allow_network_fs: true,
                force_journal: false,
            },
        }
    }

    pub(crate) fn process_with(&self, config: ProcessConfig) -> Process {
        let chain: Arc<dyn Chain> = self.chain.clone();
        let host: Arc<dyn Host> = self.host.clone();
        let launcher: Arc<dyn Launcher> = self.launcher.clone();
        Process::new(config, chain, host, launcher, self.lines.log())
    }

    pub(crate) fn process(&self) -> Process {
        self.process_with(self.config())
    }

    /// The options of the process of another wallet.
    pub(crate) fn config_of(&self, name: &str) -> ProcessConfig {
        let mut config = self.config();
        config.wallet = name.as_bytes().to_vec();
        config.file.place = WalletPlace::Folder(self.dir.path().join(name));
        config.file.copies_dir = self.dir.path().join("rbw-wallet-copies").join(name);
        config
    }

    /// A process that `restorewallet` was called for.
    pub(crate) fn restoring(&self, name: &str) -> Process {
        let mut config = self.config_of(name);
        config.file.restore_to = Some(self.dir.path().join(name));
        self.process_with(config)
    }

    /// A process whose wallet was just made.
    pub(crate) fn wallet(&self) -> Process {
        let process = self.process();
        done(&process, "createwallet", r#"["w"]"#);
        process
    }

    /// Blocks on the tip that are nobody's, and the wallet told.
    pub(crate) fn mine(&self, count: usize) {
        for _ in 0..count {
            self.chain.mine(&crate::played::foreign(1), &[]);
        }
        self.chain.deliver();
    }
}

/// A call on `/`.
pub(crate) fn call(process: &Process, method: &str, params: &str) -> Result<Value, RpcError> {
    call_on(process, None, method, params)
}

pub(crate) fn call_on(
    process: &Process,
    wallet: Option<&str>,
    method: &str,
    params: &str,
) -> Result<Value, RpcError> {
    let call = Call {
        method: method.as_bytes().to_vec(),
        user: Vec::new(),
        peer: None,
        wallet: wallet.map(|name| name.as_bytes().to_vec()),
        file: None,
        params: params.as_bytes().to_vec(),
    };
    crate::rpc::call(process, &call).map(|text| Value::read(&text).unwrap())
}

/// A call with the file the launcher handed for it, or what it found at the path instead (`spec/06-security.md` SE-053).
pub(crate) fn call_handed(
    process: &Process,
    method: &str,
    params: &str,
    handed: Handed,
) -> Result<Value, RpcError> {
    const REQUEST: u64 = 7;
    process.hand(REQUEST, handed);
    let call = Call {
        method: method.as_bytes().to_vec(),
        user: Vec::new(),
        peer: None,
        wallet: None,
        file: Some(REQUEST),
        params: params.as_bytes().to_vec(),
    };
    crate::rpc::call(process, &call).map(|text| Value::read(&text).unwrap())
}

/// A file as the launcher hands it: read-write, made when it is not there, never truncated; for a restore, read-only.
pub(crate) fn handed_file(path: &Path, write: bool) -> Handed {
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(write)
        .create(write)
        .truncate(false)
        .open(path)
        .unwrap();
    Handed::File(HandedFile::new(std::os::fd::OwnedFd::from(file)))
}

/// The result of a call that has to have one. When it has none, the test names the line that made the call and not its
/// arguments, which may hold a passphrase.
#[track_caller]
pub(crate) fn done(process: &Process, method: &str, params: &str) -> Value {
    match call(process, method, params) {
        Ok(result) => result,
        Err(error) => panic!("{method}: {error}"),
    }
}

/// The text of a result.
#[track_caller]
pub(crate) fn text(process: &Process, method: &str, params: &str) -> String {
    json(&done(process, method, params))
}

pub(crate) fn json(value: &Value) -> String {
    String::from_utf8(value.write()).unwrap()
}

/// A string a call gives.
#[track_caller]
pub(crate) fn string(process: &Process, method: &str, params: &str) -> String {
    done(process, method, params).get_str().unwrap().to_owned()
}

/// The error of a call that has to fail, `code: message`.
#[track_caller]
pub(crate) fn refused(process: &Process, method: &str, params: &str) -> String {
    match call(process, method, params) {
        Ok(_) => panic!("{method} has a result"),
        Err(error) => error.to_string(),
    }
}

/// The member at `a.0.b`.
pub(crate) fn at<'a>(value: &'a Value, path: &str) -> &'a Value {
    path.split('.')
        .fold(value, |value, part| match part.parse::<usize>() {
            Ok(index) => &value.get_values().unwrap()[index],
            Err(_) => value.find_value(part),
        })
}

/// The member, as JSON.
pub(crate) fn js(value: &Value, path: &str) -> String {
    json(at(value, path))
}

/// The member, which is a string.
pub(crate) fn st(value: &Value, path: &str) -> String {
    at(value, path).get_str().unwrap().to_owned()
}

pub(crate) fn len(value: &Value) -> usize {
    value.get_values().unwrap().len()
}

pub(crate) fn script_of(process: &Process, address: &str) -> Script {
    let destination =
        key_io::decode_destination(address.as_bytes(), process.config.params).unwrap();
    script_for_destination(&destination)
}

/// A new address, and its script.
pub(crate) fn new_address(process: &Process, label: &str) -> (String, Script) {
    let address = string(process, "getnewaddress", &format!("[{label:?}]"));
    let script = script_of(process, &address);
    (address, script)
}

/// The last block that the wallet's file says was read; `None` when it says that none was.
pub(crate) fn recorded(process: &Process) -> Option<BlockHash> {
    let record = process
        .wallet()
        .unwrap()
        .lock_and(|st, _| st.batch().unwrap().read_best_block().unwrap());
    record.unwrap().0.first().copied()
}

pub(crate) fn with_checksum(descriptor: &str) -> String {
    format!("{descriptor}#{}", descriptor_checksum(descriptor))
}
