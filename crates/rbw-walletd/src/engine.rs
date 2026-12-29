//! The engine in its process: what `rbw_walletproc` asks of it, and what Core's scheduler does.

use std::fmt;
use std::io;
use std::os::fd::OwnedFd;
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::thread;
use std::time::Duration;

use rbw_chainlink::WalletChain;
use rbw_chainlink::limit;
use rbw_ipc::{FileStage, WalletConfig};
use rbw_json::Value;
use rbw_keys::{AddressParams, Txid};
use rbw_rpc_model::{Method, RpcError, RpcErrorCode, method};
use rbw_rpc_util::get_error;
use rbw_signerlink::Signer;
use rbw_wallet::process::{self, Process, ProcessConfig};
use rbw_wallet::wallet::FileOptions;
use rbw_wallet::{WalletError, rpc};
use rbw_walletdb::network::MessageStart;
use rbw_walletdb::rails::STATE_DIR;
use rbw_walletdb::{Handed, HandedFile};
use rbw_walletproc::{Level, Setup, log_line, wallet_area};
use rbw_worker::Call;

use crate::follow::{FollowError, Follower};
use crate::host::{Clock, Host, engine_log, give_up, mock_time};
use crate::node::{Node, NodeOptions};

/// How often it is looked whether something is due. Core's scheduler wakes up when it is.
const TICK: Duration = Duration::from_secs(1);

/// `MaybeResendWalletTxs` (`core:src/wallet/load.cpp:173`), in milliseconds.
const RESEND_EVERY: u64 = 60_000;

/// The way to the launcher, as the engine knows it.
struct ToLauncher(Arc<rbw_walletproc::Launcher>);

impl process::Launcher for ToLauncher {
    fn opened(&self, load_on_startup: Option<bool>) -> bool {
        self.0.opened(load_on_startup)
    }

    fn closed(&self, load_on_startup: Option<bool>) -> bool {
        self.0.closed(load_on_startup)
    }

    fn warning(&self, text: &str) {
        self.0.warning(text);
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// What runs at its time.
struct Scheduler {
    process: Arc<Process>,
    clock: Arc<Clock>,
    /// When `MaybeResendWalletTxs` is due next. Held while what is due runs.
    next_resend: Mutex<u64>,
}

impl Scheduler {
    fn new(process: Arc<Process>, clock: Arc<Clock>) -> Self {
        let next = clock.steady_millis().saturating_add(RESEND_EVERY);
        Self {
            process,
            clock,
            next_resend: Mutex::new(next),
        }
    }

    /// Runs what is due. What fails of the resending is tried again at its next time, as Core does.
    fn run_due(&self) {
        let mut next = lock(&self.next_resend);
        if let Some(wallet) = self.process.wallet() {
            wallet.relock_if_due();
        }
        if self.clock.steady_millis() < *next {
            return;
        }
        if let Err(error) = self.process.tick()
            && !matches!(error, WalletError::Chain(_))
        {
            log_line("all", Level::Error, &error.to_string());
        }
        *next = self.clock.steady_millis().saturating_add(RESEND_EVERY);
    }
}

/// The wallet process. `C` is the chain: [`rbw_chainlink::ChainClient`].
pub struct Engine<C> {
    process: Arc<Process>,
    node: Arc<Node<C>>,
    scheduler: Arc<Scheduler>,
    clock: Arc<Clock>,
    /// Whether the threads have to end.
    stopped: Arc<(Mutex<bool>, Condvar)>,
}

impl<C> fmt::Debug for Engine<C> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Engine(<redacted>)")
    }
}

/// What a wallet process is told, as the engine has it.
fn process_config(config: &WalletConfig) -> Result<ProcessConfig, String> {
    let chain = config.chain.name();
    let params =
        AddressParams::by_chain_name(chain).ok_or_else(|| format!("no chain {chain:?}"))?;
    let (copies, _) = wallet_area(&config.net_datadir, &wallet_file_of(&config.place));
    Ok(ProcessConfig {
        wallet: config.wallet.clone(),
        params,
        options: config.options.clone(),
        deprecated_rpc: config.deprecated_rpc.clone(),
        file: FileOptions {
            place: config.place.clone(),
            restore_to: config.restore_to.clone(),
            network: MessageStart(config.magic),
            client_name: config.client_name.clone(),
            version: env!("CARGO_PKG_VERSION").to_owned(),
            copies_dir: copies,
            state_dir: config.net_datadir.join(STATE_DIR),
            allow_network_fs: config.allow_network_fs,
            force_journal: config.force_journal,
        },
    })
}

/// The `wallet.dat` of a wallet place (`spec/05` §1.2), for the per-wallet directory names.
fn wallet_file_of(place: &rbw_ipc::WalletPlace) -> std::path::PathBuf {
    match place {
        rbw_ipc::WalletPlace::Folder(folder) => folder.join("wallet.dat"),
        // Never opened; only a name for the directories.
        rbw_ipc::WalletPlace::Refused { .. } => std::path::PathBuf::from("wallet.dat"),
    }
}

/// Makes the engine, and starts the thread that follows the chain and the one that does what is due.
pub fn make(setup: Setup) -> Result<Engine<rbw_chainlink::ChainClient>, String> {
    let Setup {
        config,
        chain,
        launcher,
        signer,
    } = setup;
    let clock = Arc::new(Clock::new(mock_time(&config)));
    let host = Host::new(
        &config,
        Arc::clone(&clock),
        Arc::<rbw_walletproc::Launcher>::clone(&launcher),
    );
    let signer = signer.map(|signer| Box::new(signer) as Box<dyn Signer>);
    let host = Arc::new(host.with_signer(signer));
    // The floor for the work of a header: the chain's genesis nBits. Regtest has none.
    let pow_floor = match config.chain {
        rbw_ipc::Chain::Main | rbw_ipc::Chain::Test | rbw_ipc::Chain::Testnet4 => Some(0x1d00ffff),
        rbw_ipc::Chain::Signet => Some(0x1e0377ae),
        rbw_ipc::Chain::Regtest => None,
    };
    let to_launcher = Arc::new(ToLauncher(launcher));
    Engine::start(
        process_config(&config)?,
        Arc::new(chain),
        clock,
        host,
        to_launcher,
        pow_floor,
    )
}

impl<C: WalletChain + Send + Sync + 'static> Engine<C> {
    fn start(
        config: ProcessConfig,
        chain: Arc<C>,
        clock: Arc<Clock>,
        host: Arc<Host>,
        launcher: Arc<dyn process::Launcher>,
        pow_floor: Option<u32>,
    ) -> Result<Self, String> {
        let no_thread = |error: std::io::Error| format!("cannot start a thread: {error}");
        let follower = Arc::new(Follower::new(Arc::clone(&chain), pow_floor));
        let node = Node::new(chain, Arc::clone(&follower), Arc::<Host>::clone(&host));
        let options = NodeOptions::of(&rbw_wallet::wallet::Options(&config.options));
        let node = Arc::new(node.with_options(options));
        let process = Arc::new(Process::new(
            config,
            Arc::<Node<C>>::clone(&node),
            host,
            launcher,
            engine_log(),
        ));
        let scheduler = Arc::new(Scheduler::new(Arc::clone(&process), Arc::clone(&clock)));
        let engine = Self {
            process,
            node,
            scheduler,
            clock,
            stopped: Arc::default(),
        };
        {
            let node = Arc::clone(&engine.node);
            thread::Builder::new()
                .name("rbw-walletd-follow".into())
                .spawn(move || follower.run(|error| complain(&node, error)))
                .map_err(no_thread)?;
        }
        {
            let (scheduler, process) = (Arc::clone(&engine.scheduler), Arc::clone(&engine.process));
            let stopped = Arc::clone(&engine.stopped);
            let stopping = engine.node.stopping().clone();
            thread::Builder::new()
                .name("rbw-walletd-ticks".into())
                .spawn(move || {
                    limit::called_off_by(&stopping, || ticks(&scheduler, &process, &stopped));
                })
                .map_err(no_thread)?;
        }
        Ok(engine)
    }

    /// `syncwithvalidationinterfacequeue` (`core:src/rpc/blockchain.cpp`), the wallet's part: when it returns, the wallet was told
    /// everything up to now, the whole mempool too.
    fn sync(&self) -> Result<Vec<u8>, RpcError> {
        self.node
            .follow(/* complete */ true)
            .map_err(|error| RpcError::new(rpc::chain_error_code(&error), error.to_string()))?;
        Ok(NULL.to_vec())
    }

    /// A client sent these to the node, or changed the chain (`spec/04-chain-sync.md` CS-050, CS-061): when it returns, the
    /// wallet has seen it.
    fn sent(&self, call: &Call) -> Result<Vec<u8>, RpcError> {
        let txids = Value::read(&call.params).ok().and_then(|params| {
            let txids = params.values().iter();
            txids
                .map(|txid| txid.get_str().ok().and_then(Txid::from_hex))
                .collect::<Option<Vec<_>>>()
        });
        let Some(txids) = txids else {
            return Err(RpcError::new(
                RpcErrorCode::InvalidParameter,
                "These are no txids",
            ));
        };
        self.node
            .sent(&txids)
            .map_err(|error| RpcError::new(rpc::chain_error_code(&error), error.to_string()))?;
        Ok(NULL.to_vec())
    }

    /// What reads the chain for as long as it takes, until the process is told to stop.
    fn at_length<T>(&self, run: impl FnOnce() -> T) -> T {
        limit::called_off_by(self.node.stopping(), || limit::at_length(run))
    }

    fn mock(&self, method: &Method, call: &Call) -> Result<Vec<u8>, RpcError> {
        let params = Value::read(&call.params).map_err(|_| {
            RpcError::new(
                RpcErrorCode::InvalidRequest,
                "Params must be an array or object",
            )
        })?;
        let params = method.prepare(&params)?;
        let seconds: i64 = params.at(0).get_int().map_err(get_error)?;
        if method.name == SET_MOCK_TIME {
            self.clock.set(seconds);
        } else {
            let seconds = u64::try_from(seconds).unwrap_or_default();
            self.clock.forward(seconds.saturating_mul(1_000));
            self.scheduler.run_due();
            // `SyncWithValidationInterfaceQueue` (`core:src/rpc/node.cpp:120`).
            return self.sync();
        }
        Ok(NULL.to_vec())
    }
}

/// What the follower's thread says of a pass that failed. It says each once.
fn complain<C: WalletChain + Send + Sync + 'static>(node: &Node<C>, error: &FollowError) {
    let text = node.failed(error).to_string();
    log_line(
        "all",
        Level::Warning,
        &format!("Following the chain: {text}"),
    );
}

fn ticks(scheduler: &Scheduler, process: &Process, stopped: &(Mutex<bool>, Condvar)) {
    let mut ended = lock(&stopped.0);
    loop {
        ended = stopped
            .1
            .wait_timeout(ended, TICK)
            .unwrap_or_else(PoisonError::into_inner)
            .0;
        if *ended {
            return;
        }
        drop(ended);
        scheduler.run_due();
        if process.is_broken() {
            // The client has its error.
            thread::sleep(TICK);
            give_up("what is in memory is not what is in the wallet's file");
        }
        ended = lock(&stopped.0);
    }
}

const NULL: &[u8] = b"null";
const SET_MOCK_TIME: &str = "setmocktime";
const MOCK_SCHEDULER: &str = "mockscheduler";
const SYNC: &str = "syncwithvalidationinterfacequeue";
/// The edge's own, with the ids of transactions. No client's call has this name: the edge knows Core's methods alone.
const SENT: &[u8] = b"rbw_sent";
/// The calls that make or open the process's wallet: answered `-28` while the node does not serve, before anything is made
/// (`spec/04-chain-sync.md` CS-072).
const OPENING: [&str; 3] = ["createwallet", "loadwallet", "restorewallet"];
/// The calls that read the chain for as long as it takes. What a rescan asks while the node is overloaded is asked again
/// without end (`spec/04-chain-sync.md` CS-080), and as in Core `walletlock` is refused while one runs with the passphrase.
const LONG: [&str; 2] = ["importdescriptors", "rescanblockchain"];
/// The text of `-28` for a node that does not serve (`spec/01-transport.md` TR-071), as the edge has it.
const WAITING: &str = "Waiting for the node";

impl<C: WalletChain + Send + Sync + 'static> rbw_walletproc::Engine for Engine<C> {
    fn open(&self) -> Result<(), String> {
        // A wallet of the startup is opened as the node starts too: it is attached once the node serves.
        self.at_length(|| {
            self.node.wait_until_serving();
            self.process.open()
        })
    }

    fn call(&self, call: &Call) -> Result<Vec<u8>, RpcError> {
        // What the edge has every wallet do beside what the node does (`spec/04-chain-sync.md` CS-061, CS-062, CS-090).
        if call.method == SENT {
            return self.sent(call);
        }
        match method(&call.method) {
            Some(known) if known.name == SYNC => self.sync(),
            Some(known) if known.name == SET_MOCK_TIME || known.name == MOCK_SCHEDULER => {
                self.mock(known, call)
            }
            // Core answers its warmup before a call runs; a wallet made and then refused would be in the way of the retry.
            Some(known) if OPENING.contains(&known.name) && !self.node.serving() => {
                Err(RpcError::new(RpcErrorCode::InWarmup, WAITING))
            }
            Some(known) if OPENING.contains(&known.name) || LONG.contains(&known.name) => {
                self.at_length(|| rpc::call(&self.process, call))
            }
            _ => rpc::call(&self.process, call),
        }
    }

    fn interrupt(&self) {
        self.node.interrupt();
    }

    fn stop(&self) {
        *lock(&self.stopped.0) = true;
        self.stopped.1.notify_all();
        self.process.stop();
    }

    fn file(&self, id: u64, file: Result<OwnedFd, (u32, FileStage)>) {
        self.process.hand(id, handed(file));
    }
}

/// What the launcher handed, as the wallet takes it.
fn handed(file: Result<OwnedFd, (u32, FileStage)>) -> Handed {
    match file {
        Ok(file) => Handed::File(HandedFile::new(file)),
        Err((errno, stage)) => {
            let error = io::Error::from_raw_os_error(i32::try_from(errno).unwrap_or(i32::MAX));
            match stage {
                FileStage::Status => Handed::Status(error),
                FileStage::Open => Handed::Open(error),
            }
        }
    }
}

#[cfg(test)]
#[path = "engine_tests.rs"]
mod tests;
