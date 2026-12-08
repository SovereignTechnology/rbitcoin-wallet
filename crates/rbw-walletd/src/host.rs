//! What the engine takes from its process: clocks, random bytes, the log and the way to the launcher.

use std::collections::HashSet;
use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use rbw_coreutil::locale_independent_atoi;
use rbw_ipc::child::own_error;
use rbw_ipc::{LogCategory, WalletConfig};
use rbw_keys::Txid;
use rbw_signerlink::Signer;
use rbw_wallet::chain;
use rbw_walletdb::log::{Level as EngineLevel, Log};
use rbw_walletdb::wallet_tx::BlockHash;
use rbw_walletproc::{Level, log_line};
use rustix::io::Errno;
use rustix::rand::{GetRandomFlags, getrandom};

use crate::PROGRAM;
use crate::node;

/// Ends the process: the launcher sees that nobody asked for it (`spec/07-launcher.md` LA-206).
pub(crate) fn give_up(text: &str) -> ! {
    own_error(PROGRAM, text);
    std::process::exit(1)
}

/// Both clocks of Core as a wallet sees them.
#[derive(Debug)]
pub struct Clock {
    /// `g_mock_time` (`core:src/util/time.cpp:32`); 0 is none.
    mock: AtomicI64,
    start: Instant,
    /// What `mockscheduler` has moved the scheduler by, in milliseconds.
    ahead: AtomicU64,
}

impl Clock {
    /// With `-mocktime`.
    pub fn new(mock: i64) -> Self {
        Self {
            mock: AtomicI64::new(mock),
            start: Instant::now(),
            ahead: AtomicU64::new(0),
        }
    }

    /// `SetMockTime`.
    pub fn set(&self, mock: i64) {
        self.mock.store(mock, Ordering::SeqCst);
    }

    /// `CScheduler::MockForward` (`core:src/scheduler.cpp:80-100`): what is due within `millis` is due.
    pub fn forward(&self, millis: u64) {
        self.ahead.fetch_add(millis, Ordering::SeqCst);
    }

    /// `GetTime`.
    pub fn time(&self) -> i64 {
        let mock = self.mock.load(Ordering::SeqCst);
        if mock != 0 {
            return mock;
        }
        let now = SystemTime::now().duration_since(UNIX_EPOCH);
        now.map_or(0, |now| i64::try_from(now.as_secs()).unwrap_or(i64::MAX))
    }

    /// The scheduler's clock.
    pub fn steady_millis(&self) -> u64 {
        let real = u64::try_from(self.start.elapsed().as_millis()).unwrap_or(u64::MAX);
        real.saturating_add(self.ahead.load(Ordering::SeqCst))
    }
}

/// `-walletnotify`.
pub trait Notify: Send + Sync {
    /// A transaction came in or changed.
    fn transaction(&self, txid: &str, block: Option<(&str, u32)>);
}

impl Notify for rbw_walletproc::Launcher {
    fn transaction(&self, txid: &str, block: Option<(&str, u32)>) {
        rbw_walletproc::Launcher::transaction(self, txid, block);
    }
}

/// The process as the engine sees it.
pub struct Host {
    clock: Arc<Clock>,
    notify: Option<Arc<dyn Notify>>,
    /// The categories of which `LogDebug` lines are logged.
    debug: HashSet<String>,
    /// The external signer. It is not in the configuration but on a link.
    signer: Option<Box<dyn Signer>>,
    signer_any_transaction: bool,
}

impl fmt::Debug for Host {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Host(<redacted>)")
    }
}

/// The value of an option that is set.
pub(crate) fn option<'a>(config: &'a WalletConfig, name: &str) -> Option<&'a [u8]> {
    config
        .options
        .iter()
        .find(|option| option.name == name)
        .map(|option| option.value.as_slice())
}

/// `-mocktime` (`core:src/init.cpp:1161-1164`).
pub(crate) fn mock_time(config: &WalletConfig) -> i64 {
    option(config, "-mocktime").map_or(0, |value| {
        locale_independent_atoi(&String::from_utf8_lossy(value))
    })
}

impl Host {
    /// What the configuration says. `notify` is asked when `-walletnotify` is set.
    pub fn new(config: &WalletConfig, clock: Arc<Clock>, notify: Arc<dyn Notify>) -> Self {
        Self {
            clock,
            notify: option(config, "-walletnotify").map(|_| notify),
            debug: config
                .log
                .iter()
                .map(|LogCategory { name, .. }| name.clone())
                .collect(),
            signer: None,
            signer_any_transaction: config.signer_any_transaction,
        }
    }

    /// The same with an external signer.
    pub fn with_signer(mut self, signer: Option<Box<dyn Signer>>) -> Self {
        self.signer = signer;
        self
    }
}

impl chain::Host for Host {
    fn time(&self) -> i64 {
        self.clock.time()
    }

    fn steady_millis(&self) -> u64 {
        self.clock.steady_millis()
    }

    fn random(&self, out: &mut [u8]) {
        let mut filled = 0;
        while let Some(rest) = out.get_mut(filled..).filter(|rest| !rest.is_empty()) {
            match getrandom(rest, GetRandomFlags::empty()) {
                Ok(0) => give_up("no random bytes"),
                Ok(more) => filled = filled.saturating_add(more),
                Err(Errno::INTR) => {}
                // `RandFailure` (`core:src/random.cpp:54-58`) aborts.
                Err(error) => give_up(&format!("no random bytes: {error}")),
            }
        }
    }

    fn log_debug(&self, category: &'static str, text: String) {
        if self.debug.contains(category) {
            log_line(category, Level::Debug, &text);
        }
    }

    fn wallet_notify(&self, txid: &Txid, block: Option<(BlockHash, i32)>) {
        let Some(notify) = &self.notify else {
            return;
        };
        let block =
            block.and_then(|(hash, height)| Some((hash.to_string(), u32::try_from(height).ok()?)));
        notify.transaction(
            &txid.to_string(),
            block
                .as_ref()
                .map(|(hash, height)| (hash.as_str(), *height)),
        );
    }

    fn signer(&self) -> Option<&dyn Signer> {
        self.signer.as_deref()
    }

    fn signer_any_transaction(&self) -> bool {
        self.signer_any_transaction
    }
}

impl node::Process for Host {
    /// `noui_InitMessage` (`core:src/noui.cpp:52-55`).
    fn init_message(&self, message: &str) {
        log_line("all", Level::Info, &format!("init message: {message}"));
    }

    fn fatal(&self, text: &str) {
        give_up(text);
    }
}

/// The engine's log. A line with record data in it is not written (SE-001).
pub(crate) fn engine_log() -> Log {
    Log::new(|line| {
        if line.private {
            return;
        }
        let level = match line.level {
            EngineLevel::Info => Level::Info,
            EngineLevel::Warning => Level::Warning,
        };
        log_line("all", level, &line.text);
    })
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use rbw_ipc::{Chain, LogLevel, WalletOption, WalletPlace, WalletPurpose};
    use rbw_signerlink::{Reply, Request};
    use rbw_wallet::chain::Host as _;

    use super::*;

    type Block = Option<(String, u32)>;

    #[derive(Default)]
    struct Told(Mutex<Vec<(String, Block)>>);

    impl Notify for Told {
        fn transaction(&self, txid: &str, block: Option<(&str, u32)>) {
            let block = block.map(|(hash, height)| (hash.to_owned(), height));
            self.0.lock().unwrap().push((txid.to_owned(), block));
        }
    }

    fn config(options: &[(&str, &str)]) -> WalletConfig {
        WalletConfig {
            chain: Chain::Regtest,
            magic: [0xfa, 0xbf, 0xb5, 0xda],
            client_name: "x".into(),
            wallet: b"w".to_vec(),
            purpose: WalletPurpose::Load,
            place: WalletPlace::Folder("/nowhere".into()),
            restore_to: None,
            net_datadir: "/nowhere".into(),
            allow_network_fs: false,
            allow_fs: false,
            force_journal: false,
            threads: 1,
            signer: false,
            signer_any_transaction: false,
            options: options
                .iter()
                .map(|(name, value)| WalletOption {
                    name: (*name).to_owned(),
                    value: value.as_bytes().to_vec(),
                })
                .collect(),
            deprecated_rpc: Vec::new(),
            log: vec![LogCategory {
                name: "rpc".into(),
                level: LogLevel::Debug,
            }],
        }
    }

    #[test]
    fn the_mocked_clock_stands_and_the_schedulers_goes_on() {
        let clock = Clock::new(mock_time(&config(&[("-mocktime", "1500000000")])));
        assert_eq!(clock.time(), 1_500_000_000);
        clock.set(1_600_000_000);
        assert_eq!(clock.time(), 1_600_000_000);
        clock.set(0);
        assert!(clock.time() > 1_700_000_000);
        let before = clock.steady_millis();
        clock.forward(3_600_000);
        assert!(clock.steady_millis() >= before + 3_600_000);
        assert_eq!(mock_time(&config(&[])), 0);
        // `LocaleIndependentAtoi`: what is no number is 0.
        assert_eq!(mock_time(&config(&[("-mocktime", "x")])), 0);
    }

    #[test]
    fn random_bytes_fill_it_all() {
        let host = Host::new(
            &config(&[]),
            Arc::new(Clock::new(0)),
            Arc::<Told>::default(),
        );
        let (mut one, mut two) = ([0u8; 1000], [0u8; 1000]);
        host.random(&mut one);
        host.random(&mut two);
        assert_ne!(one, two);
        assert!(one.chunks(100).all(|part| part.iter().any(|b| *b != 0)));
        host.random(&mut []);
    }

    #[test]
    fn a_notification_is_said_when_the_option_is_set() {
        let (txid, hash) = (Txid([1; 32]), BlockHash([2; 32]));
        let told = Arc::new(Told::default());
        let clock = Arc::new(Clock::new(0));
        let silent = Host::new(&config(&[]), Arc::clone(&clock), told.clone());
        silent.wallet_notify(&txid, None);
        assert!(told.0.lock().unwrap().is_empty());
        let host = Host::new(&config(&[("-walletnotify", "1")]), clock, told.clone());
        host.wallet_notify(&txid, None);
        host.wallet_notify(&txid, Some((hash, 7)));
        let (id, block) = ("01".repeat(32), "02".repeat(32));
        assert_eq!(
            *told.0.lock().unwrap(),
            [(id.clone(), None), (id, Some((block, 7)))]
        );
    }

    /// `-signer` is a link, not an option, and what the conformance build lets a signer do is the launcher's word.
    #[test]
    fn the_signer_is_what_the_launcher_gave() {
        let clock = Arc::new(Clock::new(0));
        let mut config = config(&[("-signer", "a command")]);
        let host = Host::new(&config, Arc::clone(&clock), Arc::<Told>::default());
        assert!(host.signer().is_none());
        assert!(!host.signer_any_transaction());
        let failed = Reply::Failed(b"text".to_vec());
        let reply = failed.clone();
        let signer = move |_: &Request| Ok(reply.clone());
        let host = host.with_signer(Some(Box::new(signer)));
        assert!(host.signer().unwrap().ask(&Request::Enumerate) == Ok(failed));
        config.signer_any_transaction = true;
        let host = Host::new(&config, clock, Arc::<Told>::default());
        assert!(host.signer_any_transaction());
    }
}
