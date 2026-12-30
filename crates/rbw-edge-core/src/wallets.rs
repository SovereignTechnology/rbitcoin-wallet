//! The loaded wallets and the calls to their processes (`docs/m1-plan.md` section 1; `spec/01-transport.md` TR-050 to
//! TR-054, `spec/07-launcher.md` LA-203). The edge knows the names of the wallets and nothing else of them.
//!
//! A call to a wallet goes to its process as the client wrote it. Four methods are more than that: `createwallet`,
//! `loadwallet` and `restorewallet` need a process first, which the launcher starts, and after `unloadwallet` the wallet is
//! gone from the table. What the edge reads of their parameters is the wallet's name.
//!
//! Three name a path: `backupwallet` and `exportwatchonlywallet` the file to write, `restorewallet` the backup to read
//! (`spec/06-security.md` SE-053). A wallet process is confined to its own folders and opens none of them: the edge
//! reads the path and asks the launcher, which opens it and hands the process the descriptor, or why there is none,
//! under the number of the request. Then the call goes to the process with that number. The edge reads nothing else
//! of these calls, and the launcher acts on the edge's word alone.

use std::borrow::Cow;
use std::collections::HashMap;
use std::sync::mpsc::{SyncSender, sync_channel};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use rbw_ipc::child::{CATEGORY_ALL, write_log_line};
use rbw_ipc::{FileAccess, Message, SendError, WalletDirEntry, WalletPurpose};
use rbw_json::Value;
use rbw_rpc_model::{Method, RpcError, RpcErrorCode};
use rbw_worker::{Call, CallError, Client, Pending, Reply, WALLET_METHODS};

use crate::Control;
use crate::envelope::{Caller, ErrorObject, Outcome};
use crate::pool::lock;

/// The wallet methods that the edge answers itself or with the launcher.
const OWN_METHODS: [&str; 2] = ["listwalletdir", "listwallets"];

/// Core's text for a wallet that is not there (`core:src/wallet/rpc/util.cpp:71`).
const NOT_LOADED: &str = "Requested wallet does not exist or is not loaded";

/// Core's warning about a Berkeley DB file (`core:src/wallet/rpc/wallet.cpp:169`).
const LEGACY_WALLET: &str = "This wallet is a legacy wallet and will need to be migrated with migratewallet before it can be loaded";

/// The clock of every wallet is the node's (`spec/04-chain-sync.md` CS-090).
const SET_MOCK_TIME: &str = "setmocktime";
const MOCK_SCHEDULER: &str = "mockscheduler";
/// A wallet is told everything up to the node's state of now, the whole mempool too (CS-062).
const SYNC: &str = "syncwithvalidationinterfacequeue";
/// The same without the whole mempool when that is large, and with the transactions of these ids, which a client sent
/// (CS-050, CS-061). A call of our own: Core has no such method, so no client's call has this name.
const SENT: &str = "rbw_sent";

/// How long a client's answer from the node is held for the wallets, all of them together (CS-061). A wallet that cannot be
/// told of everything says so after 30 seconds (CS-064), so one that says nothing for so long has stopped.
const PATIENCE: Duration = Duration::from_secs(45);
/// How long a process has to take the call in.
const TAKEN: Duration = Duration::from_secs(1);

/// Whether a method of the wallet's category is built.
pub(crate) fn built(method: &Method) -> bool {
    OWN_METHODS.contains(&method.name)
        || WALLET_METHODS.contains(&method.name)
        || rbw_rpc_model::own_methods().contains(method)
}

/// What the launcher answers to a request of the edge's.
#[derive(Debug)]
enum Answer {
    Started(Client),
    Failed(String),
    Dir(Vec<WalletDirEntry>),
    /// What there is of a path is in the process's channel.
    FileReady,
}

/// What a process has left unanswered of [`Wallets::observe`].
#[derive(Debug, Default)]
enum Owed {
    #[default]
    Nothing,
    /// The answer to a call that it took.
    Answer(Pending),
    /// It does not even take calls.
    Everything,
}

impl Owed {
    /// Whether it still does not answer.
    fn is_quiet(&mut self) -> bool {
        match self {
            Self::Nothing => false,
            Self::Everything => true,
            Self::Answer(pending) => {
                let quiet = pending.wait_for(Duration::ZERO).is_none();
                if !quiet {
                    *self = Self::Nothing;
                }
                quiet
            }
        }
    }
}

/// A process that has to see what a call did.
#[derive(Debug, Clone)]
struct Witness {
    client: Client,
    /// Who waited once for nothing does not wait for this process again before it has answered.
    owed: Arc<Mutex<Owed>>,
}

impl Witness {
    fn new(client: Client) -> Self {
        Self {
            client,
            owed: Arc::default(),
        }
    }

    /// Calls it. `None`: nobody waits for its answer.
    fn call(&self, call: &Call, time: Duration) -> Result<Option<Pending>, CallError> {
        let quiet = lock(&self.owed).is_quiet();
        let time = if quiet { Duration::ZERO } else { time };
        let pending = self.client.begin_within(call, time)?;
        let mut owed = lock(&self.owed);
        if matches!(*owed, Owed::Answer(_)) {
            return Ok(None);
        }
        // It takes calls again.
        *owed = Owed::Nothing;
        Ok(Some(pending))
    }

    /// Whether this is news.
    fn is_quiet_now(&self, owed: Owed) -> bool {
        let mut before = lock(&self.owed);
        let news = matches!(*before, Owed::Nothing);
        if news {
            *before = owed;
        }
        news
    }
}

/// One loaded wallet.
#[derive(Debug, Clone)]
struct Entry {
    name: Vec<u8>,
    /// Which process it is: a wallet can be unloaded and loaded again.
    number: u64,
    client: Client,
    witness: Witness,
    /// Held by a call that has the launcher open a path for the process, from the request to the end of the call: at
    /// most one descriptor of this wallet waits for its call at a time. Core runs the two under the wallet's lock.
    files: Arc<Mutex<()>>,
}

#[derive(Debug, Default)]
struct State {
    /// In the order they were loaded, which is the order of `context.wallets` in Core.
    loaded: Vec<Entry>,
    /// The last number given to a request or a process.
    last: u64,
    /// Processes that have a `createwallet` or a `loadwallet`, and no wallet yet.
    opening: Vec<(u64, Witness)>,
    /// The requests that wait for the launcher.
    waiting: HashMap<u64, SyncSender<Answer>>,
    /// The parameters of the last `setmocktime`, for the processes that start later.
    mock_time: Option<Vec<u8>>,
    /// The edge stops: nothing is asked of the launcher any more.
    ended: bool,
}

/// The table, and the way to the launcher.
pub(crate) struct Wallets {
    control: Control,
    /// [`PATIENCE`].
    patience: Duration,
    state: Mutex<State>,
}

fn not_loaded() -> RpcError {
    RpcError::new(RpcErrorCode::WalletNotFound, NOT_LOADED)
}

/// What [`Wallets::observe`] says of a wallet that says nothing.
fn not_heard() -> ErrorObject {
    ErrorObject::new(
        RpcErrorCode::MiscError.code(),
        "A wallet did not answer in time",
    )
}

/// What a client is told whose call is cut off by the stop (`core:src/rpc/server.cpp:683-686`).
fn shutting_down() -> RpcError {
    RpcError::new(RpcErrorCode::ClientNotConnected, "Shutting down")
}

fn misc(text: impl Into<String>) -> RpcError {
    RpcError::new(RpcErrorCode::MiscError, text.into())
}

/// One call, as it goes to a process.
pub(crate) struct WalletCall<'a> {
    /// The method.
    pub(crate) method: &'static Method,
    /// Its parameters, as the client wrote them.
    pub(crate) params: Vec<u8>,
    /// Who calls, and from which path.
    pub(crate) caller: &'a Caller<'a>,
}

impl WalletCall<'_> {
    /// Core's rules for arguments (`core:src/rpc/util.cpp`, `HandleRequest`), and the positional parameters.
    fn prepare(&self) -> Result<Value, RpcError> {
        let params = Value::read(&self.params).unwrap_or_else(|_| Value::array());
        self.method.prepare(&params).map(Cow::into_owned)
    }
}

impl Wallets {
    /// No wallet is loaded.
    pub(crate) fn new(control: Control) -> Self {
        Self {
            control,
            patience: PATIENCE,
            state: Mutex::new(State::default()),
        }
    }

    /// Answers a call of the wallet's category.
    pub(crate) fn call(&self, call: WalletCall<'_>) -> Outcome {
        let answered = match call.method.name {
            "listwallets" => self.list(&call),
            "listwalletdir" => self.list_dir(&call),
            "createwallet" => self.open(call, WalletPurpose::Create),
            "loadwallet" => self.open(call, WalletPurpose::Load),
            "restorewallet" => self.open(call, WalletPurpose::Restore),
            "unloadwallet" => self.unload(call),
            "backupwallet" => self.with_file(call, FileAccess::Write),
            "exportwatchonlywallet" => self.with_file(call, FileAccess::Create),
            _ => match self.resolve(call.caller.wallet) {
                Ok(entry) => Ok(self.ask(&entry, call, None)),
                // Core's rules for arguments come before the wallet is looked for.
                Err(error) => Err(call.prepare().err().unwrap_or(error)),
            },
        };
        answered.unwrap_or_else(Into::into)
    }

    /// What every wallet does before the client has the node's answer to a call that changes what a wallet sees, or its
    /// clock: CS-061, CS-062, CS-090. `result` is what the node answered. The error is the first wallet's that has one.
    ///
    /// All of them are called before the first is waited for, and none is waited for without end: a process that hangs, or
    /// that somebody else has taken over, does not hold the clients of the node and of the other wallets.
    pub(crate) fn observe(
        &self,
        method: &str,
        positional: &Value,
        result: &[u8],
    ) -> Result<(), ErrorObject> {
        let clock = method == SET_MOCK_TIME || method == MOCK_SCHEDULER;
        let (own, params) = if clock {
            (method, positional.write())
        } else if let Some(txids) = sent(method, result) {
            (SENT, txids)
        } else {
            (SYNC, b"[]".to_vec())
        };
        let witnesses: Vec<(Vec<u8>, Witness)> = {
            let mut state = lock(&self.state);
            if method == SET_MOCK_TIME {
                state.mock_time = Some(params.clone());
            }
            let loaded = state.loaded.iter();
            let loaded = loaded.map(|entry| (entry.name.clone(), entry.witness.clone()));
            // A wallet that is being opened reads the chain of itself, and may take long.
            let opening = state.opening.iter().filter(|_| clock);
            let opening = opening.map(|(_, witness)| (Vec::new(), witness.clone()));
            loaded.chain(opening).collect()
        };
        let own = own_call(own, params);
        let began = Instant::now();
        let left = || self.patience.saturating_sub(began.elapsed());
        let called: Vec<_> = witnesses
            .iter()
            .map(|(name, witness)| (name, witness, witness.call(&own, left().min(TAKEN))))
            .collect();
        let mut first = None;
        for (name, witness, pending) in called {
            let error = match pending {
                Ok(Some(pending)) => match pending.wait_for(left()) {
                    Some(Ok(Reply::Error { code, message })) => {
                        Some(ErrorObject::new(code, message))
                    }
                    Some(_) => None,
                    None => {
                        self.is_quiet(name, witness, Owed::Answer(pending));
                        Some(not_heard())
                    }
                },
                Ok(None) => Some(not_heard()),
                Err(CallError::NotTaken) => {
                    self.is_quiet(name, witness, Owed::Everything);
                    Some(not_heard())
                }
                // One that is gone has nothing to be told.
                Err(CallError::Gone | CallError::TooLong) => None,
            };
            first = first.or(error);
        }
        first.map_or(Ok(()), Err)
    }

    /// A process did not answer in time: says so, once until it answers again.
    fn is_quiet(&self, name: &[u8], witness: &Witness, owed: Owed) {
        if witness.is_quiet_now(owed) {
            let name = String::from_utf8_lossy(name);
            let line = format!(
                "The process of the wallet {name:?} has not answered for {} seconds. Until it does, no other call waits \
                 for it to see what the node was told.",
                self.patience.as_secs()
            );
            write_log_line(CATEGORY_ALL, "warning", line.as_bytes());
        }
    }

    /// The clock for a process that has just started, before its first call. Another `setmocktime` can come meanwhile.
    fn set_clock(&self, client: &Client) {
        let mut told = None;
        loop {
            let wanted = lock(&self.state).mock_time.clone();
            if wanted == told {
                return;
            }
            if let Some(params) = &wanted {
                let _ = client.call(&own_call(SET_MOCK_TIME, params.clone()));
            }
            told = wanted;
        }
    }

    /// `GetWalletForJSONRPCRequest` (`core:src/wallet/rpc/util.cpp:62-83`), TR-051.
    fn resolve(&self, name: Option<&[u8]>) -> Result<Entry, RpcError> {
        let state = lock(&self.state);
        if let Some(name) = name {
            let found = state.loaded.iter().find(|entry| entry.name == name);
            return found.cloned().ok_or_else(not_loaded);
        }
        match state.loaded.as_slice() {
            [only] => Ok(only.clone()),
            [] => Err(RpcError::new(
                RpcErrorCode::WalletNotFound,
                "No wallet is loaded. Load a wallet using loadwallet or create a new one with createwallet. (Note: A default wallet is no longer automatically created)",
            )),
            _ => Err(RpcError::new(
                RpcErrorCode::WalletNotSpecified,
                "Multiple wallets are loaded. Please select which wallet to use by requesting the RPC through the /wallet/<walletname> URI path.",
            )),
        }
    }

    /// Hands a call to a wallet's process. A process that is gone is a wallet that is not loaded (LA-206).
    fn ask(&self, entry: &Entry, call: WalletCall<'_>, file: Option<u64>) -> Outcome {
        let outcome = ask(&entry.client, call, file);
        outcome.unwrap_or_else(|| {
            self.remove(entry.number);
            not_loaded().into()
        })
    }

    /// `backupwallet` (`core:src/wallet/rpc/backup.cpp:562-592`) and `exportwatchonlywallet`
    /// (`core:src/wallet/rpc/wallet.cpp:914-955`): the launcher opens the destination for the wallet's process, which then
    /// gets the call (SE-053). Arguments that are not Core's, a destination that is no text, the empty name, and a backup
    /// to `:memory:`, which make no file in Core, go to the process without a file: what it answers is Core's.
    fn with_file(&self, call: WalletCall<'_>, access: FileAccess) -> Result<Outcome, RpcError> {
        let entry = match self.resolve(call.caller.wallet) {
            Ok(entry) => entry,
            // Core's rules for arguments come before the wallet is looked for.
            Err(error) => return Err(call.prepare().err().unwrap_or(error)),
        };
        let path = call.prepare().ok().and_then(|positional| {
            let path = positional.at(0);
            path.is_str().then(|| path.val_bytes().to_vec())
        });
        let path = path.filter(|path| {
            !path.is_empty() && (access != FileAccess::Write || path.as_slice() != b":memory:")
        });
        let Some(path) = path else {
            return Ok(self.ask(&entry, call, None));
        };
        let files = Arc::clone(&entry.files);
        let _one_at_a_time = lock(&files);
        let (id, answer) = self.request(|id| Message::FileOpen {
            id,
            wallet: entry.name.clone(),
            path,
            access,
        })?;
        if !matches!(answer, Answer::FileReady) {
            return Err(misc("Unexpected answer from the launcher"));
        }
        let outcome = self.ask(&entry, call, Some(id));
        if access == FileAccess::Create {
            // Core removes what it made of a destination when the export fails (`core:src/wallet/export.cpp:60-62`). The
            // launcher's answer comes before the client's, so that the client finds the path as Core would leave it.
            let remove = !matches!(outcome, Outcome::Result(_));
            let _ = self.wait_for(id, Message::FileClose { id, remove });
        }
        Ok(outcome)
    }

    fn remove(&self, number: u64) {
        lock(&self.state)
            .loaded
            .retain(|entry| entry.number != number);
    }

    fn insert(&self, name: Vec<u8>, number: u64, witness: Witness) {
        let mut state = lock(&self.state);
        state.loaded.push(Entry {
            name,
            number,
            client: witness.client.clone(),
            witness,
            files: Arc::default(),
        });
    }

    /// Asks the launcher and waits for its answer; `message` makes the question with its number.
    fn request(&self, message: impl FnOnce(u64) -> Message) -> Result<(u64, Answer), RpcError> {
        let id = {
            let mut state = lock(&self.state);
            state.last = state.last.wrapping_add(1);
            state.last
        };
        Ok((id, self.wait_for(id, message(id))?))
    }

    /// Sends the launcher `message`, which is answered with the number `id`, and waits for that answer.
    fn wait_for(&self, id: u64, message: Message) -> Result<Answer, RpcError> {
        let (sender, receiver) = sync_channel(1);
        {
            let mut state = lock(&self.state);
            if state.ended {
                return Err(shutting_down());
            }
            state.waiting.insert(id, sender);
        }
        if let Err(error) = self.control.send(&message) {
            lock(&self.state).waiting.remove(&id);
            return Err(match error {
                // A client's name or path is longer than the launcher takes from a child: that call's error alone.
                SendError::Encode(_) => RpcError::new(
                    RpcErrorCode::WalletError,
                    "The name of a wallet or the path of a file is too long",
                ),
                SendError::Io(_) => shutting_down(),
            });
        }
        receiver.recv().map_err(|_| shutting_down())
    }

    /// `listwallets` (`core:src/wallet/rpc/wallet.cpp:200-208`).
    fn list(&self, call: &WalletCall<'_>) -> Result<Outcome, RpcError> {
        call.prepare()?;
        let mut names = Value::array();
        for entry in &lock(&self.state).loaded {
            // `names` is an array: nothing to refuse.
            let _ = names.push(Value::str(entry.name.clone()));
        }
        Ok(Outcome::Result(names.write()))
    }

    /// `listwalletdir` (`core:src/wallet/rpc/wallet.cpp:163-179`). The launcher walks the directory (LA-202).
    fn list_dir(&self, call: &WalletCall<'_>) -> Result<Outcome, RpcError> {
        call.prepare()?;
        let entries = match self.request(|id| Message::WalletDirQuery { id })?.1 {
            Answer::Dir(entries) => entries,
            Answer::Failed(text) => return Err(misc(text)),
            Answer::Started(_) | Answer::FileReady => {
                return Err(misc("Unexpected answer from the launcher"));
            }
        };
        let mut wallets = Value::array();
        for entry in entries {
            let mut warnings = Value::array();
            if entry.legacy {
                let _ = warnings.push(Value::str(LEGACY_WALLET));
            }
            let mut wallet = Value::object();
            let _ = wallet.push_kv("name", Value::str(entry.name));
            let _ = wallet.push_kv("warnings", warnings);
            let _ = wallets.push(wallet);
        }
        let mut result = Value::object();
        let _ = result.push_kv("wallets", wallets);
        Ok(Outcome::Result(result.write()))
    }

    /// `createwallet`, `loadwallet` (`core:src/wallet/rpc/wallet.cpp:249-282`, `:383-441`) and `restorewallet`
    /// (`core:src/wallet/rpc/backup.cpp:624-651`): a process for the wallet, and then the call to it. For a restore the
    /// launcher also opens the backup file for the process (SE-053), under the number of the request.
    fn open(&self, call: WalletCall<'_>, purpose: WalletPurpose) -> Result<Outcome, RpcError> {
        let positional = call.prepare()?;
        let name = positional.at(0).val_bytes().to_vec();
        let file = (purpose == WalletPurpose::Restore && positional.at(1).is_str())
            .then(|| positional.at(1).val_bytes().to_vec());
        let handed = file.is_some();
        // `core:src/wallet/rpc/wallet.cpp:266-271`
        if purpose == WalletPurpose::Load
            && lock(&self.state)
                .loaded
                .iter()
                .any(|entry| entry.name == name)
        {
            return Err(RpcError::new(
                RpcErrorCode::WalletAlreadyLoaded,
                [b"Wallet \"".as_slice(), &name, b"\" is already loaded."].concat(),
            ));
        }
        let (number, answer) = self.request(|id| Message::WalletStart {
            id,
            wallet: name.clone(),
            purpose,
            file,
        })?;
        let client = match answer {
            Answer::Started(client) => client,
            // As for a wallet that cannot be loaded (`core:src/wallet/rpc/util.cpp`, `HandleWalletError`).
            Answer::Failed(text) => return Err(RpcError::new(RpcErrorCode::WalletError, text)),
            Answer::Dir(_) | Answer::FileReady => {
                return Err(misc("Unexpected answer from the launcher"));
            }
        };
        // The same one until the wallet is unloaded: what the process owes stays with it.
        let witness = Witness::new(client.clone());
        {
            let mut state = lock(&self.state);
            if state.ended {
                client.close();
                return Err(shutting_down());
            }
            state.opening.push((number, witness.clone()));
        }
        self.set_clock(&client);
        let outcome = ask(&client, call, handed.then_some(number));
        lock(&self.state).opening.retain(|(of, _)| *of != number);
        match outcome {
            Some(outcome @ Outcome::Result(_)) => {
                self.insert(name, number, witness);
                Ok(outcome)
            }
            // The process ends with its link.
            Some(outcome) => {
                client.close();
                Ok(outcome)
            }
            None => Err(misc("The wallet process has stopped")),
        }
    }

    /// `unloadwallet` (`core:src/wallet/rpc/wallet.cpp:464-494`): the wallet by path or by parameter, the call to it, and
    /// the end of its entry.
    fn unload(&self, call: WalletCall<'_>) -> Result<Outcome, RpcError> {
        let parameter = {
            let positional = call.prepare()?;
            let name = positional.at(0);
            (!name.is_null()).then(|| name.val_bytes().to_vec())
        };
        // `EnsureUniqueWalletName` (`core:src/wallet/rpc/util.cpp:33-51`), TR-052.
        let name = match (call.caller.wallet, &parameter) {
            (Some(path), Some(parameter)) if path != parameter.as_slice() => {
                return Err(RpcError::new(
                    RpcErrorCode::InvalidParameter,
                    "The RPC endpoint wallet and the wallet name parameter specify different wallets",
                ));
            }
            (Some(path), _) => path,
            (None, Some(parameter)) => parameter.as_slice(),
            (None, None) => {
                return Err(RpcError::new(
                    RpcErrorCode::InvalidParameter,
                    "Either the RPC endpoint wallet or the wallet name parameter must be provided",
                ));
            }
        };
        let entry = self.resolve(Some(name))?;
        let outcome = self.ask(&entry, call, None);
        if matches!(outcome, Outcome::Result(_)) {
            self.remove(entry.number);
            entry.client.close();
        }
        Ok(outcome)
    }

    /// A process runs: the launcher's answer, or with the number 0 a wallet that was opened at startup. The edge's main
    /// thread calls this and what follows.
    pub(crate) fn started(&self, id: u64, wallet: Vec<u8>, client: Client) {
        if id == 0 {
            let number = {
                let mut state = lock(&self.state);
                state.last = state.last.wrapping_add(1);
                state.last
            };
            self.insert(wallet, number, Witness::new(client));
            return;
        }
        self.answer(id, Answer::Started(client));
    }

    /// The launcher could not start a process.
    pub(crate) fn start_failed(&self, id: u64, text: String) {
        self.answer(id, Answer::Failed(text));
    }

    /// The launcher has walked the wallet directory.
    pub(crate) fn dir_answer(&self, id: u64, wallets: Vec<WalletDirEntry>) {
        self.answer(id, Answer::Dir(wallets));
    }

    /// The launcher has handed the process of a call what there is of its path.
    pub(crate) fn file_ready(&self, id: u64) {
        self.answer(id, Answer::FileReady);
    }

    /// A wallet's process ended (LA-206).
    pub(crate) fn gone(&self, wallet: &[u8]) {
        lock(&self.state)
            .loaded
            .retain(|entry| entry.name != wallet);
    }

    fn answer(&self, id: u64, answer: Answer) {
        let sender = lock(&self.state).waiting.remove(&id);
        if let Some(sender) = sender {
            // The caller waits for this, unless its thread died.
            let _ = sender.try_send(answer);
        }
    }

    /// The edge stops: calls that take long are to end, and nothing waits for the launcher any more.
    pub(crate) fn interrupt(&self) {
        let clients: Vec<Client> = {
            let mut state = lock(&self.state);
            state.ended = true;
            state.waiting.clear();
            let loaded = state.loaded.iter().map(|entry| &entry.client);
            let opening = state.opening.iter().map(|(_, witness)| &witness.client);
            loaded.chain(opening).cloned().collect()
        };
        for client in clients {
            client.interrupt();
        }
    }
}

/// The parameters of [`SENT`] after a call that a client made to the node: the ids of the transactions that it brought into
/// the mempool. `None`: that is not known, and a wallet has to look through all of it.
fn sent(method: &str, result: &[u8]) -> Option<Vec<u8>> {
    let txids = match method {
        "sendrawtransaction" => vec![txid(&Value::read(result).ok()?)?],
        // Also of those that were not taken: a wallet looks which are there.
        "submitpackage" => Value::read(result)
            .ok()?
            .find_value("tx-results")
            .values()
            .iter()
            .map(|of| txid(of.find_value("txid")))
            .collect::<Option<_>>()?,
        // These change the chain. What comes back into the mempool with it is the wallet's to find (CS-057).
        "generate"
        | "generateblock"
        | "generatetoaddress"
        | "generatetodescriptor"
        | "invalidateblock"
        | "reconsiderblock"
        | "submitblock" => Vec::new(),
        _ => return None,
    };
    Some(format!("[{}]", txids.join(",")).into_bytes())
}

/// A txid as JSON, if it is one.
fn txid(value: &Value) -> Option<String> {
    let text = value.get_str().ok()?;
    (text.len() == 64 && text.bytes().all(|c| c.is_ascii_hexdigit())).then(|| format!("\"{text}\""))
}

/// A call of the edge's own.
fn own_call(method: &str, params: Vec<u8>) -> Call {
    Call {
        method: method.into(),
        user: Vec::new(),
        peer: None,
        wallet: None,
        file: None,
        params,
    }
}

/// A call to a process, with the number of the file the launcher handed it for the call; `None` when it is gone.
fn ask(client: &Client, call: WalletCall<'_>, file: Option<u64>) -> Option<Outcome> {
    let caller = call.caller;
    let sent = Call {
        method: call.method.name.into(),
        user: caller.user.to_vec(),
        peer: caller.peer.map(Into::into),
        wallet: caller.wallet.map(Into::into),
        file,
        params: call.params,
    };
    match client.call(&sent) {
        Ok(Reply::Result(json)) => Some(Outcome::Result(json)),
        Ok(Reply::Error { code, message }) => Some(Outcome::Error(ErrorObject::new(code, message))),
        Err(CallError::TooLong) => Some(misc("The parameters are too long").into()),
        // A call that is not taken in time is one that has a limit, which this one has not.
        Err(CallError::Gone | CallError::NotTaken) => None,
    }
}

#[cfg(test)]
mod tests {
    use std::num::NonZeroUsize;
    use std::os::unix::net::UnixStream;
    use std::sync::Barrier;
    use std::sync::mpsc::channel;
    use std::thread;

    use rbw_worker::serve;

    use super::*;

    const SHORT: Duration = Duration::from_millis(200);
    /// Far more than any of these takes, and less than [`PATIENCE`].
    const LONG: Duration = Duration::from_secs(20);

    /// The table of an edge whose launcher is gone, with these wallets.
    fn table(patience: Duration, wallets: Vec<(&str, UnixStream)>) -> Wallets {
        let (edge, _) = UnixStream::pair().unwrap();
        let mut table = Wallets::new(Control::new(edge));
        table.patience = patience;
        for (number, (name, stream)) in (1..).zip(wallets) {
            let client = Client::new(stream).unwrap();
            lock(&table.state).loaded.push(Entry {
                name: name.into(),
                number,
                witness: Witness::new(client.clone()),
                client,
                files: Arc::default(),
            });
        }
        table
    }

    /// A process that answers every call by `handler`.
    fn wallet<F>(handler: F) -> UnixStream
    where
        F: Fn(&Call) -> Result<Vec<u8>, RpcError> + Send + Sync + 'static,
    {
        let (edge, wallet) = UnixStream::pair().unwrap();
        thread::spawn(move || serve(&wallet, NonZeroUsize::new(4).unwrap(), &handler));
        edge
    }

    fn mined(table: &Wallets) -> Result<(), ErrorObject> {
        table.observe("generatetoaddress", &Value::array(), b"[]")
    }

    fn is_quiet(table: &Wallets, number: usize) -> bool {
        let owed = Arc::clone(&lock(&table.state).loaded[number].witness.owed);
        !matches!(*lock(&owed), Owed::Nothing)
    }

    /// Each of them hears of it before one of them is waited for.
    #[test]
    fn the_wallets_see_a_call_at_the_same_time() {
        let both = Arc::new(Barrier::new(2));
        let wallets = ["a", "b"].map(|name| {
            let both = Arc::clone(&both);
            let process = wallet(move |_| {
                both.wait();
                Ok(b"null".to_vec())
            });
            (name, process)
        });
        assert_eq!(mined(&table(LONG, wallets.into())), Ok(()));
    }

    /// CS-061: a wallet that says nothing is waited for once, and not again before it has answered.
    #[test]
    fn a_wallet_that_does_not_answer() {
        let (go, gate) = channel::<()>();
        let gate = Mutex::new(gate);
        let heard = Arc::new(Mutex::new(0));
        let hears = Arc::clone(&heard);
        let table = table(
            SHORT,
            vec![
                (
                    "silent",
                    wallet(move |_| {
                        // An error when the test is over.
                        let _ = lock(&gate).recv();
                        Ok(b"null".to_vec())
                    }),
                ),
                (
                    "other",
                    wallet(move |_| {
                        *lock(&hears) += 1;
                        Ok(b"null".to_vec())
                    }),
                ),
            ],
        );
        let began = Instant::now();
        assert_eq!(mined(&table), Err(not_heard()));
        assert!(began.elapsed() >= SHORT);
        assert!(is_quiet(&table, 0) && !is_quiet(&table, 1));
        let mut table = table;
        table.patience = LONG;
        // The other one is waited for as before.
        let began = Instant::now();
        for _ in 0..2 {
            assert_eq!(mined(&table), Err(not_heard()));
        }
        assert!(began.elapsed() < LONG / 2);
        assert_eq!(*lock(&heard), 3);
        // It has answered: it is waited for again, and what it answers counts.
        let owed = Arc::clone(&lock(&table.state).loaded[0].witness.owed);
        for _ in 0..4 {
            go.send(()).unwrap();
        }
        while lock(&owed).is_quiet() {
            thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(mined(&table), Ok(()));
        assert!(!is_quiet(&table, 0));
    }

    /// A process that does not even read, as one that is stopped: once its socket is full it gets no more calls.
    #[test]
    fn a_wallet_that_takes_nothing() {
        let (stream, process) = UnixStream::pair().unwrap();
        let answers = wallet(|_| Ok(b"null".to_vec()));
        // What it costs once is [`TAKEN`], and the other one has the rest.
        let mut table = table(4 * TAKEN, vec![("stopped", stream), ("other", answers)]);
        let client = lock(&table.state).loaded[0].client.clone();
        let own = own_call(SENT, b"[]".to_vec());
        let mut lying = Vec::new();
        while let Ok(pending) = client.begin_within(&own, Duration::from_millis(20)) {
            lying.push(pending);
        }
        assert_eq!(mined(&table), Err(not_heard()));
        assert!(is_quiet(&table, 0) && !is_quiet(&table, 1));
        // The next one does not even wait for that.
        table.patience = LONG;
        let began = Instant::now();
        assert_eq!(mined(&table), Err(not_heard()));
        assert!(began.elapsed() < TAKEN);
        // It goes on, and is waited for again.
        thread::spawn(move || {
            serve(&process, NonZeroUsize::MIN, &|_: &Call| {
                Ok::<_, RpcError>(b"null".to_vec())
            })
        });
        for pending in lying {
            pending.wait().unwrap();
        }
        assert_eq!(mined(&table), Ok(()));
        assert!(!is_quiet(&table, 0));
    }

    /// The error is the first wallet's, also when that of a later one is known before.
    #[test]
    fn the_first_wallets_error() {
        let (stream, _process) = UnixStream::pair().unwrap();
        let refuses = wallet(|_| Err(RpcError::new(RpcErrorCode::InWarmup, "behind")));
        let table = table(SHORT, vec![("behind", refuses), ("silent", stream)]);
        let behind = ErrorObject::new(RpcErrorCode::InWarmup.code(), "behind");
        // The second time it is known at once that the other one does not answer.
        for _ in 0..2 {
            assert_eq!(mined(&table), Err(behind.clone()));
            assert!(is_quiet(&table, 1));
        }
        lock(&table.state).loaded.remove(0);
        assert_eq!(mined(&table), Err(not_heard()));
    }

    /// A process that has no wallet yet, and does not answer: it is waited for once, too.
    #[test]
    fn a_process_that_opens_a_wallet_and_does_not_answer() {
        let (stream, _process) = UnixStream::pair().unwrap();
        let mut table = table(SHORT, Vec::new());
        let witness = Witness::new(Client::new(stream).unwrap());
        lock(&table.state).opening.push((1, witness));
        let clock = |table: &Wallets| table.observe(SET_MOCK_TIME, &Value::array(), b"null");
        assert_eq!(clock(&table), Err(not_heard()));
        table.patience = LONG;
        let began = Instant::now();
        assert_eq!(clock(&table), Err(not_heard()));
        assert!(began.elapsed() < LONG / 2);
        // Of what changes no clock it is not told.
        assert_eq!(mined(&table), Ok(()));
    }

    /// One whose process has ended has nothing to be told.
    #[test]
    fn a_wallet_that_is_gone() {
        let (stream, process) = UnixStream::pair().unwrap();
        drop(process);
        let refuses = wallet(|_| Err(RpcError::new(RpcErrorCode::InWarmup, "behind")));
        let table = table(LONG, vec![("gone", stream), ("behind", refuses)]);
        let told = mined(&table).unwrap_err();
        let expected = ErrorObject::new(RpcErrorCode::InWarmup.code(), "behind");
        assert_eq!(told, expected);
    }
}
