//! The loaded wallets and the calls to their processes (`docs/m1-plan.md` section 1; `spec/01-transport.md` TR-050 to
//! TR-054, `spec/07-launcher.md` LA-203). The edge knows the names of the wallets and nothing else of them.
//!
//! A call to a wallet goes to its process as the client wrote it. Four methods are more than that: `createwallet`,
//! `loadwallet` and `restorewallet` need a process first, which the launcher starts, and after `unloadwallet` the wallet is
//! gone from the table. What the edge reads of their parameters is the wallet's name.

use std::borrow::Cow;
use std::collections::HashMap;
use std::sync::Mutex;
use std::sync::mpsc::{SyncSender, sync_channel};

use rbw_ipc::{Message, WalletDirEntry, WalletPurpose};
use rbw_json::Value;
use rbw_rpc_model::{Method, RpcError, RpcErrorCode};
use rbw_worker::{Call, CallError, Client, Reply, WALLET_METHODS};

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
/// A wallet is told everything up to the node's state of now, the whole mempool too (CS-061, CS-062).
const SYNC: &str = "syncwithvalidationinterfacequeue";

/// Whether a method of the wallet's category is built.
pub(crate) fn built(method: &Method) -> bool {
    OWN_METHODS.contains(&method.name) || WALLET_METHODS.contains(&method.name)
}

/// What the launcher answers to a request of the edge's.
#[derive(Debug)]
enum Answer {
    Started(Client),
    Failed(String),
    Dir(Vec<WalletDirEntry>),
}

/// One loaded wallet.
#[derive(Debug, Clone)]
struct Entry {
    name: Vec<u8>,
    /// Which process it is: a wallet can be unloaded and loaded again.
    number: u64,
    client: Client,
}

#[derive(Debug, Default)]
struct State {
    /// In the order they were loaded, which is the order of `context.wallets` in Core.
    loaded: Vec<Entry>,
    /// The last number given to a request or a process.
    last: u64,
    /// Processes that have a `createwallet` or a `loadwallet`, and no wallet yet.
    opening: Vec<(u64, Client)>,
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
    state: Mutex<State>,
}

fn not_loaded() -> RpcError {
    RpcError::new(RpcErrorCode::WalletNotFound, NOT_LOADED)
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
            _ => match self.resolve(call.caller.wallet) {
                Ok(entry) => Ok(self.ask(&entry, call)),
                // Core's rules for arguments come before the wallet is looked for.
                Err(error) => Err(call.prepare().err().unwrap_or(error)),
            },
        };
        answered.unwrap_or_else(Into::into)
    }

    /// What every wallet does before the client has the node's answer to a call that changes what a wallet sees, or its
    /// clock: CS-061, CS-062, CS-090. The error is the first wallet's that has one.
    pub(crate) fn observe(&self, method: &str, positional: &Value) -> Result<(), ErrorObject> {
        let clock = method == SET_MOCK_TIME || method == MOCK_SCHEDULER;
        let params = if clock {
            positional.write()
        } else {
            b"[]".to_vec()
        };
        let clients: Vec<Client> = {
            let mut state = lock(&self.state);
            if method == SET_MOCK_TIME {
                state.mock_time = Some(params.clone());
            }
            let loaded = state.loaded.iter().map(|entry| &entry.client);
            // A wallet that is being opened reads the chain of itself, and may take long.
            let opening = state.opening.iter().filter(|_| clock);
            let opening = opening.map(|(_, client)| client);
            loaded.chain(opening).cloned().collect()
        };
        let mut outcome = Ok(());
        for client in clients {
            let own = own_call(if clock { method } else { SYNC }, params.clone());
            // One that is gone has nothing to be told.
            if let Ok(Reply::Error { code, message }) = client.call(&own)
                && outcome.is_ok()
            {
                outcome = Err(ErrorObject::new(code, message));
            }
        }
        outcome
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
    fn ask(&self, entry: &Entry, call: WalletCall<'_>) -> Outcome {
        let outcome = ask(&entry.client, call);
        outcome.unwrap_or_else(|| {
            self.remove(entry.number);
            not_loaded().into()
        })
    }

    fn remove(&self, number: u64) {
        lock(&self.state)
            .loaded
            .retain(|entry| entry.number != number);
    }

    fn insert(&self, name: Vec<u8>, number: u64, client: Client) {
        let mut state = lock(&self.state);
        state.loaded.push(Entry {
            name,
            number,
            client,
        });
    }

    /// Asks the launcher and waits for its answer; `message` makes the question with its number.
    fn request(&self, message: impl FnOnce(u64) -> Message) -> Result<(u64, Answer), RpcError> {
        let (sender, receiver) = sync_channel(1);
        let id = {
            let mut state = lock(&self.state);
            if state.ended {
                return Err(shutting_down());
            }
            state.last = state.last.wrapping_add(1);
            let id = state.last;
            state.waiting.insert(id, sender);
            id
        };
        if self.control.send(&message(id)).is_err() {
            lock(&self.state).waiting.remove(&id);
            return Err(shutting_down());
        }
        let answer = receiver.recv().map_err(|_| shutting_down())?;
        Ok((id, answer))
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
            Answer::Started(_) => return Err(misc("Unexpected answer from the launcher")),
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
    /// (`core:src/wallet/rpc/backup.cpp:624-651`): a process for the wallet, and then the call to it.
    fn open(&self, call: WalletCall<'_>, purpose: WalletPurpose) -> Result<Outcome, RpcError> {
        let name = call.prepare()?.at(0).val_bytes().to_vec();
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
        })?;
        let client = match answer {
            Answer::Started(client) => client,
            // As for a wallet that cannot be loaded (`core:src/wallet/rpc/util.cpp`, `HandleWalletError`).
            Answer::Failed(text) => return Err(RpcError::new(RpcErrorCode::WalletError, text)),
            Answer::Dir(_) => return Err(misc("Unexpected answer from the launcher")),
        };
        {
            let mut state = lock(&self.state);
            if state.ended {
                client.close();
                return Err(shutting_down());
            }
            state.opening.push((number, client.clone()));
        }
        self.set_clock(&client);
        let outcome = ask(&client, call);
        lock(&self.state).opening.retain(|(of, _)| *of != number);
        match outcome {
            Some(outcome @ Outcome::Result(_)) => {
                self.insert(name, number, client);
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
        let outcome = self.ask(&entry, call);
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
            self.insert(wallet, number, client);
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
            let opening = state.opening.iter().map(|(_, client)| client);
            loaded.chain(opening).cloned().collect()
        };
        for client in clients {
            client.interrupt();
        }
    }
}

/// A call of the edge's own.
fn own_call(method: &str, params: Vec<u8>) -> Call {
    Call {
        method: method.into(),
        user: Vec::new(),
        peer: None,
        wallet: None,
        params,
    }
}

/// A call to a process; `None` when it is gone.
fn ask(client: &Client, call: WalletCall<'_>) -> Option<Outcome> {
    let caller = call.caller;
    let sent = Call {
        method: call.method.name.into(),
        user: caller.user.to_vec(),
        peer: caller.peer.map(Into::into),
        wallet: caller.wallet.map(Into::into),
        params: call.params,
    };
    match client.call(&sent) {
        Ok(Reply::Result(json)) => Some(Outcome::Result(json)),
        Ok(Reply::Error { code, message }) => Some(Outcome::Error(ErrorObject::new(code, message))),
        Err(CallError::TooLong) => Some(misc("The parameters are too long").into()),
        Err(CallError::Gone) => None,
    }
}
