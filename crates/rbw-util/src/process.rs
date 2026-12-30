//! The life of the process: hello, configuration, the links to the edge, to `rbw-chain` and, with `-signer`, to the launcher, and
//! the calls until it is told to stop.

use std::fmt::Display;
use std::net::Shutdown;
use std::num::NonZeroUsize;
use std::os::unix::net::UnixStream;
use std::process::ExitCode;
use std::thread;

use rbw_chainlink::ChainClient;
use rbw_ipc::child::{
    CATEGORY_ALL, control_channel, install_panic_hook, own_error, write_log_line,
};
use rbw_ipc::{Hello, LinkReader, MAX_FRAME_LEN, Message, RecvError, Role, write_to_launcher};
use rbw_keys::AddressParams;
use rbw_signerlink::SignerClient;
use rbw_worker::serve;

use crate::rpc::Util;

/// The name this process's own log lines carry.
const PROGRAM: &str = "rbw-util";

/// Runs the process with standard input as its control channel, and gives its exit status: success after
/// `shutdown` or the end of the channel, failure otherwise.
///
/// `build` is this build's identity for the `hello` exchange (`rbw_ipc::BUILD_IDENTITY`).
pub fn run(build: &str) -> ExitCode {
    install_panic_hook(PROGRAM);
    match run_until_told(build) {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            own_error(PROGRAM, &message);
            ExitCode::FAILURE
        }
    }
}

fn channel_fault(error: &dyn Display) -> String {
    format!("control channel: {error}")
}

fn unexpected(message: &Message) -> String {
    channel_fault(&format_args!("unexpected {}", message.tag()))
}

/// The end of the control channel means that the launcher is gone, and is handled as `shutdown` (SE-018).
fn told_to_stop(read: Result<Message, RecvError>) -> Result<(), String> {
    match read {
        Ok(Message::Shutdown) | Err(RecvError::Closed) => Ok(()),
        Ok(other) => Err(unexpected(&other)),
        Err(error) => Err(error.to_string()),
    }
}

/// Gives up what this process does not need (`spec/06-security.md` §7), before any thread is started: no exec,
/// no socket of its own, no file at all, and no access to any other process. A kernel without Landlock is said
/// so and the process goes on; anything else fails. Everything this process needs arrives on descriptors it
/// inherited.
fn confine() -> Result<(), String> {
    let confinement = rbw_sandbox::confine_util().map_err(|e| format!("confinement: {e}"))?;
    for outcome in [confinement.calls, confinement.domain]
        .into_iter()
        .chain(confinement.paths)
    {
        if let rbw_sandbox::Outcome::Unavailable(why) = outcome {
            write_log_line(
                CATEGORY_ALL,
                "warning",
                format!("rbw-util: not fully confined: {why}").as_bytes(),
            );
        }
    }
    Ok(())
}

fn run_until_told(build: &str) -> Result<(), String> {
    let channel = control_channel().map_err(|e| channel_fault(&e))?;
    let reading = channel.try_clone().map_err(|e| channel_fault(&e))?;
    let mut reader = LinkReader::new(reading, MAX_FRAME_LEN);
    let mut next = || reader.read_message(None);

    // The launcher speaks first (SE-018); its hello is checked before anything is sent.
    match next().map_err(|e| e.to_string())?.0 {
        Message::Hello(hello) => hello
            .check(Role::Launcher, build)
            .map_err(|e| channel_fault(&e))?,
        other => return Err(unexpected(&other)),
    }
    write_to_launcher(&channel, &Message::Hello(Hello::new(Role::Util, build)))
        .map_err(|e| e.to_string())?;
    let config = match next() {
        Ok((Message::UtilConfig(config), _)) => config,
        other => return told_to_stop(other.map(|(message, _)| message)),
    };
    // Confine before any thread exists and before anything but inherited fds is used (`spec/06-security.md` §7).
    confine()?;
    let params = AddressParams::by_chain_name(config.chain.name())
        .ok_or_else(|| channel_fault(&"a chain without address parameters"))?;
    let mut link_to = |role: Role| -> Result<Option<UnixStream>, String> {
        match next() {
            Ok((Message::WorkerLink { peer }, Some(link))) if peer == role => {
                Ok(Some(UnixStream::from(link)))
            }
            other => told_to_stop(other.map(|(message, _)| message)).map(|()| None),
        }
    };
    let Some(link) = link_to(Role::Edge)? else {
        return Ok(());
    };
    let Some(chain) = link_to(Role::Chain)? else {
        return Ok(());
    };
    let chain = ChainClient::new(chain).map_err(|e| format!("link to rbw-chain: {e}"))?;
    // A scan of the chain takes as long as it takes, and nobody waits for what this process has in its hands.
    let mut util = Util::new(params, chain.at_length(), config.tx_index);
    if config.signer {
        let Some(signer) = link_to(Role::Launcher)? else {
            return Ok(());
        };
        util = util.with_signer(Box::new(SignerClient::new(signer)));
    }

    let threads = usize::try_from(config.threads)
        .ok()
        .and_then(NonZeroUsize::new)
        .unwrap_or(NonZeroUsize::MIN);
    let ending = link.try_clone().map_err(|e| e.to_string())?;
    let control = thread::Builder::new()
        .name("rbw-util-control".into())
        .spawn(move || {
            let told = told_to_stop(reader.read_message(None).map(|(message, _)| message));
            // No more calls are read; those that run are finished and answered.
            let _ = ending.shutdown(Shutdown::Read);
            told
        })
        .map_err(|e| format!("cannot start a thread: {e}"))?;
    serve(&link, threads, &util).map_err(|e| format!("link to the edge: {e}"))?;
    // The edge is gone, which is the launcher's affair: it stops this process next, or has.
    control
        .join()
        .unwrap_or_else(|_| Err("the control thread failed".into()))
}
