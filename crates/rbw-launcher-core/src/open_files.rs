//! The limit on open files (`spec/07-launcher.md` LA-050).
//!
//! Core counts the files its start will need, a connection each for the most part, and raises the process's limit to
//! that number (`core:src/init.cpp:1090-1136`). Here the connections are held by the processes the launcher starts, the
//! peers by the node and the clients of the RPC server by the edge. They inherit the launcher's limit.

use rbw_args::{ArgsError, ArgsManager};
use rustix::process::{Resource, Rlimit, getrlimit, setrlimit};

use crate::edge_config::DEFAULT_MAX_HTTP_CONNECTIONS;

/// What Core sets aside for its databases, and one for a message capture (`core:src/init.cpp:182-185`,
/// `core:src/net.h:95`).
const MIN_CORE_FDS: i64 = 151;
/// `core:src/net.h:71`.
const MAX_ADDNODE_CONNECTIONS: i64 = 8;
/// `core:src/net.h:77`.
const MAX_PRIVATE_BROADCAST_CONNECTIONS: i64 = 64;
/// The default of `-maxconnections`, and the most Core takes (`core:src/net.h:81-83`, `core:src/init.cpp:1067-1070`).
const DEFAULT_MAX_PEER_CONNECTIONS: i32 = 200;
const MAX_PEER_CONNECTIONS: i32 = 2000;

/// What the limit on open files makes of the start.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OpenFiles {
    /// There are enough for what was asked.
    Enough,
    /// There are enough for a start with `left` connections to peers instead of `asked`.
    Reduced {
        /// `-maxconnections`, at most 2000.
        asked: i32,
        /// What is left for them.
        left: i32,
    },
    /// Core's error: the start ends.
    TooFew(Vec<u8>),
}

/// Core's count of the files the options need, against what `raise` answers for it: the limit that holds once it was
/// asked for that many. Called when `-maxconnections` and `-rpcmaxconnections` have passed their own checks.
pub fn check_open_files(
    args: &ArgsManager,
    raise: impl FnOnce(i32) -> i32,
) -> Result<OpenFiles, ArgsError> {
    let count = |option: &str| -> Result<i64, ArgsError> {
        Ok(i64::try_from(args.get_args(option)?.len()).unwrap_or(i64::MAX))
    };
    let p2p_binds = count("-bind")?.saturating_add(count("-whitebind")?).max(1);
    let peers = args
        .get_arg_as_or::<i32>("-maxconnections", DEFAULT_MAX_PEER_CONNECTIONS)?
        .clamp(0, MAX_PEER_CONNECTIONS);
    let private = if args.get_bool_arg_or("-privatebroadcast", false)? {
        MAX_PRIVATE_BROADCAST_CONNECTIONS
    } else {
        0
    };
    let (rpc_binds, rpc_clients) = if args.get_bool_arg_or("-server", false)? {
        let clients =
            args.get_arg_as_or::<i32>("-rpcmaxconnections", DEFAULT_MAX_HTTP_CONNECTIONS)?;
        (count("-rpcbind")?.max(2), clients)
    } else {
        (0, 0)
    };

    let least = [
        MAX_ADDNODE_CONNECTIONS,
        p2p_binds,
        rpc_binds,
        i64::from(rpc_clients),
    ]
    .into_iter()
    .fold(MIN_CORE_FDS, i64::saturating_add);
    let total = least
        .saturating_add(i64::from(peers))
        .saturating_add(private);
    let Ok(wanted) = i32::try_from(total) else {
        return Ok(OpenFiles::TooFew(
            b"Too many file descriptors requested. Try lower values for -rpcmaxconnections or -maxconnections, or fewer settings of -rpcbind, -bind and -whitebind"
                .to_vec(),
        ));
    };

    let available = raise(wanted);
    let spare = i64::from(available).saturating_sub(least);
    if spare < 0 {
        return Ok(OpenFiles::TooFew(
            format!(
                "Not enough file descriptors available. {available} available, {least} required."
            )
            .into_bytes(),
        ));
    }
    if available < wanted && rpc_clients > DEFAULT_MAX_HTTP_CONNECTIONS {
        return Ok(OpenFiles::TooFew(
            format!(
                "Not enough file descriptors available. Try reducing -rpcmaxconnections or using the default value of {DEFAULT_MAX_HTTP_CONNECTIONS}"
            )
            .into_bytes(),
        ));
    }
    // More than any number of peers that can be asked for is as good as that number.
    let left = i32::try_from(spare).unwrap_or(i32::MAX).min(peers);
    Ok(if left < peers {
        OpenFiles::Reduced { asked: peers, left }
    } else {
        OpenFiles::Enough
    })
}

/// Raises this process's limit on open files to `wanted` if it is lower, as far as the machine lets it, and gives the
/// limit that holds then.
///
/// Port of `RaiseFileDescriptorLimit` (`core:src/util/fs_helpers.cpp:159-190`).
pub(crate) fn raise_open_file_limit(wanted: i32) -> i32 {
    let limit = getrlimit(Resource::Nofile);
    let wanted = u64::try_from(wanted).unwrap_or(0);
    let mut soft = limit.current;
    if let Some(current) = soft
        && current < wanted
    {
        let raised = limit.maximum.map_or(wanted, |hard| wanted.min(hard));
        if raised != current {
            let new = Rlimit {
                current: Some(raised),
                maximum: limit.maximum,
            };
            // As in Core, what counts is the limit afterwards.
            let _ = setrlimit(Resource::Nofile, new);
            soft = getrlimit(Resource::Nofile).current;
        }
    }
    // No limit, or one beyond the type, is the most the type holds.
    soft.and_then(|soft| i32::try_from(soft).ok())
        .unwrap_or(i32::MAX)
}
