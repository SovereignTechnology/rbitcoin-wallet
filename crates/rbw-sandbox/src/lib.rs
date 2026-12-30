//! What a process of ours gives up, once and early in its life (`spec/06-security.md` §7):
//!
//! - [`keep_descriptors`]: what it was started with beyond its standard three descriptors goes to no child of its own;
//! - [`harden`]: no new privileges, not dumpable, no core file;
//! - [`deny_calls`]: a seccomp filter that answers the listed system calls with `EPERM`, some of them only for certain
//!   arguments, and one as if the kernel did not have it, and kills the process for a call made under another
//!   architecture or through the x32 ABI, either of which would pass a list of numbers by;
//! - [`scope_process`]: a Landlock domain without path rules, so that the process can no longer trace, or read through
//!   `/proc`, any process outside it, and where the kernel has the scopes, nor signal one;
//! - [`restrict_paths`]: Landlock, so that the filesystem can be reached only beneath the paths given;
//! - [`NodeAccess`]: what of the network the edge and the chain are left with, which is the way to the node;
//! - [`LockedBytes`]: a buffer for a secret, locked into memory with `mlock` when the kernel allows it (best effort),
//!   overwritten and unmapped when dropped.
//!
//! [`confine_wallet_process`] is the wallet process's policy, all of it, as `rbw-walletd` applies it.
//!
//! No new privileges, the seccomp filter and a Landlock domain are for good: nothing in the process can undo them, and
//! every thread and child made afterwards has them. Not dumpable and the core limit protect the process from others, and
//! the process itself could set them back (`prctl` and `setrlimit` are not denied); a process that has been taken over
//! gains nothing by that. The seccomp filter is put on every thread of the process at once. Landlock is put on the
//! calling thread only, so a process applies it while it has one thread ([`single_threaded`]).
//!
//! A kernel built without seccomp, or without Landlock or with it switched off, gives [`Outcome::Unavailable`], which
//! the process logs and goes on with (`docs/m0-plan.md` E8). Any other failure is an error, and the process must not go
//! on half confined: that includes an architecture without a filter here, a kernel too old to kill a process from a
//! filter, and a filter of an outer sandbox that refuses the calls.
//!
//! This is the one crate of the workspace where unsafe code is allowed (SE-050). Each unsafe block is one call into the
//! C library, and says why it is sound.

use std::fs::File;
use std::io;
use std::mem::size_of;
use std::net::SocketAddr;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

use libc::{c_long, c_ulong, sock_filter};

mod locked;

pub use locked::LockedBytes;

/// What the kernel did with a request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// Applied. The text says what, for a log line.
    Applied(String),
    /// The kernel has no such mechanism, or it is switched off. The text says which.
    Unavailable(String),
}

/// Whether the process has one thread.
pub fn single_threaded() -> io::Result<bool> {
    Ok(std::fs::read_dir("/proc/self/task")?.count() == 1)
}

/// Marks every open descriptor beyond the standard three close-on-exec, so that no program that this process starts gets
/// one that somebody has left open for it: a terminal, a service manager and a CI runner do. What the process opens
/// afterwards is not touched.
///
/// Where one call for all of them is not to be had (Linux before 5.11, or an outer sandbox that refuses it), they are
/// marked one by one, as `/proc` lists them. An error means that some may be unmarked, and the process must not start
/// others then.
pub fn keep_descriptors() -> io::Result<()> {
    const FIRST: RawFd = 3;
    // SAFETY: close_range takes integers only. With CLOSE_RANGE_CLOEXEC it closes nothing, so every descriptor stays its
    // owner's.
    let set = unsafe {
        libc::syscall(
            libc::SYS_close_range,
            FIRST,
            libc::c_uint::MAX,
            libc::CLOSE_RANGE_CLOEXEC,
        )
    };
    if set == 0 {
        return Ok(());
    }
    for entry in std::fs::read_dir("/proc/self/fd")? {
        let name = entry?.file_name();
        let number = name.to_str().and_then(|name| name.parse::<RawFd>().ok());
        let Some(number) = number.filter(|number| *number >= FIRST) else {
            continue;
        };
        // SAFETY: F_SETFD takes integers only. It closes nothing here, so the descriptor stays its owner's.
        let marked = unsafe { libc::fcntl(number, libc::F_SETFD, libc::FD_CLOEXEC) };
        if marked == -1 {
            let error = io::Error::last_os_error();
            // Closed since it was listed.
            if error.raw_os_error() != Some(libc::EBADF) {
                return Err(error);
            }
        }
    }
    Ok(())
}

/// No new privileges, not dumpable, no core file. Not dumpable also keeps processes of the same user from reading the
/// process's memory, descriptors and environment through `/proc` and from attaching to it.
pub fn harden() -> io::Result<()> {
    no_new_privs()?;
    // SAFETY: PR_SET_DUMPABLE takes integers only and touches no memory of ours.
    let set = unsafe {
        libc::prctl(
            libc::PR_SET_DUMPABLE,
            0 as c_ulong,
            0 as c_ulong,
            0 as c_ulong,
            0 as c_ulong,
        )
    };
    if set != 0 {
        return Err(io::Error::last_os_error());
    }
    let none = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `none` is a valid `rlimit` that outlives the call, which only reads it.
    if unsafe { libc::setrlimit(libc::RLIMIT_CORE, &none) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn no_new_privs() -> io::Result<()> {
    // SAFETY: PR_SET_NO_NEW_PRIVS takes integers only and touches no memory of ours.
    let set = unsafe {
        libc::prctl(
            libc::PR_SET_NO_NEW_PRIVS,
            1 as c_ulong,
            0 as c_ulong,
            0 as c_ulong,
            0 as c_ulong,
        )
    };
    if set != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

// -- seccomp -------------------------------------------------------------------------------------------------------

/// What the filter does with a listed call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Rule {
    /// `EPERM`, always.
    Deny,
    /// `EPERM` unless the first argument is this process's own id: `tgkill` on a thread of its own.
    OwnProcessOnly,
    /// `EPERM` when the second argument is one of these commands, compared on its low 32 bits, which are all the
    /// kernel reads of it.
    DenyCommands(&'static [u32]),
    /// `EPERM` when the argument has one bit of `denied`, or none of `needed` where that is not 0; compared on its low 32
    /// bits, which are all the kernel reads of it.
    Flags {
        /// Which argument holds the flags, counted from 0.
        argument: u32,
        /// The bits that are refused.
        denied: u32,
        /// The bits of which one must be set; 0 asks for none.
        needed: u32,
    },
    /// `socket`: `EPERM` for every kind of socket but this one.
    Sockets(Sockets),
    /// `ENOSYS`, always, as from a kernel that does not have the call.
    Missing,
}

/// The one kind of socket that a process may make.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Sockets {
    /// Unix stream sockets. One for datagrams would reach the system's log and whoever else takes them by a path.
    Unix,
    /// TCP over IPv4. Its protocol is TCP by name or by default: MPTCP is a stream too, and Landlock's rule for TCP
    /// connections does not see it.
    Tcp4,
    /// The same over IPv6.
    Tcp6,
}

/// A system call: its name, its number on this architecture, and what the filter does with it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Syscall {
    /// The name, as in `syscalls(2)`.
    pub name: &'static str,
    /// The number.
    pub number: c_long,
    /// What the filter does with it.
    pub rule: Rule,
}

const fn deny(name: &'static str, number: c_long) -> Syscall {
    Syscall {
        name,
        number,
        rule: Rule::Deny,
    }
}

/// `fcntl`'s commands that make the process's own descriptor signal another process (`linux/fcntl.h`): `F_SETOWN`,
/// `F_SETOWN_EX`.
const FCNTL_SET_OWNER: &[u32] = &[8, 15];
/// `ioctl`'s commands that do the same for a socket (`asm-generic/sockios.h`): `FIOSETOWN`, `SIOCSPGRP`.
const IOCTL_SET_OWNER: &[u32] = &[0x8901, 0x8902];
/// `clone`'s flags that make a namespace (`linux/sched.h`). `CLONE_NEWTIME` is not one of them: in `clone` its bit belongs to
/// the signal in the lowest byte, and only `unshare` and `clone3` take it.
const CLONE_NAMESPACES: u32 = (libc::CLONE_NEWNS
    | libc::CLONE_NEWCGROUP
    | libc::CLONE_NEWUTS
    | libc::CLONE_NEWIPC
    | libc::CLONE_NEWUSER
    | libc::CLONE_NEWPID
    | libc::CLONE_NEWNET)
    .cast_unsigned();

/// `clone` makes threads: no namespace, and no process. A second process would keep every descriptor of the first, its
/// standard error among them, whose end the launcher waits for when the first is gone.
const CLONE: Syscall = Syscall {
    name: "clone",
    number: libc::SYS_clone,
    rule: Rule::Flags {
        argument: 0,
        denied: CLONE_NAMESPACES,
        needed: libc::CLONE_THREAD.cast_unsigned(),
    },
};
/// `fork` and `vfork` make a process. Only x86_64 has them: elsewhere the C library asks `clone`.
#[cfg(target_arch = "x86_64")]
const FORK: Syscall = deny("fork", libc::SYS_fork);
#[cfg(target_arch = "x86_64")]
const VFORK: Syscall = deny("vfork", libc::SYS_vfork);
/// `clone3` has its flags behind a pointer, which no filter follows. The C library makes threads with `clone` where there is
/// no `clone3`.
const CLONE3: Syscall = Syscall {
    name: "clone3",
    number: libc::SYS_clone3,
    rule: Rule::Missing,
};

/// `MSG_FASTOPEN` makes a connection with the first bytes that are sent, for which not every kernel asks Landlock.
const fn no_fast_open(name: &'static str, number: c_long, argument: u32) -> Syscall {
    Syscall {
        name,
        number,
        rule: Rule::Flags {
            argument,
            denied: libc::MSG_FASTOPEN.cast_unsigned(),
            needed: 0,
        },
    }
}
const SENDTO: Syscall = no_fast_open("sendto", libc::SYS_sendto, 3);
const SENDMSG: Syscall = no_fast_open("sendmsg", libc::SYS_sendmsg, 2);
const SENDMMSG: Syscall = no_fast_open("sendmmsg", libc::SYS_sendmmsg, 3);

/// What a wallet process gives up (`spec/06-security.md` §7): running a program; making another process; making a socket;
/// reaching another process by tracing it, through its memory, by taking its descriptors, or with a signal, sent or asked for through a
/// descriptor; io_uring, whose operations no seccomp filter sees; and the kernel's state shared with the user's other
/// processes or with the kernel itself: keyrings, new namespaces, BPF programs, performance counters and userfaultfd.
/// `clone` stays for making threads, and `tgkill` for the process's own, because `abort` signals its own thread with it.
/// Reaching another process through `/proc` is [`scope_process`]'s.
pub const WALLET_DENIED: &[Syscall] = &[
    deny("execve", libc::SYS_execve),
    deny("execveat", libc::SYS_execveat),
    deny("socket", libc::SYS_socket),
    deny("socketpair", libc::SYS_socketpair),
    deny("ptrace", libc::SYS_ptrace),
    deny("process_vm_readv", libc::SYS_process_vm_readv),
    deny("process_vm_writev", libc::SYS_process_vm_writev),
    deny("pidfd_open", libc::SYS_pidfd_open),
    deny("pidfd_getfd", libc::SYS_pidfd_getfd),
    deny("pidfd_send_signal", libc::SYS_pidfd_send_signal),
    deny("kill", libc::SYS_kill),
    deny("tkill", libc::SYS_tkill),
    deny("rt_sigqueueinfo", libc::SYS_rt_sigqueueinfo),
    deny("rt_tgsigqueueinfo", libc::SYS_rt_tgsigqueueinfo),
    deny("io_uring_setup", libc::SYS_io_uring_setup),
    deny("io_uring_enter", libc::SYS_io_uring_enter),
    deny("io_uring_register", libc::SYS_io_uring_register),
    deny("keyctl", libc::SYS_keyctl),
    deny("add_key", libc::SYS_add_key),
    deny("request_key", libc::SYS_request_key),
    deny("unshare", libc::SYS_unshare),
    deny("setns", libc::SYS_setns),
    CLONE,
    CLONE3,
    #[cfg(target_arch = "x86_64")]
    FORK,
    #[cfg(target_arch = "x86_64")]
    VFORK,
    deny("bpf", libc::SYS_bpf),
    deny("perf_event_open", libc::SYS_perf_event_open),
    deny("userfaultfd", libc::SYS_userfaultfd),
    Syscall {
        name: "tgkill",
        number: libc::SYS_tgkill,
        rule: Rule::OwnProcessOnly,
    },
    Syscall {
        name: "fcntl",
        number: libc::SYS_fcntl,
        rule: Rule::DenyCommands(FCNTL_SET_OWNER),
    },
    Syscall {
        name: "ioctl",
        number: libc::SYS_ioctl,
        rule: Rule::DenyCommands(IOCTL_SET_OWNER),
    },
];

/// The architecture a call is made under, in the filter's terms (`linux/audit.h`: the ELF machine, 64-bit,
/// little-endian).
#[cfg(target_arch = "x86_64")]
const AUDIT_ARCH: Option<u32> = Some(0xC000_003E);
#[cfg(target_arch = "aarch64")]
const AUDIT_ARCH: Option<u32> = Some(0xC000_00B7);
#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
const AUDIT_ARCH: Option<u32> = None;

/// On x86_64, a number with this bit set is an x32 call, made under the x86_64 architecture
/// (`asm/unistd.h`, `__X32_SYSCALL_BIT`).
const X32_BIT: u32 = 0x4000_0000;

/// Where `seccomp_data` holds the call's number and its architecture.
const OFFSET_NR: u32 = 0;
const OFFSET_ARCH: u32 = 4;

/// Where it holds the low 32 bits of an argument, counted from 0 (both architectures here are little-endian).
const fn offset_of(argument: u32) -> u32 {
    16 + 8 * argument
}

/// `socket`'s arguments as the filter compares them.
const AF_UNIX: u32 = libc::AF_UNIX.cast_unsigned();
const AF_INET: u32 = libc::AF_INET.cast_unsigned();
const AF_INET6: u32 = libc::AF_INET6.cast_unsigned();
const SOCK_STREAM: u32 = libc::SOCK_STREAM.cast_unsigned();
const IPPROTO_TCP: u32 = libc::IPPROTO_TCP.cast_unsigned();

/// `SECCOMP_GET_ACTION_AVAIL` (`linux/seccomp.h`).
const SECCOMP_GET_ACTION_AVAIL: c_ulong = 2;

fn statement(code: u32, k: u32) -> sock_filter {
    jump(code, k, 0, 0)
}

fn jump(code: u32, k: u32, jt: u8, jf: u8) -> sock_filter {
    sock_filter {
        // Every code is below 0x100.
        code: u16::try_from(code).unwrap_or(u16::MAX),
        jt,
        jf,
        k,
    }
}

/// The filter for a process whose id is `own`: another architecture or an x32 call kills the process, a listed call
/// gets what its rule says, any other call is allowed. `None` for an architecture without a filter here, or a
/// list longer than a jump can pass.
///
/// The program: the architecture and x32 checks; one comparison per listed call; ALLOW; EPERM; then, for each call
/// whose rule reads an argument, a block that loads it and ends in its own ALLOW and EPERM, since a filter only jumps
/// forward, and for one that is missing its ENOSYS.
pub fn filter(calls: &[Syscall], own: u32) -> Option<Vec<sock_filter>> {
    use libc::{BPF_ABS, BPF_JEQ, BPF_JGE, BPF_JMP, BPF_JSET, BPF_K, BPF_LD, BPF_RET, BPF_W};
    let arch = AUDIT_ARCH?;
    let kill = libc::SECCOMP_RET_KILL_PROCESS;
    let allow = libc::SECCOMP_RET_ALLOW;
    let eperm = libc::SECCOMP_RET_ERRNO | u32::try_from(libc::EPERM).ok()?;
    let enosys = libc::SECCOMP_RET_ERRNO | u32::try_from(libc::ENOSYS).ok()?;
    let load = |offset| statement(BPF_LD | BPF_W | BPF_ABS, offset);
    let ret = |action| statement(BPF_RET | BPF_K, action);
    let mut program = vec![
        load(OFFSET_ARCH),
        jump(BPF_JMP | BPF_JEQ | BPF_K, arch, 1, 0),
        ret(kill),
        load(OFFSET_NR),
    ];
    if cfg!(target_arch = "x86_64") {
        program.push(jump(BPF_JMP | BPF_JGE | BPF_K, X32_BIT, 0, 1));
        program.push(ret(kill));
    }
    let first = program.len();
    let denied_at = first + calls.len() + 1;
    let mut blocks = Vec::new();
    for (index, call) in calls.iter().enumerate() {
        let at = first + index;
        let target = match call.rule {
            Rule::Deny => denied_at,
            Rule::OwnProcessOnly => {
                let start = denied_at + 1 + blocks.len();
                blocks.extend([
                    load(offset_of(0)),
                    jump(BPF_JMP | BPF_JEQ | BPF_K, own, 0, 1),
                    ret(allow),
                    ret(eperm),
                ]);
                start
            }
            Rule::DenyCommands(commands) => {
                let start = denied_at + 1 + blocks.len();
                blocks.push(load(offset_of(1)));
                for (rank, command) in commands.iter().enumerate() {
                    // A match jumps past the commands left and the ALLOW after them, to the block's EPERM.
                    let past = u8::try_from(commands.len() - rank).ok()?;
                    blocks.push(jump(BPF_JMP | BPF_JEQ | BPF_K, *command, past, 0));
                }
                blocks.extend([ret(allow), ret(eperm)]);
                start
            }
            Rule::Flags {
                argument,
                denied,
                needed,
            } => {
                let start = denied_at + 1 + blocks.len();
                blocks.push(load(offset_of(argument)));
                if needed == 0 {
                    blocks.push(jump(BPF_JMP | BPF_JSET | BPF_K, denied, 1, 0));
                } else {
                    blocks.push(jump(BPF_JMP | BPF_JSET | BPF_K, denied, 2, 0));
                    blocks.push(jump(BPF_JMP | BPF_JSET | BPF_K, needed, 0, 1));
                }
                blocks.extend([ret(allow), ret(eperm)]);
                start
            }
            Rule::Sockets(Sockets::Unix) => {
                let start = denied_at + 1 + blocks.len();
                blocks.extend([
                    load(offset_of(0)),
                    jump(BPF_JMP | BPF_JEQ | BPF_K, AF_UNIX, 0, 4),
                    // The type is a number in the low four bits, and SOCK_STREAM is 1.
                    load(offset_of(1)),
                    jump(BPF_JMP | BPF_JSET | BPF_K, 0xe, 2, 0),
                    jump(BPF_JMP | BPF_JSET | BPF_K, SOCK_STREAM, 0, 1),
                    ret(allow),
                    ret(eperm),
                ]);
                start
            }
            Rule::Sockets(kind @ (Sockets::Tcp4 | Sockets::Tcp6)) => {
                let start = denied_at + 1 + blocks.len();
                let family = if kind == Sockets::Tcp4 {
                    AF_INET
                } else {
                    AF_INET6
                };
                blocks.extend([
                    load(offset_of(0)),
                    jump(BPF_JMP | BPF_JEQ | BPF_K, family, 0, 7),
                    // The type is a number in the low four bits, and SOCK_STREAM is 1.
                    load(offset_of(1)),
                    jump(BPF_JMP | BPF_JSET | BPF_K, 0xe, 5, 0),
                    jump(BPF_JMP | BPF_JSET | BPF_K, SOCK_STREAM, 0, 4),
                    load(offset_of(2)),
                    jump(BPF_JMP | BPF_JEQ | BPF_K, 0, 1, 0),
                    jump(BPF_JMP | BPF_JEQ | BPF_K, IPPROTO_TCP, 0, 1),
                    ret(allow),
                    ret(eperm),
                ]);
                start
            }
            Rule::Missing => {
                let start = denied_at + 1 + blocks.len();
                blocks.push(ret(enosys));
                start
            }
        };
        let number = u32::try_from(call.number).ok()?;
        let offset = u8::try_from(target - at - 1).ok()?;
        program.push(jump(BPF_JMP | BPF_JEQ | BPF_K, number, offset, 0));
    }
    program.push(ret(allow));
    program.push(ret(eperm));
    program.extend(blocks);
    Some(program)
}

/// Puts [`filter`] of `calls` on every thread of the process, after [`harden`]'s "no new privileges".
pub fn deny_calls(calls: &[Syscall]) -> io::Result<Outcome> {
    // A kernel built without seccomp answers PR_GET_SECCOMP with EINVAL: the one case in which the process goes on
    // without the filter. Under an outer filter, the mode is 2 and the calls below must work all the same.
    // SAFETY: PR_GET_SECCOMP takes integers only and touches no memory of ours.
    let mode = unsafe {
        libc::prctl(
            libc::PR_GET_SECCOMP,
            0 as c_ulong,
            0 as c_ulong,
            0 as c_ulong,
            0 as c_ulong,
        )
    };
    if mode < 0 {
        let error = io::Error::last_os_error();
        return match error.raw_os_error() {
            Some(libc::EINVAL) => Ok(Outcome::Unavailable("seccomp is not in this kernel".into())),
            _ => Err(error),
        };
    }
    let Some(mut program) = filter(calls, std::process::id()) else {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            if AUDIT_ARCH.is_none() {
                "seccomp: no filter is written for this architecture"
            } else {
                "seccomp: too many calls for one filter"
            },
        ));
    };
    let action = libc::SECCOMP_RET_KILL_PROCESS;
    // SAFETY: SECCOMP_GET_ACTION_AVAIL reads one `u32` through the pointer, which points at `action` for the call.
    let available = unsafe {
        libc::syscall(
            libc::SYS_seccomp,
            SECCOMP_GET_ACTION_AVAIL,
            0 as c_ulong,
            &action as *const u32,
        )
    };
    if available != 0 {
        let error = io::Error::last_os_error();
        return Err(io::Error::new(
            error.kind(),
            format!(
                "seccomp: this kernel cannot kill a process from a filter (Linux 4.14 or later can): {error}"
            ),
        ));
    }
    no_new_privs()?;
    let len =
        u16::try_from(program.len()).map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
    let fprog = libc::sock_fprog {
        len,
        filter: program.as_mut_ptr(),
    };
    // SAFETY: `fprog` points at `program`, which lives until the call returns; the kernel copies the filter and
    // checks it before it takes it.
    let set = unsafe {
        libc::syscall(
            libc::SYS_seccomp,
            c_ulong::from(libc::SECCOMP_SET_MODE_FILTER),
            libc::SECCOMP_FILTER_FLAG_TSYNC,
            &fprog as *const libc::sock_fprog,
        )
    };
    match set {
        0 => Ok(Outcome::Applied(format!(
            "seccomp: {} calls filtered",
            calls.len()
        ))),
        -1 => Err(io::Error::last_os_error()),
        thread => Err(io::Error::other(format!(
            "seccomp: thread {thread} did not take the filter"
        ))),
    }
}

// -- Landlock ------------------------------------------------------------------------------------------------------

/// What a path rule lets through.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Access {
    /// Read files; list directories.
    Read,
    /// Read, write and truncate files; and beneath a directory, make and remove files and directories, and move them
    /// within what this rule covers.
    ReadWrite,
}

/// A path and what may be done beneath it. A rule on a file covers that file.
#[derive(Debug, Clone, Copy)]
pub struct PathRule<'a> {
    /// The path, which must exist.
    pub path: &'a Path,
    /// What is let through.
    pub access: Access,
}

// `linux/landlock.h`.
const CREATE_RULESET_VERSION: c_ulong = 1;
const RULE_PATH_BENEATH: c_ulong = 1;
const RULE_NET_PORT: c_ulong = 2;
const FS_EXECUTE: u64 = 1 << 0;
const FS_WRITE_FILE: u64 = 1 << 1;
const FS_READ_FILE: u64 = 1 << 2;
const FS_READ_DIR: u64 = 1 << 3;
const FS_REMOVE_DIR: u64 = 1 << 4;
const FS_REMOVE_FILE: u64 = 1 << 5;
const FS_MAKE_DIR: u64 = 1 << 7;
const FS_MAKE_REG: u64 = 1 << 8;
const FS_REFER: u64 = 1 << 13;
const FS_TRUNCATE: u64 = 1 << 14;
const NET_CONNECT_TCP: u64 = 1 << 1;
const SCOPE_ABSTRACT_UNIX_SOCKET: u64 = 1 << 0;
const SCOPE_SIGNAL: u64 = 1 << 1;

#[repr(C)]
struct RulesetAttr {
    handled_access_fs: u64,
    handled_access_net: u64,
    scoped: u64,
}

#[repr(C, packed)]
struct PathBeneathAttr {
    allowed_access: u64,
    parent_fd: i32,
}

#[repr(C)]
struct NetPortAttr {
    allowed_access: u64,
    port: u64,
}

/// What a Landlock domain does with TCP connections, on a kernel that can (ABI 4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Connections {
    /// It leaves them as they are.
    Free,
    /// It lets through those to this port, on any host, or none.
    Only(Option<u16>),
}

/// Every filesystem right the ABI knows, all of which the ruleset takes away but for the rules: ABI 1 has thirteen,
/// 2 adds `REFER`, 3 `TRUNCATE`, 5 `IOCTL_DEV`.
fn handled_fs(abi: u32) -> u64 {
    match abi {
        1 => (1 << 13) - 1,
        2 => (1 << 14) - 1,
        3 | 4 => (1 << 15) - 1,
        _ => (1 << 16) - 1,
    }
}

fn allowed(access: Access, directory: bool) -> u64 {
    match (access, directory) {
        (Access::Read, false) => FS_READ_FILE,
        (Access::ReadWrite, false) => FS_READ_FILE | FS_WRITE_FILE | FS_TRUNCATE,
        (Access::Read, true) => FS_READ_FILE | FS_READ_DIR,
        (Access::ReadWrite, true) => {
            FS_READ_FILE
                | FS_WRITE_FILE
                | FS_TRUNCATE
                | FS_READ_DIR
                | FS_REMOVE_DIR
                | FS_REMOVE_FILE
                | FS_MAKE_DIR
                | FS_MAKE_REG
                | FS_REFER
        }
    }
}

/// The Landlock ABI of the kernel, or `None` when the kernel has no Landlock or has it switched off. A kernel whose
/// security modules list Landlock but whose calls are refused sits under an outer filter that hides them: an error.
pub fn landlock_abi() -> io::Result<Option<u32>> {
    // SAFETY: with the version flag, a null attribute of size 0 asks for the ABI version and nothing is read.
    let version = unsafe {
        libc::syscall(
            libc::SYS_landlock_create_ruleset,
            std::ptr::null::<RulesetAttr>(),
            0 as c_ulong,
            CREATE_RULESET_VERSION,
        )
    };
    if version >= 1 {
        return Ok(u32::try_from(version).ok());
    }
    let error = io::Error::last_os_error();
    match error.raw_os_error() {
        Some(libc::EOPNOTSUPP) => Ok(None),
        Some(libc::ENOSYS) if !listed_landlock() => Ok(None),
        _ => Err(io::Error::new(
            error.kind(),
            format!("Landlock is in this kernel, and its calls are refused: {error}"),
        )),
    }
}

/// Whether the kernel's list of active security modules names Landlock. An unreadable list says nothing.
fn listed_landlock() -> bool {
    std::fs::read_to_string("/sys/kernel/security/lsm")
        .is_ok_and(|list| list.trim().split(',').any(|name| name == "landlock"))
}

/// Lets the calling thread, and what it makes afterwards, reach the filesystem only as `rules` say. Where the kernel
/// has the scopes (ABI 6), it can also no longer signal a process outside its domain, nor reach an abstract unix
/// socket made outside it.
pub fn restrict_paths(rules: &[PathRule<'_>]) -> io::Result<Outcome> {
    landlock(handled_fs, rules, Connections::Free)
}

/// Puts the calling thread, and what it makes afterwards, in a Landlock domain of its own that takes away running a
/// file and, as every Landlock domain without a rule that gives it back does, moving or linking a file into another
/// directory (`EXDEV`), which no later domain can return; nothing else of the filesystem. Being in a domain is what
/// counts: a process in one can no longer trace a process outside it, nor open what of that process `/proc` guards with
/// the same check (its memory, environment, descriptors and executable), whatever the kernel's ptrace setting. Where
/// the kernel has the scopes (ABI 6), it can also no longer signal a process outside its domain, by a call or through
/// a descriptor's owner, nor reach an abstract unix socket made outside it.
pub fn scope_process() -> io::Result<Outcome> {
    landlock(|_| FS_EXECUTE, &[], Connections::Free)
}

fn landlock(
    handled_for: fn(u32) -> u64,
    rules: &[PathRule<'_>],
    connections: Connections,
) -> io::Result<Outcome> {
    let Some(abi) = landlock_abi()? else {
        return Ok(Outcome::Unavailable(
            "Landlock is not in this kernel, or is switched off".into(),
        ));
    };
    let handled = handled_for(abi);
    let scoped = if abi >= 6 {
        SCOPE_ABSTRACT_UNIX_SOCKET | SCOPE_SIGNAL
    } else {
        0
    };
    let connections = if abi >= 4 {
        connections
    } else {
        Connections::Free
    };
    // Fields an older kernel does not know are zero, which it accepts.
    let attr = RulesetAttr {
        handled_access_fs: handled,
        handled_access_net: if connections == Connections::Free {
            0
        } else {
            NET_CONNECT_TCP
        },
        scoped,
    };
    // SAFETY: `attr` is a valid `landlock_ruleset_attr` of the size given, alive for the call, which copies it.
    let made = unsafe {
        libc::syscall(
            libc::SYS_landlock_create_ruleset,
            &attr as *const RulesetAttr,
            size_of::<RulesetAttr>(),
            0 as c_ulong,
        )
    };
    let made = i32::try_from(made).map_err(|_| io::Error::other("Landlock: no ruleset"))?;
    if made < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the kernel has just made this descriptor for us, and nothing else owns it.
    let ruleset = unsafe { OwnedFd::from_raw_fd(made) };
    for rule in rules {
        let at = |error: io::Error| {
            io::Error::new(
                error.kind(),
                format!("Landlock: {}: {error}", rule.path.display()),
            )
        };
        let file = File::options()
            .read(true)
            .custom_flags(libc::O_PATH)
            .open(rule.path)
            .map_err(at)?;
        let directory = file.metadata().map_err(at)?.is_dir();
        let beneath = PathBeneathAttr {
            allowed_access: allowed(rule.access, directory) & handled,
            parent_fd: file.as_raw_fd(),
        };
        // SAFETY: `beneath` is a valid `landlock_path_beneath_attr`, alive for the call, which copies it; both
        // descriptors are open.
        let added = unsafe {
            libc::syscall(
                libc::SYS_landlock_add_rule,
                ruleset.as_raw_fd() as c_long,
                RULE_PATH_BENEATH,
                &beneath as *const PathBeneathAttr,
                0 as c_ulong,
            )
        };
        if added != 0 {
            return Err(at(io::Error::last_os_error()));
        }
    }
    if let Connections::Only(Some(port)) = connections {
        let to = NetPortAttr {
            allowed_access: NET_CONNECT_TCP,
            port: u64::from(port),
        };
        // SAFETY: `to` is a valid `landlock_net_port_attr`, alive for the call, which copies it; the ruleset is open.
        let added = unsafe {
            libc::syscall(
                libc::SYS_landlock_add_rule,
                ruleset.as_raw_fd() as c_long,
                RULE_NET_PORT,
                &to as *const NetPortAttr,
                0 as c_ulong,
            )
        };
        if added != 0 {
            let error = io::Error::last_os_error();
            return Err(io::Error::new(
                error.kind(),
                format!("Landlock: TCP port {port}: {error}"),
            ));
        }
    }
    no_new_privs()?;
    // SAFETY: integers only: an open ruleset descriptor and no flags.
    let restricted = unsafe {
        libc::syscall(
            libc::SYS_landlock_restrict_self,
            ruleset.as_raw_fd() as c_long,
            0 as c_ulong,
        )
    };
    if restricted != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(Outcome::Applied(format!(
        "Landlock ABI {abi}: {} path rules{}{}",
        rules.len(),
        match connections {
            Connections::Free => String::new(),
            Connections::Only(None) => ", no TCP connection".to_owned(),
            Connections::Only(Some(port)) => format!(", TCP connections to port {port} alone"),
        },
        if scoped == 0 {
            ""
        } else {
            ", signals and abstract sockets scoped"
        }
    )))
}

// -- the wallet process --------------------------------------------------------------------------------------------

/// What [`confine_wallet_process`] got from the kernel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Confinement {
    /// The seccomp filter of [`WALLET_DENIED`].
    pub calls: Outcome,
    /// The Landlock domain of [`scope_process`].
    pub domain: Outcome,
    /// The Landlock domain of [`restrict_paths`]: the path rules, or none applied (`-rbwallowfs`).
    pub paths: Option<Outcome>,
}

/// The wallet process's policy, all of it, in its order (`spec/06-security.md` §7): one thread or an error, then
/// [`harden`], the filter of [`WALLET_DENIED`], [`scope_process`] and, when `rules` are given, a Landlock domain
/// of path rules (`spec/06-security.md` §7: the wallet folder read-write, its state and copies directories, and
/// read-only `/proc`). `rbw-walletd` calls it once it holds its links and before it starts a thread or reads its
/// wallet; the tests call the same function. `None` for the rules keeps the file system as it was (`-rbwallowfs`).
pub fn confine_wallet_process(rules: Option<&[PathRule<'_>]>) -> io::Result<Confinement> {
    if !single_threaded()? {
        return Err(io::Error::other("the process has more than one thread"));
    }
    harden()?;
    let calls = deny_calls(WALLET_DENIED)?;
    let domain = scope_process()?;
    let paths = rules.map(restrict_paths).transpose()?;
    Ok(Confinement {
        calls,
        domain,
        paths,
    })
}

/// What the edge gives up: like the wallet, but it keeps `connect` and the one kind of `socket` that reaches the node
/// ([`NodeAccess`], whose rule comes on top of this list), and `accept`/`accept4` (it serves), and opens nothing but
/// the node's token file, which the rule lets it read. It never binds or listens: the launcher binds the RPC server's
/// addresses and hands it the listening sockets (`spec/01-transport.md` TR-001). It makes no pair of sockets either: an
/// end of a pair for datagrams can be connected to another unix socket, which the rule for `socket` would not see.
pub const EDGE_DENIED: &[Syscall] = &[
    deny("execve", libc::SYS_execve),
    deny("execveat", libc::SYS_execveat),
    deny("socketpair", libc::SYS_socketpair),
    deny("bind", libc::SYS_bind),
    deny("listen", libc::SYS_listen),
    deny("ptrace", libc::SYS_ptrace),
    deny("process_vm_readv", libc::SYS_process_vm_readv),
    deny("process_vm_writev", libc::SYS_process_vm_writev),
    deny("pidfd_open", libc::SYS_pidfd_open),
    deny("pidfd_getfd", libc::SYS_pidfd_getfd),
    deny("pidfd_send_signal", libc::SYS_pidfd_send_signal),
    deny("kill", libc::SYS_kill),
    deny("tkill", libc::SYS_tkill),
    deny("rt_sigqueueinfo", libc::SYS_rt_sigqueueinfo),
    deny("rt_tgsigqueueinfo", libc::SYS_rt_tgsigqueueinfo),
    deny("io_uring_setup", libc::SYS_io_uring_setup),
    deny("io_uring_enter", libc::SYS_io_uring_enter),
    deny("io_uring_register", libc::SYS_io_uring_register),
    deny("keyctl", libc::SYS_keyctl),
    deny("add_key", libc::SYS_add_key),
    deny("request_key", libc::SYS_request_key),
    deny("unshare", libc::SYS_unshare),
    deny("setns", libc::SYS_setns),
    CLONE,
    CLONE3,
    #[cfg(target_arch = "x86_64")]
    FORK,
    #[cfg(target_arch = "x86_64")]
    VFORK,
    deny("bpf", libc::SYS_bpf),
    deny("perf_event_open", libc::SYS_perf_event_open),
    deny("userfaultfd", libc::SYS_userfaultfd),
    Syscall {
        name: "tgkill",
        number: libc::SYS_tgkill,
        rule: Rule::OwnProcessOnly,
    },
    Syscall {
        name: "fcntl",
        number: libc::SYS_fcntl,
        rule: Rule::DenyCommands(FCNTL_SET_OWNER),
    },
    Syscall {
        name: "ioctl",
        number: libc::SYS_ioctl,
        rule: Rule::DenyCommands(IOCTL_SET_OWNER),
    },
];

/// How the edge and the chain reach the node: all of the network and of the filesystem that [`confine_edge`] and
/// [`confine_chain`] leave them.
///
/// On a unix link they make unix stream sockets and no other, and no TCP connection: a socket that was accepted from a
/// client can be taken off its connection and connected elsewhere, which the filter cannot tell from the connection to
/// the node, so Landlock refuses it. On a TCP link they make TCP sockets of the address's family and connect them to
/// the node's port, on any host: Landlock's rule is on the port. Landlock limits connections from ABI 4 (Linux 6.7) on.
/// On a unix link, any unix stream socket that has a path can be connected to by that path whatever the rules say.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NodeAccess<'a> {
    /// Over a unix socket. There is no token to read.
    Unix,
    /// Over TCP.
    Tcp {
        /// The node's address.
        addr: SocketAddr,
        /// What is read of the node's token.
        token: TokenRule<'a>,
    },
}

impl NodeAccess<'_> {
    /// `calls` and, with them, the rules for the calls that reach the network.
    fn calls(&self, calls: &[Syscall]) -> Vec<Syscall> {
        let kind = match self {
            Self::Unix => Sockets::Unix,
            Self::Tcp { addr, .. } if addr.is_ipv4() => Sockets::Tcp4,
            Self::Tcp { .. } => Sockets::Tcp6,
        };
        let socket = Syscall {
            name: "socket",
            number: libc::SYS_socket,
            rule: Rule::Sockets(kind),
        };
        [calls, &[socket, SENDTO, SENDMSG, SENDMMSG]].concat()
    }

    /// The domain that lets the process read the token and connect to the node.
    fn restrict(&self) -> io::Result<Outcome> {
        let (paths, port) = match self {
            Self::Unix => (Vec::new(), None),
            Self::Tcp { addr, token } => (token_paths(*token), Some(addr.port())),
        };
        landlock(handled_fs, &paths, Connections::Only(port))
    }
}

/// What [`confine_edge`] and [`confine_chain`] let the process read of the filesystem: the node's token file, on a TCP
/// link (`spec/06-security.md` SE-041), and nothing else. A Landlock rule on a directory covers everything beneath it,
/// and one on a file covers that file's inode: a token that a new file replaces (written beside it, then renamed over
/// it, as the node and Core write theirs) is another inode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TokenRule<'a> {
    /// Read beneath the token's directory, which held nothing but the token and its staged copy (`<name>.tmp`) when
    /// the rule was made: a token that replaces it is read too. What is put in that directory later is readable as
    /// well.
    Directory(&'a Path),
    /// Read on the token file alone: its directory holds more, which a rule on the directory would give away (a data
    /// directory, a home, the root). A token that replaces it by a new file is read only once the process starts
    /// again; one rewritten in place is read at once.
    File(&'a Path),
    /// No rule: neither the token nor a directory of its own for it is there. The process reads no token until it starts
    /// again.
    Nothing,
}

fn token_paths(token: TokenRule<'_>) -> Vec<PathRule<'_>> {
    match token {
        TokenRule::Directory(path) | TokenRule::File(path) => vec![PathRule {
            path,
            access: Access::Read,
        }],
        TokenRule::Nothing => Vec::new(),
    }
}

/// The narrowest rule that lets the process read `token_file` ([`TokenRule`]): its directory when that directory holds
/// nothing but the file and its staged copy, `<name>.tmp`, so that a token rotated by a rename stays readable; else the
/// file alone when it is there; else nothing. A directory that cannot be listed counts as holding more. A relative
/// path's directory is the working directory.
pub fn token_rule(token_file: &Path) -> TokenRule<'_> {
    let dir = match token_file.parent() {
        Some(parent) if parent.as_os_str().is_empty() => Some(Path::new(".")),
        parent => parent,
    };
    if let (Some(dir), Some(name)) = (dir, token_file.file_name())
        && holds_only(dir, name)
    {
        return TokenRule::Directory(dir);
    }
    if token_file.is_file() {
        TokenRule::File(token_file)
    } else {
        TokenRule::Nothing
    }
}

/// Whether `dir` is a directory whose entries are only `name` and `<name>.tmp`, neither of them a directory.
fn holds_only(dir: &Path, name: &std::ffi::OsStr) -> bool {
    let Ok(mut entries) = std::fs::read_dir(dir) else {
        return false;
    };
    let mut staged = name.to_os_string();
    staged.push(".tmp");
    entries.all(|entry| {
        entry.is_ok_and(|entry| {
            let named = entry.file_name();
            (named == name || named == staged) && entry.file_type().is_ok_and(|kind| !kind.is_dir())
        })
    })
}

/// The edge's confinement: no exec, no bind or listen, no other process, and of the network and the filesystem only what
/// `node` says.
pub fn confine_edge(node: NodeAccess<'_>) -> io::Result<Confinement> {
    if !single_threaded()? {
        return Err(io::Error::other("the process has more than one thread"));
    }
    harden()?;
    let calls = deny_calls(&node.calls(EDGE_DENIED))?;
    let domain = scope_process()?;
    let paths = Some(node.restrict()?);
    Ok(Confinement {
        calls,
        domain,
        paths,
    })
}

/// The chain's filter: [`EDGE_DENIED`] and, in addition, `accept` and `accept4`. It connects to the node and serves
/// questions on descriptors it was handed; it never binds, listens or accepts.
pub const CHAIN_DENIED: &[Syscall] = &[
    deny("execve", libc::SYS_execve),
    deny("execveat", libc::SYS_execveat),
    deny("ptrace", libc::SYS_ptrace),
    deny("process_vm_readv", libc::SYS_process_vm_readv),
    deny("process_vm_writev", libc::SYS_process_vm_writev),
    deny("pidfd_open", libc::SYS_pidfd_open),
    deny("pidfd_getfd", libc::SYS_pidfd_getfd),
    deny("pidfd_send_signal", libc::SYS_pidfd_send_signal),
    deny("kill", libc::SYS_kill),
    deny("tkill", libc::SYS_tkill),
    deny("rt_sigqueueinfo", libc::SYS_rt_sigqueueinfo),
    deny("rt_tgsigqueueinfo", libc::SYS_rt_tgsigqueueinfo),
    deny("io_uring_setup", libc::SYS_io_uring_setup),
    deny("io_uring_enter", libc::SYS_io_uring_enter),
    deny("io_uring_register", libc::SYS_io_uring_register),
    deny("keyctl", libc::SYS_keyctl),
    deny("add_key", libc::SYS_add_key),
    deny("request_key", libc::SYS_request_key),
    deny("unshare", libc::SYS_unshare),
    deny("setns", libc::SYS_setns),
    CLONE,
    CLONE3,
    #[cfg(target_arch = "x86_64")]
    FORK,
    #[cfg(target_arch = "x86_64")]
    VFORK,
    deny("bpf", libc::SYS_bpf),
    deny("perf_event_open", libc::SYS_perf_event_open),
    deny("userfaultfd", libc::SYS_userfaultfd),
    deny("socketpair", libc::SYS_socketpair),
    deny("bind", libc::SYS_bind),
    deny("listen", libc::SYS_listen),
    deny("accept", libc::SYS_accept),
    deny("accept4", libc::SYS_accept4),
    Syscall {
        name: "tgkill",
        number: libc::SYS_tgkill,
        rule: Rule::OwnProcessOnly,
    },
    Syscall {
        name: "fcntl",
        number: libc::SYS_fcntl,
        rule: Rule::DenyCommands(FCNTL_SET_OWNER),
    },
    Syscall {
        name: "ioctl",
        number: libc::SYS_ioctl,
        rule: Rule::DenyCommands(IOCTL_SET_OWNER),
    },
];

/// What `rbw-util` gives up: it opens nothing, connects to nothing, and runs nothing. It answers the
/// calls its pair asks, over the link it was handed.
pub const UTIL_DENIED: &[Syscall] = &[
    deny("execve", libc::SYS_execve),
    deny("execveat", libc::SYS_execveat),
    deny("socket", libc::SYS_socket),
    deny("socketpair", libc::SYS_socketpair),
    deny("connect", libc::SYS_connect),
    deny("bind", libc::SYS_bind),
    deny("listen", libc::SYS_listen),
    deny("accept", libc::SYS_accept),
    deny("accept4", libc::SYS_accept4),
    deny("openat", libc::SYS_openat),
    deny("openat2", libc::SYS_openat2),
    deny("open_by_handle_at", libc::SYS_open_by_handle_at),
    deny("name_to_handle_at", libc::SYS_name_to_handle_at),
    deny("ptrace", libc::SYS_ptrace),
    deny("process_vm_readv", libc::SYS_process_vm_readv),
    deny("process_vm_writev", libc::SYS_process_vm_writev),
    deny("pidfd_open", libc::SYS_pidfd_open),
    deny("pidfd_getfd", libc::SYS_pidfd_getfd),
    deny("pidfd_send_signal", libc::SYS_pidfd_send_signal),
    deny("kill", libc::SYS_kill),
    deny("tkill", libc::SYS_tkill),
    deny("rt_sigqueueinfo", libc::SYS_rt_sigqueueinfo),
    deny("rt_tgsigqueueinfo", libc::SYS_rt_tgsigqueueinfo),
    deny("io_uring_setup", libc::SYS_io_uring_setup),
    deny("io_uring_enter", libc::SYS_io_uring_enter),
    deny("io_uring_register", libc::SYS_io_uring_register),
    deny("keyctl", libc::SYS_keyctl),
    deny("add_key", libc::SYS_add_key),
    deny("request_key", libc::SYS_request_key),
    deny("unshare", libc::SYS_unshare),
    deny("setns", libc::SYS_setns),
    CLONE,
    CLONE3,
    #[cfg(target_arch = "x86_64")]
    FORK,
    #[cfg(target_arch = "x86_64")]
    VFORK,
    deny("bpf", libc::SYS_bpf),
    deny("perf_event_open", libc::SYS_perf_event_open),
    deny("userfaultfd", libc::SYS_userfaultfd),
    Syscall {
        name: "tgkill",
        number: libc::SYS_tgkill,
        rule: Rule::OwnProcessOnly,
    },
    Syscall {
        name: "fcntl",
        number: libc::SYS_fcntl,
        rule: Rule::DenyCommands(FCNTL_SET_OWNER),
    },
    Syscall {
        name: "ioctl",
        number: libc::SYS_ioctl,
        rule: Rule::DenyCommands(IOCTL_SET_OWNER),
    },
];

/// `open(2)` and `creat(2)`: they exist on x86_64 and i386 (on aarch64 and the other ports, `openat` is all there
/// is). Applied as a second filter, because a const cannot concatenate slices.
#[cfg(any(target_arch = "x86_64", target_arch = "x86"))]
pub const UTIL_DENIED_LEGACY: &[Syscall] =
    &[deny("open", libc::SYS_open), deny("creat", libc::SYS_creat)];

/// `rbw-util`'s confinement: no socket, no file, no exec, and a domain that denies the filesystem entirely.
pub fn confine_util() -> io::Result<Confinement> {
    if !single_threaded()? {
        return Err(io::Error::other("the process has more than one thread"));
    }
    harden()?;
    let calls = deny_calls(UTIL_DENIED)?;
    #[cfg(any(target_arch = "x86_64", target_arch = "x86"))]
    let calls = match deny_calls(UTIL_DENIED_LEGACY)? {
        Outcome::Unavailable(why) => Outcome::Unavailable(why),
        Outcome::Applied(_) => calls,
    };
    let domain = scope_process()?;
    let paths = Some(restrict_paths(&[])?);
    Ok(Confinement {
        calls,
        domain,
        paths,
    })
}

/// The chain's confinement: like the edge's but no `bind`/`listen`/`accept`.
pub fn confine_chain(node: NodeAccess<'_>) -> io::Result<Confinement> {
    if !single_threaded()? {
        return Err(io::Error::other("the process has more than one thread"));
    }
    harden()?;
    let calls = deny_calls(&node.calls(CHAIN_DENIED))?;
    let domain = scope_process()?;
    let paths = Some(node.restrict()?);
    Ok(Confinement {
        calls,
        domain,
        paths,
    })
}

#[cfg(test)]
mod tests;
