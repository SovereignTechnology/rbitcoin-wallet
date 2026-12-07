//! What a process of ours gives up, once and early in its life (`spec/06-security.md` §7):
//!
//! - [`harden`]: no new privileges, not dumpable, no core file;
//! - [`deny_calls`]: a seccomp filter that answers the listed system calls with `EPERM`, and kills the process for a
//!   call made under another architecture or through the x32 ABI, either of which would pass a list of numbers by;
//! - [`restrict_paths`]: Landlock, so that the filesystem can be reached only beneath the paths given.
//!
//! All three are for good: nothing in the process can undo them, and every thread and child made afterwards has them.
//! The seccomp filter is put on every thread of the process at once. Landlock is put on the calling thread only, so a
//! process calls [`restrict_paths`] while it has one thread ([`single_threaded`]).
//!
//! A kernel without seccomp filters or without Landlock gives [`Outcome::Unavailable`], which the process logs and goes
//! on with (`docs/m0-plan.md` E8). Any other failure is an error, and the process must not go on half confined.
//!
//! This is the one crate of the workspace where unsafe code is allowed (SE-050). Each unsafe block is one call into the
//! C library, and says why it is sound.

use std::fs::File;
use std::io;
use std::mem::size_of;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

use libc::{c_long, c_ulong, sock_filter};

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

/// A system call: its name, and its number on this architecture.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Syscall {
    /// The name, as in `syscalls(2)`.
    pub name: &'static str,
    /// The number.
    pub number: c_long,
}

const fn call(name: &'static str, number: c_long) -> Syscall {
    Syscall { name, number }
}

/// What a wallet process gives up (`spec/06-security.md` §7): running a program; making a socket; reaching another
/// process by tracing it, through its memory, by taking its descriptors, or with a signal; and io_uring, whose
/// operations no seccomp filter sees. `tgkill` stays, because `abort` signals its own thread with it; Landlock's signal
/// scope covers it where the kernel has one ([`restrict_paths`]).
pub const WALLET_DENIED: &[Syscall] = &[
    call("execve", libc::SYS_execve),
    call("execveat", libc::SYS_execveat),
    call("socket", libc::SYS_socket),
    call("socketpair", libc::SYS_socketpair),
    call("ptrace", libc::SYS_ptrace),
    call("process_vm_readv", libc::SYS_process_vm_readv),
    call("process_vm_writev", libc::SYS_process_vm_writev),
    call("pidfd_open", libc::SYS_pidfd_open),
    call("pidfd_getfd", libc::SYS_pidfd_getfd),
    call("pidfd_send_signal", libc::SYS_pidfd_send_signal),
    call("kill", libc::SYS_kill),
    call("tkill", libc::SYS_tkill),
    call("rt_sigqueueinfo", libc::SYS_rt_sigqueueinfo),
    call("rt_tgsigqueueinfo", libc::SYS_rt_tgsigqueueinfo),
    call("io_uring_setup", libc::SYS_io_uring_setup),
    call("io_uring_enter", libc::SYS_io_uring_enter),
    call("io_uring_register", libc::SYS_io_uring_register),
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

/// The filter: another architecture or an x32 call kills the process, a listed call gets `EPERM`, any other call is
/// allowed. `None` for an architecture without a filter here, or a list longer than a jump can pass.
pub fn filter(denied: &[Syscall]) -> Option<Vec<sock_filter>> {
    use libc::{BPF_ABS, BPF_JEQ, BPF_JGE, BPF_JMP, BPF_K, BPF_LD, BPF_RET, BPF_W};
    let arch = AUDIT_ARCH?;
    let count = u8::try_from(denied.len()).ok()?;
    let kill = libc::SECCOMP_RET_KILL_PROCESS;
    let mut program = vec![
        statement(BPF_LD | BPF_W | BPF_ABS, OFFSET_ARCH),
        jump(BPF_JMP | BPF_JEQ | BPF_K, arch, 1, 0),
        statement(BPF_RET | BPF_K, kill),
        statement(BPF_LD | BPF_W | BPF_ABS, OFFSET_NR),
    ];
    if cfg!(target_arch = "x86_64") {
        program.push(jump(BPF_JMP | BPF_JGE | BPF_K, X32_BIT, 0, 1));
        program.push(statement(BPF_RET | BPF_K, kill));
    }
    for (index, call) in denied.iter().enumerate() {
        let index = u8::try_from(index).ok()?;
        let number = u32::try_from(call.number).ok()?;
        // A match jumps past the rest of the list and the ALLOW after it, to the EPERM at the end.
        program.push(jump(BPF_JMP | BPF_JEQ | BPF_K, number, count - index, 0));
    }
    program.push(statement(BPF_RET | BPF_K, libc::SECCOMP_RET_ALLOW));
    let eperm = u32::try_from(libc::EPERM).ok()?;
    program.push(statement(BPF_RET | BPF_K, libc::SECCOMP_RET_ERRNO | eperm));
    Some(program)
}

/// Puts [`filter`] of `denied` on every thread of the process, after [`harden`]'s "no new privileges".
pub fn deny_calls(denied: &[Syscall]) -> io::Result<Outcome> {
    let Some(mut program) = filter(denied) else {
        if AUDIT_ARCH.is_none() {
            return Ok(Outcome::Unavailable(
                "seccomp: no filter is written for this architecture".into(),
            ));
        }
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "seccomp: too many calls for one filter",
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
        return match error.raw_os_error() {
            Some(libc::ENOSYS | libc::EINVAL | libc::EOPNOTSUPP) => Ok(Outcome::Unavailable(
                format!("seccomp filters are not in this kernel ({error})"),
            )),
            _ => Err(error),
        };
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
            "seccomp: {} calls denied",
            denied.len()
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
const FS_WRITE_FILE: u64 = 1 << 1;
const FS_READ_FILE: u64 = 1 << 2;
const FS_READ_DIR: u64 = 1 << 3;
const FS_REMOVE_DIR: u64 = 1 << 4;
const FS_REMOVE_FILE: u64 = 1 << 5;
const FS_MAKE_DIR: u64 = 1 << 7;
const FS_MAKE_REG: u64 = 1 << 8;
const FS_REFER: u64 = 1 << 13;
const FS_TRUNCATE: u64 = 1 << 14;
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

/// The Landlock ABI of the kernel, or `None` without Landlock.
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
        Some(libc::ENOSYS | libc::EOPNOTSUPP) => Ok(None),
        _ => Err(error),
    }
}

/// Lets the calling thread, and what it makes afterwards, reach the filesystem only as `rules` say. Where the kernel
/// has the scopes (ABI 6), it can also no longer signal a process outside its domain, nor reach an abstract unix
/// socket made outside it.
pub fn restrict_paths(rules: &[PathRule<'_>]) -> io::Result<Outcome> {
    let Some(abi) = landlock_abi()? else {
        return Ok(Outcome::Unavailable(
            "Landlock is not in this kernel, or is switched off".into(),
        ));
    };
    let handled = handled_fs(abi);
    let scoped = if abi >= 6 {
        SCOPE_ABSTRACT_UNIX_SOCKET | SCOPE_SIGNAL
    } else {
        0
    };
    // Fields an older kernel does not know are zero, which it accepts.
    let attr = RulesetAttr {
        handled_access_fs: handled,
        handled_access_net: 0,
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
        "Landlock ABI {abi}: {} paths{}",
        rules.len(),
        if scoped == 0 {
            ""
        } else {
            ", signals and abstract sockets scoped"
        }
    )))
}

#[cfg(test)]
mod tests;
