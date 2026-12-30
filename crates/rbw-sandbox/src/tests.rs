//! The filter and the rights, checked without applying them: what applies them is in `tests/wallet_policy.rs` and
//! `tests/confine.rs`.

use libc::{
    BPF_ABS, BPF_JEQ, BPF_JGE, BPF_JMP, BPF_JSET, BPF_K, BPF_LD, BPF_RET, BPF_W, sock_filter,
};

use super::*;

/// A call as the filter sees it: its number, its architecture and its first four arguments.
#[derive(Clone, Copy)]
struct Data {
    nr: u32,
    arch: u32,
    args: [u64; 4],
}

/// What the kernel would do with `data`: the filter run as the kernel runs it.
fn verdict(program: &[sock_filter], data: Data) -> u32 {
    let mut accumulator = 0;
    let mut pc = 0usize;
    loop {
        let statement = program[pc];
        let code = u32::from(statement.code);
        let (jt, jf) = (usize::from(statement.jt), usize::from(statement.jf));
        if code == BPF_LD | BPF_W | BPF_ABS {
            accumulator = match statement.k {
                OFFSET_NR => data.nr,
                OFFSET_ARCH => data.arch,
                // The low half: both architectures are little-endian.
                other => (0..4)
                    .find(|&argument| offset_of(argument) == other)
                    .map(|argument| data.args[argument as usize] as u32)
                    .unwrap_or_else(|| panic!("a load from offset {other}")),
            };
            pc += 1;
        } else if code == BPF_JMP | BPF_JEQ | BPF_K {
            pc += 1 + if accumulator == statement.k { jt } else { jf };
        } else if code == BPF_JMP | BPF_JGE | BPF_K {
            pc += 1 + if accumulator >= statement.k { jt } else { jf };
        } else if code == BPF_JMP | BPF_JSET | BPF_K {
            pc += 1 + if accumulator & statement.k != 0 {
                jt
            } else {
                jf
            };
        } else if code == BPF_RET | BPF_K {
            return statement.k;
        } else {
            panic!("an instruction {code:#x} the filter does not use");
        }
        assert!(pc < program.len(), "the filter runs off its end");
    }
}

const EPERM: u32 = libc::SECCOMP_RET_ERRNO | 1;
const OWN: u32 = 4242;

fn number(call: c_long) -> u32 {
    u32::try_from(call).expect("a call number")
}

fn data(call: c_long, [first, second]: [u64; 2]) -> Data {
    data4(call, [first, second, 0, 0])
}

fn data4(call: c_long, args: [u64; 4]) -> Data {
    Data {
        nr: number(call),
        arch: AUDIT_ARCH.expect("an architecture"),
        args,
    }
}

const ALLOW: u32 = libc::SECCOMP_RET_ALLOW;
const NODE: NodeAccess<'_> = NodeAccess::Unix;

/// The filters of the four processes, as they put them on, with the node on a unix socket.
fn filters() -> [Vec<sock_filter>; 4] {
    [
        WALLET_DENIED.to_vec(),
        UTIL_DENIED.to_vec(),
        NODE.calls(EDGE_DENIED),
        NODE.calls(CHAIN_DENIED),
    ]
    .map(|calls| filter(&calls, OWN).expect("a filter"))
}

/// What glibc asks for when it makes a thread (`sysdeps/unix/sysv/linux/createthread.c`).
const THREAD: i32 = libc::CLONE_VM
    | libc::CLONE_FS
    | libc::CLONE_FILES
    | libc::CLONE_SYSVSEM
    | libc::CLONE_SIGHAND
    | libc::CLONE_THREAD
    | libc::CLONE_SETTLS
    | libc::CLONE_PARENT_SETTID
    | libc::CLONE_CHILD_CLEARTID;

#[test]
fn every_denied_call_is_denied_and_others_pass() {
    if AUDIT_ARCH.is_none() {
        return;
    }
    let program = filter(WALLET_DENIED, OWN).expect("a filter");
    for call in WALLET_DENIED.iter().filter(|call| call.rule == Rule::Deny) {
        assert_eq!(
            verdict(&program, data(call.number, [0, 0])),
            EPERM,
            "{}",
            call.name
        );
    }
    for call in [
        libc::SYS_read,
        libc::SYS_write,
        libc::SYS_openat,
        libc::SYS_close,
        libc::SYS_futex,
        libc::SYS_mmap,
        libc::SYS_getrandom,
        libc::SYS_recvmsg,
        libc::SYS_sendmsg,
        libc::SYS_fsync,
        libc::SYS_exit_group,
    ] {
        assert_eq!(
            verdict(&program, data(call, [0, 0])),
            libc::SECCOMP_RET_ALLOW,
            "{call}"
        );
    }
}

/// None of the four processes makes a namespace (`spec/06-security.md` §7): not with `clone`, whose flags the filter reads, and
/// not with `clone3`, whose flags are behind a pointer that no filter follows. The C library makes a thread with `clone`
/// when the kernel says that it has no `clone3`.
#[test]
fn a_clone_makes_threads_and_no_namespace() {
    if AUDIT_ARCH.is_none() {
        return;
    }
    let missing = libc::SECCOMP_RET_ERRNO | libc::ENOSYS.cast_unsigned();
    for program in filters() {
        let clone = |flags: u64| verdict(&program, data(libc::SYS_clone, [flags, 0]));
        for namespace in [
            libc::CLONE_NEWNS,
            libc::CLONE_NEWCGROUP,
            libc::CLONE_NEWUTS,
            libc::CLONE_NEWIPC,
            libc::CLONE_NEWUSER,
            libc::CLONE_NEWPID,
            libc::CLONE_NEWNET,
        ] {
            for with in [0, libc::SIGCHLD, THREAD] {
                let flags = u64::from((namespace | with).cast_unsigned());
                assert_eq!(clone(flags), EPERM, "{flags:#x}");
                // The kernel reads the low half alone.
                assert_eq!(clone(flags | 1 << 63), EPERM, "{flags:#x}");
            }
        }
        assert_eq!(clone(u64::from(THREAD.cast_unsigned())), ALLOW);
        assert_eq!(
            verdict(&program, data(libc::SYS_clone3, [0x7000_0000, 88])),
            missing
        );
    }
}

/// None of them makes another process, which would hold the descriptors of the first when that one is gone: not as `fork` in
/// the C library does it, not as `vfork` and `posix_spawn` do, and not with the calls of those names.
#[test]
fn no_confined_process_makes_another() {
    if AUDIT_ARCH.is_none() {
        return;
    }
    let fork = libc::CLONE_CHILD_SETTID | libc::CLONE_CHILD_CLEARTID | libc::SIGCHLD;
    let vfork = libc::CLONE_VM | libc::CLONE_VFORK | libc::SIGCHLD;
    for program in filters() {
        for flags in [0, libc::SIGCHLD, fork, vfork, THREAD & !libc::CLONE_THREAD] {
            let flags = u64::from(flags.cast_unsigned());
            // The kernel reads the low half alone.
            for flags in [flags, flags | 1 << 48] {
                assert_eq!(
                    verdict(&program, data(libc::SYS_clone, [flags, 0])),
                    EPERM,
                    "{flags:#x}"
                );
            }
        }
        #[cfg(target_arch = "x86_64")]
        for call in [libc::SYS_fork, libc::SYS_vfork] {
            assert_eq!(verdict(&program, data(call, [0, 0])), EPERM, "{call}");
        }
    }
}

/// The edge and the chain make the sockets that reach the node and no others (`spec/06-security.md` §7).
#[test]
fn a_socket_is_of_the_kind_that_reaches_the_node() {
    if AUDIT_ARCH.is_none() {
        return;
    }
    let tcp = |addr: &str| NodeAccess::Tcp {
        addr: addr.parse().expect("an address"),
        token: TokenRule::Nothing,
    };
    let (unix, v4, v6) = (libc::AF_UNIX, libc::AF_INET, libc::AF_INET6);
    let (stream, datagram) = (libc::SOCK_STREAM, libc::SOCK_DGRAM);
    let flags = libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK;
    let named = libc::IPPROTO_TCP;
    let others = [
        (unix, datagram, 0),
        (unix, datagram | flags, 0),
        (unix, libc::SOCK_RAW, 0),
        (unix, libc::SOCK_SEQPACKET, 0),
        (v4, datagram, 0),
        (v6, datagram, 0),
        (v4, libc::SOCK_RAW, named),
        (v4, libc::SOCK_RAW | flags, 0),
        (v4, libc::SOCK_SEQPACKET, 0),
        (v4, 0, 0),
        (v4, stream, libc::IPPROTO_MPTCP),
        (v6, stream | flags, libc::IPPROTO_MPTCP),
        (v4, stream, libc::IPPROTO_SCTP),
        (libc::AF_NETLINK, libc::SOCK_RAW, 0),
        (libc::AF_VSOCK, stream, 0),
        (libc::AF_PACKET, libc::SOCK_RAW, 0),
        (libc::AF_UNSPEC, stream, 0),
    ];
    for calls in [EDGE_DENIED, CHAIN_DENIED] {
        for (node, own) in [
            (NODE, unix),
            (tcp("127.0.0.1:8332"), v4),
            (tcp("[::1]:8332"), v6),
        ] {
            let program = filter(&node.calls(calls), OWN).expect("a filter");
            let socket = |(family, kind, protocol): (i32, i32, i32)| {
                let args = [family, kind, protocol, 0].map(|arg| u64::from(arg.cast_unsigned()));
                let high = args.map(|arg| arg | 1 << 40);
                let seen = verdict(&program, data4(libc::SYS_socket, args));
                // The kernel reads each as an `int`.
                assert_eq!(verdict(&program, data4(libc::SYS_socket, high)), seen);
                seen
            };
            for family in [unix, v4, v6] {
                let want = if family == own { ALLOW } else { EPERM };
                assert_eq!(socket((family, stream, 0)), want, "{node:?} {family}");
                assert_eq!(
                    socket((family, stream | flags, 0)),
                    want,
                    "{node:?} {family}"
                );
            }
            if own != unix {
                assert_eq!(socket((own, stream | flags, named)), ALLOW, "{node:?}");
            }
            for other in others {
                assert_eq!(socket(other), EPERM, "{node:?} {other:?}");
            }
            let pair = [unix, datagram, 0, 0].map(|arg| u64::from(arg.cast_unsigned()));
            assert_eq!(verdict(&program, data4(libc::SYS_socketpair, pair)), EPERM);
        }
    }
}

/// `MSG_FASTOPEN` connects without `connect`, for which some kernels do not ask Landlock.
#[test]
fn nothing_is_sent_that_makes_a_connection() {
    if AUDIT_ARCH.is_none() {
        return;
    }
    let plain = u64::from((libc::MSG_NOSIGNAL | libc::MSG_DONTWAIT).cast_unsigned());
    let fast = u64::from(libc::MSG_FASTOPEN.cast_unsigned());
    for calls in [EDGE_DENIED, CHAIN_DENIED] {
        let program = filter(&NODE.calls(calls), OWN).expect("a filter");
        for (call, at) in [
            (libc::SYS_sendto, 3),
            (libc::SYS_sendmsg, 2),
            (libc::SYS_sendmmsg, 3),
        ] {
            let with = |flags| {
                // The other arguments hold the same bits, which mean nothing there.
                let mut args = [fast; 4];
                args[at] = flags;
                verdict(&program, data4(call, args))
            };
            assert_eq!(with(0), ALLOW, "{call}");
            assert_eq!(with(plain), ALLOW, "{call}");
            assert_eq!(with(fast), EPERM, "{call}");
            assert_eq!(with(plain | fast), EPERM, "{call}");
        }
    }
}

/// The edge takes its listening sockets from the launcher (`spec/01-transport.md` TR-001): it may not bind or listen,
/// and it keeps what serving and reaching the node take.
#[test]
fn the_edge_neither_binds_nor_listens_and_still_accepts_and_connects() {
    if AUDIT_ARCH.is_none() {
        return;
    }
    let program = filter(&NODE.calls(EDGE_DENIED), OWN).expect("a filter");
    for call in [libc::SYS_bind, libc::SYS_listen, libc::SYS_execve] {
        assert_eq!(verdict(&program, data(call, [0, 0])), EPERM, "{call}");
    }
    for call in [
        libc::SYS_accept,
        libc::SYS_accept4,
        libc::SYS_connect,
        libc::SYS_getsockname,
        libc::SYS_setsockopt,
        libc::SYS_recvmsg,
        libc::SYS_ppoll,
    ] {
        assert_eq!(
            verdict(&program, data(call, [0, 0])),
            libc::SECCOMP_RET_ALLOW,
            "{call}"
        );
    }
}

/// Programs are the launcher's alone to start (`spec/06-security.md` SE-012).
#[test]
fn no_confined_process_starts_a_program() {
    if AUDIT_ARCH.is_none() {
        return;
    }
    for program in filters() {
        for call in [libc::SYS_execve, libc::SYS_execveat] {
            assert_eq!(verdict(&program, data(call, [0, 0])), EPERM, "{call}");
        }
    }
}

#[test]
fn tgkill_reaches_only_the_process_itself() {
    if AUDIT_ARCH.is_none() {
        return;
    }
    let program = filter(WALLET_DENIED, OWN).expect("a filter");
    let own = u64::from(OWN);
    assert_eq!(
        verdict(&program, data(libc::SYS_tgkill, [own, 0])),
        libc::SECCOMP_RET_ALLOW
    );
    for other in [1, own + 1, 0] {
        assert_eq!(
            verdict(&program, data(libc::SYS_tgkill, [other, 0])),
            EPERM,
            "{other}"
        );
    }
    // The kernel reads the id as an `int`: high bits over another process's id still name that process.
    assert_eq!(
        verdict(&program, data(libc::SYS_tgkill, [(1 << 32) | 1, 0])),
        EPERM
    );
}

#[test]
fn no_descriptor_is_given_another_process_as_its_owner() {
    if AUDIT_ARCH.is_none() {
        return;
    }
    let program = filter(WALLET_DENIED, OWN).expect("a filter");
    for (call, command) in [
        (libc::SYS_fcntl, 8),      // F_SETOWN
        (libc::SYS_fcntl, 15),     // F_SETOWN_EX
        (libc::SYS_ioctl, 0x8901), // FIOSETOWN
        (libc::SYS_ioctl, 0x8902), // SIOCSPGRP
    ] {
        assert_eq!(
            verdict(&program, data(call, [3, command])),
            EPERM,
            "{call} {command:#x}"
        );
    }
    for (call, command) in [
        (libc::SYS_fcntl, 1),      // F_GETFD
        (libc::SYS_fcntl, 2),      // F_SETFD
        (libc::SYS_fcntl, 4),      // F_SETFL
        (libc::SYS_fcntl, 6),      // F_SETLK, which SQLite takes
        (libc::SYS_fcntl, 9),      // F_GETOWN
        (libc::SYS_ioctl, 0x5421), // FIONBIO
    ] {
        assert_eq!(
            verdict(&program, data(call, [3, command])),
            libc::SECCOMP_RET_ALLOW,
            "{call} {command:#x}"
        );
    }
}

#[test]
fn another_architecture_or_an_x32_call_kills() {
    let Some(arch) = AUDIT_ARCH else { return };
    let program = filter(WALLET_DENIED, OWN).expect("a filter");
    // i386 (`AUDIT_ARCH_I386`), whose numbers differ: its `socketcall` is no number on the list.
    assert_eq!(
        verdict(
            &program,
            Data {
                nr: 102,
                arch: 0x4000_0003,
                args: [0; 4]
            }
        ),
        libc::SECCOMP_RET_KILL_PROCESS
    );
    if cfg!(target_arch = "x86_64") {
        // x32's own `execve` is 520.
        for nr in [
            number(libc::SYS_getpid) | X32_BIT,
            number(libc::SYS_execve) | X32_BIT,
            520 | X32_BIT,
        ] {
            assert_eq!(
                verdict(
                    &program,
                    Data {
                        nr,
                        arch,
                        args: [0; 4]
                    }
                ),
                libc::SECCOMP_RET_KILL_PROCESS
            );
        }
    }
}

#[test]
fn a_list_too_long_for_one_jump_is_refused() {
    if AUDIT_ARCH.is_none() {
        return;
    }
    let long = vec![deny("read", libc::SYS_read); 256];
    assert!(filter(&long, OWN).is_none());
    let longest = vec![deny("read", libc::SYS_read); 255];
    let program = filter(&longest, OWN).expect("a filter");
    assert_eq!(verdict(&program, data(libc::SYS_read, [0, 0])), EPERM);
    assert_eq!(
        verdict(&program, data(libc::SYS_write, [0, 0])),
        libc::SECCOMP_RET_ALLOW
    );
    // A rule with arguments jumps past the whole list, ALLOW and EPERM to its block: first in a list of 255, too far.
    let mut over = vec![WALLET_DENIED[WALLET_DENIED.len() - 1]];
    over.extend(vec![deny("read", libc::SYS_read); 254]);
    assert!(filter(&over, OWN).is_none());
    // Last in it, near enough; and the plain calls before it still reach EPERM.
    let mut near = vec![deny("read", libc::SYS_read); 254];
    near.push(WALLET_DENIED[WALLET_DENIED.len() - 1]);
    let program = filter(&near, OWN).expect("a filter");
    assert_eq!(verdict(&program, data(libc::SYS_read, [0, 0])), EPERM);
    assert_eq!(verdict(&program, data(libc::SYS_ioctl, [3, 0x8901])), EPERM);
    assert_eq!(
        verdict(&program, data(libc::SYS_ioctl, [3, 0x5421])),
        libc::SECCOMP_RET_ALLOW
    );
}

#[test]
fn rights_follow_the_abi_and_a_file_gets_only_file_rights() {
    assert_eq!(handled_fs(1), 0x1fff);
    assert_eq!(handled_fs(2), 0x3fff);
    assert_eq!(handled_fs(3), 0x7fff);
    assert_eq!(handled_fs(4), 0x7fff);
    assert_eq!(handled_fs(5), 0xffff);
    assert_eq!(handled_fs(7), 0xffff);
    // `EXECUTE`, `WRITE_FILE`, `READ_FILE`, `TRUNCATE`, `IOCTL_DEV`: a rule on a file with any other right is refused.
    let file_rights = FS_EXECUTE | FS_WRITE_FILE | FS_READ_FILE | FS_TRUNCATE | (1 << 15);
    for access in [Access::Read, Access::ReadWrite] {
        assert_eq!(allowed(access, false) & !file_rights, 0);
        // Nothing runs, and no device, socket, pipe or link is made.
        assert_eq!(
            allowed(access, true)
                & (FS_EXECUTE | (1 << 6) | (1 << 9) | (1 << 10) | (1 << 11) | (1 << 12)),
            0
        );
    }
}
