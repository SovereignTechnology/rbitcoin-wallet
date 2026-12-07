//! The filter and the rights, checked without applying them: what applies them is in `tests/confine.rs`.

use libc::{BPF_ABS, BPF_JEQ, BPF_JGE, BPF_JMP, BPF_K, BPF_LD, BPF_RET, BPF_W, sock_filter};

use super::*;

/// What the kernel would do with a call of number `nr` under architecture `arch`: the filter run as the kernel runs it.
fn verdict(program: &[sock_filter], nr: u32, arch: u32) -> u32 {
    let mut accumulator = 0;
    let mut pc = 0usize;
    loop {
        let statement = program[pc];
        let code = u32::from(statement.code);
        let (jt, jf) = (usize::from(statement.jt), usize::from(statement.jf));
        if code == BPF_LD | BPF_W | BPF_ABS {
            accumulator = match statement.k {
                OFFSET_NR => nr,
                OFFSET_ARCH => arch,
                other => panic!("a load from offset {other}"),
            };
            pc += 1;
        } else if code == BPF_JMP | BPF_JEQ | BPF_K {
            pc += 1 + if accumulator == statement.k { jt } else { jf };
        } else if code == BPF_JMP | BPF_JGE | BPF_K {
            pc += 1 + if accumulator >= statement.k { jt } else { jf };
        } else if code == BPF_RET | BPF_K {
            return statement.k;
        } else {
            panic!("an instruction {code:#x} the filter does not use");
        }
    }
}

const EPERM: u32 = libc::SECCOMP_RET_ERRNO | 1;

fn number(call: c_long) -> u32 {
    u32::try_from(call).expect("a call number")
}

#[test]
fn every_listed_call_is_denied_and_others_pass() {
    let Some(arch) = AUDIT_ARCH else { return };
    let program = filter(WALLET_DENIED).expect("a filter");
    for call in WALLET_DENIED {
        assert_eq!(
            verdict(&program, number(call.number), arch),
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
        libc::SYS_fcntl,
        libc::SYS_futex,
        libc::SYS_clone,
        libc::SYS_clone3,
        libc::SYS_mmap,
        libc::SYS_getrandom,
        libc::SYS_tgkill,
        libc::SYS_recvmsg,
        libc::SYS_sendmsg,
        libc::SYS_fsync,
        libc::SYS_exit_group,
    ] {
        assert_eq!(
            verdict(&program, number(call), arch),
            libc::SECCOMP_RET_ALLOW,
            "{call}"
        );
    }
}

#[test]
fn another_architecture_or_an_x32_call_kills() {
    let Some(arch) = AUDIT_ARCH else { return };
    let program = filter(WALLET_DENIED).expect("a filter");
    // i386 (`AUDIT_ARCH_I386`), whose numbers differ: its `socketcall` is no number on the list.
    assert_eq!(
        verdict(&program, 102, 0x4000_0003),
        libc::SECCOMP_RET_KILL_PROCESS
    );
    if cfg!(target_arch = "x86_64") {
        for call in [libc::SYS_getpid, libc::SYS_execve] {
            assert_eq!(
                verdict(&program, number(call) | X32_BIT, arch),
                libc::SECCOMP_RET_KILL_PROCESS
            );
        }
        // x32's own `execve` is 520.
        assert_eq!(
            verdict(&program, 520 | X32_BIT, arch),
            libc::SECCOMP_RET_KILL_PROCESS
        );
    }
}

#[test]
fn a_list_too_long_for_one_jump_is_refused() {
    if AUDIT_ARCH.is_none() {
        return;
    }
    let long = vec![call("read", libc::SYS_read); 256];
    assert!(filter(&long).is_none());
    let longest = vec![call("read", libc::SYS_read); 255];
    let program = filter(&longest).expect("a filter");
    let arch = AUDIT_ARCH.expect("an architecture");
    assert_eq!(verdict(&program, number(libc::SYS_read), arch), EPERM);
    assert_eq!(
        verdict(&program, number(libc::SYS_write), arch),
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
    let file_rights = 1 | FS_WRITE_FILE | FS_READ_FILE | FS_TRUNCATE | (1 << 15);
    for access in [Access::Read, Access::ReadWrite] {
        assert_eq!(allowed(access, false) & !file_rights, 0);
        // Nothing runs, and no device, socket, pipe or link is made.
        assert_eq!(
            allowed(access, true) & (1 | (1 << 6) | (1 << 9) | (1 << 10) | (1 << 11) | (1 << 12)),
            0
        );
    }
}
