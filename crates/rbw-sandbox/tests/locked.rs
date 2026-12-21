//! Locked memory for secrets, tried in its own process: the kernel's count of locked pages (`VmLck` in
//! `/proc/self/status`) is the process's, so no other test may lock memory while it is read (`spec/06-security.md` §7).
//!
//! A kernel or a `RLIMIT_MEMLOCK` that refuses the lock is not a failure — the lock is best effort — but then nothing
//! may have been locked either, and the buffer must still work. With `RBW_SANDBOX_REQUIRE=1`, which the gate sets, a
//! refused lock is a failure: there the test shows that the lock is taken, not only that a refusal is harmless.
//!
//! Every buffer's mapping is also left out of a core dump (`dd` in its `VmFlags`), as Core's locked pool is.

#![allow(clippy::print_stdout, clippy::expect_used, clippy::unwrap_used)]

use std::fs;

use rbw_sandbox::LockedBytes;

fn main() {
    let empty = LockedBytes::new(0);
    assert!(empty.is_empty());
    assert_eq!(empty.len(), 0);
    assert_eq!(empty.expose(), b"".as_slice());
    assert!(!empty.is_locked());

    let initial = vmlck_kib();
    let secret = LockedBytes::from_slice(b"a secret");
    assert_eq!(secret.len(), 8);
    assert_eq!(secret.expose(), b"a secret".as_slice());
    let locked = secret.is_locked();
    let after_one = vmlck_kib();
    if std::env::var_os("RBW_SANDBOX_REQUIRE").is_some_and(|value| value == "1") {
        assert!(locked, "RBW_SANDBOX_REQUIRE=1 and the lock was refused");
    }
    if locked {
        assert!(
            after_one > initial,
            "mlock succeeded but VmLck did not rise: {initial} -> {after_one} kB"
        );
    } else {
        assert_eq!(
            after_one, initial,
            "mlock was refused but VmLck changed: {initial} -> {after_one} kB"
        );
    }

    let mut copy = secret.clone();
    assert_eq!(copy.expose(), secret.expose());
    copy.expose_mut()[0] = b'A';
    assert_eq!(secret.expose(), b"a secret".as_slice());
    assert_eq!(copy.expose(), b"A secret".as_slice());
    drop(copy);
    drop(secret);
    let after_release = vmlck_kib();
    if locked {
        assert_eq!(
            after_release, initial,
            "the locked pages were not released: {initial} -> {after_release} kB"
        );
    }

    let big = LockedBytes::new(64 * 1024);
    assert_eq!(big.len(), 64 * 1024);
    assert!(big.expose().iter().all(|&byte| byte == 0));
    let big_locked = big.is_locked();
    let with_big = vmlck_kib();
    assert!(
        dont_dump(big.expose().as_ptr().addr()),
        "the 64 KiB buffer's mapping is not left out of a core dump"
    );
    if big_locked {
        assert!(
            with_big >= after_release + 64,
            "a 64 KiB buffer was locked but VmLck rose only {after_release} -> {with_big} kB"
        );
    } else {
        assert_eq!(
            with_big, after_release,
            "the 64 KiB lock was refused but VmLck changed: {after_release} -> {with_big} kB"
        );
    }
    drop(big);
    let final_kib = vmlck_kib();
    if big_locked {
        assert_eq!(final_kib, after_release, "the 64 KiB buffer stayed locked");
    }

    println!(
        "locked memory: locks {}; VmLck {initial} -> {after_one} -> {after_release} -> {with_big} -> {final_kib} kB",
        if locked {
            "applied"
        } else {
            "refused (best effort)"
        }
    );
}

/// Whether the mapping that holds `address` is left out of a core dump: `dd` in its `VmFlags` (`/proc/self/smaps`).
fn dont_dump(address: usize) -> bool {
    let smaps = fs::read_to_string("/proc/self/smaps").unwrap();
    let mut inside = false;
    for line in smaps.lines() {
        let range = line
            .split_once(' ')
            .and_then(|(range, _)| range.split_once('-'));
        if let Some((start, end)) = range
            && let (Ok(start), Ok(end)) = (
                usize::from_str_radix(start, 16),
                usize::from_str_radix(end, 16),
            )
        {
            inside = (start..end).contains(&address);
        } else if inside && let Some(flags) = line.strip_prefix("VmFlags:") {
            return flags.split_whitespace().any(|flag| flag == "dd");
        }
    }
    false
}

fn vmlck_kib() -> u64 {
    let status = match fs::read_to_string("/proc/self/status") {
        Ok(status) => status,
        Err(why) => panic!("cannot read /proc/self/status: {why}"),
    };
    for line in status.lines() {
        if let Some(value) = line.strip_prefix("VmLck:") {
            let number = value.trim().trim_end_matches("kB").trim();
            return match number.parse() {
                Ok(kib) => kib,
                Err(why) => panic!("VmLck is not a number: {why}"),
            };
        }
    }
    panic!("/proc/self/status has no VmLck line");
}
