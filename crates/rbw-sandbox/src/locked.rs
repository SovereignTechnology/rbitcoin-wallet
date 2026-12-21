//! Memory that holds a secret, locked in RAM when the kernel allows it (`spec/06-security.md` §7).

use std::fmt;
use std::ptr::{self, NonNull};
use std::sync::OnceLock;

/// A buffer of bytes for a secret.
///
/// The bytes live in a page-rounded anonymous mapping of their own (`mmap`), which is locked into memory (`mlock`)
/// when the kernel allows it. The lock is best effort: a refused lock — `RLIMIT_MEMLOCK` reached, or no permission —
/// leaves the buffer usable and unlocked, and is not an error. Each buffer has its own mapping, so each locked buffer
/// costs at least a page of `RLIMIT_MEMLOCK`; a process with many secrets locks the first pages the limit gives it and
/// the rest stay swappable.
///
/// The bytes are overwritten with volatile writes, unlocked and unmapped when the value is dropped. A buffer whose
/// mapping could not be made at all falls back to a `Vec` on the heap, overwritten in the same way when dropped.
pub struct LockedBytes {
    backing: Backing,
    len: usize,
    locked: bool,
}

enum Backing {
    Mapped { ptr: NonNull<u8>, mapped: usize },
    Heap(Vec<u8>),
}

// SAFETY: a `LockedBytes` owns its mapping or vector outright; moving it to another thread moves the only owner.
unsafe impl Send for LockedBytes {}

// SAFETY: the only shared view of the bytes is the slice [`LockedBytes::expose`] returns; there is no interior
// mutability, and `Drop` runs only with unique access.
unsafe impl Sync for LockedBytes {}

impl LockedBytes {
    /// A zeroed buffer of `len` bytes, locked when the kernel allows it.
    pub fn new(len: usize) -> Self {
        if len == 0 {
            return Self {
                backing: Backing::Heap(Vec::new()),
                len: 0,
                locked: false,
            };
        }
        let page = page_size();
        let mapped = len
            .checked_add(page - 1)
            .map(|rounded| rounded / page * page);
        if let Some(mapped) = mapped
            && let Some(backing) = map_zeroed(mapped)
        {
            let locked = lock(&backing);
            return Self {
                backing,
                len,
                locked,
            };
        }
        Self {
            backing: Backing::Heap(vec![0; len]),
            len,
            locked: false,
        }
    }

    /// A buffer holding a copy of `bytes`, locked when the kernel allows it.
    pub fn from_slice(bytes: &[u8]) -> Self {
        let mut own = Self::new(bytes.len());
        own.expose_mut().copy_from_slice(bytes);
        own
    }

    /// The bytes.
    pub fn expose(&self) -> &[u8] {
        match &self.backing {
            // SAFETY: the mapping is live for as long as `self` is, holds at least `len` bytes, and is not mutated
            // while this shared reference exists.
            Backing::Mapped { ptr, .. } => unsafe {
                std::slice::from_raw_parts(ptr.as_ptr(), self.len)
            },
            Backing::Heap(bytes) => &bytes[..self.len],
        }
    }

    /// The bytes, for writing.
    pub fn expose_mut(&mut self) -> &mut [u8] {
        match &mut self.backing {
            // SAFETY: the mapping is live for as long as `self` is, holds at least `len` bytes, and `&mut self`
            // makes this the only reference to them.
            Backing::Mapped { ptr, .. } => unsafe {
                std::slice::from_raw_parts_mut(ptr.as_ptr(), self.len)
            },
            Backing::Heap(bytes) => &mut bytes[..self.len],
        }
    }

    /// The number of bytes.
    pub fn len(&self) -> usize {
        self.len
    }

    /// Whether there are no bytes.
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Whether the kernel locked the buffer into memory. `false` when a lock was refused or the buffer is empty.
    pub fn is_locked(&self) -> bool {
        self.locked
    }
}

impl Clone for LockedBytes {
    fn clone(&self) -> Self {
        Self::from_slice(self.expose())
    }
}

impl Drop for LockedBytes {
    fn drop(&mut self) {
        let len = self.len;
        match &mut self.backing {
            Backing::Mapped { ptr, mapped } => {
                // SAFETY: the mapping is live, holds `len` bytes, and `&mut self` makes this the only reference.
                let bytes = unsafe { std::slice::from_raw_parts_mut(ptr.as_ptr(), len) };
                wipe(bytes);
                if self.locked {
                    // SAFETY: `ptr` starts the live mapping of `mapped` bytes that `mlock` locked above.
                    unsafe {
                        libc::munlock(ptr.as_ptr().cast(), *mapped);
                    }
                }
                // SAFETY: `ptr` came from `mmap` with this length and is unmapped only here, once.
                unsafe {
                    libc::munmap(ptr.as_ptr().cast(), *mapped);
                }
            }
            Backing::Heap(bytes) => wipe(&mut bytes[..len]),
        }
    }
}

impl fmt::Debug for LockedBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("LockedBytes(<redacted>)")
    }
}

/// Overwrites every byte, with writes the optimizer may not leave out.
fn wipe(bytes: &mut [u8]) {
    for byte in bytes {
        // SAFETY: `byte` is a valid, aligned `u8` for the duration of the write.
        unsafe {
            ptr::write_volatile(byte, 0);
        }
    }
}

fn page_size() -> usize {
    static PAGE: OnceLock<usize> = OnceLock::new();
    *PAGE.get_or_init(|| {
        // SAFETY: `sysconf` with `_SC_PAGESIZE` reads no memory of ours and returns the page size or -1.
        let size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
        usize::try_from(size)
            .ok()
            .filter(|&size| size > 0)
            .unwrap_or(4096)
    })
}

fn map_zeroed(mapped: usize) -> Option<Backing> {
    // SAFETY: an anonymous private mapping with no address hint reads no memory of ours; it returns either
    // MAP_FAILED or a valid mapping of `mapped` bytes that belongs to this process until it is unmapped.
    let address = unsafe {
        libc::mmap(
            ptr::null_mut(),
            mapped,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
            -1,
            0,
        )
    };
    if address == libc::MAP_FAILED {
        return None;
    }
    // Left out of a core dump, as Core's locked pool is (`core:src/support/lockedpool.cpp:245-249`). Best effort, as
    // there: a kernel that refuses the advice leaves the mapping as it is.
    // SAFETY: `address` is the start of the live mapping of `mapped` bytes made above; the advice changes no byte of it.
    unsafe { libc::madvise(address, mapped, libc::MADV_DONTDUMP) };
    NonNull::new(address.cast::<u8>()).map(|ptr| Backing::Mapped { ptr, mapped })
}

fn lock(backing: &Backing) -> bool {
    match backing {
        Backing::Mapped { ptr, mapped } => {
            // SAFETY: `ptr` is the start of a live mapping of `mapped` bytes owned by the value being built.
            unsafe { libc::mlock(ptr.as_ptr().cast(), *mapped) == 0 }
        }
        Backing::Heap(_) => false,
    }
}
