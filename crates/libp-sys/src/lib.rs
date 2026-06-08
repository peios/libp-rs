// libp-sys — direct kernel syscall invocation. no_std, no libc.
//
// Per the peios-rs design doc, syscalls are invoked via direct inline
// asm rather than through the C library. This keeps the entire libp
// stack libc-free, removes a layer that doesn't help us (libc's
// `syscall(3)` is just an asm wrapper), and pre-aligns the path to
// Tier 3 (replacing musl entirely).
//
// This is the libp-rs analogue of libp-go's `internal/sys` package: the
// raw syscall mechanism plus the EINTR-retry helper that safe-API
// wrappers loop their invocations through.
//
// Architecture support: x86_64 only for v1. aarch64 stubs come when
// Peios runs on that arch.
//
// Each `syscall<N>` returns the raw signed kernel return code:
//   - On success, a non-negative value (fd, byte count, etc.).
//   - On failure, `-errno` (negative).
//
// Callers in `libp-*::raw` wrap these in typed signatures; the safe layer
// above invokes them through `eintr_retry`.

#![cfg_attr(not(feature = "std"), no_std)]
#![allow(clippy::too_many_arguments)]

use libp_errno::EINTR;

#[cfg(target_arch = "x86_64")]
pub use x86_64::*;

#[cfg(target_arch = "x86_64")]
mod x86_64 {
    use core::arch::asm;

    // Safety contract shared by all syscall<N> functions in this module:
    //
    //   - The kernel may interpret any of the argument registers as a
    //     pointer. The caller must ensure that any pointer-shaped
    //     argument points to a valid, properly-aligned memory region of
    //     the size the kernel expects for the given syscall.
    //   - Some syscalls modify caller memory (e.g. `read(2)` writes the
    //     buffer). The caller must hold exclusive access for the
    //     duration of the call.
    //   - The syscall instruction does not preserve `rcx` or `r11`; this
    //     is encoded in the `out("rcx")` / `out("r11")` clobbers below.
    //   - The call is `nostack` and `preserves_flags`. It must not be
    //     used for syscalls that the kernel documents as clobbering
    //     either property (Linux x86_64 has none in current use).

    /// 0-argument syscall.
    ///
    /// # Safety
    /// See the module-level contract: the caller must ensure the syscall
    /// number is valid and the kernel side has no side-effects on memory
    /// the caller is currently accessing.
    #[inline]
    pub unsafe fn syscall0(n: i64) -> i64 {
        let ret: i64;
        unsafe {
            asm!(
                "syscall",
                inlateout("rax") n => ret,
                out("rcx") _,
                out("r11") _,
                options(nostack, preserves_flags),
            );
        }
        ret
    }

    /// 1-argument syscall.
    ///
    /// # Safety
    /// See the module-level contract.
    #[inline]
    pub unsafe fn syscall1(n: i64, a1: u64) -> i64 {
        let ret: i64;
        unsafe {
            asm!(
                "syscall",
                inlateout("rax") n => ret,
                in("rdi") a1,
                out("rcx") _,
                out("r11") _,
                options(nostack, preserves_flags),
            );
        }
        ret
    }

    /// 2-argument syscall.
    ///
    /// # Safety
    /// See the module-level contract.
    #[inline]
    pub unsafe fn syscall2(n: i64, a1: u64, a2: u64) -> i64 {
        let ret: i64;
        unsafe {
            asm!(
                "syscall",
                inlateout("rax") n => ret,
                in("rdi") a1,
                in("rsi") a2,
                out("rcx") _,
                out("r11") _,
                options(nostack, preserves_flags),
            );
        }
        ret
    }

    /// 3-argument syscall.
    ///
    /// # Safety
    /// See the module-level contract.
    #[inline]
    pub unsafe fn syscall3(n: i64, a1: u64, a2: u64, a3: u64) -> i64 {
        let ret: i64;
        unsafe {
            asm!(
                "syscall",
                inlateout("rax") n => ret,
                in("rdi") a1,
                in("rsi") a2,
                in("rdx") a3,
                out("rcx") _,
                out("r11") _,
                options(nostack, preserves_flags),
            );
        }
        ret
    }

    /// 4-argument syscall.
    ///
    /// # Safety
    /// See the module-level contract.
    #[inline]
    pub unsafe fn syscall4(n: i64, a1: u64, a2: u64, a3: u64, a4: u64) -> i64 {
        let ret: i64;
        unsafe {
            asm!(
                "syscall",
                inlateout("rax") n => ret,
                in("rdi") a1,
                in("rsi") a2,
                in("rdx") a3,
                in("r10") a4,
                out("rcx") _,
                out("r11") _,
                options(nostack, preserves_flags),
            );
        }
        ret
    }

    /// 5-argument syscall.
    ///
    /// # Safety
    /// See the module-level contract.
    #[inline]
    pub unsafe fn syscall5(n: i64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64) -> i64 {
        let ret: i64;
        unsafe {
            asm!(
                "syscall",
                inlateout("rax") n => ret,
                in("rdi") a1,
                in("rsi") a2,
                in("rdx") a3,
                in("r10") a4,
                in("r8") a5,
                out("rcx") _,
                out("r11") _,
                options(nostack, preserves_flags),
            );
        }
        ret
    }

    /// 6-argument syscall.
    ///
    /// # Safety
    /// See the module-level contract.
    #[inline]
    pub unsafe fn syscall6(n: i64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64, a6: u64) -> i64 {
        let ret: i64;
        unsafe {
            asm!(
                "syscall",
                inlateout("rax") n => ret,
                in("rdi") a1,
                in("rsi") a2,
                in("rdx") a3,
                in("r10") a4,
                in("r8") a5,
                in("r9") a6,
                out("rcx") _,
                out("r11") _,
                options(nostack, preserves_flags),
            );
        }
        ret
    }

    // ----- well-known generic Linux syscall numbers used by helpers below -----

    /// Linux x86_64 `__NR_ioctl`.
    pub const SYS_IOCTL: i64 = 16;

    /// Linux x86_64 `__NR_close`.
    pub const SYS_CLOSE: i64 = 3;

    /// Linux x86_64 `__NR_mmap`.
    pub const SYS_MMAP: i64 = 9;

    /// Linux x86_64 `__NR_munmap`.
    pub const SYS_MUNMAP: i64 = 11;

    /// Linux x86_64 `__NR_futex`.
    pub const SYS_FUTEX: i64 = 202;

    /// Linux x86_64 `__NR_rt_sigprocmask`.
    pub const SYS_RT_SIGPROCMASK: i64 = 14;

    /// Linux x86_64 `__NR_signalfd4`.
    pub const SYS_SIGNALFD4: i64 = 289;

    /// Linux x86_64 `__NR_clock_gettime`.
    pub const SYS_CLOCK_GETTIME: i64 = 228;

    /// Linux x86_64 `__NR_wait4`.
    pub const SYS_WAIT4: i64 = 61;
}

#[cfg(not(target_arch = "x86_64"))]
compile_error!(
    "libp-sys currently supports only x86_64. \
     Add per-arch asm stubs to crates/libp-sys/src/lib.rs when porting."
);

// ---------------------------------------------------------------------------
// Common helpers built on the raw syscalls above. These are still
// `unsafe` since the kernel can read memory the caller passes through
// pointer-shaped arguments.
// ---------------------------------------------------------------------------

/// Invoke `ioctl(fd, req, arg)`. `arg` is treated as opaque — pass the
/// pointer's bit pattern as `u64`.
///
/// # Safety
/// If `arg` is a pointer, the caller must ensure it points to a valid,
/// properly-aligned memory region of the size the kernel expects for
/// the given `req`. `fd` must be a valid open file descriptor of a
/// driver/object the kernel knows how to dispatch.
#[inline]
pub unsafe fn ioctl(fd: i32, req: u64, arg: u64) -> i64 {
    unsafe { syscall3(SYS_IOCTL, fd as u64, req, arg) }
}

/// Invoke `close(fd)`. Returns 0 on success or `-errno` on failure.
///
/// # Safety
/// The caller must ensure no other code in the process is concurrently
/// using `fd`; closing a file descriptor that another thread is using
/// is a classic use-after-free.
#[inline]
pub unsafe fn close(fd: i32) -> i64 {
    unsafe { syscall1(SYS_CLOSE, fd as u64) }
}

// ---------------------------------------------------------------------------
// Signal constants and helpers. These are Linux x86_64 raw syscall ABI values.
// ---------------------------------------------------------------------------

/// `sigprocmask` operation: add the supplied signals to the blocked set.
pub const SIG_BLOCK: i32 = 0;

/// Linux signal number for SIGKILL. This signal cannot be blocked.
pub const SIGKILL: u32 = 9;

/// Linux signal number for SIGSTOP. This signal cannot be blocked.
pub const SIGSTOP: u32 = 19;

/// Highest Linux signal number in the supported x86_64 signal set.
pub const LINUX_SIGNAL_MAX: u32 = 64;

/// Raw kernel signal-set byte count for x86_64 `rt_sigprocmask`/`signalfd4`.
pub const KERNEL_SIGSET_BYTES: usize = core::mem::size_of::<KernelSigSet>();

/// `signalfd4` flag: mark the returned fd close-on-exec.
pub const SFD_CLOEXEC: i32 = 0o2000000;

/// `signalfd4` flag: make the returned fd nonblocking.
pub const SFD_NONBLOCK: i32 = 0o0004000;

/// Linux x86_64 raw kernel signal set.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct KernelSigSet {
    bits: u64,
}

impl KernelSigSet {
    /// Return an empty signal set.
    #[inline]
    pub const fn empty() -> Self {
        Self { bits: 0 }
    }

    /// Return the PSD-007 PID 1 mask containing every blockable Linux signal.
    #[inline]
    pub const fn all_blockable() -> Self {
        let mut set = Self::empty();
        let mut signal = 1;
        while signal <= LINUX_SIGNAL_MAX {
            if signal != SIGKILL && signal != SIGSTOP {
                set = set.with_signal_unchecked(signal);
            }
            signal += 1;
        }
        set
    }

    /// Return this set with `signal` inserted, or `None` if out of range.
    #[inline]
    pub const fn with_signal(self, signal: u32) -> Option<Self> {
        if signal == 0 || signal > LINUX_SIGNAL_MAX {
            None
        } else {
            Some(self.with_signal_unchecked(signal))
        }
    }

    /// Return whether `signal` is present in this set.
    #[inline]
    pub const fn contains(self, signal: u32) -> bool {
        if signal == 0 || signal > LINUX_SIGNAL_MAX {
            false
        } else {
            (self.bits & signal_bit(signal)) != 0
        }
    }

    /// Return the raw kernel bitset value.
    #[inline]
    pub const fn bits(self) -> u64 {
        self.bits
    }

    #[inline]
    const fn with_signal_unchecked(mut self, signal: u32) -> Self {
        self.bits |= signal_bit(signal);
        self
    }
}

#[inline]
const fn signal_bit(signal: u32) -> u64 {
    1u64 << (signal - 1)
}

/// Invoke `rt_sigprocmask(how, set, oldset, sizeof(kernel_sigset_t))`.
///
/// # Safety
/// `set`, when non-null, must point to a valid `KernelSigSet`. `oldset`, when
/// non-null, must point to writable storage for a `KernelSigSet`.
#[inline]
pub unsafe fn rt_sigprocmask(how: i32, set: *const KernelSigSet, oldset: *mut KernelSigSet) -> i64 {
    unsafe {
        syscall4(
            SYS_RT_SIGPROCMASK,
            how as u64,
            set as u64,
            oldset as u64,
            KERNEL_SIGSET_BYTES as u64,
        )
    }
}

/// Invoke `signalfd4(fd, mask, sizeof(kernel_sigset_t), flags)`.
///
/// # Safety
/// `mask` must point to a valid `KernelSigSet`. `fd`, when non-negative, must
/// be an open signalfd descriptor owned by the caller.
#[inline]
pub unsafe fn signalfd4(fd: i32, mask: *const KernelSigSet, flags: i32) -> i64 {
    unsafe {
        syscall4(
            SYS_SIGNALFD4,
            fd as u64,
            mask as u64,
            KERNEL_SIGSET_BYTES as u64,
            flags as u64,
        )
    }
}

/// Fixed Linux `struct signalfd_siginfo` payload returned by `read(signalfd)`.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SignalfdSiginfo {
    pub ssi_signo: u32,
    pub ssi_errno: i32,
    pub ssi_code: i32,
    pub ssi_pid: u32,
    pub ssi_uid: u32,
    pub ssi_fd: i32,
    pub ssi_tid: u32,
    pub ssi_band: u32,
    pub ssi_overrun: u32,
    pub ssi_trapno: u32,
    pub ssi_status: i32,
    pub ssi_int: i32,
    pub ssi_ptr: u64,
    pub ssi_utime: u64,
    pub ssi_stime: u64,
    pub ssi_addr: u64,
    pub ssi_addr_lsb: u16,
    pub __pad2: u16,
    pub ssi_syscall: i32,
    pub ssi_call_addr: u64,
    pub ssi_arch: u32,
    pub __pad: [u8; 28],
}

impl Default for SignalfdSiginfo {
    fn default() -> Self {
        Self {
            ssi_signo: 0,
            ssi_errno: 0,
            ssi_code: 0,
            ssi_pid: 0,
            ssi_uid: 0,
            ssi_fd: 0,
            ssi_tid: 0,
            ssi_band: 0,
            ssi_overrun: 0,
            ssi_trapno: 0,
            ssi_status: 0,
            ssi_int: 0,
            ssi_ptr: 0,
            ssi_utime: 0,
            ssi_stime: 0,
            ssi_addr: 0,
            ssi_addr_lsb: 0,
            __pad2: 0,
            ssi_syscall: 0,
            ssi_call_addr: 0,
            ssi_arch: 0,
            __pad: [0; 28],
        }
    }
}

/// Fixed byte size of Linux `struct signalfd_siginfo`.
pub const SIGNALFD_SIGINFO_BYTES: usize = core::mem::size_of::<SignalfdSiginfo>();

// ---------------------------------------------------------------------------
// mmap / futex constants and helpers. Generic across Linux architectures;
// the numeric values are stable ABI.
// ---------------------------------------------------------------------------

/// `mmap` protection bit: pages may be read.
pub const PROT_READ: i32 = 0x1;

/// `mmap` protection bit: pages may be written.
pub const PROT_WRITE: i32 = 0x2;

/// `mmap` flag: the mapping is shared — writes carry through to the
/// backing object and are visible to other mappers.
pub const MAP_SHARED: i32 = 0x1;

/// `futex` operation: wait until the futex word at `uaddr` changes.
pub const FUTEX_WAIT: i32 = 0;

/// POSIX `struct timespec`. Used for syscall timeouts (e.g. `futex`).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Timespec {
    /// Whole seconds.
    pub tv_sec: i64,
    /// Nanoseconds (`0..1_000_000_000`).
    pub tv_nsec: i64,
}

/// Linux `CLOCK_MONOTONIC`.
pub const CLOCK_MONOTONIC: i32 = 1;

/// Invoke `clock_gettime(clock_id, ts)`. Returns 0 on success or `-errno`.
///
/// # Safety
/// `ts` must point to a valid, writable, properly aligned `Timespec` that
/// outlives the syscall.
#[inline]
pub unsafe fn clock_gettime(clock_id: i32, ts: *mut Timespec) -> i64 {
    unsafe { syscall2(SYS_CLOCK_GETTIME, clock_id as u64, ts as u64) }
}

// ---------------------------------------------------------------------------
// Child reaping constants and helpers.
// ---------------------------------------------------------------------------

/// `wait4` option: return immediately if no child has changed state.
pub const WNOHANG: i32 = 1;

/// Invoke `wait4(pid, status, options, rusage)`.
///
/// # Safety
/// `status`, when non-null, must point to writable storage for the kernel wait
/// status. `rusage`, when non-null, must point to writable storage for the
/// platform `struct rusage`. `pid` and `options` must be valid for `wait4`.
#[inline]
pub unsafe fn wait4(pid: i32, status: *mut i32, options: i32, rusage: *mut u8) -> i64 {
    unsafe {
        syscall4(
            SYS_WAIT4,
            pid as u64,
            status as u64,
            options as u64,
            rusage as u64,
        )
    }
}

/// Invoke `mmap(addr, len, prot, flags, fd, offset)`.
///
/// Returns the mapped address as a non-negative value, or `-errno` on
/// failure. Valid userspace addresses sit well within the positive `i64`
/// range, so callers may treat any negative return as the error case.
///
/// # Safety
/// `fd` must be a valid file descriptor that supports mapping. The caller
/// is responsible for eventually `munmap`-ing the returned region and for
/// not aliasing it unsafely.
#[inline]
pub unsafe fn mmap(addr: *mut u8, len: usize, prot: i32, flags: i32, fd: i32, offset: i64) -> i64 {
    unsafe {
        syscall6(
            SYS_MMAP,
            addr as u64,
            len as u64,
            prot as u64,
            flags as u64,
            fd as u64,
            offset as u64,
        )
    }
}

/// Invoke `munmap(addr, len)`. Returns 0 on success or `-errno`.
///
/// # Safety
/// `addr` and `len` must describe a region previously returned by `mmap`.
/// No live references into the region may exist when it is unmapped.
#[inline]
pub unsafe fn munmap(addr: *mut u8, len: usize) -> i64 {
    unsafe { syscall2(SYS_MUNMAP, addr as u64, len as u64) }
}

/// Invoke `futex(uaddr, FUTEX_WAIT, val, timeout, NULL, 0)` — a *shared*
/// (non-private) wait.
///
/// Returns 0 when woken, or `-errno`: `-EAGAIN` if `*uaddr != val` (the
/// wait was never entered — treat as a spurious wake), `-ETIMEDOUT` if
/// `timeout` elapsed, `-EINTR` if a signal arrived.
///
/// The wait is deliberately shared (no `FUTEX_PRIVATE_FLAG`): KMES wakes
/// ring-buffer consumers using the shared futex key derived from the
/// producer page's backing inode, so a private wait would never match.
///
/// # Safety
/// `uaddr` must point to a valid, aligned `u32` in mapped memory. If
/// `timeout` is non-null it must point to a valid `Timespec` that
/// outlives the call.
#[inline]
pub unsafe fn futex_wait(uaddr: *const u32, val: u32, timeout: *const Timespec) -> i64 {
    unsafe {
        syscall6(
            SYS_FUTEX,
            uaddr as u64,
            FUTEX_WAIT as u64,
            val as u64,
            timeout as u64,
            0,
            0,
        )
    }
}

// ---------------------------------------------------------------------------
// Retry helper. Most safe-API wrappers in libp-* should loop their syscall
// invocation through this so callers don't see EINTR. Event-wait APIs
// explicitly bypass it. (libp-go's `internal/sys.Retry`.)
// ---------------------------------------------------------------------------

/// Call `op` until it returns something other than `-EINTR`.
///
/// `op` must return the raw signed syscall return code (negative on
/// error). This helper exists so that libp-* safe-API wrappers can hide
/// signal-interrupt noise from callers without writing the retry loop
/// at every call site.
#[inline]
pub fn eintr_retry<F>(mut op: F) -> i64
where
    F: FnMut() -> i64,
{
    loop {
        let rc = op();
        if rc != -(EINTR as i64) {
            return rc;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::mem::{MaybeUninit, align_of, size_of};

    fn signalfd_siginfo_offset_of(field: fn(*const SignalfdSiginfo) -> *const u8) -> usize {
        let uninit = MaybeUninit::<SignalfdSiginfo>::uninit();
        let base = uninit.as_ptr();
        field(base) as usize - base as usize
    }

    fn timespec_offset_of(field: fn(*const Timespec) -> *const u8) -> usize {
        let uninit = MaybeUninit::<Timespec>::uninit();
        let base = uninit.as_ptr();
        field(base) as usize - base as usize
    }

    #[test]
    fn all_blockable_signal_set_includes_blockable_signals() {
        let set = KernelSigSet::all_blockable();

        assert!(set.contains(1));
        assert!(set.contains(2));
        assert!(set.contains(63));
        assert!(set.contains(LINUX_SIGNAL_MAX));
    }

    #[test]
    fn all_blockable_signal_set_excludes_unblockable_signals() {
        let set = KernelSigSet::all_blockable();

        assert!(!set.contains(SIGKILL));
        assert!(!set.contains(SIGSTOP));
    }

    #[test]
    fn signal_set_uses_one_based_signal_bits() {
        let first = KernelSigSet::empty().with_signal(1).unwrap();
        let last = KernelSigSet::empty().with_signal(LINUX_SIGNAL_MAX).unwrap();

        assert_eq!(first.bits(), 1);
        assert_eq!(last.bits(), 1u64 << 63);
    }

    #[test]
    fn signal_set_rejects_out_of_range_signals() {
        assert_eq!(KernelSigSet::empty().with_signal(0), None);
        assert_eq!(
            KernelSigSet::empty().with_signal(LINUX_SIGNAL_MAX + 1),
            None
        );
        assert!(!KernelSigSet::all_blockable().contains(0));
        assert!(!KernelSigSet::all_blockable().contains(LINUX_SIGNAL_MAX + 1));
    }

    #[test]
    fn signal_abi_constants_match_linux_x86_64_headers() {
        assert_eq!(SYS_RT_SIGPROCMASK, 14);
        assert_eq!(SYS_SIGNALFD4, 289);
        assert_eq!(SIG_BLOCK, 0);
        assert_eq!(SIGKILL, 9);
        assert_eq!(SIGSTOP, 19);
        assert_eq!(LINUX_SIGNAL_MAX, 64);
        assert_eq!(KERNEL_SIGSET_BYTES, 8);
        assert_eq!(SFD_NONBLOCK, 0o0004000);
        assert_eq!(SFD_CLOEXEC, 0o2000000);
    }

    #[test]
    fn clock_gettime_abi_constants_match_linux_x86_64_headers() {
        assert_eq!(SYS_CLOCK_GETTIME, 228);
        assert_eq!(CLOCK_MONOTONIC, 1);
    }

    #[test]
    fn wait4_abi_constants_match_linux_x86_64_headers() {
        assert_eq!(SYS_WAIT4, 61);
        assert_eq!(WNOHANG, 1);
    }

    #[test]
    fn wait4_wrapper_type_accepts_waitpid_style_arguments() {
        let _wait4: unsafe fn(i32, *mut i32, i32, *mut u8) -> i64 = wait4;
    }

    #[test]
    fn timespec_layout_matches_linux_kernel_timespec() {
        assert_eq!(size_of::<Timespec>(), 16);
        assert_eq!(align_of::<Timespec>(), 8);
        assert_eq!(
            timespec_offset_of(|base| unsafe { core::ptr::addr_of!((*base).tv_sec).cast::<u8>() }),
            0
        );
        assert_eq!(
            timespec_offset_of(|base| unsafe { core::ptr::addr_of!((*base).tv_nsec).cast::<u8>() }),
            8
        );
    }

    #[test]
    fn signalfd_siginfo_layout_matches_linux_header_size_and_alignment() {
        assert_eq!(SIGNALFD_SIGINFO_BYTES, 128);
        assert_eq!(size_of::<SignalfdSiginfo>(), 128);
        assert_eq!(align_of::<SignalfdSiginfo>(), 8);
    }

    #[test]
    fn signalfd_siginfo_layout_places_signo_first() {
        assert_eq!(
            signalfd_siginfo_offset_of(|base| unsafe {
                core::ptr::addr_of!((*base).ssi_signo).cast::<u8>()
            }),
            0
        );
    }

    #[test]
    fn signalfd_siginfo_layout_matches_selected_linux_offsets() {
        assert_eq!(
            signalfd_siginfo_offset_of(|base| unsafe {
                core::ptr::addr_of!((*base).ssi_pid).cast::<u8>()
            }),
            12
        );
        assert_eq!(
            signalfd_siginfo_offset_of(|base| unsafe {
                core::ptr::addr_of!((*base).ssi_ptr).cast::<u8>()
            }),
            48
        );
        assert_eq!(
            signalfd_siginfo_offset_of(|base| unsafe {
                core::ptr::addr_of!((*base).ssi_addr_lsb).cast::<u8>()
            }),
            80
        );
        assert_eq!(
            signalfd_siginfo_offset_of(|base| unsafe {
                core::ptr::addr_of!((*base).ssi_call_addr).cast::<u8>()
            }),
            88
        );
        assert_eq!(
            signalfd_siginfo_offset_of(|base| unsafe {
                core::ptr::addr_of!((*base).ssi_arch).cast::<u8>()
            }),
            96
        );
        assert_eq!(
            signalfd_siginfo_offset_of(|base| unsafe {
                core::ptr::addr_of!((*base).__pad).cast::<u8>()
            }),
            100
        );
    }
}
