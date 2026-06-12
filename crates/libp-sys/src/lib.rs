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

    /// Linux x86_64 `__NR_read`.
    pub const SYS_READ: i64 = 0;

    /// Linux x86_64 `__NR_write`.
    pub const SYS_WRITE: i64 = 1;

    /// Linux x86_64 `__NR_execve`.
    pub const SYS_EXECVE: i64 = 59;

    /// Linux x86_64 `__NR_exit`.
    pub const SYS_EXIT: i64 = 60;

    /// Linux x86_64 `__NR_openat`.
    pub const SYS_OPENAT: i64 = 257;

    /// Linux x86_64 `__NR_mkdirat`.
    pub const SYS_MKDIRAT: i64 = 258;

    /// Linux x86_64 `__NR_chdir`.
    pub const SYS_CHDIR: i64 = 80;

    /// Linux x86_64 `__NR_fcntl`.
    pub const SYS_FCNTL: i64 = 72;

    /// Linux x86_64 `__NR_dup3`.
    pub const SYS_DUP3: i64 = 292;

    /// Linux x86_64 `__NR_ioctl`.
    pub const SYS_IOCTL: i64 = 16;

    /// Linux x86_64 `__NR_close`.
    pub const SYS_CLOSE: i64 = 3;

    /// Linux x86_64 `__NR_pipe2`.
    pub const SYS_PIPE2: i64 = 293;

    /// Linux x86_64 `__NR_clone3`.
    pub const SYS_CLONE3: i64 = 435;

    /// Linux x86_64 `__NR_mmap`.
    pub const SYS_MMAP: i64 = 9;

    /// Linux x86_64 `__NR_munmap`.
    pub const SYS_MUNMAP: i64 = 11;

    /// Linux x86_64 `__NR_futex`.
    pub const SYS_FUTEX: i64 = 202;

    /// Linux x86_64 `__NR_rt_sigprocmask`.
    pub const SYS_RT_SIGPROCMASK: i64 = 14;

    /// Linux x86_64 `__NR_rt_sigaction`.
    pub const SYS_RT_SIGACTION: i64 = 13;

    /// Linux x86_64 `__NR_signalfd4`.
    pub const SYS_SIGNALFD4: i64 = 289;

    /// Linux x86_64 `__NR_clock_gettime`.
    pub const SYS_CLOCK_GETTIME: i64 = 228;

    /// Linux x86_64 `__NR_clock_settime`.
    pub const SYS_CLOCK_SETTIME: i64 = 227;

    /// Linux x86_64 `__NR_wait4`.
    pub const SYS_WAIT4: i64 = 61;

    /// Linux x86_64 `__NR_rmdir`.
    pub const SYS_RMDIR: i64 = 84;

    /// Linux x86_64 `__NR_socket`.
    pub const SYS_SOCKET: i64 = 41;

    /// Linux x86_64 `__NR_recvmsg`.
    pub const SYS_RECVMSG: i64 = 47;

    /// Linux x86_64 `__NR_bind`.
    pub const SYS_BIND: i64 = 49;

    /// Linux x86_64 `__NR_setsockopt`.
    pub const SYS_SETSOCKOPT: i64 = 54;

    /// Linux x86_64 `__NR_pidfd_send_signal`.
    pub const SYS_PIDFD_SEND_SIGNAL: i64 = 424;

    /// Linux x86_64 `__NR_epoll_wait`.
    pub const SYS_EPOLL_WAIT: i64 = 232;

    /// Linux x86_64 `__NR_epoll_ctl`.
    pub const SYS_EPOLL_CTL: i64 = 233;

    /// Linux x86_64 `__NR_timerfd_create`.
    pub const SYS_TIMERFD_CREATE: i64 = 283;

    /// Linux x86_64 `__NR_timerfd_settime`.
    pub const SYS_TIMERFD_SETTIME: i64 = 286;

    /// Linux x86_64 `__NR_epoll_create1`.
    pub const SYS_EPOLL_CREATE1: i64 = 291;

    /// Linux x86_64 `__NR_setrlimit`.
    pub const SYS_SETRLIMIT: i64 = 160;

    /// Linux x86_64 `__NR_mount`.
    pub const SYS_MOUNT: i64 = 165;

    /// Linux x86_64 `__NR_sync`.
    pub const SYS_SYNC: i64 = 162;

    /// Linux x86_64 `__NR_reboot`.
    pub const SYS_REBOOT: i64 = 169;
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

/// Invoke `read(fd, buffer, len)`.
///
/// # Safety
/// `fd` must be readable, and `buffer` must point to writable storage of at
/// least `len` bytes for the duration of the syscall.
#[inline]
pub unsafe fn read(fd: i32, buffer: *mut u8, len: usize) -> i64 {
    unsafe { syscall3(SYS_READ, fd as u64, buffer as u64, len as u64) }
}

/// Invoke `write(fd, buffer, len)`.
///
/// # Safety
/// `fd` must be writable, and `buffer` must point to readable storage of at
/// least `len` bytes for the duration of the syscall.
#[inline]
pub unsafe fn write(fd: i32, buffer: *const u8, len: usize) -> i64 {
    unsafe { syscall3(SYS_WRITE, fd as u64, buffer as u64, len as u64) }
}

/// Invoke `mkdirat(dirfd, path, mode)`.
///
/// # Safety
/// `path` must point to a valid nul-terminated byte string for the duration of
/// the syscall.
#[inline]
pub unsafe fn mkdirat(dirfd: i32, path: *const u8, mode: u32) -> i64 {
    unsafe { syscall3(SYS_MKDIRAT, dirfd as u64, path as u64, mode as u64) }
}

/// Invoke `rmdir(path)`.
///
/// # Safety
/// `path` must point to a valid nul-terminated byte string for the duration of
/// the syscall.
#[inline]
pub unsafe fn rmdir(path: *const u8) -> i64 {
    unsafe { syscall1(SYS_RMDIR, path as u64) }
}

/// Invoke `execve(path, argv, envp)`.
///
/// # Safety
/// `path` must point to a valid nul-terminated pathname. `argv` and `envp`
/// must each point to null-terminated arrays of valid C string pointers for
/// the duration of the syscall. On success, this syscall does not return.
#[inline]
pub unsafe fn execve(path: *const u8, argv: *const *const u8, envp: *const *const u8) -> i64 {
    unsafe { syscall3(SYS_EXECVE, path as u64, argv as u64, envp as u64) }
}

/// Invoke `exit(status)`.
///
/// # Safety
/// This terminates the calling thread/process context and should not return.
#[inline]
pub unsafe fn exit(status: i32) -> i64 {
    unsafe { syscall1(SYS_EXIT, status as u64) }
}

/// Invoke `openat(dirfd, path, flags, mode)`.
///
/// # Safety
/// `path` must point to a valid nul-terminated pathname for the duration of
/// the syscall.
#[inline]
pub unsafe fn openat(dirfd: i32, path: *const u8, flags: i32, mode: u32) -> i64 {
    eintr_retry(|| unsafe {
        syscall4(
            SYS_OPENAT,
            dirfd as u64,
            path as u64,
            flags as u64,
            mode as u64,
        )
    })
}

/// Invoke `chdir(path)`.
///
/// # Safety
/// `path` must point to a valid nul-terminated pathname for the duration of
/// the syscall.
#[inline]
pub unsafe fn chdir(path: *const u8) -> i64 {
    eintr_retry(|| unsafe { syscall1(SYS_CHDIR, path as u64) })
}

/// Invoke `mount(source, target, filesystemtype, mountflags, data)`.
///
/// # Safety
/// `source`, `target`, `filesystemtype`, and `data`, when non-null, must point
/// to valid kernel-readable storage for the duration of the syscall. String
/// arguments must be nul-terminated. The caller owns all mount namespace,
/// privilege, and idempotency policy.
#[inline]
pub unsafe fn mount(
    source: *const u8,
    target: *const u8,
    filesystemtype: *const u8,
    mountflags: u64,
    data: *const u8,
) -> i64 {
    eintr_retry(|| unsafe {
        syscall5(
            SYS_MOUNT,
            source as u64,
            target as u64,
            filesystemtype as u64,
            mountflags,
            data as u64,
        )
    })
}

/// Invoke `dup3(oldfd, newfd, flags)`.
///
/// # Safety
/// `oldfd` must be an open file descriptor. On success, the caller owns
/// `newfd` and must ensure descriptor lifetime/close-on-exec policy is correct.
#[inline]
pub unsafe fn dup3(oldfd: i32, newfd: i32, flags: i32) -> i64 {
    unsafe { syscall3(SYS_DUP3, oldfd as u64, newfd as u64, flags as u64) }
}

/// Invoke `fcntl(fd, cmd, arg)`.
///
/// # Safety
/// `arg` is command-specific and may be interpreted as a pointer for some
/// commands. The caller must ensure it matches `cmd`.
#[inline]
pub unsafe fn fcntl(fd: i32, cmd: i32, arg: u64) -> i64 {
    unsafe { syscall3(SYS_FCNTL, fd as u64, cmd as u64, arg) }
}

/// Invoke `setrlimit(resource, limit)`.
///
/// # Safety
/// `limit` must point to a valid [`RuntimeRlimit`] for the duration of the
/// syscall.
#[inline]
pub unsafe fn setrlimit(resource: i32, limit: *const RuntimeRlimit) -> i64 {
    unsafe { syscall2(SYS_SETRLIMIT, resource as u64, limit as u64) }
}

/// Invoke `pipe2(pipefd, flags)`.
///
/// # Safety
/// `pipefd` must point to writable storage for exactly two `i32` file
/// descriptors. On success, the caller owns both returned fds and must close
/// each exactly once.
#[inline]
pub unsafe fn pipe2(pipefd: *mut i32, flags: i32) -> i64 {
    eintr_retry(|| unsafe { syscall2(SYS_PIPE2, pipefd as u64, flags as u64) })
}

/// Invoke `clone3(args, size)`.
///
/// # Safety
/// `args` must point to a valid Linux `struct clone_args` for `size` bytes.
/// On success this syscall returns in both the parent and child execution
/// paths; callers must immediately branch on the return value and must not
/// accidentally run parent logic in the child.
#[inline]
pub unsafe fn clone3(args: *mut RuntimeCloneArgs, size: usize) -> i64 {
    unsafe { syscall2(SYS_CLONE3, args as u64, size as u64) }
}

// ---------------------------------------------------------------------------
// Signal constants and helpers. These are Linux x86_64 raw syscall ABI values.
// ---------------------------------------------------------------------------

/// `sigprocmask` operation: add the supplied signals to the blocked set.
pub const SIG_BLOCK: i32 = 0;

/// `sigprocmask` operation: replace the blocked set with the supplied set.
pub const SIG_SETMASK: i32 = 2;

/// Default signal disposition for Linux `rt_sigaction`.
pub const SIG_DFL: u64 = 0;

/// `openat` special dirfd: resolve relative paths against current cwd.
pub const AT_FDCWD: i32 = -100;

/// `open(2)` flag: write-only access.
pub const O_WRONLY: i32 = 0o0000001;

/// `fcntl(2)` command: set close-on-exec flags.
pub const F_SETFD: i32 = 2;

/// `fcntl(2)` command: get file status flags.
pub const F_GETFL: i32 = 3;

/// `fcntl(2)` command: set file status flags.
pub const F_SETFL: i32 = 4;

/// `fcntl(2)` fd flag: close this descriptor during exec.
pub const FD_CLOEXEC: i32 = 1;

/// `O_NONBLOCK` / fd flag: nonblocking I/O.
pub const O_NONBLOCK: i32 = 0o0004000;

/// `O_CLOEXEC` / fd flag: close file descriptor across exec.
pub const O_CLOEXEC: i32 = 0o2000000;

/// `clone3` flag: request a pidfd in the parent.
pub const CLONE_PIDFD: u64 = 0x0000_1000;

/// `clone3` flag: create the child directly in the supplied cgroup fd.
pub const CLONE_INTO_CGROUP: u64 = 0x2_0000_0000;

/// Linux signal number for SIGKILL. This signal cannot be blocked.
pub const SIGKILL: u32 = 9;

/// Linux signal number for SIGSTOP. This signal cannot be blocked.
pub const SIGSTOP: u32 = 19;

/// Highest Linux signal number in the supported x86_64 signal set.
pub const LINUX_SIGNAL_MAX: u32 = 64;

/// Raw kernel signal-set byte count for x86_64 `rt_sigprocmask`/`signalfd4`.
pub const KERNEL_SIGSET_BYTES: usize = core::mem::size_of::<KernelSigSet>();

/// Raw Linux x86_64 kernel sigaction byte count.
pub const KERNEL_SIGACTION_BYTES: usize = core::mem::size_of::<KernelSigAction>();

/// `signalfd4` flag: mark the returned fd close-on-exec.
pub const SFD_CLOEXEC: i32 = O_CLOEXEC;

/// `signalfd4` flag: make the returned fd nonblocking.
pub const SFD_NONBLOCK: i32 = O_NONBLOCK;

/// Linux x86_64 raw kernel signal set.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct KernelSigSet {
    bits: u64,
}

/// Linux x86_64 raw kernel sigaction layout used by `rt_sigaction`.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct KernelSigAction {
    pub handler: u64,
    pub flags: u64,
    pub restorer: u64,
    pub mask: KernelSigSet,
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

/// Invoke `rt_sigaction(signal, act, oldact, sizeof(kernel_sigset_t))`.
///
/// # Safety
/// `act`, when non-null, must point to a valid `KernelSigAction`. `oldact`,
/// when non-null, must point to writable storage for a `KernelSigAction`.
#[inline]
pub unsafe fn rt_sigaction(
    signal: i32,
    act: *const KernelSigAction,
    oldact: *mut KernelSigAction,
) -> i64 {
    unsafe {
        syscall4(
            SYS_RT_SIGACTION,
            signal as u64,
            act as u64,
            oldact as u64,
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

/// Linux `LINUX_REBOOT_MAGIC1`.
pub const LINUX_REBOOT_MAGIC1: u32 = 0xfee1_dead;

/// Linux `LINUX_REBOOT_MAGIC2`.
pub const LINUX_REBOOT_MAGIC2: u32 = 672_274_793;

/// Linux `RB_AUTOBOOT`.
pub const RB_AUTOBOOT: u32 = 0x0123_4567;

/// Linux `RB_HALT_SYSTEM`.
pub const RB_HALT_SYSTEM: u32 = 0xcdef_0123;

/// Linux `RB_POWER_OFF`.
pub const RB_POWER_OFF: u32 = 0x4321_fedc;

/// Linux `CLOCK_REALTIME`.
pub const CLOCK_REALTIME: i32 = 0;

/// `timerfd_settime` flag: interpret the timer value as absolute.
pub const TFD_TIMER_ABSTIME: i32 = 1 << 0;

/// `timerfd_settime` flag: cancel the timer when the realtime clock changes.
pub const TFD_TIMER_CANCEL_ON_SET: i32 = 1 << 1;

/// `timerfd_create` flag: mark the returned fd close-on-exec.
pub const TFD_CLOEXEC: i32 = O_CLOEXEC;

/// `timerfd_create` flag: make the returned fd nonblocking.
pub const TFD_NONBLOCK: i32 = O_NONBLOCK;

/// `epoll_create1` flag: mark the returned fd close-on-exec.
pub const EPOLL_CLOEXEC: i32 = O_CLOEXEC;

/// Unix-domain socket address family.
pub const AF_UNIX: i32 = 1;

/// Local-domain socket alias.
pub const AF_LOCAL: i32 = AF_UNIX;

/// Datagram socket type.
pub const SOCK_DGRAM: i32 = 2;

/// `socket` type flag: make the returned fd nonblocking.
pub const SOCK_NONBLOCK: i32 = O_NONBLOCK;

/// `socket` type flag: mark the returned fd close-on-exec.
pub const SOCK_CLOEXEC: i32 = O_CLOEXEC;

/// Socket option level for socket-wide options.
pub const SOL_SOCKET: i32 = 1;

/// Socket option: pass sender credentials as ancillary data.
pub const SO_PASSCRED: i32 = 16;

/// Ancillary message type for sender credentials.
pub const SCM_CREDENTIALS: i32 = 2;

/// `recvmsg` flag: ancillary data was truncated.
pub const MSG_CTRUNC: i32 = 0x8;

/// `recvmsg` flag: payload data was truncated.
pub const MSG_TRUNC: i32 = 0x20;

/// Raw Unix datagram socket type used by Peinit's notify socket.
pub const UNIX_DATAGRAM_SOCKET_TYPE: i32 = SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC;

/// `epoll_ctl` op: add a watched fd.
pub const EPOLL_CTL_ADD: i32 = 1;

/// `epoll_ctl` op: remove a watched fd.
pub const EPOLL_CTL_DEL: i32 = 2;

/// `epoll_ctl` op: modify a watched fd.
pub const EPOLL_CTL_MOD: i32 = 3;

/// `epoll_event.events` bit: readable data is available.
pub const EPOLLIN: u32 = 0x0000_0001;

/// Linux `RLIMIT_CORE` resource number.
pub const RLIMIT_CORE: i32 = 4;

/// Linux `RLIMIT_NOFILE` resource number.
pub const RLIMIT_NOFILE: i32 = 7;

/// POSIX `struct timespec` shape used by runtime fd timer syscalls.
pub type RuntimeTimespec = Timespec;

/// Linux `struct rlimit` shape used by `setrlimit`.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RuntimeRlimit {
    pub rlim_cur: u64,
    pub rlim_max: u64,
}

/// Linux `struct itimerspec` shape used by `timerfd_settime`.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RuntimeItimerspec {
    pub it_interval: RuntimeTimespec,
    pub it_value: RuntimeTimespec,
}

/// Linux x86_64 `struct epoll_event`.
#[repr(C, packed)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RuntimeEpollEvent {
    pub events: u32,
    pub data: u64,
}

/// Linux `struct sockaddr_un`.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RuntimeSockaddrUnix {
    pub sun_family: u16,
    pub sun_path: [u8; 108],
}

impl Default for RuntimeSockaddrUnix {
    fn default() -> Self {
        Self {
            sun_family: AF_UNIX as u16,
            sun_path: [0; 108],
        }
    }
}

/// Linux `struct clone_args` for `clone3`.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RuntimeCloneArgs {
    pub flags: u64,
    pub pidfd: u64,
    pub child_tid: u64,
    pub parent_tid: u64,
    pub exit_signal: u64,
    pub stack: u64,
    pub stack_size: u64,
    pub tls: u64,
    pub set_tid: u64,
    pub set_tid_size: u64,
    pub cgroup: u64,
}

/// Linux/POSIX `struct iovec` shape used by `recvmsg`.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RuntimeIovec {
    pub iov_base: *mut u8,
    pub iov_len: usize,
}

/// Linux `struct msghdr` shape used by `recvmsg`.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RuntimeMsghdr {
    pub msg_name: *mut u8,
    pub msg_namelen: u32,
    pub msg_iov: *mut RuntimeIovec,
    pub msg_iovlen: usize,
    pub msg_control: *mut u8,
    pub msg_controllen: usize,
    pub msg_flags: i32,
}

/// Linux `struct cmsghdr` shape used for ancillary socket data.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RuntimeCmsghdr {
    pub cmsg_len: usize,
    pub cmsg_level: i32,
    pub cmsg_type: i32,
}

/// Linux `struct ucred` payload for `SCM_CREDENTIALS`.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RuntimeUcred {
    pub pid: i32,
    pub uid: u32,
    pub gid: u32,
}

#[inline]
pub const fn cmsg_align(len: usize) -> usize {
    let align = core::mem::size_of::<usize>();
    (len + align - 1) & !(align - 1)
}

#[inline]
pub const fn cmsg_len(payload_len: usize) -> usize {
    cmsg_align(core::mem::size_of::<RuntimeCmsghdr>()) + payload_len
}

#[inline]
pub const fn cmsg_space(payload_len: usize) -> usize {
    cmsg_align(core::mem::size_of::<RuntimeCmsghdr>()) + cmsg_align(payload_len)
}

/// Invoke `clock_gettime(clock_id, ts)`. Returns 0 on success or `-errno`.
///
/// # Safety
/// `ts` must point to a valid, writable, properly aligned `Timespec` that
/// outlives the syscall.
#[inline]
pub unsafe fn clock_gettime(clock_id: i32, ts: *mut Timespec) -> i64 {
    unsafe { syscall2(SYS_CLOCK_GETTIME, clock_id as u64, ts as u64) }
}

/// Invoke `clock_settime(clock_id, ts)`. Returns 0 on success or `-errno`.
///
/// # Safety
/// `ts` must point to a valid, readable, properly aligned `Timespec` that
/// outlives the syscall.
#[inline]
pub unsafe fn clock_settime(clock_id: i32, ts: *const Timespec) -> i64 {
    unsafe { syscall2(SYS_CLOCK_SETTIME, clock_id as u64, ts as u64) }
}

/// Invoke `timerfd_create(clockid, flags)`.
///
/// # Safety
/// The caller must treat the returned non-negative value as a unique owned fd
/// and must eventually close it exactly once.
#[inline]
pub unsafe fn timerfd_create(clock_id: i32, flags: i32) -> i64 {
    eintr_retry(|| unsafe { syscall2(SYS_TIMERFD_CREATE, clock_id as u64, flags as u64) })
}

/// Invoke `timerfd_settime(fd, flags, new_value, old_value)`.
///
/// # Safety
/// `fd` must be a valid timerfd. `new_value` and `old_value`, when non-null,
/// must point to valid kernel-compatible `RuntimeItimerspec` storage for the
/// duration of the syscall.
#[inline]
pub unsafe fn timerfd_settime(
    fd: i32,
    flags: i32,
    new_value: *const RuntimeItimerspec,
    old_value: *mut RuntimeItimerspec,
) -> i64 {
    eintr_retry(|| unsafe {
        syscall4(
            SYS_TIMERFD_SETTIME,
            fd as u64,
            flags as u64,
            new_value as u64,
            old_value as u64,
        )
    })
}

/// Invoke `epoll_create1(flags)`.
///
/// # Safety
/// The caller must treat the returned non-negative value as a unique owned fd
/// and must eventually close it exactly once.
#[inline]
pub unsafe fn epoll_create1(flags: i32) -> i64 {
    eintr_retry(|| unsafe { syscall1(SYS_EPOLL_CREATE1, flags as u64) })
}

/// Invoke `epoll_ctl(epoll_fd, op, fd, event)`.
///
/// # Safety
/// `epoll_fd` and `fd` must be valid fds for the requested operation.
/// `event`, when required by `op`, must point to valid `RuntimeEpollEvent`
/// storage for the duration of the syscall.
#[inline]
pub unsafe fn epoll_ctl(epoll_fd: i32, op: i32, fd: i32, event: *mut RuntimeEpollEvent) -> i64 {
    eintr_retry(|| unsafe {
        syscall4(
            SYS_EPOLL_CTL,
            epoll_fd as u64,
            op as u64,
            fd as u64,
            event as u64,
        )
    })
}

/// Invoke `epoll_wait(epoll_fd, events, maxevents, timeout_ms)`.
///
/// # Safety
/// `events` must point to writable storage for at least `max_events`
/// `RuntimeEpollEvent` entries for the duration of the syscall.
#[inline]
pub unsafe fn epoll_wait(
    epoll_fd: i32,
    events: *mut RuntimeEpollEvent,
    max_events: i32,
    timeout_ms: i32,
) -> i64 {
    eintr_retry(|| unsafe {
        syscall4(
            SYS_EPOLL_WAIT,
            epoll_fd as u64,
            events as u64,
            max_events as u64,
            timeout_ms as u64,
        )
    })
}

/// Invoke `socket(domain, type, protocol)`.
///
/// # Safety
/// The caller must treat the returned non-negative value as a unique owned fd
/// and must eventually close it exactly once.
#[inline]
pub unsafe fn socket(domain: i32, socket_type: i32, protocol: i32) -> i64 {
    eintr_retry(|| unsafe {
        syscall3(
            SYS_SOCKET,
            domain as u64,
            socket_type as u64,
            protocol as u64,
        )
    })
}

/// Invoke `bind(fd, addr, addr_len)`.
///
/// # Safety
/// `fd` must be an open socket, and `addr` must point to a valid socket
/// address of at least `addr_len` bytes for the duration of the syscall.
#[inline]
pub unsafe fn bind(fd: i32, addr: *const RuntimeSockaddrUnix, addr_len: u32) -> i64 {
    eintr_retry(|| unsafe { syscall3(SYS_BIND, fd as u64, addr as u64, addr_len as u64) })
}

/// Invoke `setsockopt(fd, level, optname, optval, optlen)`.
///
/// # Safety
/// `fd` must be an open socket. `optval` must point to readable storage of at
/// least `optlen` bytes for the duration of the syscall.
#[inline]
pub unsafe fn setsockopt(fd: i32, level: i32, optname: i32, optval: *const u8, optlen: u32) -> i64 {
    eintr_retry(|| unsafe {
        syscall5(
            SYS_SETSOCKOPT,
            fd as u64,
            level as u64,
            optname as u64,
            optval as u64,
            optlen as u64,
        )
    })
}

/// Invoke `recvmsg(fd, msg, flags)`.
///
/// # Safety
/// `fd` must be an open socket. `msg` must point to writable
/// kernel-compatible `RuntimeMsghdr` storage whose nested buffers remain valid
/// and exclusively borrowed for the duration of the syscall.
#[inline]
pub unsafe fn recvmsg(fd: i32, msg: *mut RuntimeMsghdr, flags: i32) -> i64 {
    unsafe { syscall3(SYS_RECVMSG, fd as u64, msg as u64, flags as u64) }
}

/// Invoke `pidfd_send_signal(pidfd, sig, siginfo, flags)`.
///
/// # Safety
/// `pidfd` must be an open pidfd. When non-null, `siginfo` must point to
/// kernel-compatible siginfo storage valid for the duration of the syscall.
#[inline]
pub unsafe fn pidfd_send_signal(pidfd: i32, sig: i32, siginfo: *const u8, flags: u32) -> i64 {
    eintr_retry(|| unsafe {
        syscall4(
            SYS_PIDFD_SEND_SIGNAL,
            pidfd as u64,
            sig as u64,
            siginfo as u64,
            flags as u64,
        )
    })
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

    fn kernel_sigaction_offset_of(field: fn(*const KernelSigAction) -> *const u8) -> usize {
        let uninit = MaybeUninit::<KernelSigAction>::uninit();
        let base = uninit.as_ptr();
        field(base) as usize - base as usize
    }

    fn timespec_offset_of(field: fn(*const Timespec) -> *const u8) -> usize {
        let uninit = MaybeUninit::<Timespec>::uninit();
        let base = uninit.as_ptr();
        field(base) as usize - base as usize
    }

    fn sockaddr_un_offset_of(field: fn(*const RuntimeSockaddrUnix) -> *const u8) -> usize {
        let uninit = MaybeUninit::<RuntimeSockaddrUnix>::uninit();
        let base = uninit.as_ptr();
        field(base) as usize - base as usize
    }

    fn iovec_offset_of(field: fn(*const RuntimeIovec) -> *const u8) -> usize {
        let uninit = MaybeUninit::<RuntimeIovec>::uninit();
        let base = uninit.as_ptr();
        field(base) as usize - base as usize
    }

    fn msghdr_offset_of(field: fn(*const RuntimeMsghdr) -> *const u8) -> usize {
        let uninit = MaybeUninit::<RuntimeMsghdr>::uninit();
        let base = uninit.as_ptr();
        field(base) as usize - base as usize
    }

    fn cmsghdr_offset_of(field: fn(*const RuntimeCmsghdr) -> *const u8) -> usize {
        let uninit = MaybeUninit::<RuntimeCmsghdr>::uninit();
        let base = uninit.as_ptr();
        field(base) as usize - base as usize
    }

    fn ucred_offset_of(field: fn(*const RuntimeUcred) -> *const u8) -> usize {
        let uninit = MaybeUninit::<RuntimeUcred>::uninit();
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
        assert_eq!(SYS_RT_SIGACTION, 13);
        assert_eq!(SYS_RT_SIGPROCMASK, 14);
        assert_eq!(SYS_SIGNALFD4, 289);
        assert_eq!(SIG_BLOCK, 0);
        assert_eq!(SIG_SETMASK, 2);
        assert_eq!(SIG_DFL, 0);
        assert_eq!(SIGKILL, 9);
        assert_eq!(SIGSTOP, 19);
        assert_eq!(LINUX_SIGNAL_MAX, 64);
        assert_eq!(KERNEL_SIGSET_BYTES, 8);
        assert_eq!(KERNEL_SIGACTION_BYTES, 32);
        assert_eq!(SFD_NONBLOCK, 0o0004000);
        assert_eq!(SFD_CLOEXEC, 0o2000000);
    }

    #[test]
    fn kernel_sigaction_layout_matches_linux_x86_64_rt_sigaction_shape() {
        assert_eq!(size_of::<KernelSigAction>(), 32);
        assert_eq!(align_of::<KernelSigAction>(), 8);
        assert_eq!(
            kernel_sigaction_offset_of(|base| unsafe { (&raw const (*base).handler).cast::<u8>() }),
            0
        );
        assert_eq!(
            kernel_sigaction_offset_of(|base| unsafe { (&raw const (*base).flags).cast::<u8>() }),
            8
        );
        assert_eq!(
            kernel_sigaction_offset_of(|base| unsafe {
                (&raw const (*base).restorer).cast::<u8>()
            }),
            16
        );
        assert_eq!(
            kernel_sigaction_offset_of(|base| unsafe { (&raw const (*base).mask).cast::<u8>() }),
            24
        );
    }

    #[test]
    fn clock_gettime_abi_constants_match_linux_x86_64_headers() {
        assert_eq!(SYS_CLOCK_GETTIME, 228);
        assert_eq!(CLOCK_MONOTONIC, 1);
    }

    #[test]
    fn clock_settime_abi_constants_match_linux_x86_64_headers() {
        assert_eq!(SYS_CLOCK_SETTIME, 227);
        assert_eq!(CLOCK_REALTIME, 0);
    }

    #[test]
    fn shutdown_reboot_abi_constants_match_linux_x86_64_headers() {
        assert_eq!(SYS_SYNC, 162);
        assert_eq!(SYS_REBOOT, 169);
        assert_eq!(LINUX_REBOOT_MAGIC1, 0xfee1_dead);
        assert_eq!(LINUX_REBOOT_MAGIC2, 672_274_793);
        assert_eq!(RB_AUTOBOOT, 0x0123_4567);
        assert_eq!(RB_HALT_SYSTEM, 0xcdef_0123);
        assert_eq!(RB_POWER_OFF, 0x4321_fedc);
    }

    #[test]
    fn runtime_clock_settime_raw_wrapper_signature_is_pinned_without_invoking_syscall() {
        let _: unsafe fn(i32, *const Timespec) -> i64 = clock_settime;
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
    fn runtime_fd_write_wrapper_type_accepts_const_buffer() {
        let _write: unsafe fn(i32, *const u8, usize) -> i64 = write;
    }

    #[test]
    fn runtime_fd_execve_wrapper_type_accepts_c_exec_vectors() {
        let _execve: unsafe fn(*const u8, *const *const u8, *const *const u8) -> i64 = execve;
    }

    #[test]
    fn runtime_fd_exit_wrapper_type_accepts_status() {
        let _exit: unsafe fn(i32) -> i64 = exit;
    }

    #[test]
    fn runtime_fd_openat_wrapper_type_accepts_c_path() {
        let _openat: unsafe fn(i32, *const u8, i32, u32) -> i64 = openat;
    }

    #[test]
    fn runtime_fd_chdir_wrapper_type_accepts_c_path() {
        let _chdir: unsafe fn(*const u8) -> i64 = chdir;
    }

    #[test]
    fn runtime_fd_setrlimit_wrapper_type_accepts_runtime_rlimit() {
        let _setrlimit: unsafe fn(i32, *const RuntimeRlimit) -> i64 = setrlimit;
    }

    #[test]
    fn runtime_fd_dup3_and_fcntl_wrapper_types_accept_fd_arguments() {
        let _dup3: unsafe fn(i32, i32, i32) -> i64 = dup3;
        let _fcntl: unsafe fn(i32, i32, u64) -> i64 = fcntl;
    }

    #[test]
    fn runtime_rlimit_layout_matches_linux_x86_64_rlimit_shape() {
        assert_eq!(size_of::<RuntimeRlimit>(), 16);
        assert_eq!(align_of::<RuntimeRlimit>(), 8);
    }

    #[test]
    fn runtime_fd_syscall_numbers_match_linux_x86_64_headers() {
        assert_eq!(SYS_READ, 0);
        assert_eq!(SYS_WRITE, 1);
        assert_eq!(SYS_EXECVE, 59);
        assert_eq!(SYS_EXIT, 60);
        assert_eq!(SYS_OPENAT, 257);
        assert_eq!(SYS_CHDIR, 80);
        assert_eq!(SYS_FCNTL, 72);
        assert_eq!(SYS_DUP3, 292);
        assert_eq!(SYS_CLOSE, 3);
        assert_eq!(SYS_PIPE2, 293);
        assert_eq!(SYS_CLONE3, 435);
        assert_eq!(SYS_SOCKET, 41);
        assert_eq!(SYS_RECVMSG, 47);
        assert_eq!(SYS_BIND, 49);
        assert_eq!(SYS_SETSOCKOPT, 54);
        assert_eq!(SYS_PIDFD_SEND_SIGNAL, 424);
        assert_eq!(SYS_EPOLL_WAIT, 232);
        assert_eq!(SYS_EPOLL_CTL, 233);
        assert_eq!(SYS_TIMERFD_CREATE, 283);
        assert_eq!(SYS_TIMERFD_SETTIME, 286);
        assert_eq!(SYS_EPOLL_CREATE1, 291);
        assert_eq!(SYS_SETRLIMIT, 160);
        assert_eq!(SYS_MOUNT, 165);
    }

    #[test]
    fn runtime_mount_syscall_number_matches_linux_x86_64_headers() {
        assert_eq!(SYS_MOUNT, 165);
    }

    #[test]
    fn runtime_fd_flags_match_linux_headers() {
        assert_eq!(CLOCK_REALTIME, 0);
        assert_eq!(CLOCK_MONOTONIC, 1);
        assert_eq!(AT_FDCWD, -100);
        assert_eq!(O_WRONLY, 0o0000001);
        assert_eq!(F_SETFD, 2);
        assert_eq!(F_GETFL, 3);
        assert_eq!(F_SETFL, 4);
        assert_eq!(FD_CLOEXEC, 1);
        assert_eq!(O_NONBLOCK, 0o0004000);
        assert_eq!(O_CLOEXEC, 0o2000000);
        assert_eq!(CLONE_PIDFD, 0x0000_1000);
        assert_eq!(CLONE_INTO_CGROUP, 0x2_0000_0000);
        assert_eq!(AF_UNIX, 1);
        assert_eq!(AF_LOCAL, AF_UNIX);
        assert_eq!(SOCK_DGRAM, 2);
        assert_eq!(SOCK_NONBLOCK, O_NONBLOCK);
        assert_eq!(SOCK_CLOEXEC, O_CLOEXEC);
        assert_eq!(
            UNIX_DATAGRAM_SOCKET_TYPE,
            SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC
        );
        assert_eq!(SOL_SOCKET, 1);
        assert_eq!(SO_PASSCRED, 16);
        assert_eq!(SCM_CREDENTIALS, 2);
        assert_eq!(MSG_CTRUNC, 0x8);
        assert_eq!(MSG_TRUNC, 0x20);
        assert_eq!(TFD_TIMER_ABSTIME, 1);
        assert_eq!(TFD_TIMER_CANCEL_ON_SET, 2);
        assert_eq!(TFD_CLOEXEC, O_CLOEXEC);
        assert_eq!(TFD_NONBLOCK, O_NONBLOCK);
        assert_eq!(EPOLL_CLOEXEC, O_CLOEXEC);
        assert_eq!(RLIMIT_CORE, 4);
        assert_eq!(RLIMIT_NOFILE, 7);
        assert_eq!(EPOLL_CTL_ADD, 1);
        assert_eq!(EPOLL_CTL_DEL, 2);
        assert_eq!(EPOLL_CTL_MOD, 3);
        assert_eq!(EPOLLIN, 0x0000_0001);
    }

    #[test]
    fn runtime_fd_struct_layout_matches_x86_64_uapi_shape() {
        assert_eq!(size_of::<RuntimeTimespec>(), 16);
        assert_eq!(align_of::<RuntimeTimespec>(), 8);
        assert_eq!(size_of::<RuntimeItimerspec>(), 32);
        assert_eq!(align_of::<RuntimeItimerspec>(), 8);
        assert_eq!(size_of::<RuntimeEpollEvent>(), 12);
        assert_eq!(align_of::<RuntimeEpollEvent>(), 1);
        assert_eq!(size_of::<RuntimeCloneArgs>(), 88);
        assert_eq!(align_of::<RuntimeCloneArgs>(), 8);
    }

    #[test]
    fn runtime_socket_struct_layout_matches_x86_64_uapi_shape() {
        assert_eq!(size_of::<RuntimeSockaddrUnix>(), 110);
        assert_eq!(align_of::<RuntimeSockaddrUnix>(), 2);
        assert_eq!(size_of::<RuntimeIovec>(), 16);
        assert_eq!(align_of::<RuntimeIovec>(), 8);
        assert_eq!(size_of::<RuntimeMsghdr>(), 56);
        assert_eq!(align_of::<RuntimeMsghdr>(), 8);
        assert_eq!(size_of::<RuntimeCmsghdr>(), 16);
        assert_eq!(align_of::<RuntimeCmsghdr>(), 8);
        assert_eq!(size_of::<RuntimeUcred>(), 12);
        assert_eq!(align_of::<RuntimeUcred>(), 4);
    }

    #[test]
    fn runtime_sockaddr_un_layout_places_path_after_family() {
        assert_eq!(
            sockaddr_un_offset_of(|base| unsafe {
                core::ptr::addr_of!((*base).sun_family).cast::<u8>()
            }),
            0
        );
        assert_eq!(
            sockaddr_un_offset_of(|base| unsafe {
                core::ptr::addr_of!((*base).sun_path).cast::<u8>()
            }),
            2
        );
        assert_eq!(RuntimeSockaddrUnix::default().sun_family, AF_UNIX as u16);
    }

    #[test]
    fn runtime_recvmsg_struct_offsets_match_linux_headers() {
        assert_eq!(
            iovec_offset_of(|base| unsafe { core::ptr::addr_of!((*base).iov_base).cast::<u8>() }),
            0
        );
        assert_eq!(
            iovec_offset_of(|base| unsafe { core::ptr::addr_of!((*base).iov_len).cast::<u8>() }),
            8
        );
        assert_eq!(
            msghdr_offset_of(|base| unsafe { core::ptr::addr_of!((*base).msg_name).cast::<u8>() }),
            0
        );
        assert_eq!(
            msghdr_offset_of(|base| unsafe {
                core::ptr::addr_of!((*base).msg_namelen).cast::<u8>()
            }),
            8
        );
        assert_eq!(
            msghdr_offset_of(|base| unsafe { core::ptr::addr_of!((*base).msg_iov).cast::<u8>() }),
            16
        );
        assert_eq!(
            msghdr_offset_of(|base| unsafe {
                core::ptr::addr_of!((*base).msg_iovlen).cast::<u8>()
            }),
            24
        );
        assert_eq!(
            msghdr_offset_of(|base| unsafe {
                core::ptr::addr_of!((*base).msg_control).cast::<u8>()
            }),
            32
        );
        assert_eq!(
            msghdr_offset_of(|base| unsafe {
                core::ptr::addr_of!((*base).msg_controllen).cast::<u8>()
            }),
            40
        );
        assert_eq!(
            msghdr_offset_of(|base| unsafe { core::ptr::addr_of!((*base).msg_flags).cast::<u8>() }),
            48
        );
    }

    #[test]
    fn runtime_credential_control_struct_offsets_match_linux_headers() {
        assert_eq!(
            cmsghdr_offset_of(|base| unsafe { core::ptr::addr_of!((*base).cmsg_len).cast::<u8>() }),
            0
        );
        assert_eq!(
            cmsghdr_offset_of(|base| unsafe {
                core::ptr::addr_of!((*base).cmsg_level).cast::<u8>()
            }),
            8
        );
        assert_eq!(
            cmsghdr_offset_of(|base| unsafe {
                core::ptr::addr_of!((*base).cmsg_type).cast::<u8>()
            }),
            12
        );
        assert_eq!(
            ucred_offset_of(|base| unsafe { core::ptr::addr_of!((*base).pid).cast::<u8>() }),
            0
        );
        assert_eq!(
            ucred_offset_of(|base| unsafe { core::ptr::addr_of!((*base).uid).cast::<u8>() }),
            4
        );
        assert_eq!(
            ucred_offset_of(|base| unsafe { core::ptr::addr_of!((*base).gid).cast::<u8>() }),
            8
        );
    }

    #[test]
    fn runtime_cmsg_helpers_match_linux_macros_on_x86_64() {
        assert_eq!(cmsg_align(0), 0);
        assert_eq!(cmsg_align(1), 8);
        assert_eq!(cmsg_align(8), 8);
        assert_eq!(cmsg_align(9), 16);
        assert_eq!(cmsg_len(size_of::<RuntimeUcred>()), 28);
        assert_eq!(cmsg_space(size_of::<RuntimeUcred>()), 32);
    }

    #[test]
    fn runtime_fd_raw_wrapper_signatures_are_pinned_without_invoking_syscalls() {
        let _: unsafe fn(i32, i32) -> i64 = timerfd_create;
        let _: unsafe fn(i32, i32, *const RuntimeItimerspec, *mut RuntimeItimerspec) -> i64 =
            timerfd_settime;
        let _: unsafe fn(i32) -> i64 = epoll_create1;
        let _: unsafe fn(i32, i32, i32, *mut RuntimeEpollEvent) -> i64 = epoll_ctl;
        let _: unsafe fn(i32, *mut RuntimeEpollEvent, i32, i32) -> i64 = epoll_wait;
        let _: unsafe fn(i32, i32, i32) -> i64 = socket;
        let _: unsafe fn(i32, *const RuntimeSockaddrUnix, u32) -> i64 = bind;
        let _: unsafe fn(i32, i32, i32, *const u8, u32) -> i64 = setsockopt;
        let _: unsafe fn(i32, *mut RuntimeMsghdr, i32) -> i64 = recvmsg;
        let _: unsafe fn(i32, i32, *const u8, u32) -> i64 = pidfd_send_signal;
        let _: unsafe fn(*const u8, *const u8, *const u8, u64, *const u8) -> i64 = mount;
        let _: unsafe fn(i32, *const KernelSigAction, *mut KernelSigAction) -> i64 = rt_sigaction;
        let _: unsafe fn(i32, *mut u8, usize) -> i64 = read;
        let _: unsafe fn(i32) -> i64 = close;
        let _: unsafe fn(*mut i32, i32) -> i64 = pipe2;
        let _: unsafe fn(*mut RuntimeCloneArgs, usize) -> i64 = clone3;
    }

    #[test]
    fn runtime_mount_raw_wrapper_signature_is_pinned_without_invoking_syscall() {
        let _: unsafe fn(*const u8, *const u8, *const u8, u64, *const u8) -> i64 = mount;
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
