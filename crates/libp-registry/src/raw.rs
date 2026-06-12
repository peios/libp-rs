// Raw LCS syscall and ioctl wrappers.
//
// One thin function per ABI entry point (PSD-005 §6). Each returns the
// raw signed kernel return code: a non-negative value (an fd, or 0) on
// success, or `-errno`. These do NOT retry on EINTR or interpret output —
// the safe layer above does both. Args structs and request numbers come
// from the generated `peios-uapi` crate.

use libp_sys::{ioctl, syscall0, syscall1, syscall4};
use peios_uapi as uapi;

const SYS_REG_OPEN_KEY: i64 = uapi::SYS_REG_OPEN_KEY as i64;
const SYS_REG_CREATE_KEY: i64 = uapi::SYS_REG_CREATE_KEY as i64;
const SYS_REG_BEGIN_TRANSACTION: i64 = uapi::SYS_REG_BEGIN_TRANSACTION as i64;

/// `parent_fd` value for absolute (hive-rooted) path resolution.
pub const PARENT_NONE: i32 = -1;

/// `txn_fd` sentinel meaning "no transaction".
pub const NO_TXN: i32 = -1;

// --- Syscalls -------------------------------------------------------------

/// `reg_open_key(parent_fd, path, desired_access, flags)`.
///
/// Returns a key fd on success or `-errno`. `parent_fd` is [`PARENT_NONE`]
/// for an absolute path, or an open key fd for a relative path.
///
/// # Safety
/// `path` must point to a NUL-terminated string valid for the call.
#[inline]
pub unsafe fn open_key(parent_fd: i32, path: *const u8, desired_access: u32, flags: u32) -> i64 {
    unsafe {
        syscall4(
            SYS_REG_OPEN_KEY,
            parent_fd as u64,
            path as u64,
            desired_access as u64,
            flags as u64,
        )
    }
}

/// `reg_create_key(args)`.
///
/// Returns a key fd on success or `-errno`. On success the kernel writes
/// `REG_CREATED_NEW` / `REG_OPENED_EXISTING` to `args.disposition_ptr` if
/// non-null.
///
/// # Safety
/// `args` must point to a fully-initialised `reg_create_key_args` whose
/// pointer fields are valid for the call.
#[inline]
pub unsafe fn create_key(args: *mut uapi::reg_create_key_args) -> i64 {
    unsafe { syscall1(SYS_REG_CREATE_KEY, args as u64) }
}

/// `reg_begin_transaction()`. Returns a transaction fd or `-errno`.
#[inline]
pub fn begin_transaction() -> i64 {
    // No arguments, no memory the kernel reads — safe to call directly.
    unsafe { syscall0(SYS_REG_BEGIN_TRANSACTION) }
}

// --- Key-fd ioctls --------------------------------------------------------
//
// Every key-fd ioctl checks the fd's granted access mask first and may
// contact the backing source. The `# Safety` contract for all of them is
// the same: `fd` must be an open key fd, and `args` must point to a valid,
// correctly-initialised args struct whose pointer fields (if any) point to
// memory of the sizes the struct's length fields declare, for the call.

/// `REG_IOC_QUERY_VALUE` — read one effective value.
///
/// # Safety
/// See the module's key-fd ioctl contract.
#[inline]
pub unsafe fn query_value(fd: i32, args: *mut uapi::reg_query_value_args) -> i64 {
    unsafe { ioctl(fd, uapi::REG_IOC_QUERY_VALUE, args as u64) }
}

/// `REG_IOC_SET_VALUE` — write a value in a layer.
///
/// # Safety
/// See the module's key-fd ioctl contract.
#[inline]
pub unsafe fn set_value(fd: i32, args: *const uapi::reg_set_value_args) -> i64 {
    unsafe { ioctl(fd, uapi::REG_IOC_SET_VALUE, args as u64) }
}

/// `REG_IOC_DELETE_VALUE` — remove a layer's entry for a value.
///
/// # Safety
/// See the module's key-fd ioctl contract.
#[inline]
pub unsafe fn delete_value(fd: i32, args: *const uapi::reg_delete_value_args) -> i64 {
    unsafe { ioctl(fd, uapi::REG_IOC_DELETE_VALUE, args as u64) }
}

/// `REG_IOC_BLANKET_TOMBSTONE` — set/clear a layer's blanket tombstone.
///
/// # Safety
/// See the module's key-fd ioctl contract.
#[inline]
pub unsafe fn blanket_tombstone(fd: i32, args: *const uapi::reg_blanket_tombstone_args) -> i64 {
    unsafe { ioctl(fd, uapi::REG_IOC_BLANKET_TOMBSTONE, args as u64) }
}

/// `REG_IOC_QUERY_VALUES_BATCH` — read all effective values at once.
///
/// # Safety
/// See the module's key-fd ioctl contract.
#[inline]
pub unsafe fn query_values_batch(fd: i32, args: *mut uapi::reg_query_values_batch_args) -> i64 {
    unsafe { ioctl(fd, uapi::REG_IOC_QUERY_VALUES_BATCH, args as u64) }
}

/// `REG_IOC_ENUM_VALUES` — read the effective value at an index.
///
/// # Safety
/// See the module's key-fd ioctl contract.
#[inline]
pub unsafe fn enum_value(fd: i32, args: *mut uapi::reg_enum_value_args) -> i64 {
    unsafe { ioctl(fd, uapi::REG_IOC_ENUM_VALUES, args as u64) }
}

/// `REG_IOC_ENUM_SUBKEYS` — read the child key at an index.
///
/// # Safety
/// See the module's key-fd ioctl contract.
#[inline]
pub unsafe fn enum_subkey(fd: i32, args: *mut uapi::reg_enum_subkey_args) -> i64 {
    unsafe { ioctl(fd, uapi::REG_IOC_ENUM_SUBKEYS, args as u64) }
}

/// `REG_IOC_QUERY_KEY_INFO` — read key metadata.
///
/// # Safety
/// See the module's key-fd ioctl contract.
#[inline]
pub unsafe fn query_key_info(fd: i32, args: *mut uapi::reg_query_key_info_args) -> i64 {
    unsafe { ioctl(fd, uapi::REG_IOC_QUERY_KEY_INFO, args as u64) }
}

/// `REG_IOC_DELETE_KEY` — remove this key's path entry from a layer.
///
/// # Safety
/// See the module's key-fd ioctl contract.
#[inline]
pub unsafe fn delete_key(fd: i32, args: *const uapi::reg_delete_key_args) -> i64 {
    unsafe { ioctl(fd, uapi::REG_IOC_DELETE_KEY, args as u64) }
}

/// `REG_IOC_HIDE_KEY` — create a HIDDEN path entry in a layer.
///
/// # Safety
/// See the module's key-fd ioctl contract.
#[inline]
pub unsafe fn hide_key(fd: i32, args: *const uapi::reg_hide_key_args) -> i64 {
    unsafe { ioctl(fd, uapi::REG_IOC_HIDE_KEY, args as u64) }
}

/// `REG_IOC_GET_SECURITY` — read the key's security descriptor.
///
/// # Safety
/// See the module's key-fd ioctl contract.
#[inline]
pub unsafe fn get_security(fd: i32, args: *mut uapi::reg_get_security_args) -> i64 {
    unsafe { ioctl(fd, uapi::REG_IOC_GET_SECURITY, args as u64) }
}

/// `REG_IOC_SET_SECURITY` — modify the key's security descriptor.
///
/// # Safety
/// See the module's key-fd ioctl contract.
#[inline]
pub unsafe fn set_security(fd: i32, args: *const uapi::reg_set_security_args) -> i64 {
    unsafe { ioctl(fd, uapi::REG_IOC_SET_SECURITY, args as u64) }
}

/// `REG_IOC_NOTIFY` — arm (or disarm, filter=0) change watches on the fd.
///
/// # Safety
/// See the module's key-fd ioctl contract.
#[inline]
pub unsafe fn notify(fd: i32, args: *const uapi::reg_notify_args) -> i64 {
    unsafe { ioctl(fd, uapi::REG_IOC_NOTIFY, args as u64) }
}

/// `REG_IOC_BACKUP` — export this key's subtree to `args.output_fd`.
///
/// # Safety
/// See the module's key-fd ioctl contract.
#[inline]
pub unsafe fn backup(fd: i32, args: *const uapi::reg_backup_args) -> i64 {
    unsafe { ioctl(fd, uapi::REG_IOC_BACKUP, args as u64) }
}

/// `REG_IOC_RESTORE` — replace this key's subtree from `args.input_fd`.
///
/// # Safety
/// See the module's key-fd ioctl contract.
#[inline]
pub unsafe fn restore(fd: i32, args: *const uapi::reg_restore_args) -> i64 {
    unsafe { ioctl(fd, uapi::REG_IOC_RESTORE, args as u64) }
}

/// `REG_IOC_FLUSH` — force the source to persist this hive's pending writes.
///
/// # Safety
/// `fd` must be an open key fd held with KEY_SET_VALUE.
#[inline]
pub unsafe fn flush(fd: i32) -> i64 {
    unsafe { ioctl(fd, uapi::REG_IOC_FLUSH as u64, 0) }
}

// --- Transaction-fd ioctls ------------------------------------------------

/// `REG_IOC_COMMIT` — atomically commit a transaction.
///
/// Returns 0 on success or `-errno`. `EBUSY`/`EIO` leave the transaction
/// open and retryable; other errors are terminal.
///
/// # Safety
/// `txn_fd` must be an open transaction fd.
#[inline]
pub unsafe fn commit(txn_fd: i32) -> i64 {
    unsafe { ioctl(txn_fd, uapi::REG_IOC_COMMIT as u64, 0) }
}

/// `REG_IOC_TXN_STATUS` — read a transaction's state.
///
/// # Safety
/// `txn_fd` must be an open transaction fd and `args` must point to a
/// writable `reg_txn_status_args`.
#[inline]
pub unsafe fn txn_status(txn_fd: i32, args: *mut uapi::reg_txn_status_args) -> i64 {
    unsafe { ioctl(txn_fd, uapi::REG_IOC_TXN_STATUS, args as u64) }
}
