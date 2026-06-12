// Registry key handles and reads.
//
// A `Key` is an owned key fd, closed on drop. Reads live here and always
// return the *effective* value resolved across the whole layer stack,
// reporting which layer won (PSD-005 §6.3). Writes do not — they flow
// through a layer view; see [`Key::base`] / [`Key::layer`] and
// [`crate::LayerWrite`].
//
// Variable-length reads (query/enum/info/security) use the kernel's
// two-pass buffer ABI (§6.3): try a reasonable buffer, and on `ERANGE`
// regrow to the size the kernel reports and retry.

use crate::Result;
use crate::access::Access;
use crate::create::{self, CreateOptions};
use crate::error::Error;
use crate::raw;
use crate::util::{self, checked_fd};
use crate::value::Value;
use crate::write::LayerWrite;
use alloc::string::String;
use alloc::vec::Vec;
use libp_errno::Errno;
use libp_sd::SecurityInfo;
use libp_sys::eintr_retry;
use peios_uapi as uapi;

/// Open an existing registry key by absolute path.
///
/// `path` is hive-rooted (e.g. `Machine\Software\Acme`); forward slashes
/// are accepted and normalised, and a leading `CurrentUser\` is rewritten
/// to the caller's per-user hive. Fails with `ENOENT` if the key does not
/// exist after layer resolution, or `EACCES` if `access` is not granted.
pub fn open(path: &str, access: Access) -> Result<Key> {
    open_at(raw::PARENT_NONE, path, access, 0)
}

pub(crate) fn open_at(parent_fd: i32, path: &str, access: Access, flags: u32) -> Result<Key> {
    let cpath = util::cpath(path)?;
    let rc = eintr_retry(|| unsafe {
        raw::open_key(parent_fd, cpath.as_ptr() as *const u8, access.bits(), flags)
    });
    Ok(Key {
        fd: checked_fd(rc)?,
    })
}

/// One enumerated child key — its name plus cheap metadata. From
/// [`Key::subkeys`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Subkey {
    /// The child key's name (one path component).
    pub name: String,
    /// Source-defined last-write timestamp.
    pub last_write_time: u64,
    /// Number of child keys beneath this child.
    pub subkey_count: u32,
    /// Number of values on this child.
    pub value_count: u32,
}

/// One enumerated value — its name plus decoded value. From [`Key::values`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NamedValue {
    /// The value's name (empty string for the key's default value).
    pub name: String,
    /// The decoded value.
    pub value: Value,
}

/// An effective value read together with the layer that won resolution.
/// From [`Key::query_value_full`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValueHit {
    /// The decoded value.
    pub value: Value,
    /// Name of the layer whose entry is effective (`"base"` for the base layer).
    pub layer: String,
    /// The effective entry's sequence number.
    pub sequence: u64,
}

/// Metadata about a key. From [`Key::info`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyInfo {
    /// The key's own name (last path component).
    pub name: String,
    /// Source-defined last-write timestamp.
    pub last_write_time: u64,
    /// Number of child keys.
    pub subkey_count: u32,
    /// Number of values.
    pub value_count: u32,
    /// Longest child-key name, in bytes.
    pub max_subkey_name_len: u32,
    /// Longest value name, in bytes.
    pub max_value_name_len: u32,
    /// Largest value data payload, in bytes.
    pub max_value_data_size: u32,
    /// Size of the key's security descriptor, in bytes.
    pub sd_size: u32,
    /// Whether the key is volatile (does not survive reboot).
    pub volatile: bool,
    /// Whether the key is a symlink key.
    pub symlink: bool,
    /// The per-hive change epoch (see PSD-005 §6.3).
    pub hive_generation: u64,
}

/// An owned registry key handle. Closes its fd on drop.
#[derive(Debug)]
pub struct Key {
    fd: i32,
}

impl Key {
    /// Wrap an existing key fd.
    ///
    /// # Safety
    /// `fd` must be a valid open registry key fd exclusively owned by this
    /// `Key`.
    pub unsafe fn from_raw_fd(fd: i32) -> Self {
        Key { fd }
    }

    /// The raw fd. The `Key` retains ownership.
    #[inline]
    pub fn as_raw_fd(&self) -> i32 {
        self.fd
    }

    /// Borrowed fd for std I/O APIs (e.g. polling an armed watch).
    #[cfg(feature = "std")]
    #[inline]
    pub fn as_fd(&self) -> std::os::fd::BorrowedFd<'_> {
        // Safety: `self.fd` is valid for the lifetime of `&self`.
        unsafe { std::os::fd::BorrowedFd::borrow_raw(self.fd) }
    }

    /// Consume the handle, returning the bare fd. The caller becomes
    /// responsible for closing it.
    #[inline]
    pub fn into_raw_fd(self) -> i32 {
        let fd = self.fd;
        core::mem::forget(self);
        fd
    }

    // --- Navigation ---------------------------------------------------------

    /// Open a subkey by a path relative to this key.
    pub fn open_subkey(&self, path: &str, access: Access) -> Result<Key> {
        open_at(self.fd, path, access, 0)
    }

    /// Build a create-or-open for a subkey by a path relative to this key.
    pub fn create_subkey(&self, path: &str) -> CreateOptions {
        create::create_at(self.fd, path)
    }

    // --- Layer write views --------------------------------------------------

    /// A write view targeting the **base** layer — the easy default for
    /// ordinary writes.
    pub fn base(&self) -> LayerWrite<'_> {
        LayerWrite::new(self, None, raw::NO_TXN)
    }

    /// A write view targeting the named layer.
    pub fn layer<'a>(&'a self, name: &'a str) -> LayerWrite<'a> {
        LayerWrite::new(self, Some(name), raw::NO_TXN)
    }

    // --- Reads (effective view) --------------------------------------------

    /// Read the effective value of `name` (empty string = default value).
    /// Fails with `ENOENT` if no effective value exists.
    pub fn query_value(&self, name: &str) -> Result<Value> {
        self.query_value_in(name, raw::NO_TXN).map(|h| h.value)
    }

    /// Like [`Key::query_value`] but also reports the winning layer and
    /// sequence number.
    pub fn query_value_full(&self, name: &str) -> Result<ValueHit> {
        self.query_value_in(name, raw::NO_TXN)
    }

    /// Like [`Key::query_value`] but returns `Ok(None)` instead of an
    /// `ENOENT` error when the value does not exist.
    pub fn try_query_value(&self, name: &str) -> Result<Option<Value>> {
        match self.query_value_in(name, raw::NO_TXN) {
            Ok(h) => Ok(Some(h.value)),
            Err(e) if util::is_errno(&e, libp_errno::ENOENT) => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// Read every effective value on this key (a consistent enumeration via
    /// repeated indexed reads).
    pub fn values(&self) -> Result<Vec<NamedValue>> {
        self.values_in(raw::NO_TXN)
    }

    /// Read every visible child key of this key.
    pub fn subkeys(&self) -> Result<Vec<Subkey>> {
        self.subkeys_in(raw::NO_TXN)
    }

    /// Read this key's metadata.
    pub fn info(&self) -> Result<KeyInfo> {
        let mut name: Vec<u8> = Vec::with_capacity(util::NAME_CAP_HINT);
        for _ in 0..util::MAX_PROBE_ATTEMPTS {
            let mut args = uapi::reg_query_key_info_args::default();
            args.name_ptr = name.as_mut_ptr() as u64;
            args.name_len = name.capacity() as u32;
            let rc = eintr_retry(|| unsafe { raw::query_key_info(self.fd, &mut args) });
            if rc == util::NEG_ERANGE {
                util::grow(&mut name, args.name_len as usize);
                continue;
            }
            util::check(rc)?;
            // Safety: the kernel wrote `name_len` bytes into the buffer.
            unsafe { name.set_len(args.name_len as usize) };
            return Ok(KeyInfo {
                name: String::from_utf8_lossy(&name).into_owned(),
                last_write_time: args.last_write_time,
                subkey_count: args.subkey_count,
                value_count: args.value_count,
                max_subkey_name_len: args.max_subkey_name_len,
                max_value_name_len: args.max_value_name_len,
                max_value_data_size: args.max_value_data_size,
                sd_size: args.sd_size,
                volatile: args.volatile_key != 0,
                symlink: args.symlink != 0,
                hive_generation: args.hive_generation,
            });
        }
        Err(Error::Syscall(Errno::from_raw(util::NEG_ERANGE)))
    }

    /// Read the key's security descriptor, returning the raw self-relative
    /// bytes — decode them with `libp_sd`. `info` selects which components
    /// to return (owner/group/DACL/SACL).
    pub fn security(&self, info: SecurityInfo) -> Result<Vec<u8>> {
        let mut sd: Vec<u8> = Vec::with_capacity(util::SD_CAP_HINT);
        for _ in 0..util::MAX_PROBE_ATTEMPTS {
            let mut args = uapi::reg_get_security_args::default();
            args.security_info = info.bits();
            args.sd_ptr = sd.as_mut_ptr() as u64;
            args.sd_len = sd.capacity() as u32;
            let rc = eintr_retry(|| unsafe { raw::get_security(self.fd, &mut args) });
            if rc == util::NEG_ERANGE {
                util::grow(&mut sd, args.sd_len as usize);
                continue;
            }
            util::check(rc)?;
            // Safety: the kernel wrote `sd_len` bytes into the buffer.
            unsafe { sd.set_len(args.sd_len as usize) };
            return Ok(sd);
        }
        Err(Error::Syscall(Errno::from_raw(util::NEG_ERANGE)))
    }

    /// Modify the key's security descriptor (binary KACS format). SD changes
    /// are not layer-qualified — they mutate the key directly.
    pub fn set_security(&self, info: SecurityInfo, sd: &[u8]) -> Result<()> {
        self.set_security_in(info, sd, raw::NO_TXN)
    }

    // --- Durability and subtree transfer -----------------------------------

    /// Force the source to persist this hive's pending writes (requires
    /// SET_VALUE).
    pub fn flush(&self) -> Result<()> {
        util::check(eintr_retry(|| unsafe { raw::flush(self.fd) }))
    }

    /// Export this key and its entire subtree to `output_fd` in the standard
    /// backup format (requires SeBackupPrivilege).
    pub fn backup(&self, output_fd: i32) -> Result<()> {
        let mut args = uapi::reg_backup_args::default();
        args.output_fd = output_fd;
        util::check(eintr_retry(|| unsafe { raw::backup(self.fd, &args) }))
    }

    /// Replace this key and its entire subtree from `input_fd` (requires
    /// SeRestorePrivilege; atomic — rolled back on any failure).
    pub fn restore(&self, input_fd: i32) -> Result<()> {
        let mut args = uapi::reg_restore_args::default();
        args.input_fd = input_fd;
        util::check(eintr_retry(|| unsafe { raw::restore(self.fd, &args) }))
    }

    // --- Internal probe impls (shared with TxnKey for read-your-own-writes) -

    pub(crate) fn query_value_in(&self, name: &str, txn_fd: i32) -> Result<ValueHit> {
        let mut data: Vec<u8> = Vec::with_capacity(util::DATA_CAP_HINT);
        let mut layer: Vec<u8> = Vec::with_capacity(util::NAME_CAP_HINT);
        for _ in 0..util::MAX_PROBE_ATTEMPTS {
            let mut args = uapi::reg_query_value_args::default();
            args.name_ptr = name.as_ptr() as u64;
            args.name_len = name.len() as u32;
            args.txn_fd = txn_fd;
            args.data_ptr = data.as_mut_ptr() as u64;
            args.data_len = data.capacity() as u32;
            args.layer_ptr = layer.as_mut_ptr() as u64;
            args.layer_buf_len = layer.capacity() as u32;
            let rc = eintr_retry(|| unsafe { raw::query_value(self.fd, &mut args) });
            if rc == util::NEG_ERANGE {
                util::grow(&mut data, args.data_len as usize);
                util::grow(&mut layer, args.layer_len as usize);
                continue;
            }
            util::check(rc)?;
            // Safety: the kernel wrote `data_len` / `layer_len` bytes.
            unsafe {
                data.set_len(args.data_len as usize);
                layer.set_len(args.layer_len as usize);
            }
            return Ok(ValueHit {
                value: Value::decode(args.type_, &data)?,
                layer: String::from_utf8_lossy(&layer).into_owned(),
                sequence: args.sequence,
            });
        }
        Err(Error::Syscall(Errno::from_raw(util::NEG_ERANGE)))
    }

    pub(crate) fn values_in(&self, txn_fd: i32) -> Result<Vec<NamedValue>> {
        // QUERY_VALUES_BATCH returns the whole effective value set in one
        // call as packed entries — a consistent snapshot, O(n) not O(n²).
        let mut buf: Vec<u8> = Vec::with_capacity(util::DATA_CAP_HINT * 4);
        for _ in 0..util::MAX_PROBE_ATTEMPTS {
            let mut args = uapi::reg_query_values_batch_args::default();
            args.txn_fd = txn_fd;
            args.buf_ptr = buf.as_mut_ptr() as u64;
            args.buf_len = buf.capacity() as u32;
            let rc = eintr_retry(|| unsafe { raw::query_values_batch(self.fd, &mut args) });
            if rc == util::NEG_ERANGE {
                util::grow(&mut buf, args.buf_len as usize);
                continue;
            }
            util::check(rc)?;
            // Safety: the kernel wrote `buf_len` bytes of packed entries.
            unsafe { buf.set_len(args.buf_len as usize) };
            return parse_batch(&buf, args.count as usize);
        }
        Err(Error::Syscall(Errno::from_raw(util::NEG_ERANGE)))
    }

    pub(crate) fn subkeys_in(&self, txn_fd: i32) -> Result<Vec<Subkey>> {
        let mut out = Vec::new();
        let mut index = 0u32;
        while let Some(sk) = self.enum_subkey_at(index, txn_fd)? {
            out.push(sk);
            index += 1;
        }
        Ok(out)
    }

    fn enum_subkey_at(&self, index: u32, txn_fd: i32) -> Result<Option<Subkey>> {
        let mut name: Vec<u8> = Vec::with_capacity(util::NAME_CAP_HINT);
        for _ in 0..util::MAX_PROBE_ATTEMPTS {
            let mut args = uapi::reg_enum_subkey_args::default();
            args.index = index;
            args.txn_fd = txn_fd;
            args.name_ptr = name.as_mut_ptr() as u64;
            args.name_len = name.capacity() as u32;
            let rc = eintr_retry(|| unsafe { raw::enum_subkey(self.fd, &mut args) });
            if util::is_errno(&Error::Syscall(Errno::from_raw(rc)), libp_errno::ENOENT) {
                return Ok(None);
            }
            if rc == util::NEG_ERANGE {
                util::grow(&mut name, args.name_len as usize);
                continue;
            }
            util::check(rc)?;
            // Safety: the kernel wrote `name_len` bytes.
            unsafe { name.set_len(args.name_len as usize) };
            return Ok(Some(Subkey {
                name: String::from_utf8_lossy(&name).into_owned(),
                last_write_time: args.last_write_time,
                subkey_count: args.subkey_count,
                value_count: args.value_count,
            }));
        }
        Err(Error::Syscall(Errno::from_raw(util::NEG_ERANGE)))
    }

    pub(crate) fn set_security_in(&self, info: SecurityInfo, sd: &[u8], txn_fd: i32) -> Result<()> {
        let mut args = uapi::reg_set_security_args::default();
        args.security_info = info.bits();
        args.sd_ptr = sd.as_ptr() as u64;
        args.sd_len = sd.len() as u32;
        args.txn_fd = txn_fd;
        util::check(eintr_retry(|| unsafe { raw::set_security(self.fd, &args) }))
    }
}

/// Parse the packed buffer from REG_IOC_QUERY_VALUES_BATCH: `count` entries
/// of `[name_len u32][name][type u32][data_len u32][data]`, no padding.
fn parse_batch(buf: &[u8], count: usize) -> Result<Vec<NamedValue>> {
    let mut out = Vec::with_capacity(count);
    let mut off = 0usize;
    for _ in 0..count {
        if off + 4 > buf.len() {
            break;
        }
        let name_len = util::rd_u32(buf, off) as usize;
        off += 4;
        if off + name_len > buf.len() {
            break;
        }
        let name = String::from_utf8_lossy(&buf[off..off + name_len]).into_owned();
        off += name_len;
        if off + 8 > buf.len() {
            break;
        }
        let ty = util::rd_u32(buf, off);
        let data_len = util::rd_u32(buf, off + 4) as usize;
        off += 8;
        if off + data_len > buf.len() {
            break;
        }
        out.push(NamedValue {
            name,
            value: Value::decode(ty, &buf[off..off + data_len])?,
        });
        off += data_len;
    }
    Ok(out)
}

impl Drop for Key {
    fn drop(&mut self) {
        // Safety: we own `fd` exclusively.
        unsafe {
            let _ = libp_sys::close(self.fd);
        }
    }
}
