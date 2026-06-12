// Shared internal helpers: errno mapping, NUL-checked C paths, the
// variable-length output-buffer growth helper, and the layer-pointer
// encoder. All `pub(crate)`.

use crate::Result;
use crate::error::Error;
use alloc::ffi::CString;
use alloc::vec::Vec;
use libp_errno::Errno;

/// Initial guess for a value-data output buffer (one syscall in the common
/// case; ERANGE + regrow handles anything larger).
pub(crate) const DATA_CAP_HINT: usize = 256;
/// Initial guess for a name / layer-name output buffer.
pub(crate) const NAME_CAP_HINT: usize = 64;
/// Initial guess for a security-descriptor output buffer.
pub(crate) const SD_CAP_HINT: usize = 1024;
/// Cap on probe→regrow retries before giving up (absorbs a value that is
/// concurrently growing between the size probe and the fetch).
pub(crate) const MAX_PROBE_ATTEMPTS: u32 = 4;

/// `-ENOENT` as a raw syscall return code.
pub(crate) const NEG_ERANGE: i64 = -(libp_errno::ERANGE as i64);
/// `-EBUSY` — a retryable commit failure.
pub(crate) const NEG_EBUSY: i64 = -(libp_errno::EBUSY as i64);
/// `-EIO` — a retryable commit failure (transaction stays open).
pub(crate) const NEG_EIO: i64 = -(libp_errno::EIO as i64);

/// NUL-check a path and turn it into a C string for the kernel.
pub(crate) fn cpath(s: &str) -> Result<CString> {
    CString::new(s).map_err(|_| Error::HasNul)
}

/// Map a raw syscall return to `Result<()>` (negative → `Syscall(errno)`).
pub(crate) fn check(rc: i64) -> Result<()> {
    if rc < 0 {
        Err(Error::Syscall(Errno::from_raw(rc)))
    } else {
        Ok(())
    }
}

/// Map a raw syscall return to a file descriptor (negative → error).
pub(crate) fn checked_fd(rc: i64) -> Result<i32> {
    if rc < 0 {
        Err(Error::Syscall(Errno::from_raw(rc)))
    } else {
        Ok(rc as i32)
    }
}

/// True if `err` is a `Syscall` carrying the given positive errno code.
pub(crate) fn is_errno(err: &Error, code: i32) -> bool {
    matches!(err, Error::Syscall(e) if e.raw() == code)
}

/// Encode an optional layer name as the `(ptr, len)` pair an ioctl args
/// struct wants. `None` (the base layer) is the null/zero default.
pub(crate) fn layer_ptr_len(layer: Option<&str>) -> (u64, u32) {
    match layer {
        Some(name) if !name.is_empty() => (name.as_ptr() as u64, name.len() as u32),
        _ => (0, 0),
    }
}

/// Reallocate `buf` so it can hold at least `required` bytes for the next
/// fetch pass. `buf` is always logically empty (len 0) when this is called.
pub(crate) fn grow(buf: &mut Vec<u8>, required: usize) {
    *buf = Vec::with_capacity(required.max(1));
}

/// Read a little-endian `u32` at byte offset `o`. Caller ensures `o + 4 <= b.len()`.
pub(crate) fn rd_u32(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]])
}

/// Read a little-endian `u16` at byte offset `o`. Caller ensures `o + 2 <= b.len()`.
pub(crate) fn rd_u16(b: &[u8], o: usize) -> u16 {
    u16::from_le_bytes([b[o], b[o + 1]])
}
