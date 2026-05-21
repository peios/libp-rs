// Raw KMES syscall wrappers.
//
// Thin, `unsafe` translations of the three KMES syscalls onto the
// `peios-uapi::sys` syscall primitives. The safe API in `emit` and `ring`
// builds on these. `KmesEmitEntry` is re-exported so callers building an
// `emit_batch` array do not need a separate `peios-uapi` import.

use libp_sys::{syscall2, syscall3, syscall4};

pub use crate::abi::KmesEmitEntry;

const SYS_KMES_EMIT: i64 = peios_uapi::SYS_KMES_EMIT as i64;
const SYS_KMES_ATTACH: i64 = peios_uapi::SYS_KMES_ATTACH as i64;
const SYS_KMES_EMIT_BATCH: i64 = peios_uapi::SYS_KMES_EMIT_BATCH as i64;

/// `kmes_emit(event_type, event_type_len, payload, payload_len)`.
///
/// Returns 0 on success or `-errno`.
///
/// # Safety
/// `event_type` must point to `event_type_len` readable bytes and
/// `payload` to `payload_len` readable bytes.
#[inline]
pub unsafe fn emit(
    event_type: *const u8,
    event_type_len: u16,
    payload: *const u8,
    payload_len: u32,
) -> i64 {
    unsafe {
        syscall4(
            SYS_KMES_EMIT,
            event_type as u64,
            event_type_len as u64,
            payload as u64,
            payload_len as u64,
        )
    }
}

/// `kmes_attach(cpu_id, capacity)`.
///
/// Attaches to one CPU's ring buffer and returns its file descriptor
/// (non-negative) on success, or `-errno` — notably `-EINVAL` when `cpu_id`
/// is greater than or equal to the CPU count. A consumer enumerates CPUs by
/// calling this with `cpu_id` 0, 1, ... until it returns `-EINVAL`.
///
/// # Safety
/// `capacity` must point to a writable `u64`; on success the per-CPU ring
/// capacity in bytes is written there.
#[inline]
pub unsafe fn attach(cpu_id: u32, capacity: *mut u64) -> i64 {
    unsafe { syscall2(SYS_KMES_ATTACH, cpu_id as u64, capacity as u64) }
}

/// `kmes_emit_batch(entries, count, emitted_out)`.
///
/// Returns 0 on full success or `-errno`; `*emitted_out` carries the
/// number of events accepted before any failure.
///
/// # Safety
/// `entries` must point to `count` valid [`KmesEmitEntry`] values, each
/// with live `event_type`/`payload` pointers. `emitted_out` must point to
/// a writable `u32`.
#[inline]
pub unsafe fn emit_batch(entries: *const KmesEmitEntry, count: u32, emitted_out: *mut u32) -> i64 {
    unsafe {
        syscall3(
            SYS_KMES_EMIT_BATCH,
            entries as u64,
            count as u64,
            emitted_out as u64,
        )
    }
}
