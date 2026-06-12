// Registry change watches.
//
// Arming a key fd with [`Key::watch`] turns it into a change-event source
// (PSD-005 §4): the fd becomes pollable (EPOLLIN) and `read()` returns one
// or more structured event records. Unlike KMES this is a plain pollable
// fd, not an mmap ring. [`Key::read_events`] does a blocking read and
// parses the records; for non-blocking / multiplexed use, poll the fd via
// [`Key::as_fd`](crate::Key::as_fd) (std feature) and then read.

use crate::Result;
use crate::key::Key;
use crate::raw;
use crate::util::{self, rd_u16, rd_u32};
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use libp_sys::eintr_retry;
use peios_uapi as uapi;

/// Read buffer for one `read_events` call. Sized to hold many typical
/// (tiny) events, or a large subtree-event burst, in a single read.
const WATCH_READ_BUF: usize = 64 * 1024;

/// Which change categories a watch delivers. Combine with `|`. `KEY_DELETED`
/// and `OVERFLOW` are always delivered regardless of filter.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct WatchFilter(pub u32);

impl WatchFilter {
    /// Value writes and deletes on the key.
    pub const VALUE: WatchFilter = WatchFilter(uapi::REG_NOTIFY_VALUE);
    /// Child-key creation and deletion.
    pub const SUBKEY: WatchFilter = WatchFilter(uapi::REG_NOTIFY_SUBKEY);
    /// Security-descriptor changes.
    pub const SD: WatchFilter = WatchFilter(uapi::REG_NOTIFY_SD);
    /// All of the above.
    pub const ALL: WatchFilter = WatchFilter(uapi::REG_NOTIFY_ALL);

    /// The raw bitmask value.
    #[inline]
    pub const fn bits(self) -> u32 {
        self.0
    }
}

impl core::ops::BitOr for WatchFilter {
    type Output = WatchFilter;
    #[inline]
    fn bitor(self, rhs: WatchFilter) -> WatchFilter {
        WatchFilter(self.0 | rhs.0)
    }
}

/// The kind of change a [`WatchEvent`] reports.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum WatchEventType {
    /// A value was written.
    ValueSet,
    /// A value was deleted.
    ValueDeleted,
    /// A child key was created.
    SubkeyCreated,
    /// A child key was deleted.
    SubkeyDeleted,
    /// The key's security descriptor changed.
    SdChanged,
    /// The watched key itself was deleted/hidden (always delivered).
    KeyDeleted,
    /// Events were dropped; re-read state to resynchronise (always delivered).
    Overflow,
    /// A code this version does not recognise.
    Unknown(u16),
}

impl WatchEventType {
    fn from_u16(v: u16) -> Self {
        match u32::from(v) {
            uapi::REG_WATCH_VALUE_SET => WatchEventType::ValueSet,
            uapi::REG_WATCH_VALUE_DELETED => WatchEventType::ValueDeleted,
            uapi::REG_WATCH_SUBKEY_CREATED => WatchEventType::SubkeyCreated,
            uapi::REG_WATCH_SUBKEY_DELETED => WatchEventType::SubkeyDeleted,
            uapi::REG_WATCH_SD_CHANGED => WatchEventType::SdChanged,
            uapi::REG_WATCH_KEY_DELETED => WatchEventType::KeyDeleted,
            uapi::REG_WATCH_OVERFLOW => WatchEventType::Overflow,
            _ => WatchEventType::Unknown(v),
        }
    }
}

/// One change event delivered to a watch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WatchEvent {
    /// What changed.
    pub event_type: WatchEventType,
    /// The changed entity's name (value or child-key name); empty for
    /// whole-key events like `KeyDeleted` / `Overflow`.
    pub name: String,
    /// For a subtree watch, the path components from the watched key down to
    /// the changed key. Empty for a direct (on-the-watched-key) change.
    pub path: Vec<String>,
}

impl Key {
    /// Arm (or re-arm) a change watch on this key (requires NOTIFY access).
    /// `filter` selects which categories to receive; `subtree` extends the
    /// watch to descendants. Re-arming replaces the previous settings; an
    /// empty filter disarms (see [`Key::disarm`]).
    pub fn watch(&self, filter: WatchFilter, subtree: bool) -> Result<()> {
        let mut args = uapi::reg_notify_args::default();
        args.filter = filter.bits();
        args.subtree = u8::from(subtree);
        util::check(eintr_retry(|| unsafe { raw::notify(self.as_raw_fd(), &args) }))
    }

    /// Disarm the watch: pending events are discarded and no more are queued.
    pub fn disarm(&self) -> Result<()> {
        self.watch(WatchFilter::default(), false)
    }

    /// Block until at least one watch event is available, then return every
    /// record the kernel delivered in that read.
    ///
    /// Deliberately does **not** retry on `EINTR` — a signal cancels the
    /// wait and surfaces as `Syscall(EINTR)`, so a caller can interrupt a
    /// blocking watcher with a signal. For non-blocking use, poll
    /// [`Key::as_fd`](crate::Key::as_fd) for `EPOLLIN` first.
    pub fn read_events(&self) -> Result<Vec<WatchEvent>> {
        let mut buf = vec![0u8; WATCH_READ_BUF];
        // No eintr_retry: event-wait opts out (peios-rs design §6).
        let rc = unsafe { libp_sys::read(self.as_raw_fd(), buf.as_mut_ptr(), buf.len()) };
        util::check(rc)?;
        buf.truncate(rc as usize);
        Ok(parse_events(&buf))
    }
}

/// Parse a `read()` buffer into events. Each record is
/// `[total_len u32][type u16][name_len u16][name]`, optionally followed by a
/// subtree path `[depth u16]([clen u16][component])*`.
fn parse_events(buf: &[u8]) -> Vec<WatchEvent> {
    let mut out = Vec::new();
    let mut off = 0usize;
    while off + 8 <= buf.len() {
        let total_len = rd_u32(buf, off) as usize;
        if total_len < 8 || off + total_len > buf.len() {
            break;
        }
        let rec = &buf[off..off + total_len];
        let event_type = WatchEventType::from_u16(rd_u16(rec, 4));
        let name_len = rd_u16(rec, 6) as usize;
        let mut p = 8;
        let name = if p + name_len <= rec.len() {
            let s = String::from_utf8_lossy(&rec[p..p + name_len]).into_owned();
            p += name_len;
            s
        } else {
            String::new()
        };
        // A subtree event appends a path after the name; a direct event ends
        // at the name (distinguished by whether bytes remain).
        let mut path = Vec::new();
        if p + 2 <= rec.len() {
            let depth = rd_u16(rec, p) as usize;
            p += 2;
            for _ in 0..depth {
                if p + 2 > rec.len() {
                    break;
                }
                let clen = rd_u16(rec, p) as usize;
                p += 2;
                if p + clen > rec.len() {
                    break;
                }
                path.push(String::from_utf8_lossy(&rec[p..p + clen]).into_owned());
                p += clen;
            }
        }
        out.push(WatchEvent {
            event_type,
            name,
            path,
        });
        off += total_len;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn direct(event_type: u16, name: &[u8]) -> Vec<u8> {
        let total = 8 + name.len();
        let mut v = Vec::new();
        v.extend_from_slice(&(total as u32).to_le_bytes());
        v.extend_from_slice(&event_type.to_le_bytes());
        v.extend_from_slice(&(name.len() as u16).to_le_bytes());
        v.extend_from_slice(name);
        v
    }

    #[test]
    fn parses_multiple_direct_events_in_one_read() {
        let mut buf = direct(1, b"Mode");
        buf.extend(direct(6, b"")); // KEY_DELETED, no name
        let events = parse_events(&buf);
        assert_eq!(events.len(), 2);
        assert_eq!(events[0].event_type, WatchEventType::ValueSet);
        assert_eq!(events[0].name, "Mode");
        assert!(events[0].path.is_empty());
        assert_eq!(events[1].event_type, WatchEventType::KeyDeleted);
        assert_eq!(events[1].name, "");
    }

    #[test]
    fn parses_subtree_path() {
        // total_len, type=3 (SUBKEY_CREATED), name="X", depth=2, "a","bb"
        let name = b"X";
        let mut rec = Vec::new();
        let body_after_total = {
            let mut b = Vec::new();
            b.extend_from_slice(&3u16.to_le_bytes()); // type
            b.extend_from_slice(&(name.len() as u16).to_le_bytes());
            b.extend_from_slice(name);
            b.extend_from_slice(&2u16.to_le_bytes()); // depth
            b.extend_from_slice(&1u16.to_le_bytes());
            b.extend_from_slice(b"a");
            b.extend_from_slice(&2u16.to_le_bytes());
            b.extend_from_slice(b"bb");
            b
        };
        let total = 4 + body_after_total.len();
        rec.extend_from_slice(&(total as u32).to_le_bytes());
        rec.extend_from_slice(&body_after_total);

        let events = parse_events(&rec);
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].event_type, WatchEventType::SubkeyCreated);
        assert_eq!(events[0].name, "X");
        assert_eq!(events[0].path, ["a", "bb"]);
    }

    #[test]
    fn truncated_record_is_ignored() {
        let mut buf = direct(1, b"ok");
        buf.extend_from_slice(&[0xFF, 0xFF]); // garbage tail, < 8 bytes
        let events = parse_events(&buf);
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].name, "ok");
    }
}
