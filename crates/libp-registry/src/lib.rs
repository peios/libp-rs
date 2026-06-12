// libp-registry: safe Rust wrappers for the Peios LCS registry.
//
// LCS — the Layered Configuration Subsystem, PSD-005 — is the Peios
// registry: a hierarchy of keys holding typed values, accessed through
// custom syscalls (NOT the VFS). This crate is the safe Rust surface
// over that ABI, completing libp's Tier-1 coverage alongside libp-token,
// libp-sd, libp-files, and libp-event.
//
// The shape:
//
//   - `open` / `create` / `begin_transaction` / `transaction` — free
//     functions, the entry points (these syscalls hang off no handle).
//   - `Key`        — an owned key fd, closed on drop. Reads sit here and
//                    always return the *effective* value resolved across
//                    all layers, reporting which layer won.
//   - `LayerWrite` — writes flow through a layer view: `key.base()` (the
//                    base layer, the easy default) or `key.layer(name)`.
//                    Layers are first-class; base is just the null layer.
//   - `Value`      — a typed registry value (DWORD, QWORD, SZ, …).
//   - `Transaction`/`Txn` — atomic multi-op transactions. The closure
//                    form `transaction(|t| …)` commits on Ok and aborts
//                    on drop; the handle is available for manual control.
//   - `layers`     — a first-class layer-management module (create /
//                    list / set precedence / enable / delete).
//
// **Value encoding.** LCS treats value data as an opaque typed blob — it
// stores the type tag and returns it on read but never interprets the
// payload (except REG_LINK on symlink keys; §2.5). The byte encoding of
// the string and integer types is therefore a libp convention, chosen to
// match the rest of Peios: string values (SZ / EXPAND_SZ / LINK /
// MULTI_SZ) are **UTF-8**, NUL-terminated — NOT Windows UTF-16. DWORD is
// 4 bytes little-endian, QWORD 8 bytes little-endian, DWORD_BIG_ENDIAN
// big-endian. See [`Value`].
//
// `no_std + alloc` by default; the `std` feature adds
// `From<Error> for std::io::Error`.

#![cfg_attr(not(feature = "std"), no_std)]
// The reg_*_args structs are large with several reserved padding fields;
// `Default::default()` + field assignment reads far cleaner than a struct
// literal that has to zero every `_pad`.
#![allow(clippy::field_reassign_with_default)]

extern crate alloc;

mod access;
mod create;
mod error;
mod key;
pub mod layers;
pub mod raw;
mod transaction;
mod util;
mod value;
mod watch;
mod write;

pub use access::Access;
pub use create::{CreateOptions, Disposition};
pub use error::Error;
pub use key::{Key, KeyInfo, NamedValue, Subkey, ValueHit, open};
pub use transaction::{Transaction, Txn, TxnKey, TxnState, begin_transaction, transaction};
pub use value::Value;
pub use watch::{WatchEvent, WatchEventType, WatchFilter};
pub use write::LayerWrite;

pub use create::create;

/// Crate-local `Result<T, Error>` alias.
pub type Result<T> = core::result::Result<T, Error>;

/// Re-exported registry ABI constants for callers: value-type codes,
/// key-create options, and watch-notify filters. Access-right constants
/// live as associated consts on [`Access`]. Values come from the
/// generated `peios-uapi` crate.
pub mod consts {
    pub use peios_uapi::{
        REG_BINARY, REG_DWORD, REG_DWORD_BIG_ENDIAN, REG_EXPAND_SZ, REG_LINK, REG_MULTI_SZ,
        REG_NONE, REG_NOTIFY_ALL, REG_NOTIFY_SD, REG_NOTIFY_SUBKEY, REG_NOTIFY_VALUE, REG_OPEN_LINK,
        REG_OPTION_CREATE_LINK, REG_OPTION_VOLATILE, REG_QWORD, REG_SZ,
    };
}
