// Errors from libp-registry.

use libp_errno::Errno;
use thiserror::Error;

/// Errors from libp-registry's safe-API surface.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum Error {
    /// A registry syscall or ioctl returned `-errno`.
    #[error("registry operation failed: {0}")]
    Syscall(Errno),

    /// A string argument (path, value name, or layer name) contained an
    /// interior NUL byte and cannot be passed to the kernel.
    #[error("string argument contains an interior NUL byte")]
    HasNul,

    /// A value's stored bytes do not match its type tag — e.g. a REG_DWORD
    /// whose data is not exactly four bytes, or a REG_SZ that is not valid
    /// UTF-8. Indicates data written by a non-libp producer (a Windows hive
    /// import, say) under a libp-incompatible encoding.
    #[error("malformed {type_name} value data")]
    MalformedValue {
        /// The registry type name whose decoding failed (e.g. "REG_DWORD").
        type_name: &'static str,
    },

    /// The kernel reported a key-create disposition libp-registry does not
    /// recognize — indicates a kernel/library version skew.
    #[error("unknown create disposition: {0}")]
    UnknownDisposition(u32),

    /// The kernel reported a transaction state libp-registry does not
    /// recognize — indicates a kernel/library version skew.
    #[error("unknown transaction state: {0}")]
    UnknownTxnState(u32),

    /// An operation tried to mutate the reserved `base` layer in a way the
    /// kernel forbids (delete / disable / re-precedence). Rejected
    /// client-side before contacting the kernel.
    #[error("the \"base\" layer is reserved and cannot be {0}")]
    ReservedLayer(&'static str),
}

impl From<Errno> for Error {
    fn from(e: Errno) -> Self {
        Error::Syscall(e)
    }
}

#[cfg(feature = "std")]
impl From<Error> for std::io::Error {
    fn from(e: Error) -> Self {
        match e {
            Error::Syscall(errno) => std::io::Error::from(errno),
            other => std::io::Error::other(other.to_string()),
        }
    }
}
