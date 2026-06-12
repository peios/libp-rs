// Registry transactions.
//
// A transaction groups mutations on keys in a single hive into an atomic
// unit (PSD-005 §5). The closure form [`transaction`] is the primary API:
// it begins a transaction, runs the body, commits on `Ok` (retrying the
// retryable `EBUSY`/`EIO` commit failures), and aborts on `Err` — and on
// any early return or panic, because a dropped transaction fd aborts.
//
// The explicit [`Transaction`] handle is available underneath for callers
// who need a long-lived transaction or manual commit control.
//
// An operation joins a transaction by carrying its fd; a key op is "on" a
// key but "in" a transaction, so transactional work goes through
// `txn.at(&key)` → [`TxnKey`], which composes with the same layer views
// and reads as a plain `Key` (reads see the transaction's own uncommitted
// writes — read-your-own-writes).

use crate::Result;
use crate::access::Access;
use crate::create::{self, CreateOptions};
use crate::error::Error;
use crate::key::{Key, NamedValue, Subkey, ValueHit};
use crate::raw;
use crate::util::{self, checked_fd};
use crate::value::Value;
use crate::write::LayerWrite;
use alloc::vec::Vec;
use libp_errno::Errno;
use libp_sd::SecurityInfo;
use libp_sys::{close, eintr_retry};
use peios_uapi as uapi;

/// Cap on `EBUSY`/`EIO` commit retries in the closure form before the error
/// is surfaced. The explicit handle gives full control for callers who want
/// their own backoff.
const COMMIT_RETRIES: u32 = 8;

/// Begin a transaction, returning the explicit handle. Prefer
/// [`transaction`] unless you need manual control.
pub fn begin_transaction() -> Result<Transaction> {
    Ok(Transaction {
        fd: checked_fd(raw::begin_transaction())?,
    })
}

/// Run `body` inside a transaction: commit on `Ok`, abort on `Err` (or on
/// early return / panic — a dropped transaction aborts).
///
/// ```ignore
/// libp_registry::transaction(|t| {
///     let key = t.open(r"Machine\Software\Acme", Access::SET_VALUE)?;
///     t.at(&key).base().set_value("Mode", &Value::Dword(1))?;
///     t.at(&key).layer("role-x").set_value("Mode", &Value::Dword(2))?;
///     Ok(())
/// })?;
/// ```
pub fn transaction<T, F>(body: F) -> Result<T>
where
    F: FnOnce(&Txn) -> Result<T>,
{
    let txn = begin_transaction()?;
    let view = Txn { txn: &txn };
    let value = body(&view)?; // Err → `txn` drops → abort.
    commit_with_retry(&txn)?; // Err → `txn` drops → abort.
    Ok(value)
}

fn commit_with_retry(txn: &Transaction) -> Result<()> {
    let mut attempt = 0u32;
    loop {
        let rc = eintr_retry(|| unsafe { raw::commit(txn.fd) });
        if rc >= 0 {
            return Ok(());
        }
        // EBUSY (write-lock contention) and EIO (synchronous commit failure)
        // leave the transaction open and are retryable; everything else is
        // terminal.
        if (rc == util::NEG_EBUSY || rc == util::NEG_EIO) && attempt < COMMIT_RETRIES {
            attempt += 1;
            continue;
        }
        return Err(Error::Syscall(Errno::from_raw(rc)));
    }
}

/// The state of a transaction, from [`Transaction::status`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TxnState {
    /// Active, not yet bound to a source.
    ActiveUnbound,
    /// Active and bound to a source.
    ActiveBound,
    /// Commit completed.
    Committed,
    /// Explicitly or implicitly aborted.
    Aborted,
    /// The lifetime timer fired.
    TimedOut,
    /// The bound source went down before completion.
    SourceDown,
}

impl TxnState {
    fn from_u32(v: u32) -> Result<Self> {
        Ok(match v {
            uapi::REG_TXN_ACTIVE_UNBOUND => TxnState::ActiveUnbound,
            uapi::REG_TXN_ACTIVE_BOUND => TxnState::ActiveBound,
            uapi::REG_TXN_COMMITTED => TxnState::Committed,
            uapi::REG_TXN_ABORTED => TxnState::Aborted,
            uapi::REG_TXN_TIMED_OUT => TxnState::TimedOut,
            uapi::REG_TXN_SOURCE_DOWN => TxnState::SourceDown,
            other => return Err(Error::UnknownTxnState(other)),
        })
    }
}

/// An owned transaction handle. Dropping it without committing aborts the
/// transaction (the kernel's native close-without-commit behaviour).
#[derive(Debug)]
pub struct Transaction {
    fd: i32,
}

impl Transaction {
    /// The raw transaction fd. The `Transaction` retains ownership.
    #[inline]
    pub fn as_raw_fd(&self) -> i32 {
        self.fd
    }

    /// Bind a key to this transaction for transactional reads and writes.
    pub fn at<'k>(&'k self, key: &'k Key) -> TxnKey<'k> {
        TxnKey {
            key,
            txn_fd: self.fd,
        }
    }

    /// Create-or-open a key enlisted in this transaction.
    pub fn create(&self, path: &str) -> CreateOptions {
        create::create(path).with_txn(self.fd)
    }

    /// Open an existing key. Opening is not itself a mutation and does not
    /// bind the transaction; pass the returned key to [`Transaction::at`] to
    /// operate on it transactionally.
    pub fn open(&self, path: &str, access: Access) -> Result<Key> {
        crate::open(path, access)
    }

    /// Read the transaction's current state.
    pub fn status(&self) -> Result<TxnState> {
        let mut args = uapi::reg_txn_status_args::default();
        util::check(eintr_retry(|| unsafe { raw::txn_status(self.fd, &mut args) }))?;
        TxnState::from_u32(args.state)
    }

    /// Commit the transaction. On `EBUSY`/`EIO` the transaction stays open
    /// and the call may be retried; other errors are terminal. After a
    /// successful commit the handle is spent (dropping it is harmless).
    pub fn commit(&self) -> Result<()> {
        util::check(eintr_retry(|| unsafe { raw::commit(self.fd) }))
    }

    /// Abort the transaction explicitly (equivalent to dropping it).
    pub fn abort(self) {
        // Drop closes the fd, which the kernel treats as an abort.
    }
}

impl Drop for Transaction {
    fn drop(&mut self) {
        // Safety: we own `fd` exclusively. Close-without-commit aborts.
        unsafe {
            let _ = close(self.fd);
        }
    }
}

/// The restricted transaction view handed to a [`transaction`] closure:
/// it can open/create keys and bind them for transactional work, but
/// cannot commit or abort — the closure runner owns that.
pub struct Txn<'a> {
    txn: &'a Transaction,
}

impl<'a> Txn<'a> {
    /// Bind a key to the transaction. See [`Transaction::at`].
    pub fn at<'k>(&'k self, key: &'k Key) -> TxnKey<'k> {
        self.txn.at(key)
    }

    /// Create-or-open a key enlisted in the transaction. See
    /// [`Transaction::create`].
    pub fn create(&self, path: &str) -> CreateOptions {
        self.txn.create(path)
    }

    /// Open an existing key. See [`Transaction::open`].
    pub fn open(&self, path: &str, access: Access) -> Result<Key> {
        self.txn.open(path, access)
    }
}

/// A key bound to a transaction: writes and reads on it are enlisted in the
/// transaction (writes mutate atomically; reads see the transaction's own
/// uncommitted writes). Obtained from [`Transaction::at`] / [`Txn::at`].
pub struct TxnKey<'a> {
    key: &'a Key,
    txn_fd: i32,
}

impl<'a> TxnKey<'a> {
    /// A transactional write view targeting the base layer.
    pub fn base(&self) -> LayerWrite<'_> {
        LayerWrite::new(self.key, None, self.txn_fd)
    }

    /// A transactional write view targeting the named layer.
    pub fn layer<'b>(&'b self, name: &'b str) -> LayerWrite<'b> {
        LayerWrite::new(self.key, Some(name), self.txn_fd)
    }

    /// Read a value within the transaction (read-your-own-writes).
    pub fn query_value(&self, name: &str) -> Result<Value> {
        self.key.query_value_in(name, self.txn_fd).map(|h| h.value)
    }

    /// Read a value with its winning layer, within the transaction.
    pub fn query_value_full(&self, name: &str) -> Result<ValueHit> {
        self.key.query_value_in(name, self.txn_fd)
    }

    /// Read a value within the transaction, `None` if absent.
    pub fn try_query_value(&self, name: &str) -> Result<Option<Value>> {
        match self.key.query_value_in(name, self.txn_fd) {
            Ok(h) => Ok(Some(h.value)),
            Err(e) if util::is_errno(&e, libp_errno::ENOENT) => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// Enumerate all effective values within the transaction.
    pub fn values(&self) -> Result<Vec<NamedValue>> {
        self.key.values_in(self.txn_fd)
    }

    /// Enumerate child keys within the transaction.
    pub fn subkeys(&self) -> Result<Vec<Subkey>> {
        self.key.subkeys_in(self.txn_fd)
    }

    /// Modify the key's security descriptor within the transaction.
    pub fn set_security(&self, info: SecurityInfo, sd: &[u8]) -> Result<()> {
        self.key.set_security_in(info, sd, self.txn_fd)
    }
}
