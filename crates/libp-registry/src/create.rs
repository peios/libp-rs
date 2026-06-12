// Key creation: the `CreateOptions` builder.
//
// `reg_create_key` opens the key if it exists (the `layer` is ignored) or
// creates it with an inherited SD if it doesn't, reporting which happened
// via [`Disposition`]. Created keys' path entries land in the target layer
// (base by default). Mirrors the fluent-builder shape of libp-files'
// `OpenOptions`.

use crate::Result;
use crate::access::Access;
use crate::error::Error;
use crate::key::Key;
use crate::raw;
use crate::util::{self, checked_fd};
use alloc::string::{String, ToString};
use libp_sys::eintr_retry;
use peios_uapi as uapi;

/// Start a create-or-open for an absolute path. Configure with the builder
/// methods, then [`CreateOptions::call`].
pub fn create(path: &str) -> CreateOptions {
    CreateOptions::new(raw::PARENT_NONE, path)
}

pub(crate) fn create_at(parent_fd: i32, path: &str) -> CreateOptions {
    CreateOptions::new(parent_fd, path)
}

/// Whether a [`CreateOptions::call`] created the key or opened an existing one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Disposition {
    /// The key did not exist and was created.
    CreatedNew,
    /// The key already existed and was opened (the layer was ignored).
    OpenedExisting,
}

impl Disposition {
    fn from_u32(v: u32) -> Result<Self> {
        match v {
            uapi::REG_CREATED_NEW => Ok(Disposition::CreatedNew),
            uapi::REG_OPENED_EXISTING => Ok(Disposition::OpenedExisting),
            other => Err(Error::UnknownDisposition(other)),
        }
    }
}

/// A fluent builder for a `reg_create_key` call.
///
/// Access defaults to [`Access::MAXIMUM_ALLOWED`] — the inherited SD on a
/// freshly created key may not grant everything, so "give me what it
/// grants" is the safe default; override with [`CreateOptions::access`].
/// The target layer defaults to base.
#[derive(Debug, Clone)]
pub struct CreateOptions {
    parent_fd: i32,
    path: String,
    access: u32,
    layer: Option<String>,
    flags: u32,
    txn_fd: i32,
}

impl CreateOptions {
    fn new(parent_fd: i32, path: &str) -> Self {
        CreateOptions {
            parent_fd,
            path: path.to_string(),
            access: Access::MAXIMUM_ALLOWED.bits(),
            layer: None,
            flags: 0,
            txn_fd: raw::NO_TXN,
        }
    }

    /// Set the desired-access mask requested on the resulting key fd.
    pub fn access(mut self, access: Access) -> Self {
        self.access = access.bits();
        self
    }

    /// Target a named layer for the created key's path entry (default base).
    /// Ignored if the key already exists.
    pub fn layer(mut self, name: &str) -> Self {
        self.layer = Some(name.to_string());
        self
    }

    /// Create a volatile key (does not survive reboot).
    pub fn volatile(mut self) -> Self {
        self.flags |= uapi::REG_OPTION_VOLATILE;
        self
    }

    /// Create a symlink key (requires CREATE_LINK + SeTcbPrivilege/Administrator).
    pub fn create_link(mut self) -> Self {
        self.flags |= uapi::REG_OPTION_CREATE_LINK;
        self
    }

    pub(crate) fn with_txn(mut self, txn_fd: i32) -> Self {
        self.txn_fd = txn_fd;
        self
    }

    /// Perform the create-or-open. Returns the key and which happened.
    pub fn call(&self) -> Result<(Key, Disposition)> {
        let cpath = util::cpath(&self.path)?;
        let clayer = match &self.layer {
            Some(l) => Some(util::cpath(l)?),
            None => None,
        };
        let mut disposition: u32 = 0;
        let mut args = uapi::reg_create_key_args::default();
        args.parent_fd = self.parent_fd;
        args.path_ptr = cpath.as_ptr() as u64;
        args.desired_access = self.access;
        args.flags = self.flags;
        args.layer_ptr = clayer.as_ref().map_or(0, |c| c.as_ptr() as u64);
        args.txn_fd = self.txn_fd;
        args.disposition_ptr = &mut disposition as *mut u32 as u64;
        let rc = eintr_retry(|| unsafe { raw::create_key(&mut args) });
        let fd = checked_fd(rc)?;
        // Safety: a successful create_key returns a fresh, exclusively-owned key fd.
        Ok((unsafe { Key::from_raw_fd(fd) }, Disposition::from_u32(disposition)?))
    }
}
