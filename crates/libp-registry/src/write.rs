// The layer-write view.
//
// Every registry write targets a specific layer (PSD-005 §6.3): the base
// layer (the null/default) or a named layer. Writes therefore flow through
// a `LayerWrite`, obtained from `key.base()` / `key.layer(name)` for an
// ordinary write, or `txn.at(&key).base()` / `.layer(name)` for a write
// enlisted in a transaction. The same view backs both — it just carries a
// `txn_fd` (or the no-transaction sentinel).

use crate::Result;
use crate::key::Key;
use crate::raw;
use crate::util::{self, layer_ptr_len};
use crate::value::Value;
use libp_sys::eintr_retry;
use peios_uapi as uapi;

/// A write targeting one layer on one key. See the module docs.
///
/// Created by [`Key::base`](crate::Key::base) / [`Key::layer`](crate::Key::layer)
/// and the transaction equivalents. Holds no resources of its own; it
/// borrows the key (and, for the transaction case, keeps the transaction
/// alive through that borrow).
pub struct LayerWrite<'a> {
    key: &'a Key,
    layer: Option<&'a str>,
    txn_fd: i32,
}

impl<'a> LayerWrite<'a> {
    pub(crate) fn new(key: &'a Key, layer: Option<&'a str>, txn_fd: i32) -> Self {
        LayerWrite { key, layer, txn_fd }
    }

    /// Write `value` to `name` (empty string = default value) in this layer.
    pub fn set_value(&self, name: &str, value: &Value) -> Result<()> {
        let (ty, data) = value.encode();
        self.write_value(name, ty, &data, 0)
    }

    /// Conditional write: only succeeds if the layer's current entry for
    /// `name` has sequence `expected_sequence` (CAS). Fails with `EAGAIN`
    /// on mismatch. Prevents lost updates from concurrent writers in the
    /// same layer.
    pub fn set_value_if(&self, name: &str, value: &Value, expected_sequence: u64) -> Result<()> {
        let (ty, data) = value.encode();
        self.write_value(name, ty, &data, expected_sequence)
    }

    /// Write a per-value tombstone for `name` in this layer: masks the value
    /// for all lower-precedence layers (registry.pol `**Del.ValueName`).
    /// Removing this layer makes the masked value reappear.
    pub fn tombstone_value(&self, name: &str) -> Result<()> {
        self.write_value(name, uapi::REG_TOMBSTONE, &[], 0)
    }

    fn write_value(&self, name: &str, ty: u32, data: &[u8], expected_seq: u64) -> Result<()> {
        let (layer_ptr, layer_len) = layer_ptr_len(self.layer);
        let mut args = uapi::reg_set_value_args::default();
        args.name_ptr = name.as_ptr() as u64;
        args.name_len = name.len() as u32;
        args.type_ = ty;
        args.data_ptr = data.as_ptr() as u64;
        args.data_len = data.len() as u32;
        args.layer_ptr = layer_ptr;
        args.layer_len = layer_len;
        args.txn_fd = self.txn_fd;
        args.expected_seq = expected_seq;
        util::check(eintr_retry(|| unsafe { raw::set_value(self.key.as_raw_fd(), &args) }))
    }

    /// Remove this layer's entry for `name` (whether value or tombstone).
    /// Idempotent. Lower-precedence layers' entries then become effective.
    pub fn delete_value(&self, name: &str) -> Result<()> {
        let (layer_ptr, layer_len) = layer_ptr_len(self.layer);
        let mut args = uapi::reg_delete_value_args::default();
        args.name_ptr = name.as_ptr() as u64;
        args.name_len = name.len() as u32;
        args.layer_ptr = layer_ptr;
        args.layer_len = layer_len;
        args.txn_fd = self.txn_fd;
        util::check(eintr_retry(|| unsafe {
            raw::delete_value(self.key.as_raw_fd(), &args)
        }))
    }

    /// Set (`true`) or clear (`false`) this layer's blanket tombstone on the
    /// key: masks *all* values from lower-precedence layers (registry.pol
    /// `**DelVals`).
    pub fn blanket_tombstone(&self, set: bool) -> Result<()> {
        let (layer_ptr, layer_len) = layer_ptr_len(self.layer);
        let mut args = uapi::reg_blanket_tombstone_args::default();
        args.layer_ptr = layer_ptr;
        args.layer_len = layer_len;
        args.set = u8::from(set);
        args.txn_fd = self.txn_fd;
        util::check(eintr_retry(|| unsafe {
            raw::blanket_tombstone(self.key.as_raw_fd(), &args)
        }))
    }

    /// Remove the key's path entry from this layer (requires DELETE). Does
    /// not delete child keys (`ENOTEMPTY` if any are visible).
    pub fn delete_key(&self) -> Result<()> {
        let (layer_ptr, layer_len) = layer_ptr_len(self.layer);
        let mut args = uapi::reg_delete_key_args::default();
        args.layer_ptr = layer_ptr;
        args.layer_len = layer_len;
        args.txn_fd = self.txn_fd;
        util::check(eintr_retry(|| unsafe { raw::delete_key(self.key.as_raw_fd(), &args) }))
    }

    /// Create a HIDDEN path entry for the key in this layer, masking it from
    /// visibility (requires DELETE). Removing the layer makes it reappear.
    pub fn hide_key(&self) -> Result<()> {
        let (layer_ptr, layer_len) = layer_ptr_len(self.layer);
        let mut args = uapi::reg_hide_key_args::default();
        args.layer_ptr = layer_ptr;
        args.layer_len = layer_len;
        args.txn_fd = self.txn_fd;
        util::check(eintr_retry(|| unsafe { raw::hide_key(self.key.as_raw_fd(), &args) }))
    }
}
