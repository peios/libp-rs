// First-class layer management.
//
// A layer is a named, precedence-ordered overlay of registry writes — the
// mechanism behind role management, Group Policy, and configuration revert
// (PSD-005 §2.6). LCS has no dedicated layer syscall: a layer *is* a key
// at `Machine\System\Registry\Layers\<name>\` carrying `Precedence` and
// `Enabled` values. Hand-writing that subtree is an anti-pattern — it is
// easy to leave a half-formed layer live, to forget the base-layer
// protection, or to trip the precedence privilege check with a cryptic
// error. This module owns the path, the value schema, the atomic create,
// and the guards so nothing else ever touches it directly.

use crate::Result;
use crate::access::Access;
use crate::error::Error;
use crate::value::Value;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use libp_wire::Sid;

/// The well-known key under which all layer metadata lives.
const LAYERS_ROOT: &str = r"Machine\System\Registry\Layers";
/// The reserved base layer — it always exists and cannot be deleted,
/// disabled, or re-precedenced.
const BASE_LAYER: &str = "base";

/// A snapshot of a layer's metadata. From [`get`] / [`list`] / [`LayerBuilder::call`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LayerInfo {
    /// The layer name.
    pub name: String,
    /// Precedence: higher overrides lower. 0 is the role tier; > 0 is the
    /// Group Policy tier and requires SeTcbPrivilege to set.
    pub precedence: u32,
    /// Whether the layer participates in resolution.
    pub enabled: bool,
    /// The creator's SID, if the layer records one (informational).
    pub owner: Option<Sid>,
}

fn layer_path(name: &str) -> String {
    format!(r"{LAYERS_ROOT}\{name}")
}

fn guard_reserved(name: &str, verb: &'static str) -> Result<()> {
    if name.eq_ignore_ascii_case(BASE_LAYER) {
        Err(Error::ReservedLayer(verb))
    } else {
        Ok(())
    }
}

/// Start creating a layer. Configure with the builder, then
/// [`LayerBuilder::call`].
pub fn create(name: &str) -> LayerBuilder {
    LayerBuilder {
        name: name.to_string(),
        precedence: 0,
        enabled: true,
    }
}

/// A fluent builder for a new layer. Precedence defaults to 0 (role tier),
/// enabled to true; the owner is recorded by the kernel as the caller.
#[derive(Debug, Clone)]
pub struct LayerBuilder {
    name: String,
    precedence: u32,
    enabled: bool,
}

impl LayerBuilder {
    /// Set the layer's precedence (default 0). Values > 0 require SeTcbPrivilege.
    pub fn precedence(mut self, precedence: u32) -> Self {
        self.precedence = precedence;
        self
    }

    /// Set whether the layer is enabled (default true).
    pub fn enabled(mut self, enabled: bool) -> Self {
        self.enabled = enabled;
        self
    }

    /// Create the layer disabled.
    pub fn disabled(self) -> Self {
        self.enabled(false)
    }

    /// Create the layer. The metadata key and its `Precedence`/`Enabled`
    /// values are written in a single transaction, so the layer never goes
    /// live half-formed.
    pub fn call(&self) -> Result<LayerInfo> {
        guard_reserved(&self.name, "created")?;
        let path = layer_path(&self.name);
        let precedence = self.precedence;
        let enabled = self.enabled;
        crate::transaction(|t| {
            let (key, _) = t.create(&path).access(Access::ALL).call()?;
            let writer = t.at(&key);
            writer
                .base()
                .set_value("Precedence", &Value::Dword(precedence))?;
            writer
                .base()
                .set_value("Enabled", &Value::Dword(u32::from(enabled)))?;
            Ok(())
        })?;
        Ok(LayerInfo {
            name: self.name.clone(),
            precedence,
            enabled,
            owner: None,
        })
    }
}

/// Read a layer's metadata.
pub fn get(name: &str) -> Result<LayerInfo> {
    let key = crate::open(&layer_path(name), Access::QUERY_VALUE | Access::READ_CONTROL)?;
    let precedence = key
        .try_query_value("Precedence")?
        .and_then(|v| v.as_u32())
        .unwrap_or(0);
    let enabled = key
        .try_query_value("Enabled")?
        .and_then(|v| v.as_u32()) != Some(0);
    let owner = key
        .try_query_value("Owner")?
        .and_then(|v| v.as_bytes().and_then(|b| Sid::parse(b).ok().map(|(sid, _)| sid)));
    Ok(LayerInfo {
        name: name.to_string(),
        precedence,
        enabled,
        owner,
    })
}

/// List every layer (base included), each with its metadata.
pub fn list() -> Result<Vec<LayerInfo>> {
    let root = crate::open(LAYERS_ROOT, Access::ENUMERATE_SUB_KEYS)?;
    let mut out = Vec::new();
    for sub in root.subkeys()? {
        out.push(get(&sub.name)?);
    }
    Ok(out)
}

/// Set a layer's precedence. Rejects the reserved base layer client-side;
/// values > 0 require SeTcbPrivilege (surfaced as `EPERM`).
pub fn set_precedence(name: &str, precedence: u32) -> Result<()> {
    guard_reserved(name, "re-precedenced")?;
    let key = crate::open(&layer_path(name), Access::SET_VALUE)?;
    key.base()
        .set_value("Precedence", &Value::Dword(precedence))
}

/// Enable or disable a layer. Rejects the reserved base layer client-side.
pub fn set_enabled(name: &str, enabled: bool) -> Result<()> {
    guard_reserved(name, "enabled or disabled")?;
    let key = crate::open(&layer_path(name), Access::SET_VALUE)?;
    key.base()
        .set_value("Enabled", &Value::Dword(u32::from(enabled)))
}

/// Delete a layer: removes its metadata key, and the kernel reverts every
/// write the layer carried. Rejects the reserved base layer client-side.
pub fn delete(name: &str) -> Result<()> {
    guard_reserved(name, "deleted")?;
    let key = crate::open(&layer_path(name), Access::DELETE)?;
    key.base().delete_key()
}
