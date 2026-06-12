// Registry access-right masks (PSD-005 §3.1).
//
// A desired-access mask is the set of rights a caller requests when
// opening a key; the kernel grants all-or-nothing and stores the granted
// mask on the fd. Both the specific registry rights and the standard
// rights (DELETE, READ_CONTROL, …, MAXIMUM_ALLOWED) come from the
// generated `peios-uapi` crate — the single source of truth for the ABI
// bit positions (the standard rights are MS-DTYP § 2.4.3).

use peios_uapi as uapi;

/// A registry access mask: a set of rights over a key, combined with `|`.
///
/// ```ignore
/// let access = Access::QUERY_VALUE | Access::SET_VALUE;
/// let key = libp_registry::open(r"Machine\Software\Acme", access)?;
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Access(pub u32);

impl Access {
    // --- Specific registry rights (bits 0–15; PSD-005 §3.1). ---

    /// Read values. Required by query/enum-value ioctls.
    pub const QUERY_VALUE: Access = Access(uapi::KEY_QUERY_VALUE);
    /// Write and delete values. Required by all value-mutating ioctls.
    pub const SET_VALUE: Access = Access(uapi::KEY_SET_VALUE);
    /// Create child keys.
    pub const CREATE_SUB_KEY: Access = Access(uapi::KEY_CREATE_SUB_KEY);
    /// Enumerate child keys.
    pub const ENUMERATE_SUB_KEYS: Access = Access(uapi::KEY_ENUMERATE_SUB_KEYS);
    /// Subscribe to change watches.
    pub const NOTIFY: Access = Access(uapi::KEY_NOTIFY);
    /// Create symlink keys (also requires SeTcbPrivilege/Administrator).
    pub const CREATE_LINK: Access = Access(uapi::KEY_CREATE_LINK);

    // --- Standard rights (bits 16–23; fixed MS-DTYP positions). ---

    /// Delete or hide the key.
    pub const DELETE: Access = Access(uapi::KACS_ACCESS_DELETE);
    /// Read the security descriptor and key metadata (query-key-info).
    pub const READ_CONTROL: Access = Access(uapi::KACS_ACCESS_READ_CONTROL);
    /// Modify the DACL.
    pub const WRITE_DAC: Access = Access(uapi::KACS_ACCESS_WRITE_DAC);
    /// Change the owner SID.
    pub const WRITE_OWNER: Access = Access(uapi::KACS_ACCESS_WRITE_OWNER);

    // --- System / special. ---

    /// Read or modify the SACL (gated by SeSecurityPrivilege).
    pub const ACCESS_SYSTEM_SECURITY: Access = Access(uapi::KACS_ACCESS_ACCESS_SYSTEM_SECURITY);
    /// Request whatever the key's SD grants; the granted mask is the full
    /// allowed set computed by AccessCheck.
    pub const MAXIMUM_ALLOWED: Access = Access(uapi::KACS_ACCESS_MAXIMUM_ALLOWED);

    // --- Concrete convenience masks (PSD-005 §3.1). ---

    /// `QUERY_VALUE | ENUMERATE_SUB_KEYS | NOTIFY | READ_CONTROL`.
    pub const READ: Access = Access(uapi::KEY_READ);
    /// `SET_VALUE | CREATE_SUB_KEY | READ_CONTROL`.
    pub const WRITE: Access = Access(uapi::KEY_WRITE);
    /// All specific rights and all standard rights.
    pub const ALL: Access = Access(uapi::KEY_ALL_ACCESS);

    /// The raw bitmask value.
    #[inline]
    pub const fn bits(self) -> u32 {
        self.0
    }

    /// True if every right in `other` is present in this mask.
    #[inline]
    pub const fn contains(self, other: Access) -> bool {
        (self.0 & other.0) == other.0
    }
}

impl core::ops::BitOr for Access {
    type Output = Access;
    #[inline]
    fn bitor(self, rhs: Access) -> Access {
        Access(self.0 | rhs.0)
    }
}

impl core::ops::BitOrAssign for Access {
    #[inline]
    fn bitor_assign(&mut self, rhs: Access) {
        self.0 |= rhs.0;
    }
}

impl From<u32> for Access {
    #[inline]
    fn from(bits: u32) -> Access {
        Access(bits)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn specific_rights_match_psd_005() {
        assert_eq!(Access::QUERY_VALUE.bits(), 0x0001);
        assert_eq!(Access::SET_VALUE.bits(), 0x0002);
        assert_eq!(Access::CREATE_SUB_KEY.bits(), 0x0004);
        assert_eq!(Access::ENUMERATE_SUB_KEYS.bits(), 0x0008);
        assert_eq!(Access::NOTIFY.bits(), 0x0010);
        assert_eq!(Access::CREATE_LINK.bits(), 0x0020);
    }

    #[test]
    fn convenience_masks_compose_specific_and_standard_rights() {
        assert_eq!(
            Access::READ.bits(),
            Access::QUERY_VALUE.bits()
                | Access::ENUMERATE_SUB_KEYS.bits()
                | Access::NOTIFY.bits()
                | Access::READ_CONTROL.bits()
        );
        assert_eq!(
            Access::WRITE.bits(),
            Access::SET_VALUE.bits() | Access::CREATE_SUB_KEY.bits() | Access::READ_CONTROL.bits()
        );
    }

    #[test]
    fn bitor_and_contains() {
        let a = Access::QUERY_VALUE | Access::SET_VALUE;
        assert!(a.contains(Access::QUERY_VALUE));
        assert!(a.contains(Access::SET_VALUE));
        assert!(!a.contains(Access::DELETE));
    }
}
