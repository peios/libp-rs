// Registry values: the `Value` enum and its wire codec.
//
// LCS stores each value as a (type-tag, opaque-bytes) pair and never
// interprets the bytes (§2.5). The encoding of the string and integer
// types below is therefore a *libp convention*, chosen to match the rest
// of Peios rather than Windows:
//
//   - String types (SZ / EXPAND_SZ / LINK) are UTF-8, NUL-terminated.
//   - MULTI_SZ is UTF-8 strings, each NUL-terminated, with a final NUL.
//   - DWORD is 4 bytes little-endian; DWORD_BIG_ENDIAN is big-endian.
//   - QWORD is 8 bytes little-endian.
//
// Hardware-resource types (REG_RESOURCE_LIST and friends, 8–10) and any
// unknown tag round-trip losslessly through `Value::Other`. LCS never
// produces them itself; they exist only for hive-import fidelity.

use crate::Result;
use crate::error::Error;
use alloc::string::String;
use alloc::string::ToString;
use alloc::vec::Vec;
use peios_uapi as uapi;

/// A typed registry value.
///
/// Decoding never fails on an *unknown* type tag — it preserves the tag
/// and bytes in [`Value::Other`] so values always round-trip. It fails
/// only when a known fixed-width or string type holds bytes that don't
/// fit that type (a short DWORD, non-UTF-8 SZ): see [`Error::MalformedValue`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Value {
    /// REG_NONE — typed-but-empty.
    None,
    /// REG_SZ — a string.
    Sz(String),
    /// REG_EXPAND_SZ — a string with `%VAR%`-style references (uninterpreted).
    ExpandSz(String),
    /// REG_BINARY — raw bytes.
    Binary(Vec<u8>),
    /// REG_DWORD — 32-bit integer (stored little-endian).
    Dword(u32),
    /// REG_DWORD_BIG_ENDIAN — 32-bit integer (stored big-endian).
    DwordBigEndian(u32),
    /// REG_LINK — a symlink target string.
    Link(String),
    /// REG_MULTI_SZ — an ordered list of strings.
    MultiSz(Vec<String>),
    /// REG_QWORD — 64-bit integer (stored little-endian).
    Qword(u64),
    /// Any other type tag (hardware-resource types 8–10, or a tag a future
    /// kernel adds): preserved verbatim so the value round-trips.
    Other {
        /// The raw REG_* type code.
        ty: u32,
        /// The raw value bytes.
        data: Vec<u8>,
    },
}

impl Value {
    /// The REG_* type code this value encodes to.
    pub fn type_code(&self) -> u32 {
        match self {
            Value::None => uapi::REG_NONE,
            Value::Sz(_) => uapi::REG_SZ,
            Value::ExpandSz(_) => uapi::REG_EXPAND_SZ,
            Value::Binary(_) => uapi::REG_BINARY,
            Value::Dword(_) => uapi::REG_DWORD,
            Value::DwordBigEndian(_) => uapi::REG_DWORD_BIG_ENDIAN,
            Value::Link(_) => uapi::REG_LINK,
            Value::MultiSz(_) => uapi::REG_MULTI_SZ,
            Value::Qword(_) => uapi::REG_QWORD,
            Value::Other { ty, .. } => *ty,
        }
    }

    /// Encode to the on-the-wire `(type code, data bytes)` pair the kernel
    /// stores.
    pub fn encode(&self) -> (u32, Vec<u8>) {
        match self {
            Value::None => (uapi::REG_NONE, Vec::new()),
            Value::Sz(s) => (uapi::REG_SZ, encode_szz(s)),
            Value::ExpandSz(s) => (uapi::REG_EXPAND_SZ, encode_szz(s)),
            Value::Binary(b) => (uapi::REG_BINARY, b.clone()),
            Value::Dword(n) => (uapi::REG_DWORD, n.to_le_bytes().to_vec()),
            Value::DwordBigEndian(n) => (uapi::REG_DWORD_BIG_ENDIAN, n.to_be_bytes().to_vec()),
            Value::Link(s) => (uapi::REG_LINK, encode_szz(s)),
            Value::MultiSz(list) => (uapi::REG_MULTI_SZ, encode_multi(list)),
            Value::Qword(n) => (uapi::REG_QWORD, n.to_le_bytes().to_vec()),
            Value::Other { ty, data } => (*ty, data.clone()),
        }
    }

    /// Decode a `(type code, data bytes)` pair returned by the kernel.
    pub fn decode(type_code: u32, data: &[u8]) -> Result<Value> {
        match type_code {
            uapi::REG_NONE => Ok(Value::None),
            uapi::REG_SZ => Ok(Value::Sz(decode_szz(data, "REG_SZ")?)),
            uapi::REG_EXPAND_SZ => Ok(Value::ExpandSz(decode_szz(data, "REG_EXPAND_SZ")?)),
            uapi::REG_BINARY => Ok(Value::Binary(data.to_vec())),
            uapi::REG_DWORD => Ok(Value::Dword(decode_u32_le(data)?)),
            uapi::REG_DWORD_BIG_ENDIAN => Ok(Value::DwordBigEndian(decode_u32_be(data)?)),
            uapi::REG_LINK => Ok(Value::Link(decode_szz(data, "REG_LINK")?)),
            uapi::REG_MULTI_SZ => Ok(Value::MultiSz(decode_multi(data)?)),
            uapi::REG_QWORD => Ok(Value::Qword(decode_u64_le(data)?)),
            other => Ok(Value::Other {
                ty: other,
                data: data.to_vec(),
            }),
        }
    }

    /// The integer value if this is a DWORD (either endianness).
    pub fn as_u32(&self) -> Option<u32> {
        match self {
            Value::Dword(n) | Value::DwordBigEndian(n) => Some(*n),
            _ => None,
        }
    }

    /// The integer value if this is a QWORD.
    pub fn as_u64(&self) -> Option<u64> {
        match self {
            Value::Qword(n) => Some(*n),
            _ => None,
        }
    }

    /// The string if this is any string type (SZ / EXPAND_SZ / LINK).
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Value::Sz(s) | Value::ExpandSz(s) | Value::Link(s) => Some(s),
            _ => None,
        }
    }

    /// The raw bytes if this is BINARY or an Other/opaque type.
    pub fn as_bytes(&self) -> Option<&[u8]> {
        match self {
            Value::Binary(b) | Value::Other { data: b, .. } => Some(b),
            _ => None,
        }
    }
}

fn encode_szz(s: &str) -> Vec<u8> {
    let mut v = Vec::with_capacity(s.len() + 1);
    v.extend_from_slice(s.as_bytes());
    v.push(0);
    v
}

fn encode_multi(list: &[String]) -> Vec<u8> {
    let mut v = Vec::new();
    for s in list {
        v.extend_from_slice(s.as_bytes());
        v.push(0);
    }
    v.push(0);
    v
}

fn decode_szz(data: &[u8], type_name: &'static str) -> Result<String> {
    let bytes = match data.last() {
        Some(0) => &data[..data.len() - 1],
        _ => data,
    };
    core::str::from_utf8(bytes)
        .map(ToString::to_string)
        .map_err(|_| Error::MalformedValue { type_name })
}

fn decode_multi(data: &[u8]) -> Result<Vec<String>> {
    let mut out = Vec::new();
    for seg in data.split(|&b| b == 0) {
        if seg.is_empty() {
            continue;
        }
        let s = core::str::from_utf8(seg)
            .map_err(|_| Error::MalformedValue {
                type_name: "REG_MULTI_SZ",
            })?
            .to_string();
        out.push(s);
    }
    Ok(out)
}

fn decode_u32_le(data: &[u8]) -> Result<u32> {
    <[u8; 4]>::try_from(data)
        .map(u32::from_le_bytes)
        .map_err(|_| Error::MalformedValue {
            type_name: "REG_DWORD",
        })
}

fn decode_u32_be(data: &[u8]) -> Result<u32> {
    <[u8; 4]>::try_from(data)
        .map(u32::from_be_bytes)
        .map_err(|_| Error::MalformedValue {
            type_name: "REG_DWORD_BIG_ENDIAN",
        })
}

fn decode_u64_le(data: &[u8]) -> Result<u64> {
    <[u8; 8]>::try_from(data)
        .map(u64::from_le_bytes)
        .map_err(|_| Error::MalformedValue {
            type_name: "REG_QWORD",
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    fn roundtrip(v: Value) -> Value {
        let (ty, data) = v.encode();
        Value::decode(ty, &data).unwrap()
    }

    #[test]
    fn integers_roundtrip() {
        assert_eq!(roundtrip(Value::Dword(0xDEAD_BEEF)), Value::Dword(0xDEAD_BEEF));
        assert_eq!(
            roundtrip(Value::Qword(0x0123_4567_89AB_CDEF)),
            Value::Qword(0x0123_4567_89AB_CDEF)
        );
        // DWORD is stored little-endian, BIG_ENDIAN big-endian.
        assert_eq!(Value::Dword(1).encode().1, vec![1, 0, 0, 0]);
        assert_eq!(Value::DwordBigEndian(1).encode().1, vec![0, 0, 0, 1]);
    }

    #[test]
    fn strings_roundtrip_utf8_nul_terminated() {
        assert_eq!(Value::Sz("hi".into()).encode().1, b"hi\0");
        assert_eq!(roundtrip(Value::Sz("héllo".into())), Value::Sz("héllo".into()));
        assert_eq!(roundtrip(Value::Sz("".into())), Value::Sz("".into()));
    }

    #[test]
    fn multi_sz_roundtrips() {
        let v = Value::MultiSz(vec!["a".into(), "bb".into(), "ccc".into()]);
        assert_eq!(roundtrip(v.clone()), v);
        // Encoding is each-string-then-NUL plus a final NUL.
        assert_eq!(Value::MultiSz(vec!["a".into()]).encode().1, b"a\0\0");
        assert_eq!(roundtrip(Value::MultiSz(vec![])), Value::MultiSz(vec![]));
    }

    #[test]
    fn decode_rejects_malformed_fixed_width() {
        assert!(matches!(
            Value::decode(uapi::REG_DWORD, &[1, 2, 3]),
            Err(Error::MalformedValue { .. })
        ));
        assert!(matches!(
            Value::decode(uapi::REG_QWORD, &[1, 2, 3, 4]),
            Err(Error::MalformedValue { .. })
        ));
    }

    #[test]
    fn unknown_type_preserved_as_other() {
        let v = Value::decode(8, &[9, 9, 9]).unwrap();
        assert_eq!(
            v,
            Value::Other {
                ty: 8,
                data: vec![9, 9, 9]
            }
        );
        assert_eq!(v.encode(), (8, vec![9, 9, 9]));
    }
}
