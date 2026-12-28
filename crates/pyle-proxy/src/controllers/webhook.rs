//! Signature parsing shared by the MDM and chat callbacks.
//! Each provider defines the bytes to verify and its own timestamp rules.
use r2e::prelude::HeaderMap;

pub(super) fn signature(headers: &HeaderMap) -> Option<&str> {
    headers
        .get("x-pyle-signature")?
        .to_str()
        .ok()?
        .strip_prefix("sha256=")
}

pub(super) fn decode_hex(hex: &str) -> Option<Vec<u8>> {
    if !hex.len().is_multiple_of(2) || !hex.is_ascii() {
        return None;
    }
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).ok())
        .collect()
}
