//! The private X.509 extension that carries the SSO identity.
//!
//! Layout (documented for operators in `docs/reference/certificates.md`):
//!
//! - subject `CN` = Keycloak `sub`;
//! - a **non-critical** extension [`IDENTITY_OID`] whose value is a DER
//!   `UTF8String` holding a JSON object
//!   `{"v":2,"username":…,"groups":[…],"admin":…,"acr":…,"auth_time":…}`.
//!
//! Version 1 had neither `acr` nor `auth_time`; it is still read, as an
//! identity that does not say how it authenticated.
//!
//! The extension is non-critical so that generic TLS stacks (rustls, OpenSSL,
//! libpq) accept the certificate; only pyle reads it.

use pyle_common::{Acr, Authentication, Identity};
use serde::{Deserialize, Serialize};

use crate::CaError;

/// OID of the identity extension: `1.3.6.1.4.1.32473.1.1`.
///
/// 32473 is the private enterprise number reserved for documentation
/// (RFC 5612): pyle has no registered arc yet. It never leaves the internal
/// user CA, and certificates live a few hours, so it can be changed in one
/// release once a real number is assigned.
pub const IDENTITY_OID: &[u64] = &[1, 3, 6, 1, 4, 1, 32473, 1, 1];

/// Version of the JSON schema written today.
pub const IDENTITY_VERSION: u8 = 2;
const DELEGATED_VERSION: u8 = 3;

/// The oldest version still read: certificates issued before an upgrade
/// stay good until they expire.
pub const OLDEST_IDENTITY_VERSION: u8 = 1;

/// Most groups one certificate can carry.
pub const MAX_GROUPS: usize = 128;

/// Largest encoded JSON payload, in bytes. Keeps the TLS handshake small and
/// bounds what a verifier has to parse.
pub const MAX_PAYLOAD_BYTES: usize = 8 * 1024;

/// Longest `sub` (X.520 caps a common name at 64 characters).
pub const MAX_SUB_CHARS: usize = 64;

const TAG_UTF8_STRING: u8 = 0x0c;

#[derive(Serialize, Deserialize)]
struct Payload {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    delegation: Option<pyle_common::identity::Delegation>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    device: Option<pyle_common::devices::DeviceBinding>,
    v: u8,
    username: String,
    #[serde(default)]
    groups: Vec<String>,
    #[serde(default)]
    admin: bool,
    /// Since version 2: the `acr` and `auth_time` of the token.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    acr: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    auth_time: Option<u64>,
}

/// `1.3.6.1.4.1.32473.1.1`, the dotted form of [`IDENTITY_OID`].
pub fn identity_oid_string() -> String {
    IDENTITY_OID
        .iter()
        .map(u64::to_string)
        .collect::<Vec<_>>()
        .join(".")
}

/// Checks that `identity` fits in a certificate and returns the extension
/// value (DER `UTF8String` wrapping the JSON payload).
pub(crate) fn encode(identity: &Identity) -> Result<Vec<u8>, CaError> {
    if identity.sub.is_empty() {
        return Err(CaError::InvalidRequest("empty subject".into()));
    }
    if identity.sub.chars().count() > MAX_SUB_CHARS {
        return Err(CaError::IdentityTooLarge(format!(
            "subject is longer than {MAX_SUB_CHARS} characters"
        )));
    }
    if identity.groups.len() > MAX_GROUPS {
        return Err(CaError::IdentityTooLarge(format!(
            "{} groups, at most {MAX_GROUPS} fit in a certificate",
            identity.groups.len()
        )));
    }
    let json = serde_json::to_vec(&Payload {
        // Old gateways reject v3. Never encode a restricted grant as v2.
        v: if identity.delegation.is_some() {
            DELEGATED_VERSION
        } else {
            IDENTITY_VERSION
        },
        delegation: identity.delegation.clone(),
        device: identity.device.clone(),
        username: identity.username.to_string(),
        groups: identity.groups.iter().map(ToString::to_string).collect(),
        admin: identity.is_admin,
        acr: identity
            .authentication
            .acr
            .as_ref()
            .map(ToString::to_string),
        auth_time: identity.authentication.at,
    })
    .map_err(|e| CaError::Signing(e.to_string()))?;
    if json.len() > MAX_PAYLOAD_BYTES {
        return Err(CaError::IdentityTooLarge(format!(
            "identity encodes to {} bytes, at most {MAX_PAYLOAD_BYTES} fit in a certificate",
            json.len()
        )));
    }

    let mut der = Vec::with_capacity(json.len() + 4);
    der.push(TAG_UTF8_STRING);
    match json.len() {
        n @ 0..=0x7f => der.push(n as u8),
        n @ 0x80..=0xff => der.extend([0x81, n as u8]),
        n => der.extend([0x82, (n >> 8) as u8, n as u8]),
    }
    der.extend(json);
    Ok(der)
}

/// Rebuilds the identity from the certificate's `CN` and extension value.
pub(crate) fn decode(sub: &str, value: &[u8]) -> Result<Identity, CaError> {
    let bad = |what: &str| CaError::InvalidCertificate(format!("identity extension: {what}"));

    let (&tag, rest) = value.split_first().ok_or_else(|| bad("empty"))?;
    if tag != TAG_UTF8_STRING {
        return Err(bad("not a UTF8String"));
    }
    let (&first, rest) = rest.split_first().ok_or_else(|| bad("truncated"))?;
    let (len, body) = match first {
        n @ 0..=0x7f => (n as usize, rest),
        0x81 if !rest.is_empty() => (rest[0] as usize, &rest[1..]),
        0x82 if rest.len() >= 2 => (((rest[0] as usize) << 8) | rest[1] as usize, &rest[2..]),
        _ => return Err(bad("unsupported length")),
    };
    if len != body.len() {
        return Err(bad("length mismatch"));
    }
    if len > MAX_PAYLOAD_BYTES {
        return Err(bad("too large"));
    }

    let payload: Payload = serde_json::from_slice(body).map_err(|_| bad("malformed JSON"))?;
    if !(OLDEST_IDENTITY_VERSION..=DELEGATED_VERSION).contains(&payload.v) {
        return Err(bad(&format!("unsupported version {}", payload.v)));
    }
    if (payload.v == DELEGATED_VERSION) != payload.delegation.is_some()
        || (payload.v == DELEGATED_VERSION && payload.admin)
    {
        return Err(bad("invalid delegation"));
    }
    if payload.groups.len() > MAX_GROUPS {
        return Err(bad("too many groups"));
    }
    let invalid = |e: pyle_common::InvalidName| CaError::InvalidCertificate(e.to_string());
    let authentication = Authentication {
        acr: payload.acr.map(Acr::new).transpose().map_err(invalid)?,
        at: payload.auth_time,
    };
    Identity::parse(sub, payload.username, payload.groups)
        .map(|mut identity| {
            identity.delegation = payload.delegation;
            identity
                .with_device(payload.device)
                .with_admin(payload.admin)
                .with_authentication(authentication)
        })
        .map_err(invalid)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_across_der_length_forms() {
        // 0, 12 and 127 groups exercise the short, 0x81 and 0x82 length forms.
        for n in [0usize, 12, 127] {
            let groups: Vec<String> = (0..n).map(|i| format!("group-{i:03}")).collect();
            let id = Identity::of("sub-1", "alice", groups).with_admin(n % 2 == 0);
            let der = encode(&id).unwrap();
            assert_eq!(decode("sub-1", &der).unwrap(), id, "{n} groups");
        }
    }

    #[test]
    fn too_many_groups_is_an_explicit_error() {
        let groups: Vec<String> = (0..=MAX_GROUPS).map(|i| format!("g{i}")).collect();
        let err = encode(&Identity::of("s", "alice", groups)).unwrap_err();
        assert!(matches!(err, CaError::IdentityTooLarge(_)), "{err}");
        assert!(err.to_string().contains("129 groups"), "{err}");
    }

    #[test]
    fn oversized_payload_is_an_explicit_error() {
        let groups = vec!["x".repeat(MAX_PAYLOAD_BYTES)];
        let err = encode(&Identity::of("s", "alice", groups)).unwrap_err();
        assert!(matches!(err, CaError::IdentityTooLarge(_)), "{err}");
    }

    fn der(json: &[u8]) -> Vec<u8> {
        let mut der = vec![TAG_UTF8_STRING, json.len() as u8];
        der.extend(json);
        der
    }

    #[test]
    fn the_authentication_travels_and_version_1_reads_without_it() {
        let authentication = Authentication {
            acr: Some(Acr::of("2")),
            at: Some(1_796_316_640),
        };
        let id = Identity::of("s", "alice", ["g"]).with_authentication(authentication);
        assert_eq!(decode("s", &encode(&id).unwrap()).unwrap(), id);

        // What a `pyled` before this version signed.
        let v1 = br#"{"v":1,"username":"alice","groups":["g"],"admin":false}"#;
        assert_eq!(
            decode("s", &der(v1)).unwrap(),
            Identity::of("s", "alice", ["g"])
        );
        let empty = br#"{"v":2,"username":"alice","acr":""}"#;
        assert!(decode("s", &der(empty)).is_err());
    }

    #[test]
    fn unknown_version_and_garbage_are_refused() {
        for unknown in [0, 3] {
            let json = format!(r#"{{"v":{unknown},"username":"a","groups":[],"admin":true}}"#);
            assert!(decode("s", &der(json.as_bytes())).is_err(), "{unknown}");
        }
        assert!(decode("s", &[]).is_err());
        assert!(decode("s", &[0x04, 0x00]).is_err());
        assert!(decode("s", &[TAG_UTF8_STRING, 0x05, b'{']).is_err());
    }

    #[test]
    fn oid_string() {
        assert_eq!(identity_oid_string(), "1.3.6.1.4.1.32473.1.1");
    }
}
