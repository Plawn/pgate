//! Certificates the proxy issues to itself, to log in to a database as a
//! role: common name = the role, no identity extension, a key generated
//! here and never written anywhere.
//!
//! PostgreSQL's `cert` method accepts a client certificate that chains to
//! its `ssl_ca_file` and whose common name is the role asked for.

use std::time::{Duration, SystemTime};

use rcgen::{
    CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa, KeyPair,
    KeyUsagePurpose,
};
use rustls_pki_types::{CertificateDer, PrivatePkcs8KeyDer};
use time::OffsetDateTime;

use crate::authority::{CLOCK_SKEW, CertificateAuthority, random_serial};
use crate::{CaError, serial_to_string};

/// A client certificate and its private key, for one TLS handshake.
pub struct ClientCredentials {
    pub cert_der: CertificateDer<'static>,
    pub key_der: PrivatePkcs8KeyDer<'static>,
    /// Serial number, lowercase hex.
    pub serial: String,
    /// End of validity (second precision).
    pub not_after: SystemTime,
}

// Hand-written: a derived `Debug` would print the key.
impl std::fmt::Debug for ClientCredentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClientCredentials")
            .field("serial", &self.serial)
            .finish_non_exhaustive()
    }
}

impl CertificateAuthority {
    /// A fresh key pair and a certificate for `common_name`, valid for `ttl`
    /// from now.
    pub fn issue_client(
        &self,
        common_name: &str,
        ttl: Duration,
    ) -> Result<ClientCredentials, CaError> {
        self.issue_client_at(common_name, ttl, SystemTime::now())
    }

    /// [`issue_client`](Self::issue_client) with an explicit issuance time.
    pub fn issue_client_at(
        &self,
        common_name: &str,
        ttl: Duration,
        now: SystemTime,
    ) -> Result<ClientCredentials, CaError> {
        if ttl.is_zero() {
            return Err(CaError::InvalidRequest("zero certificate lifetime".into()));
        }
        if common_name.is_empty() {
            return Err(CaError::InvalidRequest("empty common name".into()));
        }
        let key = KeyPair::generate().map_err(|e| CaError::Signing(e.to_string()))?;
        let serial = random_serial()?;
        let serial_string = serial_to_string(&serial.to_bytes());
        let not_after = OffsetDateTime::from(now + ttl)
            .replace_nanosecond(0)
            .map_err(|e| CaError::Signing(e.to_string()))?;

        let mut params = CertificateParams::default();
        params.distinguished_name = DistinguishedName::new();
        params
            .distinguished_name
            .push(DnType::CommonName, common_name);
        params.is_ca = IsCa::ExplicitNoCa;
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        params.use_authority_key_identifier_extension = true;
        params.serial_number = Some(serial);
        params.not_before = OffsetDateTime::from(now - CLOCK_SKEW);
        params.not_after = not_after;

        let cert = params
            .signed_by(&key, &self.issuer)
            .map_err(|e| CaError::Signing(e.to_string()))?;
        Ok(ClientCredentials {
            cert_der: cert.der().clone(),
            key_der: PrivatePkcs8KeyDer::from(key.serialize_der()),
            serial: serial_string,
            not_after: SystemTime::from(not_after),
        })
    }
}

#[cfg(test)]
mod tests {
    use secrecy::ExposeSecret;
    use x509_parser::prelude::*;

    use super::*;

    #[test]
    fn the_certificate_names_the_role_and_nothing_else() {
        let ca = CertificateAuthority::generate("db CA", Duration::from_secs(3600)).unwrap();
        let ca = CertificateAuthority::from_pem(&ca.cert_pem, ca.key_pem.expose_secret()).unwrap();
        let now = SystemTime::now();
        let issued = ca
            .issue_client_at("demo_ro", Duration::from_secs(300), now)
            .unwrap();

        let (_, cert) = X509Certificate::from_der(&issued.cert_der).unwrap();
        let names: Vec<_> = cert
            .subject()
            .iter_common_name()
            .map(|cn| cn.as_str().unwrap())
            .collect();
        assert_eq!(names, ["demo_ro"]);
        assert!(!cert.is_ca());
        // Signed by the CA, with no pyle identity in it.
        let (_, ca_cert) = X509Certificate::from_der(ca.cert_der()).unwrap();
        cert.verify_signature(Some(ca_cert.public_key())).unwrap();
        assert!(
            cert.extensions()
                .iter()
                .all(|ext| ext.oid.to_id_string() != crate::extension::identity_oid_string())
        );
        let lifetime = issued.not_after.duration_since(now).unwrap();
        assert!(lifetime <= Duration::from_secs(300) && lifetime > Duration::from_secs(298));
        // A key of its own each time.
        let again = ca
            .issue_client("demo_ro", Duration::from_secs(300))
            .unwrap();
        assert_ne!(
            issued.key_der.secret_pkcs8_der(),
            again.key_der.secret_pkcs8_der()
        );
        assert_ne!(issued.serial, again.serial);
    }

    #[test]
    fn refuses_an_empty_name_and_a_zero_lifetime() {
        let ca = CertificateAuthority::generate("db CA", Duration::from_secs(3600)).unwrap();
        let ca = CertificateAuthority::from_pem(&ca.cert_pem, ca.key_pem.expose_secret()).unwrap();
        assert!(ca.issue_client("", Duration::from_secs(300)).is_err());
        assert!(ca.issue_client("demo_ro", Duration::ZERO).is_err());
    }
}
