//! Apply the proxy TLS provider and catalog defaults to a shared PostgreSQL peer.
pub use fake_pg::*;
use pyle_proxy::config::{DatabaseSettings, KeyExchange, RoleSettings, UpstreamTls};
use pyle_proxy::pg::kx;
use pyle_proxy::pg::upstream::Target;
use pyle_testkit::fake_pg;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use std::sync::Arc;
use tokio_rustls::TlsAcceptor;

pub struct FakePostgres(fake_pg::FakePostgres);
impl std::ops::Deref for FakePostgres {
    type Target = fake_pg::FakePostgres;
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}
impl std::ops::DerefMut for FakePostgres {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

impl FakePostgres {
    pub async fn start(script: Script) -> Self {
        Self::start_with(script, false).await
    }

    /// `tls`: speaks TLS, the way a target that does not know the hybrid
    /// key exchange does.
    pub async fn start_with(script: Script, tls: bool) -> Self {
        Self::start_on(script, tls.then_some(KeyExchange::Classical)).await
    }

    /// Speaks TLS, with `key_exchange` as its key exchange.
    pub async fn start_tls(script: Script, key_exchange: KeyExchange) -> Self {
        Self::start_on(script, Some(key_exchange)).await
    }

    async fn start_on(script: Script, tls: Option<KeyExchange>) -> Self {
        let peer = tls.map(|key_exchange| {
            let (cert, key) = super::server_cert();
            let config = rustls::ServerConfig::builder_with_provider(kx::provider(key_exchange))
                .with_protocol_versions(kx::versions(key_exchange))
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(
                    vec![CertificateDer::from_pem_slice(cert.as_bytes()).unwrap()],
                    PrivateKeyDer::from_pem_slice(key.as_bytes()).unwrap(),
                )
                .unwrap();
            (cert, TlsAcceptor::from(Arc::new(config)))
        });
        Self(fake_pg::FakePostgres::start(script, peer).await)
    }

    /// The `pyle.databases` entry pointing at this stand-in, with the roles
    /// `demo_ro` and `demo_rw`.
    pub fn target(&self, name: &str) -> Target {
        self.target_with(name, |_| {})
    }

    /// The same, with something more asked in its settings.
    pub fn target_with(&self, name: &str, change: impl FnOnce(&mut DatabaseSettings)) -> Target {
        let mut settings = DatabaseSettings::plaintext("localhost", self.addr.port());
        settings.dbname = Some("demo_on_target".into());
        settings.connect_timeout_secs = 2;
        for role in ["demo_ro", "demo_rw"] {
            let password = Some(format!("secret-of-{role}"));
            settings.roles.insert(
                pyle_common::RoleName::of(role),
                RoleSettings {
                    password: password.map(Into::into),
                    read_only: false,
                },
            );
        }
        if self.cert_pem.is_some() {
            settings.tls = UpstreamTls::VerifyFull;
        }
        change(&mut settings);
        Target::new(
            &pyle_common::DatabaseName::of(name),
            &settings,
            self.cert_pem.as_deref(),
        )
        .unwrap()
    }
}
