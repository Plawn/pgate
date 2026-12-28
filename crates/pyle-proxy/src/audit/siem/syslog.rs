use super::format_rfc5424;
use std::sync::Arc;
use std::time::Duration;

use crate::metrics::METRICS;
use pyle_common::api::AuditEvent;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;
use tokio::sync::mpsc;

pub(super) fn build_syslog_tls(ca_cert: &str) -> Result<Arc<rustls::ClientConfig>, String> {
    use rustls::RootCertStore;
    use rustls::pki_types::{CertificateDer, pem::PemObject};

    let pem = crate::pem_source::read(ca_cert, "SIEM syslog CA certificate")?;
    let mut roots = RootCertStore::empty();
    let mut added = 0usize;
    for cert in CertificateDer::pem_slice_iter(pem.as_bytes()) {
        let cert = cert.map_err(|e| format!("SIEM syslog CA: {e}"))?;
        roots
            .add(cert)
            .map_err(|e| format!("SIEM syslog CA root: {e}"))?;
        added += 1;
    }
    if added == 0 {
        return Err("SIEM syslog ca_cert contains no certificates".into());
    }
    let cfg = rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(Arc::new(cfg))
}

pub(super) async fn run_syslog_tls(
    mut rx: mpsc::Receiver<AuditEvent>,
    tls: Arc<rustls::ClientConfig>,
    host: String,
    port: u16,
    server_name: Option<String>,
    app_name: String,
    timeout: Duration,
) {
    let connector = tokio_rustls::TlsConnector::from(tls);
    let sni_str = server_name.unwrap_or_else(|| host.clone());
    let Ok(sni) = rustls::pki_types::ServerName::try_from(sni_str) else {
        tracing::error!(host, "invalid SIEM syslog server_name");
        return;
    };

    let mut stream: Option<tokio_rustls::client::TlsStream<TcpStream>> = None;
    while let Some(ev) = rx.recv().await {
        let frame = format_rfc5424(&app_name, &ev);
        if stream.is_none() {
            match tokio::time::timeout(timeout, async {
                let tcp = TcpStream::connect((host.as_str(), port)).await?;
                connector.connect(sni.clone(), tcp).await
            })
            .await
            {
                Ok(Ok(s)) => stream = Some(s),
                _ => {
                    METRICS.audit_dropped.inc();
                    continue;
                }
            }
        }
        if let Some(s) = stream.as_mut() {
            match tokio::time::timeout(timeout, s.write_all(frame.as_bytes())).await {
                Ok(Ok(())) => {}
                Ok(Err(err)) => {
                    tracing::warn!(error = %err, "SIEM syslog TLS write failed; reconnecting");
                    METRICS.audit_dropped.inc();
                    stream = None;
                }
                Err(_) => {
                    tracing::warn!("SIEM syslog TLS write timed out; reconnecting");
                    METRICS.audit_dropped.inc();
                    stream = None;
                }
            }
        }
    }
}
