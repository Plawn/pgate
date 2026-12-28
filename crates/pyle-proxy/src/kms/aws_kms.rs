use super::*;
use crate::aws::AwsIdentity;
use aws_credential_types::provider::ProvideCredentials;
use aws_sigv4::http_request::{
    SignableBody, SignableRequest, SigningParams, SigningSettings, sign,
};
use aws_sigv4::sign::v4;
use base64::{Engine, engine::general_purpose::STANDARD};
use pyle_ca::{CaSigner, ca_public_key_info};
use serde_json::json;
use sha2::{Digest, Sha256, Sha384};
use std::time::{Duration, SystemTime};

pub struct AwsKmsSigner {
    alg: &'static rcgen::SignatureAlgorithm,
    kms_alg: &'static str,
    is_p384: bool,
    public_key: Vec<u8>,
    key_id: String,
    region: String,
    endpoint: secrecy::SecretString,
    identity: AwsIdentity,
    http: reqwest::Client,
    handle: tokio::runtime::Handle,
}

impl AwsKmsSigner {
    pub async fn new(
        cert_pem: &str,
        key_id: &str,
        region: Option<&str>,
        endpoint_url: Option<&str>,
        timeout_secs: u64,
    ) -> Result<Self, String> {
        if let Some(ep) = endpoint_url {
            crate::config::validate_https_url("pyle.ca.signer.endpoint_url", ep)?;
        }
        let (alg, _) = ca_public_key_info(cert_pem).map_err(|e| format!("AWS KMS CA cert: {e}"))?;
        let (kms_alg, is_p384) = if alg == &rcgen::PKCS_ECDSA_P256_SHA256 {
            ("ECDSA_SHA_256", false)
        } else if alg == &rcgen::PKCS_ECDSA_P384_SHA384 {
            ("ECDSA_SHA_384", true)
        } else {
            return Err("AWS KMS signer supports ECDSA P-256 or P-384 CA keys".into());
        };
        let identity = AwsIdentity::from_environment().await?;
        let region = region
            .map(str::to_owned)
            .or_else(|| identity.region.clone())
            .ok_or("AWS KMS signer requires `region` or AWS_REGION")?;
        let endpoint = endpoint_url
            .map(|u| u.trim_end_matches('/').to_owned())
            .unwrap_or_else(|| format!("https://kms.{region}.amazonaws.com"));
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(timeout_secs.max(1)))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|e| format!("AWS KMS HTTP client: {e}"))?;

        // Fetch the real KMS public key at boot so `from_signer` proves key match.
        let body = serde_json::to_vec(&json!({ "KeyId": key_id }))
            .map_err(|e| format!("AWS KMS GetPublicKey body: {e}"))?;
        let payload = kms_call(
            &http,
            &identity,
            &region,
            &endpoint,
            "TrentService.GetPublicKey",
            body,
        )
        .await?;
        let spki_b64 = payload
            .get("PublicKey")
            .and_then(serde_json::Value::as_str)
            .ok_or("AWS KMS GetPublicKey response missing PublicKey")?;
        let spki_der = STANDARD
            .decode(spki_b64)
            .map_err(|_| "invalid base64 in AWS KMS PublicKey")?;
        let public_key = spki_der_to_raw_key(&spki_der)?;

        Ok(Self {
            alg,
            kms_alg,
            is_p384,
            public_key,
            key_id: key_id.to_owned(),
            region,
            endpoint: endpoint.into(),
            identity,
            http,
            handle: tokio::runtime::Handle::current(),
        })
    }
}

async fn kms_call(
    http: &reqwest::Client,
    identity: &AwsIdentity,
    region: &str,
    endpoint: &str,
    target: &str,
    body: Vec<u8>,
) -> Result<serde_json::Value, String> {
    let creds = identity
        .credentials
        .provide_credentials()
        .await
        .map_err(|e| format!("AWS credentials: {e}"))?;
    let aws_identity = creds.into();
    let signing_params = v4::SigningParams::builder()
        .identity(&aws_identity)
        .region(region)
        .name("kms")
        .time(SystemTime::now())
        .settings(SigningSettings::default())
        .build()
        .map_err(|e| format!("SigV4 params: {e}"))?;

    let url = format!("{endpoint}/");
    let headers = [
        ("content-type", "application/x-amz-json-1.1"),
        ("x-amz-target", target),
    ];
    let signable = SignableRequest::new(
        "POST",
        &url,
        headers.into_iter(),
        SignableBody::Bytes(&body),
    )
    .map_err(|e| format!("SigV4 request: {e}"))?;

    let (instructions, _) = sign(signable, &SigningParams::V4(signing_params))
        .map_err(|e| format!("SigV4 sign: {e}"))?
        .into_parts();

    let mut req = http
        .post(&url)
        .header("content-type", "application/x-amz-json-1.1")
        .header("x-amz-target", target)
        .body(body);
    for (name, value) in instructions.headers() {
        req = req.header(name, value);
    }

    let resp = req
        .send()
        .await
        .map_err(|e| format!("AWS KMS {target}: {}", e.without_url()))?;
    if !resp.status().is_success() {
        return Err(format!("AWS KMS {target} HTTP {}", resp.status().as_u16()));
    }
    resp.json()
        .await
        .map_err(|e| format!("AWS KMS {target} JSON: {}", e.without_url()))
}

impl CaSigner for AwsKmsSigner {
    fn algorithm(&self) -> &'static rcgen::SignatureAlgorithm {
        self.alg
    }

    fn public_key_raw(&self) -> &[u8] {
        &self.public_key
    }

    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, CaError> {
        // Hash locally and use MessageType=DIGEST so certificates > 4096 bytes succeed.
        let digest: Vec<u8> = if self.is_p384 {
            Sha384::digest(message).to_vec()
        } else {
            Sha256::digest(message).to_vec()
        };
        let body = serde_json::to_vec(&json!({
            "KeyId": self.key_id,
            "Message": STANDARD.encode(&digest),
            "MessageType": "DIGEST",
            "SigningAlgorithm": self.kms_alg,
        }))
        .map_err(|e| CaError::Signing(e.to_string()))?;

        let identity = self.identity.clone();
        let region = self.region.clone();
        let endpoint = self.endpoint.clone();
        let http = self.http.clone();
        let handle = self.handle.clone();

        let result = tokio::task::block_in_place(|| {
            handle.block_on(async move {
                let payload = kms_call(
                    &http,
                    &identity,
                    &region,
                    endpoint.expose_secret(),
                    "TrentService.Sign",
                    body,
                )
                .await
                .map_err(CaError::Signing)?;
                let b64 = payload
                    .get("Signature")
                    .and_then(serde_json::Value::as_str)
                    .ok_or_else(|| CaError::Signing("AWS KMS response missing Signature".into()))?;
                STANDARD
                    .decode(b64)
                    .map_err(|_| CaError::Signing("invalid base64 in AWS KMS signature".into()))
            })
        });
        if let Err(ref err) = result {
            tracing::error!(error = %err, "AWS KMS CA signing failed");
        }
        result
    }
}
