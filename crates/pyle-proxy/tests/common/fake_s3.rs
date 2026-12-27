//! Adapter from the shared S3 peer to the proxy recording service.
use aws_credential_types::Credentials;
use pyle_proxy::aws::AwsIdentity;
use pyle_proxy::config::RecordingSettings;
use pyle_proxy::recording::{Archive, Recordings};
use pyle_testkit::fake_s3::{self, BUCKET};

#[derive(Clone)]
pub struct FakeS3(fake_s3::FakeS3);

impl std::ops::Deref for FakeS3 {
    type Target = fake_s3::FakeS3;
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl FakeS3 {
    pub fn start() -> Self {
        Self(fake_s3::FakeS3::start())
    }

    /// The archive `pyled` holds when its settings point here.
    pub fn recordings(&self, change: impl FnOnce(&mut RecordingSettings)) -> Recordings {
        let mut settings = RecordingSettings {
            endpoint: Some(format!("http://{}", self.addr).into()),
            prefix: "pyle/".into(),
            ..RecordingSettings::default()
        };
        change(&mut settings);
        let credentials = Credentials::new("AKIDEXAMPLE", "secret", None, None, "test");
        let identity = AwsIdentity::new(credentials, None);
        let archive = Archive::new(BUCKET, &settings, &identity).unwrap();
        Recordings::new(archive, &settings)
    }
}
