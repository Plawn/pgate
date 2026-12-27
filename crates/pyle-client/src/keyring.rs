//! Select the native credential store without changing the embedding app's
//! global keyring defaults. Use the same service and account names as before.
use keyring_core::{CredentialStore, Entry, Result};
use std::sync::{Arc, LazyLock};

fn native() -> Result<Arc<CredentialStore>> {
    #[cfg(any(target_os = "macos", target_os = "ios"))]
    let store = apple_native_keyring_store::keychain::Store::new()?;
    #[cfg(windows)]
    let store = windows_native_keyring_store::Store::new()?;
    #[cfg(all(
        unix,
        not(any(target_os = "macos", target_os = "ios", target_os = "android"))
    ))]
    let store = zbus_secret_service_keyring_store::Store::new()?;
    #[cfg(any(windows, all(unix, not(target_os = "android"))))]
    return Ok(store);
    #[cfg(not(any(windows, all(unix, not(target_os = "android")))))]
    Err(keyring_core::Error::NoDefaultStore)
}

pub(crate) fn entry(service: &str, user: &str) -> Result<Entry> {
    static STORE: LazyLock<Result<Arc<CredentialStore>>> = LazyLock::new(native);
    let store = STORE
        .as_ref()
        .map_err(|_| keyring_core::Error::NoDefaultStore)?;
    Entry::new_in_store(store, service, user)
}
