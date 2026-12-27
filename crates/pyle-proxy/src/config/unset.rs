//! A `${VAR:}` placeholder whose variable is not set leaves an empty string
//! behind. For an optional path, URL or secret that is the same as leaving
//! the key out: it is read as `None` here, once, and the code that follows
//! never sees an empty value.

use serde::{Deserialize, Deserializer};

pub(super) fn when_empty<'de, D>(deserializer: D) -> Result<Option<String>, D::Error>
where
    D: Deserializer<'de>,
{
    let value = Option::<String>::deserialize(deserializer)?;
    Ok(value.filter(|value| !value.trim().is_empty()))
}

pub(super) fn secret<'de, D: Deserializer<'de>>(
    d: D,
) -> Result<Option<secrecy::SecretString>, D::Error> {
    use secrecy::ExposeSecret;
    let value = Option::<secrecy::SecretString>::deserialize(d)?;
    Ok(value.filter(|v| !v.expose_secret().trim().is_empty()))
}
