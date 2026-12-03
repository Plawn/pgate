//! What a login may ask of the identity provider beyond a session.

/// What a login asks of the authentication itself, for a database that
/// wants more than a session (OpenID Connect Core, section 3.1.2.1).
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Demand {
    /// `acr_values`: the levels accepted, preferred first.
    pub acr_values: Option<String>,
    /// `max_age`: the identity provider authenticates the person again when
    /// they last did longer ago, in seconds. `0`: now.
    pub max_age: Option<u64>,
}

impl Demand {
    /// The parameters of an authorization request, none when nothing is
    /// asked.
    pub(super) fn params(&self) -> Vec<(&'static str, String)> {
        let acr = self.acr_values.clone().map(|acr| ("acr_values", acr));
        let age = self.max_age.map(|age| ("max_age", age.to_string()));
        acr.into_iter().chain(age).collect()
    }
}
