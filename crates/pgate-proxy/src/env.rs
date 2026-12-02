//! Process-lifetime resources (survive `r2e dev` hot patches). None yet.

#[derive(Clone, Default)]
pub struct AppEnv;

pub async fn setup_env() -> Result<AppEnv, r2e::BootError> {
    Ok(AppEnv)
}
