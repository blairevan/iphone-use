//! All implicit sessions for one configured account share one revocable grant.
//! Explicit QR pairing continues to mint independent device identities.

use anyhow::{Context, Result};
use serde_json::Value;

use crate::http::AppState;

/// Issue a device token only for claims verified in the current account session.
/// Equal validated configuration always maps to the same grant, independent of
/// JWT audience representation, optional tenant claims and token refresh times.
pub fn token(state: &AppState, verified_claims: &Value) -> Result<String> {
    state.account.with_verified_binding(verified_claims, |file| {
        let binding = serde_json::to_string(&(
            "iphone-use-account-grant-v1",
            file.issuer.trim_end_matches('/'),
            &file.sub,
            &file.app_client_id,
            &file.tid,
        ))?;
        let subject = format!("account-{}", core::auth::sign(&state.secret, &binding));
        let now = crate::update::unix_now();
        state
            .credentials
            .lock()
            .map_err(|_| anyhow::anyhow!("credential store lock poisoned"))?
            .register_account_grant(&state.secret, &subject, now)
            .context("account grant is revoked or implicit admission is closed")?;
        let key = crate::pairing::device_key(&state.secret, state.password.as_deref());
        Ok(core::auth::token_for_subject(
            &key,
            crate::pairing::DEVICE_TOKEN_TTL_SECS,
            now,
            &subject,
        ))
    })
}
