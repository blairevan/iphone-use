//! Offline and loopback-only regressions for OAuth transport and session races.
use super::*;
use anyhow::Result;
use axum::{
    body::Bytes,
    extract::State,
    http::{HeaderMap, Method, StatusCode, Uri},
    Json, Router,
};
use std::io::Write;

/// Standard current-thread runtime avoids the workspace's `core` derive shadow.
fn run(future: impl std::future::Future<Output = Result<()>>) -> Result<()> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(future)
}

/// Shared state for an HTTP provider that can pause one selected response.
#[derive(Clone)]
struct MockState {
    held_path: &'static str,
    token_status: StatusCode,
    token_body: Value,
    entered: Arc<tokio::sync::Notify>,
    release: Arc<tokio::sync::Notify>,
    requests: Arc<Mutex<Vec<String>>>,
}

/// Record only synthetic fixture requests and optionally hold their response.
async fn respond(
    State(state): State<MockState>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> (StatusCode, Json<Value>) {
    let authorization = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    state.requests.lock().unwrap().push(format!(
        "{method} {} {authorization} {}",
        uri.path(),
        String::from_utf8_lossy(&body)
    ));
    if !state.held_path.is_empty() && uri.path().starts_with(state.held_path) {
        state.entered.notify_one();
        state.release.notified().await;
    }
    if uri.path() == "/token" {
        (state.token_status, Json(state.token_body))
    } else {
        (StatusCode::OK, Json(json!({})))
    }
}

/// Keep a local fixture alive only for the test that owns it.
struct Fixture {
    base: String,
    state: MockState,
    task: tokio::task::JoinHandle<std::io::Result<()>>,
}
impl Drop for Fixture {
    /// Always stop the synthetic HTTP server, including on test failure.
    fn drop(&mut self) {
        self.task.abort();
    }
}
impl Fixture {
    /// Listen on an ephemeral loopback port without contacting any provider.
    async fn start(held_path: &'static str, status: StatusCode, body: Value) -> Result<Self> {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let base = format!("http://{}", listener.local_addr()?);
        let state = MockState {
            held_path,
            token_status: status,
            token_body: body,
            entered: Arc::new(tokio::sync::Notify::new()),
            release: Arc::new(tokio::sync::Notify::new()),
            requests: Arc::new(Mutex::new(Vec::new())),
        };
        let app = Router::new().fallback(respond).with_state(state.clone());
        let task = tokio::spawn(async move { axum::serve(listener, app).await });
        Ok(Self { base, state, task })
    }

    /// Wait until the selected response is held, with a bounded test deadline.
    async fn entered(&self) -> Result<()> {
        tokio::time::timeout(Duration::from_secs(3), self.state.entered.notified()).await?;
        Ok(())
    }
}

/// One fully specified synthetic account for the local HTTP fixture.
fn file_for(fixture: &Fixture) -> AccountFile {
    AccountFile {
        relay: fixture.base.clone(),
        issuer: "https://old-issuer.invalid".into(),
        client_id: "old-client".into(),
        app_client_id: "old-app".into(),
        sub: "same-subject".into(),
        tid: Some("old-tenant".into()),
        refresh_token: "OLD_REFRESH_SENTINEL".into(),
        device_id: "0123456789abcdef0123456789abcdef".into(),
        token_endpoint: Some(format!("{}/token", fixture.base)),
        revocation_endpoint: Some(format!("{}/revoke", fixture.base)),
        ..Default::default()
    }
}

/// Replacement deliberately reuses sub while changing the provider and routing.
fn replacement(old: &AccountFile) -> AccountFile {
    let mut fresh = old.clone();
    fresh.relay = "https://new-relay.invalid".into();
    fresh.issuer = "https://new-issuer.invalid".into();
    fresh.client_id = "new-client".into();
    fresh.app_client_id = "new-app".into();
    fresh.tid = Some("new-tenant".into());
    fresh.refresh_token = "NEW_REFRESH_SENTINEL".into();
    fresh.token_endpoint = Some("https://new-issuer.invalid/token".into());
    fresh.revocation_endpoint = Some("https://new-issuer.invalid/revoke".into());
    fresh
}

/// A syntactically valid token response, entirely synthetic.
fn rotated_tokens() -> Value {
    json!({"access_token":"OLD_ACCESS_SENTINEL","refresh_token":"OLD_ROTATED_SENTINEL","expires_in":600})
}

/// Parse URL authority instead of accepting an apparent loopback prefix.
#[test]
fn url_authority_and_fragment_cannot_bypass_transport_policy() {
    for url in [
        "http://localhost:80@attacker.invalid/token",
        "http://127.0.0.1:80@attacker.invalid/token",
        "https://user:password@provider.invalid/token",
        "https://provider.invalid/token#secret",
        "http://127.0.0.1.evil.invalid/token",
        "http://localhost/token",
        "http://192.0.2.4/token",
        "https://provider.invalid\\@attacker.invalid/token",
        " https://provider.invalid/token",
        "https://provider.invalid/\n",
    ] {
        assert!(!url_ok(url), "accepted unsafe URL: {url}");
    }
    for url in [
        "https://provider.invalid/token",
        "http://127.0.0.1:12345/token",
        "http://[::1]:12345/token",
    ] {
        assert!(url_ok(url), "rejected supported transport: {url}");
    }
}

/// Every direct credential sender checks policy before any HTTP or polling work.
#[test]
fn credential_senders_reject_unsafe_urls_before_sending() -> Result<()> {
    run(async {
        let client = http_client();
        // Even a future regression in this test cannot contact a public host.
        let bad = "http://127.0.0.1:1/token#unsafe";
        assert!(discover(&client, bad).await.is_err());
        assert!(device_code_start(&client, bad, "fixture", "fixture")
            .await
            .is_err());
        let code = DeviceCode {
            device_code: "synthetic-code".into(),
            user_code: "synthetic-user".into(),
            verification_uri: "https://provider.invalid".into(),
            verification_uri_complete: None,
            expires_in: 5,
            interval: 1,
        };
        assert!(
            poll_device_token(&client, bad, "fixture", &code, |_| async {
                panic!("unsafe endpoint started polling")
            })
            .await
            .is_err()
        );
        assert!(refresh(&client, bad, "fixture", "synthetic-refresh")
            .await
            .is_err());
        assert!(!revoke(&client, bad, "fixture", "synthetic-refresh").await);
        assert!(delete_device(
            &client,
            bad,
            "0123456789abcdef0123456789abcdef",
            "synthetic-access"
        )
        .await
        .is_err());
        assert!(fetch_jwks(&client, bad).await.is_err());
        Ok(())
    })
}

/// Capture this test's tracing subscriber without changing global logging.
#[derive(Clone)]
struct Logs(Arc<Mutex<Vec<u8>>>);
impl Write for Logs {
    /// Append only bytes emitted by the test's scoped subscriber.
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }
    /// The memory sink requires no flushing.
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Arbitrary OAuth descriptions and unknown error codes never reach diagnostics.
#[test]
fn remote_secret_sentinels_never_enter_logs_or_account_status() -> Result<()> {
    let bytes = Arc::new(Mutex::new(Vec::new()));
    let writer = Logs(bytes.clone());
    let subscriber = tracing_subscriber::fmt()
        .with_ansi(false)
        .with_max_level(tracing::Level::WARN)
        .with_writer(move || writer.clone())
        .finish();
    tracing::subscriber::with_default(subscriber, || {
        run(async {
            for (status, error) in [
                (StatusCode::BAD_REQUEST, "invalid_grant"),
                (StatusCode::SERVICE_UNAVAILABLE, "REMOTE_ERROR_SENTINEL"),
            ] {
                let fixture = Fixture::start("", status, json!({"error":error,"error_description":"OLD_REFRESH_SENTINEL OLD_ACCESS_SENTINEL"})).await?;
                let dir = tempfile::tempdir()?;
                write(dir.path(), &file_for(&fixture))?;
                let account = Account::new(dir.path().to_owned());
                assert!(account.access_token(false).await.is_none());
                let status = account.status_json().to_string();
                for secret in [
                    "OLD_REFRESH_SENTINEL",
                    "OLD_ACCESS_SENTINEL",
                    "REMOTE_ERROR_SENTINEL",
                ] {
                    assert!(
                        !status.contains(secret),
                        "account status exposed a remote secret"
                    );
                }
            }
            Ok(())
        })
    })?;
    let logs = String::from_utf8(bytes.lock().unwrap().clone())?;
    assert!(logs.contains("invalid_grant") && logs.contains("oauth_error"));
    for secret in [
        "OLD_REFRESH_SENTINEL",
        "OLD_ACCESS_SENTINEL",
        "REMOTE_ERROR_SENTINEL",
    ] {
        assert!(!logs.contains(secret));
    }
    Ok(())
}

/// Same-sub replacement invalidates old successes, rotations and transient errors.
#[test]
fn held_refresh_cannot_modify_a_replaced_same_subject_session() -> Result<()> {
    run(async {
        for reload in [false, true] {
            for status in [StatusCode::OK, StatusCode::SERVICE_UNAVAILABLE] {
                let fixture = Fixture::start(
                    "/token",
                    status,
                    if status.is_success() {
                        rotated_tokens()
                    } else {
                        json!({"error":"server_error","error_description":"OLD_REFRESH_SENTINEL"})
                    },
                )
                .await?;
                let dir = tempfile::tempdir()?;
                let old = file_for(&fixture);
                write(dir.path(), &old)?;
                let account = Arc::new(Account::new(dir.path().to_owned()));
                let pending = account.clone();
                let refresh = tokio::spawn(async move { pending.access_token(false).await });
                fixture.entered().await?;
                let fresh = replacement(&old);
                write(dir.path(), &fresh)?;
                if reload {
                    assert!(account.reload_if_changed());
                }
                fixture.state.release.notify_one();
                assert!(tokio::time::timeout(Duration::from_secs(3), refresh)
                    .await??
                    .is_none());
                assert_eq!(read(dir.path()).as_ref(), Some(&fresh));
                if !reload {
                    assert!(account.reload_if_changed());
                }
                assert_eq!(account.file().as_ref(), Some(&fresh));
                assert!(account.lock().access.is_none());
                assert!(account.lock().last_error.is_none());
            }
        }
        Ok(())
    })
}

/// Old logout cleanup may neither revoke nor erase a later same-sub sign-in.
#[test]
fn held_logout_preserves_the_replacement_on_disk_and_in_memory() -> Result<()> {
    run(async {
        for held in ["/v1/devices/", "/revoke"] {
            let fixture = Fixture::start(held, StatusCode::OK, rotated_tokens()).await?;
            let dir = tempfile::tempdir()?;
            let old = file_for(&fixture);
            write(dir.path(), &old)?;
            let account = Arc::new(Account::new(dir.path().to_owned()));
            let pending = account.clone();
            let logout = tokio::spawn(async move { pending.logout().await });
            fixture.entered().await?;
            let fresh = replacement(&old);
            write(dir.path(), &fresh)?;
            assert!(account.reload_if_changed());
            fixture.state.release.notify_one();
            let result = tokio::time::timeout(Duration::from_secs(3), logout).await??;
            assert_eq!(
                result["ok"], false,
                "superseded logout must report that it did not close the new session"
            );
            assert_eq!(read(dir.path()).as_ref(), Some(&fresh));
            assert_eq!(account.file().as_ref(), Some(&fresh));
            assert!(!account.lock().grants_closed);
            let requests = fixture.state.requests.lock().unwrap().join("\n");
            assert!(!requests.contains("NEW_REFRESH_SENTINEL"));
            if held == "/v1/devices/" {
                assert!(!requests.contains("POST /revoke"));
            } else {
                assert!(requests.contains("token=OLD_ROTATED_SENTINEL"));
            }
        }
        Ok(())
    })
}

/// The same production CAS used after CLI network awaits cannot erase a new login.
#[test]
fn cli_logout_compare_and_remove_keeps_a_concurrently_published_account() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let old = AccountFile {
        sub: "same-subject".into(),
        issuer: "https://old-issuer.invalid".into(),
        refresh_token: "OLD_REFRESH_SENTINEL".into(),
        ..Default::default()
    };
    write(dir.path(), &old)?;
    let fresh = replacement(&old);
    std::thread::scope(|scope| scope.spawn(|| write(dir.path(), &fresh)).join())
        .map_err(|_| anyhow::anyhow!("synthetic login writer panicked"))??;
    assert!(!compare_and_remove(dir.path(), &old)?);
    assert_eq!(read(dir.path()).as_ref(), Some(&fresh));
    assert!(compare_and_remove(dir.path(), &fresh)?);
    assert!(read(dir.path()).is_none());
    assert!(compare_and_remove(dir.path(), &fresh)?);
    Ok(())
}
