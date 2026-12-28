//! `POST /pair` with `{"account_token"}` (docs/design/accounts.md, "App ↔ Mac
//! without pairing"): the iPhone app's access token from the account this
//! daemon is signed in to stands in for a scanned pairing code.
//!
//! The issuer's keys are handed to the account directly, so nothing here
//! touches the network. Same runtime note as `http_auth.rs`: no
//! `#[tokio::test]`, because this crate's dependency named `core` shadows std's.

use std::sync::{Arc, Mutex};

use axum::body::Body;
use axum::http::{header, Request, StatusCode};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use http_body_util::BodyExt;
use ring::rand::SystemRandom;
use ring::signature::{self, KeyPair as _};
use serde_json::{json, Value};
use tower::ServiceExt;

use server::account::{Account, AccountFile};
use server::http::{self, AppState};

fn block<F: std::future::Future>(f: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(f)
}

use server as srv;
include!("fixtures/app_state.rs");

const ISSUER: &str = "https://id.example";
const APP: &str = "app-client";

struct Issuer {
    pair: signature::EcdsaKeyPair,
    jwk: Value,
}

impl Issuer {
    fn new() -> Issuer {
        let rng = SystemRandom::new();
        let pkcs8 = signature::EcdsaKeyPair::generate_pkcs8(
            &signature::ECDSA_P256_SHA256_FIXED_SIGNING,
            &rng,
        )
        .unwrap();
        let pair = signature::EcdsaKeyPair::from_pkcs8(
            &signature::ECDSA_P256_SHA256_FIXED_SIGNING,
            pkcs8.as_ref(),
            &rng,
        )
        .unwrap();
        let public = pair.public_key().as_ref().to_vec();
        let jwk = json!({
            "kty": "EC", "crv": "P-256", "kid": "k1", "alg": "ES256", "use": "sig",
            "x": URL_SAFE_NO_PAD.encode(&public[1..33]),
            "y": URL_SAFE_NO_PAD.encode(&public[33..65]),
        });
        Issuer { pair, jwk }
    }

    fn token(&self, kid: &str, claims: Value) -> String {
        let header = json!({ "alg": "ES256", "typ": "JWT", "kid": kid });
        let input = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(header.to_string()),
            URL_SAFE_NO_PAD.encode(claims.to_string())
        );
        let sig = self
            .pair
            .sign(&SystemRandom::new(), input.as_bytes())
            .unwrap();
        format!("{input}.{}", URL_SAFE_NO_PAD.encode(sig.as_ref()))
    }
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn claims() -> Value {
    json!({ "iss": ISSUER, "aud": APP, "sub": "person-1", "tid": "tenant-iphone-use",
            "iat": now() - 5, "exp": now() + 600 })
}

fn signed_in(issuer: &Issuer) -> Arc<AppState> {
    let mut state = match Arc::try_unwrap(fixture_app_state(Some("hunter2"))) {
        Ok(state) => state,
        Err(_) => panic!("fixture shared"),
    };
    let file = AccountFile {
        relay: "https://relay.example".into(),
        issuer: ISSUER.into(),
        client_id: "cli-client".into(),
        app_client_id: APP.into(),
        sub: "person-1".into(),
        tid: Some("tenant-iphone-use".into()),
        refresh_token: "unused".into(),
        device_id: "0123456789abcdef0123456789abcdef".into(),
        ..Default::default()
    };
    state.account = Arc::new(Account::with_keys(
        file,
        json!({ "keys": [issuer.jwk.clone()] }),
    ));
    Arc::new(state)
}

fn pair(body: Value) -> Request<Body> {
    Request::builder()
        .method("POST")
        .uri("/pair")
        .header(header::HOST, "192.168.0.5:44321")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(body.to_string()))
        .unwrap()
}

async fn body_json(resp: axum::response::Response) -> Value {
    serde_json::from_slice(&resp.into_body().collect().await.unwrap().to_bytes()).unwrap()
}

#[test]
fn an_account_token_from_the_same_person_pairs_like_a_scanned_code() {
    block(async {
        let issuer = Issuer::new();
        let app = http::router(signed_in(&issuer));
        let resp = app
            .clone()
            .oneshot(pair(
                json!({ "account_token": issuer.token("k1", claims()) }),
            ))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert!(
            resp.headers().get(header::SET_COOKIE).is_some(),
            "a session cookie"
        );
        let body = body_json(resp).await;
        assert_eq!(body["ok"], true);
        let device_token = body["device_token"]
            .as_str()
            .expect("a device token")
            .to_string();
        assert!(body["device_token_ttl_secs"].as_u64().unwrap() > 0);
        assert!(body["lan_key"].as_str().is_some_and(|k| !k.is_empty()));
        assert!(body["lan_urls"].is_array());
        // It is an ordinary pairing from here on: the device token renews.
        let resp = app
            .oneshot(pair(json!({ "device_token": device_token })))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
    });
}

#[test]
fn a_daemon_that_is_not_signed_in_says_so() {
    block(async {
        let issuer = Issuer::new();
        let app = http::router(fixture_app_state(Some("hunter2")));
        let resp = app
            .oneshot(pair(
                json!({ "account_token": issuer.token("k1", claims()) }),
            ))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        let body = body_json(resp).await;
        assert_eq!(
            body,
            json!({ "ok": false, "error": "account_not_signed_in", "hint": body["hint"] })
        );
    });
}

#[test]
fn tokens_for_another_person_client_issuer_or_key_are_refused_and_counted() {
    block(async {
        let issuer = Issuer::new();
        let stranger = Issuer::new();
        let state = signed_in(&issuer);
        let app = http::router(state.clone());
        let mut other_person = claims();
        other_person["sub"] = json!("person-2");
        let mut cli_audience = claims();
        cli_audience["aud"] = json!(["cli-client"]);
        let mut other_issuer = claims();
        other_issuer["iss"] = json!("https://evil.example");
        let mut expired = claims();
        expired["exp"] = json!(now() - 3600);
        let bad = [
            issuer.token("k1", other_person),
            issuer.token("k1", cli_audience),
            issuer.token("k1", other_issuer),
            issuer.token("k1", expired),
            stranger.token("k1", claims()),
        ];
        for token in bad {
            let resp = app
                .clone()
                .oneshot(pair(json!({ "account_token": token })))
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
            let body = body_json(resp).await;
            assert_eq!(body["error"], "account_token_invalid", "{body}");
            assert!(body["hint"].as_str().is_some_and(|h| !h.is_empty()));
        assert!(body.get("device_token").is_none());
        }
        // Five failures lock the limiter: even a good token waits now.
        let resp = app
            .oneshot(pair(
                json!({ "account_token": issuer.token("k1", claims()) }),
            ))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS);
    });
}

#[test]
fn an_unknown_key_id_is_refused() {
    block(async {
        let issuer = Issuer::new();
        let app = http::router(signed_in(&issuer));
        let resp = app
            .oneshot(pair(
                json!({ "account_token": issuer.token("k2", claims()) }),
            ))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(body_json(resp).await["error"], "account_token_invalid");
    });
}

/// Revoking an account grant also rejects a newly refreshed token for that account.
#[test]
fn a_revoked_account_cannot_mint_another_device_identity() -> anyhow::Result<()> {
    block(async {
        let issuer = Issuer::new();
        let state = signed_in(&issuer);
        let app = http::router(state.clone());
        let response = app
            .clone()
            .oneshot(pair(json!({"account_token": issuer.token("k1", claims())})))
            .await?;
        assert_eq!(response.status(), StatusCode::OK);
        let payload = body_json(response).await;
        let token = payload["device_token"]
            .as_str()
            .ok_or_else(|| anyhow::anyhow!("missing account device credential"))?;
        let key = srv::pairing::device_key(&state.secret, state.password.as_deref());
        let subject = srv::core_crate::auth::verified_subject(&key, token, now())
            .ok_or_else(|| anyhow::anyhow!("invalid account device credential"))?;
        let id = srv::credentials::Store::id(&state.secret, "device", &subject);
        state
            .credentials
            .lock()
            .map_err(|_| anyhow::anyhow!("credential fixture lock poisoned"))?
            .revoke(&id)?;
        let mut refreshed = claims();
        refreshed["iat"] = json!(now());
        refreshed["exp"] = json!(now() + 900);
        let response = app
            .oneshot(pair(json!({"account_token": issuer.token("k1", refreshed)})))
            .await?;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        let payload = body_json(response).await;
        assert_eq!(payload["error"], "account_grant_revoked");
        assert!(payload.get("device_token").is_none());
        Ok(())
    })
}

/// Equivalent verified JWT representations share one configured account grant.
#[test]
fn refreshed_and_equivalent_account_tokens_keep_one_grant() -> anyhow::Result<()> {
    block(async {
        let issuer = Issuer::new();
        let state = signed_in(&issuer);
        let app = http::router(state.clone());
        let mut expected = None;
        for variant in 0..3 {
            let mut value = claims();
            value["iat"] = json!(now() + variant);
            value["exp"] = json!(now() + 900 + variant);
            if variant == 1 {
                value["aud"] = json!(["another-audience", APP]);
                value.as_object_mut().ok_or_else(|| anyhow::anyhow!("fixture claims"))?.remove("tid");
            } else if variant == 2 {
                value["aud"] = json!([APP, "another-audience"]);
                value["_iphone_use_verified_account_generation"] = json!(u64::MAX);
            }
            let response = app.clone().oneshot(pair(json!({"account_token":issuer.token("k1", value)}))).await?;
            assert_eq!(response.status(), StatusCode::OK);
            let payload = body_json(response).await;
            let token = payload["device_token"].as_str().ok_or_else(|| anyhow::anyhow!("device credential missing"))?;
            let key = srv::pairing::device_key(&state.secret, state.password.as_deref());
            let subject = srv::core_crate::auth::verified_subject(&key, token, now()).ok_or_else(|| anyhow::anyhow!("invalid device credential"))?;
            if let Some(first) = &expected {
                assert_eq!(&subject, first);
            } else {
                expected = Some(subject);
            }
        }
        assert_eq!(state.credentials.lock().map_err(|_| anyhow::anyhow!("fixture lock"))?.list().len(), 1);
        Ok(())
    })
}

/// Closing all device authorization also rejects an account's very first use.
#[test]
fn closed_implicit_admission_cannot_be_reopened_by_an_account_token() -> anyhow::Result<()> {
    block(async {
        for all in [false, true] {
            let issuer = Issuer::new();
            let state = signed_in(&issuer);
            {
                let mut store = state.credentials.lock().map_err(|_| anyhow::anyhow!("fixture lock"))?;
                if all { store.revoke_all()?; } else { store.revoke_devices()?; }
            }
            let app = http::router(state.clone());
            let response = app.clone().oneshot(pair(json!({"account_token":issuer.token("k1", claims())}))).await?;
            assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
            assert!(response.headers().get(header::SET_COOKIE).is_none());
            assert!(body_json(response).await.get("device_token").is_none());
            let response = app.oneshot(pair(json!({"code":state.pairing.issue()}))).await?;
            assert_eq!(response.status(), StatusCode::OK, "a fresh QR is an explicit authorization");
        }
        Ok(())
    })
}

/// A queued pairing response cannot publish credentials after its grant is revoked.
#[test]
fn revocation_fences_an_account_pairing_body_before_publication() -> anyhow::Result<()> {
    block(async {
        let issuer = Issuer::new();
        let state = signed_in(&issuer);
        let app = http::router(state.clone());
        let response = app.clone().oneshot(pair(json!({"account_token":issuer.token("k1", claims())}))).await?;
        assert_eq!(response.status(), StatusCode::OK);
        let cookie = response.headers().get(header::SET_COOKIE).and_then(|v|v.to_str().ok())
            .and_then(|v|v.split(';').next()).ok_or_else(||anyhow::anyhow!("cookie missing"))?.to_owned();
        {
            let mut store = state.credentials.lock().map_err(|_| anyhow::anyhow!("fixture lock"))?;
            let record = store.list().into_iter().find(|r|r.kind == "device")
                .ok_or_else(|| anyhow::anyhow!("registered account grant missing"))?;
            store.revoke(&record.id)?;
        }
        let body = response.into_body().collect().await?.to_bytes();
        assert!(body.is_empty(), "revoked pairing body must not publish a device token");
        let response = app.oneshot(Request::get("/agent/security/session").header(header::COOKIE,cookie).body(Body::empty())?).await?;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED, "an already published cookie has no authority after revocation");
        Ok(())
    })
}
