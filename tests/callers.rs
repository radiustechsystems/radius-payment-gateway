//! `radius.policy/0.3`: callers who send an API key. With `--auth-url` the seller's auth service
//! says whose key is good. Without it the gateway has no callers, so a policy that takes keys
//! charges or refuses everyone as if they sent none (gate standard, section 4.6).

mod common;

use common::{Echo, Gateway, PROJECT_ID, client, spawn_upstream};
use serde_json::{Value, json};
use wiremock::matchers::{header, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

/// A compiled `0.3` policy as the platform writes one: keyholders go free, `/search` is charged,
/// and the compiler's trailing `_key_required` refuses everyone else.
pub fn keyed_policy() -> Value {
    json!({
        "schema": "radius.policy/0.3",
        "version": 1,
        "project_id": PROJECT_ID,
        "generated_at": "2026-11-30T12:00:00Z",
        "mode": "test",
        "defaults": {
            "unmatched": "allow",
            "failure": { "counter_error": "within", "no_policy": "allow" },
            "client_ip": "remote_addr",
            "headers": { "ratelimit": true, "retry_after": true },
            "caller": { "header": "authorization", "scheme": "bearer" }
        },
        "rules": [
            {
                "uid": "00000000-0000-4000-8000-000000000001",
                "id": "keyholders",
                "match": { "caller": { "identified": true } },
                "rate_limit": { "key": "caller", "quota": 100, "window_s": 60 },
                "action": { "type": "allow" }
            },
            {
                "uid": "00000000-0000-4000-8000-000000000002",
                "id": "search/pay",
                "match": { "endpoint": { "slug": "search", "methods": ["GET"], "path": "/search" } },
                "action": {
                    "type": "charge",
                    "price": "0.001",
                    "description": "Search",
                    "accepts": [{
                        "scheme": "exact",
                        "network": "eip155:723487",
                        "asset": "0x33ad9e4BD16B69B5BFdED37D8B5D9fF9aba014Fb",
                        "decimals": 6,
                        "amount": "1000",
                        "pay_to": "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed",
                        "facilitator": "https://facilitator.radiustech.xyz",
                        "extra": { "name": "Stable Coin", "version": "1", "assetTransferMethod": "eip3009" }
                    }]
                }
            },
            {
                "uid": "00000000-0000-4000-8000-000000000003",
                "id": "_key_required",
                "match": {
                    "endpoint": {
                        "slug": "_any",
                        "methods": ["GET", "POST", "PUT", "PATCH", "DELETE"],
                        "path": "/*"
                    },
                    "caller": { "identified": false }
                },
                "action": { "type": "deny", "status": 401, "code": "key_required" }
            }
        ]
    })
}

pub async fn platform_serving(policy: &Value) -> MockServer {
    let platform = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path(format!(
            "/organizations/org_test/projects/{PROJECT_ID}/policy/compiled"
        )))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("etag", "\"1\"")
                .set_body_json(policy),
        )
        .mount(&platform)
        .await;
    platform
}

#[tokio::test]
async fn without_an_identify_hook_a_key_counts_for_nothing() {
    let upstream = spawn_upstream().await;
    let platform = platform_serving(&keyed_policy()).await;
    let gateway = Gateway::spawn(&format!("http://{upstream}"), &platform.uri(), &[]).await;

    let refused = client()
        .get(gateway.url("/admin"))
        .header("authorization", "Bearer sk_live_valid")
        .send()
        .await
        .unwrap();
    assert_eq!(refused.status(), 401);
    assert_eq!(refused.headers()["www-authenticate"], "Bearer");
    let body: Value = refused.json().await.unwrap();
    assert_eq!(body["code"], "key_required");

    let charged = client()
        .get(gateway.url("/search"))
        .header("authorization", "Bearer sk_live_valid")
        .send()
        .await
        .unwrap();
    assert_eq!(charged.status(), 402, "the key isn't verified, so it pays");

    // A CORS preflight never carries a key: `_key_required` leaves it to `defaults.unmatched`.
    let preflight = client()
        .request(http::Method::OPTIONS, gateway.url("/admin"))
        .send()
        .await
        .unwrap();
    assert_eq!(preflight.status(), 200);
}

/// A seller's auth service: `good` is Acme's key, `anon` is accepted without a caller ID, `bad`
/// is refused and `flaky` gets an error.
async fn auth_service() -> MockServer {
    let auth = MockServer::start().await;
    let answer = |key: &str, response: ResponseTemplate| {
        Mock::given(method("GET"))
            .and(path("/check"))
            .and(header("authorization", format!("Bearer {key}").as_str()))
            .respond_with(response)
    };
    answer(
        "good",
        ResponseTemplate::new(204).insert_header("x-caller-id", "acme"),
    )
    .mount(&auth)
    .await;
    answer("anon", ResponseTemplate::new(200))
        .mount(&auth)
        .await;
    answer("bad", ResponseTemplate::new(401)).mount(&auth).await;
    answer("flaky", ResponseTemplate::new(500))
        .mount(&auth)
        .await;
    auth
}

async fn gateway_with_auth(auth: &MockServer) -> (Gateway, MockServer) {
    let upstream = spawn_upstream().await;
    let platform = platform_serving(&keyed_policy()).await;
    let auth_url = format!("{}/check", auth.uri());
    let gateway = Gateway::spawn(
        &format!("http://{upstream}"),
        &platform.uri(),
        &["--auth-url", &auth_url],
    )
    .await;
    (gateway, platform)
}

async fn get(gateway: &Gateway, path: &str, key: Option<&str>) -> reqwest::Response {
    let mut request = client().get(gateway.url(path));
    if let Some(key) = key {
        request = request.header("authorization", format!("Bearer {key}"));
    }
    request.send().await.unwrap()
}

#[tokio::test]
async fn a_key_the_auth_service_accepts_is_a_caller() {
    let auth = auth_service().await;
    let (gateway, _platform) = gateway_with_auth(&auth).await;

    for _ in 0..2 {
        let response = get(&gateway, "/search", Some("good")).await;
        assert_eq!(response.status(), 200, "keyholders go free");
        let echo: Echo = response.json().await.unwrap();
        assert_eq!(echo.headers["x-radius-caller"], "acme");
        assert_eq!(echo.headers["authorization"], "Bearer good");
    }
    assert_eq!(
        asked_about(&auth, "good").await,
        1,
        "the second answer was cached"
    );

    let anonymous: Echo = get(&gateway, "/admin", Some("anon"))
        .await
        .json()
        .await
        .unwrap();
    let id = &anonymous.headers["x-radius-caller"];
    assert!(id.starts_with("key:") && id.len() == 20, "{id}");
}

#[tokio::test]
async fn a_key_the_auth_service_refuses_is_neither_charged_nor_let_through() {
    let auth = auth_service().await;
    let (gateway, _platform) = gateway_with_auth(&auth).await;

    for path in ["/search", "/search"] {
        let response = get(&gateway, path, Some("bad")).await;
        assert_eq!(response.status(), 401);
        assert_eq!(
            response.headers()["www-authenticate"],
            "Bearer error=\"invalid_token\""
        );
        let body: Value = response.json().await.unwrap();
        assert_eq!(body["code"], "invalid_credentials");
    }
    assert_eq!(
        asked_about(&auth, "bad").await,
        1,
        "refusals are cached too"
    );
}

/// How many times the auth service was asked about `key`.
async fn asked_about(auth: &MockServer, key: &str) -> usize {
    let sent = format!("Bearer {key}");
    auth.received_requests()
        .await
        .unwrap()
        .iter()
        .filter(|request| {
            request
                .headers
                .get("authorization")
                .is_some_and(|v| v == sent.as_str())
        })
        .count()
}

#[tokio::test]
async fn callers_without_a_key_pay_and_the_auth_service_isnt_asked() {
    let auth = auth_service().await;
    let (gateway, _platform) = gateway_with_auth(&auth).await;

    assert_eq!(get(&gateway, "/search", None).await.status(), 402);
    assert_eq!(get(&gateway, "/admin", None).await.status(), 401);

    // A caller can't name itself to the upstream.
    let echo: Echo = client()
        .request(http::Method::OPTIONS, gateway.url("/admin"))
        .header("x-radius-caller", "acme")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(!echo.headers.contains_key("x-radius-caller"));

    let asked = auth.received_requests().await.unwrap();
    assert!(asked.is_empty(), "asked about {} requests", asked.len());
}

#[tokio::test]
async fn an_auth_service_error_is_a_503_not_a_charge() {
    let auth = auth_service().await;
    let (gateway, _platform) = gateway_with_auth(&auth).await;

    let response = get(&gateway, "/search", Some("flaky")).await;
    assert_eq!(response.status(), 503);
    let body: Value = response.json().await.unwrap();
    assert_eq!(body["code"], "auth_unavailable");
}
