//! `radius.policy/0.3`: callers who send an API key. Without an identify hook (`--auth-url`)
//! the gateway has no callers, so a policy that takes keys charges or refuses everyone as if
//! they sent none (gate standard, section 4.6).

mod common;

use common::{Gateway, PROJECT_ID, client, spawn_upstream};
use serde_json::{Value, json};
use wiremock::matchers::{method, path};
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
