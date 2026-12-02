//! Payment events: what each paid request reports to the events service.

mod common;

use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use common::{Gateway, PROJECT_ID, client, spawn_upstream};
use radius_gateway::events::{Kind, PaymentEvent, event_id};
use radius_gateway::x402::claim::payment_id;
use serde_json::{Value, json};
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, Request, Respond, ResponseTemplate};

const SBC: &str = "0x33ad9e4BD16B69B5BFdED37D8B5D9fF9aba014Fb";
const PAY_TO: &str = "0x4373dD700774F8C3f649AC58B7EDCC112785Fe6e";
const PAYER: &str = "0x857b06519E91e3A54538791bDbb0E22373e36b66";
const TX: &str = "0x5c1e0f3a9b7d2c4e6f8a0b1c3d5e7f9a2b4c6d8e0f1a3b5c7d9e2f4a6b8c0d1e";

fn charge(id: &str, matcher: Value, facilitator: &str) -> Value {
    json!({
        "uid": uuid::Uuid::new_v4(),
        "id": id,
        "match": matcher,
        "action": {
            "type": "charge",
            "price": "0.01",
            "description": "Per call",
            "accepts": [{
                "scheme": "exact",
                "network": "eip155:72344",
                "asset": SBC,
                "decimals": 6,
                "amount": "10000",
                "pay_to": PAY_TO,
                "facilitator": facilitator
            }]
        }
    })
}

fn policy(rules: Vec<Value>) -> Value {
    json!({
        "schema": "radius.policy/0.1",
        "version": 3,
        "project_id": PROJECT_ID,
        "generated_at": "2026-11-10T14:16:13Z",
        "mode": "test",
        "defaults": {
            "unmatched": "allow",
            "failure": { "counter_error": "within", "no_policy": "allow" },
            "client_ip": "remote_addr",
            "headers": { "ratelimit": true, "retry_after": true }
        },
        "rules": rules
    })
}

/// A policy charging for the `paid` endpoint, `/paid/*`.
fn endpoint_charge(facilitator: &str) -> Vec<Value> {
    vec![charge(
        "paid/charge",
        json!({ "endpoint": { "slug": "paid", "methods": [], "path": "/paid/*" } }),
        facilitator,
    )]
}

/// A top-level charge (no endpoint) before the `paid` endpoint's own rule.
fn top_level_charge(facilitator: &str) -> Vec<Value> {
    vec![
        charge("charge", json!({}), facilitator),
        json!({
            "uid": uuid::Uuid::new_v4(),
            "id": "paid/free",
            "match": { "endpoint": { "slug": "paid", "methods": ["GET"], "path": "/paid/*" } },
            "action": { "type": "allow" }
        }),
    ]
}

/// The events service: takes every event.
struct TakeAll;

impl Respond for TakeAll {
    fn respond(&self, request: &Request) -> ResponseTemplate {
        let events: Vec<Value> = serde_json::from_slice(&request.body).unwrap();
        let results: Vec<_> = events
            .iter()
            .map(|event| json!({ "id": event["id"], "status": "accepted" }))
            .collect();
        ResponseTemplate::new(200).set_body_json(json!({ "results": results }))
    }
}

struct World {
    upstream: std::net::SocketAddr,
    platform: MockServer,
    facilitator: MockServer,
    events: MockServer,
}

impl World {
    async fn start(rules: impl FnOnce(&str) -> Vec<Value>) -> Self {
        let upstream = spawn_upstream().await;
        let platform = MockServer::start().await;
        let facilitator = MockServer::start().await;
        let events = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path(format!(
                "/organizations/org_test/projects/{PROJECT_ID}/policy/compiled"
            )))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("etag", "\"3\"")
                    .set_body_json(policy(rules(&facilitator.uri()))),
            )
            .mount(&platform)
            .await;
        Mock::given(method("POST"))
            .and(path(format!(
                "/organizations/org_test/projects/{PROJECT_ID}/events"
            )))
            .respond_with(TakeAll)
            .mount(&events)
            .await;
        Mock::given(method("POST"))
            .and(path("/verify"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(json!({ "isValid": true, "payer": PAYER })),
            )
            .mount(&facilitator)
            .await;
        Self {
            upstream,
            platform,
            facilitator,
            events,
        }
    }

    async fn settle_answers(&self, status: u16, body: Value) {
        Mock::given(method("POST"))
            .and(path("/settle"))
            .respond_with(ResponseTemplate::new(status).set_body_json(body))
            .mount(&self.facilitator)
            .await;
    }

    /// The gateway, reporting events unless `reporting` is false.
    async fn gateway(&self, reporting: bool) -> Gateway {
        let events = self.events.uri();
        let mut args = vec!["--public-url", "https://api.example.com"];
        if reporting {
            args.extend(["--events-url", events.as_str()]);
        }
        Gateway::spawn(
            &format!("http://{}", self.upstream),
            &self.platform.uri(),
            &args,
        )
        .await
    }

    /// The events received once `count` have arrived, or what arrived within 5 s.
    async fn reported(&self, count: usize) -> Vec<PaymentEvent> {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        loop {
            let events: Vec<PaymentEvent> = self
                .events
                .received_requests()
                .await
                .unwrap()
                .iter()
                .flat_map(|request| {
                    serde_json::from_slice::<Vec<PaymentEvent>>(&request.body).unwrap()
                })
                .collect();
            if events.len() >= count || tokio::time::Instant::now() >= deadline {
                return events;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    /// Asserts nothing was reported, giving the sender a moment to have sent anything queued.
    async fn reported_nothing(&self, what: &str) {
        tokio::time::sleep(Duration::from_millis(300)).await;
        let requests = self.events.received_requests().await.unwrap();
        assert!(requests.is_empty(), "{what}: {} requests", requests.len());
    }
}

fn payload(nonce: &str) -> Value {
    json!({
        "x402Version": 2,
        "accepted": {
            "scheme": "exact",
            "network": "eip155:72344",
            "amount": "10000",
            "asset": SBC,
            "payTo": PAY_TO,
            "maxTimeoutSeconds": 60,
            "extra": { "assetTransferMethod": "eip3009", "name": "Stable Coin", "version": "1" }
        },
        "payload": {
            "signature": "0xsig",
            "authorization": {
                "from": PAYER,
                "to": PAY_TO,
                "value": "10000",
                "validAfter": "1760000000",
                "validBefore": "1760000600",
                "nonce": nonce
            }
        }
    })
}

/// Pays for `path` and returns the response and the payment's key.
async fn pay(gateway: &Gateway, path: &str, nonce: &str) -> (reqwest::Response, String) {
    let payment = payload(nonce);
    let header = STANDARD.encode(serde_json::to_vec(&payment).unwrap());
    let response = client()
        .get(gateway.url(path))
        .header("payment-signature", &header)
        .send()
        .await
        .unwrap();
    (response, payment_id(&payment, &header))
}

fn types(events: &[PaymentEvent]) -> Vec<&str> {
    events
        .iter()
        .map(|event| event.event_type.rsplit('.').nth(1).unwrap())
        .collect()
}

fn failed(reason: &str, transaction: &str) -> Value {
    json!({
        "success": false,
        "errorReason": reason,
        "transaction": transaction,
        "network": "eip155:72344",
        "payer": PAYER
    })
}

#[tokio::test]
async fn reports_accepted_and_settled_with_what_was_paid_for() {
    let world = World::start(endpoint_charge).await;
    world
        .settle_answers(
            200,
            json!({ "success": true, "transaction": TX, "network": "eip155:72344", "payer": PAYER }),
        )
        .await;
    let gateway = world.gateway(true).await;
    let (response, key) = pay(&gateway, "/paid/report", "0x01").await;
    assert_eq!(response.status(), 200);

    let events = world.reported(2).await;
    assert_eq!(types(&events), ["accepted", "settled"]);
    let (accepted, settled) = (&events[0], &events[1]);
    assert_eq!(accepted.subject, key);
    assert_eq!(settled.subject, key);
    assert_eq!(accepted.id, event_id(&key, Kind::Accepted));
    assert_eq!(settled.id, event_id(&key, Kind::Settled));
    assert_eq!(accepted.source, "/radius-gateway");
    let data = serde_json::to_value(&accepted.data).unwrap();
    assert_eq!(
        data,
        json!({
            "endpoint_slug": "paid",
            "rule_id": "paid/charge",
            "policy_version": 3,
            "route": "/paid/*",
            "method": "GET",
            "scheme": "exact",
            "network": "eip155:72344",
            "asset": SBC,
            "amount": "10000",
            "payer": PAYER,
            "pay_to": PAY_TO
        })
    );
    assert_eq!(settled.data.tx_hash.as_deref(), Some(TX));

    let request = &world.events.received_requests().await.unwrap()[0];
    assert_eq!(request.headers["authorization"], "Bearer sk_test_key");
    assert!(
        request.headers["user-agent"]
            .to_str()
            .unwrap()
            .starts_with("radius-gateway/")
    );
}

#[tokio::test]
async fn reports_a_refused_settlement_as_failed() {
    for (case, answer, tx_hash) in [
        ("a refusal", failed("insufficient_funds", ""), None),
        (
            "a reverted transaction",
            failed("invalid_transaction_state", TX),
            Some(TX),
        ),
    ] {
        let world = World::start(endpoint_charge).await;
        world.settle_answers(200, answer.clone()).await;
        let gateway = world.gateway(true).await;
        let (response, _) = pay(&gateway, "/paid/x", "0x02").await;
        assert_eq!(response.status(), 402, "{case}");
        let events = world.reported(2).await;
        assert_eq!(types(&events), ["accepted", "failed"], "{case}");
        assert_eq!(
            events[1].data.failure_reason.as_deref(),
            answer["errorReason"].as_str(),
            "{case}"
        );
        assert_eq!(events[1].data.tx_hash.as_deref(), tx_hash, "{case}");
    }
}

#[tokio::test]
async fn reports_only_accepted_when_the_outcome_is_unknown_or_another_copys() {
    for (case, status, answer) in [
        ("settlement_pending", 200, failed("settlement_pending", TX)),
        (
            "a failure naming a transaction",
            200,
            failed("receipt_timeout", TX),
        ),
        ("no verdict from /settle", 500, json!({ "error": "down" })),
        ("already_settled", 200, failed("already_settled", "")),
        (
            "another copy in flight",
            200,
            failed("Settlement in progress", ""),
        ),
        (
            "another copy's transaction spent the nonce",
            200,
            failed("Authorization nonce already used", ""),
        ),
    ] {
        let world = World::start(endpoint_charge).await;
        world.settle_answers(status, answer).await;
        let gateway = world.gateway(true).await;
        let (response, key) = pay(&gateway, "/paid/x", "0x03").await;
        assert!(
            response.status() == 503 || response.status() == 402,
            "{case}: {}",
            response.status()
        );
        world.reported(1).await;
        // A moment longer, so an outcome sent after it would be here too.
        tokio::time::sleep(Duration::from_millis(200)).await;
        let events = world.reported(0).await;
        assert_eq!(types(&events), ["accepted"], "{case}");
        assert_eq!(events[0].subject, key, "{case}");
    }
}

#[tokio::test]
async fn reports_nothing_when_nothing_was_charged() {
    let world = World::start(endpoint_charge).await;
    let gateway = world.gateway(true).await;

    // No payment: a challenge.
    let challenge = client().get(gateway.url("/paid/x")).send().await.unwrap();
    assert_eq!(challenge.status(), 402);

    // A paid request the upstream fails isn't charged.
    let payment = payload("0x04");
    let header = STANDARD.encode(serde_json::to_vec(&payment).unwrap());
    let failed = client()
        .get(gateway.url("/paid/x"))
        .header("payment-signature", &header)
        .header("x-echo-status", "500")
        .send()
        .await
        .unwrap();
    assert_eq!(failed.status(), 500);
    world
        .reported_nothing("a challenge and an upstream failure")
        .await;
}

#[tokio::test]
async fn attributes_a_top_level_charge_to_the_endpoint_the_request_falls_under() {
    let world = World::start(top_level_charge).await;
    world
        .settle_answers(
            200,
            json!({ "success": true, "transaction": TX, "network": "eip155:72344", "payer": PAYER }),
        )
        .await;
    let gateway = world.gateway(true).await;
    let (response, _) = pay(&gateway, "/paid/report", "0x05").await;
    assert_eq!(response.status(), 200);
    let events = world.reported(2).await;
    assert_eq!(types(&events), ["accepted", "settled"]);
    assert_eq!(events[0].data.endpoint_slug, "paid");
    assert_eq!(events[0].data.route, "/paid/*");
    assert_eq!(events[0].data.rule_id.as_deref(), Some("charge"));
}

#[tokio::test]
async fn reports_nothing_for_a_charge_no_endpoint_covers() {
    let world = World::start(top_level_charge).await;
    world
        .settle_answers(
            200,
            json!({ "success": true, "transaction": TX, "network": "eip155:72344", "payer": PAYER }),
        )
        .await;
    let gateway = world.gateway(true).await;
    let (response, _) = pay(&gateway, "/elsewhere", "0x06").await;
    assert_eq!(response.status(), 200);
    world
        .reported_nothing("a charge outside every endpoint")
        .await;
}

#[tokio::test]
async fn is_off_without_events_url() {
    let world = World::start(endpoint_charge).await;
    world
        .settle_answers(
            200,
            json!({ "success": true, "transaction": TX, "network": "eip155:72344", "payer": PAYER }),
        )
        .await;
    let gateway = world.gateway(false).await;
    let (response, _) = pay(&gateway, "/paid/x", "0x07").await;
    assert_eq!(response.status(), 200);
    world.reported_nothing("no --events-url").await;
}
