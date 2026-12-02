//! Payment events: what a paid request did, reported to the Radius Platform's events service so
//! the seller's earnings show in the Merchant Console. The same events, ids and payment keys as
//! the platform SDK (`@radiustech/platform-sdk`), so a payment reports the same way whichever gate
//! takes it.
//!
//! A request hands its events to [`EventSender::send`], which never waits: they go on a bounded
//! queue that a background task sends in batches, with retries. Reporting never delays or fails a
//! request.

use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime};

use http::StatusCode;
use http::header::{ACCEPT, AUTHORIZATION, RETRY_AFTER};
use serde::{Deserialize, Serialize};
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;
use uuid::{Uuid, uuid};

use crate::config::Secret;

/// The CloudEvents `source` the gateway reports as. Its version is in `User-Agent`.
pub const SOURCE: &str = "/radius-gateway";

/// UUIDv5's namespace for payment event ids, the platform SDK's, so both gates give one event one
/// id.
const EVENT_ID_NAMESPACE: Uuid = uuid!("6f1b8e2a-4c3d-4b7e-9a21-5d0c8f3e7b14");

/// The most events the events service takes in one request.
const MAX_BATCH: usize = 100;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Accepted,
    Settled,
    Failed,
}

impl Kind {
    pub fn event_type(self) -> &'static str {
        match self {
            Self::Accepted => "xyz.radiustech.payment.accepted.v1",
            Self::Settled => "xyz.radiustech.payment.settled.v1",
            Self::Failed => "xyz.radiustech.payment.failed.v1",
        }
    }
}

/// A payment event's id: UUIDv5 over its payment key and type. The events service records each
/// id once, so the same event sent twice is counted once.
pub fn event_id(payment_key: &str, kind: Kind) -> Uuid {
    Uuid::new_v5(
        &EVENT_ID_NAMESPACE,
        format!("{payment_key}:{}", kind.event_type()).as_bytes(),
    )
}

/// A payment event's `data`, as the events service reads it. Amounts are base-unit strings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EventData {
    pub endpoint_slug: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_version: Option<u64>,
    pub route: String,
    pub method: String,
    pub scheme: String,
    pub network: String,
    pub asset: String,
    pub amount: String,
    pub payer: String,
    pub pay_to: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tx_hash: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failure_reason: Option<String>,
}

/// A payment event as sent: a CloudEvent in structured mode.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PaymentEvent {
    pub specversion: String,
    pub id: Uuid,
    #[serde(rename = "type")]
    pub event_type: String,
    pub source: String,
    /// The payment key (`x402::claim::payment_id`), the same for every event of one payment.
    pub subject: String,
    pub time: String,
    pub datacontenttype: String,
    pub data: EventData,
}

impl PaymentEvent {
    pub fn new(kind: Kind, payment_key: &str, time: SystemTime, data: EventData) -> Self {
        Self {
            specversion: "1.0".to_owned(),
            id: event_id(payment_key, kind),
            event_type: kind.event_type().to_owned(),
            source: SOURCE.to_owned(),
            subject: payment_key.to_owned(),
            time: humantime::format_rfc3339_millis(time).to_string(),
            datacontenttype: "application/json".to_owned(),
            data,
        }
    }
}

/// How the sender reaches the events service, and how hard it tries.
#[derive(Debug, Clone)]
pub struct EventSettings {
    /// The events service's URL, e.g. `https://events.api.radiustech.xyz`.
    pub url: String,
    /// The project's connector key, or an organization API key with `events:write`.
    pub key: Secret,
    pub organization_id: String,
    pub project_id: Uuid,
    /// Each attempt's timeout.
    pub timeout: Duration,
    /// How long all of a batch's attempts may take.
    pub deadline: Duration,
    pub attempts: u32,
    pub base_delay: Duration,
    pub max_delay: Duration,
    /// Events waiting to be sent; beyond it new events are dropped.
    pub queue: usize,
}

impl EventSettings {
    /// The SDK's retry settings: 5 s per attempt, 5 attempts within 25 s, backoff from 200 ms to 5 s.
    pub fn new(url: String, key: Secret, organization_id: String, project_id: Uuid) -> Self {
        Self {
            url,
            key,
            organization_id,
            project_id,
            timeout: Duration::from_secs(5),
            deadline: Duration::from_secs(25),
            attempts: 5,
            base_delay: Duration::from_millis(200),
            max_delay: Duration::from_secs(5),
            queue: 10_000,
        }
    }
}

/// Sends payment events to the events service from a background task. Never fails a caller: what
/// can't be delivered is logged.
pub struct EventSender {
    queue: mpsc::Sender<PaymentEvent>,
    stop: watch::Sender<bool>,
    worker: Mutex<Option<JoinHandle<()>>>,
}

impl EventSender {
    /// Starts the background task that sends what [`send`](Self::send) queues.
    pub fn spawn(settings: EventSettings) -> anyhow::Result<Self> {
        let http = reqwest::Client::builder()
            .timeout(settings.timeout)
            .redirect(reqwest::redirect::Policy::none())
            .user_agent(concat!("radius-gateway/", env!("CARGO_PKG_VERSION")))
            .build()?;
        let url = format!(
            "{}/organizations/{}/projects/{}/events",
            settings.url.trim_end_matches('/'),
            settings.organization_id,
            settings.project_id
        );
        let (queue, received) = mpsc::channel(settings.queue.max(1));
        let (stop, stopped) = watch::channel(false);
        let worker = Worker {
            http,
            url,
            settings,
        };
        let handle = tokio::spawn(worker.run(received, stopped));
        Ok(Self {
            queue,
            stop,
            worker: Mutex::new(Some(handle)),
        })
    }

    /// Queues `events` to be sent, without waiting. With the queue full they're dropped.
    pub fn send(&self, events: Vec<PaymentEvent>) {
        let mut dropped = 0;
        for event in events {
            match self.queue.try_send(event) {
                Ok(()) => {}
                Err(mpsc::error::TrySendError::Full(_)) => dropped += 1,
                Err(mpsc::error::TrySendError::Closed(_)) => dropped += 1,
            }
        }
        if dropped > 0 {
            tracing::warn!(
                dropped,
                "payment events dropped: the queue to the events service is full or closed"
            );
        }
    }

    /// Sends what is queued and stops, waiting up to `wait`. Events queued after this are dropped.
    pub async fn shutdown(&self, wait: Duration) {
        let _ = self.stop.send(true);
        let handle = self
            .worker
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .take();
        if let Some(handle) = handle
            && tokio::time::timeout(wait, handle).await.is_err()
        {
            tracing::warn!(
                ?wait,
                "payment events still unsent at shutdown were dropped"
            );
        }
    }
}

struct Worker {
    http: reqwest::Client,
    url: String,
    settings: EventSettings,
}

/// One event's result, as the events service answers it.
#[derive(Debug, Deserialize)]
struct EventResult {
    #[serde(default)]
    id: Option<Uuid>,
    status: String,
    #[serde(default)]
    error: Option<EventError>,
}

#[derive(Debug, Deserialize)]
struct EventError {
    code: String,
    #[serde(default)]
    message: Option<String>,
}

#[derive(Debug, Deserialize)]
struct Answer {
    #[serde(default)]
    results: Vec<EventResult>,
}

enum Posted {
    Results(Vec<EventResult>),
    Failed {
        error: String,
        retryable: bool,
        retry_after: Option<Duration>,
    },
}

impl Worker {
    async fn run(
        self,
        mut received: mpsc::Receiver<PaymentEvent>,
        mut stopped: watch::Receiver<bool>,
    ) {
        loop {
            let first = tokio::select! {
                biased;
                event = received.recv() => event,
                _ = stopped.wait_for(|stop| *stop) => None,
            };
            let Some(first) = first else { break };
            let mut batch = vec![first];
            while batch.len() < MAX_BATCH {
                match received.try_recv() {
                    Ok(event) => batch.push(event),
                    Err(_) => break,
                }
            }
            self.deliver(batch).await;
        }
        // Stopping: send what's left, a batch at a time.
        received.close();
        let mut left = Vec::new();
        while let Ok(event) = received.try_recv() {
            left.push(event);
        }
        for batch in left.chunks(MAX_BATCH) {
            self.deliver(batch.to_vec()).await;
        }
    }

    /// Sends a batch, retrying what the events service didn't take, until it's all taken, the
    /// attempts run out or the deadline is near.
    async fn deliver(&self, batch: Vec<PaymentEvent>) {
        let settings = &self.settings;
        let deadline = Instant::now() + settings.deadline;
        let mut pending = batch;
        let mut last_error = "not sent".to_owned();
        for attempt in 1..=settings.attempts {
            let mut retry_after = None;
            match self.post(&pending).await {
                Ok(Posted::Results(results)) => {
                    pending = settle(pending, &results);
                    if pending.is_empty() {
                        return;
                    }
                    last_error = format!("{} events weren't taken yet", pending.len());
                }
                Ok(Posted::Failed {
                    error,
                    retryable,
                    retry_after: after,
                }) => {
                    last_error = error;
                    retry_after = after;
                    if !retryable {
                        break;
                    }
                }
                Err(error) => last_error = error,
            }
            if attempt == settings.attempts {
                break;
            }
            // Full jitter: a random wait up to the doubling backoff, or what Retry-After asks.
            let backoff = settings
                .base_delay
                .saturating_mul(2u32.saturating_pow(attempt - 1))
                .min(settings.max_delay);
            let wait = retry_after.unwrap_or_else(|| backoff.mul_f64(rand::random::<f64>()));
            if Instant::now() + wait >= deadline {
                break;
            }
            tokio::time::sleep(wait).await;
        }
        tracing::error!(
            events = pending.len(),
            error = %last_error,
            "payment events weren't delivered"
        );
    }

    async fn post(&self, events: &[PaymentEvent]) -> Result<Posted, String> {
        let response = self
            .http
            .post(&self.url)
            .header(
                AUTHORIZATION,
                format!("Bearer {}", self.settings.key.expose()),
            )
            .header(ACCEPT, "application/json")
            .json(events)
            .send()
            .await
            .map_err(|error| format!("POST events failed: {error}"))?;
        let status = response.status();
        if status.is_success() {
            let answer: Answer = response.json().await.unwrap_or(Answer { results: vec![] });
            return Ok(Posted::Results(answer.results));
        }
        let retry_after = response
            .headers()
            .get(RETRY_AFTER)
            .and_then(|value| value.to_str().ok())
            .and_then(parse_retry_after);
        let text = response.text().await.unwrap_or_default();
        let excerpt: String = text.chars().take(200).collect();
        // 408, 429 and 5xx may succeed later; any other 4xx (a bad key, a missing permission, a
        // malformed batch) won't, so it isn't retried.
        let retryable = status == StatusCode::REQUEST_TIMEOUT
            || status == StatusCode::TOO_MANY_REQUESTS
            || status.is_server_error();
        Ok(Posted::Failed {
            error: format!("POST events answered {status}: {excerpt}"),
            retryable,
            retry_after,
        })
    }
}

/// Logs rejections and returns the events to send again: those marked `retry`, and any the
/// answer doesn't mention.
fn settle(sent: Vec<PaymentEvent>, results: &[EventResult]) -> Vec<PaymentEvent> {
    let mut again = Vec::new();
    for (index, event) in sent.into_iter().enumerate() {
        let result = results
            .iter()
            .find(|result| result.id == Some(event.id))
            .or_else(|| results.get(index));
        match result.map(|result| result.status.as_str()) {
            Some("accepted") => {}
            Some("rejected") => {
                let error = result.and_then(|result| result.error.as_ref());
                tracing::error!(
                    id = %event.id,
                    event_type = event.event_type,
                    code = error.map_or("rejected", |error| error.code.as_str()),
                    message = error.and_then(|error| error.message.as_deref()).unwrap_or(""),
                    "the events service refused a payment event"
                );
            }
            _ => again.push(event),
        }
    }
    again
}

/// `Retry-After` as seconds or an HTTP date.
fn parse_retry_after(value: &str) -> Option<Duration> {
    let value = value.trim();
    if let Ok(seconds) = value.parse::<u64>() {
        return Some(Duration::from_secs(seconds));
    }
    let date = httpdate::parse_http_date(value).ok()?;
    Some(
        date.duration_since(SystemTime::now())
            .unwrap_or(Duration::ZERO),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, Request, Respond, ResponseTemplate};

    const KEY: &str = "abababababababababababababababababababababababababababababababab";
    const PROJECT: Uuid = uuid!("01a1c14b-cc9f-7033-92d3-bd51d003d97e");

    fn data() -> EventData {
        EventData {
            endpoint_slug: "paid".to_owned(),
            rule_id: Some("paid/charge".to_owned()),
            policy_version: Some(1),
            route: "/paid/*".to_owned(),
            method: "GET".to_owned(),
            scheme: "exact".to_owned(),
            network: "eip155:72344".to_owned(),
            asset: "0x33ad9e4bd16b69b5bfded37d8b5d9ff9aba014fb".to_owned(),
            amount: "10000".to_owned(),
            payer: "0x857b06519e91e3a54538791bdbb0e22373e36b66".to_owned(),
            pay_to: "0x4373dd700774f8c3f649ac58b7edcc112785fe6e".to_owned(),
            tx_hash: None,
            failure_reason: None,
        }
    }

    fn event(kind: Kind) -> PaymentEvent {
        PaymentEvent::new(kind, KEY, SystemTime::UNIX_EPOCH, data())
    }

    fn settings(server: &MockServer) -> EventSettings {
        EventSettings {
            timeout: Duration::from_millis(500),
            deadline: Duration::from_secs(5),
            base_delay: Duration::from_millis(1),
            max_delay: Duration::from_millis(5),
            ..EventSettings::new(
                server.uri(),
                "sk_test".parse().unwrap(),
                "org_test".to_owned(),
                PROJECT,
            )
        }
    }

    fn events_path() -> String {
        format!("/organizations/org_test/projects/{PROJECT}/events")
    }

    /// How the mock events service answers one POST.
    type Answer = Box<dyn Fn(&[PaymentEvent]) -> ResponseTemplate + Send + Sync>;

    /// Answers each POST with the next of `answers`, the last one repeating.
    struct Answers {
        answers: Vec<Answer>,
        calls: Arc<AtomicUsize>,
    }

    impl Respond for Answers {
        fn respond(&self, request: &Request) -> ResponseTemplate {
            let events: Vec<PaymentEvent> = serde_json::from_slice(&request.body).unwrap();
            let call = self.calls.fetch_add(1, Ordering::SeqCst);
            let answer = &self.answers[call.min(self.answers.len() - 1)];
            answer(&events)
        }
    }

    fn all(status: &'static str) -> impl Fn(&[PaymentEvent]) -> ResponseTemplate + Send + Sync {
        move |events| {
            let results: Vec<_> = events
                .iter()
                .map(|event| serde_json::json!({ "id": event.id, "status": status }))
                .collect();
            ResponseTemplate::new(200).set_body_json(serde_json::json!({ "results": results }))
        }
    }

    async fn serve(answers: Vec<Answer>) -> (MockServer, Arc<AtomicUsize>) {
        let server = MockServer::start().await;
        let calls = Arc::new(AtomicUsize::new(0));
        Mock::given(method("POST"))
            .and(path(events_path()))
            .respond_with(Answers {
                answers,
                calls: calls.clone(),
            })
            .mount(&server)
            .await;
        (server, calls)
    }

    async fn sent(server: &MockServer) -> Vec<Vec<PaymentEvent>> {
        server
            .received_requests()
            .await
            .unwrap()
            .iter()
            .map(|request| serde_json::from_slice(&request.body).unwrap())
            .collect()
    }

    #[test]
    fn ids_are_the_platform_sdks() {
        // The SDK's own vectors (packages/platform-sdk/test/events.test.ts), checked there against
        // Python's `uuid.uuid5`.
        assert_eq!(
            event_id(KEY, Kind::Accepted),
            uuid!("acd23690-b56c-5837-af97-33eb56c24a7e")
        );
        assert_eq!(
            event_id(KEY, Kind::Settled),
            uuid!("ec62103b-ab5f-5c8a-989c-899c5ad4dde0")
        );
    }

    #[test]
    fn an_event_is_a_structured_cloudevent() {
        let json = serde_json::to_value(event(Kind::Accepted)).unwrap();
        assert_eq!(json["specversion"], "1.0");
        assert_eq!(json["type"], "xyz.radiustech.payment.accepted.v1");
        assert_eq!(json["source"], "/radius-gateway");
        assert_eq!(json["subject"], KEY);
        assert_eq!(json["time"], "1970-01-01T00:00:00.000Z");
        assert_eq!(json["datacontenttype"], "application/json");
        assert_eq!(json["data"]["endpoint_slug"], "paid");
        assert!(json["data"].get("tx_hash").is_none());
    }

    #[tokio::test]
    async fn sends_a_batch_with_the_key_and_user_agent() {
        let (server, _) = serve(vec![Box::new(all("accepted"))]).await;
        let sender = EventSender::spawn(settings(&server)).unwrap();
        sender.send(vec![event(Kind::Accepted), event(Kind::Settled)]);
        sender.shutdown(Duration::from_secs(5)).await;
        let requests = server.received_requests().await.unwrap();
        assert_eq!(requests.len(), 1);
        let headers = &requests[0].headers;
        assert_eq!(headers["authorization"], "Bearer sk_test");
        assert!(
            headers["user-agent"]
                .to_str()
                .unwrap()
                .starts_with("radius-gateway/")
        );
        let batch = &sent(&server).await[0];
        assert_eq!(batch.len(), 2);
        assert_eq!(batch[1].event_type, "xyz.radiustech.payment.settled.v1");
    }

    #[tokio::test]
    async fn resends_only_what_is_marked_retry_and_drops_rejections() {
        let (server, calls) = serve(vec![
            Box::new(|events: &[PaymentEvent]| {
                ResponseTemplate::new(200).set_body_json(serde_json::json!({ "results": [
                    { "id": events[0].id, "status": "accepted" },
                    { "id": events[1].id, "status": "retry" },
                    { "id": events[2].id, "status": "rejected", "error": { "code": "unknown_wallet" } },
                ] }))
            }),
            Box::new(all("accepted")),
        ])
        .await;
        let sender = EventSender::spawn(settings(&server)).unwrap();
        let mut other = event(Kind::Failed);
        other.id = Uuid::new_v4();
        sender.send(vec![event(Kind::Accepted), event(Kind::Settled), other]);
        sender.shutdown(Duration::from_secs(5)).await;
        assert_eq!(calls.load(Ordering::SeqCst), 2);
        let second = &sent(&server).await[1];
        assert_eq!(second.len(), 1);
        assert_eq!(second[0].event_type, "xyz.radiustech.payment.settled.v1");
    }

    #[tokio::test]
    async fn retries_a_5xx_and_honours_retry_after() {
        let (server, calls) = serve(vec![
            Box::new(|_: &[PaymentEvent]| {
                ResponseTemplate::new(503).insert_header("retry-after", "0")
            }),
            Box::new(all("accepted")),
        ])
        .await;
        let sender = EventSender::spawn(settings(&server)).unwrap();
        sender.send(vec![event(Kind::Accepted)]);
        sender.shutdown(Duration::from_secs(5)).await;
        assert_eq!(calls.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn doesnt_retry_a_4xx() {
        let (server, calls) = serve(vec![Box::new(|_: &[PaymentEvent]| {
            ResponseTemplate::new(403)
        })])
        .await;
        let sender = EventSender::spawn(settings(&server)).unwrap();
        sender.send(vec![event(Kind::Accepted)]);
        sender.shutdown(Duration::from_secs(5)).await;
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn gives_up_after_its_attempts() {
        let (server, calls) = serve(vec![Box::new(|_: &[PaymentEvent]| {
            ResponseTemplate::new(500)
        })])
        .await;
        let sender = EventSender::spawn(settings(&server)).unwrap();
        sender.send(vec![event(Kind::Accepted)]);
        sender.shutdown(Duration::from_secs(5)).await;
        assert_eq!(calls.load(Ordering::SeqCst), 5);
    }

    #[tokio::test]
    async fn stops_retrying_before_the_deadline() {
        let (server, calls) = serve(vec![Box::new(|_: &[PaymentEvent]| {
            ResponseTemplate::new(503).insert_header("retry-after", "3600")
        })])
        .await;
        let sender = EventSender::spawn(settings(&server)).unwrap();
        sender.send(vec![event(Kind::Accepted)]);
        sender.shutdown(Duration::from_secs(5)).await;
        // A wait past the deadline isn't waited: one attempt, and the batch is given up.
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn splits_more_than_100_events_into_batches() {
        let (server, _) = serve(vec![Box::new(all("accepted"))]).await;
        let sender = EventSender::spawn(settings(&server)).unwrap();
        // Queued before the worker runs, so they're read as one backlog.
        let events = (0..150)
            .map(|n| {
                PaymentEvent::new(
                    Kind::Accepted,
                    &format!("{n:064x}"),
                    SystemTime::now(),
                    data(),
                )
            })
            .collect();
        sender.send(events);
        sender.shutdown(Duration::from_secs(5)).await;
        let sizes: Vec<_> = sent(&server).await.iter().map(Vec::len).collect();
        assert_eq!(sizes.iter().sum::<usize>(), 150);
        assert!(sizes.iter().all(|size| *size <= 100), "{sizes:?}");
    }

    #[test]
    fn reads_retry_after_as_seconds_or_a_date() {
        assert_eq!(parse_retry_after("2"), Some(Duration::from_secs(2)));
        assert_eq!(
            parse_retry_after("Thu, 01 Jan 1970 00:00:00 GMT"),
            Some(Duration::ZERO)
        );
        assert_eq!(parse_retry_after("soon"), None);
    }
}
