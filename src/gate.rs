//! One project's gate: its policy, the upstream it protects, and the decision for each request
//! (gate standard, section 2).

use std::net::SocketAddr;
use std::sync::Arc;

use axum::body::Body;
use axum::response::{IntoResponse, Response};
use http::header::{HeaderName, HeaderValue, SET_COOKIE, WWW_AUTHENTICATE};
use http::{Request, StatusCode};
use policy::Compiled;
use policy::eval::{Decision, Outcome};
use tracing::Instrument;

use crate::auth::{ForwardAuth, Identified};
use crate::config::NoPolicy;
use crate::counters::{ClaimGuard, CounterStore, TicketStore};
use crate::error::error_response;
use crate::eval;
use crate::pages::Pages;
use crate::policy::PolicyHandle;
use crate::proxy::{Upstream, UpstreamError};
use crate::ticket;
use crate::x402::{self, Charge, ChargeContext, FacilitatorClient};

/// The header that tells the upstream which caller the auth service identified. The gateway
/// removes any copy a client sends, so the upstream can trust it.
pub const CALLER_HEADER: HeaderName = HeaderName::from_static("x-radius-caller");

pub struct Gate {
    pub policy: Arc<PolicyHandle>,
    /// The seller's auth service, the gateway's identify hook; none when it isn't configured.
    pub auth: Option<Arc<ForwardAuth>>,
    pub upstream: Upstream,
    pub counters: Arc<dyn CounterStore>,
    pub claims: Arc<dyn ClaimGuard>,
    pub tickets: Arc<dyn TicketStore>,
    pub no_policy: NoPolicy,
    pub facilitator: Arc<FacilitatorClient>,
    pub pages: Arc<Pages>,
    pub payments: PaymentSettings,
}

/// The gate's side of a payment (gate standard, section 6).
#[derive(Debug, Clone)]
pub struct PaymentSettings {
    pub public_url: Option<String>,
    pub max_timeout_seconds: u32,
    pub paid_body_limit: usize,
    pub claim_ttl: std::time::Duration,
    pub brand: Option<String>,
    pub brand_url: Option<String>,
    pub ticket_ttl: std::time::Duration,
}

impl Gate {
    /// Decides and answers one request.
    pub async fn handle(&self, request: Request<Body>, peer: SocketAddr) -> Response {
        let span = tracing::info_span!(
            "request",
            method = %request.method(),
            policy.version = tracing::field::Empty,
            rule = tracing::field::Empty,
            decision = tracing::field::Empty,
            limited = tracing::field::Empty,
            status = tracing::field::Empty,
        );
        async {
            let response = self.decide_and_respond(request, peer).await;
            tracing::Span::current().record("status", response.status().as_u16());
            tracing::info!("handled");
            response
        }
        .instrument(span)
        .await
    }

    async fn decide_and_respond(&self, request: Request<Body>, peer: SocketAddr) -> Response {
        let span = tracing::Span::current();
        let mut request = request;
        request.headers_mut().remove(CALLER_HEADER);
        // A ticket from the payment page delivers a purchase already settled: once, for the
        // exact method and URL it was issued for, without the policy counting the request again.
        if let Some(id) = ticket::take_from_request(request.headers_mut()) {
            let method = ticket::normalized_method(request.method());
            let path_and_query = request
                .uri()
                .path_and_query()
                .map_or("/", |pq| pq.as_str())
                .to_owned();
            let bound = self
                .tickets
                .peek(&id)
                .await
                .ok()
                .flatten()
                .is_some_and(|ticket| {
                    ticket.method == method && ticket.path_and_query == path_and_query
                });
            if bound && let Ok(Some(ticket)) = self.tickets.redeem(&id).await {
                span.record("rule", ticket.rule.as_deref().unwrap_or("none"));
                span.record("decision", "ticket");
                let cookie_path = ticket::cookie_path(request.uri().path()).to_owned();
                let secure = x402::public_https(&request, self.payments.public_url.as_deref());
                return match self.upstream.forward(request, peer).await {
                    Ok(response) => {
                        let mut response = response.map(Body::new).into_response();
                        response
                            .headers_mut()
                            .append(SET_COOKIE, ticket::clear_cookie(&cookie_path, secure));
                        response
                    }
                    Err(error) => {
                        // Nothing was delivered, so the ticket is good again.
                        if let Err(store) = self
                            .tickets
                            .issue(&id, ticket, self.payments.ticket_ttl)
                            .await
                        {
                            tracing::error!(error = %store, "ticket couldn't be restored");
                        }
                        upstream_failed(error)
                    }
                };
            }
            // An unknown, used or mismatched ticket: the policy decides as usual.
        }
        let Some(loaded) = self.policy.load() else {
            // No policy was ever loaded: `failure.no_policy`, from our configuration.
            span.record("rule", "none");
            return match self.no_policy {
                NoPolicy::Allow => {
                    span.record("decision", "allow");
                    self.forward(request, peer).await
                }
                NoPolicy::Deny => {
                    span.record("decision", "deny:policy_unavailable");
                    error_response(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "policy_unavailable",
                        "the policy isn't available yet",
                    )
                }
            };
        };
        let compiled = &loaded.compiled;
        span.record("policy.version", compiled.version);

        let mut described = eval::describe(&request, compiled, peer);
        if eval::ambiguous_path(compiled, &described) {
            span.record("decision", "deny:ambiguous_path");
            return error_response(
                StatusCode::BAD_REQUEST,
                "ambiguous_path",
                "the path's percent-encoding changes which rule applies; send it decoded",
            );
        }
        if let Some(auth) = &self.auth
            && let Some(refusal) = identify(auth, compiled, &mut request, &mut described).await
        {
            return refusal;
        }
        let decision = eval::evaluate(compiled, &described, self.counters.as_ref()).await;
        span.record("rule", decision.rule.as_deref().unwrap_or("none"));
        span.record(
            "limited",
            matches!(&decision.outcome, Outcome::Deny { code, .. } if code == "rate_limited"),
        );

        match &decision.outcome {
            Outcome::Allow => {
                span.record("decision", "allow");
                with_headers(self.forward(request, peer).await, &decision)
            }
            Outcome::Deny { status, code } => {
                span.record("decision", format!("deny:{code}").as_str());
                denied(*status, code, &decision, compiled)
            }
            Outcome::PaymentRequired {
                description,
                accepts,
                ..
            } => {
                let charge = Charge {
                    rule: decision.rule.as_deref(),
                    description,
                    accepts,
                };
                let context = ChargeContext {
                    facilitator: &self.facilitator,
                    claims: &self.claims,
                    claim_ttl: self.payments.claim_ttl,
                    paid_body_limit: self.payments.paid_body_limit,
                    upstream_timeout: self.upstream.timeout(),
                    max_timeout_seconds: self.payments.max_timeout_seconds,
                    public_url: self.payments.public_url.as_deref(),
                    pages: &self.pages,
                    brand: self.payments.brand.as_deref(),
                    brand_url: self.payments.brand_url.as_deref(),
                    tickets: &self.tickets,
                    ticket_ttl: self.payments.ticket_ttl,
                };
                let (response, outcome) = x402::charge(&context, &charge, request, |request| {
                    self.forward(request, peer)
                })
                .await;
                span.record("decision", outcome.label());
                with_headers(response, &decision)
            }
        }
    }

    /// Forwards a request as the policy allowed it, streaming the upstream's response.
    pub async fn forward(&self, request: Request<Body>, peer: SocketAddr) -> Response {
        match self.upstream.forward(request, peer).await {
            Ok(response) => response.map(Body::new).into_response(),
            Err(error) => upstream_failed(error),
        }
    }
}

/// Asks the auth service about the request's key, if it carries one where the policy says keys
/// go. An accepted key makes the request's caller and is passed to the upstream in
/// [`CALLER_HEADER`]; a refused one, or no answer, is the response.
async fn identify(
    auth: &ForwardAuth,
    compiled: &Compiled,
    request: &mut Request<Body>,
    described: &mut policy::eval::Request,
) -> Option<Response> {
    let headers = request.headers();
    let credential = policy::eval::credential(compiled, |name| {
        headers.get(name).and_then(|value| value.to_str().ok())
    })?;
    let source = compiled.defaults.caller.as_ref()?;
    let value = headers
        .get(source.header.as_str())?
        .to_str()
        .ok()?
        .to_owned();
    let span = tracing::Span::current();
    match auth.identify(&credential, &source.header, &value).await {
        Ok(Identified::Caller(id)) => {
            let Ok(header) = HeaderValue::from_str(&id) else {
                return Some(auth_unavailable(&"the caller ID isn't a header value"));
            };
            request.headers_mut().insert(CALLER_HEADER, header);
            described.caller = Some(policy::eval::Caller { id });
            None
        }
        Ok(Identified::Refused) => {
            span.record("rule", "none");
            span.record("decision", "deny:invalid_credentials");
            let mut response = error_response(
                StatusCode::UNAUTHORIZED,
                "invalid_credentials",
                "the credential wasn't accepted",
            );
            if let Some(challenge) = challenge(compiled, Some("invalid_token")) {
                response.headers_mut().insert(WWW_AUTHENTICATE, challenge);
            }
            Some(response)
        }
        Err(error) => Some(auth_unavailable(&error)),
    }
}

fn auth_unavailable(error: &dyn std::fmt::Display) -> Response {
    tracing::warn!(error = %error, "the auth service couldn't check a key");
    let span = tracing::Span::current();
    span.record("rule", "none");
    span.record("decision", "deny:auth_unavailable");
    error_response(
        StatusCode::SERVICE_UNAVAILABLE,
        "auth_unavailable",
        "the API key couldn't be checked; try again",
    )
}

/// Adds the decision's headers (`RateLimit-*`, `Retry-After`) to a response.
pub fn with_headers(mut response: Response, decision: &Decision) -> Response {
    for (name, value) in &decision.headers {
        if let (Ok(name), Ok(value)) = (
            HeaderName::from_bytes(name.as_bytes()),
            HeaderValue::from_str(value),
        ) {
            response.headers_mut().insert(name, value);
        }
    }
    response
}

fn denied(status: u16, code: &str, decision: &Decision, compiled: &Compiled) -> Response {
    let status = StatusCode::from_u16(status).unwrap_or(StatusCode::FORBIDDEN);
    let message = match code {
        "rate_limited" => "rate limit exceeded".to_owned(),
        "key_required" => "this request needs an API key".to_owned(),
        "no_matching_rule" => "no policy rule matches this request".to_owned(),
        _ => match &decision.rule {
            Some(rule) => format!("denied by policy rule {rule:?}"),
            None => "denied by policy".to_owned(),
        },
    };
    let mut response = with_headers(error_response(status, code, &message), decision);
    // The policy's `_key_required` rules: say which scheme the key goes with (standard, 4.6).
    if code == "key_required"
        && let Some(challenge) = challenge(compiled, None)
    {
        response.headers_mut().insert(WWW_AUTHENTICATE, challenge);
    }
    response
}

/// A `WWW-Authenticate` challenge for the policy's credential scheme (`Bearer`, with an
/// `error` parameter when given), or none for a policy without one.
pub fn challenge(compiled: &Compiled, error: Option<&str>) -> Option<HeaderValue> {
    let scheme = compiled.defaults.caller.as_ref()?.scheme.as_deref()?;
    let mut name = scheme.to_owned();
    if let Some(first) = name.get_mut(..1) {
        first.make_ascii_uppercase();
    }
    let value = match error {
        Some(error) => format!("{name} error=\"{error}\""),
        None => name,
    };
    HeaderValue::from_str(&value).ok()
}

pub fn upstream_failed(error: UpstreamError) -> Response {
    tracing::warn!(error = %error, "upstream request failed");
    match error {
        UpstreamError::Timeout(_) => error_response(
            StatusCode::GATEWAY_TIMEOUT,
            "upstream_timeout",
            "the upstream didn't answer in time",
        ),
        UpstreamError::Connect(_) | UpstreamError::Request(_) => error_response(
            StatusCode::BAD_GATEWAY,
            "upstream_unavailable",
            "the upstream couldn't be reached",
        ),
    }
}
