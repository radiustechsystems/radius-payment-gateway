//! Forward auth: the gateway's identify hook (gate standard, section 4.6). For a request whose
//! policy says where keys go (`defaults.caller`) and that carries one, the gateway asks the
//! seller's auth service, at a URL from its own configuration, whether the key is good, as
//! nginx's `auth_request` and Envoy's `ext_authz` do. Keys never leave the seller's side.
//!
//! The service gets a `GET` with the request's credential header as the caller sent it. Its
//! answer:
//!
//! - `2xx`: a key it accepts. The caller ID is the `--auth-caller-header` response header, or,
//!   without one, a hash of the key, so `key: caller` limits still count per key.
//! - `401` or `403`: a key it refuses. The gateway answers `401 invalid_credentials`.
//! - Anything else, or no answer in time: the gateway answers `503 auth_unavailable`, so a
//!   keyholder is neither charged nor let through on a guess.
//!
//! Accepted and refused keys are cached for `--auth-cache-ttl`, by the key's SHA-256.

use std::sync::Arc;
use std::time::{Duration, Instant};

use dashmap::DashMap;
use http::HeaderName;
use sha2::{Digest, Sha256};

/// How many keys the cache holds. Past it, expired entries are dropped, and if it's still full
/// the answer isn't cached.
const CACHE_MAX: usize = 10_000;

/// The longest caller ID taken from the service; longer ones are refused as a misconfiguration.
const MAX_CALLER_ID: usize = 256;

/// What the auth service said about a key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Identified {
    /// A key it accepted, and the caller's ID.
    Caller(String),
    /// A key it refused.
    Refused,
}

#[derive(Debug, thiserror::Error)]
pub enum AuthError {
    #[error("the auth service didn't answer: {0}")]
    Request(#[from] reqwest::Error),
    #[error("the auth service answered {0}")]
    Status(u16),
    #[error("the auth service's caller ID isn't usable")]
    CallerId,
}

pub struct ForwardAuth {
    url: String,
    caller_header: HeaderName,
    cache_ttl: Duration,
    http: reqwest::Client,
    cache: DashMap<[u8; 32], (Identified, Instant)>,
}

impl ForwardAuth {
    pub fn new(
        url: String,
        caller_header: HeaderName,
        timeout: Duration,
        cache_ttl: Duration,
    ) -> anyhow::Result<Arc<Self>> {
        // A redirect would send the key wherever it points: answered as no verdict instead.
        let http = reqwest::Client::builder()
            .timeout(timeout)
            .redirect(reqwest::redirect::Policy::none())
            .user_agent(concat!("radius-gateway/", env!("CARGO_PKG_VERSION")))
            .build()?;
        Ok(Arc::new(Self {
            url,
            caller_header,
            cache_ttl,
            http,
            cache: DashMap::new(),
        }))
    }

    /// Asks the auth service about `credential`, sent as `header: value` (the caller's header,
    /// unchanged), or answers from the cache.
    pub async fn identify(
        &self,
        credential: &str,
        header: &str,
        value: &str,
    ) -> Result<Identified, AuthError> {
        let digest: [u8; 32] = Sha256::digest(credential.as_bytes()).into();
        if let Some(entry) = self.cache.get(&digest)
            && entry.1 > Instant::now()
        {
            return Ok(entry.0.clone());
        }
        let response = self
            .http
            .get(&self.url)
            .header(header, value)
            .send()
            .await?;
        let status = response.status();
        let identified = if status.is_success() {
            let id = match response.headers().get(&self.caller_header) {
                Some(id) => id
                    .to_str()
                    .ok()
                    .map(str::trim)
                    .filter(|id| !id.is_empty() && id.len() <= MAX_CALLER_ID)
                    .ok_or(AuthError::CallerId)?
                    .to_owned(),
                None => format!("key:{}", hex(&digest[..8])),
            };
            Identified::Caller(id)
        } else if status == 401 || status == 403 {
            Identified::Refused
        } else {
            return Err(AuthError::Status(status.as_u16()));
        };
        self.remember(digest, &identified);
        Ok(identified)
    }

    fn remember(&self, digest: [u8; 32], identified: &Identified) {
        if self.cache_ttl.is_zero() {
            return;
        }
        let now = Instant::now();
        if self.cache.len() >= CACHE_MAX {
            self.cache.retain(|_, (_, expires)| *expires > now);
            if self.cache.len() >= CACHE_MAX {
                return;
            }
        }
        self.cache
            .insert(digest, (identified.clone(), now + self.cache_ttl));
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}
