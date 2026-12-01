//! What each endpoint of a project costs, read from the compiled policy the gateway enforces, so
//! pricing.md can't disagree with what agents are charged.
//!
//! For each endpoint, [`offers`] walks the compiled rules in order, as [`crate::eval::select`]
//! does for a request to it. A more specific endpoint's rules are skipped: they only match
//! requests that endpoint governs (`GET /files/:id`'s charge matches `/files/x`, the sample for
//! `/files/*`, but never `/files/a/b`). A less specific endpoint's rules are walked like any
//! other, as the gate walks them: a document compiled since endpoints were ordered by specificity
//! ends an endpoint's rules with `<slug>/_unmatched` before them, and an older one still lets them
//! decide, so pricing.md agrees with what agents are charged either way. What each rule does:
//!
//! - a rule for every caller decides everyone the rules before it left over, and ends the walk:
//!   an x402 rule is the last price (a [`PriceTier`] for everyone), an allow or deny rule (or the
//!   defaults when no rule applies: `defaults.unmatched` never charges) is what everyone else gets
//!   ([`Listing::fallback`]);
//! - a rule for some verified agents (`agent`) before it is a tier: its charge, or that it's free
//!   or refused, for the agents it names. The tiers are listed in the gateway's order, and the
//!   first that matches a caller applies. A tier an earlier agent rule covers is dropped, as no
//!   request reaches it: the earlier rule names every value of each field the later one names,
//!   field by field (a request has one category and one signing origin, and a rule's fields must
//!   all hold, so a signed agent isn't covered by a category rule, or the other way round). An
//!   allow or deny tier that changes nothing the file says is dropped too;
//! - rules limited to some IP addresses (`ip_in`) are skipped: they decide only for those
//!   addresses. An endpoint that only charges some addresses is left out as
//!   [`LeftOutReason::OnlySomeIps`].
//!
//! An endpoint with at least one charge is listed. One without is left out: refused when everyone
//! else is, free otherwise.
//!
//! Nothing about the policy itself (versions, rule IDs, wallets) reaches the listings.

use domain::matching::{MethodMatch, PathPattern, Segment, cmp_specificity};
use domain::pricing::catalog;
use domain::pricing_md::{
    ApiKey, Charge, Fallback, Limit, Listing, Outcome, PaymentOption, PriceTier, QuotaKey,
    TipsListing,
};
use serde::Serialize;

use crate::compiled::{Compiled, CompiledAction, CompiledLimit, CompiledRule, PaymentRequirement};
use crate::eval::{self, Request};
use crate::spec::AgentMatch;
use crate::spec::{LimitKey, Verdict};

/// One of a project's endpoints, as the API stores it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EndpointRoute {
    pub slug: String,
    pub name: String,
    pub methods: MethodMatch,
    pub path: PathPattern,
    /// Every endpoint is enabled today. A paused endpoint (a later feature) is left out as
    /// [`LeftOutReason::Paused`] whatever its rules say.
    pub enabled: bool,
}

/// What pricing.md does with one endpoint.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Offer {
    Listed(Listing),
    LeftOut {
        slug: String,
        name: String,
        reason: LeftOutReason,
    },
}

/// Why an endpoint isn't in pricing.md.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum LeftOutReason {
    /// Requests to it are free.
    NoCharge,
    /// Requests to it are refused.
    Denied,
    /// Only requests from some IP addresses pay.
    OnlySomeIps,
    /// It's turned off.
    Paused,
}

/// Where callers send an API key instead of paying: `defaults.caller`, when a rule lets identified
/// callers through without charging them. Listings say what callers without one pay: a rule for
/// identified callers never matches the sample request, so it's skipped like any other.
pub fn api_key(compiled: &Compiled) -> Option<ApiKey> {
    let source = compiled.defaults.caller.as_ref()?;
    let spares = compiled.rules.iter().any(|rule| {
        rule.matcher.caller.is_some_and(|caller| caller.identified)
            && matches!(rule.action, CompiledAction::Allow {})
    });
    spares.then(|| ApiKey {
        header: source.header.clone(),
        scheme: source.scheme.clone(),
    })
}

/// What each of `endpoints` costs under `compiled`, in the order given.
pub fn offers(compiled: &Compiled, endpoints: &[EndpointRoute]) -> Vec<Offer> {
    endpoints
        .iter()
        .map(|endpoint| offer(compiled, endpoint))
        .collect()
}

/// What the callers of one tier get, by the rule that says so.
#[derive(Clone, Copy)]
enum Kind<'a> {
    Charge(&'a CompiledRule),
    Free,
    Refused,
}

impl Kind<'_> {
    /// Charges differ from each other, free from refused.
    fn same_as(self, other: Kind<'_>) -> bool {
        matches!(
            (self, other),
            (Kind::Free, Kind::Free) | (Kind::Refused, Kind::Refused)
        )
    }
}

/// A tier for some verified agents.
struct AgentTier<'a> {
    agent: &'a AgentMatch,
    kind: Kind<'a>,
}

fn offer(compiled: &Compiled, endpoint: &EndpointRoute) -> Offer {
    let left_out = |reason| Offer::LeftOut {
        slug: endpoint.slug.clone(),
        name: endpoint.name.clone(),
        reason,
    };
    if !endpoint.enabled {
        return left_out(LeftOutReason::Paused);
    }
    let request = sample_request(endpoint);
    let mut charges_some_ips = false;
    let mut tiers: Vec<AgentTier> = Vec::new();
    // Every agent rule so far, listed or not: what a later one is checked against.
    let mut earlier: Vec<&AgentMatch> = Vec::new();
    // What the rule (or default) for every caller says, ending the walk.
    let mut end: Option<Kind> = None;
    for rule in &compiled.rules {
        // A more specific endpoint governs the requests its rules match, not this one.
        if rule.matcher.endpoint.as_ref().is_some_and(|matcher| {
            matcher.slug != endpoint.slug
                && cmp_specificity(
                    (&matcher.methods, &matcher.path),
                    (&endpoint.methods, &endpoint.path),
                )
                .is_lt()
        }) {
            continue;
        }
        let for_endpoint = rule
            .matcher
            .endpoint
            .as_ref()
            .is_none_or(|matcher| eval::endpoint_matches(matcher, &request));
        if !for_endpoint {
            continue;
        }
        // pricing.md is for callers without a key: a rule only keyholders reach isn't theirs, and
        // one for callers without a key (`_key_required`) is everyone's here.
        if rule.matcher.caller.is_some_and(|caller| caller.identified) {
            continue;
        }
        let kind = match rule.action {
            CompiledAction::Charge { .. } => Kind::Charge(rule),
            CompiledAction::Deny { .. } => Kind::Refused,
            CompiledAction::Allow {} => Kind::Free,
        };
        if !rule.matcher.ip_in.is_empty() {
            charges_some_ips |= matches!(kind, Kind::Charge(_));
            continue;
        }
        let Some(agent) = rule.matcher.agent.as_ref() else {
            end = Some(kind);
            break;
        };
        if !earlier.iter().any(|earlier| covers(earlier, agent)) {
            tiers.push(AgentTier { agent, kind });
        }
        earlier.push(agent);
    }
    let end = end.unwrap_or(match compiled.defaults.unmatched {
        Verdict::Allow => Kind::Free,
        Verdict::Deny => Kind::Refused,
    });

    // An allow or deny tier is worth saying only where it changes what a caller gets: when some
    // later tier that can match the same callers, or what everyone else gets, says otherwise.
    // Going from the end, each tier is judged against the later ones that stayed.
    let mut kept: Vec<&AgentTier> = Vec::new();
    for tier in tiers.iter().rev() {
        let changes_something = matches!(tier.kind, Kind::Charge(_))
            || !tier.kind.same_as(end)
            || kept
                .iter()
                .any(|later| !disjoint(tier.agent, later.agent) && !tier.kind.same_as(later.kind));
        if changes_something {
            kept.push(tier);
        }
    }
    kept.reverse();

    let mut price_tiers: Vec<PriceTier> = kept
        .iter()
        .map(|tier| PriceTier {
            agents: Some(who_pays(tier.agent)),
            outcome: outcome(tier.kind),
        })
        .collect();
    if let Kind::Charge(_) = end {
        price_tiers.push(PriceTier {
            agents: None,
            outcome: outcome(end),
        });
    }
    if !price_tiers.iter().any(|tier| tier.as_charge().is_some()) {
        return left_out(match end {
            Kind::Refused => LeftOutReason::Denied,
            _ if charges_some_ips => LeftOutReason::OnlySomeIps,
            _ => LeftOutReason::NoCharge,
        });
    }
    Offer::Listed(Listing {
        slug: endpoint.slug.clone(),
        name: endpoint.name.clone(),
        methods: endpoint.methods.clone(),
        path: endpoint.path.clone(),
        tiers: price_tiers,
        fallback: match end {
            Kind::Refused => Fallback::Refused,
            Kind::Free | Kind::Charge(_) => Fallback::Free,
        },
    })
}

fn outcome(kind: Kind) -> Outcome {
    match kind {
        Kind::Charge(rule) => match &rule.action {
            CompiledAction::Charge { price, accepts, .. } => Outcome::Charge(Charge {
                price: *price,
                free_quota: rule.free_quota.map(limit),
                rate_limit: rule.rate_limit.map(limit),
                // The gateway counts a rule's limits per rule, so endpoints charged by the same
                // rule share them.
                limits_rule: (rule.free_quota.is_some() || rule.rate_limit.is_some())
                    .then(|| rule.uid.to_string()),
                shared_with: Vec::new(),
                payment: payment(accepts),
            }),
            CompiledAction::Allow {} | CompiledAction::Deny { .. } => Outcome::Free,
        },
        Kind::Free => Outcome::Free,
        Kind::Refused => Outcome::Refused,
    }
}

/// Whether `earlier` matches every request `later` does. Each field `earlier` names must be named
/// by `later` too, with no value `earlier` doesn't have. Never across fields: a request's
/// category and signing origin are independent.
fn covers(earlier: &AgentMatch, later: &AgentMatch) -> bool {
    fn field<T: PartialEq>(earlier: &[T], later: &[T]) -> bool {
        earlier.is_empty()
            || (!later.is_empty() && later.iter().all(|value| earlier.contains(value)))
    }
    field(&earlier.category, &later.category)
        && field(&earlier.signature_agent, &later.signature_agent)
}

/// Whether no request matches both: they name a field in common, with no value in common. A
/// request has at most one category and one signing origin, and a rule needs all its fields.
fn disjoint(a: &AgentMatch, b: &AgentMatch) -> bool {
    fn field<T: PartialEq>(a: &[T], b: &[T]) -> bool {
        !a.is_empty() && !b.is_empty() && !a.iter().any(|value| b.contains(value))
    }
    field(&a.category, &b.category) || field(&a.signature_agent, &b.signature_agent)
}

/// Which verified agents a charge is for, in words: `Agents signed by chatgpt.com`,
/// `Verified agents in ai_assistant or ai_search`, or both.
fn who_pays(agent: &AgentMatch) -> String {
    let hosts: Vec<&str> = agent
        .signature_agent
        .iter()
        .map(|origin| origin.trim_start_matches("https://"))
        .collect();
    let categories: Vec<String> = agent
        .category
        .iter()
        .filter_map(|category| serde_json::to_value(category).ok())
        .filter_map(|value| value.as_str().map(str::to_owned))
        .collect();
    match (hosts.is_empty(), categories.is_empty()) {
        (false, true) => format!("Agents signed by {}", hosts.join(" or ")),
        (true, false) => format!("Verified agents in {}", categories.join(" or ")),
        _ => format!(
            "Agents signed by {}, in {}",
            hosts.join(" or "),
            categories.join(" or ")
        ),
    }
}

/// A request the endpoint answers: its first method (`GET` for any), and its path with `x` for
/// each parameter and for a wildcard, so `/files/*` samples `/files/x`: a request below the
/// pattern's literal part, which a rule for `/files` alone wouldn't match.
pub fn sample_request(endpoint: &EndpointRoute) -> Request {
    let method = match &endpoint.methods {
        MethodMatch::Any => "GET".to_owned(),
        MethodMatch::Only(methods) => methods
            .first()
            .map_or("GET", |method| method.as_str())
            .to_owned(),
    };
    let mut path = String::new();
    for segment in endpoint.path.segments() {
        match segment {
            Segment::Literal(text) => {
                path.push('/');
                path.push_str(text);
            }
            Segment::Param(_) | Segment::Wildcard => path.push_str("/x"),
        }
    }
    if path.is_empty() {
        path.push('/');
    }
    Request {
        method,
        path,
        client_ip: None,
        caller: None,
        agent: None,
        now: 0,
    }
}

fn limit(limit: CompiledLimit) -> Limit {
    Limit {
        quota: limit.quota,
        window_s: limit.window_s,
        per: match limit.key {
            LimitKey::Ip => QuotaKey::Ip,
            LimitKey::Caller => QuotaKey::Caller,
            LimitKey::Global => QuotaKey::Global,
            LimitKey::Agent => QuotaKey::Agent,
        },
    }
}

/// What pricing.md says about the policy's tips, if it takes any.
pub fn tips_listing(compiled: &Compiled) -> Option<TipsListing> {
    compiled.tips.as_ref().map(|tips| TipsListing {
        path: tips.path.clone(),
        description: tips.description.clone(),
        suggested: tips.suggested,
        min: tips.min,
        max: tips.max,
        payment: payment(&tips.accepts),
    })
}

/// The tokens and networks an action accepts, by their catalog labels (`OpenUSD (OUSD)`: the
/// name with the symbol, since a symbol alone can name another token elsewhere), without
/// repeats.
fn payment(accepts: &[PaymentRequirement]) -> Vec<PaymentOption> {
    let mut options: Vec<PaymentOption> = Vec::new();
    for requirement in accepts {
        let network = catalog::network(&requirement.network);
        let option = PaymentOption {
            token: network
                .and_then(|network| catalog::asset(network, requirement.asset))
                .map_or_else(
                    || requirement.asset.to_string(),
                    |asset| asset.label.to_owned(),
                ),
            network: network.map_or_else(
                || requirement.network.clone(),
                |network| network.label.to_owned(),
            ),
        };
        if !options.contains(&option) {
            options.push(option);
        }
    }
    options
}
