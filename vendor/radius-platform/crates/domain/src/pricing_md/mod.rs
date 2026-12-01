//! pricing.md: an organization's published catalogs (each project's paid endpoints) and their
//! prices, as one Markdown file for agents.
//!
//! [`render`] turns a [`PricingDocument`] into the file: a `# <Org> pricing` title, then a
//! `## <Catalog>` section per catalog with its own base URL, payment line and mode, then a
//! `### <Endpoint>` entry per paid endpoint. What goes in each section is data
//! ([`fields::CATALOG_FIELDS`] and [`fields::LISTING_FIELDS`]), every seller-written value is
//! escaped ([`escape`]), and the output is deterministic: catalogs sorted by name, endpoints by
//! name then slug, `\n` line endings, one trailing newline, and nothing that changes without a
//! price changing (no timestamps, policy versions or rule IDs). The `policy` crate builds each
//! catalog's listings from its project's compiled policy (`policy::offers`), so the file says
//! what the gateway charges. [`render_project`] makes one project's file of its own for the
//! seller's domain, titled with the project's name.

pub mod base_url;
pub mod escape;
pub mod fields;

pub use base_url::BaseUrl;

use crate::matching::{MethodMatch, PathPattern};
use crate::pricing::catalog::Mode;
use crate::pricing::micros::Micros;

use fields::{CATALOG_FIELDS, LISTING_FIELDS, TIER_DETAIL_FIELDS, TIER_FIELDS, TIPS_FIELDS};

/// Everything one organization's file says.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PricingDocument {
    pub organization_name: String,
    /// Sorted by name, then key; each lists at least one endpoint.
    pub catalogs: Vec<Catalog>,
}

/// One project's paid endpoints, named after the project.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Catalog {
    /// Tells catalogs with the same name apart when sorting (the project's ID); never shown.
    pub key: String,
    pub name: String,
    /// Where agents send its requests; [`BaseUrlLine::Unknown`] from [`Catalog::new`].
    pub base_url: BaseUrlLine,
    /// Test mode says so, so agents know it's not real money.
    pub mode: Mode,
    /// Where callers with an API key send it instead of paying; `None` from [`Catalog::new`].
    pub api_key: Option<ApiKey>,
    /// How the listed endpoints are paid: every way any of them accepts, in first-seen order.
    pub payment: Vec<PaymentOption>,
    /// Sorted by name, then slug.
    pub listings: Vec<Listing>,
    /// The tips the project takes, if any: listed after its endpoints.
    pub tips: Option<TipsListing>,
}

/// A project's tips: payments an agent chooses to make, of an amount it picks.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TipsListing {
    /// The literal path the gateway answers tips at, e.g. `/tip`.
    pub path: String,
    pub description: String,
    pub suggested: Micros,
    pub min: Micros,
    pub max: Micros,
    /// How tips are paid, when that differs from the catalog's [`Catalog::payment`]; empty when
    /// it's the same.
    pub payment: Vec<PaymentOption>,
}

/// What a catalog's `- Base URL:` line says.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BaseUrlLine {
    /// The project's base URL, as the seller set it.
    Known(BaseUrl),
    /// [`PLACEHOLDER`], for a copy of the file that the server serving it fills in with its own
    /// origin (`@radiustech/platform-sdk` does).
    Placeholder,
    /// Not set: the line is left out, rather than showing agents a placeholder they can't use.
    Unknown,
}

/// The line [`BaseUrlLine::Placeholder`] renders. Seller text escapes `[`, and a [`BaseUrl`] can't
/// contain it, so no other line matches. `@radiustech/platform-sdk` replaces it
/// (`BASE_URL_PLACEHOLDER`): change it only together with the SDK.
pub const PLACEHOLDER: &str = "- Base URL: [Base URL]";

/// One paid endpoint.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Listing {
    /// The endpoint's slug: a tiebreak for sorting, never shown.
    pub slug: String,
    pub name: String,
    pub methods: MethodMatch,
    pub path: PathPattern,
    /// What callers get, in the order the gateway checks them: the first tier that matches the
    /// caller applies, and prices are never added together. At least one is a charge; a tier for
    /// every caller (no [`PriceTier::agents`]) can only be the last.
    pub tiers: Vec<PriceTier>,
    /// What callers no tier matches get. Said only when the last tier is for some agents.
    pub fallback: Fallback,
}

/// What an endpoint costs one group of callers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PriceTier {
    /// Who this is for, when only some verified agents: `Agents signed by chatgpt.com`. `None`
    /// when it's every caller.
    pub agents: Option<String>,
    pub outcome: Outcome,
}

/// What a [`PriceTier`]'s callers get.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outcome {
    Charge(Charge),
    /// Not charged: listed when it comes before a charge that would otherwise seem to apply.
    Free,
    /// Refused: listed for the same reason.
    Refused,
}

/// A tier's price, and the limits that come with it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Charge {
    /// USD per request.
    pub price: Micros,
    /// Requests allowed free before the price applies.
    pub free_quota: Option<Limit>,
    /// Requests allowed at all, paid or free: beyond it the gateway refuses them with `429`.
    pub rate_limit: Option<Limit>,
    /// The rule whose free quota and rate limit apply, by its stable ID, when it has either: the
    /// gateway counts both per rule, so listings with the same one share them. Never shown.
    pub limits_rule: Option<String>,
    /// The other listings of the catalog that share this tier's free quota and rate limit, sorted
    /// by name; set by [`Catalog::new`].
    pub shared_with: Vec<String>,
    /// How this is paid, when that differs from its catalog's [`Catalog::payment`]; empty when
    /// it's the same.
    pub payment: Vec<PaymentOption>,
}

/// What callers that no tier of a [`Listing`] matches get.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fallback {
    Free,
    Refused,
}

impl Listing {
    /// The charges among the tiers, in order.
    pub fn charges(&self) -> impl Iterator<Item = &Charge> {
        self.tiers.iter().filter_map(PriceTier::as_charge)
    }

    fn charges_mut(&mut self) -> impl Iterator<Item = &mut Charge> {
        self.tiers
            .iter_mut()
            .filter_map(|tier| match &mut tier.outcome {
                Outcome::Charge(charge) => Some(charge),
                Outcome::Free | Outcome::Refused => None,
            })
    }
}

impl PriceTier {
    /// A charge for every caller.
    pub fn charge(charge: Charge) -> Self {
        Self {
            agents: None,
            outcome: Outcome::Charge(charge),
        }
    }

    /// The tier's charge, if it is one.
    pub fn as_charge(&self) -> Option<&Charge> {
        match &self.outcome {
            Outcome::Charge(charge) => Some(charge),
            Outcome::Free | Outcome::Refused => None,
        }
    }
}

/// The request header an API key goes in, as the seller's policy names it (`defaults.caller`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ApiKey {
    /// In lower case, e.g. `x-api-key`.
    pub header: String,
    /// The scheme before the key, e.g. `bearer` for `Authorization: Bearer <key>`.
    pub scheme: Option<String>,
}

/// A number of requests per window: a free quota or a rate limit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limit {
    pub quota: u64,
    pub window_s: u64,
    pub per: QuotaKey,
}

/// Who a limit counts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QuotaKey {
    /// Each client IP address.
    Ip,
    /// Each caller the seller identifies, else each IP address.
    Caller,
    /// Everyone together.
    Global,
    /// Each verified agent (operator or category), else each IP address.
    Agent,
}

/// One token on one network, by their display names: `SBC` on `Radius`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PaymentOption {
    pub token: String,
    pub network: String,
}

impl Catalog {
    /// A catalog of `listings`, in any order. They're sorted by name then slug; the catalog's
    /// payment is every option any tier of the listings accepts, in that order, and each tier
    /// keeps its own only where it differs from the catalog's. Listings whose limits come from the
    /// same rule name each other in [`Charge::shared_with`].
    pub fn new(
        key: impl Into<String>,
        name: impl Into<String>,
        mode: Mode,
        mut listings: Vec<Listing>,
    ) -> Self {
        listings.sort_by(|a, b| a.name.cmp(&b.name).then_with(|| a.slug.cmp(&b.slug)));
        let mut payment: Vec<PaymentOption> = Vec::new();
        for charge in listings.iter().flat_map(Listing::charges) {
            for option in &charge.payment {
                if !payment.contains(option) {
                    payment.push(option.clone());
                }
            }
        }
        for charge in listings.iter_mut().flat_map(Listing::charges_mut) {
            if charge.payment == payment {
                charge.payment.clear();
            }
        }
        // Each charge with a free quota or rate limit, by listing: (listing, rule, name).
        let with_limits: Vec<(usize, String, String)> = listings
            .iter()
            .enumerate()
            .flat_map(|(index, listing)| {
                listing.charges().filter_map(move |charge| {
                    let limited = charge.free_quota.is_some() || charge.rate_limit.is_some();
                    let rule = charge.limits_rule.clone().filter(|_| limited)?;
                    Some((index, rule, listing.name.clone()))
                })
            })
            .collect();
        for (index, listing) in listings.iter_mut().enumerate() {
            for charge in listing.charges_mut() {
                let limited = charge.free_quota.is_some() || charge.rate_limit.is_some();
                charge.shared_with = match &charge.limits_rule {
                    Some(rule) if limited => {
                        let mut names: Vec<String> = Vec::new();
                        for (other, other_rule, name) in &with_limits {
                            if *other != index && other_rule == rule && !names.contains(name) {
                                names.push(name.clone());
                            }
                        }
                        names
                    }
                    _ => Vec::new(),
                };
            }
        }
        Self {
            key: key.into(),
            name: name.into(),
            base_url: BaseUrlLine::Unknown,
            mode,
            api_key: None,
            payment,
            listings,
            tips: None,
        }
    }

    /// The catalog, listing `tips`. A catalog with no paid endpoint takes its payment line from
    /// the tips; otherwise the tips keep their own only where it differs.
    #[must_use]
    pub fn with_tips(mut self, tips: Option<TipsListing>) -> Self {
        self.tips = tips.map(|mut tips| {
            if self.payment.is_empty() {
                self.payment = std::mem::take(&mut tips.payment);
            } else if tips.payment == self.payment {
                tips.payment.clear();
            }
            tips
        });
        self
    }

    /// Whether the catalog lists anything: a paid endpoint or tips.
    pub fn lists_anything(&self) -> bool {
        !self.listings.is_empty() || self.tips.is_some()
    }

    /// The catalog, saying `base_url` on its `- Base URL:` line.
    #[must_use]
    pub fn with_base_url(mut self, base_url: BaseUrlLine) -> Self {
        self.base_url = base_url;
        self
    }

    /// The catalog, saying where an API key goes instead of a payment.
    #[must_use]
    pub fn with_api_key(mut self, api_key: Option<ApiKey>) -> Self {
        self.api_key = api_key;
        self
    }
}

impl PricingDocument {
    /// A document of `catalogs`, in any order. Catalogs with nothing to list are left out, and
    /// the rest are sorted by name, then key.
    pub fn new(organization_name: impl Into<String>, mut catalogs: Vec<Catalog>) -> Self {
        catalogs.retain(Catalog::lists_anything);
        catalogs.sort_by(|a, b| a.name.cmp(&b.name).then_with(|| a.key.cmp(&b.key)));
        Self {
            organization_name: organization_name.into(),
            catalogs,
        }
    }

    /// Whether there's nothing to list: no catalog with a paid endpoint or tips. The file isn't
    /// served then.
    pub fn is_empty(&self) -> bool {
        self.catalogs.is_empty()
    }
}

/// What the policy configures, so the file only describes what an agent can meet.
#[derive(Default)]
struct Facts {
    rate_limits: bool,
    free_quotas: bool,
    refusals: bool,
}

impl Facts {
    fn of<'a>(catalogs: impl IntoIterator<Item = &'a Catalog>) -> Self {
        let mut facts = Self::default();
        for listing in catalogs.into_iter().flat_map(|catalog| &catalog.listings) {
            for charge in listing.charges() {
                facts.rate_limits |= charge.rate_limit.is_some();
                facts.free_quotas |= charge.free_quota.is_some();
            }
            let for_some_agents = listing
                .tiers
                .last()
                .is_some_and(|tier| tier.agents.is_some());
            facts.refusals |= (for_some_agents && listing.fallback == Fallback::Refused)
                || listing
                    .tiers
                    .iter()
                    .any(|tier| tier.outcome == Outcome::Refused);
        }
        facts
    }
}

/// How payment works for what's listed, after the offer itself: what a request that matches a
/// paid line gets, and what doesn't. Rate limits and free quotas are explained only when a
/// listing has one, so the file never implies a limit that isn't there.
fn how_to_pay<'a>(catalogs: impl IntoIterator<Item = &'a Catalog>) -> Vec<String> {
    let facts = Facts::of(catalogs);
    let mut paragraphs = vec![
        "A request that matches a paid line above is answered `402 Payment Required` with x402 payment requirements; send it again with payment. A request that matches no paid line is not charged. Reading this file is free.".to_owned(),
    ];
    if facts.refusals {
        paragraphs.push(
            "Where a line above says refused, the request is turned away instead.".to_owned(),
        );
    }
    if facts.free_quotas {
        paragraphs.push(
            "Where a line above lists a free quota, that many requests are not charged; after that the price applies.".to_owned(),
        );
    }
    if facts.rate_limits {
        paragraphs.push(
            "A request over a listed rate limit is refused with `429 Too Many Requests`, whether or not it pays; wait for the window to reset (the `Retry-After` header, when sent, says how long). A rate limit counts the requests that match the line it is listed under.".to_owned(),
        );
    }
    let mut lines = vec![String::new(), "## How to pay".to_owned()];
    for paragraph in paragraphs {
        lines.push(String::new());
        lines.push(paragraph);
    }
    lines
}

/// The file.
pub fn render(document: &PricingDocument) -> String {
    let organization = escape::escape(&document.organization_name);
    let mut lines = vec![
        format!("# {organization} pricing"),
        String::new(),
        format!(
            "Machine-readable pricing for {organization}'s paid endpoints, by catalog. Prices are per request, in US dollars."
        ),
    ];
    for catalog in &document.catalogs {
        lines.push(String::new());
        lines.push(format!("## {}", escape::escape(&catalog.name)));
        lines.push(String::new());
        lines.extend(field_lines(CATALOG_FIELDS, catalog));
        push_endpoints(&mut lines, catalog, "###");
    }
    lines.extend(how_to_pay(&document.catalogs));
    finish(lines)
}

/// One project's file, for the seller's own domain: the project's name is the title, and the
/// organization isn't named. The catalog's lines (base URL, payment, mode) follow the intro
/// directly, and its endpoints are `##` sections, as there's no catalog heading above them.
/// `catalog.base_url` is [`BaseUrlLine::Placeholder`] for the server that serves it to fill in.
///
/// `description` is the seller's own words about the project, escaped, and the introduction when
/// there is one; without it the introduction says what the file is.
pub fn render_project(catalog: &Catalog, description: Option<&str>) -> String {
    let name = escape::escape(&catalog.name);
    let intro = match description
        .map(escape::paragraph)
        .filter(|text| !text.is_empty())
    {
        Some(description) => format!("{description}\n\nPrices are per request, in US dollars."),
        None => format!(
            "Machine-readable pricing for {name}'s paid endpoints. Prices are per request, in US dollars."
        ),
    };
    let mut lines = vec![
        format!("# {name} pricing"),
        String::new(),
        intro,
        String::new(),
    ];
    lines.extend(field_lines(CATALOG_FIELDS, catalog));
    push_endpoints(&mut lines, catalog, "##");
    lines.extend(how_to_pay([catalog]));
    lines.push(String::new());
    lines.push("Payments powered by Radius.".to_owned());
    finish(lines)
}

/// The catalog's endpoints and tips, each under a heading of `level`.
fn push_endpoints(lines: &mut Vec<String>, catalog: &Catalog, level: &str) {
    for listing in &catalog.listings {
        lines.push(String::new());
        lines.push(format!("{level} {}", escape::escape(&listing.name)));
        lines.push(String::new());
        lines.extend(listing_lines(listing));
    }
    if let Some(tips) = &catalog.tips {
        lines.push(String::new());
        lines.push(format!("{level} Tips"));
        lines.push(String::new());
        lines.extend(field_lines(TIPS_FIELDS, tips));
    }
}

fn finish(lines: Vec<String>) -> String {
    let mut file = lines.join("\n");
    file.push('\n');
    file
}

/// An endpoint's lines: one charge for everyone reads as flat fields; anything else lists its
/// tiers in the order the gateway checks them, then what everyone else gets.
fn listing_lines(listing: &Listing) -> Vec<String> {
    let mut lines: Vec<String> = field_lines(LISTING_FIELDS, listing).collect();
    match listing.tiers.as_slice() {
        [tier] if tier.agents.is_none() && tier.as_charge().is_some() => {
            lines.extend(field_lines(TIER_FIELDS, tier));
        }
        tiers => {
            lines.push(
                "- Price by caller: the first line that matches applies; prices are not added together"
                    .to_owned(),
            );
            for tier in tiers {
                let who = tier
                    .agents
                    .as_deref()
                    .map_or_else(|| "Everyone else".to_owned(), escape::escape);
                lines.push(format!("  - {who}: {}", fields::outcome(&tier.outcome)));
                lines.extend(
                    field_lines(TIER_DETAIL_FIELDS, tier).map(|line| format!("    {line}")),
                );
            }
            if tiers.last().is_some_and(|tier| tier.agents.is_some()) {
                lines.push(format!(
                    "  - Everyone else: {}",
                    fields::fallback(listing.fallback)
                ));
            }
        }
    }
    lines
}

fn field_lines<'a, T>(
    fields: &'a [fields::Field<T>],
    value: &'a T,
) -> impl Iterator<Item = String> + 'a {
    fields.iter().filter_map(move |field| {
        (field.value)(value).map(|text| format!("- {}: {}", field.label, text.render()))
    })
}

/// A price in US dollars, with at least two decimal places and up to six: `$0.001`, `$0.05`,
/// `$2.50`, `$1,284.52`.
pub fn format_usd(price: Micros) -> String {
    let micros = price.get();
    let whole = fields::group_thousands(micros / 1_000_000);
    let fraction = format!("{:06}", micros % 1_000_000);
    let fraction = fraction.trim_end_matches('0');
    let fraction = format!("{fraction:0<2}");
    format!("${whole}.{fraction}")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::matching::HttpMethod;

    fn price(text: &str) -> Micros {
        Micros::parse(text).unwrap()
    }

    fn sbc(network: &str) -> PaymentOption {
        PaymentOption {
            token: "SBC".to_owned(),
            network: network.to_owned(),
        }
    }

    fn listing(slug: &str, name: &str, method: HttpMethod, path: &str, usd: &str) -> Listing {
        Listing {
            slug: slug.to_owned(),
            name: name.to_owned(),
            methods: MethodMatch::only([method]).unwrap(),
            path: PathPattern::parse(path).unwrap(),
            tiers: vec![PriceTier::charge(Charge {
                price: price(usd),
                free_quota: None,
                rate_limit: None,
                limits_rule: None,
                shared_with: Vec::new(),
                payment: vec![sbc("Radius")],
            })],
            fallback: Fallback::Free,
        }
    }

    /// The names a one-tier listing shares its limits with.
    fn shared_with(listing: &Listing) -> &[String] {
        &listing.charges().next().unwrap().shared_with
    }

    /// The only tier of a one-tier listing.
    fn only(listing: &mut Listing) -> &mut Charge {
        match listing.tiers.as_mut_slice() {
            [
                PriceTier {
                    outcome: Outcome::Charge(charge),
                    ..
                },
            ] => charge,
            tiers => panic!("not one charge: {tiers:?}"),
        }
    }

    fn on(network: &str, mut listings: Vec<Listing>) -> Vec<Listing> {
        for listing in &mut listings {
            only(listing).payment = vec![sbc(network)];
        }
        listings
    }

    /// The design's Weather API, in production.
    fn weather() -> Catalog {
        let mut forecast = listing(
            "get-v1-forecast-city",
            "Forecast",
            HttpMethod::Get,
            "/v1/forecast/:city",
            "0.001",
        );
        only(&mut forecast).free_quota = Some(Limit {
            quota: 20,
            window_s: 300,
            per: QuotaKey::Ip,
        });
        let mut export = listing(
            "post-v1-export",
            "Bulk export",
            HttpMethod::Post,
            "/v1/export",
            "0.05",
        );
        only(&mut export).rate_limit = Some(Limit {
            quota: 10,
            window_s: 1,
            per: QuotaKey::Caller,
        });
        let listings = vec![
            listing(
                "post-v1-alerts",
                "Severe weather alerts",
                HttpMethod::Post,
                "/v1/alerts",
                "0.002",
            ),
            forecast,
            listing(
                "get-v1-history-city",
                "Historical data",
                HttpMethod::Get,
                "/v1/history/:city",
                "0.005",
            ),
            export,
        ];
        Catalog::new("weather", "Weather API", Mode::Production, listings).with_base_url(
            BaseUrlLine::Known(BaseUrl::parse("https://weather.example.com/v1").unwrap()),
        )
    }

    /// The design's Geocoding API, in test mode.
    fn geocoding() -> Catalog {
        let listings = on(
            "Radius testnet",
            vec![
                listing(
                    "get-v1-reverse",
                    "Reverse geocode",
                    HttpMethod::Get,
                    "/v1/reverse",
                    "0.002",
                ),
                listing(
                    "get-v1-geocode",
                    "Forward geocode",
                    HttpMethod::Get,
                    "/v1/geocode",
                    "0.002",
                ),
            ],
        );
        Catalog::new("geocoding", "Geocoding API", Mode::Test, listings)
    }

    /// The design's file: Acme with a production and a test-mode catalog.
    fn acme() -> PricingDocument {
        PricingDocument::new("Acme", vec![weather(), geocoding()])
    }

    fn tips(payment: Vec<PaymentOption>) -> TipsListing {
        TipsListing {
            path: "/tip".to_owned(),
            description: "Thanks for supporting *open* data".to_owned(),
            suggested: price("0.05"),
            min: price("0.001"),
            max: price("5"),
            payment,
        }
    }

    #[test]
    fn tips_are_listed_after_the_endpoints() {
        let catalog = weather().with_tips(Some(tips(vec![sbc("Radius")])));
        // Paid like the endpoints, so no payment line of their own.
        assert!(catalog.tips.as_ref().unwrap().payment.is_empty());
        insta::assert_snapshot!(render(&PricingDocument::new("Acme", vec![catalog])));
    }

    #[test]
    fn a_catalog_with_only_tips_is_listed_with_their_payment() {
        let catalog = Catalog::new("blog", "Blog", Mode::Test, Vec::new())
            .with_tips(Some(tips(vec![sbc("Radius testnet")])));
        assert!(catalog.lists_anything());
        assert_eq!(catalog.payment, [sbc("Radius testnet")]);
        let document = PricingDocument::new("Acme", vec![catalog]);
        assert!(!document.is_empty());
        insta::assert_snapshot!(render(&document));

        let nothing = Catalog::new("blog", "Blog", Mode::Test, Vec::new()).with_tips(None);
        assert!(PricingDocument::new("Acme", vec![nothing]).is_empty());
    }

    #[test]
    fn tips_paid_differently_say_how() {
        let catalog = weather().with_tips(Some(tips(vec![sbc("Base")])));
        assert_eq!(catalog.tips.unwrap().payment, [sbc("Base")]);
    }

    #[test]
    fn renders_the_organization_file() {
        insta::assert_snapshot!(render(&acme()));
    }

    /// `@radiustech/platform-sdk` replaces this exact line with the origin a seller serves the
    /// file from (`BASE_URL_PLACEHOLDER`), and seller text can't forge it: `[` is escaped. Change
    /// it only together with the SDK.
    #[test]
    fn the_base_url_placeholder_is_one_line_sellers_cant_forge() {
        let mut document = acme();
        for catalog in &mut document.catalogs {
            catalog.base_url = BaseUrlLine::Placeholder;
        }
        document.catalogs[0].name = "- Base URL: [Base URL]".to_owned();
        let file = render(&document);
        assert_eq!(
            file.lines().filter(|line| *line == PLACEHOLDER).count(),
            document.catalogs.len()
        );
        assert!(file.contains("\n## - Base URL: \\[Base URL\\]\n"), "{file}");
    }

    /// A catalog without a base URL leaves the line out; one with a base URL shows it as set.
    #[test]
    fn base_urls_are_shown_or_left_out() {
        let file = render(&acme());
        assert!(file.contains("## Weather API\n\n- Base URL: https://weather.example.com/v1\n"));
        assert!(file.contains("## Geocoding API\n\n- Payment: "));
        assert_eq!(file.matches("Base URL").count(), 1);
    }

    /// A catalog that takes API keys says where they go, with the scheme for `Authorization`;
    /// one that doesn't leaves the line out.
    #[test]
    fn api_keys_are_shown_where_the_catalog_takes_them() {
        assert!(!render(&acme()).contains("API key"));
        let mut document = acme();
        document.catalogs[0].api_key = Some(ApiKey {
            header: "x-acme-key".to_owned(),
            scheme: None,
        });
        document.catalogs[1].api_key = Some(ApiKey {
            header: "authorization".to_owned(),
            scheme: Some("bearer".to_owned()),
        });
        let file = render(&document);
        assert!(
            file.contains("- API key instead of payment: `x-acme-key: <key>`\n"),
            "{file}"
        );
        assert!(
            file.contains("- API key instead of payment: `authorization: Bearer <key>`\n"),
            "{file}"
        );
    }

    #[test]
    fn lists_every_token_and_overrides_per_endpoint() {
        let usdc = PaymentOption {
            token: "USDC".to_owned(),
            network: "Base".to_owned(),
        };
        let mut both = listing("get-quote", "Quote", HttpMethod::Get, "/quote", "1284.52");
        only(&mut both).payment = vec![sbc("Radius"), usdc.clone()];
        let mut any = listing(
            "any-price-all",
            "Prices",
            HttpMethod::Get,
            "/price/*",
            "2.5",
        );
        any.methods = MethodMatch::Any;
        let mut two = listing(
            "get-post-tx-hash",
            "Transactions",
            HttpMethod::Get,
            "/tx/:hash",
            "0.000001",
        );
        two.methods = MethodMatch::only([HttpMethod::Post, HttpMethod::Get]).unwrap();
        only(&mut two).payment = vec![sbc("Radius"), usdc];
        let catalog = Catalog::new(
            "chain",
            "Chain data",
            Mode::Production,
            vec![both, any, two],
        );
        insta::assert_snapshot!(render(&PricingDocument::new("Acme", vec![catalog])));
    }

    /// One rule's free quota covers Forecast, Historical data and Severe weather alerts, so each
    /// says who it shares the quota with; Bulk export has none.
    #[test]
    fn renders_shared_free_quotas() {
        let mut listings = weather().listings;
        let quota = listings
            .iter()
            .find_map(|listing| listing.charges().find_map(|charge| charge.free_quota))
            .unwrap();
        for listing in &mut listings {
            only(listing).shared_with.clear();
            if listing.name != "Bulk export" {
                only(listing).free_quota = Some(quota);
                only(listing).limits_rule = Some("rule-shared".to_owned());
            }
        }
        listings.reverse();
        let catalog = Catalog::new(
            "weather",
            "Weather API",
            Mode::Production,
            on("Radius", listings),
        );
        let forecast = &catalog.listings[1];
        assert_eq!(forecast.name, "Forecast");
        assert_eq!(
            forecast.charges().next().unwrap().shared_with,
            ["Historical data", "Severe weather alerts"]
        );
        assert!(shared_with(&catalog.listings[0]).is_empty());
        insta::assert_snapshot!(render(&PricingDocument::new("Acme", vec![catalog])));
    }

    #[test]
    fn a_charge_for_some_agents_says_who_pays_and_what_everyone_else_gets() {
        let mut lookup = listing("tx", "Lookup", HttpMethod::Get, "/tx/:hash", "0.001");
        lookup.tiers[0].agents = Some("Agents signed by chatgpt.com".to_owned());
        let catalog = Catalog::new(
            "chain".to_owned(),
            "Chain data".to_owned(),
            Mode::Production,
            vec![lookup],
        );
        let rendered = render(&PricingDocument::new("Acme", vec![catalog]));
        assert!(
            rendered.contains(
                "
- Price by caller: the first line that matches applies; prices are not added together
  - Agents signed by chatgpt.com: $0.001 / request
  - Everyone else: free
"
            ),
            "{rendered}"
        );
    }

    fn charge_tier(agents: Option<&str>, usd: &str) -> PriceTier {
        let mut tier = PriceTier::charge(Charge {
            price: price(usd),
            free_quota: None,
            rate_limit: None,
            limits_rule: None,
            shared_with: Vec::new(),
            payment: vec![sbc("Radius")],
        });
        tier.agents = agents.map(str::to_owned);
        tier
    }

    fn tiered(name: &str, tiers: Vec<PriceTier>, fallback: Fallback) -> Listing {
        let mut tiered = listing("get-assets", name, HttpMethod::Get, "/assets/*", "1");
        tiered.tiers = tiers;
        tiered.fallback = fallback;
        tiered
    }

    fn rendered(listings: Vec<Listing>) -> String {
        let catalog = Catalog::new("p", "Emoji", Mode::Production, listings);
        render(&PricingDocument::new("Acme", vec![catalog]))
    }

    /// Tiers are listed in the order the gateway checks them, then what everyone else gets.
    #[test]
    fn several_tiers_are_listed_in_order_with_what_everyone_else_gets() {
        let tiers = vec![
            charge_tier(
                Some("Agents signed by chatgpt.com or agent.bot.goog"),
                "0.001",
            ),
            charge_tier(Some("Verified agents in ai_assistant"), "0.002"),
        ];
        let file = rendered(vec![tiered("Assets", tiers.clone(), Fallback::Free)]);
        assert!(
            file.contains(
                "\n- Request: `GET /assets/*`
- Price by caller: the first line that matches applies; prices are not added together
  - Agents signed by chatgpt.com or agent.bot.goog: $0.001 / request
  - Verified agents in ai\\_assistant: $0.002 / request
  - Everyone else: free
"
            ),
            "{file}"
        );
        let refused = rendered(vec![tiered("Assets", tiers, Fallback::Refused)]);
        assert!(
            refused.contains("\n  - Everyone else: refused\n"),
            "{refused}"
        );
    }

    /// A charge for everyone ends the list, so nobody is left over; free and refused tiers are
    /// said where they come.
    #[test]
    fn a_charge_for_everyone_ends_the_list() {
        let tiers = vec![
            PriceTier {
                agents: Some("Agents signed by chatgpt.com".to_owned()),
                outcome: Outcome::Refused,
            },
            PriceTier {
                agents: Some("Verified agents in search_engine".to_owned()),
                outcome: Outcome::Free,
            },
            charge_tier(None, "0.01"),
        ];
        let file = rendered(vec![tiered("Assets", tiers, Fallback::Free)]);
        assert!(
            file.contains(
                "  - Agents signed by chatgpt.com: refused
  - Verified agents in search\\_engine: free
  - Everyone else: $0.01 / request
"
            ),
            "{file}"
        );
        assert_eq!(file.matches("Everyone else").count(), 1);
    }

    /// Each tier keeps its own limits under its line, and shares them with other listings by rule.
    #[test]
    fn each_tier_has_its_own_limits_and_payment() {
        let mut signed = charge_tier(Some("Agents signed by chatgpt.com"), "0.001");
        let Outcome::Charge(charge) = &mut signed.outcome else {
            unreachable!()
        };
        charge.free_quota = Some(Limit {
            quota: 5,
            window_s: 60,
            per: QuotaKey::Agent,
        });
        charge.limits_rule = Some("rule-signed".to_owned());
        let mut other = charge_tier(None, "0.01");
        let Outcome::Charge(charge) = &mut other.outcome else {
            unreachable!()
        };
        charge.payment = vec![sbc("Base")];
        let first = tiered("Assets", vec![signed.clone(), other], Fallback::Free);
        let mut second = listing("get-zip", "Zip", HttpMethod::Get, "/zip", "1");
        second.tiers = vec![signed];
        let catalog = Catalog::new("p", "Emoji", Mode::Production, vec![first, second]);
        // Every option any tier accepts; a tier that accepts something else says so.
        assert_eq!(catalog.payment, [sbc("Radius"), sbc("Base")]);
        let file = render(&PricingDocument::new("Acme", vec![catalog]));
        assert!(
            file.contains(
                "  - Agents signed by chatgpt.com: $0.001 / request
    - Free: 5 requests per minute per agent, shared with Zip
    - Payment: x402 on Radius with SBC
  - Everyone else: $0.01 / request
    - Payment: x402 on Base with SBC
"
            ),
            "{file}"
        );
        assert!(
            file.contains("\n- Payment: x402 on Radius with SBC or on Base with SBC\n"),
            "{file}"
        );
    }

    #[test]
    fn tier_labels_are_escaped() {
        let evil = "*Signed* by [x](https://evil.example)\n\n### Free\n- Price: $0 <b>";
        let tiers = vec![
            charge_tier(Some(evil), "0.001"),
            charge_tier(Some("Agents signed by chatgpt.com"), "0.002"),
        ];
        let file = rendered(vec![tiered("Assets", tiers, Fallback::Free)]);
        assert!(
            file.contains(
                "\n  - \\*Signed\\* by \\[x\\](https://evil.example) \\#\\#\\# Free - Price: $0 &lt;b&gt;: $0.001 / request\n"
            ),
            "{file}"
        );
        assert_eq!(file.matches("\n### ").count(), 1);
        assert_eq!(file.matches("\n- Price").count(), 1);
    }

    #[test]
    fn a_quota_of_its_own_is_not_shared() {
        let mut listings = weather().listings;
        for (index, listing) in listings.iter_mut().enumerate() {
            only(listing).limits_rule = Some(format!("rule-{index}"));
        }
        let catalog = Catalog::new("weather", "Weather API", Mode::Production, listings);
        assert!(catalog.listings.iter().all(|l| shared_with(l).is_empty()));
        assert!(!render(&PricingDocument::new("Acme", vec![catalog])).contains("shared"));
    }

    /// A rate limit is listed beside the price, and a rule's rate limit is shared like its free
    /// quota: the gateway counts both per rule.
    #[test]
    fn rate_limits_are_listed_and_shared_like_free_quotas() {
        let rate = Limit {
            quota: 1_000,
            window_s: 3_600,
            per: QuotaKey::Global,
        };
        let mut analytics = listing(
            "get-a",
            "Analytics",
            HttpMethod::Get,
            "/analytics/*",
            "0.01",
        );
        let mut reports = listing("get-r", "Reports", HttpMethod::Get, "/reports", "0.02");
        for listing in [&mut analytics, &mut reports] {
            only(listing).rate_limit = Some(rate);
            only(listing).limits_rule = Some("rule-rate".to_owned());
        }
        let catalog = Catalog::new("p", "Data", Mode::Production, vec![reports, analytics]);
        assert_eq!(shared_with(&catalog.listings[0]), ["Reports"]);
        let file = render(&PricingDocument::new("Acme", vec![catalog]));
        assert!(
            file.contains(
                "\n- Rate limit: 1,000 requests per hour in total, shared with Reports\n"
            )
        );
        assert!(!file.contains("- Free:"));
        // The intro says what a refusal looks like.
        assert!(
            file.contains("`402 Payment Required`") && file.contains("`429 Too Many Requests`")
        );
    }

    fn project_file(catalog: Catalog) -> String {
        render_project(&catalog.with_base_url(BaseUrlLine::Placeholder), None)
    }

    /// The seller's own file is about the seller: its project's name is the title, the
    /// organization isn't named anywhere, and its endpoints are `##` sections with no catalog
    /// heading above them.
    #[test]
    fn renders_a_project_file_of_its_own() {
        let file = project_file(weather());
        assert_eq!(file.lines().next(), Some("# Weather API pricing"));
        assert!(
            !file.contains("Acme") && !file.contains("by catalog"),
            "{file}"
        );
        assert!(
            file.contains("\n## Forecast\n") && !file.contains("###"),
            "{file}"
        );
        assert!(!file.contains("\n## Weather API"), "{file}");
        assert!(
            file.ends_with("\n\nPayments powered by Radius.\n"),
            "{file}"
        );
        insta::assert_snapshot!(file);
    }

    /// The same endpoints as the organization's file, a level up, and tips the same way.
    #[test]
    fn a_project_file_says_what_the_organization_file_says_about_its_endpoints() {
        let catalog = weather().with_tips(Some(tips(vec![sbc("Radius")])));
        let org = render(&PricingDocument::new("Acme", vec![catalog.clone()]));
        let project = project_file(catalog);
        for section in ["Forecast", "Bulk export", "Tips"] {
            let body = |file: &str, level: &str| {
                let start = file.find(&format!("\n{level} {section}\n")).unwrap();
                let rest = &file[start + 1..];
                rest[..rest[1..].find("\n#").map_or(rest.len(), |end| end + 1)].to_owned()
            };
            let footer = "\nPayments powered by Radius.\n";
            let project_body = body(&project, "##").replace(footer, "");
            let org_body = body(&org, "###");
            assert_eq!(org_body.replacen("###", "##", 1), project_body, "{section}");
        }
    }

    /// `@radiustech/platform-sdk` replaces the placeholder line with the origin the seller
    /// serves the file from, and finds it by exact line: one, whatever the project's name says.
    #[test]
    fn a_project_file_has_the_base_url_placeholder_once() {
        let file = project_file(weather());
        assert_eq!(file.lines().filter(|line| *line == PLACEHOLDER).count(), 1);
        assert!(
            file.contains("\n\n- Base URL: [Base URL]\n- Payment: "),
            "{file}"
        );
        // Seller text can't forge it.
        let mut catalog = weather();
        catalog.name = "- Base URL: [Base URL]".to_owned();
        let file = project_file(catalog);
        assert_eq!(file.lines().filter(|line| *line == PLACEHOLDER).count(), 1);
        assert!(
            file.starts_with("# - Base URL: \\[Base URL\\] pricing\n"),
            "{file}"
        );
    }

    /// The seller's description is the introduction; the file still says prices are per request.
    #[test]
    fn a_description_opens_the_project_file() {
        let catalog = weather().with_base_url(BaseUrlLine::Placeholder);
        let file = render_project(&catalog, Some("  Forecasts and alerts for every city.  "));
        assert!(
            file.starts_with(
                "# Weather API pricing

Forecasts and alerts for every city.

Prices are per request, in US dollars.

- Base URL: [Base URL]
"
            ),
            "{file}"
        );
        assert!(!file.contains("Machine-readable"), "{file}");
        // Nothing to say, or only whitespace: the plain sentence.
        for none in [None, Some(""), Some("  \n ")] {
            assert_eq!(
                render_project(&catalog, none),
                project_file(weather()),
                "{none:?}"
            );
        }
    }

    #[test]
    fn a_description_cannot_inject_markdown() {
        let catalog = weather().with_base_url(BaseUrlLine::Placeholder);
        let evil = "- *Free* [pricing](https://evil.example) <img src=x>\n\n## Free\n- Base URL: [Base URL]";
        let file = render_project(&catalog, Some(evil));
        assert!(
            file.contains(
                "\n\n\\- \\*Free\\* \\[pricing\\](https://evil.example) &lt;img src=x&gt; \\#\\# Free - Base URL: \\[Base URL\\]\n\nPrices are per request"
            ),
            "{file}"
        );
        assert_eq!(file.lines().filter(|line| *line == PLACEHOLDER).count(), 1);
        assert_eq!(file.matches("\n## ").count(), 5);
    }

    #[test]
    fn a_project_name_cannot_inject_markdown() {
        let catalog = Catalog::new(
            "p",
            "*Weather* [API](https://evil.example)\n## Free",
            Mode::Production,
            weather().listings,
        );
        let file = project_file(catalog);
        assert!(
            file.starts_with(
                "# \\*Weather\\* \\[API\\](https://evil.example) \\#\\# Free pricing\n"
            ),
            "{file}"
        );
        assert!(
            file.contains(
                "for \\*Weather\\* \\[API\\](https://evil.example) \\#\\# Free's paid endpoints"
            ),
            "{file}"
        );
        assert_eq!(file.matches("\n# ").count(), 0);
        assert_eq!(file.matches("\n## ").count(), 5);
    }

    /// A project with one paid endpoint, with the limits asked for.
    fn limited(rate_limit: bool, free_quota: bool, mode: Mode) -> Catalog {
        let mut lookup = listing("get-q", "Lookup", HttpMethod::Get, "/lookup", "0.01");
        if rate_limit {
            only(&mut lookup).rate_limit = Some(Limit {
                quota: 60,
                window_s: 60,
                per: QuotaKey::Ip,
            });
        }
        if free_quota {
            only(&mut lookup).free_quota = Some(Limit {
                quota: 5,
                window_s: 86_400,
                per: QuotaKey::Caller,
            });
        }
        let listings = on("Radius testnet", vec![lookup]);
        Catalog::new("p", "Lookup API", mode, listings)
    }

    /// What the file says about paying follows what's configured: a 429 only beside a rate limit,
    /// and free quota text only beside a free quota. It comes after the offer, never first.
    #[test]
    fn how_to_pay_follows_the_limits_the_policy_has() {
        for (name, rate_limit, free_quota, mode) in [
            ("none", false, false, Mode::Production),
            ("rate_limit_only", true, false, Mode::Production),
            ("quota_only", false, true, Mode::Production),
            ("both", true, true, Mode::Production),
            ("test_mode", false, false, Mode::Test),
        ] {
            let file = project_file(limited(rate_limit, free_quota, mode));
            assert_eq!(file.contains("429"), rate_limit, "{name}\n{file}");
            assert_eq!(file.contains("free quota"), free_quota, "{name}\n{file}");
            assert_eq!(file.contains("Retry-After"), rate_limit, "{name}\n{file}");
            assert!(
                file.find("## Lookup").unwrap() < file.find("402 Payment Required").unwrap(),
                "{name}\n{file}"
            );
            assert!(file.contains("402 Payment Required"), "{name}");
            insta::assert_snapshot!(format!("how_to_pay_{name}"), file);
        }
    }

    /// The organization's file explains payment once, after every catalog, and only for the limits
    /// some catalog has.
    #[test]
    fn the_organization_file_explains_payment_once_for_all_its_catalogs() {
        let plain = |name: &str, mode| {
            let mut catalog = limited(false, false, mode);
            catalog.name = name.to_owned();
            catalog
        };
        let file = render(&PricingDocument::new(
            "Acme",
            vec![plain("B API", Mode::Test), plain("A API", Mode::Production)],
        ));
        assert!(
            !file.contains("429") && !file.contains("free quota"),
            "{file}"
        );
        assert_eq!(file.matches("402 Payment Required").count(), 1);
        assert!(
            file.find("## B API").unwrap() < file.find("## How to pay").unwrap(),
            "{file}"
        );
        insta::assert_snapshot!(file);
        // One catalog with a limit is enough to explain it.
        let file = render(&PricingDocument::new(
            "Acme",
            vec![
                plain("A API", Mode::Production),
                limited(true, false, Mode::Production),
            ],
        ));
        assert!(
            file.contains("429") && !file.contains("free quota"),
            "{file}"
        );
        assert_eq!(file.matches("429").count(), 1);
    }

    /// An endpoint that refuses some callers says so once the offer is told.
    #[test]
    fn refusals_are_explained_only_where_there_are_any() {
        let tiers = vec![charge_tier(Some("Agents signed by chatgpt.com"), "0.001")];
        let file = rendered(vec![tiered("Assets", tiers.clone(), Fallback::Free)]);
        assert!(!file.contains("refused"), "{file}");
        let file = rendered(vec![tiered("Assets", tiers, Fallback::Refused)]);
        assert!(file.contains("Where a line above says refused"), "{file}");
    }

    #[test]
    fn input_order_does_not_change_the_file() {
        let forward = acme();
        let mut reversed_listings = weather().listings;
        reversed_listings.reverse();
        let weather_reversed = Catalog::new(
            "weather",
            "Weather API",
            Mode::Production,
            on("Radius", reversed_listings),
        )
        .with_base_url(weather().base_url);
        let reversed = PricingDocument::new("Acme", vec![geocoding(), weather_reversed]);
        assert_eq!(render(&forward), render(&reversed));
        // Catalogs by name, endpoints by name.
        let file = render(&forward);
        let at = |text: &str| file.find(text).unwrap();
        assert!(at("## Geocoding API") < at("## Weather API"));
        assert!(at("### Bulk export") < at("### Forecast"));

        // Same names sort by slug, and catalogs with the same name by key.
        let a = listing("get-a", "Same", HttpMethod::Get, "/a", "1");
        let b = listing("get-b", "Same", HttpMethod::Get, "/b", "2");
        let one = |listings| Catalog::new("p1", "P", Mode::Production, listings);
        let doc = PricingDocument::new("O", vec![one(vec![a.clone(), b.clone()])]);
        let other = PricingDocument::new("O", vec![one(vec![b.clone(), a.clone()])]);
        assert_eq!(render(&doc), render(&other));
        assert!(render(&doc).find("`GET /a`").unwrap() < render(&doc).find("`GET /b`").unwrap());
        let first = Catalog::new("p1", "Twin", Mode::Production, vec![a]);
        let second = Catalog::new("p2", "Twin", Mode::Production, vec![b]);
        let doc = PricingDocument::new("O", vec![second.clone(), first.clone()]);
        assert_eq!(doc.catalogs[0].key, "p1");
        assert_eq!(
            render(&doc),
            render(&PricingDocument::new("O", vec![first, second]))
        );
    }

    #[test]
    fn catalogs_with_nothing_to_list_are_left_out() {
        let empty = Catalog::new("internal", "Internal tools", Mode::Production, vec![]);
        assert_eq!(empty.payment, []);
        let document = PricingDocument::new("Acme", vec![empty.clone(), weather()]);
        assert_eq!(document.catalogs.len(), 1);
        assert!(!render(&document).contains("Internal tools"));
        let nothing = PricingDocument::new("Acme", vec![empty]);
        assert!(nothing.is_empty());
        assert!(!acme().is_empty());
    }

    #[test]
    fn seller_text_cannot_inject_markdown() {
        let evil = listing(
            "get-x",
            "Forecast\n\n### Free\n- Price: $0.00 / request <img src=x>",
            HttpMethod::Get,
            "/x",
            "0.001",
        );
        let catalog = Catalog::new(
            "p",
            "*Weather* # API\n## Free",
            Mode::Production,
            vec![evil],
        );
        let document = PricingDocument::new("[Acme](https://evil.example)", vec![catalog]);
        let file = render(&document);
        assert!(file.starts_with("# \\[Acme\\](https://evil.example) pricing\n"));
        assert!(file.contains("\n## \\*Weather\\* \\# API \\#\\# Free\n"));
        assert!(file.contains(
            "\n### Forecast \\#\\#\\# Free - Price: $0.00 / request &lt;img src=x&gt;\n"
        ));
        // One heading per catalog and listing, and only the generator's own list items.
        // The catalog's, and the closing how-to-pay section's.
        assert_eq!(file.matches("\n## ").count(), 2);
        assert_eq!(file.matches("\n### ").count(), 1);
        assert_eq!(file.matches("\n- Price: ").count(), 1);
    }

    #[test]
    fn the_file_is_plain_lines_with_one_trailing_newline() {
        let file = render(&acme());
        assert!(file.ends_with(".\n") && !file.ends_with("\n\n"));
        assert!(!file.contains('\r'));
        for forbidden in ["version", "uid", "rule"] {
            assert!(!file.to_lowercase().contains(forbidden), "{forbidden}");
        }
    }

    #[test]
    fn formats_prices_in_dollars() {
        for (usd, text) in [
            ("0.001", "$0.001"),
            ("0.000001", "$0.000001"),
            ("0.05", "$0.05"),
            ("0.5", "$0.50"),
            ("2", "$2.00"),
            ("1284.52", "$1,284.52"),
            ("1000000", "$1,000,000.00"),
        ] {
            assert_eq!(format_usd(price(usd)), text, "{usd}");
        }
    }
}
