//! What facilitators say they settle. Each facilitator's `GET /supported` lists the kinds
//! (network, asset and scheme) it verifies and settles; the catalog says what the platform
//! offers. A token the catalog lists before its facilitator serves it, or one the facilitator has
//! dropped, can't be paid for, so it's offered as coming soon and refused in a policy until the
//! facilitator lists it: the catalog declares, the facilitator confirms.

use std::collections::{HashMap, HashSet};

use alloy_primitives::Address;

use super::catalog::{ASSETS, Asset, NETWORKS, Network, Scheme, Status};

/// One way a facilitator settles payments, as its `/supported` lists them.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Kind {
    /// CAIP-2.
    pub network: String,
    pub asset: Address,
    pub scheme: Scheme,
}

/// What each facilitator reported, by its URL as the catalog names it. A facilitator that hasn't
/// been heard from yet is trusted to settle what the catalog says it does, so a facilitator
/// outage never stops a policy being written: what it would refuse, it refuses at payment time.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Settleable {
    facilitators: HashMap<String, HashSet<Kind>>,
}

impl Settleable {
    /// Nothing heard from any facilitator: the catalog alone decides.
    pub fn unknown() -> Self {
        Self::default()
    }

    /// What every facilitator would report if it served the catalog exactly. For tests.
    pub fn all_of_catalog() -> Self {
        let mut settleable = Self::unknown();
        for network in NETWORKS {
            let Some(facilitator) = network.facilitator else {
                continue;
            };
            let kinds = ASSETS
                .iter()
                .filter(|asset| asset.chain == network.chain)
                .flat_map(|asset| {
                    asset.schemes.iter().map(|scheme| Kind {
                        network: network.caip2(),
                        asset: asset.address,
                        scheme: *scheme,
                    })
                });
            settleable.extend(facilitator, kinds);
        }
        settleable
    }

    /// Replaces what's known of `facilitator` with `kinds`.
    pub fn set(&mut self, facilitator: &str, kinds: impl IntoIterator<Item = Kind>) {
        self.facilitators
            .insert(facilitator.to_owned(), kinds.into_iter().collect());
    }

    /// Adds `kinds` to what's known of `facilitator` (which may be nothing yet).
    pub fn extend(&mut self, facilitator: &str, kinds: impl IntoIterator<Item = Kind>) {
        self.facilitators
            .entry(facilitator.to_owned())
            .or_default()
            .extend(kinds);
    }

    /// Whether `facilitator` has been heard from.
    pub fn knows(&self, facilitator: &str) -> bool {
        self.facilitators.contains_key(facilitator)
    }

    /// The facilitators heard from, with how many kinds each settles.
    pub fn facilitators(&self) -> impl Iterator<Item = (&str, usize)> {
        self.facilitators
            .iter()
            .map(|(url, kinds)| (url.as_str(), kinds.len()))
    }

    /// Whether `asset` on `network` can be paid for with `scheme` today: both are available in
    /// the catalog, the network has a facilitator, and that facilitator either lists the kind or
    /// hasn't been heard from yet.
    pub fn settles(&self, network: &Network, asset: &Asset, scheme: Scheme) -> bool {
        if network.status != Status::Available || asset.status != Status::Available {
            return false;
        }
        let Some(facilitator) = network.facilitator else {
            return false;
        };
        match self.facilitators.get(facilitator) {
            None => true,
            Some(kinds) => kinds.contains(&Kind {
                network: network.caip2(),
                asset: asset.address,
                scheme,
            }),
        }
    }

    /// Whether any of `asset`'s schemes can be paid for on `network` today.
    pub fn settles_asset(&self, network: &Network, asset: &Asset) -> bool {
        asset
            .schemes
            .iter()
            .any(|scheme| self.settles(network, asset, *scheme))
    }

    /// Whether any token on `network` can be paid for today.
    pub fn settles_on(&self, network: &Network) -> bool {
        network
            .assets()
            .any(|asset| self.settles_asset(network, asset))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pricing::catalog::{self, Mode};

    fn base_sepolia() -> &'static Network {
        catalog::network("eip155:84532").unwrap()
    }

    fn usdc() -> &'static Asset {
        base_sepolia()
            .assets()
            .find(|asset| asset.symbol == "USDC")
            .unwrap()
    }

    fn sbc() -> &'static Asset {
        base_sepolia()
            .assets()
            .find(|asset| asset.symbol == "SBC")
            .unwrap()
    }

    #[test]
    fn trusts_the_catalog_until_a_facilitator_is_heard_from() {
        let unknown = Settleable::unknown();
        assert!(unknown.settles(base_sepolia(), usdc(), Scheme::Exact));
        assert!(unknown.settles_on(base_sepolia()));
        assert!(!unknown.knows("https://facilitator.testnet.radiustech.xyz"));
    }

    #[test]
    fn once_heard_from_a_facilitator_decides() {
        let mut settleable = Settleable::unknown();
        settleable.set(
            "https://facilitator.testnet.radiustech.xyz",
            [Kind {
                network: "eip155:84532".to_owned(),
                asset: sbc().address,
                scheme: Scheme::Exact,
            }],
        );
        assert!(settleable.settles(base_sepolia(), sbc(), Scheme::Exact));
        assert!(!settleable.settles(base_sepolia(), usdc(), Scheme::Exact));
        assert!(!settleable.settles_asset(base_sepolia(), usdc()));
        assert!(settleable.settles_on(base_sepolia()));
        // Radius testnet shares the facilitator, which listed nothing for it.
        let radius_testnet = catalog::network("eip155:72344").unwrap();
        assert!(!settleable.settles_on(radius_testnet));
        // The mainnet facilitator hasn't been heard from, so the catalog still decides there.
        let base = catalog::network("eip155:8453").unwrap();
        assert!(settleable.settles_on(base));
    }

    #[test]
    fn a_facilitator_that_lists_nothing_settles_nothing() {
        let mut settleable = Settleable::unknown();
        settleable.set("https://facilitator.testnet.radiustech.xyz", []);
        assert!(settleable.knows("https://facilitator.testnet.radiustech.xyz"));
        assert!(!settleable.settles_on(base_sepolia()));
        // Nothing of the mode can be paid for, so the catalog alone decides the defaults: a
        // policy must still compile, and the facilitator refuses the payments itself.
        assert_eq!(
            catalog::defaults_for(Mode::Test, &settleable),
            catalog::defaults_for(Mode::Test, &Settleable::unknown())
        );
    }

    #[test]
    fn the_whole_catalog_settles_everything_available() {
        let all = Settleable::all_of_catalog();
        for network in NETWORKS {
            assert!(all.knows(network.facilitator.unwrap()), "{}", network.label);
            for asset in network.assets() {
                for scheme in asset.schemes {
                    assert_eq!(
                        all.settles(network, asset, *scheme),
                        network.status == Status::Available && asset.status == Status::Available,
                        "{} on {}",
                        asset.symbol,
                        network.label
                    );
                }
            }
        }
        assert_eq!(
            catalog::defaults_for(Mode::Test, &all),
            catalog::defaults_for(Mode::Test, &Settleable::unknown())
        );
    }
}
