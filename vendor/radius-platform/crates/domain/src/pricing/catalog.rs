//! Every payment option the platform offers: modes, networks, the assets on each network, and
//! schemes. Forms, validation and the policy all read this registry, so adding a network or a
//! token is a new entry here (plus an address validator if it brings a new address format), not a
//! migration or a new form component.
//!
//! Networks are identified by their CAIP-2 ID (`eip155:8453`) and assets by their contract address
//! on that network (or its symbol there, in policies).

use std::fmt;

use alloy_chains::{Chain, NamedChain};
use alloy_primitives::{Address, ChainId, address};
use serde::{Deserialize, Serialize};

use super::settleable::Settleable;

/// Whether a payment option can be chosen.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    Available,
    /// Listed so the UI can show what's next, but not selectable.
    ComingSoon,
}

/// Test settings pay with testnet tokens; production settings move real money.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    Test,
    Production,
}

impl Mode {
    pub const ALL: [Mode; 2] = [Mode::Test, Mode::Production];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Test => "test",
            Self::Production => "production",
        }
    }

    pub fn parse(text: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|mode| mode.as_str() == text)
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::Test => "Test",
            Self::Production => "Production",
        }
    }

    /// The mode a project switches to from this one.
    pub const fn other(self) -> Self {
        match self {
            Self::Test => Self::Production,
            Self::Production => Self::Test,
        }
    }
}

/// How a payer proves payment. x402 is the only one today; MPP comes later.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Protocol {
    X402,
}

/// The x402 payment scheme. `exact` charges the listed price; `upto` comes later.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Scheme {
    Exact,
}

impl Scheme {
    pub const ALL: [Scheme; 1] = [Scheme::Exact];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Exact => "exact",
        }
    }

    pub fn parse(text: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|scheme| scheme.as_str() == text)
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::Exact => "Exact amount",
        }
    }

    pub const fn status(self) -> Status {
        match self {
            Self::Exact => Status::Available,
        }
    }
}

/// How prices are set. `flat` is one price per call; per-parameter and `upto` come later.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PriceModelKind {
    Flat,
}

impl PriceModelKind {
    pub const ALL: [PriceModelKind; 1] = [PriceModelKind::Flat];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Flat => "flat",
        }
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::Flat => "Price per call",
        }
    }

    pub const fn status(self) -> Status {
        match self {
            Self::Flat => Status::Available,
        }
    }
}

/// The address format a network uses. A wallet registered for one family works on every network
/// of that family.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AddressFamily {
    /// 20-byte hex addresses, EIP-55 checksummed.
    Evm,
}

impl AddressFamily {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Evm => "evm",
        }
    }

    pub fn parse(text: &str) -> Option<Self> {
        (text == "evm").then_some(Self::Evm)
    }
}

/// How a token is moved on the payer's behalf once they sign. The gate and facilitator need it
/// to build and settle the payment; nothing in the MVP signs yet.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum TransferMethod {
    /// EIP-3009 `transferWithAuthorization`.
    Eip3009,
    /// ERC-2612 `permit`.
    Erc2612Permit,
}

impl TransferMethod {
    /// The method as x402's `exact` scheme names it in a requirement's `extra`
    /// (`assetTransferMethod`), which the facilitators' `/supported` kinds use too: an ERC-2612
    /// token is moved through Permit2.
    pub fn x402_name(self) -> &'static str {
        match self {
            Self::Eip3009 => "eip3009",
            Self::Erc2612Permit => "permit2",
        }
    }
}

/// The EIP-712 domain a token's signatures (EIP-3009 and ERC-2612 alike) are made against. It
/// can't be read from every token (several revert on `eip712Domain()`), so the catalog declares
/// it, and the compiled policy carries it to gates so buyers can sign.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Eip712Domain {
    pub name: &'static str,
    pub version: &'static str,
}

/// How the platform reads wallets on a network: their balances and recent transfers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reader {
    /// The Radius dashboard API (`dash_findTransactionsByAddress`) over the network's RPC.
    Radius,
    /// Alchemy's Transfers API, through an Alchemy endpoint for the network.
    Alchemy,
    /// Tempo's REST API (`api.tempo.xyz`), which serves both Tempo networks by chain ID.
    TempoApi,
}

/// A chain payments settle on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Network {
    pub chain: Chain,
    pub label: &'static str,
    pub mode: Mode,
    pub address_family: AddressFamily,
    pub status: Status,
    /// The facilitator that verifies and settles payments on this network by default (the same
    /// defaults radius-sdk 0.6 uses). None where there is no default: sellers name their own, and
    /// the network can't be chosen until one exists.
    pub facilitator: Option<&'static str>,
    /// The same network in the other mode (Radius testnet for Radius), where a project's accepted
    /// tokens move when it switches modes. Every network has one, so the two modes offer the
    /// same networks, and each network's tokens are the same on both; keep it that way when
    /// adding a network or a token.
    pub counterpart: Chain,
    /// The block explorer, whose `/tx/{hash}` and `/address/{address}` pages transfers link to.
    pub explorer: &'static str,
    /// How wallets on it are read.
    pub reader: Reader,
}

impl Network {
    pub fn chain_id(&self) -> ChainId {
        self.chain.id()
    }

    /// The same network in the other mode.
    pub fn counterpart(&self) -> &'static Network {
        NETWORKS
            .iter()
            .find(|network| network.chain == self.counterpart)
            .expect("every network's counterpart is in the catalog")
    }

    /// The CAIP-2 ID, e.g. `eip155:8453`, which identifies the network everywhere outside Rust.
    pub fn caip2(&self) -> String {
        caip2(self.chain)
    }

    /// The assets that can be paid with on this network.
    pub fn assets(&self) -> impl Iterator<Item = &'static Asset> + '_ {
        ASSETS.iter().filter(move |asset| asset.chain == self.chain)
    }
}

/// A token on one network. The same symbol can differ between networks (SBC has 18 decimals on
/// Base but 6 on Base Sepolia and Radius), so decimals always come from this entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Asset {
    pub chain: Chain,
    pub symbol: &'static str,
    pub label: &'static str,
    pub address: Address,
    pub decimals: u8,
    pub transfer_method: TransferMethod,
    pub eip712: Eip712Domain,
    pub schemes: &'static [Scheme],
    pub status: Status,
}

/// `eip155:<chain id>`: the CAIP-2 ID of an EVM chain.
pub fn caip2(chain: Chain) -> String {
    format!("eip155:{}", chain.id())
}

pub const RADIUS_TESTNET: Chain = Chain::from_named(NamedChain::RadiusTestnet);
pub const RADIUS: Chain = Chain::from_named(NamedChain::Radius);
pub const BASE_SEPOLIA: Chain = Chain::from_named(NamedChain::BaseSepolia);
pub const BASE: Chain = Chain::from_named(NamedChain::Base);
pub const TEMPO_MODERATO: Chain = Chain::from_named(NamedChain::TempoModerato);
pub const TEMPO: Chain = Chain::from_named(NamedChain::Tempo);

const EXACT: &[Scheme] = &[Scheme::Exact];
/// EIP-712 domain of SBC on every network, per the Stable Coin Inc. facilitator docs.
const SBC_DOMAIN: Eip712Domain = Eip712Domain {
    name: "Stable Coin",
    version: "1",
};
/// USDC's domain name differs between Base ("USD Coin") and Base Sepolia ("USDC"), per Circle.
const USDC_BASE_DOMAIN: Eip712Domain = Eip712Domain {
    name: "USD Coin",
    version: "2",
};
const USDC_BASE_SEPOLIA_DOMAIN: Eip712Domain = Eip712Domain {
    name: "USDC",
    version: "2",
};
/// A TIP-20 token's EIP-2612 domain is its `name()` and version "1" (Tempo TIP-1004); OUSD is
/// "OpenUSD" on both Tempo networks.
const OUSD_DOMAIN: Eip712Domain = Eip712Domain {
    name: "OpenUSD",
    version: "1",
};

/// Every network, test networks first. Each network belongs to exactly one mode and has its
/// counterpart in the other.
pub const NETWORKS: &[Network] = &[
    Network {
        chain: RADIUS_TESTNET,
        label: "Radius testnet",
        mode: Mode::Test,
        address_family: AddressFamily::Evm,
        status: Status::Available,
        facilitator: Some("https://facilitator.testnet.radiustech.xyz"),
        counterpart: RADIUS,
        explorer: "https://testnet.radiustech.xyz",
        reader: Reader::Radius,
    },
    Network {
        chain: BASE_SEPOLIA,
        label: "Base Sepolia",
        mode: Mode::Test,
        address_family: AddressFamily::Evm,
        status: Status::Available,
        facilitator: Some("https://facilitator.testnet.radiustech.xyz"),
        counterpart: BASE,
        explorer: "https://sepolia.basescan.org",
        reader: Reader::Alchemy,
    },
    Network {
        chain: TEMPO_MODERATO,
        label: "Tempo Moderato",
        mode: Mode::Test,
        address_family: AddressFamily::Evm,
        status: Status::Available,
        facilitator: Some("https://facilitator.testnet.radiustech.xyz"),
        counterpart: TEMPO,
        explorer: "https://explore.testnet.tempo.xyz",
        reader: Reader::TempoApi,
    },
    Network {
        chain: RADIUS,
        label: "Radius",
        mode: Mode::Production,
        address_family: AddressFamily::Evm,
        status: Status::Available,
        facilitator: Some("https://facilitator.radiustech.xyz"),
        counterpart: RADIUS_TESTNET,
        explorer: "https://network.radiustech.xyz",
        reader: Reader::Radius,
    },
    Network {
        chain: BASE,
        label: "Base",
        mode: Mode::Production,
        address_family: AddressFamily::Evm,
        status: Status::Available,
        facilitator: Some("https://facilitator.radiustech.xyz"),
        counterpart: BASE_SEPOLIA,
        explorer: "https://basescan.org",
        reader: Reader::Alchemy,
    },
    Network {
        chain: TEMPO,
        label: "Tempo",
        mode: Mode::Production,
        address_family: AddressFamily::Evm,
        status: Status::Available,
        facilitator: Some("https://facilitator.radiustech.xyz"),
        counterpart: TEMPO_MODERATO,
        explorer: "https://explore.tempo.xyz",
        reader: Reader::TempoApi,
    },
];

/// Every asset. Addresses and decimals come from the Stable Coin Inc. x402 facilitator docs and
/// SBC token list, Circle's USDC addresses and Tempo's token list (tokenlist.tempo.xyz);
/// `tests/onchain_catalog.rs` checks them on-chain.
pub const ASSETS: &[Asset] = &[
    Asset {
        chain: RADIUS_TESTNET,
        symbol: "SBC",
        label: "Stable Coin (SBC)",
        address: address!("0x33ad9e4BD16B69B5BFdED37D8B5D9fF9aba014Fb"),
        decimals: 6,
        transfer_method: TransferMethod::Eip3009,
        eip712: SBC_DOMAIN,
        schemes: EXACT,
        status: Status::Available,
    },
    Asset {
        chain: BASE_SEPOLIA,
        symbol: "USDC",
        label: "USD Coin (USDC)",
        address: address!("0x036CbD53842c5426634e7929541eC2318f3dCF7e"),
        decimals: 6,
        transfer_method: TransferMethod::Eip3009,
        eip712: USDC_BASE_SEPOLIA_DOMAIN,
        schemes: EXACT,
        status: Status::Available,
    },
    Asset {
        chain: BASE_SEPOLIA,
        symbol: "SBC",
        label: "Stable Coin (SBC)",
        address: address!("0xf9FB20B8E097904f0aB7d12e9DbeE88f2dcd0F16"),
        decimals: 6,
        transfer_method: TransferMethod::Erc2612Permit,
        eip712: SBC_DOMAIN,
        schemes: EXACT,
        status: Status::Available,
    },
    Asset {
        chain: TEMPO_MODERATO,
        symbol: "OUSD",
        label: "OpenUSD (OUSD)",
        // The same address on both Tempo networks. A TIP-20 precompile: EIP-2612 permit, no EIP-3009.
        address: OUSD_ADDRESS,
        decimals: 6,
        transfer_method: TransferMethod::Erc2612Permit,
        eip712: OUSD_DOMAIN,
        schemes: EXACT,
        status: Status::Available,
    },
    Asset {
        chain: RADIUS,
        symbol: "SBC",
        label: "Stable Coin (SBC)",
        address: address!("0x33ad9e4BD16B69B5BFdED37D8B5D9fF9aba014Fb"),
        decimals: 6,
        transfer_method: TransferMethod::Eip3009,
        eip712: SBC_DOMAIN,
        schemes: EXACT,
        status: Status::Available,
    },
    Asset {
        chain: BASE,
        symbol: "USDC",
        label: "USD Coin (USDC)",
        address: address!("0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"),
        decimals: 6,
        transfer_method: TransferMethod::Eip3009,
        eip712: USDC_BASE_DOMAIN,
        schemes: EXACT,
        status: Status::Available,
    },
    Asset {
        chain: BASE,
        symbol: "SBC",
        label: "Stable Coin (SBC)",
        address: address!("0xfdcC3dd6671eaB0709A4C0f3F53De9a333d80798"),
        // 18, unlike SBC on every other network.
        decimals: 18,
        transfer_method: TransferMethod::Erc2612Permit,
        eip712: SBC_DOMAIN,
        schemes: EXACT,
        status: Status::Available,
    },
    Asset {
        chain: TEMPO,
        symbol: "OUSD",
        label: "OpenUSD (OUSD)",
        address: OUSD_ADDRESS,
        decimals: 6,
        transfer_method: TransferMethod::Erc2612Permit,
        eip712: OUSD_DOMAIN,
        schemes: EXACT,
        status: Status::Available,
    },
];

/// OUSD (OpenUSD), Tempo's recommended stablecoin, at the same address on Tempo and Moderato.
const OUSD_ADDRESS: Address = address!("0x20c0000000000000000000006a37da5c996874be");

// Prices have six decimal places, so every token needs at least six (see `micros_to_atomic`).
const _: () = {
    let mut i = 0;
    while i < ASSETS.len() {
        assert!(
            ASSETS[i].decimals >= 6,
            "catalog assets need at least 6 decimals"
        );
        i += 1;
    }
};

/// The network with this CAIP-2 ID.
pub fn network(caip2_id: &str) -> Option<&'static Network> {
    NETWORKS.iter().find(|network| network.caip2() == caip2_id)
}

/// The asset at `address` on `network`.
pub fn asset(network: &Network, address: Address) -> Option<&'static Asset> {
    network.assets().find(|asset| asset.address == address)
}

/// The networks of a mode, in catalog order.
pub fn networks(mode: Mode) -> impl Iterator<Item = &'static Network> {
    NETWORKS.iter().filter(move |network| network.mode == mode)
}

/// The settings a new project starts with, and that a mode switch falls back to: the first of
/// [`defaults_for`].
pub fn default_for(
    mode: Mode,
    settleable: &Settleable,
) -> (&'static Network, &'static Asset, Scheme) {
    defaults_for(mode, settleable)
        .into_iter()
        .next()
        .expect("every mode has a default token")
}

/// What a project accepts until it chooses: every available network of the mode with each of its
/// available assets (and the asset's first scheme its facilitator settles), in catalog order. A
/// token whose facilitator doesn't settle it, or whose network has no facilitator, is left out
/// like one that isn't available ([`Settleable::settles`]). The first
/// entry is [`default_for`]'s.
pub fn defaults_for(
    mode: Mode,
    settleable: &Settleable,
) -> Vec<(&'static Network, &'static Asset, Scheme)> {
    let defaults = |settleable: &Settleable| -> Vec<_> {
        networks(mode)
            .flat_map(|network| {
                network.assets().filter_map(move |asset| {
                    asset
                        .schemes
                        .iter()
                        .find(|scheme| settleable.settles(network, asset, **scheme))
                        .map(|scheme| (network, asset, *scheme))
                })
            })
            .collect()
    };
    let settled = defaults(settleable);
    if settled.is_empty() {
        // The mode's facilitators report nothing of the catalog: an outage or a misconfiguration,
        // which the facilitators answer for at payment time. A policy must still compile, so the
        // catalog alone decides.
        return defaults(&Settleable::unknown());
    }
    settled
}

/// What [`defaults_for`] gives each mode, as text: one line per option with exactly the fields a
/// compiled charge copies from the catalog (scheme, network, asset address, decimals and
/// facilitator), modes and options in catalog order. Equal text means a policy that lists no
/// tokens compiles to the same `accepts`. The platform hashes it into `catalog_version` to find
/// the policies compiled before the defaults changed, so keep it deterministic and add a field
/// here when the compiler starts copying another one from the catalog.
///
/// It describes the catalog alone ([`Settleable::unknown`]), not what the facilitators settle
/// right now, so it changes only with a release.
pub fn defaults_manifest() -> String {
    let catalog_alone = Settleable::unknown();
    let mut manifest = String::new();
    for mode in Mode::ALL {
        for (network, asset, scheme) in defaults_for(mode, &catalog_alone) {
            manifest.push_str(&format!(
                "{mode} {scheme} {network} {asset:#x} {decimals} {facilitator}\n",
                scheme = scheme.as_str(),
                network = network.caip2(),
                asset = asset.address,
                decimals = asset.decimals,
                facilitator = network.facilitator.unwrap_or("-"),
            ));
        }
    }
    manifest
}

impl fmt::Display for Mode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_caip2_ids_from_chain_ids() {
        assert_eq!(caip2(RADIUS_TESTNET), "eip155:72344");
        assert_eq!(caip2(RADIUS), "eip155:723487");
        assert_eq!(caip2(BASE_SEPOLIA), "eip155:84532");
        assert_eq!(caip2(BASE), "eip155:8453");
    }

    #[test]
    fn chains_have_the_documented_ids() {
        assert_eq!(RADIUS_TESTNET.id(), 72344);
        assert_eq!(RADIUS.id(), 723487);
        assert_eq!(BASE_SEPOLIA.id(), 84532);
        assert_eq!(BASE.id(), 8453);
        // Named chains compare equal to the same ID looked up at runtime.
        assert_eq!(RADIUS, Chain::from_id(723487));
    }

    #[test]
    fn the_defaults_manifest_lists_every_default_option_by_mode() {
        let manifest = defaults_manifest();
        let lines: Vec<_> = manifest.lines().collect();
        let count = |mode| defaults_for(mode, &Settleable::unknown()).len();
        assert_eq!(lines.len(), count(Mode::Test) + count(Mode::Production));
        assert_eq!(
            lines[0],
            "test exact eip155:72344 0x33ad9e4bd16b69b5bfded37d8b5d9ff9aba014fb 6 \
             https://facilitator.testnet.radiustech.xyz"
        );
        assert!(
            lines
                .last()
                .unwrap()
                .starts_with("production exact eip155:8453 ")
        );
        assert_eq!(manifest, defaults_manifest());
    }

    #[test]
    fn lists_the_mvp_options_by_mode() {
        let labels = |mode| networks(mode).map(|n| n.label).collect::<Vec<_>>();
        assert_eq!(
            labels(Mode::Test),
            ["Radius testnet", "Base Sepolia", "Tempo Moderato"]
        );
        assert_eq!(labels(Mode::Production), ["Radius", "Base", "Tempo"]);

        let symbols = |chain: Chain| {
            NETWORKS
                .iter()
                .find(|n| n.chain == chain)
                .unwrap()
                .assets()
                .map(|a| a.symbol)
                .collect::<Vec<_>>()
        };
        assert_eq!(symbols(RADIUS_TESTNET), ["SBC"]);
        assert_eq!(symbols(BASE_SEPOLIA), ["USDC", "SBC"]);
        assert_eq!(symbols(RADIUS), ["SBC"]);
        assert_eq!(symbols(BASE), ["USDC", "SBC"]);
        assert_eq!(symbols(TEMPO), ["OUSD"]);
        assert_eq!(symbols(TEMPO_MODERATO), ["OUSD"]);
        assert!(NETWORKS.iter().all(|n| n.status == Status::Available));
        assert!(ASSETS.iter().all(|a| a.status == Status::Available));
    }

    #[test]
    fn each_network_has_its_counterpart_in_the_other_mode_with_the_same_tokens() {
        for network in NETWORKS {
            let counterpart = network.counterpart();
            assert_eq!(counterpart.mode, network.mode.other(), "{}", network.label);
            assert_eq!(
                counterpart.counterpart().chain,
                network.chain,
                "{}",
                network.label
            );
            assert_eq!(counterpart.address_family, network.address_family);
            let symbols =
                |network: &Network| network.assets().map(|a| a.symbol).collect::<Vec<_>>();
            assert_eq!(symbols(counterpart), symbols(network), "{}", network.label);
        }
        assert_eq!(Mode::Test.other(), Mode::Production);
        assert_eq!(Mode::Production.other(), Mode::Test);
    }

    #[test]
    fn every_asset_is_on_a_listed_network() {
        for asset in ASSETS {
            assert!(
                NETWORKS.iter().any(|n| n.chain == asset.chain),
                "{}",
                asset.label
            );
            assert!(!asset.schemes.is_empty());
        }
    }

    #[test]
    fn sbc_decimals_depend_on_the_network() {
        let sbc = |chain| {
            ASSETS
                .iter()
                .find(|a| a.chain == chain && a.symbol == "SBC")
                .unwrap()
        };
        assert_eq!(sbc(BASE).decimals, 18);
        assert_eq!(sbc(BASE_SEPOLIA).decimals, 6);
        assert_eq!(sbc(RADIUS).decimals, 6);
        assert_eq!(sbc(BASE).transfer_method, TransferMethod::Erc2612Permit);
        assert_eq!(sbc(BASE).eip712, SBC_DOMAIN);
    }

    /// Circle's domain name differs between the networks; a swap would compile and fail every
    /// signature.
    #[test]
    fn usdc_domains_depend_on_the_network() {
        let usdc = |chain| {
            ASSETS
                .iter()
                .find(|a| a.chain == chain && a.symbol == "USDC")
                .unwrap()
        };
        assert_eq!(usdc(BASE).eip712.name, "USD Coin");
        assert_eq!(usdc(BASE_SEPOLIA).eip712.name, "USDC");
        assert_eq!(usdc(BASE).eip712.version, "2");
        assert_eq!(usdc(BASE_SEPOLIA).eip712.version, "2");
        assert_eq!(usdc(BASE).transfer_method.x402_name(), "eip3009");
        assert_eq!(sbc_on(BASE).transfer_method.x402_name(), "permit2");
    }

    /// Tempo's tokens are precompiles with EIP-2612 permit and no EIP-3009; OUSD keeps one
    /// address and domain on both networks, and both are read through Tempo's API.
    #[test]
    fn tempo_lists_ousd_by_permit_on_both_networks() {
        for chain in [TEMPO, TEMPO_MODERATO] {
            let network = NETWORKS.iter().find(|n| n.chain == chain).unwrap();
            assert_eq!(network.reader, Reader::TempoApi, "{}", network.label);
            let ousd = network.assets().next().unwrap();
            assert_eq!(ousd.symbol, "OUSD");
            assert_eq!(ousd.address, OUSD_ADDRESS);
            assert_eq!(ousd.transfer_method, TransferMethod::Erc2612Permit);
            assert_eq!(ousd.eip712, OUSD_DOMAIN);
        }
        assert_eq!(TEMPO, Chain::from_id(4217));
        assert_eq!(TEMPO_MODERATO, Chain::from_id(42431));
        assert_eq!(network("eip155:42431").unwrap().counterpart().chain, TEMPO);
    }

    fn sbc_on(chain: alloy_chains::Chain) -> &'static Asset {
        ASSETS
            .iter()
            .find(|a| a.chain == chain && a.symbol == "SBC")
            .unwrap()
    }

    #[test]
    fn every_network_is_complete() {
        for network in NETWORKS {
            let counterpart = network.counterpart();
            assert_ne!(counterpart.mode, network.mode, "{}", network.label);
            assert_eq!(counterpart.counterpart, network.chain, "{}", network.label);
            let symbols = |network: &Network| {
                let mut symbols: Vec<_> = network.assets().map(|asset| asset.symbol).collect();
                symbols.sort_unstable();
                symbols
            };
            assert_eq!(symbols(network), symbols(counterpart), "{}", network.label);
            assert!(network.assets().next().is_some(), "{}", network.label);
            assert!(
                network.explorer.starts_with("https://") && !network.explorer.ends_with('/'),
                "{}",
                network.label
            );
            assert!(
                network.status != Status::Available || network.facilitator.is_some(),
                "{} is available without a facilitator",
                network.label
            );
            for asset in network.assets() {
                assert!(
                    !asset.schemes.is_empty(),
                    "{} on {}",
                    asset.symbol,
                    network.label
                );
                assert!(
                    !asset.eip712.name.is_empty(),
                    "{} on {}",
                    asset.symbol,
                    network.label
                );
            }
        }
        let mut ids: Vec<_> = NETWORKS.iter().map(Network::caip2).collect();
        ids.sort_unstable();
        ids.dedup();
        assert_eq!(ids.len(), NETWORKS.len());
    }

    #[test]
    fn looks_up_networks_and_assets_by_id() {
        let base = network("eip155:8453").unwrap();
        assert_eq!(base.label, "Base");
        assert!(network("eip155:1").is_none());
        let usdc = asset(base, address!("0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913")).unwrap();
        assert_eq!(usdc.symbol, "USDC");
        // Radius SBC's address isn't an asset on Base.
        assert!(asset(base, address!("0x33ad9e4BD16B69B5BFdED37D8B5D9fF9aba014Fb")).is_none());
    }

    #[test]
    fn defaults_to_the_first_available_entries() {
        let (network, asset, scheme) = default_for(Mode::Test, &Settleable::unknown());
        assert_eq!(
            (network.label, asset.symbol, scheme),
            ("Radius testnet", "SBC", Scheme::Exact)
        );
        let (network, asset, _) = default_for(Mode::Production, &Settleable::unknown());
        assert_eq!((network.label, asset.symbol), ("Radius", "SBC"));
    }

    #[test]
    fn a_mode_accepts_every_available_token_until_it_chooses() {
        let labels = |mode| {
            defaults_for(mode, &Settleable::unknown())
                .into_iter()
                .map(|(network, asset, scheme)| (network.label, asset.symbol, scheme))
                .collect::<Vec<_>>()
        };
        assert_eq!(
            labels(Mode::Test),
            [
                ("Radius testnet", "SBC", Scheme::Exact),
                ("Base Sepolia", "USDC", Scheme::Exact),
                ("Base Sepolia", "SBC", Scheme::Exact),
                ("Tempo Moderato", "OUSD", Scheme::Exact),
            ]
        );
        assert_eq!(
            labels(Mode::Production),
            [
                ("Radius", "SBC", Scheme::Exact),
                ("Base", "USDC", Scheme::Exact),
                ("Base", "SBC", Scheme::Exact),
                ("Tempo", "OUSD", Scheme::Exact),
            ]
        );
        // The first is the single default a failed switch falls back to.
        for mode in Mode::ALL {
            let (network, asset, scheme) = default_for(mode, &Settleable::unknown());
            let first = defaults_for(mode, &Settleable::unknown())[0];
            assert_eq!(
                (network.chain, asset.address, scheme),
                (first.0.chain, first.1.address, first.2)
            );
        }
    }

    #[test]
    fn networks_name_their_default_facilitator() {
        let facilitators: Vec<_> = NETWORKS.iter().map(|n| (n.label, n.facilitator)).collect();
        assert_eq!(
            facilitators,
            [
                (
                    "Radius testnet",
                    Some("https://facilitator.testnet.radiustech.xyz")
                ),
                (
                    "Base Sepolia",
                    Some("https://facilitator.testnet.radiustech.xyz")
                ),
                (
                    "Tempo Moderato",
                    Some("https://facilitator.testnet.radiustech.xyz")
                ),
                ("Radius", Some("https://facilitator.radiustech.xyz")),
                ("Base", Some("https://facilitator.radiustech.xyz")),
                ("Tempo", Some("https://facilitator.radiustech.xyz")),
            ]
        );
    }
}
