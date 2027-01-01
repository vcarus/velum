#![forbid(unsafe_code)]
#![warn(missing_docs)]

//! Two-phase Surge rule evaluator backed by an arena byte-trie, IPv4/IPv6 CIDR tables,
//! `maxminddb` `GEOIP`/`IP-ASN` lookup, and `ArcSwap` hot-reload snapshots (V001).

mod domain_set;
mod engine;
mod mmdb;
mod parser;
mod rule;
mod ruleset_accel;
mod trie;
mod types;

#[cfg(test)]
mod tests;

pub use domain_set::DomainSetMatcher;
pub use engine::{
    Phase1Result, RouterEngine, RouterSnapshot, RuleExplainStep, RuleExplainTrace, RuleHitStat,
    RuleSource,
};
pub use mmdb::{EmptyGeoAsn, GeoAsnLookup, MaxMindGeoAsn, MmdbReader, StaticGeoAsnMap};
pub use parser::{
    MAX_RULE_NESTING_DEPTH, ParsedRuleLine, RuleResources, builtin_rule_set_text, parse_domain_set,
    parse_domain_set_matcher, parse_rule_line, parse_rule_set, parse_rules_text,
};
pub use rule::{CompiledRule, CompiledRuleKind, Condition, RuleSetEntry};
pub use ruleset_accel::RuleSetAccelerator;
pub use trie::DomainTrie;
pub use types::{
    CompileWarning, IpCidrNet, PortRange, PortSpec, ProtocolPredicate, RuleAction, RuleAttribution,
    RuleDecision, RuleParseError,
};
pub use velum_core_types::OutboundMode;
