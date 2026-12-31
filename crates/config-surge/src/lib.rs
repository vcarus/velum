#![forbid(unsafe_code)]
#![warn(missing_docs)]

//! Comment- and order-preserving Concrete Syntax Tree (CST) parser, surgical writer, semantic
//! profile compiler, Telegram MTProto secret utility, and Surge `.conf` importer for Velum
//! profiles (V001).

mod compile;
mod cst;
mod error;
mod import;
mod model;
mod mtproto;

#[cfg(test)]
mod tests;

pub use cst::{ProfileDocument, RawLine, Section, VELUM_DISABLED_PREFIX};
pub use error::{ConfigError, ProfileWarning, WarningCode};
pub use import::{
    BautaTomlSummary, ConvertedProxy, ImportReport, import_surge_profile,
    import_surge_profile_with_raw_toml,
};
pub use model::{
    BautaProxyConfig, BlockQuicMode, BuiltInPolicy, DEFAULT_TEST_TIMEOUT_SECS, GeneralConfig,
    HostEntry, HostValue, IpVersionPref, MasqueProxyConfig, MlDsaAlgorithm, NamedProxy,
    ParsedRuleLine, ProxyConfig, ProxyGroupConfig, ProxyGroupKind, RuleExpr, RuleKind, RuleOptions,
    ShadowsocksCipher, ShadowsocksProxyConfig, UdpUnsupportedBehaviour, VelumProfile,
};
pub use mtproto::{MtProtoSecret, MtProtoSecretMode, tg_proxy_links};
