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
mod sgmodule;

#[cfg(test)]
mod tests;

pub use compile::{compile_proxy_line, parse_ss_cipher};
pub use cst::{ProfileDocument, RawLine, Section, VELUM_DISABLED_PREFIX};
pub use error::{ConfigError, ProfileWarning, WarningCode};
pub use import::{
    BautaTomlSummary, ConvertedProxy, ImportReport, SanitizeSummary, SurgeImportOptions,
    expand_surge_includes, extract_include_targets, import_surge_detached_bundle,
    import_surge_profile, import_surge_profile_with_options, import_surge_profile_with_raw_toml,
    import_surge_profile_with_raw_toml_and_options, sanitize_profile_document,
};
pub use model::{
    BautaDatapath, BautaProxyConfig, BlockQuicMode, BuiltInPolicy, DEFAULT_TEST_TIMEOUT_SECS,
    GeneralConfig, HostEntry, HostValue, IpVersionPref, MODULE_OVERLAY_CST_INDEX,
    MasqueProxyConfig, MlDsaAlgorithm, NamedProxy, ParsedRuleLine, ProxyBlockQuic, ProxyConfig,
    ProxyGroupConfig, ProxyGroupKind, RuleExpr, RuleKind, RuleOptions, ShadowsocksCipher,
    ShadowsocksProxyConfig, UdpUnsupportedBehaviour, VelumProfile,
    compute_policy_priority_multiplier, expand_inline_group_members, matches_policy_filter,
    proxy_underlying_name,
};
pub use mtproto::{MtProtoSecret, MtProtoSecretMode, tg_proxy_links};
pub use sgmodule::{
    SgModuleInput, SgModuleMeta, SgModuleOverlayReport, parse_sgmodule_meta,
    sgmodule_system_matches_current_os, substitute_sgmodule_arguments, unescape_sgmodule_desc,
};
