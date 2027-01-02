#![forbid(unsafe_code)]
#![warn(missing_docs)]

//! Transport-agnostic control RPC contract shared by `velumd`, `velumctl`, and `Velum.app`
//! (telemetry, live connection snapshots, CST configuration edits, diagnostics bench, and
//! secret-redacted logs) (V001).

pub mod client;
pub mod logs;
pub mod rpc;
pub mod schema;
pub mod server;

#[cfg(test)]
mod tests;

pub use client::ControlClient;
pub use logs::{
    LogEntry, LogLevel, MAX_LOG_ENTRIES, RedactedLogBuffer, redact_secrets, redact_url_token,
};
pub use rpc::{ControlHandler, MAX_CONTROL_FRAME_BYTES, RpcError, read_frame, write_frame};
pub use schema::{
    ConfigDiffOverlayItem, ConfigDiffReport, ConfigMutation, ConnectionFilter, ConnectionSnapshot,
    ControlErrorCode, ControlRequest, ControlResponse, DEFAULT_GEOIP_MMDB_URL, DaemonSettingsPatch,
    DaemonSettingsView, DetachedConfigInfo, DiagnosticsBundle, DnsProbeResult, DoctorCheck,
    DoctorCheckStatus, DoctorGroupSummary, DoctorOverallStatus, DoctorReport, DryRunRuleResult,
    EnginePerformanceReport, ExternalResourceKind, ExternalResourceStatus, FakeIpEntry,
    GeneralView, GeoIpLookupView, GroupMemberStatus, HourlyTrafficBucket, HttpProbeReport,
    LatencyProbeResult, LockdownState, MAX_PCAP_CAPTURE_BYTES, MAX_PCAP_CAPTURE_PACKETS,
    MAX_PCAP_CAPTURE_SECS, ModuleView, OverviewSnapshot, PcapCaptureStatus, PoliciesSnapshot,
    PolicyCard, PolicyDiagnosticsReport, ProfileInfo, ProfileView, ProxyGroupCard, ProxyGroupView,
    ProxyView, RuleExplainReport, RuleExplainStepView, RuleHitStatView, SmartDecisionEntry,
    StunNatType, SubscriptionUsage, SurgeImportPreview, TelegramLinksResponse,
    TrafficDimensionEntry, TrafficPeriodSummary, TrafficStatPeriod, TrafficStatsReport,
    TrafficTotals, apply_config_mutations,
};
pub use server::serve_control_stream;
#[cfg(unix)]
pub use server::{MAX_CONTROL_CONNS, PeerVerifier, serve_unix_socket};
pub use velum_config_surge::{ProxyBlockQuic, SanitizeSummary};
pub use velum_core_types::OutboundMode;

/// Default Unix domain socket path served by `velumd` inside its `_velum`-owned runtime directory.
pub const DEFAULT_CONTROL_SOCKET: &str = "/var/run/velum/daemon/velumd.sock";
