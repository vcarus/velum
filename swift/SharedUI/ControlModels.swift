import Foundation

/// Canonical Unix socket paths and frame limits matching Rust `velum-control` and
/// `velum-platform-apple` constants (V001).
public enum VelumSocketPaths {
    /// Default Unix domain socket served by `velumd` inside its `_velum`-owned runtime directory.
    public static let defaultControlSocket = "/var/run/velum/daemon/velumd.sock"
    /// Default Unix domain socket served by `velum-helper` for emergency admin lockdown control.
    public static let helperAdminSocket = "/var/run/velum/helper-admin.sock"
    /// Maximum control RPC frame payload in bytes (`4 MiB`, matching `MAX_CONTROL_FRAME_BYTES`).
    public static let maxControlFrameBytes = 4 * 1024 * 1024
    /// Maximum helper IPC frame payload in bytes (`64 KiB`, matching `MAX_IPC_FRAME_BYTES`).
    public static let maxHelperFrameBytes = 64 * 1024
    /// Maximum captive-portal bypass duration permitted by `velum-helper` (`300 s`, V001).
    public static let maxCaptiveBypassSeconds: UInt16 = 300
}

// MARK: - Surge CST Quoting & Identifier Validation

/// Quotes a Surge token value matching `velum_config_surge::cst::format_surge_value` whenever it
/// is empty or contains delimiters (`=`, `,`, `(`, `)`, `#`, `;`, quotes, whitespace, or `//`).
public func formatSurgeValue(_ raw: String) -> String {
    let needsQuotes =
        raw.isEmpty
        || raw.contains("//")
        || raw.contains(where: { ",\" \t#;()=".contains($0) })
    guard needsQuotes else { return raw }
    let escaped = raw
        .replacingOccurrences(of: "\\", with: "\\\\")
        .replacingOccurrences(of: "\"", with: "\\\"")
    return "\"\(escaped)\""
}

/// Validates a Surge LHS identifier (proxy, group, or host key), rejecting empty values or names
/// containing `=`, `\r`, or `\n` that would corrupt CST key/value splitting (V001).
public func isValidSurgeIdentifier(_ raw: String) -> Bool {
    let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
    guard !trimmed.isEmpty else { return false }
    return !raw.contains("=") && !raw.contains("\r") && !raw.contains("\n")
}

// MARK: - Core Rust Enum Wire Types

/// Layer-4 transport protocol matching `velum_core_types::TransportProtocol`.
public enum TransportProtocol: String, Codable, Sendable, Equatable, Hashable, CaseIterable {
    case tcp = "Tcp"
    case udp = "Udp"

    public var displayName: String {
        switch self {
        case .tcp: return "TCP"
        case .udp: return "UDP"
        }
    }
}

/// Global outbound routing mode matching `velum_core_types::OutboundMode` (V001).
public enum OutboundMode: String, Codable, Sendable, Equatable, Hashable, CaseIterable {
    case direct = "direct"
    case global = "global"
    case rule = "rule"

    public var displayName: String {
        switch self {
        case .direct: return "Direct Outbound"
        case .global: return "Global Proxy"
        case .rule: return "Rule-Based Proxy"
        }
    }

    public var shortTag: String {
        switch self {
        case .direct: return "[D]"
        case .global: return "[G]"
        case .rule: return "[R]"
        }
    }
}

/// Domain recovery mechanism matching `velum_core_types::DomainSource`.
public enum DomainSource: String, Codable, Sendable, Equatable, Hashable, CaseIterable {
    case fakeIp = "FakeIp"
    case sniffTlsSni = "SniffTlsSni"
    case sniffQuicSni = "SniffQuicSni"
    case sniffHttpHost = "SniffHttpHost"
    case proxyLiteral = "ProxyLiteral"

    public var displayLabel: String {
        switch self {
        case .fakeIp: return "Fake-IP"
        case .sniffTlsSni: return "TLS SNI Sniff"
        case .sniffQuicSni: return "QUIC SNI Sniff"
        case .sniffHttpHost: return "HTTP Host Sniff"
        case .proxyLiteral: return "Proxy Literal"
        }
    }
}

/// Inbound listener origin matching `velum_core_types::InboundSource`.
///
/// Rust serde uses default external tagging with PascalCase variant names: unit variants encode as
/// `"Tun"`, `"Http"`, `"Socks5"`, and `MtProto` encodes as `{"MtProto":{"dc":2}}` (V001).
public enum InboundSource: Sendable, Equatable, Hashable {
    case tun
    case http
    case socks5
    case mtProto(dc: Int16)

    public var displayLabel: String {
        switch self {
        case .tun: return "utun"
        case .http: return "HTTP"
        case .socks5: return "SOCKS5"
        case let .mtProto(dc): return "MTProto DC \(dc)"
        }
    }
}

extension InboundSource: Codable {
    private enum OuterKeys: String, CodingKey {
        case mtProto = "MtProto"
    }

    private struct MtProtoPayload: Codable {
        let dc: Int16
    }

    public init(from decoder: Decoder) throws {
        if let single = try? decoder.singleValueContainer(),
           let tag = try? single.decode(String.self)
        {
            switch tag {
            case "Tun":
                self = .tun
                return
            case "Http":
                self = .http
                return
            case "Socks5":
                self = .socks5
                return
            default:
                throw DecodingError.dataCorruptedError(
                    in: single,
                    debugDescription: "Unknown InboundSource variant '\(tag)'"
                )
            }
        }
        let container = try decoder.container(keyedBy: OuterKeys.self)
        let payload = try container.decode(MtProtoPayload.self, forKey: .mtProto)
        self = .mtProto(dc: payload.dc)
    }

    public func encode(to encoder: Encoder) throws {
        switch self {
        case .tun:
            var container = encoder.singleValueContainer()
            try container.encode("Tun")
        case .http:
            var container = encoder.singleValueContainer()
            try container.encode("Http")
        case .socks5:
            var container = encoder.singleValueContainer()
            try container.encode("Socks5")
        case let .mtProto(dc):
            var container = encoder.container(keyedBy: OuterKeys.self)
            try container.encode(MtProtoPayload(dc: dc), forKey: .mtProto)
        }
    }
}

/// Supported `[Proxy Group]` strategies matching `velum_config_surge::ProxyGroupKind`.
public enum ProxyGroupKind: String, Codable, Sendable, Equatable, Hashable, CaseIterable {
    case select = "Select"
    case smart = "Smart"

    public var surgeValue: String {
        switch self {
        case .select: return "select"
        case .smart: return "smart"
        }
    }
}

/// Per-proxy QUIC blocking override matching `velum_config_surge::ProxyBlockQuic` (`V010`).
public enum ProxyBlockQuic: String, Codable, Sendable, Equatable, Hashable, CaseIterable {
    case adaptive = "Adaptive"
    case on = "On"
    case off = "Off"

    public var surgeValue: String {
        switch self {
        case .adaptive: return "auto"
        case .on: return "on"
        case .off: return "off"
        }
    }
}

/// QUIC blocking mode matching `velum_config_surge::BlockQuicMode` (Surge 6.13.1 parity).
public enum BlockQuicMode: String, Codable, Sendable, Equatable, Hashable, CaseIterable {
    case off = "Off"
    case perPolicy = "PerPolicy"
    case adaptive = "Adaptive"
    case on = "On"
    case all = "All"

    public var surgeValue: String {
        switch self {
        case .off: return "always-allow"
        case .perPolicy: return "per-policy"
        case .adaptive: return "adaptive"
        case .on: return "all-proxy"
        case .all: return "all"
        }
    }
}

/// UDP fallback behaviour matching `velum_config_surge::UdpUnsupportedBehaviour`.
///
/// Defaults to `.reject` so unsupported UDP flows never silently bypass a proxy (V001).
public enum UdpUnsupportedBehaviour: String, Codable, Sendable, Equatable, Hashable, CaseIterable {
    case reject = "Reject"
    case direct = "Direct"

    public var surgeValue: String {
        switch self {
        case .reject: return "REJECT"
        case .direct: return "DIRECT"
        }
    }
}

/// Shadowsocks AEAD and SS-2022 ciphers matching `velum_config_surge::ShadowsocksCipher`.
public enum ShadowsocksCipher: String, Codable, Sendable, Equatable, Hashable, CaseIterable {
    case aes128Gcm = "Aes128Gcm"
    case aes256Gcm = "Aes256Gcm"
    case chaCha20IetfPoly1305 = "ChaCha20IetfPoly1305"
    case blake3_2022Aes128Gcm = "Blake3_2022Aes128Gcm"
    case blake3_2022Aes256Gcm = "Blake3_2022Aes256Gcm"
    case blake3_2022ChaCha20Poly1305 = "Blake3_2022ChaCha20Poly1305"

    public var surgeMethodName: String {
        switch self {
        case .aes128Gcm: return "aes-128-gcm"
        case .aes256Gcm: return "aes-256-gcm"
        case .chaCha20IetfPoly1305: return "chacha20-ietf-poly1305"
        case .blake3_2022Aes128Gcm: return "2022-blake3-aes-128-gcm"
        case .blake3_2022Aes256Gcm: return "2022-blake3-aes-256-gcm"
        case .blake3_2022ChaCha20Poly1305: return "2022-blake3-chacha20-poly1305"
        }
    }
}

/// Direct OS packet datapath preference matching `velum_config_surge::BautaDatapath`.
public enum BautaDatapath: String, Codable, Sendable, Equatable, Hashable, CaseIterable {
    case auto = "Auto"
    case networkFramework = "NetworkFramework"
    case socket = "Socket"

    public var surgeValue: String {
        switch self {
        case .auto: return "auto"
        case .networkFramework: return "network-framework"
        case .socket: return "socket"
        }
    }
}

/// IP family dialing preference matching `velum_config_surge::IpVersionPref`.
public enum IpVersionPref: String, Codable, Sendable, Equatable, Hashable, CaseIterable {
    case dual = "Dual"
    case v4Only = "V4Only"
    case v6Only = "V6Only"
    case preferV4 = "PreferV4"
    case preferV6 = "PreferV6"

    public var surgeValue: String {
        switch self {
        case .dual: return "dual"
        case .v4Only: return "v4-only"
        case .v6Only: return "v6-only"
        case .preferV4: return "prefer-v4"
        case .preferV6: return "prefer-v6"
        }
    }
}

/// Post-quantum ML-DSA signature algorithm matching `velum_config_surge::MlDsaAlgorithm`.
public enum MlDsaAlgorithm: String, Codable, Sendable, Equatable, Hashable, CaseIterable {
    case mlDsa44 = "MlDsa44"
    case mlDsa65 = "MlDsa65"
    case mlDsa87 = "MlDsa87"

    public var surgeValue: String {
        switch self {
        case .mlDsa44: return "ml-dsa-44"
        case .mlDsa65: return "ml-dsa-65"
        case .mlDsa87: return "ml-dsa-87"
        }
    }
}

/// Telegram MTProto secret mode matching `velum_config_surge::MtProtoSecretMode`.
public enum MtProtoSecretMode: String, Codable, Sendable, Equatable, Hashable, CaseIterable {
    case standard = "Standard"
    case paddedDd = "PaddedDd"
    case fakeTlsEe = "FakeTlsEe"

    public var displayLabel: String {
        switch self {
        case .standard: return "Standard (16 B)"
        case .paddedDd: return "Padded (dd)"
        case .fakeTlsEe: return "Fake-TLS (ee)"
        }
    }
}

/// External resource category matching `velum_control::ExternalResourceKind`.
public enum ExternalResourceKind: String, Codable, Sendable, Equatable, Hashable, CaseIterable {
    case ruleSet = "rule_set"
    case domainSet = "domain_set"
    case policyPath = "policy_path"
    case geoIpMmdb = "geo_ip_mmdb"

    public var displayLabel: String {
        switch self {
        case .ruleSet: return "RULE-SET"
        case .domainSet: return "DOMAIN-SET"
        case .policyPath: return "policy-path"
        case .geoIpMmdb: return "GeoIP MMDB"
        }
    }
}

/// Log severity ordered from most severe (`error`) to most verbose (`trace`).
public enum LogLevel: String, Codable, Sendable, Equatable, Hashable, CaseIterable, Comparable {
    case error = "error"
    case warn = "warn"
    case info = "info"
    case debug = "debug"
    case trace = "trace"

    private var rank: Int {
        switch self {
        case .error: return 0
        case .warn: return 1
        case .info: return 2
        case .debug: return 3
        case .trace: return 4
        }
    }

    public static func < (lhs: LogLevel, rhs: LogLevel) -> Bool {
        lhs.rank < rhs.rank
    }

    public var displayName: String {
        rawValue.uppercased()
    }
}

/// Structured RPC error category matching `velum_control::ControlErrorCode`.
public enum ControlErrorCode: String, Codable, Sendable, Equatable, Hashable {
    case invalidRequest = "invalid_request"
    case notFound = "not_found"
    case unauthorized = "unauthorized"
    case unavailable = "unavailable"
    case internalError = "internal"
}

/// Non-fatal profile warning category matching `velum_config_surge::WarningCode`.
public enum WarningCode: String, Codable, Sendable, Equatable, Hashable {
    case ignoredGeneralKey = "IgnoredGeneralKey"
    case unknownGeneralKey = "UnknownGeneralKey"
    case extraListenAddress = "ExtraListenAddress"
    case incompleteMtProtoConfig = "IncompleteMtProtoConfig"
    case unsupportedSection = "UnsupportedSection"
    case unsupportedProxyType = "UnsupportedProxyType"
    case unknownProxyOption = "UnknownProxyOption"
    case unsupportedProxyGroupType = "UnsupportedProxyGroupType"
    case unknownProxyGroupOption = "UnknownProxyGroupOption"
    case unsupportedRuleType = "UnsupportedRuleType"
    case unknownRuleOption = "UnknownRuleOption"
    case missingBautaToml = "MissingBautaToml"
    case unresolvedUnderlyingProxy = "UnresolvedUnderlyingProxy"
}

/// Leaf rule matcher kind matching `velum_config_surge::RuleKind`.
public enum RuleKind: String, Codable, Sendable, Equatable, Hashable, CaseIterable {
    case domain = "Domain"
    case domainSuffix = "DomainSuffix"
    case domainKeyword = "DomainKeyword"
    case domainWildcard = "DomainWildcard"
    case domainSet = "DomainSet"
    case ruleSet = "RuleSet"
    case ipCidr = "IpCidr"
    case ipCidr6 = "IpCidr6"
    case geoIp = "GeoIp"
    case ipAsn = "IpAsn"
    case destPort = "DestPort"
    case srcIp = "SrcIp"
    case inPort = "InPort"
    case protocolKind = "Protocol"
    case processName = "ProcessName"
    case finalRule = "Final"

    public var surgeKeyword: String {
        switch self {
        case .domain: return "DOMAIN"
        case .domainSuffix: return "DOMAIN-SUFFIX"
        case .domainKeyword: return "DOMAIN-KEYWORD"
        case .domainWildcard: return "DOMAIN-WILDCARD"
        case .domainSet: return "DOMAIN-SET"
        case .ruleSet: return "RULE-SET"
        case .ipCidr: return "IP-CIDR"
        case .ipCidr6: return "IP-CIDR6"
        case .geoIp: return "GEOIP"
        case .ipAsn: return "IP-ASN"
        case .destPort: return "DEST-PORT"
        case .srcIp: return "SRC-IP"
        case .inPort: return "IN-PORT"
        case .protocolKind: return "PROTOCOL"
        case .processName: return "PROCESS-NAME"
        case .finalRule: return "FINAL"
        }
    }
}

/// Rule option flags matching `velum_config_surge::RuleOptions`.
public struct RuleOptions: Codable, Sendable, Equatable, Hashable {
    public var noResolve: Bool
    public var preMatching: Bool
    public var dnsFailed: Bool

    public init(noResolve: Bool = false, preMatching: Bool = false, dnsFailed: Bool = false) {
        self.noResolve = noResolve
        self.preMatching = preMatching
        self.dnsFailed = dnsFailed
    }

    private enum CodingKeys: String, CodingKey {
        case noResolve = "no_resolve"
        case preMatching = "pre_matching"
        case dnsFailed = "dns_failed"
    }
}

/// Recursive rule expression matching `velum_config_surge::RuleExpr`.
public indirect enum RuleExpr: Sendable, Equatable, Hashable {
    case leaf(kind: RuleKind, pattern: String?, options: RuleOptions)
    case and([RuleExpr])
    case or([RuleExpr])
    case not(RuleExpr)

    /// Formats the expression into Surge rule syntax, optionally emitting leaf option flags so
    /// nested `AND`/`OR`/`NOT` predicates preserve inner flags like `,no-resolve` while top-level
    /// rules append options once after the policy name.
    public func surgePredicateText(includeLeafOptions: Bool) -> String {
        switch self {
        case let .leaf(kind, pattern, options):
            var parts = [kind.surgeKeyword]
            if let pattern, !pattern.isEmpty {
                parts.append(pattern)
            }
            if includeLeafOptions {
                if options.noResolve { parts.append("no-resolve") }
                if options.preMatching { parts.append("pre-matching") }
                if options.dnsFailed { parts.append("dns-failed") }
            }
            return parts.joined(separator: ",")
        case let .and(children):
            let inner = children
                .map { "(\($0.surgePredicateText(includeLeafOptions: true)))" }
                .joined(separator: ",")
            return "AND,(\(inner))"
        case let .or(children):
            let inner = children
                .map { "(\($0.surgePredicateText(includeLeafOptions: true)))" }
                .joined(separator: ",")
            return "OR,(\(inner))"
        case let .not(child):
            return "NOT,((\(child.surgePredicateText(includeLeafOptions: true))))"
        }
    }

    /// Formats the expression back into Surge rule syntax for table rendering and edits.
    public var surgeText: String {
        surgePredicateText(includeLeafOptions: false)
    }
}

extension RuleExpr: Codable {
    private enum OuterKeys: String, CodingKey {
        case leaf = "Leaf"
        case and = "And"
        case or = "Or"
        case not = "Not"
    }

    private struct LeafPayload: Codable {
        let kind: RuleKind
        let pattern: String?
        let options: RuleOptions
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: OuterKeys.self)
        if let leaf = try container.decodeIfPresent(LeafPayload.self, forKey: .leaf) {
            self = .leaf(kind: leaf.kind, pattern: leaf.pattern, options: leaf.options)
        } else if let children = try container.decodeIfPresent([RuleExpr].self, forKey: .and) {
            self = .and(children)
        } else if let children = try container.decodeIfPresent([RuleExpr].self, forKey: .or) {
            self = .or(children)
        } else if let child = try container.decodeIfPresent(RuleExpr.self, forKey: .not) {
            self = .not(child)
        } else {
            throw DecodingError.dataCorrupted(
                DecodingError.Context(
                    codingPath: decoder.codingPath,
                    debugDescription: "Expected Leaf, And, Or, or Not in RuleExpr"
                )
            )
        }
    }

    public func encode(to encoder: Encoder) throws {
        var container = encoder.container(keyedBy: OuterKeys.self)
        switch self {
        case let .leaf(kind, pattern, options):
            try container.encode(
                LeafPayload(kind: kind, pattern: pattern, options: options),
                forKey: .leaf
            )
        case let .and(children):
            try container.encode(children, forKey: .and)
        case let .or(children):
            try container.encode(children, forKey: .or)
        case let .not(child):
            try container.encode(child, forKey: .not)
        }
    }
}

/// Compiled rule row matching `velum_config_surge::ParsedRuleLine`.
public struct ParsedRuleLine: Codable, Sendable, Equatable, Hashable, Identifiable {
    public var line: Int
    public var cstIndex: Int
    public var enabled: Bool
    public var expr: RuleExpr
    public var policy: String
    public var options: RuleOptions
    public var sourceModule: String?

    public var isModuleRule: Bool { sourceModule != nil }

    public var id: String { "\(sourceModule ?? "profile")-\(cstIndex)-\(line)" }

    public init(
        line: Int,
        cstIndex: Int = 0,
        enabled: Bool,
        expr: RuleExpr,
        policy: String,
        options: RuleOptions = RuleOptions(),
        sourceModule: String? = nil
    ) {
        self.line = line
        self.cstIndex = cstIndex
        self.enabled = enabled
        self.expr = expr
        self.policy = policy
        self.options = options
        self.sourceModule = sourceModule
    }

    private enum CodingKeys: String, CodingKey {
        case line
        case cstIndex = "cst_index"
        case enabled
        case expr
        case policy
        case options
        case sourceModule = "source_module"
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        self.line = try container.decode(Int.self, forKey: .line)
        self.cstIndex = try container.decodeIfPresent(Int.self, forKey: .cstIndex) ?? 0
        self.enabled = try container.decode(Bool.self, forKey: .enabled)
        self.expr = try container.decode(RuleExpr.self, forKey: .expr)
        self.policy = try container.decode(String.self, forKey: .policy)
        self.options = try container.decode(RuleOptions.self, forKey: .options)
        self.sourceModule = try container.decodeIfPresent(String.self, forKey: .sourceModule)
    }

    public func encode(to encoder: Encoder) throws {
        var container = encoder.container(keyedBy: CodingKeys.self)
        try container.encode(line, forKey: .line)
        try container.encode(cstIndex, forKey: .cstIndex)
        try container.encode(enabled, forKey: .enabled)
        try container.encode(expr, forKey: .expr)
        try container.encode(policy, forKey: .policy)
        try container.encode(options, forKey: .options)
        try container.encodeIfPresent(sourceModule, forKey: .sourceModule)
    }

    /// Reconstructs the Surge `[Rule]` line without `#!velum-disabled ` prefix.
    public var renderedRuleLine: String {
        var parts = [expr.surgeText, policy]
        if options.noResolve {
            parts.append("no-resolve")
        }
        if options.preMatching {
            parts.append("pre-matching")
        }
        if options.dnsFailed {
            parts.append("dns-failed")
        }
        return parts.joined(separator: ",")
    }
}

/// Static host target matching `velum_config_surge::HostValue`.
public enum HostValue: Sendable, Equatable, Hashable {
    case ips([String])
    case dnsServer(String)
    case system
    case alias(String)

    public var surgeText: String {
        switch self {
        case let .ips(list): return list.joined(separator: ", ")
        case let .dnsServer(server): return "server:\(server)"
        case .system: return "server:system"
        case let .alias(target): return target
        }
    }
}

extension HostValue: Codable {
    private enum OuterKeys: String, CodingKey {
        case ips = "Ips"
        case dnsServer = "DnsServer"
        case alias = "Alias"
    }

    public init(from decoder: Decoder) throws {
        if let single = try? decoder.singleValueContainer(),
           let tag = try? single.decode(String.self),
           tag == "System"
        {
            self = .system
            return
        }
        let container = try decoder.container(keyedBy: OuterKeys.self)
        if let ips = try container.decodeIfPresent([String].self, forKey: .ips) {
            self = .ips(ips)
        } else if let server = try container.decodeIfPresent(String.self, forKey: .dnsServer) {
            self = .dnsServer(server)
        } else if let target = try container.decodeIfPresent(String.self, forKey: .alias) {
            self = .alias(target)
        } else {
            throw DecodingError.dataCorrupted(
                DecodingError.Context(
                    codingPath: decoder.codingPath,
                    debugDescription: "Expected Ips, DnsServer, System, or Alias in HostValue"
                )
            )
        }
    }

    public func encode(to encoder: Encoder) throws {
        switch self {
        case .system:
            var container = encoder.singleValueContainer()
            try container.encode("System")
        case let .ips(list):
            var container = encoder.container(keyedBy: OuterKeys.self)
            try container.encode(list, forKey: .ips)
        case let .dnsServer(server):
            var container = encoder.container(keyedBy: OuterKeys.self)
            try container.encode(server, forKey: .dnsServer)
        case let .alias(target):
            var container = encoder.container(keyedBy: OuterKeys.self)
            try container.encode(target, forKey: .alias)
        }
    }
}

/// Static host entry matching `velum_config_surge::HostEntry`.
public struct HostEntry: Codable, Sendable, Equatable, Hashable, Identifiable {
    public var host: String
    public var line: Int
    public var value: HostValue

    public var id: String { "\(line)-\(host)" }

    public init(host: String, line: Int, value: HostValue) {
        self.host = host
        self.line = line
        self.value = value
    }
}

/// Non-fatal profile warning matching `velum_config_surge::ProfileWarning`.
public struct ProfileWarning: Codable, Sendable, Equatable, Hashable, Identifiable {
    public var line: Int?
    public var section: String?
    public var code: WarningCode
    public var message: String

    public var id: String {
        "\(section ?? "global")-\(line ?? 0)-\(code.rawValue)-\(message)"
    }

    public init(line: Int?, section: String?, code: WarningCode, message: String) {
        self.line = line
        self.section = section
        self.code = code
        self.message = message
    }
}

/// Converted proxy record matching `velum_config_surge::ConvertedProxy`.
public struct ConvertedProxy: Codable, Sendable, Equatable, Hashable, Identifiable {
    public var name: String
    public var sourceConfigPath: String
    public var underlyingProxy: String?

    public var id: String { name }

    public init(name: String, sourceConfigPath: String, underlyingProxy: String?) {
        self.name = name
        self.sourceConfigPath = sourceConfigPath
        self.underlyingProxy = underlyingProxy
    }

    private enum CodingKeys: String, CodingKey {
        case name
        case sourceConfigPath = "source_config_path"
        case underlyingProxy = "underlying_proxy"
    }
}

/// Summary of out-of-scope or incompatible Surge directives physically stripped from a profile
/// matching `velum_config_surge::SanitizeSummary` (`V011`).
public struct SanitizeSummary: Codable, Sendable, Equatable {
    public var removedSections: [String]
    public var removedGeneralKeys: [String]
    public var removedProxies: [String]
    public var removedGroups: [String]
    public var prunedGroupMembers: Int
    public var removedRules: Int

    public var totalChanges: Int {
        removedSections.count
            + removedGeneralKeys.count
            + removedProxies.count
            + removedGroups.count
            + prunedGroupMembers
            + removedRules
    }

    public init(
        removedSections: [String] = [],
        removedGeneralKeys: [String] = [],
        removedProxies: [String] = [],
        removedGroups: [String] = [],
        prunedGroupMembers: Int = 0,
        removedRules: Int = 0
    ) {
        self.removedSections = removedSections
        self.removedGeneralKeys = removedGeneralKeys
        self.removedProxies = removedProxies
        self.removedGroups = removedGroups
        self.prunedGroupMembers = prunedGroupMembers
        self.removedRules = removedRules
    }

    private enum CodingKeys: String, CodingKey {
        case removedSections = "removed_sections"
        case removedGeneralKeys = "removed_general_keys"
        case removedProxies = "removed_proxies"
        case removedGroups = "removed_groups"
        case prunedGroupMembers = "pruned_group_members"
        case removedRules = "removed_rules"
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        self.removedSections =
            try container.decodeIfPresent([String].self, forKey: .removedSections) ?? []
        self.removedGeneralKeys =
            try container.decodeIfPresent([String].self, forKey: .removedGeneralKeys) ?? []
        self.removedProxies =
            try container.decodeIfPresent([String].self, forKey: .removedProxies) ?? []
        self.removedGroups =
            try container.decodeIfPresent([String].self, forKey: .removedGroups) ?? []
        self.prunedGroupMembers =
            try container.decodeIfPresent(Int.self, forKey: .prunedGroupMembers) ?? 0
        self.removedRules = try container.decodeIfPresent(Int.self, forKey: .removedRules) ?? 0
    }
}

/// Surge migration report matching `velum_config_surge::ImportReport`.
public struct ImportReport: Codable, Sendable, Equatable {
    public var convertedProxies: [ConvertedProxy]
    public var skippedSections: [String]
    public var addedUdpRejectDefault: Bool
    public var warnings: [ProfileWarning]
    public var notes: [String]
    public var sanitize: SanitizeSummary

    public init(
        convertedProxies: [ConvertedProxy] = [],
        skippedSections: [String] = [],
        addedUdpRejectDefault: Bool = false,
        warnings: [ProfileWarning] = [],
        notes: [String] = [],
        sanitize: SanitizeSummary = SanitizeSummary()
    ) {
        self.convertedProxies = convertedProxies
        self.skippedSections = skippedSections
        self.addedUdpRejectDefault = addedUdpRejectDefault
        self.warnings = warnings
        self.notes = notes
        self.sanitize = sanitize
    }

    private enum CodingKeys: String, CodingKey {
        case convertedProxies = "converted_proxies"
        case skippedSections = "skipped_sections"
        case addedUdpRejectDefault = "added_udp_reject_default"
        case warnings
        case notes
        case sanitize
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        self.convertedProxies = try container.decode([ConvertedProxy].self, forKey: .convertedProxies)
        self.skippedSections = try container.decode([String].self, forKey: .skippedSections)
        self.addedUdpRejectDefault = try container.decode(Bool.self, forKey: .addedUdpRejectDefault)
        self.warnings = try container.decode([ProfileWarning].self, forKey: .warnings)
        self.notes = try container.decodeIfPresent([String].self, forKey: .notes) ?? []
        self.sanitize =
            try container.decodeIfPresent(SanitizeSummary.self, forKey: .sanitize)
            ?? SanitizeSummary()
    }

    public func encode(to encoder: Encoder) throws {
        var container = encoder.container(keyedBy: CodingKeys.self)
        try container.encode(convertedProxies, forKey: .convertedProxies)
        try container.encode(skippedSections, forKey: .skippedSections)
        try container.encode(addedUdpRejectDefault, forKey: .addedUdpRejectDefault)
        try container.encode(warnings, forKey: .warnings)
        try container.encode(notes, forKey: .notes)
        try container.encode(sanitize, forKey: .sanitize)
    }
}

// MARK: - Lockdown State Machines

/// Lockdown status reported by `velumd` in `OverviewSnapshot` (internally tagged by `state`).
public enum LockdownState: Sendable, Equatable, Hashable {
    case disarmed
    case armedLockdown
    case lockdownHold
    case armedFailOpen
    case captivePortalBypass(remainingSecs: UInt16)

    public var displayLabel: String {
        switch self {
        case .disarmed: return "Disarmed"
        case .armedLockdown: return "Armed Lockdown"
        case .lockdownHold: return "Lockdown Hold"
        case .armedFailOpen: return "Fail-Open (DNS Guard)"
        case let .captivePortalBypass(remainingSecs):
            return "Captive Bypass (\(remainingSecs)s)"
        }
    }

    public var isHold: Bool {
        if case .lockdownHold = self { return true }
        return false
    }
}

extension LockdownState: Codable {
    private enum CodingKeys: String, CodingKey {
        case state
        case remainingSecs = "remaining_secs"
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        let state = try container.decode(String.self, forKey: .state)
        switch state {
        case "disarmed":
            self = .disarmed
        case "armed_lockdown":
            self = .armedLockdown
        case "lockdown_hold":
            self = .lockdownHold
        case "armed_fail_open":
            self = .armedFailOpen
        case "captive_portal_bypass":
            let remaining = try container.decode(UInt16.self, forKey: .remainingSecs)
            self = .captivePortalBypass(remainingSecs: remaining)
        default:
            throw DecodingError.dataCorruptedError(
                forKey: .state,
                in: container,
                debugDescription: "Unknown LockdownState '\(state)'"
            )
        }
    }

    public func encode(to encoder: Encoder) throws {
        var container = encoder.container(keyedBy: CodingKeys.self)
        switch self {
        case .disarmed:
            try container.encode("disarmed", forKey: .state)
        case .armedLockdown:
            try container.encode("armed_lockdown", forKey: .state)
        case .lockdownHold:
            try container.encode("lockdown_hold", forKey: .state)
        case .armedFailOpen:
            try container.encode("armed_fail_open", forKey: .state)
        case let .captivePortalBypass(remainingSecs):
            try container.encode("captive_portal_bypass", forKey: .state)
            try container.encode(remainingSecs, forKey: .remainingSecs)
        }
    }
}

/// Lockdown state machine reported directly by `velum-helper` on `helper-admin.sock` (V001).
public enum LockdownModeState: Sendable, Equatable, Hashable {
    case disarmed
    case armedLockdown(utunName: String)
    case lockdownHold
    case armedFailOpen
    case captivePortalBypass(remainingSecs: UInt64)

    /// Converts the helper state machine value to the UI `LockdownState` representation.
    public var asControlLockdownState: LockdownState {
        switch self {
        case .disarmed: return .disarmed
        case .armedLockdown: return .armedLockdown
        case .lockdownHold: return .lockdownHold
        case .armedFailOpen: return .armedFailOpen
        case let .captivePortalBypass(remainingSecs):
            let clamped = UInt16(min(remainingSecs, UInt64(UInt16.max)))
            return .captivePortalBypass(remainingSecs: clamped)
        }
    }
}

extension LockdownModeState: Codable {
    private enum CodingKeys: String, CodingKey {
        case state
        case utunName = "utun_name"
        case remainingSecs = "remaining_secs"
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        let state = try container.decode(String.self, forKey: .state)
        switch state {
        case "disarmed":
            self = .disarmed
        case "armed_lockdown":
            let utunName = try container.decode(String.self, forKey: .utunName)
            self = .armedLockdown(utunName: utunName)
        case "lockdown_hold":
            self = .lockdownHold
        case "armed_fail_open":
            self = .armedFailOpen
        case "captive_portal_bypass":
            let remaining = try container.decode(UInt64.self, forKey: .remainingSecs)
            self = .captivePortalBypass(remainingSecs: remaining)
        default:
            throw DecodingError.dataCorruptedError(
                forKey: .state,
                in: container,
                debugDescription: "Unknown LockdownModeState '\(state)'"
            )
        }
    }

    public func encode(to encoder: Encoder) throws {
        var container = encoder.container(keyedBy: CodingKeys.self)
        switch self {
        case .disarmed:
            try container.encode("disarmed", forKey: .state)
        case let .armedLockdown(utunName):
            try container.encode("armed_lockdown", forKey: .state)
            try container.encode(utunName, forKey: .utunName)
        case .lockdownHold:
            try container.encode("lockdown_hold", forKey: .state)
        case .armedFailOpen:
            try container.encode("armed_fail_open", forKey: .state)
        case let .captivePortalBypass(remainingSecs):
            try container.encode("captive_portal_bypass", forKey: .state)
            try container.encode(remainingSecs, forKey: .remainingSecs)
        }
    }
}

// MARK: - Helper Admin Emergency IPC Models

/// Admin request sent directly to `velum-helper` over `HELPER_ADMIN_SOCKET` (V001).
public enum AdminHelperRequest: Sendable, Equatable {
    case getStatus
    case emergencyDisarmLockdown
    case captivePortalBypass(durationSecs: UInt16)
}

extension AdminHelperRequest: Codable {
    private enum CodingKeys: String, CodingKey {
        case verb
        case durationSecs = "duration_secs"
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        let verb = try container.decode(String.self, forKey: .verb)
        switch verb {
        case "get_status":
            self = .getStatus
        case "emergency_disarm_lockdown":
            self = .emergencyDisarmLockdown
        case "captive_portal_bypass":
            let duration = try container.decode(UInt16.self, forKey: .durationSecs)
            self = .captivePortalBypass(durationSecs: duration)
        default:
            throw DecodingError.dataCorruptedError(
                forKey: .verb,
                in: container,
                debugDescription: "Unknown AdminHelperRequest verb '\(verb)'"
            )
        }
    }

    public func encode(to encoder: Encoder) throws {
        var container = encoder.container(keyedBy: CodingKeys.self)
        switch self {
        case .getStatus:
            try container.encode("get_status", forKey: .verb)
        case .emergencyDisarmLockdown:
            try container.encode("emergency_disarm_lockdown", forKey: .verb)
        case let .captivePortalBypass(durationSecs):
            try container.encode("captive_portal_bypass", forKey: .verb)
            try container.encode(durationSecs, forKey: .durationSecs)
        }
    }
}

/// Admin response returned by `velum-helper` over `HELPER_ADMIN_SOCKET` (V001).
public enum AdminHelperResponse: Sendable, Equatable {
    case status(mode: LockdownModeState, pfAnchorLoaded: Bool, engineConnected: Bool)
    case ok(mode: LockdownModeState)
    case error(message: String)
}

extension AdminHelperResponse: Codable {
    private enum CodingKeys: String, CodingKey {
        case status
        case mode
        case pfAnchorLoaded = "pf_anchor_loaded"
        case engineConnected = "engine_connected"
        case message
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        let status = try container.decode(String.self, forKey: .status)
        switch status {
        case "status":
            let mode = try container.decode(LockdownModeState.self, forKey: .mode)
            let pfLoaded = try container.decode(Bool.self, forKey: .pfAnchorLoaded)
            let connected = try container.decode(Bool.self, forKey: .engineConnected)
            self = .status(mode: mode, pfAnchorLoaded: pfLoaded, engineConnected: connected)
        case "ok":
            let mode = try container.decode(LockdownModeState.self, forKey: .mode)
            self = .ok(mode: mode)
        case "error":
            let message = try container.decode(String.self, forKey: .message)
            self = .error(message: message)
        default:
            throw DecodingError.dataCorruptedError(
                forKey: .status,
                in: container,
                debugDescription: "Unknown AdminHelperResponse status '\(status)'"
            )
        }
    }

    public func encode(to encoder: Encoder) throws {
        var container = encoder.container(keyedBy: CodingKeys.self)
        switch self {
        case let .status(mode, pfAnchorLoaded, engineConnected):
            try container.encode("status", forKey: .status)
            try container.encode(mode, forKey: .mode)
            try container.encode(pfAnchorLoaded, forKey: .pfAnchorLoaded)
            try container.encode(engineConnected, forKey: .engineConnected)
        case let .ok(mode):
            try container.encode("ok", forKey: .status)
            try container.encode(mode, forKey: .mode)
        case let .error(message):
            try container.encode("error", forKey: .status)
            try container.encode(message, forKey: .message)
        }
    }
}

/// Decoded helper status snapshot returned by `VelumHelperAdminClient.getStatus()`.
public struct HelperAdminStatus: Sendable, Equatable {
    public var mode: LockdownModeState
    public var pfAnchorLoaded: Bool
    public var engineConnected: Bool

    public init(mode: LockdownModeState, pfAnchorLoaded: Bool, engineConnected: Bool) {
        self.mode = mode
        self.pfAnchorLoaded = pfAnchorLoaded
        self.engineConnected = engineConnected
    }
}

// MARK: - Control RPC Snapshots & Views

/// Cumulative traffic counters matching `velum_control::TrafficTotals`.
public struct TrafficTotals: Codable, Sendable, Equatable {
    public var directTx: UInt64
    public var directRx: UInt64
    public var proxyTx: UInt64
    public var proxyRx: UInt64
    public var rejectedFlows: UInt64
    public var tcpTx: UInt64
    public var tcpRx: UInt64
    public var udpTx: UInt64
    public var udpRx: UInt64
    public var dnsQueries: UInt64

    public init(
        directTx: UInt64 = 0,
        directRx: UInt64 = 0,
        proxyTx: UInt64 = 0,
        proxyRx: UInt64 = 0,
        rejectedFlows: UInt64 = 0,
        tcpTx: UInt64 = 0,
        tcpRx: UInt64 = 0,
        udpTx: UInt64 = 0,
        udpRx: UInt64 = 0,
        dnsQueries: UInt64 = 0
    ) {
        self.directTx = directTx
        self.directRx = directRx
        self.proxyTx = proxyTx
        self.proxyRx = proxyRx
        self.rejectedFlows = rejectedFlows
        self.tcpTx = tcpTx
        self.tcpRx = tcpRx
        self.udpTx = udpTx
        self.udpRx = udpRx
        self.dnsQueries = dnsQueries
    }

    private enum CodingKeys: String, CodingKey {
        case directTx = "direct_tx"
        case directRx = "direct_rx"
        case proxyTx = "proxy_tx"
        case proxyRx = "proxy_rx"
        case rejectedFlows = "rejected_flows"
        case tcpTx = "tcp_tx"
        case tcpRx = "tcp_rx"
        case udpTx = "udp_tx"
        case udpRx = "udp_rx"
        case dnsQueries = "dns_queries"
    }
}

/// Real-time overview snapshot matching `velum_control::OverviewSnapshot`.
public struct OverviewSnapshot: Codable, Sendable, Equatable {
    public var daemonVersion: String
    public var uptimeSecs: UInt64
    public var activeProfile: String
    public var systemProxyEnabled: Bool
    public var enhancedModeEnabled: Bool
    public var lockdownState: LockdownState
    public var primaryInterface: String?
    public var utunInterface: String?
    public var utunMtu: UInt16?
    public var uploadBps: UInt64
    public var downloadBps: UInt64
    public var sparklineUpBps: [UInt64]
    public var sparklineDownBps: [UInt64]
    public var sparklineSampleSeq: UInt64
    public var sparklineLatestUnixSecs: UInt64
    public var activeTcpFlows: Int
    public var activeUdpFlows: Int
    public var trafficTotals: TrafficTotals
    public var tier1DnsRttMs: UInt64?
    public var tier2DnsRttMs: UInt64?
    public var pfAnchorActive: Bool
    public var clockSkewWarning: String?
    public var lastReloadError: String?
    public var outboundMode: OutboundMode
    public var globalPolicy: String?
    public var httpListen: String?
    public var socks5Listen: String?

    public init(
        daemonVersion: String,
        uptimeSecs: UInt64,
        activeProfile: String,
        systemProxyEnabled: Bool,
        enhancedModeEnabled: Bool,
        lockdownState: LockdownState,
        primaryInterface: String? = nil,
        utunInterface: String? = nil,
        utunMtu: UInt16? = nil,
        uploadBps: UInt64 = 0,
        downloadBps: UInt64 = 0,
        sparklineUpBps: [UInt64] = [],
        sparklineDownBps: [UInt64] = [],
        sparklineSampleSeq: UInt64 = 0,
        sparklineLatestUnixSecs: UInt64 = 0,
        activeTcpFlows: Int = 0,
        activeUdpFlows: Int = 0,
        trafficTotals: TrafficTotals = TrafficTotals(),
        tier1DnsRttMs: UInt64? = nil,
        tier2DnsRttMs: UInt64? = nil,
        pfAnchorActive: Bool = false,
        clockSkewWarning: String? = nil,
        lastReloadError: String? = nil,
        outboundMode: OutboundMode = .rule,
        globalPolicy: String? = nil,
        httpListen: String? = nil,
        socks5Listen: String? = nil
    ) {
        self.daemonVersion = daemonVersion
        self.uptimeSecs = uptimeSecs
        self.activeProfile = activeProfile
        self.systemProxyEnabled = systemProxyEnabled
        self.enhancedModeEnabled = enhancedModeEnabled
        self.lockdownState = lockdownState
        self.primaryInterface = primaryInterface
        self.utunInterface = utunInterface
        self.utunMtu = utunMtu
        self.uploadBps = uploadBps
        self.downloadBps = downloadBps
        self.sparklineUpBps = sparklineUpBps
        self.sparklineDownBps = sparklineDownBps
        self.sparklineSampleSeq = sparklineSampleSeq
        self.sparklineLatestUnixSecs = sparklineLatestUnixSecs
        self.activeTcpFlows = activeTcpFlows
        self.activeUdpFlows = activeUdpFlows
        self.trafficTotals = trafficTotals
        self.tier1DnsRttMs = tier1DnsRttMs
        self.tier2DnsRttMs = tier2DnsRttMs
        self.pfAnchorActive = pfAnchorActive
        self.clockSkewWarning = clockSkewWarning
        self.lastReloadError = lastReloadError
        self.outboundMode = outboundMode
        self.globalPolicy = globalPolicy
        self.httpListen = httpListen
        self.socks5Listen = socks5Listen
    }

    private enum CodingKeys: String, CodingKey {
        case daemonVersion = "daemon_version"
        case uptimeSecs = "uptime_secs"
        case activeProfile = "active_profile"
        case systemProxyEnabled = "system_proxy_enabled"
        case enhancedModeEnabled = "enhanced_mode_enabled"
        case lockdownState = "lockdown_state"
        case primaryInterface = "primary_interface"
        case utunInterface = "utun_interface"
        case utunMtu = "utun_mtu"
        case uploadBps = "upload_bps"
        case downloadBps = "download_bps"
        case sparklineUpBps = "sparkline_up_bps"
        case sparklineDownBps = "sparkline_down_bps"
        case sparklineSampleSeq = "sparkline_sample_seq"
        case sparklineLatestUnixSecs = "sparkline_latest_unix_secs"
        case activeTcpFlows = "active_tcp_flows"
        case activeUdpFlows = "active_udp_flows"
        case trafficTotals = "traffic_totals"
        case tier1DnsRttMs = "tier1_dns_rtt_ms"
        case tier2DnsRttMs = "tier2_dns_rtt_ms"
        case pfAnchorActive = "pf_anchor_active"
        case clockSkewWarning = "clock_skew_warning"
        case lastReloadError = "last_reload_error"
        case outboundMode = "outbound_mode"
        case globalPolicy = "global_policy"
        case httpListen = "http_listen"
        case socks5Listen = "socks5_listen"
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.daemonVersion = try c.decode(String.self, forKey: .daemonVersion)
        self.uptimeSecs = try c.decode(UInt64.self, forKey: .uptimeSecs)
        self.activeProfile = try c.decode(String.self, forKey: .activeProfile)
        self.systemProxyEnabled = try c.decode(Bool.self, forKey: .systemProxyEnabled)
        self.enhancedModeEnabled = try c.decode(Bool.self, forKey: .enhancedModeEnabled)
        self.lockdownState = try c.decode(LockdownState.self, forKey: .lockdownState)
        self.primaryInterface = try c.decodeIfPresent(String.self, forKey: .primaryInterface)
        self.utunInterface = try c.decodeIfPresent(String.self, forKey: .utunInterface)
        self.utunMtu = try c.decodeIfPresent(UInt16.self, forKey: .utunMtu)
        self.uploadBps = try c.decode(UInt64.self, forKey: .uploadBps)
        self.downloadBps = try c.decode(UInt64.self, forKey: .downloadBps)
        self.sparklineUpBps = try c.decode([UInt64].self, forKey: .sparklineUpBps)
        self.sparklineDownBps = try c.decode([UInt64].self, forKey: .sparklineDownBps)
        self.sparklineSampleSeq =
            try c.decodeIfPresent(UInt64.self, forKey: .sparklineSampleSeq) ?? 0
        self.sparklineLatestUnixSecs =
            try c.decodeIfPresent(UInt64.self, forKey: .sparklineLatestUnixSecs) ?? 0
        self.activeTcpFlows = try c.decode(Int.self, forKey: .activeTcpFlows)
        self.activeUdpFlows = try c.decode(Int.self, forKey: .activeUdpFlows)
        self.trafficTotals = try c.decode(TrafficTotals.self, forKey: .trafficTotals)
        self.tier1DnsRttMs = try c.decodeIfPresent(UInt64.self, forKey: .tier1DnsRttMs)
        self.tier2DnsRttMs = try c.decodeIfPresent(UInt64.self, forKey: .tier2DnsRttMs)
        self.pfAnchorActive = try c.decode(Bool.self, forKey: .pfAnchorActive)
        self.clockSkewWarning = try c.decodeIfPresent(String.self, forKey: .clockSkewWarning)
        self.lastReloadError = try c.decodeIfPresent(String.self, forKey: .lastReloadError)
        self.outboundMode = try c.decodeIfPresent(OutboundMode.self, forKey: .outboundMode) ?? .rule
        self.globalPolicy = try c.decodeIfPresent(String.self, forKey: .globalPolicy)
        self.httpListen = try c.decodeIfPresent(String.self, forKey: .httpListen)
        self.socks5Listen = try c.decodeIfPresent(String.self, forKey: .socks5Listen)
    }
}

/// Standalone `[Proxy]` summary card matching `velum_control::PolicyCard`.
public struct PolicyCard: Codable, Sendable, Equatable, Identifiable {
    public var name: String
    public var kind: String
    public var protocolChips: [String]
    public var underlyingProxy: String?
    public var supportsUdp: Bool
    public var tcpRttMs: UInt64?
    public var udpRttMs: UInt64?
    public var lastProbeFailed: Bool
    public var avoided: Bool

    public var id: String { name }

    public init(
        name: String,
        kind: String,
        protocolChips: [String] = [],
        underlyingProxy: String? = nil,
        supportsUdp: Bool = true,
        tcpRttMs: UInt64? = nil,
        udpRttMs: UInt64? = nil,
        lastProbeFailed: Bool = false,
        avoided: Bool = false
    ) {
        self.name = name
        self.kind = kind
        self.protocolChips = protocolChips
        self.underlyingProxy = underlyingProxy
        self.supportsUdp = supportsUdp
        self.tcpRttMs = tcpRttMs
        self.udpRttMs = udpRttMs
        self.lastProbeFailed = lastProbeFailed
        self.avoided = avoided
    }

    public init(from decoder: any Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        self.name = try container.decode(String.self, forKey: .name)
        self.kind = try container.decode(String.self, forKey: .kind)
        self.protocolChips = try container.decodeIfPresent([String].self, forKey: .protocolChips) ?? []
        self.underlyingProxy = try container.decodeIfPresent(String.self, forKey: .underlyingProxy)
        self.supportsUdp = try container.decode(Bool.self, forKey: .supportsUdp)
        self.tcpRttMs = try container.decodeIfPresent(UInt64.self, forKey: .tcpRttMs)
        self.udpRttMs = try container.decodeIfPresent(UInt64.self, forKey: .udpRttMs)
        self.lastProbeFailed = try container.decodeIfPresent(Bool.self, forKey: .lastProbeFailed) ?? false
        self.avoided = try container.decodeIfPresent(Bool.self, forKey: .avoided) ?? false
    }

    private enum CodingKeys: String, CodingKey {
        case name
        case kind
        case protocolChips = "protocol_chips"
        case underlyingProxy = "underlying_proxy"
        case supportsUdp = "supports_udp"
        case tcpRttMs = "tcp_rtt_ms"
        case udpRttMs = "udp_rtt_ms"
        case lastProbeFailed = "last_probe_failed"
        case avoided
    }
}

/// Member telemetry inside a `[Proxy Group]` matching `velum_control::GroupMemberStatus`.
public struct GroupMemberStatus: Codable, Sendable, Equatable, Identifiable {
    public var name: String
    public var protocolChips: [String]
    public var underlyingProxy: String?
    public var tcpRttMs: UInt64?
    public var udpRttMs: UInt64?
    public var ewmaScoreMs: UInt64?
    public var inCooldown: Bool
    public var lastProbeFailed: Bool
    public var avoided: Bool

    public var id: String { name }

    public init(
        name: String,
        protocolChips: [String] = [],
        underlyingProxy: String? = nil,
        tcpRttMs: UInt64? = nil,
        udpRttMs: UInt64? = nil,
        ewmaScoreMs: UInt64? = nil,
        inCooldown: Bool = false,
        lastProbeFailed: Bool = false,
        avoided: Bool = false
    ) {
        self.name = name
        self.protocolChips = protocolChips
        self.underlyingProxy = underlyingProxy
        self.tcpRttMs = tcpRttMs
        self.udpRttMs = udpRttMs
        self.ewmaScoreMs = ewmaScoreMs
        self.inCooldown = inCooldown
        self.lastProbeFailed = lastProbeFailed
        self.avoided = avoided
    }

    public init(from decoder: any Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        self.name = try container.decode(String.self, forKey: .name)
        self.protocolChips = try container.decodeIfPresent([String].self, forKey: .protocolChips) ?? []
        self.underlyingProxy = try container.decodeIfPresent(String.self, forKey: .underlyingProxy)
        self.tcpRttMs = try container.decodeIfPresent(UInt64.self, forKey: .tcpRttMs)
        self.udpRttMs = try container.decodeIfPresent(UInt64.self, forKey: .udpRttMs)
        self.ewmaScoreMs = try container.decodeIfPresent(UInt64.self, forKey: .ewmaScoreMs)
        self.inCooldown = try container.decode(Bool.self, forKey: .inCooldown)
        self.lastProbeFailed = try container.decodeIfPresent(Bool.self, forKey: .lastProbeFailed) ?? false
        self.avoided = try container.decodeIfPresent(Bool.self, forKey: .avoided) ?? false
    }

    private enum CodingKeys: String, CodingKey {
        case name
        case protocolChips = "protocol_chips"
        case underlyingProxy = "underlying_proxy"
        case tcpRttMs = "tcp_rtt_ms"
        case udpRttMs = "udp_rtt_ms"
        case ewmaScoreMs = "ewma_score_ms"
        case inCooldown = "in_cooldown"
        case lastProbeFailed = "last_probe_failed"
        case avoided
    }
}

/// `[Proxy Group]` visual card matching `velum_control::ProxyGroupCard`.
public struct ProxyGroupCard: Codable, Sendable, Equatable, Identifiable {
    public var name: String
    public var kind: ProxyGroupKind
    public var hidden: Bool
    public var selected: String?
    public var members: [GroupMemberStatus]

    public var id: String { name }

    public init(
        name: String,
        kind: ProxyGroupKind,
        hidden: Bool = false,
        selected: String? = nil,
        members: [GroupMemberStatus] = []
    ) {
        self.name = name
        self.kind = kind
        self.hidden = hidden
        self.selected = selected
        self.members = members
    }

    /// Returns the RTT of the currently selected member when known.
    public var selectedMemberRttMs: UInt64? {
        guard let selected else { return nil }
        return members.first(where: { $0.name == selected })?.tcpRttMs
    }
}

/// Complete policy listing matching `velum_control::PoliciesSnapshot`.
public struct PoliciesSnapshot: Codable, Sendable, Equatable {
    public var groups: [ProxyGroupCard]
    public var proxies: [PolicyCard]

    public init(groups: [ProxyGroupCard] = [], proxies: [PolicyCard] = []) {
        self.groups = groups
        self.proxies = proxies
    }
}

/// On-demand latency probe result matching `velum_control::LatencyProbeResult`.
public struct LatencyProbeResult: Codable, Sendable, Equatable, Identifiable {
    public var policy: String
    public var tcpRttMs: UInt64?
    public var udpRttMs: UInt64?
    public var error: String?

    public var id: String { policy }

    public init(
        policy: String,
        tcpRttMs: UInt64? = nil,
        udpRttMs: UInt64? = nil,
        error: String? = nil
    ) {
        self.policy = policy
        self.tcpRttMs = tcpRttMs
        self.udpRttMs = udpRttMs
        self.error = error
    }

    private enum CodingKeys: String, CodingKey {
        case policy
        case tcpRttMs = "tcp_rtt_ms"
        case udpRttMs = "udp_rtt_ms"
        case error
    }
}

/// Filter for `ListConnections` matching `velum_control::ConnectionFilter`.
public struct ConnectionFilter: Codable, Sendable, Equatable {
    public var query: String?
    public var activeOnly: Bool
    public var policy: String?

    public init(query: String? = nil, activeOnly: Bool = false, policy: String? = nil) {
        self.query = query
        self.activeOnly = activeOnly
        self.policy = policy
    }

    private enum CodingKeys: String, CodingKey {
        case query
        case activeOnly = "active_only"
        case policy
    }
}

/// Activity flow row matching `velum_control::ConnectionSnapshot`.
public struct ConnectionSnapshot: Codable, Sendable, Equatable, Identifiable {
    public var flowId: UInt64
    public var active: Bool
    public var protocolKind: TransportProtocol
    public var inbound: InboundSource
    public var srcAddr: String?
    public var processPid: UInt32?
    public var processName: String?
    public var processPath: String?
    public var targetHost: String
    public var targetPort: UInt16
    public var domainSource: DomainSource?
    public var ruleAction: String
    public var ruleSummary: String
    public var ruleIndex: Int
    public var ruleLine: UInt32
    public var ruleSetName: String?
    public var ruleSetLine: UInt32?
    public var evalMicros: UInt64
    public var outboundChain: [String]
    public var handshakeMs: UInt64?
    public var rttMs: UInt64?
    public var txBytes: UInt64
    public var rxBytes: UInt64
    public var startedUnixMs: UInt64
    public var closedUnixMs: UInt64?
    public var dstIp: String?
    public var dstCountry: String?
    public var dstAsn: UInt32?
    public var dstAsOrg: String?
    public var dnsResolveMs: UInt64?
    public var firstByteMs: UInt64?

    public var id: UInt64 { flowId }

    /// Canonical fallback display name when a flow has no attributed process name (`V011`).
    public static let fallbackClientDisplayName = "System"

    /// Unified display client name falling back to `"System"` whenever `processName` is absent.
    public var clientDisplayName: String {
        guard let name = processName?.trimmingCharacters(in: .whitespacesAndNewlines),
              !name.isEmpty
        else {
            return Self.fallbackClientDisplayName
        }
        return name
    }

    public init(
        flowId: UInt64,
        active: Bool,
        protocolKind: TransportProtocol,
        inbound: InboundSource,
        srcAddr: String? = nil,
        processPid: UInt32? = nil,
        processName: String? = nil,
        processPath: String? = nil,
        targetHost: String,
        targetPort: UInt16,
        domainSource: DomainSource? = nil,
        ruleAction: String,
        ruleSummary: String,
        ruleIndex: Int,
        ruleLine: UInt32,
        ruleSetName: String? = nil,
        ruleSetLine: UInt32? = nil,
        evalMicros: UInt64,
        outboundChain: [String],
        handshakeMs: UInt64? = nil,
        rttMs: UInt64? = nil,
        txBytes: UInt64 = 0,
        rxBytes: UInt64 = 0,
        startedUnixMs: UInt64 = 0,
        closedUnixMs: UInt64? = nil,
        dstIp: String? = nil,
        dstCountry: String? = nil,
        dstAsn: UInt32? = nil,
        dstAsOrg: String? = nil,
        dnsResolveMs: UInt64? = nil,
        firstByteMs: UInt64? = nil
    ) {
        self.flowId = flowId
        self.active = active
        self.protocolKind = protocolKind
        self.inbound = inbound
        self.srcAddr = srcAddr
        self.processPid = processPid
        self.processName = processName
        self.processPath = processPath
        self.targetHost = targetHost
        self.targetPort = targetPort
        self.domainSource = domainSource
        self.ruleAction = ruleAction
        self.ruleSummary = ruleSummary
        self.ruleIndex = ruleIndex
        self.ruleLine = ruleLine
        self.ruleSetName = ruleSetName
        self.ruleSetLine = ruleSetLine
        self.evalMicros = evalMicros
        self.outboundChain = outboundChain
        self.handshakeMs = handshakeMs
        self.rttMs = rttMs
        self.txBytes = txBytes
        self.rxBytes = rxBytes
        self.startedUnixMs = startedUnixMs
        self.closedUnixMs = closedUnixMs
        self.dstIp = dstIp
        self.dstCountry = dstCountry
        self.dstAsn = dstAsn
        self.dstAsOrg = dstAsOrg
        self.dnsResolveMs = dnsResolveMs
        self.firstByteMs = firstByteMs
    }

    private enum CodingKeys: String, CodingKey {
        case flowId = "flow_id"
        case active
        case protocolKind = "protocol"
        case inbound
        case srcAddr = "src_addr"
        case processPid = "process_pid"
        case processName = "process_name"
        case processPath = "process_path"
        case targetHost = "target_host"
        case targetPort = "target_port"
        case domainSource = "domain_source"
        case ruleAction = "rule_action"
        case ruleSummary = "rule_summary"
        case ruleIndex = "rule_index"
        case ruleLine = "rule_line"
        case ruleSetName = "rule_set_name"
        case ruleSetLine = "rule_set_line"
        case evalMicros = "eval_micros"
        case outboundChain = "outbound_chain"
        case handshakeMs = "handshake_ms"
        case rttMs = "rtt_ms"
        case txBytes = "tx_bytes"
        case rxBytes = "rx_bytes"
        case startedUnixMs = "started_unix_ms"
        case closedUnixMs = "closed_unix_ms"
        case dstIp = "dst_ip"
        case dstCountry = "dst_country"
        case dstAsn = "dst_asn"
        case dstAsOrg = "dst_as_org"
        case dnsResolveMs = "dns_resolve_ms"
        case firstByteMs = "first_byte_ms"
    }
}

/// Redacted `[General]` view matching `velum_control::GeneralView`.
public struct GeneralView: Codable, Sendable, Equatable {
    public var httpListen: String?
    public var socks5Listen: String?
    public var mtprotoListen: String?
    public var mtprotoSecretConfigured: Bool
    public var mtprotoMode: MtProtoSecretMode?
    public var mtprotoCoverDomain: String?
    public var mtprotoIpv6: Bool?
    public var allowWifiAccess: Bool
    public var ipv6: Bool
    public var ipv6Vif: Bool
    public var vifLockdown: Bool
    public var includeAllNetworks: Bool
    public var includeLocalNetworks: Bool
    public var tunExcludedRoutes: [String]
    public var skipProxy: [String]
    public var excludeSimpleHostnames: Bool
    public var hijackDns: [String]
    public var dnsServer: [String]
    public var encryptedDnsServer: [String]
    public var ruleDnsServer: [String]
    public var alwaysRealIp: [String]
    public var readEtcHosts: Bool
    public var useLocalHostItemForProxy: Bool
    public var blockQuic: BlockQuicMode
    public var udpPolicyNotSupportedBehaviour: UdpUnsupportedBehaviour
    public var loglevel: String?
    public var geoipMaxmindUrl: String?
    public var internetTestUrl: String?
    public var proxyTestUrl: String?
    public var proxyTestUdp: String?
    public var testTimeoutSecs: UInt64

    public init(
        httpListen: String? = nil,
        socks5Listen: String? = nil,
        mtprotoListen: String? = nil,
        mtprotoSecretConfigured: Bool = false,
        mtprotoMode: MtProtoSecretMode? = nil,
        mtprotoCoverDomain: String? = nil,
        mtprotoIpv6: Bool? = nil,
        allowWifiAccess: Bool = false,
        ipv6: Bool = false,
        ipv6Vif: Bool = false,
        vifLockdown: Bool = true,
        includeAllNetworks: Bool = false,
        includeLocalNetworks: Bool = false,
        tunExcludedRoutes: [String] = [],
        skipProxy: [String] = [],
        excludeSimpleHostnames: Bool = false,
        hijackDns: [String] = [],
        dnsServer: [String] = [],
        encryptedDnsServer: [String] = [],
        ruleDnsServer: [String] = [],
        alwaysRealIp: [String] = [],
        readEtcHosts: Bool = false,
        useLocalHostItemForProxy: Bool = false,
        blockQuic: BlockQuicMode = .adaptive,
        udpPolicyNotSupportedBehaviour: UdpUnsupportedBehaviour = .reject,
        loglevel: String? = nil,
        geoipMaxmindUrl: String? = nil,
        internetTestUrl: String? = nil,
        proxyTestUrl: String? = nil,
        proxyTestUdp: String? = nil,
        testTimeoutSecs: UInt64 = 5
    ) {
        self.httpListen = httpListen
        self.socks5Listen = socks5Listen
        self.mtprotoListen = mtprotoListen
        self.mtprotoSecretConfigured = mtprotoSecretConfigured
        self.mtprotoMode = mtprotoMode
        self.mtprotoCoverDomain = mtprotoCoverDomain
        self.mtprotoIpv6 = mtprotoIpv6
        self.allowWifiAccess = allowWifiAccess
        self.ipv6 = ipv6
        self.ipv6Vif = ipv6Vif
        self.vifLockdown = vifLockdown
        self.includeAllNetworks = includeAllNetworks
        self.includeLocalNetworks = includeLocalNetworks
        self.tunExcludedRoutes = tunExcludedRoutes
        self.skipProxy = skipProxy
        self.excludeSimpleHostnames = excludeSimpleHostnames
        self.hijackDns = hijackDns
        self.dnsServer = dnsServer
        self.encryptedDnsServer = encryptedDnsServer
        self.ruleDnsServer = ruleDnsServer
        self.alwaysRealIp = alwaysRealIp
        self.readEtcHosts = readEtcHosts
        self.useLocalHostItemForProxy = useLocalHostItemForProxy
        self.blockQuic = blockQuic
        self.udpPolicyNotSupportedBehaviour = udpPolicyNotSupportedBehaviour
        self.loglevel = loglevel
        self.geoipMaxmindUrl = geoipMaxmindUrl
        self.internetTestUrl = internetTestUrl
        self.proxyTestUrl = proxyTestUrl
        self.proxyTestUdp = proxyTestUdp
        self.testTimeoutSecs = testTimeoutSecs
    }

    private enum CodingKeys: String, CodingKey {
        case httpListen = "http_listen"
        case socks5Listen = "socks5_listen"
        case mtprotoListen = "mtproto_listen"
        case mtprotoSecretConfigured = "mtproto_secret_configured"
        case mtprotoMode = "mtproto_mode"
        case mtprotoCoverDomain = "mtproto_cover_domain"
        case mtprotoIpv6 = "mtproto_ipv6"
        case allowWifiAccess = "allow_wifi_access"
        case ipv6
        case ipv6Vif = "ipv6_vif"
        case vifLockdown = "vif_lockdown"
        case includeAllNetworks = "include_all_networks"
        case includeLocalNetworks = "include_local_networks"
        case tunExcludedRoutes = "tun_excluded_routes"
        case skipProxy = "skip_proxy"
        case excludeSimpleHostnames = "exclude_simple_hostnames"
        case hijackDns = "hijack_dns"
        case dnsServer = "dns_server"
        case encryptedDnsServer = "encrypted_dns_server"
        case ruleDnsServer = "rule_dns_server"
        case alwaysRealIp = "always_real_ip"
        case readEtcHosts = "read_etc_hosts"
        case useLocalHostItemForProxy = "use_local_host_item_for_proxy"
        case blockQuic = "block_quic"
        case udpPolicyNotSupportedBehaviour = "udp_policy_not_supported_behaviour"
        case loglevel
        case geoipMaxmindUrl = "geoip_maxmind_url"
        case internetTestUrl = "internet_test_url"
        case proxyTestUrl = "proxy_test_url"
        case proxyTestUdp = "proxy_test_udp"
        case testTimeoutSecs = "test_timeout_secs"
    }
}

/// Redacted `[Proxy]` entry matching `velum_control::ProxyView`.
public struct ProxyView: Codable, Sendable, Equatable, Identifiable {
    public var name: String
    public var line: Int
    public var kind: String
    public var host: String?
    public var port: UInt16?
    public var sni: String?
    public var hasCredentials: Bool
    public var hasObfuscationKey: Bool
    public var hasCertPin: Bool
    public var mlDsaAlgorithm: MlDsaAlgorithm?
    public var hasEch: Bool
    public var fec: Bool
    public var fecBurstMb: UInt32?
    public var fecRateMbps: UInt32?
    public var initialRttMs: UInt64?
    public var cipher: ShadowsocksCipher?
    public var udpRelay: Bool?
    public var ipVersion: IpVersionPref?
    public var datapath: BautaDatapath?
    public var interface: String?
    public var underlyingProxy: String?
    public var blockQuic: ProxyBlockQuic?
    public var hasEih: Bool

    public var id: String { "\(line)-\(name)" }

    public init(
        name: String,
        line: Int = 1,
        kind: String,
        host: String? = nil,
        port: UInt16? = nil,
        sni: String? = nil,
        hasCredentials: Bool = false,
        hasObfuscationKey: Bool = false,
        hasCertPin: Bool = false,
        mlDsaAlgorithm: MlDsaAlgorithm? = nil,
        hasEch: Bool = false,
        fec: Bool = false,
        fecBurstMb: UInt32? = nil,
        fecRateMbps: UInt32? = nil,
        initialRttMs: UInt64? = nil,
        cipher: ShadowsocksCipher? = nil,
        udpRelay: Bool? = nil,
        ipVersion: IpVersionPref? = nil,
        datapath: BautaDatapath? = nil,
        interface: String? = nil,
        underlyingProxy: String? = nil,
        blockQuic: ProxyBlockQuic? = nil,
        hasEih: Bool = false
    ) {
        self.name = name
        self.line = line
        self.kind = kind
        self.host = host
        self.port = port
        self.sni = sni
        self.hasCredentials = hasCredentials
        self.hasObfuscationKey = hasObfuscationKey
        self.hasCertPin = hasCertPin
        self.mlDsaAlgorithm = mlDsaAlgorithm
        self.hasEch = hasEch
        self.fec = fec
        self.fecBurstMb = fecBurstMb
        self.fecRateMbps = fecRateMbps
        self.initialRttMs = initialRttMs
        self.cipher = cipher
        self.udpRelay = udpRelay
        self.ipVersion = ipVersion
        self.datapath = datapath
        self.interface = interface
        self.underlyingProxy = underlyingProxy
        self.blockQuic = blockQuic
        self.hasEih = hasEih
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.name = try c.decode(String.self, forKey: .name)
        self.line = try c.decode(Int.self, forKey: .line)
        self.kind = try c.decode(String.self, forKey: .kind)
        self.host = try c.decodeIfPresent(String.self, forKey: .host)
        self.port = try c.decodeIfPresent(UInt16.self, forKey: .port)
        self.sni = try c.decodeIfPresent(String.self, forKey: .sni)
        self.hasCredentials = try c.decode(Bool.self, forKey: .hasCredentials)
        self.hasObfuscationKey = try c.decode(Bool.self, forKey: .hasObfuscationKey)
        self.hasCertPin = try c.decode(Bool.self, forKey: .hasCertPin)
        self.mlDsaAlgorithm = try c.decodeIfPresent(MlDsaAlgorithm.self, forKey: .mlDsaAlgorithm)
        self.hasEch = try c.decode(Bool.self, forKey: .hasEch)
        self.fec = try c.decode(Bool.self, forKey: .fec)
        self.fecBurstMb = try c.decodeIfPresent(UInt32.self, forKey: .fecBurstMb)
        self.fecRateMbps = try c.decodeIfPresent(UInt32.self, forKey: .fecRateMbps)
        self.initialRttMs = try c.decodeIfPresent(UInt64.self, forKey: .initialRttMs)
        self.cipher = try c.decodeIfPresent(ShadowsocksCipher.self, forKey: .cipher)
        self.udpRelay = try c.decodeIfPresent(Bool.self, forKey: .udpRelay)
        self.ipVersion = try c.decodeIfPresent(IpVersionPref.self, forKey: .ipVersion)
        self.datapath = try c.decodeIfPresent(BautaDatapath.self, forKey: .datapath)
        self.interface = try c.decodeIfPresent(String.self, forKey: .interface)
        self.underlyingProxy = try c.decodeIfPresent(String.self, forKey: .underlyingProxy)
        self.blockQuic = try c.decodeIfPresent(ProxyBlockQuic.self, forKey: .blockQuic)
        self.hasEih = try c.decodeIfPresent(Bool.self, forKey: .hasEih) ?? false
    }

    private enum CodingKeys: String, CodingKey {
        case name
        case line
        case kind
        case host
        case port
        case sni
        case hasCredentials = "has_credentials"
        case hasObfuscationKey = "has_obfuscation_key"
        case hasCertPin = "has_cert_pin"
        case mlDsaAlgorithm = "ml_dsa_algorithm"
        case hasEch = "has_ech"
        case fec
        case fecBurstMb = "fec_burst_mb"
        case fecRateMbps = "fec_rate_mbps"
        case initialRttMs = "initial_rtt_ms"
        case cipher
        case udpRelay = "udp_relay"
        case ipVersion = "ip_version"
        case datapath
        case interface
        case underlyingProxy = "underlying_proxy"
        case blockQuic = "block_quic"
        case hasEih = "has_eih"
    }
}

/// Redacted `[Proxy Group]` entry matching `velum_control::ProxyGroupView`.
public struct ProxyGroupView: Codable, Sendable, Equatable, Identifiable {
    public var name: String
    public var line: Int
    public var kind: ProxyGroupKind
    public var members: [String]
    public var policyPathsRedacted: [String]
    public var policyRegexFilter: String?
    public var policyPriority: String?
    public var includeOtherGroups: [String]
    public var includeAllProxies: Bool
    public var hidden: Bool
    public var testUrl: String?
    public var intervalSecs: UInt64?
    public var updateIntervalSecs: UInt64?
    public var toleranceMs: UInt64?

    public var id: String { "\(line)-\(name)" }

    public init(
        name: String,
        line: Int = 1,
        kind: ProxyGroupKind,
        members: [String] = [],
        policyPathsRedacted: [String] = [],
        policyRegexFilter: String? = nil,
        policyPriority: String? = nil,
        includeOtherGroups: [String] = [],
        includeAllProxies: Bool = false,
        hidden: Bool = false,
        testUrl: String? = nil,
        intervalSecs: UInt64? = nil,
        updateIntervalSecs: UInt64? = nil,
        toleranceMs: UInt64? = nil
    ) {
        self.name = name
        self.line = line
        self.kind = kind
        self.members = members
        self.policyPathsRedacted = policyPathsRedacted
        self.policyRegexFilter = policyRegexFilter
        self.policyPriority = policyPriority
        self.includeOtherGroups = includeOtherGroups
        self.includeAllProxies = includeAllProxies
        self.hidden = hidden
        self.testUrl = testUrl
        self.intervalSecs = intervalSecs
        self.updateIntervalSecs = updateIntervalSecs
        self.toleranceMs = toleranceMs
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.name = try c.decode(String.self, forKey: .name)
        self.line = try c.decode(Int.self, forKey: .line)
        self.kind = try c.decode(ProxyGroupKind.self, forKey: .kind)
        self.members = try c.decode([String].self, forKey: .members)
        self.policyPathsRedacted = try c.decode([String].self, forKey: .policyPathsRedacted)
        self.policyRegexFilter = try c.decodeIfPresent(String.self, forKey: .policyRegexFilter)
        self.policyPriority = try c.decodeIfPresent(String.self, forKey: .policyPriority)
        self.includeOtherGroups = try c.decode([String].self, forKey: .includeOtherGroups)
        self.includeAllProxies = try c.decodeIfPresent(Bool.self, forKey: .includeAllProxies) ?? false
        self.hidden = try c.decode(Bool.self, forKey: .hidden)
        self.testUrl = try c.decodeIfPresent(String.self, forKey: .testUrl)
        self.intervalSecs = try c.decodeIfPresent(UInt64.self, forKey: .intervalSecs)
        self.updateIntervalSecs = try c.decodeIfPresent(UInt64.self, forKey: .updateIntervalSecs)
        self.toleranceMs = try c.decodeIfPresent(UInt64.self, forKey: .toleranceMs)
    }

    private enum CodingKeys: String, CodingKey {
        case name
        case line
        case kind
        case members
        case policyPathsRedacted = "policy_paths_redacted"
        case policyRegexFilter = "policy_regex_filter"
        case policyPriority = "policy_priority"
        case includeOtherGroups = "include_other_groups"
        case includeAllProxies = "include_all_proxies"
        case hidden
        case testUrl = "test_url"
        case intervalSecs = "interval_secs"
        case updateIntervalSecs = "update_interval_secs"
        case toleranceMs = "tolerance_ms"
    }
}

/// Redacted compiled profile view matching `velum_control::ProfileView`.
public struct ProfileView: Codable, Sendable, Equatable {
    public var general: GeneralView
    public var proxies: [ProxyView]
    public var proxyGroups: [ProxyGroupView]
    public var hosts: [HostEntry]
    public var rules: [ParsedRuleLine]
    public var totalCstRules: Int
    public var warnings: [ProfileWarning]

    public init(
        general: GeneralView = GeneralView(),
        proxies: [ProxyView] = [],
        proxyGroups: [ProxyGroupView] = [],
        hosts: [HostEntry] = [],
        rules: [ParsedRuleLine] = [],
        totalCstRules: Int? = nil,
        warnings: [ProfileWarning] = []
    ) {
        self.general = general
        self.proxies = proxies
        self.proxyGroups = proxyGroups
        self.hosts = hosts
        self.rules = rules
        self.totalCstRules = totalCstRules ?? rules.count
        self.warnings = warnings
    }

    private enum CodingKeys: String, CodingKey {
        case general
        case proxies
        case proxyGroups = "proxy_groups"
        case hosts
        case rules
        case totalCstRules = "total_cst_rules"
        case warnings
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        self.general = try container.decode(GeneralView.self, forKey: .general)
        self.proxies = try container.decode([ProxyView].self, forKey: .proxies)
        self.proxyGroups = try container.decode([ProxyGroupView].self, forKey: .proxyGroups)
        self.hosts = try container.decode([HostEntry].self, forKey: .hosts)
        let decodedRules = try container.decode([ParsedRuleLine].self, forKey: .rules)
        self.rules = decodedRules
        self.totalCstRules =
            try container.decodeIfPresent(Int.self, forKey: .totalCstRules) ?? decodedRules.count
        self.warnings = try container.decode([ProfileWarning].self, forKey: .warnings)
    }

    public func encode(to encoder: Encoder) throws {
        var container = encoder.container(keyedBy: CodingKeys.self)
        try container.encode(general, forKey: .general)
        try container.encode(proxies, forKey: .proxies)
        try container.encode(proxyGroups, forKey: .proxyGroups)
        try container.encode(hosts, forKey: .hosts)
        try container.encode(rules, forKey: .rules)
        try container.encode(totalCstRules, forKey: .totalCstRules)
        try container.encode(warnings, forKey: .warnings)
    }
}

/// Stored profile summary matching `velum_control::ProfileInfo`.
public struct ProfileInfo: Codable, Sendable, Equatable, Identifiable {
    public var name: String
    public var active: Bool
    public var proxyCount: Int
    public var ruleCount: Int

    public var id: String { name }

    public init(name: String, active: Bool, proxyCount: Int, ruleCount: Int) {
        self.name = name
        self.active = active
        self.proxyCount = proxyCount
        self.ruleCount = ruleCount
    }

    private enum CodingKeys: String, CodingKey {
        case name
        case active
        case proxyCount = "proxy_count"
        case ruleCount = "rule_count"
    }
}

/// Parsed `Subscription-Userinfo` quota and expiry telemetry matching
/// `velum_control::SubscriptionUsage` (`V009`).
public struct SubscriptionUsage: Codable, Sendable, Equatable {
    public var uploadBytes: UInt64?
    public var downloadBytes: UInt64?
    public var totalBytes: UInt64?
    public var expireUnixSecs: UInt64?

    public init(
        uploadBytes: UInt64? = nil,
        downloadBytes: UInt64? = nil,
        totalBytes: UInt64? = nil,
        expireUnixSecs: UInt64? = nil
    ) {
        self.uploadBytes = uploadBytes
        self.downloadBytes = downloadBytes
        self.totalBytes = totalBytes
        self.expireUnixSecs = expireUnixSecs
    }

    public var usedBytes: UInt64? {
        guard uploadBytes != nil || downloadBytes != nil else { return nil }
        let (sum, overflow) = (uploadBytes ?? 0).addingReportingOverflow(downloadBytes ?? 0)
        return overflow ? UInt64.max : sum
    }

    public var remainingBytes: UInt64? {
        guard let totalBytes, let usedBytes else { return nil }
        return totalBytes > usedBytes ? (totalBytes - usedBytes) : 0
    }

    public var usedFraction: Double? {
        guard let totalBytes, totalBytes > 0, let usedBytes else { return nil }
        return min(max(Double(usedBytes) / Double(totalBytes), 0.0), 1.0)
    }

    private enum CodingKeys: String, CodingKey {
        case uploadBytes = "upload_bytes"
        case downloadBytes = "download_bytes"
        case totalBytes = "total_bytes"
        case expireUnixSecs = "expire_unix_secs"
    }
}

/// Cached external resource row matching `velum_control::ExternalResourceStatus`.
public struct ExternalResourceStatus: Codable, Sendable, Equatable, Identifiable {
    public var name: String
    public var kind: ExternalResourceKind
    public var urlRedacted: String
    public var entryCount: Int
    public var fetchedUnixSecs: UInt64?
    public var etag: String?
    public var subscriptionUsage: SubscriptionUsage?

    public var id: String { "\(kind.rawValue)-\(name)" }

    public init(
        name: String,
        kind: ExternalResourceKind,
        urlRedacted: String,
        entryCount: Int,
        fetchedUnixSecs: UInt64? = nil,
        etag: String? = nil,
        subscriptionUsage: SubscriptionUsage? = nil
    ) {
        self.name = name
        self.kind = kind
        self.urlRedacted = urlRedacted
        self.entryCount = entryCount
        self.fetchedUnixSecs = fetchedUnixSecs
        self.etag = etag
        self.subscriptionUsage = subscriptionUsage
    }

    private enum CodingKeys: String, CodingKey {
        case name
        case kind
        case urlRedacted = "url_redacted"
        case entryCount = "entry_count"
        case fetchedUnixSecs = "fetched_unix_secs"
        case etag
        case subscriptionUsage = "subscription_usage"
    }
}

/// Redacted runtime `.sgmodule` overlay summary matching `velum_control::ModuleView`.
public struct ModuleView: Codable, Sendable, Equatable, Identifiable {
    public var id: String
    public var name: String
    public var description: String?
    public var enabled: Bool
    public var urlRedacted: String?
    public var arguments: [String: String]
    public var defaultArguments: [String: String]
    public var updatedUnixSecs: UInt64?
    public var applied: Bool
    public var skippedReason: String?
    public var generalKeysApplied: Int
    public var hostsAdded: Int
    public var rulesAdded: Int
    public var ignoredSections: [String]

    public init(
        id: String,
        name: String,
        description: String? = nil,
        enabled: Bool = true,
        urlRedacted: String? = nil,
        arguments: [String: String] = [:],
        defaultArguments: [String: String] = [:],
        updatedUnixSecs: UInt64? = nil,
        applied: Bool = true,
        skippedReason: String? = nil,
        generalKeysApplied: Int = 0,
        hostsAdded: Int = 0,
        rulesAdded: Int = 0,
        ignoredSections: [String] = []
    ) {
        self.id = id
        self.name = name
        self.description = description
        self.enabled = enabled
        self.urlRedacted = urlRedacted
        self.arguments = arguments
        self.defaultArguments = defaultArguments
        self.updatedUnixSecs = updatedUnixSecs
        self.applied = applied
        self.skippedReason = skippedReason
        self.generalKeysApplied = generalKeysApplied
        self.hostsAdded = hostsAdded
        self.rulesAdded = rulesAdded
        self.ignoredSections = ignoredSections
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.id = try c.decode(String.self, forKey: .id)
        self.name = try c.decode(String.self, forKey: .name)
        self.description = try c.decodeIfPresent(String.self, forKey: .description)
        self.enabled = try c.decode(Bool.self, forKey: .enabled)
        self.urlRedacted = try c.decodeIfPresent(String.self, forKey: .urlRedacted)
        self.arguments = try c.decodeIfPresent([String: String].self, forKey: .arguments) ?? [:]
        self.defaultArguments =
            try c.decodeIfPresent([String: String].self, forKey: .defaultArguments) ?? [:]
        self.updatedUnixSecs = try c.decodeIfPresent(UInt64.self, forKey: .updatedUnixSecs)
        self.applied = try c.decode(Bool.self, forKey: .applied)
        self.skippedReason = try c.decodeIfPresent(String.self, forKey: .skippedReason)
        self.generalKeysApplied = try c.decode(Int.self, forKey: .generalKeysApplied)
        self.hostsAdded = try c.decode(Int.self, forKey: .hostsAdded)
        self.rulesAdded = try c.decode(Int.self, forKey: .rulesAdded)
        self.ignoredSections =
            try c.decodeIfPresent([String].self, forKey: .ignoredSections) ?? []
    }

    private enum CodingKeys: String, CodingKey {
        case id
        case name
        case description
        case enabled
        case urlRedacted = "url_redacted"
        case arguments
        case defaultArguments = "default_arguments"
        case updatedUnixSecs = "updated_unix_secs"
        case applied
        case skippedReason = "skipped_reason"
        case generalKeysApplied = "general_keys_applied"
        case hostsAdded = "hosts_added"
        case rulesAdded = "rules_added"
        case ignoredSections = "ignored_sections"
    }
}

/// Telegram MTProto deep-link bundle matching `velum_control::TelegramLinksResponse`.
public struct TelegramLinksResponse: Codable, Sendable, Equatable {
    public var listen: String?
    public var coverDomain: String?
    public var links: [String]

    public init(listen: String? = nil, coverDomain: String? = nil, links: [String] = []) {
        self.listen = listen
        self.coverDomain = coverDomain
        self.links = links
    }

    private enum CodingKeys: String, CodingKey {
        case listen
        case coverDomain = "cover_domain"
        case links
    }
}

/// Surge import preview matching `velum_control::SurgeImportPreview`.
public struct SurgeImportPreview: Codable, Sendable, Equatable {
    public var convertedConf: String
    public var report: ImportReport
    public var convertedDetachedFiles: [String: String]

    public init(
        convertedConf: String,
        report: ImportReport,
        convertedDetachedFiles: [String: String] = [:]
    ) {
        self.convertedConf = convertedConf
        self.report = report
        self.convertedDetachedFiles = convertedDetachedFiles
    }

    private enum CodingKeys: String, CodingKey {
        case convertedConf = "converted_conf"
        case report
        case convertedDetachedFiles = "converted_detached_files"
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        self.convertedConf = try container.decode(String.self, forKey: .convertedConf)
        self.report = try container.decode(ImportReport.self, forKey: .report)
        self.convertedDetachedFiles =
            try container.decodeIfPresent([String: String].self, forKey: .convertedDetachedFiles)
            ?? [:]
    }

    public func encode(to encoder: Encoder) throws {
        var container = encoder.container(keyedBy: CodingKeys.self)
        try container.encode(convertedConf, forKey: .convertedConf)
        try container.encode(report, forKey: .report)
        if !convertedDetachedFiles.isEmpty {
            try container.encode(convertedDetachedFiles, forKey: .convertedDetachedFiles)
        }
    }
}

/// Metadata for one detached `.dconf` fragment stored in the active profile directory matching
/// `velum_control::DetachedConfigInfo` (`V011`).
public struct DetachedConfigInfo: Codable, Sendable, Equatable, Identifiable {
    public var filename: String
    public var sizeBytes: UInt64
    public var referencedByActive: Bool

    public var id: String { filename }

    public init(filename: String, sizeBytes: UInt64, referencedByActive: Bool) {
        self.filename = filename
        self.sizeBytes = sizeBytes
        self.referencedByActive = referencedByActive
    }

    private enum CodingKeys: String, CodingKey {
        case filename
        case sizeBytes = "size_bytes"
        case referencedByActive = "referenced_by_active"
    }
}

/// Aggregate health classification matching `velum_control::DoctorOverallStatus` (`V006`).
public enum DoctorOverallStatus: String, Codable, Sendable, Equatable, Hashable {
    case healthy
    case degraded
    case unhealthy
}

/// Outcome of a single diagnostic check matching `velum_control::DoctorCheckStatus` (`V006`).
public enum DoctorCheckStatus: String, Codable, Sendable, Equatable, Hashable {
    case pass
    case warn
    case fail
}

/// Single deterministic health check entry matching `velum_control::DoctorCheck` (`V006`).
public struct DoctorCheck: Codable, Sendable, Equatable, Identifiable {
    public var id: String
    public var status: DoctorCheckStatus
    public var summary: String

    public init(id: String, status: DoctorCheckStatus, summary: String) {
        self.id = id
        self.status = status
        self.summary = summary
    }
}

/// Compact health summary of one `[Proxy Group]` matching `velum_control::DoctorGroupSummary`.
public struct DoctorGroupSummary: Codable, Sendable, Equatable, Identifiable {
    public var name: String
    public var kind: String
    public var selected: String?
    public var memberCount: Int
    public var aliveCount: Int
    public var latencyMs: UInt64?

    public var id: String { name }

    public init(
        name: String,
        kind: String,
        selected: String? = nil,
        memberCount: Int,
        aliveCount: Int,
        latencyMs: UInt64? = nil
    ) {
        self.name = name
        self.kind = kind
        self.selected = selected
        self.memberCount = memberCount
        self.aliveCount = aliveCount
        self.latencyMs = latencyMs
    }

    private enum CodingKeys: String, CodingKey {
        case name
        case kind
        case selected
        case memberCount = "member_count"
        case aliveCount = "alive_count"
        case latencyMs = "latency_ms"
    }
}

/// Structured one-command health report matching `velum_control::DoctorReport` (`V006`).
public struct DoctorReport: Codable, Sendable, Equatable {
    public var overallStatus: DoctorOverallStatus
    public var daemonOnline: Bool
    public var version: String?
    public var uptimeSecs: UInt64?
    public var activeProfile: String?
    public var profileDir: String?
    public var outboundMode: String?
    public var effectiveLogLevel: String?
    public var lastReloadError: String?
    public var primaryInterface: String?
    public var networkGeneration: UInt64?
    public var enhancedMode: Bool?
    public var utunName: String?
    public var utunMtu: UInt16?
    public var systemProxy: Bool?
    public var lockdownState: String?
    public var ipv6Underlay: Bool?
    public var ipv6Vif: Bool?
    public var fakeIpAllocated: Int?
    public var fakeIpCapacity: Int?
    public var tier1DnsServers: [String]
    public var tier2DnsConfigured: Bool?
    public var tier2DnsPolicy: String?
    public var lastDnsRttMs: UInt64?
    public var policyGroups: [DoctorGroupSummary]
    public var resourcesTotal: Int
    public var resourcesCached: Int
    public var resourcesMissing: Int
    public var geoipLoaded: Bool
    public var enabledModules: Int
    public var recentWarnCount: Int
    public var recentErrorCount: Int
    public var recentAlerts: [String]
    public var checks: [DoctorCheck]

    public init(
        overallStatus: DoctorOverallStatus,
        daemonOnline: Bool,
        version: String? = nil,
        uptimeSecs: UInt64? = nil,
        activeProfile: String? = nil,
        profileDir: String? = nil,
        outboundMode: String? = nil,
        effectiveLogLevel: String? = nil,
        lastReloadError: String? = nil,
        primaryInterface: String? = nil,
        networkGeneration: UInt64? = nil,
        enhancedMode: Bool? = nil,
        utunName: String? = nil,
        utunMtu: UInt16? = nil,
        systemProxy: Bool? = nil,
        lockdownState: String? = nil,
        ipv6Underlay: Bool? = nil,
        ipv6Vif: Bool? = nil,
        fakeIpAllocated: Int? = nil,
        fakeIpCapacity: Int? = nil,
        tier1DnsServers: [String] = [],
        tier2DnsConfigured: Bool? = nil,
        tier2DnsPolicy: String? = nil,
        lastDnsRttMs: UInt64? = nil,
        policyGroups: [DoctorGroupSummary] = [],
        resourcesTotal: Int = 0,
        resourcesCached: Int = 0,
        resourcesMissing: Int = 0,
        geoipLoaded: Bool = false,
        enabledModules: Int = 0,
        recentWarnCount: Int = 0,
        recentErrorCount: Int = 0,
        recentAlerts: [String] = [],
        checks: [DoctorCheck] = []
    ) {
        self.overallStatus = overallStatus
        self.daemonOnline = daemonOnline
        self.version = version
        self.uptimeSecs = uptimeSecs
        self.activeProfile = activeProfile
        self.profileDir = profileDir
        self.outboundMode = outboundMode
        self.effectiveLogLevel = effectiveLogLevel
        self.lastReloadError = lastReloadError
        self.primaryInterface = primaryInterface
        self.networkGeneration = networkGeneration
        self.enhancedMode = enhancedMode
        self.utunName = utunName
        self.utunMtu = utunMtu
        self.systemProxy = systemProxy
        self.lockdownState = lockdownState
        self.ipv6Underlay = ipv6Underlay
        self.ipv6Vif = ipv6Vif
        self.fakeIpAllocated = fakeIpAllocated
        self.fakeIpCapacity = fakeIpCapacity
        self.tier1DnsServers = tier1DnsServers
        self.tier2DnsConfigured = tier2DnsConfigured
        self.tier2DnsPolicy = tier2DnsPolicy
        self.lastDnsRttMs = lastDnsRttMs
        self.policyGroups = policyGroups
        self.resourcesTotal = resourcesTotal
        self.resourcesCached = resourcesCached
        self.resourcesMissing = resourcesMissing
        self.geoipLoaded = geoipLoaded
        self.enabledModules = enabledModules
        self.recentWarnCount = recentWarnCount
        self.recentErrorCount = recentErrorCount
        self.recentAlerts = recentAlerts
        self.checks = checks
    }

    private enum CodingKeys: String, CodingKey {
        case overallStatus = "overall_status"
        case daemonOnline = "daemon_online"
        case version
        case uptimeSecs = "uptime_secs"
        case activeProfile = "active_profile"
        case profileDir = "profile_dir"
        case outboundMode = "outbound_mode"
        case effectiveLogLevel = "effective_log_level"
        case lastReloadError = "last_reload_error"
        case primaryInterface = "primary_interface"
        case networkGeneration = "network_generation"
        case enhancedMode = "enhanced_mode"
        case utunName = "utun_name"
        case utunMtu = "utun_mtu"
        case systemProxy = "system_proxy"
        case lockdownState = "lockdown_state"
        case ipv6Underlay = "ipv6_underlay"
        case ipv6Vif = "ipv6_vif"
        case fakeIpAllocated = "fake_ip_allocated"
        case fakeIpCapacity = "fake_ip_capacity"
        case tier1DnsServers = "tier1_dns_servers"
        case tier2DnsConfigured = "tier2_dns_configured"
        case tier2DnsPolicy = "tier2_dns_policy"
        case lastDnsRttMs = "last_dns_rtt_ms"
        case policyGroups = "policy_groups"
        case resourcesTotal = "resources_total"
        case resourcesCached = "resources_cached"
        case resourcesMissing = "resources_missing"
        case geoipLoaded = "geoip_loaded"
        case enabledModules = "enabled_modules"
        case recentWarnCount = "recent_warn_count"
        case recentErrorCount = "recent_error_count"
        case recentAlerts = "recent_alerts"
        case checks
    }
}

/// Dry-run rule match trace matching `velum_control::DryRunRuleResult`.
public struct DryRunRuleResult: Codable, Sendable, Equatable {
    public var action: String
    public var ruleSummary: String
    public var ruleIndex: Int
    public var ruleLine: UInt32
    public var ruleSetName: String?
    public var ruleSetLine: UInt32?
    public var evalMicros: UInt64
    public var resolvedIp: String?
    public var outboundChain: [String]

    public init(
        action: String,
        ruleSummary: String,
        ruleIndex: Int,
        ruleLine: UInt32,
        ruleSetName: String? = nil,
        ruleSetLine: UInt32? = nil,
        evalMicros: UInt64,
        resolvedIp: String? = nil,
        outboundChain: [String]
    ) {
        self.action = action
        self.ruleSummary = ruleSummary
        self.ruleIndex = ruleIndex
        self.ruleLine = ruleLine
        self.ruleSetName = ruleSetName
        self.ruleSetLine = ruleSetLine
        self.evalMicros = evalMicros
        self.resolvedIp = resolvedIp
        self.outboundChain = outboundChain
    }

    private enum CodingKeys: String, CodingKey {
        case action
        case ruleSummary = "rule_summary"
        case ruleIndex = "rule_index"
        case ruleLine = "rule_line"
        case ruleSetName = "rule_set_name"
        case ruleSetLine = "rule_set_line"
        case evalMicros = "eval_micros"
        case resolvedIp = "resolved_ip"
        case outboundChain = "outbound_chain"
    }
}

/// Three-way DNS diagnostic probe matching `velum_control::DnsProbeResult`.
public struct DnsProbeResult: Codable, Sendable, Equatable {
    public var domain: String
    public var recordType: String
    public var fakeIp: String?
    public var tier1Ips: [String]
    public var tier1RttMs: UInt64?
    public var tier1Error: String?
    public var tier2Ips: [String]
    public var tier2RttMs: UInt64?
    public var tier2Error: String?

    public init(
        domain: String,
        recordType: String,
        fakeIp: String? = nil,
        tier1Ips: [String] = [],
        tier1RttMs: UInt64? = nil,
        tier1Error: String? = nil,
        tier2Ips: [String] = [],
        tier2RttMs: UInt64? = nil,
        tier2Error: String? = nil
    ) {
        self.domain = domain
        self.recordType = recordType
        self.fakeIp = fakeIp
        self.tier1Ips = tier1Ips
        self.tier1RttMs = tier1RttMs
        self.tier1Error = tier1Error
        self.tier2Ips = tier2Ips
        self.tier2RttMs = tier2RttMs
        self.tier2Error = tier2Error
    }

    private enum CodingKeys: String, CodingKey {
        case domain
        case recordType = "record_type"
        case fakeIp = "fake_ip"
        case tier1Ips = "tier1_ips"
        case tier1RttMs = "tier1_rtt_ms"
        case tier1Error = "tier1_error"
        case tier2Ips = "tier2_ips"
        case tier2RttMs = "tier2_rtt_ms"
        case tier2Error = "tier2_error"
    }
}

/// Redacted log entry matching `velum_control::LogEntry`.
public struct LogEntry: Codable, Sendable, Equatable, Identifiable {
    public var seq: UInt64
    public var timestampUnixMs: UInt64
    public var level: LogLevel
    public var subsystem: String
    public var message: String

    public var id: UInt64 { seq }

    public init(
        seq: UInt64,
        timestampUnixMs: UInt64,
        level: LogLevel,
        subsystem: String,
        message: String
    ) {
        self.seq = seq
        self.timestampUnixMs = timestampUnixMs
        self.level = level
        self.subsystem = subsystem
        self.message = message
    }

    private enum CodingKeys: String, CodingKey {
        case seq
        case timestampUnixMs = "timestamp_unix_ms"
        case level
        case subsystem
        case message
    }
}

/// Machine-local daemon settings view matching `velum_control::DaemonSettingsView`.
public struct DaemonSettingsView: Codable, Sendable, Equatable {
    public var profileDir: String
    public var activeProfile: String
    public var autoReloadProfile: Bool
    public var effectiveLogLevel: LogLevel
    public var logLevelOverride: LogLevel?
    public var stateDir: String
    public var geoipDefaultUrl: String
    public var geoipCustomUrl: String?
    public var effectiveGeoipUrl: String
    public var autoUpdateGeoipWeekly: Bool
    public var geoipLastUpdatedUnixMs: UInt64?
    public var geoipInstalled: Bool

    public init(
        profileDir: String,
        activeProfile: String,
        autoReloadProfile: Bool = true,
        effectiveLogLevel: LogLevel = .info,
        logLevelOverride: LogLevel? = nil,
        stateDir: String,
        geoipDefaultUrl: String = "",
        geoipCustomUrl: String? = nil,
        effectiveGeoipUrl: String = "",
        autoUpdateGeoipWeekly: Bool = true,
        geoipLastUpdatedUnixMs: UInt64? = nil,
        geoipInstalled: Bool = false
    ) {
        self.profileDir = profileDir
        self.activeProfile = activeProfile
        self.autoReloadProfile = autoReloadProfile
        self.effectiveLogLevel = effectiveLogLevel
        self.logLevelOverride = logLevelOverride
        self.stateDir = stateDir
        self.geoipDefaultUrl = geoipDefaultUrl
        self.geoipCustomUrl = geoipCustomUrl
        self.effectiveGeoipUrl = effectiveGeoipUrl
        self.autoUpdateGeoipWeekly = autoUpdateGeoipWeekly
        self.geoipLastUpdatedUnixMs = geoipLastUpdatedUnixMs
        self.geoipInstalled = geoipInstalled
    }

    private enum CodingKeys: String, CodingKey {
        case profileDir = "profile_dir"
        case activeProfile = "active_profile"
        case autoReloadProfile = "auto_reload_profile"
        case effectiveLogLevel = "effective_log_level"
        case logLevelOverride = "log_level_override"
        case stateDir = "state_dir"
        case geoipDefaultUrl = "geoip_default_url"
        case geoipCustomUrl = "geoip_custom_url"
        case effectiveGeoipUrl = "effective_geoip_url"
        case autoUpdateGeoipWeekly = "auto_update_geoip_weekly"
        case geoipLastUpdatedUnixMs = "geoip_last_updated_unix_ms"
        case geoipInstalled = "geoip_installed"
    }
}

/// Partial machine-local settings patch matching `velum_control::DaemonSettingsPatch`.
public struct DaemonSettingsPatch: Codable, Sendable, Equatable {
    public var profileDir: String?
    public var autoReloadProfile: Bool?
    public var logLevelOverride: LogLevel?
    public var clearLogLevelOverride: Bool
    public var geoipCustomUrl: String?
    public var autoUpdateGeoipWeekly: Bool?

    public init(
        profileDir: String? = nil,
        autoReloadProfile: Bool? = nil,
        logLevelOverride: LogLevel? = nil,
        clearLogLevelOverride: Bool = false,
        geoipCustomUrl: String? = nil,
        autoUpdateGeoipWeekly: Bool? = nil
    ) {
        self.profileDir = profileDir
        self.autoReloadProfile = autoReloadProfile
        self.logLevelOverride = logLevelOverride
        self.clearLogLevelOverride = clearLogLevelOverride
        self.geoipCustomUrl = geoipCustomUrl
        self.autoUpdateGeoipWeekly = autoUpdateGeoipWeekly
    }

    private enum CodingKeys: String, CodingKey {
        case profileDir = "profile_dir"
        case autoReloadProfile = "auto_reload_profile"
        case logLevelOverride = "log_level_override"
        case clearLogLevelOverride = "clear_log_level_override"
        case geoipCustomUrl = "geoip_custom_url"
        case autoUpdateGeoipWeekly = "auto_update_geoip_weekly"
    }
}

/// Redacted diagnostics bundle matching `velum_control::DiagnosticsBundle`.
public struct DiagnosticsBundle: Codable, Sendable, Equatable {
    public var generatedUnixSecs: UInt64
    public var overview: OverviewSnapshot
    public var profileWarnings: [ProfileWarning]
    public var externalResources: [ExternalResourceStatus]
    public var recentLogs: [LogEntry]

    public init(
        generatedUnixSecs: UInt64,
        overview: OverviewSnapshot,
        profileWarnings: [ProfileWarning] = [],
        externalResources: [ExternalResourceStatus] = [],
        recentLogs: [LogEntry] = []
    ) {
        self.generatedUnixSecs = generatedUnixSecs
        self.overview = overview
        self.profileWarnings = profileWarnings
        self.externalResources = externalResources
        self.recentLogs = recentLogs
    }

    private enum CodingKeys: String, CodingKey {
        case generatedUnixSecs = "generated_unix_secs"
        case overview
        case profileWarnings = "profile_warnings"
        case externalResources = "external_resources"
        case recentLogs = "recent_logs"
    }
}

// MARK: - Lossless CST Mutations

/// Internally tagged CST mutation matching `velum_control::ConfigMutation` (`op` tag, V001).
public enum ConfigMutation: Sendable, Equatable {
    case setGeneralKey(key: String, value: String)
    case removeGeneralKey(key: String)
    case upsertProxy(name: String, specRhs: String)
    case removeProxy(name: String)
    case reorderProxies(orderedNames: [String])
    case upsertProxyGroup(name: String, specRhs: String, preservePolicyPaths: Bool = false)
    case removeProxyGroup(name: String)
    case setProxyGroupMembers(group: String, members: [String])
    case reorderProxyGroups(orderedNames: [String])
    case insertRule(index: Int, ruleLine: String)
    case updateRule(index: Int, ruleLine: String)
    case removeRule(index: Int)
    case setRuleEnabled(index: Int, enabled: Bool)
    case reorderRules(permutation: [Int])
    case upsertHost(host: String, value: String)
    case removeHost(host: String)
}

extension ConfigMutation: Codable {
    private enum CodingKeys: String, CodingKey {
        case op
        case key
        case value
        case name
        case specRhs = "spec_rhs"
        case preservePolicyPaths = "preserve_policy_paths"
        case orderedNames = "ordered_names"
        case group
        case members
        case index
        case ruleLine = "rule_line"
        case enabled
        case permutation
        case host
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        let op = try container.decode(String.self, forKey: .op)
        switch op {
        case "set_general_key":
            self = .setGeneralKey(
                key: try container.decode(String.self, forKey: .key),
                value: try container.decode(String.self, forKey: .value)
            )
        case "remove_general_key":
            self = .removeGeneralKey(key: try container.decode(String.self, forKey: .key))
        case "upsert_proxy":
            self = .upsertProxy(
                name: try container.decode(String.self, forKey: .name),
                specRhs: try container.decode(String.self, forKey: .specRhs)
            )
        case "remove_proxy":
            self = .removeProxy(name: try container.decode(String.self, forKey: .name))
        case "reorder_proxies":
            self = .reorderProxies(
                orderedNames: try container.decode([String].self, forKey: .orderedNames)
            )
        case "upsert_proxy_group":
            self = .upsertProxyGroup(
                name: try container.decode(String.self, forKey: .name),
                specRhs: try container.decode(String.self, forKey: .specRhs),
                preservePolicyPaths:
                    try container.decodeIfPresent(Bool.self, forKey: .preservePolicyPaths) ?? false
            )
        case "remove_proxy_group":
            self = .removeProxyGroup(name: try container.decode(String.self, forKey: .name))
        case "set_proxy_group_members":
            self = .setProxyGroupMembers(
                group: try container.decode(String.self, forKey: .group),
                members: try container.decode([String].self, forKey: .members)
            )
        case "reorder_proxy_groups":
            self = .reorderProxyGroups(
                orderedNames: try container.decode([String].self, forKey: .orderedNames)
            )
        case "insert_rule":
            self = .insertRule(
                index: try container.decode(Int.self, forKey: .index),
                ruleLine: try container.decode(String.self, forKey: .ruleLine)
            )
        case "update_rule":
            self = .updateRule(
                index: try container.decode(Int.self, forKey: .index),
                ruleLine: try container.decode(String.self, forKey: .ruleLine)
            )
        case "remove_rule":
            self = .removeRule(index: try container.decode(Int.self, forKey: .index))
        case "set_rule_enabled":
            self = .setRuleEnabled(
                index: try container.decode(Int.self, forKey: .index),
                enabled: try container.decode(Bool.self, forKey: .enabled)
            )
        case "reorder_rules":
            self = .reorderRules(
                permutation: try container.decode([Int].self, forKey: .permutation)
            )
        case "upsert_host":
            self = .upsertHost(
                host: try container.decode(String.self, forKey: .host),
                value: try container.decode(String.self, forKey: .value)
            )
        case "remove_host":
            self = .removeHost(host: try container.decode(String.self, forKey: .host))
        default:
            throw DecodingError.dataCorruptedError(
                forKey: .op,
                in: container,
                debugDescription: "Unknown ConfigMutation op '\(op)'"
            )
        }
    }

    public func encode(to encoder: Encoder) throws {
        var container = encoder.container(keyedBy: CodingKeys.self)
        switch self {
        case let .setGeneralKey(key, value):
            try container.encode("set_general_key", forKey: .op)
            try container.encode(key, forKey: .key)
            try container.encode(value, forKey: .value)
        case let .removeGeneralKey(key):
            try container.encode("remove_general_key", forKey: .op)
            try container.encode(key, forKey: .key)
        case let .upsertProxy(name, specRhs):
            try container.encode("upsert_proxy", forKey: .op)
            try container.encode(name, forKey: .name)
            try container.encode(specRhs, forKey: .specRhs)
        case let .removeProxy(name):
            try container.encode("remove_proxy", forKey: .op)
            try container.encode(name, forKey: .name)
        case let .reorderProxies(orderedNames):
            try container.encode("reorder_proxies", forKey: .op)
            try container.encode(orderedNames, forKey: .orderedNames)
        case let .upsertProxyGroup(name, specRhs, preservePolicyPaths):
            try container.encode("upsert_proxy_group", forKey: .op)
            try container.encode(name, forKey: .name)
            try container.encode(specRhs, forKey: .specRhs)
            try container.encode(preservePolicyPaths, forKey: .preservePolicyPaths)
        case let .removeProxyGroup(name):
            try container.encode("remove_proxy_group", forKey: .op)
            try container.encode(name, forKey: .name)
        case let .setProxyGroupMembers(group, members):
            try container.encode("set_proxy_group_members", forKey: .op)
            try container.encode(group, forKey: .group)
            try container.encode(members, forKey: .members)
        case let .reorderProxyGroups(orderedNames):
            try container.encode("reorder_proxy_groups", forKey: .op)
            try container.encode(orderedNames, forKey: .orderedNames)
        case let .insertRule(index, ruleLine):
            try container.encode("insert_rule", forKey: .op)
            try container.encode(index, forKey: .index)
            try container.encode(ruleLine, forKey: .ruleLine)
        case let .updateRule(index, ruleLine):
            try container.encode("update_rule", forKey: .op)
            try container.encode(index, forKey: .index)
            try container.encode(ruleLine, forKey: .ruleLine)
        case let .removeRule(index):
            try container.encode("remove_rule", forKey: .op)
            try container.encode(index, forKey: .index)
        case let .setRuleEnabled(index, enabled):
            try container.encode("set_rule_enabled", forKey: .op)
            try container.encode(index, forKey: .index)
            try container.encode(enabled, forKey: .enabled)
        case let .reorderRules(permutation):
            try container.encode("reorder_rules", forKey: .op)
            try container.encode(permutation, forKey: .permutation)
        case let .upsertHost(host, value):
            try container.encode("upsert_host", forKey: .op)
            try container.encode(host, forKey: .host)
            try container.encode(value, forKey: .value)
        case let .removeHost(host):
            try container.encode("remove_host", forKey: .op)
            try container.encode(host, forKey: .host)
        }
    }
}

// MARK: - Wave 2 Diagnostic & Overlay Models

/// Skipped/near-miss rule step matching `velum_control::RuleExplainStepView`.
public struct RuleExplainStepView: Codable, Sendable, Equatable, Identifiable {
    public var index: Int
    public var source: String
    public var line: UInt32
    public var summary: String
    public var reason: String

    public var id: String { "\(source)-\(index)-\(line)" }

    public init(index: Int, source: String, line: UInt32, summary: String, reason: String) {
        self.index = index
        self.source = source
        self.line = line
        self.summary = summary
        self.reason = reason
    }
}

/// Complete rule explanation trace matching `velum_control::RuleExplainReport`.
public struct RuleExplainReport: Codable, Sendable, Equatable {
    public var host: String
    public var port: UInt16
    public var protocolKind: TransportProtocol
    public var tier2DnsRan: Bool
    public var resolvedIps: [String]
    public var winningSource: String
    public var winningIndex: Int
    public var winningLine: UInt32
    public var winningSummary: String
    public var winningAction: String
    public var outboundChain: [String]
    public var evalMicros: UInt64
    public var skipped: [RuleExplainStepView]

    public init(
        host: String,
        port: UInt16,
        protocolKind: TransportProtocol,
        tier2DnsRan: Bool = false,
        resolvedIps: [String] = [],
        winningSource: String,
        winningIndex: Int,
        winningLine: UInt32,
        winningSummary: String,
        winningAction: String,
        outboundChain: [String] = [],
        evalMicros: UInt64 = 0,
        skipped: [RuleExplainStepView] = []
    ) {
        self.host = host
        self.port = port
        self.protocolKind = protocolKind
        self.tier2DnsRan = tier2DnsRan
        self.resolvedIps = resolvedIps
        self.winningSource = winningSource
        self.winningIndex = winningIndex
        self.winningLine = winningLine
        self.winningSummary = winningSummary
        self.winningAction = winningAction
        self.outboundChain = outboundChain
        self.evalMicros = evalMicros
        self.skipped = skipped
    }

    private enum CodingKeys: String, CodingKey {
        case host
        case port
        case protocolKind = "protocol"
        case tier2DnsRan = "tier2_dns_ran"
        case resolvedIps = "resolved_ips"
        case winningSource = "winning_source"
        case winningIndex = "winning_index"
        case winningLine = "winning_line"
        case winningSummary = "winning_summary"
        case winningAction = "winning_action"
        case outboundChain = "outbound_chain"
        case evalMicros = "eval_micros"
        case skipped
    }
}

/// Per-rule hit count row matching `velum_control::RuleHitStatView`.
public struct RuleHitStatView: Codable, Sendable, Equatable, Identifiable {
    public var index: Int
    public var source: String
    public var line: UInt32
    public var summary: String
    public var action: String
    public var hits: UInt64

    public var id: String { "\(source)-\(index)-\(line)" }

    public init(
        index: Int,
        source: String,
        line: UInt32,
        summary: String,
        action: String,
        hits: UInt64
    ) {
        self.index = index
        self.source = source
        self.line = line
        self.summary = summary
        self.action = action
        self.hits = hits
    }
}

/// Single runtime overlay diff entry matching `velum_control::ConfigDiffOverlayItem`.
public struct ConfigDiffOverlayItem: Codable, Sendable, Equatable, Identifiable {
    public var kind: String
    public var source: String
    public var detail: String

    public var id: String { "\(source)-\(kind)-\(detail)" }

    public init(kind: String, source: String, detail: String) {
        self.kind = kind
        self.source = source
        self.detail = detail
    }
}

/// Active runtime overlay summary matching `velum_control::ConfigDiffReport`.
public struct ConfigDiffReport: Codable, Sendable, Equatable {
    public var profileName: String
    public var activeModules: [String]
    public var tempRuleCount: Int
    public var overlays: [ConfigDiffOverlayItem]

    public init(
        profileName: String,
        activeModules: [String] = [],
        tempRuleCount: Int = 0,
        overlays: [ConfigDiffOverlayItem] = []
    ) {
        self.profileName = profileName
        self.activeModules = activeModules
        self.tempRuleCount = tempRuleCount
        self.overlays = overlays
    }

    private enum CodingKeys: String, CodingKey {
        case profileName = "profile_name"
        case activeModules = "active_modules"
        case tempRuleCount = "temp_rule_count"
        case overlays
    }
}

/// DNS resolution or Fake-IP pool entry matching `velum_control::FakeIpEntry`.
public struct FakeIpEntry: Codable, Sendable, Equatable, Identifiable {
    public var ip: String
    public var domain: String
    public var kind: String
    public var recordType: String
    public var source: String
    public var ttlSecs: UInt64?
    public var server: String
    public var resolvedResult: String?
    public var fakeIp: String?

    public var id: String {
        "\(kind)|\(source)|\(server)|\(recordType)|\(domain)|\(resolvedResult ?? "")|\(fakeIp ?? "")|\(ip)"
    }

    private enum CodingKeys: String, CodingKey {
        case ip
        case domain
        case kind
        case recordType = "record_type"
        case source
        case ttlSecs = "ttl_secs"
        case server
        case resolvedResult = "resolved_result"
        case fakeIp = "fake_ip"
    }

    public init(
        ip: String,
        domain: String,
        kind: String = "Fake-IP",
        recordType: String = "A",
        source: String = "Fake-IP Pool",
        ttlSecs: UInt64? = nil,
        server: String = "",
        resolvedResult: String? = nil,
        fakeIp: String? = nil
    ) {
        self.ip = ip
        self.domain = domain
        self.kind = kind
        self.recordType = recordType
        self.source = source
        self.ttlSecs = ttlSecs
        self.server = server
        self.resolvedResult = resolvedResult ?? (kind == "Fake-IP" ? nil : (ip.isEmpty ? nil : ip))
        self.fakeIp = fakeIp ?? (kind == "Fake-IP" ? (ip.isEmpty ? nil : ip) : nil)
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        self.ip = try container.decode(String.self, forKey: .ip)
        self.domain = try container.decode(String.self, forKey: .domain)
        self.kind = try container.decodeIfPresent(String.self, forKey: .kind) ?? "Fake-IP"
        self.recordType = try container.decodeIfPresent(String.self, forKey: .recordType) ?? "A"
        self.source =
            try container.decodeIfPresent(String.self, forKey: .source) ?? "Fake-IP Pool"
        self.ttlSecs = try container.decodeIfPresent(UInt64.self, forKey: .ttlSecs)
        self.server = try container.decodeIfPresent(String.self, forKey: .server) ?? ""
        if container.contains(.resolvedResult) {
            self.resolvedResult = try container.decodeIfPresent(String.self, forKey: .resolvedResult)
        } else {
            self.resolvedResult = self.kind == "Fake-IP" ? nil : (self.ip.isEmpty ? nil : self.ip)
        }
        if container.contains(.fakeIp) {
            self.fakeIp = try container.decodeIfPresent(String.self, forKey: .fakeIp)
        } else {
            self.fakeIp = self.kind == "Fake-IP" ? self.ip : nil
        }
    }
}

/// Phase-timed HTTP probe report matching `velum_control::HttpProbeReport`.
public struct HttpProbeReport: Codable, Sendable, Equatable {
    public var urlRedacted: String
    public var method: String
    public var resolvedPolicy: String
    public var outboundChain: [String]
    public var tcpConnectMs: UInt64?
    public var tlsHandshakeMs: UInt64?
    public var ttfbMs: UInt64?
    public var totalMs: UInt64
    public var statusCode: UInt16?
    public var statusLine: String?
    public var alpn: String?
    public var error: String?

    public init(
        urlRedacted: String,
        method: String,
        resolvedPolicy: String,
        outboundChain: [String] = [],
        tcpConnectMs: UInt64? = nil,
        tlsHandshakeMs: UInt64? = nil,
        ttfbMs: UInt64? = nil,
        totalMs: UInt64 = 0,
        statusCode: UInt16? = nil,
        statusLine: String? = nil,
        alpn: String? = nil,
        error: String? = nil
    ) {
        self.urlRedacted = urlRedacted
        self.method = method
        self.resolvedPolicy = resolvedPolicy
        self.outboundChain = outboundChain
        self.tcpConnectMs = tcpConnectMs
        self.tlsHandshakeMs = tlsHandshakeMs
        self.ttfbMs = ttfbMs
        self.totalMs = totalMs
        self.statusCode = statusCode
        self.statusLine = statusLine
        self.alpn = alpn
        self.error = error
    }

    private enum CodingKeys: String, CodingKey {
        case urlRedacted = "url_redacted"
        case method
        case resolvedPolicy = "resolved_policy"
        case outboundChain = "outbound_chain"
        case tcpConnectMs = "tcp_connect_ms"
        case tlsHandshakeMs = "tls_handshake_ms"
        case ttfbMs = "ttfb_ms"
        case totalMs = "total_ms"
        case statusCode = "status_code"
        case statusLine = "status_line"
        case alpn
        case error
    }
}

// MARK: - V009 Diagnostics, GeoIP, Smart Decisions, PCAP & Performance Models

/// GeoIP Country and ASN lookup result matching `velum_control::GeoIpLookupView` (`V009`).
public struct GeoIpLookupView: Codable, Sendable, Equatable {
    public var ip: String
    public var country: String?
    public var asn: UInt32?
    public var asOrg: String?
    public var databaseLoaded: Bool

    public init(
        ip: String,
        country: String? = nil,
        asn: UInt32? = nil,
        asOrg: String? = nil,
        databaseLoaded: Bool = false
    ) {
        self.ip = ip
        self.country = country
        self.asn = asn
        self.asOrg = asOrg
        self.databaseLoaded = databaseLoaded
    }

    private enum CodingKeys: String, CodingKey {
        case ip
        case country
        case asn
        case asOrg = "as_org"
        case databaseLoaded = "database_loaded"
    }
}

/// `SmartGroup` site-decision audit entry matching `velum_control::SmartDecisionEntry` (`V009`).
public struct SmartDecisionEntry: Codable, Sendable, Equatable, Identifiable {
    public var timestampUnixMs: UInt64
    public var group: String
    public var targetHost: String
    public var previousPolicy: String?
    public var chosenPolicy: String
    public var reason: String
    public var chosenEwmaMs: UInt64?

    public var id: String { "\(timestampUnixMs)-\(group)-\(targetHost)-\(chosenPolicy)" }

    public init(
        timestampUnixMs: UInt64,
        group: String,
        targetHost: String,
        previousPolicy: String? = nil,
        chosenPolicy: String,
        reason: String,
        chosenEwmaMs: UInt64? = nil
    ) {
        self.timestampUnixMs = timestampUnixMs
        self.group = group
        self.targetHost = targetHost
        self.previousPolicy = previousPolicy
        self.chosenPolicy = chosenPolicy
        self.reason = reason
        self.chosenEwmaMs = chosenEwmaMs
    }

    private enum CodingKeys: String, CodingKey {
        case timestampUnixMs = "timestamp_unix_ms"
        case group
        case targetHost = "target_host"
        case previousPolicy = "previous_policy"
        case chosenPolicy = "chosen_policy"
        case reason
        case chosenEwmaMs = "chosen_ewma_ms"
    }
}

/// RFC 5389 / RFC 5780 UDP NAT behavior classification matching `velum_control::StunNatType`
/// (`V009`).
public enum StunNatType: String, Codable, Sendable, Equatable, Hashable, CaseIterable {
    case openInternet = "open_internet"
    case fullCone = "full_cone"
    case restrictedCone = "restricted_cone"
    case portRestrictedCone = "port_restricted_cone"
    case symmetric = "symmetric"
    case udpReachableConeOrUnknown = "udp_reachable_cone_or_unknown"
    case udpUnsupported = "udp_unsupported"
    case udpBlocked = "udp_blocked"

    public var displayLabel: String {
        switch self {
        case .openInternet: return "Open Internet (No NAT)"
        case .fullCone: return "Full Cone (Endpoint-Independent)"
        case .restrictedCone: return "Address-Restricted Cone"
        case .portRestrictedCone: return "Port-Restricted Cone"
        case .symmetric: return "Symmetric NAT"
        case .udpReachableConeOrUnknown: return "UDP Reachable (Single-Endpoint STUN)"
        case .udpUnsupported: return "UDP Unsupported by Policy"
        case .udpBlocked: return "UDP Blocked / Timed Out"
        }
    }

    public var isHealthyForQuicAndGaming: Bool {
        switch self {
        case .openInternet, .fullCone, .restrictedCone, .portRestrictedCone, .udpReachableConeOrUnknown:
            return true
        case .symmetric, .udpUnsupported, .udpBlocked:
            return false
        }
    }
}

/// Active policy diagnostic report matching `velum_control::PolicyDiagnosticsReport` (`V009`).
public struct PolicyDiagnosticsReport: Codable, Sendable, Equatable {
    public var policy: String
    public var outboundChain: [String]
    public var externalIp: String?
    public var traceColo: String?
    public var externalCountry: String?
    public var externalAsn: UInt32?
    public var externalAsOrg: String?
    public var httpRttMs: UInt64?
    public var httpError: String?
    public var stunNatType: StunNatType
    public var stunMappedAddr: String?
    public var stunRttMs: UInt64?
    public var stunServer: String?
    public var stunError: String?

    public init(
        policy: String,
        outboundChain: [String] = [],
        externalIp: String? = nil,
        traceColo: String? = nil,
        externalCountry: String? = nil,
        externalAsn: UInt32? = nil,
        externalAsOrg: String? = nil,
        httpRttMs: UInt64? = nil,
        httpError: String? = nil,
        stunNatType: StunNatType = .udpBlocked,
        stunMappedAddr: String? = nil,
        stunRttMs: UInt64? = nil,
        stunServer: String? = nil,
        stunError: String? = nil
    ) {
        self.policy = policy
        self.outboundChain = outboundChain
        self.externalIp = externalIp
        self.traceColo = traceColo
        self.externalCountry = externalCountry
        self.externalAsn = externalAsn
        self.externalAsOrg = externalAsOrg
        self.httpRttMs = httpRttMs
        self.httpError = httpError
        self.stunNatType = stunNatType
        self.stunMappedAddr = stunMappedAddr
        self.stunRttMs = stunRttMs
        self.stunServer = stunServer
        self.stunError = stunError
    }

    private enum CodingKeys: String, CodingKey {
        case policy
        case outboundChain = "outbound_chain"
        case externalIp = "external_ip"
        case traceColo = "trace_colo"
        case externalCountry = "external_country"
        case externalAsn = "external_asn"
        case externalAsOrg = "external_as_org"
        case httpRttMs = "http_rtt_ms"
        case httpError = "http_error"
        case stunNatType = "stun_nat_type"
        case stunMappedAddr = "stun_mapped_addr"
        case stunRttMs = "stun_rtt_ms"
        case stunServer = "stun_server"
        case stunError = "stun_error"
    }
}

/// Bounded `utun` `.pcap` packet capture status matching `velum_control::PcapCaptureStatus`
/// (`V009`).
public struct PcapCaptureStatus: Codable, Sendable, Equatable {
    public var active: Bool
    public var filePath: String?
    public var packetsWritten: UInt64
    public var bytesWritten: UInt64
    public var maxBytes: UInt64
    public var maxPackets: UInt64
    public var maxDurationSecs: UInt32
    public var startedUnixMs: UInt64?
    public var remainingSecs: UInt32?
    public var stopReason: String?

    public init(
        active: Bool,
        filePath: String? = nil,
        packetsWritten: UInt64 = 0,
        bytesWritten: UInt64 = 0,
        maxBytes: UInt64 = 8 * 1024 * 1024,
        maxPackets: UInt64 = 10_000,
        maxDurationSecs: UInt32 = 60,
        startedUnixMs: UInt64? = nil,
        remainingSecs: UInt32? = nil,
        stopReason: String? = nil
    ) {
        self.active = active
        self.filePath = filePath
        self.packetsWritten = packetsWritten
        self.bytesWritten = bytesWritten
        self.maxBytes = maxBytes
        self.maxPackets = maxPackets
        self.maxDurationSecs = maxDurationSecs
        self.startedUnixMs = startedUnixMs
        self.remainingSecs = remainingSecs
        self.stopReason = stopReason
    }

    private enum CodingKeys: String, CodingKey {
        case active
        case filePath = "file_path"
        case packetsWritten = "packets_written"
        case bytesWritten = "bytes_written"
        case maxBytes = "max_bytes"
        case maxPackets = "max_packets"
        case maxDurationSecs = "max_duration_secs"
        case startedUnixMs = "started_unix_ms"
        case remainingSecs = "remaining_secs"
        case stopReason = "stop_reason"
    }
}

/// Process memory footprint and internal table cardinality snapshot matching
/// `velum_control::EnginePerformanceReport` (`V009`).
public struct EnginePerformanceReport: Codable, Sendable, Equatable {
    public var uptimeSecs: UInt64
    public var physFootprintBytes: UInt64?
    public var residentSizeBytes: UInt64?
    public var activeTcpFlows: Int
    public var activeUdpFlows: Int
    public var retainedClosedFlows: Int
    public var fakeIpAllocated: Int
    public var fakeIpCapacity: Int
    public var dnsCacheEntries: Int
    public var compiledRules: Int
    public var tempRules: Int
    public var avoidedPolicies: Int
    public var smartDecisionEntries: Int
    public var retainedLogs: Int
    public var geoipLoaded: Bool
    public var pcapActive: Bool

    public init(
        uptimeSecs: UInt64,
        physFootprintBytes: UInt64? = nil,
        residentSizeBytes: UInt64? = nil,
        activeTcpFlows: Int = 0,
        activeUdpFlows: Int = 0,
        retainedClosedFlows: Int = 0,
        fakeIpAllocated: Int = 0,
        fakeIpCapacity: Int = 0,
        dnsCacheEntries: Int = 0,
        compiledRules: Int = 0,
        tempRules: Int = 0,
        avoidedPolicies: Int = 0,
        smartDecisionEntries: Int = 0,
        retainedLogs: Int = 0,
        geoipLoaded: Bool = false,
        pcapActive: Bool = false
    ) {
        self.uptimeSecs = uptimeSecs
        self.physFootprintBytes = physFootprintBytes
        self.residentSizeBytes = residentSizeBytes
        self.activeTcpFlows = activeTcpFlows
        self.activeUdpFlows = activeUdpFlows
        self.retainedClosedFlows = retainedClosedFlows
        self.fakeIpAllocated = fakeIpAllocated
        self.fakeIpCapacity = fakeIpCapacity
        self.dnsCacheEntries = dnsCacheEntries
        self.compiledRules = compiledRules
        self.tempRules = tempRules
        self.avoidedPolicies = avoidedPolicies
        self.smartDecisionEntries = smartDecisionEntries
        self.retainedLogs = retainedLogs
        self.geoipLoaded = geoipLoaded
        self.pcapActive = pcapActive
    }

    private enum CodingKeys: String, CodingKey {
        case uptimeSecs = "uptime_secs"
        case physFootprintBytes = "phys_footprint_bytes"
        case residentSizeBytes = "resident_size_bytes"
        case activeTcpFlows = "active_tcp_flows"
        case activeUdpFlows = "active_udp_flows"
        case retainedClosedFlows = "retained_closed_flows"
        case fakeIpAllocated = "fake_ip_allocated"
        case fakeIpCapacity = "fake_ip_capacity"
        case dnsCacheEntries = "dns_cache_entries"
        case compiledRules = "compiled_rules"
        case tempRules = "temp_rules"
        case avoidedPolicies = "avoided_policies"
        case smartDecisionEntries = "smart_decision_entries"
        case retainedLogs = "retained_logs"
        case geoipLoaded = "geoip_loaded"
        case pcapActive = "pcap_active"
    }
}

// MARK: - V010 Persistent Traffic Statistics Models

/// Reporting window selected for persistent Surge-style traffic statistics matching
/// `velum_control::TrafficStatPeriod` (`V010`).
public enum TrafficStatPeriod: String, Codable, CaseIterable, Identifiable, Sendable, Equatable, Hashable {
    case today = "today"
    case thisMonth = "this_month"
    case lastMonth = "last_month"

    public var id: String { rawValue }

    public var displayName: String {
        switch self {
        case .today: return "Today"
        case .thisMonth: return "This Month"
        case .lastMonth: return "Last Month"
        }
    }
}

/// One local-hour (`0..=23`) traffic bucket matching `velum_control::HourlyTrafficBucket` (`V010`).
public struct HourlyTrafficBucket: Codable, Sendable, Equatable, Identifiable {
    public var hour: UInt8
    public var directTx: UInt64
    public var directRx: UInt64
    public var proxyTx: UInt64
    public var proxyRx: UInt64

    public var id: UInt8 { hour }

    public var directBytes: UInt64 {
        let (sum, overflow) = directTx.addingReportingOverflow(directRx)
        return overflow ? UInt64.max : sum
    }

    public var proxyBytes: UInt64 {
        let (sum, overflow) = proxyTx.addingReportingOverflow(proxyRx)
        return overflow ? UInt64.max : sum
    }

    public var totalBytes: UInt64 {
        let (sum, overflow) = directBytes.addingReportingOverflow(proxyBytes)
        return overflow ? UInt64.max : sum
    }

    public init(
        hour: UInt8,
        directTx: UInt64 = 0,
        directRx: UInt64 = 0,
        proxyTx: UInt64 = 0,
        proxyRx: UInt64 = 0
    ) {
        self.hour = hour
        self.directTx = directTx
        self.directRx = directRx
        self.proxyTx = proxyTx
        self.proxyRx = proxyRx
    }

    private enum CodingKeys: String, CodingKey {
        case hour
        case directTx = "direct_tx"
        case directRx = "direct_rx"
        case proxyTx = "proxy_tx"
        case proxyRx = "proxy_rx"
    }
}

/// Aggregated traffic row for one policy, process, or host dimension matching
/// `velum_control::TrafficDimensionEntry` (`V010`).
public struct TrafficDimensionEntry: Codable, Sendable, Equatable, Identifiable {
    public var name: String
    public var path: String?
    public var txBytes: UInt64
    public var rxBytes: UInt64
    public var requests: UInt64

    public var id: String { name }

    public var totalBytes: UInt64 {
        let (sum, overflow) = txBytes.addingReportingOverflow(rxBytes)
        return overflow ? UInt64.max : sum
    }

    public init(
        name: String,
        path: String? = nil,
        txBytes: UInt64 = 0,
        rxBytes: UInt64 = 0,
        requests: UInt64 = 0
    ) {
        self.name = name
        self.path = path
        self.txBytes = txBytes
        self.rxBytes = rxBytes
        self.requests = requests
    }

    private enum CodingKeys: String, CodingKey {
        case name
        case path
        case txBytes = "tx_bytes"
        case rxBytes = "rx_bytes"
        case requests
    }
}

/// Summary totals for one calendar period matching `velum_control::TrafficPeriodSummary` (`V010`).
public struct TrafficPeriodSummary: Codable, Sendable, Equatable {
    public var label: String
    public var directTx: UInt64
    public var directRx: UInt64
    public var proxyTx: UInt64
    public var proxyRx: UInt64
    public var requests: UInt64

    public var directBytes: UInt64 {
        let (sum, overflow) = directTx.addingReportingOverflow(directRx)
        return overflow ? UInt64.max : sum
    }

    public var proxyBytes: UInt64 {
        let (sum, overflow) = proxyTx.addingReportingOverflow(proxyRx)
        return overflow ? UInt64.max : sum
    }

    public var totalBytes: UInt64 {
        let (sum, overflow) = directBytes.addingReportingOverflow(proxyBytes)
        return overflow ? UInt64.max : sum
    }

    public var totalTx: UInt64 {
        let (sum, overflow) = directTx.addingReportingOverflow(proxyTx)
        return overflow ? UInt64.max : sum
    }

    public var totalRx: UInt64 {
        let (sum, overflow) = directRx.addingReportingOverflow(proxyRx)
        return overflow ? UInt64.max : sum
    }

    public init(
        label: String = "",
        directTx: UInt64 = 0,
        directRx: UInt64 = 0,
        proxyTx: UInt64 = 0,
        proxyRx: UInt64 = 0,
        requests: UInt64 = 0
    ) {
        self.label = label
        self.directTx = directTx
        self.directRx = directRx
        self.proxyTx = proxyTx
        self.proxyRx = proxyRx
        self.requests = requests
    }

    private enum CodingKeys: String, CodingKey {
        case label
        case directTx = "direct_tx"
        case directRx = "direct_rx"
        case proxyTx = "proxy_tx"
        case proxyRx = "proxy_rx"
        case requests
    }
}

/// Persistent Surge-style traffic statistics report matching `velum_control::TrafficStatsReport`
/// (`V010`).
public struct TrafficStatsReport: Codable, Sendable, Equatable {
    public var period: TrafficStatPeriod
    public var todaySummary: TrafficPeriodSummary
    public var thisMonthSummary: TrafficPeriodSummary
    public var lastMonthSummary: TrafficPeriodSummary
    public var todayHourly: [HourlyTrafficBucket]
    public var byPolicy: [TrafficDimensionEntry]
    public var byProcess: [TrafficDimensionEntry]
    public var byHost: [TrafficDimensionEntry]

    public init(
        period: TrafficStatPeriod = .today,
        todaySummary: TrafficPeriodSummary = TrafficPeriodSummary(),
        thisMonthSummary: TrafficPeriodSummary = TrafficPeriodSummary(),
        lastMonthSummary: TrafficPeriodSummary = TrafficPeriodSummary(),
        todayHourly: [HourlyTrafficBucket] = [],
        byPolicy: [TrafficDimensionEntry] = [],
        byProcess: [TrafficDimensionEntry] = [],
        byHost: [TrafficDimensionEntry] = []
    ) {
        self.period = period
        self.todaySummary = todaySummary
        self.thisMonthSummary = thisMonthSummary
        self.lastMonthSummary = lastMonthSummary
        self.todayHourly = todayHourly
        self.byPolicy = byPolicy
        self.byProcess = byProcess
        self.byHost = byHost
    }

    private enum CodingKeys: String, CodingKey {
        case period
        case todaySummary = "today_summary"
        case thisMonthSummary = "this_month_summary"
        case lastMonthSummary = "last_month_summary"
        case todayHourly = "today_hourly"
        case byPolicy = "by_policy"
        case byProcess = "by_process"
        case byHost = "by_host"
    }
}

// MARK: - ControlRequest & ControlResponse Envelopes

/// Tagged RPC request matching `velum_control::ControlRequest` (`method` + optional `params`).
public enum ControlRequest: Sendable, Equatable {
    case ping
    case doctor
    case getOverview
    case setSystemProxy(enabled: Bool)
    case setEnhancedMode(enabled: Bool)
    case setOutboundMode(mode: OutboundMode, globalPolicy: String?)
    case setLockdown(enabled: Bool)
    case triggerCaptiveBypass(durationSecs: UInt16)
    case listPolicies
    case selectGroupMember(group: String, member: String)
    case testPolicyLatency(policy: String, udp: Bool)
    case testGroupLatency(group: String, udp: Bool)
    case listConnections(filter: ConnectionFilter)
    case killConnection(flowId: UInt64)
    case drainPolicy(policy: String)
    case listProfiles
    case switchProfile(name: String)
    case reloadProfile
    case getRawProfile
    case saveRawProfile(content: String)
    case getCompiledProfile
    case applyConfigMutations(mutations: [ConfigMutation])
    case getTelegramLinks(regenerateSecret: Bool, coverDomain: String?)
    case previewSurgeImport(
        surgeConf: String,
        bautaTomls: [String: String],
        detachedFiles: [String: String] = [:]
    )
    case applySurgeImport(
        profileName: String,
        surgeConf: String,
        bautaTomls: [String: String],
        detachedFiles: [String: String] = [:]
    )
    case sanitizeProfile(name: String? = nil)
    case listDetachedConfigs
    case getDetachedConfig(filename: String)
    case saveDetachedConfig(filename: String, content: String)
    case deleteDetachedConfig(filename: String)
    case listExternalResources
    case refreshExternalResources(name: String?)
    case listModules
    case setModuleEnabled(id: String, enabled: Bool)
    case installModule(id: String?, content: String?, url: String?, enabled: Bool)
    case removeModule(id: String)
    case setModuleArguments(id: String, arguments: [String: String])
    case getModuleContent(id: String)
    case saveModuleContent(id: String, content: String)
    case listTempRules
    case addTempRule(ruleLine: String)
    case removeTempRule(target: String)
    case clearTempRules
    case explainRule(
        host: String,
        port: UInt16,
        protocolKind: TransportProtocol,
        processName: String?,
        inboundPort: UInt16?
    )
    case ruleStats(reset: Bool)
    case configDiff
    case rollbackProfile
    case queryFakeIp(query: String?, limit: Int)
    case flushDns
    case httpProbe(url: String, policy: String?, method: String?)
    case dryRunRule(
        host: String,
        port: UInt16,
        protocolKind: TransportProtocol,
        processName: String?,
        inboundPort: UInt16?
    )
    case probeDns(domain: String, recordType: String)
    case queryLogs(minLevel: String?, subsystem: String?, afterSeq: UInt64?, limit: Int)
    case exportDiagnosticsBundle
    case getDaemonSettings
    case updateDaemonSettings(DaemonSettingsPatch)
    case createProfile(name: String)
    case deleteProfile(name: String)
    case installProfileFromUrl(url: String, name: String?, activate: Bool)
    case lookupGeoIp(ip: String)
    case setPolicyAvoided(policy: String, avoided: Bool)
    case clearAvoidedPolicies
    case listAvoidedPolicies
    case listSmartDecisions(group: String?, limit: Int)
    case diagnosePolicy(policy: String, traceUrl: String?, stunServer: String?)
    case startPcapCapture(maxBytes: UInt64?, maxPackets: UInt64?, durationSecs: UInt32?)
    case stopPcapCapture
    case getPcapStatus
    case getEnginePerformance
    case getTrafficStats(period: TrafficStatPeriod)
    case resetTrafficStats
}

extension ControlRequest: Codable {
    private enum EnvelopeKeys: String, CodingKey {
        case method
        case params
    }

    private struct EnabledParams: Codable { let enabled: Bool }
    private struct SetOutboundModeParams: Codable {
        let mode: OutboundMode
        let globalPolicy: String?
        private enum CodingKeys: String, CodingKey {
            case mode
            case globalPolicy = "global_policy"
        }
    }
    private struct BypassParams: Codable {
        let durationSecs: UInt16
        private enum CodingKeys: String, CodingKey { case durationSecs = "duration_secs" }
    }
    private struct SelectMemberParams: Codable { let group: String; let member: String }
    private struct TestPolicyParams: Codable { let policy: String; let udp: Bool }
    private struct TestGroupParams: Codable { let group: String; let udp: Bool }
    private struct ListConnectionsParams: Codable { let filter: ConnectionFilter }
    private struct KillConnectionParams: Codable {
        let flowId: UInt64
        private enum CodingKeys: String, CodingKey { case flowId = "flow_id" }
    }
    private struct DrainPolicyParams: Codable { let policy: String }
    private struct NameParams: Codable { let name: String }
    private struct OptionalNameParams: Codable { let name: String? }
    private struct ModuleIdParams: Codable { let id: String }
    private struct SetModuleEnabledParams: Codable { let id: String; let enabled: Bool }
    private struct SetModuleArgumentsParams: Codable { let id: String; let arguments: [String: String] }
    private struct SaveModuleContentParams: Codable { let id: String; let content: String }
    private struct GetTrafficStatsParams: Codable { let period: TrafficStatPeriod }
    private struct InstallModuleParams: Codable {
        let id: String?
        let content: String?
        let url: String?
        let enabled: Bool
    }
    private struct AddTempRuleParams: Codable {
        let ruleLine: String
        private enum CodingKeys: String, CodingKey { case ruleLine = "rule_line" }
    }
    private struct RemoveTempRuleParams: Codable { let target: String }
    private struct RuleStatsParams: Codable { let reset: Bool }
    private struct QueryFakeIpParams: Codable { let query: String?; let limit: Int }
    private struct HttpProbeParams: Codable { let url: String; let policy: String?; let method: String? }
    private struct ContentParams: Codable { let content: String }
    private struct MutationsParams: Codable { let mutations: [ConfigMutation] }
    private struct TelegramParams: Codable {
        let regenerateSecret: Bool
        let coverDomain: String?
        private enum CodingKeys: String, CodingKey {
            case regenerateSecret = "regenerate_secret"
            case coverDomain = "cover_domain"
        }
    }
    private struct PreviewImportParams: Codable {
        let surgeConf: String
        let bautaTomls: [String: String]
        let detachedFiles: [String: String]?
        private enum CodingKeys: String, CodingKey {
            case surgeConf = "surge_conf"
            case bautaTomls = "bauta_tomls"
            case detachedFiles = "detached_files"
        }
    }
    private struct ApplyImportParams: Codable {
        let profileName: String
        let surgeConf: String
        let bautaTomls: [String: String]
        let detachedFiles: [String: String]?
        private enum CodingKeys: String, CodingKey {
            case profileName = "profile_name"
            case surgeConf = "surge_conf"
            case bautaTomls = "bauta_tomls"
            case detachedFiles = "detached_files"
        }
    }
    private struct FilenameParams: Codable { let filename: String }
    private struct SaveDetachedConfigParams: Codable { let filename: String; let content: String }
    private struct DryRunParams: Codable {
        let host: String
        let port: UInt16
        let protocolKind: TransportProtocol
        let processName: String?
        let inboundPort: UInt16?
        private enum CodingKeys: String, CodingKey {
            case host
            case port
            case protocolKind = "protocol"
            case processName = "process_name"
            case inboundPort = "inbound_port"
        }
    }
    private struct ProbeDnsParams: Codable {
        let domain: String
        let recordType: String
        private enum CodingKeys: String, CodingKey {
            case domain
            case recordType = "record_type"
        }
    }
    private struct QueryLogsParams: Codable {
        let minLevel: String?
        let subsystem: String?
        let afterSeq: UInt64?
        let limit: Int
        private enum CodingKeys: String, CodingKey {
            case minLevel = "min_level"
            case subsystem
            case afterSeq = "after_seq"
            case limit
        }
    }
    private struct InstallProfileFromUrlParams: Codable {
        let url: String
        let name: String?
        let activate: Bool
    }
    private struct LookupGeoIpParams: Codable {
        let ip: String
    }
    private struct SetPolicyAvoidedParams: Codable {
        let policy: String
        let avoided: Bool
    }
    private struct ListSmartDecisionsParams: Codable {
        let group: String?
        let limit: Int
    }
    private struct DiagnosePolicyParams: Codable {
        let policy: String
        let traceUrl: String?
        let stunServer: String?
        private enum CodingKeys: String, CodingKey {
            case policy
            case traceUrl = "trace_url"
            case stunServer = "stun_server"
        }
    }
    private struct StartPcapCaptureParams: Codable {
        let maxBytes: UInt64?
        let maxPackets: UInt64?
        let durationSecs: UInt32?
        private enum CodingKeys: String, CodingKey {
            case maxBytes = "max_bytes"
            case maxPackets = "max_packets"
            case durationSecs = "duration_secs"
        }
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: EnvelopeKeys.self)
        let method = try container.decode(String.self, forKey: .method)
        switch method {
        case "ping": self = .ping
        case "doctor": self = .doctor
        case "get_overview": self = .getOverview
        case "set_system_proxy":
            let p = try container.decode(EnabledParams.self, forKey: .params)
            self = .setSystemProxy(enabled: p.enabled)
        case "set_enhanced_mode":
            let p = try container.decode(EnabledParams.self, forKey: .params)
            self = .setEnhancedMode(enabled: p.enabled)
        case "set_outbound_mode":
            let p = try container.decode(SetOutboundModeParams.self, forKey: .params)
            self = .setOutboundMode(mode: p.mode, globalPolicy: p.globalPolicy)
        case "set_lockdown":
            let p = try container.decode(EnabledParams.self, forKey: .params)
            self = .setLockdown(enabled: p.enabled)
        case "trigger_captive_bypass":
            let p = try container.decode(BypassParams.self, forKey: .params)
            self = .triggerCaptiveBypass(durationSecs: p.durationSecs)
        case "list_policies": self = .listPolicies
        case "select_group_member":
            let p = try container.decode(SelectMemberParams.self, forKey: .params)
            self = .selectGroupMember(group: p.group, member: p.member)
        case "test_policy_latency":
            let p = try container.decode(TestPolicyParams.self, forKey: .params)
            self = .testPolicyLatency(policy: p.policy, udp: p.udp)
        case "test_group_latency":
            let p = try container.decode(TestGroupParams.self, forKey: .params)
            self = .testGroupLatency(group: p.group, udp: p.udp)
        case "list_connections":
            let p = try container.decode(ListConnectionsParams.self, forKey: .params)
            self = .listConnections(filter: p.filter)
        case "kill_connection":
            let p = try container.decode(KillConnectionParams.self, forKey: .params)
            self = .killConnection(flowId: p.flowId)
        case "drain_policy":
            let p = try container.decode(DrainPolicyParams.self, forKey: .params)
            self = .drainPolicy(policy: p.policy)
        case "list_profiles": self = .listProfiles
        case "switch_profile":
            let p = try container.decode(NameParams.self, forKey: .params)
            self = .switchProfile(name: p.name)
        case "reload_profile": self = .reloadProfile
        case "get_raw_profile": self = .getRawProfile
        case "save_raw_profile":
            let p = try container.decode(ContentParams.self, forKey: .params)
            self = .saveRawProfile(content: p.content)
        case "get_compiled_profile": self = .getCompiledProfile
        case "apply_config_mutations":
            let p = try container.decode(MutationsParams.self, forKey: .params)
            self = .applyConfigMutations(mutations: p.mutations)
        case "get_telegram_links":
            let p = try container.decode(TelegramParams.self, forKey: .params)
            self = .getTelegramLinks(
                regenerateSecret: p.regenerateSecret,
                coverDomain: p.coverDomain
            )
        case "preview_surge_import":
            let p = try container.decode(PreviewImportParams.self, forKey: .params)
            self = .previewSurgeImport(
                surgeConf: p.surgeConf,
                bautaTomls: p.bautaTomls,
                detachedFiles: p.detachedFiles ?? [:]
            )
        case "apply_surge_import":
            let p = try container.decode(ApplyImportParams.self, forKey: .params)
            self = .applySurgeImport(
                profileName: p.profileName,
                surgeConf: p.surgeConf,
                bautaTomls: p.bautaTomls,
                detachedFiles: p.detachedFiles ?? [:]
            )
        case "sanitize_profile":
            let p = try container.decodeIfPresent(OptionalNameParams.self, forKey: .params)
            self = .sanitizeProfile(name: p?.name)
        case "list_detached_configs":
            self = .listDetachedConfigs
        case "get_detached_config":
            let p = try container.decode(FilenameParams.self, forKey: .params)
            self = .getDetachedConfig(filename: p.filename)
        case "save_detached_config":
            let p = try container.decode(SaveDetachedConfigParams.self, forKey: .params)
            self = .saveDetachedConfig(filename: p.filename, content: p.content)
        case "delete_detached_config":
            let p = try container.decode(FilenameParams.self, forKey: .params)
            self = .deleteDetachedConfig(filename: p.filename)
        case "list_external_resources": self = .listExternalResources
        case "refresh_external_resources":
            let p = try container.decode(OptionalNameParams.self, forKey: .params)
            self = .refreshExternalResources(name: p.name)
        case "list_modules": self = .listModules
        case "set_module_enabled":
            let p = try container.decode(SetModuleEnabledParams.self, forKey: .params)
            self = .setModuleEnabled(id: p.id, enabled: p.enabled)
        case "install_module":
            let p = try container.decode(InstallModuleParams.self, forKey: .params)
            self = .installModule(id: p.id, content: p.content, url: p.url, enabled: p.enabled)
        case "remove_module":
            let p = try container.decode(ModuleIdParams.self, forKey: .params)
            self = .removeModule(id: p.id)
        case "set_module_arguments":
            let p = try container.decode(SetModuleArgumentsParams.self, forKey: .params)
            self = .setModuleArguments(id: p.id, arguments: p.arguments)
        case "get_module_content":
            let p = try container.decode(ModuleIdParams.self, forKey: .params)
            self = .getModuleContent(id: p.id)
        case "save_module_content":
            let p = try container.decode(SaveModuleContentParams.self, forKey: .params)
            self = .saveModuleContent(id: p.id, content: p.content)
        case "list_temp_rules": self = .listTempRules
        case "add_temp_rule":
            let p = try container.decode(AddTempRuleParams.self, forKey: .params)
            self = .addTempRule(ruleLine: p.ruleLine)
        case "remove_temp_rule":
            let p = try container.decode(RemoveTempRuleParams.self, forKey: .params)
            self = .removeTempRule(target: p.target)
        case "clear_temp_rules": self = .clearTempRules
        case "explain_rule":
            let p = try container.decode(DryRunParams.self, forKey: .params)
            self = .explainRule(
                host: p.host,
                port: p.port,
                protocolKind: p.protocolKind,
                processName: p.processName,
                inboundPort: p.inboundPort
            )
        case "rule_stats":
            let p = try container.decode(RuleStatsParams.self, forKey: .params)
            self = .ruleStats(reset: p.reset)
        case "config_diff": self = .configDiff
        case "rollback_profile": self = .rollbackProfile
        case "query_fake_ip":
            let p = try container.decode(QueryFakeIpParams.self, forKey: .params)
            self = .queryFakeIp(query: p.query, limit: p.limit)
        case "flush_dns": self = .flushDns
        case "http_probe":
            let p = try container.decode(HttpProbeParams.self, forKey: .params)
            self = .httpProbe(url: p.url, policy: p.policy, method: p.method)
        case "dry_run_rule":
            let p = try container.decode(DryRunParams.self, forKey: .params)
            self = .dryRunRule(
                host: p.host,
                port: p.port,
                protocolKind: p.protocolKind,
                processName: p.processName,
                inboundPort: p.inboundPort
            )
        case "probe_dns":
            let p = try container.decode(ProbeDnsParams.self, forKey: .params)
            self = .probeDns(domain: p.domain, recordType: p.recordType)
        case "query_logs":
            let p = try container.decode(QueryLogsParams.self, forKey: .params)
            self = .queryLogs(
                minLevel: p.minLevel,
                subsystem: p.subsystem,
                afterSeq: p.afterSeq,
                limit: p.limit
            )
        case "export_diagnostics_bundle": self = .exportDiagnosticsBundle
        case "get_daemon_settings": self = .getDaemonSettings
        case "update_daemon_settings":
            let p = try container.decode(DaemonSettingsPatch.self, forKey: .params)
            self = .updateDaemonSettings(p)
        case "create_profile":
            let p = try container.decode(NameParams.self, forKey: .params)
            self = .createProfile(name: p.name)
        case "delete_profile":
            let p = try container.decode(NameParams.self, forKey: .params)
            self = .deleteProfile(name: p.name)
        case "install_profile_from_url":
            let p = try container.decode(InstallProfileFromUrlParams.self, forKey: .params)
            self = .installProfileFromUrl(url: p.url, name: p.name, activate: p.activate)
        case "lookup_geo_ip":
            let p = try container.decode(LookupGeoIpParams.self, forKey: .params)
            self = .lookupGeoIp(ip: p.ip)
        case "set_policy_avoided":
            let p = try container.decode(SetPolicyAvoidedParams.self, forKey: .params)
            self = .setPolicyAvoided(policy: p.policy, avoided: p.avoided)
        case "clear_avoided_policies":
            self = .clearAvoidedPolicies
        case "list_avoided_policies":
            self = .listAvoidedPolicies
        case "list_smart_decisions":
            let p = try container.decode(ListSmartDecisionsParams.self, forKey: .params)
            self = .listSmartDecisions(group: p.group, limit: p.limit)
        case "diagnose_policy":
            let p = try container.decode(DiagnosePolicyParams.self, forKey: .params)
            self = .diagnosePolicy(
                policy: p.policy,
                traceUrl: p.traceUrl,
                stunServer: p.stunServer
            )
        case "start_pcap_capture":
            let p = try container.decode(StartPcapCaptureParams.self, forKey: .params)
            self = .startPcapCapture(
                maxBytes: p.maxBytes,
                maxPackets: p.maxPackets,
                durationSecs: p.durationSecs
            )
        case "stop_pcap_capture":
            self = .stopPcapCapture
        case "get_pcap_status":
            self = .getPcapStatus
        case "get_engine_performance":
            self = .getEnginePerformance
        case "get_traffic_stats":
            let p = try container.decodeIfPresent(GetTrafficStatsParams.self, forKey: .params)
            self = .getTrafficStats(period: p?.period ?? .today)
        case "reset_traffic_stats":
            self = .resetTrafficStats
        default:
            throw DecodingError.dataCorruptedError(
                forKey: .method,
                in: container,
                debugDescription: "Unknown ControlRequest method '\(method)'"
            )
        }
    }

    public func encode(to encoder: Encoder) throws {
        var container = encoder.container(keyedBy: EnvelopeKeys.self)
        switch self {
        case .ping:
            try container.encode("ping", forKey: .method)
        case .doctor:
            try container.encode("doctor", forKey: .method)
        case .getOverview:
            try container.encode("get_overview", forKey: .method)
        case let .setSystemProxy(enabled):
            try container.encode("set_system_proxy", forKey: .method)
            try container.encode(EnabledParams(enabled: enabled), forKey: .params)
        case let .setEnhancedMode(enabled):
            try container.encode("set_enhanced_mode", forKey: .method)
            try container.encode(EnabledParams(enabled: enabled), forKey: .params)
        case let .setOutboundMode(mode, globalPolicy):
            try container.encode("set_outbound_mode", forKey: .method)
            try container.encode(
                SetOutboundModeParams(mode: mode, globalPolicy: globalPolicy),
                forKey: .params
            )
        case let .setLockdown(enabled):
            try container.encode("set_lockdown", forKey: .method)
            try container.encode(EnabledParams(enabled: enabled), forKey: .params)
        case let .triggerCaptiveBypass(durationSecs):
            try container.encode("trigger_captive_bypass", forKey: .method)
            try container.encode(BypassParams(durationSecs: durationSecs), forKey: .params)
        case .listPolicies:
            try container.encode("list_policies", forKey: .method)
        case let .selectGroupMember(group, member):
            try container.encode("select_group_member", forKey: .method)
            try container.encode(SelectMemberParams(group: group, member: member), forKey: .params)
        case let .testPolicyLatency(policy, udp):
            try container.encode("test_policy_latency", forKey: .method)
            try container.encode(TestPolicyParams(policy: policy, udp: udp), forKey: .params)
        case let .testGroupLatency(group, udp):
            try container.encode("test_group_latency", forKey: .method)
            try container.encode(TestGroupParams(group: group, udp: udp), forKey: .params)
        case let .listConnections(filter):
            try container.encode("list_connections", forKey: .method)
            try container.encode(ListConnectionsParams(filter: filter), forKey: .params)
        case let .killConnection(flowId):
            try container.encode("kill_connection", forKey: .method)
            try container.encode(KillConnectionParams(flowId: flowId), forKey: .params)
        case let .drainPolicy(policy):
            try container.encode("drain_policy", forKey: .method)
            try container.encode(DrainPolicyParams(policy: policy), forKey: .params)
        case .listProfiles:
            try container.encode("list_profiles", forKey: .method)
        case let .switchProfile(name):
            try container.encode("switch_profile", forKey: .method)
            try container.encode(NameParams(name: name), forKey: .params)
        case .reloadProfile:
            try container.encode("reload_profile", forKey: .method)
        case .getRawProfile:
            try container.encode("get_raw_profile", forKey: .method)
        case let .saveRawProfile(content):
            try container.encode("save_raw_profile", forKey: .method)
            try container.encode(ContentParams(content: content), forKey: .params)
        case .getCompiledProfile:
            try container.encode("get_compiled_profile", forKey: .method)
        case let .applyConfigMutations(mutations):
            try container.encode("apply_config_mutations", forKey: .method)
            try container.encode(MutationsParams(mutations: mutations), forKey: .params)
        case let .getTelegramLinks(regenerateSecret, coverDomain):
            try container.encode("get_telegram_links", forKey: .method)
            try container.encode(
                TelegramParams(regenerateSecret: regenerateSecret, coverDomain: coverDomain),
                forKey: .params
            )
        case let .previewSurgeImport(surgeConf, bautaTomls, detachedFiles):
            try container.encode("preview_surge_import", forKey: .method)
            try container.encode(
                PreviewImportParams(
                    surgeConf: surgeConf,
                    bautaTomls: bautaTomls,
                    detachedFiles: detachedFiles.isEmpty ? nil : detachedFiles
                ),
                forKey: .params
            )
        case let .applySurgeImport(profileName, surgeConf, bautaTomls, detachedFiles):
            try container.encode("apply_surge_import", forKey: .method)
            try container.encode(
                ApplyImportParams(
                    profileName: profileName,
                    surgeConf: surgeConf,
                    bautaTomls: bautaTomls,
                    detachedFiles: detachedFiles.isEmpty ? nil : detachedFiles
                ),
                forKey: .params
            )
        case let .sanitizeProfile(name):
            try container.encode("sanitize_profile", forKey: .method)
            try container.encode(OptionalNameParams(name: name), forKey: .params)
        case .listDetachedConfigs:
            try container.encode("list_detached_configs", forKey: .method)
        case let .getDetachedConfig(filename):
            try container.encode("get_detached_config", forKey: .method)
            try container.encode(FilenameParams(filename: filename), forKey: .params)
        case let .saveDetachedConfig(filename, content):
            try container.encode("save_detached_config", forKey: .method)
            try container.encode(
                SaveDetachedConfigParams(filename: filename, content: content),
                forKey: .params
            )
        case let .deleteDetachedConfig(filename):
            try container.encode("delete_detached_config", forKey: .method)
            try container.encode(FilenameParams(filename: filename), forKey: .params)
        case .listExternalResources:
            try container.encode("list_external_resources", forKey: .method)
        case let .refreshExternalResources(name):
            try container.encode("refresh_external_resources", forKey: .method)
            try container.encode(OptionalNameParams(name: name), forKey: .params)
        case .listModules:
            try container.encode("list_modules", forKey: .method)
        case let .setModuleEnabled(id, enabled):
            try container.encode("set_module_enabled", forKey: .method)
            try container.encode(
                SetModuleEnabledParams(id: id, enabled: enabled),
                forKey: .params
            )
        case let .installModule(id, content, url, enabled):
            try container.encode("install_module", forKey: .method)
            try container.encode(
                InstallModuleParams(id: id, content: content, url: url, enabled: enabled),
                forKey: .params
            )
        case let .removeModule(id):
            try container.encode("remove_module", forKey: .method)
            try container.encode(ModuleIdParams(id: id), forKey: .params)
        case let .setModuleArguments(id, arguments):
            try container.encode("set_module_arguments", forKey: .method)
            try container.encode(
                SetModuleArgumentsParams(id: id, arguments: arguments),
                forKey: .params
            )
        case let .getModuleContent(id):
            try container.encode("get_module_content", forKey: .method)
            try container.encode(ModuleIdParams(id: id), forKey: .params)
        case let .saveModuleContent(id, content):
            try container.encode("save_module_content", forKey: .method)
            try container.encode(
                SaveModuleContentParams(id: id, content: content),
                forKey: .params
            )
        case .listTempRules:
            try container.encode("list_temp_rules", forKey: .method)
        case let .addTempRule(ruleLine):
            try container.encode("add_temp_rule", forKey: .method)
            try container.encode(AddTempRuleParams(ruleLine: ruleLine), forKey: .params)
        case let .removeTempRule(target):
            try container.encode("remove_temp_rule", forKey: .method)
            try container.encode(RemoveTempRuleParams(target: target), forKey: .params)
        case .clearTempRules:
            try container.encode("clear_temp_rules", forKey: .method)
        case let .explainRule(host, port, protocolKind, processName, inboundPort):
            try container.encode("explain_rule", forKey: .method)
            try container.encode(
                DryRunParams(
                    host: host,
                    port: port,
                    protocolKind: protocolKind,
                    processName: processName,
                    inboundPort: inboundPort
                ),
                forKey: .params
            )
        case let .ruleStats(reset):
            try container.encode("rule_stats", forKey: .method)
            try container.encode(RuleStatsParams(reset: reset), forKey: .params)
        case .configDiff:
            try container.encode("config_diff", forKey: .method)
        case .rollbackProfile:
            try container.encode("rollback_profile", forKey: .method)
        case let .queryFakeIp(query, limit):
            try container.encode("query_fake_ip", forKey: .method)
            try container.encode(QueryFakeIpParams(query: query, limit: limit), forKey: .params)
        case .flushDns:
            try container.encode("flush_dns", forKey: .method)
        case let .httpProbe(url, policy, method):
            try container.encode("http_probe", forKey: .method)
            try container.encode(
                HttpProbeParams(url: url, policy: policy, method: method),
                forKey: .params
            )
        case let .dryRunRule(host, port, protocolKind, processName, inboundPort):
            try container.encode("dry_run_rule", forKey: .method)
            try container.encode(
                DryRunParams(
                    host: host,
                    port: port,
                    protocolKind: protocolKind,
                    processName: processName,
                    inboundPort: inboundPort
                ),
                forKey: .params
            )
        case let .probeDns(domain, recordType):
            try container.encode("probe_dns", forKey: .method)
            try container.encode(
                ProbeDnsParams(domain: domain, recordType: recordType),
                forKey: .params
            )
        case let .queryLogs(minLevel, subsystem, afterSeq, limit):
            try container.encode("query_logs", forKey: .method)
            try container.encode(
                QueryLogsParams(
                    minLevel: minLevel,
                    subsystem: subsystem,
                    afterSeq: afterSeq,
                    limit: limit
                ),
                forKey: .params
            )
        case .exportDiagnosticsBundle:
            try container.encode("export_diagnostics_bundle", forKey: .method)
        case .getDaemonSettings:
            try container.encode("get_daemon_settings", forKey: .method)
        case let .updateDaemonSettings(patch):
            try container.encode("update_daemon_settings", forKey: .method)
            try container.encode(patch, forKey: .params)
        case let .createProfile(name):
            try container.encode("create_profile", forKey: .method)
            try container.encode(NameParams(name: name), forKey: .params)
        case let .deleteProfile(name):
            try container.encode("delete_profile", forKey: .method)
            try container.encode(NameParams(name: name), forKey: .params)
        case let .installProfileFromUrl(url, name, activate):
            try container.encode("install_profile_from_url", forKey: .method)
            try container.encode(
                InstallProfileFromUrlParams(url: url, name: name, activate: activate),
                forKey: .params
            )
        case let .lookupGeoIp(ip):
            try container.encode("lookup_geo_ip", forKey: .method)
            try container.encode(LookupGeoIpParams(ip: ip), forKey: .params)
        case let .setPolicyAvoided(policy, avoided):
            try container.encode("set_policy_avoided", forKey: .method)
            try container.encode(
                SetPolicyAvoidedParams(policy: policy, avoided: avoided),
                forKey: .params
            )
        case .clearAvoidedPolicies:
            try container.encode("clear_avoided_policies", forKey: .method)
        case .listAvoidedPolicies:
            try container.encode("list_avoided_policies", forKey: .method)
        case let .listSmartDecisions(group, limit):
            try container.encode("list_smart_decisions", forKey: .method)
            try container.encode(
                ListSmartDecisionsParams(group: group, limit: limit),
                forKey: .params
            )
        case let .diagnosePolicy(policy, traceUrl, stunServer):
            try container.encode("diagnose_policy", forKey: .method)
            try container.encode(
                DiagnosePolicyParams(
                    policy: policy,
                    traceUrl: traceUrl,
                    stunServer: stunServer
                ),
                forKey: .params
            )
        case let .startPcapCapture(maxBytes, maxPackets, durationSecs):
            try container.encode("start_pcap_capture", forKey: .method)
            try container.encode(
                StartPcapCaptureParams(
                    maxBytes: maxBytes,
                    maxPackets: maxPackets,
                    durationSecs: durationSecs
                ),
                forKey: .params
            )
        case .stopPcapCapture:
            try container.encode("stop_pcap_capture", forKey: .method)
        case .getPcapStatus:
            try container.encode("get_pcap_status", forKey: .method)
        case .getEnginePerformance:
            try container.encode("get_engine_performance", forKey: .method)
        case let .getTrafficStats(period):
            try container.encode("get_traffic_stats", forKey: .method)
            try container.encode(GetTrafficStatsParams(period: period), forKey: .params)
        case .resetTrafficStats:
            try container.encode("reset_traffic_stats", forKey: .method)
        }
    }
}

/// Tagged RPC response matching `velum_control::ControlResponse` (`status` + optional `data`).
public enum ControlResponse: Sendable, Equatable {
    case ok
    case pong(daemonVersion: String)
    case overview(OverviewSnapshot)
    case outboundModeUpdated(mode: OutboundMode, globalPolicy: String?)
    case policies(PoliciesSnapshot)
    case latencyResults([LatencyProbeResult])
    case connections([ConnectionSnapshot])
    case killed(count: Int)
    case profiles([ProfileInfo])
    case rawProfile(name: String, content: String)
    case compiledProfile(ProfileView)
    case telegramLinks(TelegramLinksResponse)
    case surgeImportPreview(SurgeImportPreview)
    case surgeImportApplied(profileName: String, report: ImportReport)
    case profileSanitized(profileName: String, summary: SanitizeSummary)
    case detachedConfigs([DetachedConfigInfo])
    case detachedConfig(filename: String, content: String)
    case externalResources([ExternalResourceStatus])
    case modules([ModuleView])
    case moduleInstalled(ModuleView)
    case moduleContent(id: String, content: String)
    case tempRules([String])
    case ruleExplain(RuleExplainReport)
    case ruleStats([RuleHitStatView])
    case configDiff(ConfigDiffReport)
    case fakeIpEntries([FakeIpEntry])
    case dnsFlushed(clearedFakeIpEntries: Int)
    case httpProbe(HttpProbeReport)
    case dryRunRule(DryRunRuleResult)
    case dnsProbe(DnsProbeResult)
    case logs([LogEntry])
    case diagnosticsBundle(DiagnosticsBundle)
    case doctor(DoctorReport)
    case daemonSettings(DaemonSettingsView)
    case geoIpLookup(GeoIpLookupView)
    case avoidedPolicies([String])
    case smartDecisions([SmartDecisionEntry])
    case policyDiagnostics(PolicyDiagnosticsReport)
    case pcapStatus(PcapCaptureStatus)
    case enginePerformance(EnginePerformanceReport)
    case trafficStats(TrafficStatsReport)
    case error(code: ControlErrorCode, message: String)
}

extension ControlResponse: Codable {
    private enum EnvelopeKeys: String, CodingKey {
        case status
        case data
    }

    private struct PongData: Codable {
        let daemonVersion: String
        private enum CodingKeys: String, CodingKey { case daemonVersion = "daemon_version" }
    }
    private struct OutboundModeUpdatedData: Codable {
        let mode: OutboundMode
        let globalPolicy: String?
        private enum CodingKeys: String, CodingKey {
            case mode
            case globalPolicy = "global_policy"
        }
    }
    private struct KilledData: Codable { let count: Int }
    private struct RawProfileData: Codable { let name: String; let content: String }
    private struct SurgeImportAppliedData: Codable {
        let profileName: String
        let report: ImportReport
        private enum CodingKeys: String, CodingKey {
            case profileName = "profile_name"
            case report
        }
    }
    private struct ProfileSanitizedData: Codable {
        let profileName: String
        let summary: SanitizeSummary
        private enum CodingKeys: String, CodingKey {
            case profileName = "profile_name"
            case summary
        }
    }
    private struct DetachedConfigData: Codable {
        let filename: String
        let content: String
    }
    private struct ModulesData: Codable { let modules: [ModuleView] }
    private struct ModuleInstalledData: Codable { let module: ModuleView }
    private struct ModuleContentData: Codable { let id: String; let content: String }
    private struct TempRulesData: Codable { let rules: [String] }
    private struct RuleStatsData: Codable { let stats: [RuleHitStatView] }
    private struct FakeIpEntriesData: Codable { let entries: [FakeIpEntry] }
    private struct DnsFlushedData: Codable {
        let clearedFakeIpEntries: Int
        private enum CodingKeys: String, CodingKey {
            case clearedFakeIpEntries = "cleared_fake_ip_entries"
        }
    }
    private struct AvoidedPoliciesData: Codable {
        let policies: [String]
    }
    private struct SmartDecisionsData: Codable {
        let entries: [SmartDecisionEntry]
    }
    private struct ErrorData: Codable {
        let code: ControlErrorCode
        let message: String
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: EnvelopeKeys.self)
        let status = try container.decode(String.self, forKey: .status)
        switch status {
        case "ok":
            self = .ok
        case "pong":
            let d = try container.decode(PongData.self, forKey: .data)
            self = .pong(daemonVersion: d.daemonVersion)
        case "overview":
            self = .overview(try container.decode(OverviewSnapshot.self, forKey: .data))
        case "outbound_mode_updated":
            let d = try container.decode(OutboundModeUpdatedData.self, forKey: .data)
            self = .outboundModeUpdated(mode: d.mode, globalPolicy: d.globalPolicy)
        case "policies":
            self = .policies(try container.decode(PoliciesSnapshot.self, forKey: .data))
        case "latency_results":
            self = .latencyResults(try container.decode([LatencyProbeResult].self, forKey: .data))
        case "connections":
            self = .connections(try container.decode([ConnectionSnapshot].self, forKey: .data))
        case "killed":
            let d = try container.decode(KilledData.self, forKey: .data)
            self = .killed(count: d.count)
        case "profiles":
            self = .profiles(try container.decode([ProfileInfo].self, forKey: .data))
        case "raw_profile":
            let d = try container.decode(RawProfileData.self, forKey: .data)
            self = .rawProfile(name: d.name, content: d.content)
        case "compiled_profile":
            self = .compiledProfile(try container.decode(ProfileView.self, forKey: .data))
        case "telegram_links":
            self = .telegramLinks(try container.decode(TelegramLinksResponse.self, forKey: .data))
        case "surge_import_preview":
            self = .surgeImportPreview(
                try container.decode(SurgeImportPreview.self, forKey: .data)
            )
        case "surge_import_applied":
            let d = try container.decode(SurgeImportAppliedData.self, forKey: .data)
            self = .surgeImportApplied(profileName: d.profileName, report: d.report)
        case "profile_sanitized":
            let d = try container.decode(ProfileSanitizedData.self, forKey: .data)
            self = .profileSanitized(profileName: d.profileName, summary: d.summary)
        case "detached_configs":
            self = .detachedConfigs(
                try container.decode([DetachedConfigInfo].self, forKey: .data)
            )
        case "detached_config":
            let d = try container.decode(DetachedConfigData.self, forKey: .data)
            self = .detachedConfig(filename: d.filename, content: d.content)
        case "external_resources":
            self = .externalResources(
                try container.decode([ExternalResourceStatus].self, forKey: .data)
            )
        case "modules":
            let d = try container.decode(ModulesData.self, forKey: .data)
            self = .modules(d.modules)
        case "module_installed":
            let d = try container.decode(ModuleInstalledData.self, forKey: .data)
            self = .moduleInstalled(d.module)
        case "module_content":
            let d = try container.decode(ModuleContentData.self, forKey: .data)
            self = .moduleContent(id: d.id, content: d.content)
        case "temp_rules":
            let d = try container.decode(TempRulesData.self, forKey: .data)
            self = .tempRules(d.rules)
        case "rule_explain":
            self = .ruleExplain(try container.decode(RuleExplainReport.self, forKey: .data))
        case "rule_stats":
            let d = try container.decode(RuleStatsData.self, forKey: .data)
            self = .ruleStats(d.stats)
        case "config_diff":
            self = .configDiff(try container.decode(ConfigDiffReport.self, forKey: .data))
        case "fake_ip_entries":
            let d = try container.decode(FakeIpEntriesData.self, forKey: .data)
            self = .fakeIpEntries(d.entries)
        case "dns_flushed":
            let d = try container.decode(DnsFlushedData.self, forKey: .data)
            self = .dnsFlushed(clearedFakeIpEntries: d.clearedFakeIpEntries)
        case "http_probe":
            self = .httpProbe(try container.decode(HttpProbeReport.self, forKey: .data))
        case "dry_run_rule":
            self = .dryRunRule(try container.decode(DryRunRuleResult.self, forKey: .data))
        case "dns_probe":
            self = .dnsProbe(try container.decode(DnsProbeResult.self, forKey: .data))
        case "logs":
            self = .logs(try container.decode([LogEntry].self, forKey: .data))
        case "diagnostics_bundle":
            self = .diagnosticsBundle(
                try container.decode(DiagnosticsBundle.self, forKey: .data)
            )
        case "doctor":
            self = .doctor(try container.decode(DoctorReport.self, forKey: .data))
        case "daemon_settings":
            self = .daemonSettings(
                try container.decode(DaemonSettingsView.self, forKey: .data)
            )
        case "geo_ip_lookup":
            self = .geoIpLookup(try container.decode(GeoIpLookupView.self, forKey: .data))
        case "avoided_policies":
            let d = try container.decode(AvoidedPoliciesData.self, forKey: .data)
            self = .avoidedPolicies(d.policies)
        case "smart_decisions":
            let d = try container.decode(SmartDecisionsData.self, forKey: .data)
            self = .smartDecisions(d.entries)
        case "policy_diagnostics":
            self = .policyDiagnostics(
                try container.decode(PolicyDiagnosticsReport.self, forKey: .data)
            )
        case "pcap_status":
            self = .pcapStatus(try container.decode(PcapCaptureStatus.self, forKey: .data))
        case "engine_performance":
            self = .enginePerformance(
                try container.decode(EnginePerformanceReport.self, forKey: .data)
            )
        case "traffic_stats":
            self = .trafficStats(
                try container.decode(TrafficStatsReport.self, forKey: .data)
            )
        case "error":
            let d = try container.decode(ErrorData.self, forKey: .data)
            self = .error(code: d.code, message: d.message)
        default:
            throw DecodingError.dataCorruptedError(
                forKey: .status,
                in: container,
                debugDescription: "Unknown ControlResponse status '\(status)'"
            )
        }
    }

    public func encode(to encoder: Encoder) throws {
        var container = encoder.container(keyedBy: EnvelopeKeys.self)
        switch self {
        case .ok:
            try container.encode("ok", forKey: .status)
        case let .pong(daemonVersion):
            try container.encode("pong", forKey: .status)
            try container.encode(PongData(daemonVersion: daemonVersion), forKey: .data)
        case let .overview(snapshot):
            try container.encode("overview", forKey: .status)
            try container.encode(snapshot, forKey: .data)
        case let .outboundModeUpdated(mode, globalPolicy):
            try container.encode("outbound_mode_updated", forKey: .status)
            try container.encode(
                OutboundModeUpdatedData(mode: mode, globalPolicy: globalPolicy),
                forKey: .data
            )
        case let .policies(snapshot):
            try container.encode("policies", forKey: .status)
            try container.encode(snapshot, forKey: .data)
        case let .latencyResults(results):
            try container.encode("latency_results", forKey: .status)
            try container.encode(results, forKey: .data)
        case let .connections(list):
            try container.encode("connections", forKey: .status)
            try container.encode(list, forKey: .data)
        case let .killed(count):
            try container.encode("killed", forKey: .status)
            try container.encode(KilledData(count: count), forKey: .data)
        case let .profiles(list):
            try container.encode("profiles", forKey: .status)
            try container.encode(list, forKey: .data)
        case let .rawProfile(name, content):
            try container.encode("raw_profile", forKey: .status)
            try container.encode(RawProfileData(name: name, content: content), forKey: .data)
        case let .compiledProfile(view):
            try container.encode("compiled_profile", forKey: .status)
            try container.encode(view, forKey: .data)
        case let .telegramLinks(links):
            try container.encode("telegram_links", forKey: .status)
            try container.encode(links, forKey: .data)
        case let .surgeImportPreview(preview):
            try container.encode("surge_import_preview", forKey: .status)
            try container.encode(preview, forKey: .data)
        case let .surgeImportApplied(profileName, report):
            try container.encode("surge_import_applied", forKey: .status)
            try container.encode(
                SurgeImportAppliedData(profileName: profileName, report: report),
                forKey: .data
            )
        case let .profileSanitized(profileName, summary):
            try container.encode("profile_sanitized", forKey: .status)
            try container.encode(
                ProfileSanitizedData(profileName: profileName, summary: summary),
                forKey: .data
            )
        case let .detachedConfigs(list):
            try container.encode("detached_configs", forKey: .status)
            try container.encode(list, forKey: .data)
        case let .detachedConfig(filename, content):
            try container.encode("detached_config", forKey: .status)
            try container.encode(
                DetachedConfigData(filename: filename, content: content),
                forKey: .data
            )
        case let .externalResources(resources):
            try container.encode("external_resources", forKey: .status)
            try container.encode(resources, forKey: .data)
        case let .modules(modules):
            try container.encode("modules", forKey: .status)
            try container.encode(ModulesData(modules: modules), forKey: .data)
        case let .moduleInstalled(module):
            try container.encode("module_installed", forKey: .status)
            try container.encode(ModuleInstalledData(module: module), forKey: .data)
        case let .moduleContent(id, content):
            try container.encode("module_content", forKey: .status)
            try container.encode(ModuleContentData(id: id, content: content), forKey: .data)
        case let .tempRules(rules):
            try container.encode("temp_rules", forKey: .status)
            try container.encode(TempRulesData(rules: rules), forKey: .data)
        case let .ruleExplain(report):
            try container.encode("rule_explain", forKey: .status)
            try container.encode(report, forKey: .data)
        case let .ruleStats(stats):
            try container.encode("rule_stats", forKey: .status)
            try container.encode(RuleStatsData(stats: stats), forKey: .data)
        case let .configDiff(report):
            try container.encode("config_diff", forKey: .status)
            try container.encode(report, forKey: .data)
        case let .fakeIpEntries(entries):
            try container.encode("fake_ip_entries", forKey: .status)
            try container.encode(FakeIpEntriesData(entries: entries), forKey: .data)
        case let .dnsFlushed(clearedFakeIpEntries):
            try container.encode("dns_flushed", forKey: .status)
            try container.encode(
                DnsFlushedData(clearedFakeIpEntries: clearedFakeIpEntries),
                forKey: .data
            )
        case let .httpProbe(report):
            try container.encode("http_probe", forKey: .status)
            try container.encode(report, forKey: .data)
        case let .dryRunRule(result):
            try container.encode("dry_run_rule", forKey: .status)
            try container.encode(result, forKey: .data)
        case let .dnsProbe(result):
            try container.encode("dns_probe", forKey: .status)
            try container.encode(result, forKey: .data)
        case let .logs(entries):
            try container.encode("logs", forKey: .status)
            try container.encode(entries, forKey: .data)
        case let .diagnosticsBundle(bundle):
            try container.encode("diagnostics_bundle", forKey: .status)
            try container.encode(bundle, forKey: .data)
        case let .doctor(report):
            try container.encode("doctor", forKey: .status)
            try container.encode(report, forKey: .data)
        case let .daemonSettings(settings):
            try container.encode("daemon_settings", forKey: .status)
            try container.encode(settings, forKey: .data)
        case let .geoIpLookup(view):
            try container.encode("geo_ip_lookup", forKey: .status)
            try container.encode(view, forKey: .data)
        case let .avoidedPolicies(policies):
            try container.encode("avoided_policies", forKey: .status)
            try container.encode(AvoidedPoliciesData(policies: policies), forKey: .data)
        case let .smartDecisions(entries):
            try container.encode("smart_decisions", forKey: .status)
            try container.encode(SmartDecisionsData(entries: entries), forKey: .data)
        case let .policyDiagnostics(report):
            try container.encode("policy_diagnostics", forKey: .status)
            try container.encode(report, forKey: .data)
        case let .pcapStatus(status):
            try container.encode("pcap_status", forKey: .status)
            try container.encode(status, forKey: .data)
        case let .enginePerformance(report):
            try container.encode("engine_performance", forKey: .status)
            try container.encode(report, forKey: .data)
        case let .trafficStats(report):
            try container.encode("traffic_stats", forKey: .status)
            try container.encode(report, forKey: .data)
        case let .error(code, message):
            try container.encode("error", forKey: .status)
            try container.encode(ErrorData(code: code, message: message), forKey: .data)
        }
    }
}
