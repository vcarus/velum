import Foundation

/// Parsed proxy fields extracted from a share link (`ss://`, `https://`, `masque://`, or
/// `bauta://`) for populating `EditProxySheet` (V001).
public struct ParsedProxyShareLink: Sendable, Equatable {
    /// Target Velum outbound protocol kind (`"ss"`, `"masque"`, or `"bauta"`).
    public var scheme: String
    /// Optional human-readable proxy tag extracted from the URI fragment (`#tag`).
    public var name: String?
    /// Server hostname or IP literal.
    public var host: String
    /// Server port (`1..=65535`).
    public var port: UInt16
    /// Optional Shadowsocks cipher (`encrypt-method`) when `scheme == "ss"`.
    public var cipher: ShadowsocksCipher?
    /// Optional username (`socks5://`, `http(s)://`).
    public var username: String?
    /// Optional password or Shadowsocks PSK.
    public var password: String?

    public init(
        scheme: String,
        name: String? = nil,
        host: String,
        port: UInt16,
        cipher: ShadowsocksCipher? = nil,
        username: String? = nil,
        password: String? = nil
    ) {
        self.scheme = scheme
        self.name = name
        self.host = host
        self.port = port
        self.cipher = cipher
        self.username = username
        self.password = password
    }
}

/// Errors produced when decoding a proxy share URI.
public enum ProxyShareLinkError: Error, LocalizedError, Sendable, Equatable {
    case unsupportedScheme
    case invalidFormat(String)
    case unsupportedCipher(String)
    case unsupportedPlugin

    public var errorDescription: String? {
        switch self {
        case .unsupportedScheme:
            return "Unsupported link scheme. Use ss://, https://, masque://, or bauta://."
        case let .invalidFormat(detail):
            return "Invalid share link: \(detail)"
        case let .unsupportedCipher(raw):
            return "Unsupported Shadowsocks cipher '\(raw)'."
        case .unsupportedPlugin:
            return "Shadowsocks SIP003 plugins (obfs/v2ray-plugin) are not supported."
        }
    }
}

/// Pure-Swift share-link parser supporting SIP002 `ss://`, legacy base64 `ss://`, `socks5://`,
/// and `http(s)://` proxy URIs (V001).
public enum ProxyShareLinkParser {
    public static func parse(_ rawInput: String) throws -> ParsedProxyShareLink {
        let trimmed = rawInput.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let schemeSep = trimmed.range(of: "://") else {
            throw ProxyShareLinkError.unsupportedScheme
        }
        let scheme = trimmed[..<schemeSep.lowerBound].lowercased()
        let rest = String(trimmed[schemeSep.upperBound...])

        switch scheme {
        case "ss":
            return try parseShadowsocks(rest)
        case "https", "masque":
            return try parseStandardUri(protocolKind: "masque", fullString: trimmed)
        case "bauta":
            return try parseStandardUri(protocolKind: "bauta", fullString: trimmed)
        default:
            throw ProxyShareLinkError.unsupportedScheme
        }
    }

    private static func parseShadowsocks(_ rest: String) throws -> ParsedProxyShareLink {
        let (withoutFrag, rawTag) = splitOnce(rest, separator: "#")
        let (authorityPart, queryOpt) = splitOnce(withoutFrag, separator: "?")

        if let query = queryOpt {
            for pair in query.split(separator: "&") {
                let (k, v) = splitOnce(String(pair), separator: "=")
                if k.lowercased() == "plugin", let v, !v.trimmingCharacters(in: .whitespaces).isEmpty {
                    throw ProxyShareLinkError.unsupportedPlugin
                }
            }
        }

        let methodRaw: String
        let passwordRaw: String
        let hostPortRaw: String

        if let atIdx = authorityPart.lastIndex(of: "@") {
            let userInfoRaw = String(authorityPart[..<atIdx])
            let hostPart = String(authorityPart[authorityPart.index(after: atIdx)...])
                .trimmingCharacters(in: CharacterSet(charactersIn: "/"))
            let decodedUserInfo = userInfoRaw.removingPercentEncoding ?? userInfoRaw
            let creds: String
            if decodedUserInfo.contains(":") {
                creds = decodedUserInfo
            } else {
                guard let bytes = decodeBase64Tolerant(decodedUserInfo),
                      let text = String(data: bytes, encoding: .utf8)
                else {
                    throw ProxyShareLinkError.invalidFormat("invalid Base64 userinfo in ss:// link")
                }
                creds = text
            }
            guard let colon = creds.firstIndex(of: ":") else {
                throw ProxyShareLinkError.invalidFormat("missing method:password separator")
            }
            methodRaw = String(creds[..<colon])
            passwordRaw = String(creds[creds.index(after: colon)...])
            hostPortRaw = hostPart
        } else {
            let cleaned = authorityPart.trimmingCharacters(in: CharacterSet(charactersIn: "/"))
            guard let bytes = decodeBase64Tolerant(cleaned),
                  let text = String(data: bytes, encoding: .utf8),
                  let atIdx = text.lastIndex(of: "@")
            else {
                throw ProxyShareLinkError.invalidFormat("invalid legacy Base64 ss:// payload")
            }
            let creds = String(text[..<atIdx])
            let hostPart = String(text[text.index(after: atIdx)...])
            guard let colon = creds.firstIndex(of: ":") else {
                throw ProxyShareLinkError.invalidFormat("missing method:password in legacy ss://")
            }
            methodRaw = String(creds[..<colon])
            passwordRaw = String(creds[creds.index(after: colon)...])
            hostPortRaw = hostPart
        }

        guard let cipher = parseShadowsocksCipher(methodRaw) else {
            throw ProxyShareLinkError.unsupportedCipher(methodRaw)
        }
        guard !passwordRaw.isEmpty else {
            throw ProxyShareLinkError.invalidFormat("password must not be empty")
        }
        let (host, port) = try parseHostPort(hostPortRaw)
        let tag = rawTag?
            .removingPercentEncoding?
            .trimmingCharacters(in: .whitespacesAndNewlines)
        let cleanTag = (tag?.isEmpty == false) ? tag : nil

        return ParsedProxyShareLink(
            scheme: "ss",
            name: cleanTag,
            host: host,
            port: port,
            cipher: cipher,
            username: nil,
            password: passwordRaw
        )
    }

    private static func parseStandardUri(
        protocolKind: String,
        fullString: String
    ) throws -> ParsedProxyShareLink {
        guard let components = URLComponents(string: fullString) else {
            throw ProxyShareLinkError.invalidFormat("malformed URI")
        }
        guard let rawHost = components.host, !rawHost.isEmpty else {
            throw ProxyShareLinkError.invalidFormat("missing host")
        }
        let port: UInt16
        if let p = components.port {
            guard p >= 1, p <= Int(UInt16.max) else {
                throw ProxyShareLinkError.invalidFormat("port out of range")
            }
            port = UInt16(p)
        } else {
            port = 443
        }
        let tag = components.fragment?
            .trimmingCharacters(in: .whitespacesAndNewlines)
        let cleanTag = (tag?.isEmpty == false) ? tag : nil
        let user = components.user?.isEmpty == false ? components.user : nil
        let pass = components.password?.isEmpty == false ? components.password : nil

        return ParsedProxyShareLink(
            scheme: protocolKind,
            name: cleanTag,
            host: rawHost,
            port: port,
            cipher: nil,
            username: user,
            password: pass
        )
    }

    private static func parseHostPort(_ raw: String) throws -> (String, UInt16) {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let colon = trimmed.lastIndex(of: ":") else {
            throw ProxyShareLinkError.invalidFormat("missing host:port")
        }
        let hostPart = String(trimmed[..<colon])
        let portPart = String(trimmed[trimmed.index(after: colon)...])
        guard let port = UInt16(portPart), port > 0 else {
            throw ProxyShareLinkError.invalidFormat("invalid port '\(portPart)'")
        }
        let host: String
        if hostPart.hasPrefix("[") && hostPart.hasSuffix("]") {
            host = String(hostPart.dropFirst().dropLast())
        } else {
            host = hostPart
        }
        guard !host.isEmpty else {
            throw ProxyShareLinkError.invalidFormat("host must not be empty")
        }
        return (host, port)
    }

    private static func parseShadowsocksCipher(_ raw: String) -> ShadowsocksCipher? {
        switch raw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() {
        case "aes-128-gcm": return .aes128Gcm
        case "aes-256-gcm": return .aes256Gcm
        case "chacha20-ietf-poly1305": return .chaCha20IetfPoly1305
        case "2022-blake3-aes-128-gcm": return .blake3_2022Aes128Gcm
        case "2022-blake3-aes-256-gcm": return .blake3_2022Aes256Gcm
        case "2022-blake3-chacha20-poly1305": return .blake3_2022ChaCha20Poly1305
        default: return nil
        }
    }

    private static func splitOnce(_ str: String, separator: Character) -> (String, String?) {
        guard let idx = str.firstIndex(of: separator) else {
            return (str, nil)
        }
        return (String(str[..<idx]), String(str[str.index(after: idx)...]))
    }

    private static func decodeBase64Tolerant(_ raw: String) -> Data? {
        var normalized = raw
            .trimmingCharacters(in: .whitespacesAndNewlines)
            .replacingOccurrences(of: "-", with: "+")
            .replacingOccurrences(of: "_", with: "/")
        let rem = normalized.count % 4
        if rem > 0 {
            normalized.append(String(repeating: "=", count: 4 - rem))
        }
        return Data(base64Encoded: normalized)
    }
}
