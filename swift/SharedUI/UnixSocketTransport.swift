import Darwin
import Foundation

/// Errors raised by Unix domain socket framing, transport I/O, or RPC error replies (V001).
public enum VelumTransportError: Error, LocalizedError, Sendable, Equatable {
    case socketPathTooLong(String)
    case connectFailed(errno: Int32, path: String, message: String)
    case ioFailed(errno: Int32, message: String)
    case frameEmpty
    case frameTooLarge(length: Int, max: Int)
    case unexpectedEOF
    case invalidParameter(String)
    case codecError(String)
    case remoteControlError(code: ControlErrorCode, message: String)
    case remoteHelperError(String)
    case unexpectedResponse(String)

    public var errorDescription: String? {
        switch self {
        case let .socketPathTooLong(path):
            return "Unix socket path exceeds Darwin sockaddr_un limit: \(path)"
        case let .connectFailed(code, path, message):
            return "Failed to connect to \(path) (errno \(code)): \(message)"
        case let .ioFailed(code, message):
            return "Unix socket I/O error (errno \(code)): \(message)"
        case .frameEmpty:
            return "RPC frame length must be at least 1 byte"
        case let .frameTooLarge(length, max):
            return "RPC frame length \(length) exceeds maximum \(max) bytes"
        case .unexpectedEOF:
            return "Unix socket closed before frame completed"
        case let .invalidParameter(message):
            return "Invalid RPC parameter: \(message)"
        case let .codecError(message):
            return "RPC JSON codec error: \(message)"
        case let .remoteControlError(code, message):
            return "Daemon rejected request (\(code.rawValue)): \(message)"
        case let .remoteHelperError(message):
            return "Helper rejected request: \(message)"
        case let .unexpectedResponse(message):
            return "Unexpected RPC response: \(message)"
        }
    }
}

/// Transport abstraction for `velumd` control RPC calls so UI tests can swap in a deterministic
/// mock alongside real POSIX `AF_UNIX` socket tests (V001).
public protocol VelumControlTransport: Sendable {
    func send(_ request: ControlRequest) async throws -> ControlResponse
}

/// Transport abstraction for `velum-helper` emergency admin RPC calls on `helper-admin.sock`
/// (V001).
public protocol VelumHelperAdminTransport: Sendable {
    func send(_ request: AdminHelperRequest) async throws -> AdminHelperResponse
}

/// Pure POSIX `Darwin` length-prefixed (`4 B` big-endian `UInt32` + UTF-8 JSON) `AF_UNIX` frame
/// exchange executed off the main actor (V001).
public enum UnixFrameSocket {
    /// Performs one synchronous length-prefixed round-trip against `socketPath`.
    ///
    /// Sets `SO_NOSIGPIPE`, `SO_RCVTIMEO`, and `SO_SNDTIMEO`, checks `sockaddr_un.sun_path` byte
    /// bounds before copying, and retries `EINTR` on every `read`/`write` syscall.
    public static func roundTrip(
        socketPath: String,
        payload: Data,
        maxFrameBytes: Int,
        timeoutSeconds: TimeInterval
    ) throws -> Data {
        guard !payload.isEmpty else {
            throw VelumTransportError.frameEmpty
        }
        guard payload.count <= maxFrameBytes else {
            throw VelumTransportError.frameTooLarge(length: payload.count, max: maxFrameBytes)
        }

        let fd = Darwin.socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else {
            let err = errno
            throw VelumTransportError.ioFailed(errno: err, message: errnoString(err))
        }
        defer { _ = Darwin.close(fd) }

        // Prevent SIGPIPE from terminating the UI process when a daemon restarts mid-frame.
        var noSigPipe: Int32 = 1
        _ = withUnsafePointer(to: &noSigPipe) { ptr in
            Darwin.setsockopt(
                fd,
                SOL_SOCKET,
                SO_NOSIGPIPE,
                ptr,
                socklen_t(MemoryLayout<Int32>.size)
            )
        }

        var tv = makeTimeval(seconds: timeoutSeconds)
        _ = withUnsafePointer(to: &tv) { ptr in
            Darwin.setsockopt(
                fd,
                SOL_SOCKET,
                SO_RCVTIMEO,
                ptr,
                socklen_t(MemoryLayout<timeval>.size)
            )
        }
        _ = withUnsafePointer(to: &tv) { ptr in
            Darwin.setsockopt(
                fd,
                SOL_SOCKET,
                SO_SNDTIMEO,
                ptr,
                socklen_t(MemoryLayout<timeval>.size)
            )
        }

        var addr = sockaddr_un()
        addr.sun_family = sa_family_t(AF_UNIX)
        let pathBytes = Array(socketPath.utf8)
        let sunPathCapacity = MemoryLayout.size(ofValue: addr.sun_path)
        guard !pathBytes.isEmpty, pathBytes.count < sunPathCapacity else {
            throw VelumTransportError.socketPathTooLong(socketPath)
        }
        withUnsafeMutableBytes(of: &addr.sun_path) { rawBuf in
            rawBuf.initializeMemory(as: UInt8.self, repeating: 0)
            for (index, byte) in pathBytes.enumerated() {
                rawBuf[index] = byte
            }
        }
        let addrLen = socklen_t(
            MemoryLayout.offset(of: \sockaddr_un.sun_path)! + pathBytes.count + 1
        )
        addr.sun_len = UInt8(clamping: addrLen)

        let connectResult: Int32 = withUnsafePointer(to: &addr) { addrPtr in
            addrPtr.withMemoryRebound(to: sockaddr.self, capacity: 1) { saPtr in
                var rc: Int32
                repeat {
                    rc = Darwin.connect(fd, saPtr, addrLen)
                } while rc < 0 && errno == EINTR
                return rc
            }
        }
        guard connectResult == 0 else {
            let err = errno
            throw VelumTransportError.connectFailed(
                errno: err,
                path: socketPath,
                message: errnoString(err)
            )
        }

        var lengthBE = UInt32(payload.count).bigEndian
        var frame = Data(capacity: 4 + payload.count)
        withUnsafeBytes(of: &lengthBE) { frame.append(contentsOf: $0) }
        frame.append(payload)
        try writeAll(fd: fd, data: frame)

        let header = try readExact(fd: fd, count: 4)
        let responseLength = try decodeFrameLength(header)
        guard responseLength > 0 else {
            throw VelumTransportError.frameEmpty
        }
        guard responseLength <= maxFrameBytes else {
            throw VelumTransportError.frameTooLarge(length: responseLength, max: maxFrameBytes)
        }
        return try readExact(fd: fd, count: responseLength)
    }

    /// Decodes a 4-byte big-endian frame length using byte indexing so inline or sliced `Data`
    /// storage never traps on an unaligned `UInt32` pointer load (V001).
    public static func decodeFrameLength(_ header: Data) throws -> Int {
        try header.withUnsafeBytes { raw in
            guard raw.count == 4 else {
                throw VelumTransportError.unexpectedEOF
            }
            return (Int(raw[0]) << 24) | (Int(raw[1]) << 16) | (Int(raw[2]) << 8) | Int(raw[3])
        }
    }

    private static func writeAll(fd: Int32, data: Data) throws {
        try data.withUnsafeBytes { rawBuffer in
            guard let base = rawBuffer.baseAddress else { return }
            var written = 0
            while written < data.count {
                let n = Darwin.write(fd, base.advanced(by: written), data.count - written)
                if n > 0 {
                    written += n
                } else if n < 0 && errno == EINTR {
                    continue
                } else {
                    let err = n == 0 ? EPIPE : errno
                    throw VelumTransportError.ioFailed(errno: err, message: errnoString(err))
                }
            }
        }
    }

    private static func readExact(fd: Int32, count: Int) throws -> Data {
        var buffer = Data(count: count)
        try buffer.withUnsafeMutableBytes { rawBuffer in
            guard let base = rawBuffer.baseAddress else { return }
            var offset = 0
            while offset < count {
                let n = Darwin.read(fd, base.advanced(by: offset), count - offset)
                if n > 0 {
                    offset += n
                } else if n == 0 {
                    throw VelumTransportError.unexpectedEOF
                } else if errno == EINTR {
                    continue
                } else {
                    let err = errno
                    throw VelumTransportError.ioFailed(errno: err, message: errnoString(err))
                }
            }
        }
        return buffer
    }

    private static func makeTimeval(seconds: TimeInterval) -> timeval {
        let clamped = max(0.1, seconds)
        let whole = Int(clamped)
        let micros = Int32((clamped - Double(whole)) * 1_000_000)
        return timeval(tv_sec: whole, tv_usec: micros)
    }

    private static func errnoString(_ code: Int32) -> String {
        if let cStr = Darwin.strerror(code) {
            return String(cString: cStr)
        }
        return "errno \(code)"
    }
}

// MARK: - VelumControlClient

/// Async `Sendable` client speaking the `velum-control` RPC schema over the `velumd` Unix socket
/// without blocking `@MainActor` (V001).
public struct VelumControlClient: VelumControlTransport, Sendable {
    public let socketPath: String
    public let timeoutSeconds: TimeInterval

    /// Defaults to 35s so the client waits past `velumd`'s 30s external resource fetch timeout.
    public init(
        socketPath: String = VelumSocketPaths.defaultControlSocket,
        timeoutSeconds: TimeInterval = 35.0
    ) {
        self.socketPath = socketPath
        self.timeoutSeconds = timeoutSeconds
    }

    public func send(_ request: ControlRequest) async throws -> ControlResponse {
        let path = socketPath
        let timeout = timeoutSeconds
        return try await Task.detached(priority: .userInitiated) {
            let encoder = JSONEncoder()
            let requestData: Data
            do {
                requestData = try encoder.encode(request)
            } catch {
                throw VelumTransportError.codecError(error.localizedDescription)
            }

            let replyData = try UnixFrameSocket.roundTrip(
                socketPath: path,
                payload: requestData,
                maxFrameBytes: VelumSocketPaths.maxControlFrameBytes,
                timeoutSeconds: timeout
            )

            do {
                return try JSONDecoder().decode(ControlResponse.self, from: replyData)
            } catch {
                throw VelumTransportError.codecError(error.localizedDescription)
            }
        }.value
    }

    // MARK: Typed RPC Helpers

    public func ping() async throws -> String {
        switch try await send(.ping) {
        case let .pong(daemonVersion): return daemonVersion
        case let .error(code, message): throw VelumTransportError.remoteControlError(code: code, message: message)
        case let other: throw VelumTransportError.unexpectedResponse("\(other)")
        }
    }

    public func getOverview() async throws -> OverviewSnapshot {
        switch try await send(.getOverview) {
        case let .overview(snapshot): return snapshot
        case let .error(code, message): throw VelumTransportError.remoteControlError(code: code, message: message)
        case let other: throw VelumTransportError.unexpectedResponse("\(other)")
        }
    }

    public func setSystemProxy(enabled: Bool) async throws {
        try expectOk(try await send(.setSystemProxy(enabled: enabled)))
    }

    public func setEnhancedMode(enabled: Bool) async throws {
        try expectOk(try await send(.setEnhancedMode(enabled: enabled)))
    }

    public func setOutboundMode(
        mode: OutboundMode,
        globalPolicy: String? = nil
    ) async throws -> (mode: OutboundMode, globalPolicy: String?) {
        switch try await send(.setOutboundMode(mode: mode, globalPolicy: globalPolicy)) {
        case let .outboundModeUpdated(updatedMode, updatedPolicy):
            return (updatedMode, updatedPolicy)
        case let .error(code, message):
            throw VelumTransportError.remoteControlError(code: code, message: message)
        case let other:
            throw VelumTransportError.unexpectedResponse("\(other)")
        }
    }

    public func setLockdown(enabled: Bool) async throws {
        try expectOk(try await send(.setLockdown(enabled: enabled)))
    }

    public func triggerCaptiveBypass(durationSecs: UInt16) async throws {
        try expectOk(try await send(.triggerCaptiveBypass(durationSecs: durationSecs)))
    }

    public func listPolicies() async throws -> PoliciesSnapshot {
        switch try await send(.listPolicies) {
        case let .policies(snapshot): return snapshot
        case let .error(code, message): throw VelumTransportError.remoteControlError(code: code, message: message)
        case let other: throw VelumTransportError.unexpectedResponse("\(other)")
        }
    }

    public func selectGroupMember(group: String, member: String) async throws {
        try expectOk(try await send(.selectGroupMember(group: group, member: member)))
    }

    public func testPolicyLatency(policy: String, udp: Bool) async throws -> [LatencyProbeResult] {
        switch try await send(.testPolicyLatency(policy: policy, udp: udp)) {
        case let .latencyResults(results): return results
        case let .error(code, message): throw VelumTransportError.remoteControlError(code: code, message: message)
        case let other: throw VelumTransportError.unexpectedResponse("\(other)")
        }
    }

    public func testGroupLatency(group: String, udp: Bool) async throws -> [LatencyProbeResult] {
        switch try await send(.testGroupLatency(group: group, udp: udp)) {
        case let .latencyResults(results): return results
        case let .error(code, message): throw VelumTransportError.remoteControlError(code: code, message: message)
        case let other: throw VelumTransportError.unexpectedResponse("\(other)")
        }
    }

    public func listConnections(filter: ConnectionFilter = ConnectionFilter()) async throws -> [ConnectionSnapshot] {
        switch try await send(.listConnections(filter: filter)) {
        case let .connections(rows): return rows
        case let .error(code, message): throw VelumTransportError.remoteControlError(code: code, message: message)
        case let other: throw VelumTransportError.unexpectedResponse("\(other)")
        }
    }

    public func killConnection(flowId: UInt64) async throws -> Int {
        switch try await send(.killConnection(flowId: flowId)) {
        case let .killed(count): return count
        case let .error(code, message): throw VelumTransportError.remoteControlError(code: code, message: message)
        case let other: throw VelumTransportError.unexpectedResponse("\(other)")
        }
    }

    public func drainPolicy(_ policy: String) async throws -> Int {
        switch try await send(.drainPolicy(policy: policy)) {
        case let .killed(count): return count
        case let .error(code, message): throw VelumTransportError.remoteControlError(code: code, message: message)
        case let other: throw VelumTransportError.unexpectedResponse("\(other)")
        }
    }

    public func listProfiles() async throws -> [ProfileInfo] {
        switch try await send(.listProfiles) {
        case let .profiles(list): return list
        case let .error(code, message): throw VelumTransportError.remoteControlError(code: code, message: message)
        case let other: throw VelumTransportError.unexpectedResponse("\(other)")
        }
    }

    public func switchProfile(name: String) async throws -> ProfileView {
        try expectCompiledProfile(try await send(.switchProfile(name: name)))
    }

    public func reloadProfile() async throws -> ProfileView {
        try expectCompiledProfile(try await send(.reloadProfile))
    }

    public func getRawProfile() async throws -> (name: String, content: String) {
        switch try await send(.getRawProfile) {
        case let .rawProfile(name, content): return (name, content)
        case let .error(code, message): throw VelumTransportError.remoteControlError(code: code, message: message)
        case let other: throw VelumTransportError.unexpectedResponse("\(other)")
        }
    }

    public func saveRawProfile(content: String) async throws -> ProfileView {
        try expectCompiledProfile(try await send(.saveRawProfile(content: content)))
    }

    public func getCompiledProfile() async throws -> ProfileView {
        try expectCompiledProfile(try await send(.getCompiledProfile))
    }

    public func applyConfigMutations(_ mutations: [ConfigMutation]) async throws -> ProfileView {
        try expectCompiledProfile(try await send(.applyConfigMutations(mutations: mutations)))
    }

    public func getTelegramLinks(
        regenerateSecret: Bool,
        coverDomain: String?
    ) async throws -> TelegramLinksResponse {
        switch try await send(
            .getTelegramLinks(regenerateSecret: regenerateSecret, coverDomain: coverDomain)
        ) {
        case let .telegramLinks(resp): return resp
        case let .error(code, message): throw VelumTransportError.remoteControlError(code: code, message: message)
        case let other: throw VelumTransportError.unexpectedResponse("\(other)")
        }
    }

    public func previewSurgeImport(
        surgeConf: String,
        bautaTomls: [String: String]
    ) async throws -> SurgeImportPreview {
        switch try await send(
            .previewSurgeImport(surgeConf: surgeConf, bautaTomls: bautaTomls)
        ) {
        case let .surgeImportPreview(preview): return preview
        case let .error(code, message): throw VelumTransportError.remoteControlError(code: code, message: message)
        case let other: throw VelumTransportError.unexpectedResponse("\(other)")
        }
    }

    public func applySurgeImport(
        profileName: String,
        surgeConf: String,
        bautaTomls: [String: String]
    ) async throws -> (profileName: String, report: ImportReport) {
        switch try await send(
            .applySurgeImport(
                profileName: profileName,
                surgeConf: surgeConf,
                bautaTomls: bautaTomls
            )
        ) {
        case let .surgeImportApplied(name, report): return (name, report)
        case let .error(code, message): throw VelumTransportError.remoteControlError(code: code, message: message)
        case let other: throw VelumTransportError.unexpectedResponse("\(other)")
        }
    }

    public func listExternalResources() async throws -> [ExternalResourceStatus] {
        switch try await send(.listExternalResources) {
        case let .externalResources(items): return items
        case let .error(code, message): throw VelumTransportError.remoteControlError(code: code, message: message)
        case let other: throw VelumTransportError.unexpectedResponse("\(other)")
        }
    }

    public func refreshExternalResources(name: String? = nil) async throws -> [ExternalResourceStatus] {
        switch try await send(.refreshExternalResources(name: name)) {
        case let .externalResources(items): return items
        case let .error(code, message): throw VelumTransportError.remoteControlError(code: code, message: message)
        case let other: throw VelumTransportError.unexpectedResponse("\(other)")
        }
    }

    public func dryRunRule(
        host: String,
        port: UInt16,
        protocolKind: TransportProtocol,
        processName: String?,
        inboundPort: UInt16?
    ) async throws -> DryRunRuleResult {
        switch try await send(
            .dryRunRule(
                host: host,
                port: port,
                protocolKind: protocolKind,
                processName: processName,
                inboundPort: inboundPort
            )
        ) {
        case let .dryRunRule(result): return result
        case let .error(code, message): throw VelumTransportError.remoteControlError(code: code, message: message)
        case let other: throw VelumTransportError.unexpectedResponse("\(other)")
        }
    }

    public func probeDns(domain: String, recordType: String) async throws -> DnsProbeResult {
        switch try await send(.probeDns(domain: domain, recordType: recordType)) {
        case let .dnsProbe(result): return result
        case let .error(code, message): throw VelumTransportError.remoteControlError(code: code, message: message)
        case let other: throw VelumTransportError.unexpectedResponse("\(other)")
        }
    }

    public func queryLogs(
        minLevel: String? = nil,
        subsystem: String? = nil,
        afterSeq: UInt64? = nil,
        limit: Int = 200
    ) async throws -> [LogEntry] {
        switch try await send(
            .queryLogs(
                minLevel: minLevel,
                subsystem: subsystem,
                afterSeq: afterSeq,
                limit: limit
            )
        ) {
        case let .logs(entries): return entries
        case let .error(code, message): throw VelumTransportError.remoteControlError(code: code, message: message)
        case let other: throw VelumTransportError.unexpectedResponse("\(other)")
        }
    }

    public func exportDiagnosticsBundle() async throws -> DiagnosticsBundle {
        switch try await send(.exportDiagnosticsBundle) {
        case let .diagnosticsBundle(bundle): return bundle
        case let .error(code, message): throw VelumTransportError.remoteControlError(code: code, message: message)
        case let other: throw VelumTransportError.unexpectedResponse("\(other)")
        }
    }

    private func expectOk(_ response: ControlResponse) throws {
        switch response {
        case .ok: return
        case let .error(code, message):
            throw VelumTransportError.remoteControlError(code: code, message: message)
        case let other:
            throw VelumTransportError.unexpectedResponse("\(other)")
        }
    }

    private func expectCompiledProfile(_ response: ControlResponse) throws -> ProfileView {
        switch response {
        case let .compiledProfile(view): return view
        case let .error(code, message):
            throw VelumTransportError.remoteControlError(code: code, message: message)
        case let other:
            throw VelumTransportError.unexpectedResponse("\(other)")
        }
    }
}

// MARK: - VelumHelperAdminClient

/// Direct client to `velum-helper` over `/var/run/velum/helper-admin.sock` so the UI can inspect
/// `LockdownHold`, disarm lockdown, or grant captive-portal bypass even when `velumd` is dead
/// (V001).
public struct VelumHelperAdminClient: VelumHelperAdminTransport, Sendable {
    public let socketPath: String
    public let timeoutSeconds: TimeInterval

    public init(
        socketPath: String = VelumSocketPaths.helperAdminSocket,
        timeoutSeconds: TimeInterval = 5.0
    ) {
        self.socketPath = socketPath
        self.timeoutSeconds = timeoutSeconds
    }

    public func send(_ request: AdminHelperRequest) async throws -> AdminHelperResponse {
        if case let .captivePortalBypass(durationSecs) = request {
            guard durationSecs >= 1 && durationSecs <= VelumSocketPaths.maxCaptiveBypassSeconds else {
                throw VelumTransportError.invalidParameter(
                    "captive bypass duration \(durationSecs)s outside 1..=\(VelumSocketPaths.maxCaptiveBypassSeconds)s"
                )
            }
        }

        let path = socketPath
        let timeout = timeoutSeconds
        return try await Task.detached(priority: .userInitiated) {
            let requestData: Data
            do {
                requestData = try JSONEncoder().encode(request)
            } catch {
                throw VelumTransportError.codecError(error.localizedDescription)
            }

            let replyData = try UnixFrameSocket.roundTrip(
                socketPath: path,
                payload: requestData,
                maxFrameBytes: VelumSocketPaths.maxHelperFrameBytes,
                timeoutSeconds: timeout
            )

            do {
                return try JSONDecoder().decode(AdminHelperResponse.self, from: replyData)
            } catch {
                throw VelumTransportError.codecError(error.localizedDescription)
            }
        }.value
    }

    public func getStatus() async throws -> HelperAdminStatus {
        switch try await send(.getStatus) {
        case let .status(mode, pfAnchorLoaded, engineConnected):
            return HelperAdminStatus(
                mode: mode,
                pfAnchorLoaded: pfAnchorLoaded,
                engineConnected: engineConnected
            )
        case let .error(message):
            throw VelumTransportError.remoteHelperError(message)
        case let other:
            throw VelumTransportError.unexpectedResponse("\(other)")
        }
    }

    public func emergencyDisarmLockdown() async throws -> LockdownModeState {
        switch try await send(.emergencyDisarmLockdown) {
        case let .ok(mode): return mode
        case let .error(message): throw VelumTransportError.remoteHelperError(message)
        case let other: throw VelumTransportError.unexpectedResponse("\(other)")
        }
    }

    public func captivePortalBypass(durationSecs: UInt16) async throws -> LockdownModeState {
        switch try await send(.captivePortalBypass(durationSecs: durationSecs)) {
        case let .ok(mode): return mode
        case let .error(message): throw VelumTransportError.remoteHelperError(message)
        case let other: throw VelumTransportError.unexpectedResponse("\(other)")
        }
    }
}
