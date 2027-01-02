import Darwin
import Foundation
import Observation

/// Live per-flow or per-process throughput delta in bytes per second (`V008`).
public struct FlowRateSample: Sendable, Equatable {
    public let txBps: UInt64
    public let rxBps: UInt64

    public var totalBps: UInt64 { txBps &+ rxBps }

    public init(txBps: UInt64 = 0, rxBps: UInt64 = 0) {
        self.txBps = txBps
        self.rxBps = rxBps
    }
}

/// Central `@MainActor @Observable` view-model driving the AppKit Menu Bar, 7-section macOS
/// Dashboard, and iOS/tvOS adaptive shells (`V001`, `V008`).
///
/// Automatically falls back to `velum-helper`'s `/var/run/velum/helper-admin.sock` whenever
/// `velumd` is unreachable so `LockdownHold`, emergency lockdown disarm, and captive-portal bypass
/// remain visible and actionable even during a daemon crash loop (V001).
@MainActor
@Observable
public final class VelumStore {
    public var overview: OverviewSnapshot?
    public var policies: PoliciesSnapshot = PoliciesSnapshot()
    public var connections: [ConnectionSnapshot] = []
    public var selectedFlowId: UInt64?
    public var profiles: [ProfileInfo] = []
    public var detachedConfigs: [DetachedConfigInfo] = []
    public var doctorReport: DoctorReport? = nil
    public var compiledProfile: ProfileView?
    public var daemonSettings: DaemonSettingsView?
    public var rawProfileName: String = ""
    public var rawProfileText: String = ""
    public var rawProfileDirty: Bool = false
    public var externalResources: [ExternalResourceStatus] = []
    public var modules: [ModuleView] = []
    public var ruleStats: [RuleHitStatView] = []
    public var tempRules: [String] = []
    public var fakeIpEntries: [FakeIpEntry] = []
    public var telegramLinks: TelegramLinksResponse?
    public var surgeImportPreview: SurgeImportPreview?
    public var dryRunResult: DryRunRuleResult?
    public var ruleExplainResult: RuleExplainReport?
    public var dnsProbeResult: DnsProbeResult?
    public var avoidedPolicies: [String] = []
    public var smartDecisions: [SmartDecisionEntry] = []
    public var policyDiagnostics: PolicyDiagnosticsReport?
    public var isDiagnosingPolicy: Bool = false
    public var geoIpLookupResult: GeoIpLookupView?
    public var pcapStatus: PcapCaptureStatus?
    public var enginePerformance: EnginePerformanceReport?
    public var trafficStats: TrafficStatsReport? = nil
    public var selectedTrafficPeriod: TrafficStatPeriod = .today
    public var logs: [LogEntry] = []
    public var daemonReachable: Bool = false
    public var helperFallbackMode: LockdownModeState?
    public var helperPfAnchorLoaded: Bool = false
    /// Transport reachability error updated by `refreshOverview()`, isolated from `lastError`.
    public var connectionError: String?
    /// Action-level error banner surfaced to the user until dismissed or resolved.
    public var lastError: String?
    public var isBusy: Bool = false
    public var connectionFilter: ConnectionFilter = ConnectionFilter()
    public var logLevelFilter: LogLevel? = nil
    public var logSubsystemFilter: String = ""
    public var showHiddenGroups: Bool = false

    /// Client-side derived live per-flow `B/s` rates keyed by `flowId` (`V008`).
    public private(set) var flowRates: [UInt64: FlowRateSample] = [:]
    /// Frozen snapshot of `flowRates` captured when `isRequestsPaused` becomes `true` so paused
    /// tables sorted by `Up`/`Down` never jump rows (`V011`).
    public private(set) var pausedFlowRates: [UInt64: FlowRateSample]? = nil
    /// Effective per-flow rates for `Requests` table rendering and sorting.
    public var displayedFlowRates: [UInt64: FlowRateSample] {
        isRequestsPaused ? (pausedFlowRates ?? flowRates) : flowRates
    }
    /// Client-side derived live per-process `B/s` rates keyed by display process name (`V008`).
    public private(set) var processRates: [String: FlowRateSample] = [:]
    /// Freezes the `Requests` table array during live inspection while continuing rate sampling.
    public var isRequestsPaused: Bool = false {
        didSet {
            if isRequestsPaused {
                if pausedFlowRates == nil {
                    pausedFlowRates = flowRates
                }
            } else {
                pausedFlowRates = nil
                if let buffered = pausedConnectionsBuffer {
                    connections = buffered
                    pausedConnectionsBuffer = nil
                }
            }
        }
    }
    /// Window and tray visibility flags driving adaptive zero-waste background polling (`V008`,
    /// `V011`).
    public var isMainWindowVisible: Bool = false
    public var isDashboardWindowVisible: Bool = false
    public var isSettingsWindowVisible: Bool = false
    public var isTrayMenuOpen: Bool = false
    public var activeDashboardSection: DashboardSection = .console

    private struct PreviousFlowCounters {
        let txBytes: UInt64
        let rxBytes: UInt64
    }

    private let controlTransport: any VelumControlTransport
    private let helperTransport: any VelumHelperAdminTransport
    private var pollingTask: Task<Void, Never>?
    private var logCursorSeq: UInt64?
    private var overviewGeneration: UInt64 = 0
    private var logGeneration: UInt64 = 0
    private var previousFlowCounters: [UInt64: PreviousFlowCounters] = [:]
    private var previousFlowSampleInstant: ContinuousClock.Instant?
    private var pausedConnectionsBuffer: [ConnectionSnapshot]?
    private static let maxRetainedLogs = 2048

    public init(
        controlTransport: any VelumControlTransport = VelumControlClient(),
        helperTransport: any VelumHelperAdminTransport = VelumHelperAdminClient()
    ) {
        self.controlTransport = controlTransport
        self.helperTransport = helperTransport
    }

    // MARK: - Computed Properties

    /// Effective lockdown state taking `helper-admin.sock` fallback into account when `velumd` is
    /// offline so `LockdownHold` is never masked (V001).
    public var effectiveLockdownState: LockdownState {
        if daemonReachable, let overview {
            return overview.lockdownState
        }
        if let helperFallbackMode {
            return helperFallbackMode.asControlLockdownState
        }
        return overview?.lockdownState ?? .disarmed
    }

    /// Returns `true` when the host is currently held in fail-closed `LockdownHold`.
    public var isInLockdownHold: Bool {
        effectiveLockdownState.isHold
    }

    /// Effective pf anchor status using `helper-admin.sock` fallback when `velumd` is unreachable
    /// so offline emergency disarm reflects immediately (V001).
    public var effectivePfAnchorActive: Bool {
        daemonReachable ? (overview?.pfAnchorActive ?? helperPfAnchorLoaded) : helperPfAnchorLoaded
    }

    /// Clears the user-facing action error banner without affecting transport `connectionError`.
    public func dismissError() {
        lastError = nil
    }

    /// Active connection row selected in the Activity Decision Inspector.
    public var selectedConnection: ConnectionSnapshot? {
        guard let selectedFlowId else { return nil }
        return connections.first(where: { $0.flowId == selectedFlowId })
    }

    /// Active profile name derived from `overview` or `profiles`.
    public var activeProfileName: String {
        if let name = overview?.activeProfile, !name.isEmpty {
            return name
        }
        if let active = profiles.first(where: { $0.active }) {
            return active.name
        }
        return rawProfileName
    }

    /// Active global outbound routing mode (`rule`, `global`, or `direct`).
    public var activeOutboundMode: OutboundMode {
        overview?.outboundMode ?? .rule
    }

    /// Active target policy name used when `activeOutboundMode == .global`.
    public var activeGlobalPolicy: String? {
        overview?.globalPolicy
    }

    /// Primary local HTTP proxy endpoint (`host:port`) from `overview` or compiled profile.
    public var primaryHttpListen: String {
        let raw = overview?.httpListen ?? compiledProfile?.general.httpListen ?? "127.0.0.1:23333"
        return raw.split(separator: ",").first.map { $0.trimmingCharacters(in: .whitespaces) } ?? "127.0.0.1:23333"
    }

    /// Primary local SOCKS5 proxy endpoint (`host:port`) from `overview` or compiled profile.
    public var primarySocks5Listen: String {
        let raw = overview?.socks5Listen ?? compiledProfile?.general.socks5Listen ?? "127.0.0.1:1080"
        return raw.split(separator: ",").first.map { $0.trimmingCharacters(in: .whitespaces) } ?? "127.0.0.1:1080"
    }

    /// Ready-to-paste POSIX shell export command pointing at Velum's local HTTP and SOCKS5 ports.
    public var shellExportCommand: String {
        let http = primaryHttpListen
        let socks5 = primarySocks5Listen
        return "export https_proxy=http://\(http) http_proxy=http://\(http) all_proxy=socks5://\(socks5)"
    }

    /// Ordered candidate targets for `OutboundMode.global` selection (visible groups, standalone
    /// proxies, and built-in `DIRECT`).
    public var globalPolicyCandidates: [String] {
        var result: [String] = []
        var seen: Set<String> = []
        for group in policies.groups where seen.insert(group.name).inserted {
            result.append(group.name)
        }
        for proxy in policies.proxies where seen.insert(proxy.name).inserted {
            result.append(proxy.name)
        }
        if seen.insert("DIRECT").inserted {
            result.append("DIRECT")
        }
        return result
    }

    // MARK: - Periodic Polling

    public func startPolling(interval: Duration = .seconds(1)) {
        // Keep polling idempotent when triggered from both app init and window onAppear.
        guard pollingTask == nil else { return }
        pollingTask = Task { [weak self] in
            var tick: UInt64 = 0
            while !Task.isCancelled {
                guard let self else { return }
                let windowOpen = self.isMainWindowVisible
                let dashboardOpen = self.isDashboardWindowVisible
                let settingsOpen = self.isSettingsWindowVisible
                let menuOpen = self.isTrayMenuOpen
                let section = self.activeDashboardSection

                if tick == 0 {
                    await self.refreshOverview()
                    await self.refreshDaemonSettings()
                    await self.refreshPolicies()
                    await self.pollConnectionsSilently()
                    await self.pollModulesSilently()
                    await self.refreshProfiles()
                    await self.refreshTelegramLinks(regenerateSecret: false, coverDomain: nil)
                } else if menuOpen {
                    // StatusBarController's 1 Hz RunLoop.Mode.common timer already drives live
                    // telemetry while the menu is expanded; skip duplicate polling here (`V011`).
                } else if !windowOpen && !dashboardOpen && !settingsOpen {
                    // Headless menu-bar residency: poll every 1s only when live speed is visible
                    // and traffic takeover is active; drop to 5s when inactive or icon-only.
                    let activeTraffic =
                        (self.overview?.systemProxyEnabled ?? false)
                        || (self.overview?.enhancedModeEnabled ?? false)
                    let showSpeed = VelumPreferences.shared.showSpeedInMenuBar && activeTraffic
                    if showSpeed || !self.daemonReachable || tick % 5 == 0 {
                        await self.refreshOverview()
                    }
                } else {
                    await self.refreshOverview()
                    var polledConnections = false
                    if dashboardOpen {
                        await self.pollConnectionsSilently()
                        polledConnections = true
                    }
                    if settingsOpen && tick % 5 == 0 {
                        await self.refreshEnginePerformance(silent: true)
                    }
                    if windowOpen {
                        switch section {
                        case .activity:
                            if !polledConnections {
                                await self.pollConnectionsSilently()
                            }
                            if tick % 2 == 0 {
                                await self.refreshPolicies(silent: true)
                            }
                            if tick % 5 == 0 {
                                await self.refreshTrafficStats(silent: true)
                            }
                        case .policies:
                            if tick % 2 == 0 {
                                await self.refreshPolicies(silent: true)
                            }
                        case .requests:
                            if !polledConnections {
                                await self.pollConnectionsSilently()
                            }
                        case .traffic:
                            if !polledConnections {
                                await self.pollConnectionsSilently()
                            }
                            if tick % 5 == 0 {
                                await self.refreshTrafficStats(silent: true)
                            }
                        case .rules:
                            if tick % 2 == 0 {
                                await self.refreshRuleStats(reset: false, silent: true)
                            }
                        case .profiles:
                            if tick % 5 == 0 {
                                await self.refreshDetachedConfigs(silent: true)
                            }
                        case .modulesAndHosts:
                            if tick % 5 == 0 {
                                await self.pollModulesSilently()
                            }
                        case .diagnostics:
                            await self.refreshLogs(reset: false, silent: true)
                            if self.pcapStatus?.active == true && tick % 2 == 0 {
                                await self.refreshPcapStatus(silent: true)
                            }
                        case .settings:
                            if tick % 5 == 0 {
                                await self.refreshEnginePerformance(silent: true)
                            }
                        }
                    }
                }
                tick &+= 1
                try? await Task.sleep(for: interval)
            }
        }
    }

    /// Refreshes tray-visible telemetry (`overview`, `connections` live rates, and `policies`) in
    /// one non-throwing step for `StatusBarController`'s `RunLoop.Mode.common` 1 Hz timer (`V008`).
    public func refreshTrayLiveTelemetry() async {
        await refreshOverview()
        await pollConnectionsSilently()
        await refreshPolicies()
    }

    /// Returns `true` when no recent connection baseline exists (> 2s old), allowing the tray menu
    /// to trigger a fast 250ms delta poll so live Top Clients speeds appear immediately (`V011`).
    public var needsRapidFlowRateBaseline: Bool {
        guard let prev = previousFlowSampleInstant else { return true }
        return prev.duration(to: ContinuousClock.now) > .seconds(2)
    }

    /// Triggers a silent connection snapshot poll to compute a fresh per-process rate delta for the
    /// expanded tray menu (`V011`).
    public func pollConnectionsForTrayDelta() async {
        await pollConnectionsSilently()
    }

    public func stopPolling() {
        pollingTask?.cancel()
        pollingTask = nil
    }

    // MARK: - Overview & Helper Fallback

    public func refreshOverview() async {
        // Capture generation before awaiting so mutations started mid-poll discard stale snapshots.
        let gen = overviewGeneration
        do {
            let response = try await controlTransport.send(.getOverview)
            guard gen == overviewGeneration else { return }
            switch response {
            case let .overview(snapshot):
                overview = snapshot
                daemonReachable = true
                helperFallbackMode = nil
                helperPfAnchorLoaded = snapshot.pfAnchorActive
                connectionError = nil
            case let .error(code, message):
                daemonReachable = true
                connectionError = "Daemon error (\(code.rawValue)): \(message)"
            default:
                daemonReachable = true
                connectionError = "Unexpected response to get_overview"
            }
        } catch {
            guard gen == overviewGeneration else { return }
            daemonReachable = false
            connectionError = error.localizedDescription
            await queryHelperFallbackStatus()
        }
    }

    private func queryHelperFallbackStatus() async {
        do {
            let response = try await helperTransport.send(.getStatus)
            switch response {
            case let .status(mode, pfAnchorLoaded, _):
                helperFallbackMode = mode
                helperPfAnchorLoaded = pfAnchorLoaded
            case let .ok(mode):
                helperFallbackMode = mode
            case let .error(message):
                connectionError = "velumd offline; helper error: \(message)"
            }
        } catch {
            // Keep existing helperFallbackMode if helper is also unreachable.
        }
    }

    // MARK: - Mode Switches & Emergency Lockdown Controls

    public func setSystemProxy(_ enabled: Bool) async {
        overviewGeneration &+= 1
        let previous = overview?.systemProxyEnabled
        if var current = overview {
            current.systemProxyEnabled = enabled
            overview = current
        }
        let ok = await performControlMutation(.setSystemProxy(enabled: enabled))
        if !ok, let previous, var current = overview {
            current.systemProxyEnabled = previous
            overview = current
        }
        await refreshOverview()
    }

    public func setEnhancedMode(_ enabled: Bool) async {
        overviewGeneration &+= 1
        let previous = overview?.enhancedModeEnabled
        if var current = overview {
            current.enhancedModeEnabled = enabled
            overview = current
        }
        let ok = await performControlMutation(.setEnhancedMode(enabled: enabled))
        if !ok, let previous, var current = overview {
            current.enhancedModeEnabled = previous
            overview = current
        }
        await refreshOverview()
    }

    public func setOutboundMode(_ mode: OutboundMode, globalPolicy: String? = nil) async {
        overviewGeneration &+= 1
        do {
            let response = try await controlTransport.send(
                .setOutboundMode(mode: mode, globalPolicy: globalPolicy)
            )
            switch response {
            case let .outboundModeUpdated(updatedMode, updatedPolicy):
                if var current = overview {
                    current.outboundMode = updatedMode
                    current.globalPolicy = updatedPolicy
                    overview = current
                }
                lastError = nil
                await refreshOverview()
            case let .error(code, message):
                lastError = "Failed to change outbound mode (\(code.rawValue)): \(message)"
            default:
                lastError = "Unexpected response to set_outbound_mode"
            }
        } catch {
            if isDisconnectError(error) {
                daemonReachable = false
            }
            lastError = error.localizedDescription
        }
    }

    /// Arms or disarms fail-closed `vif-lockdown`.
    ///
    /// When disarming (`enabled == false`) and `velumd` is unreachable or returns a transport
    /// error, automatically invokes `emergency_disarm_lockdown` directly on `helper-admin.sock` so
    /// the user can always unlock a `LockdownHold` state (V001).
    public func setLockdown(_ enabled: Bool) async {
        overviewGeneration &+= 1
        if !enabled && !daemonReachable {
            await emergencyDisarmViaHelper()
            return
        }
        do {
            let response = try await controlTransport.send(.setLockdown(enabled: enabled))
            switch response {
            case .ok:
                lastError = nil
                await refreshOverview()
            case let .error(code, message):
                lastError = "Failed to change lockdown (\(code.rawValue)): \(message)"
            default:
                lastError = "Unexpected response to set_lockdown"
            }
        } catch {
            if isDisconnectError(error) {
                daemonReachable = false
            }
            if !enabled {
                await emergencyDisarmViaHelper()
            } else {
                lastError = error.localizedDescription
                if isDisconnectError(error) {
                    await queryHelperFallbackStatus()
                }
            }
        }
    }

    /// Directly disarms `LockdownHold` via `velum-helper`'s emergency admin socket.
    public func emergencyDisarmViaHelper() async {
        overviewGeneration &+= 1
        do {
            let response = try await helperTransport.send(.emergencyDisarmLockdown)
            switch response {
            case let .ok(mode):
                helperFallbackMode = mode
                helperPfAnchorLoaded = false
                if var current = overview {
                    current.lockdownState = mode.asControlLockdownState
                    current.pfAnchorActive = false
                    overview = current
                }
                lastError = nil
            case let .status(mode, pfAnchorLoaded, _):
                helperFallbackMode = mode
                helperPfAnchorLoaded = pfAnchorLoaded
                lastError = nil
            case let .error(message):
                lastError = "Emergency unlock failed: \(message)"
            }
        } catch {
            lastError = "Emergency unlock failed: \(error.localizedDescription)"
        }
    }

    /// Triggers a time-bounded captive-portal bypass (`1..=300 s`), falling back to
    /// `helper-admin.sock` when `velumd` is offline (V001).
    public func triggerCaptiveBypass(durationSecs: UInt16 = 300) async {
        overviewGeneration &+= 1
        let clamped = max(1, min(durationSecs, VelumSocketPaths.maxCaptiveBypassSeconds))
        if !daemonReachable {
            await captiveBypassViaHelper(durationSecs: clamped)
            return
        }
        do {
            let response = try await controlTransport.send(
                .triggerCaptiveBypass(durationSecs: clamped)
            )
            switch response {
            case .ok:
                lastError = nil
                await refreshOverview()
            case let .error(code, message):
                lastError = "Captive bypass failed (\(code.rawValue)): \(message)"
            default:
                lastError = "Unexpected response to trigger_captive_bypass"
            }
        } catch {
            if isDisconnectError(error) {
                daemonReachable = false
                await captiveBypassViaHelper(durationSecs: clamped)
            } else {
                lastError = error.localizedDescription
            }
        }
    }

    private func captiveBypassViaHelper(durationSecs: UInt16) async {
        do {
            let response = try await helperTransport.send(
                .captivePortalBypass(durationSecs: durationSecs)
            )
            switch response {
            case let .ok(mode):
                helperFallbackMode = mode
                if var current = overview {
                    current.lockdownState = mode.asControlLockdownState
                    overview = current
                }
                lastError = nil
            case let .status(mode, pfAnchorLoaded, _):
                helperFallbackMode = mode
                helperPfAnchorLoaded = pfAnchorLoaded
                lastError = nil
            case let .error(message):
                lastError = "Helper captive bypass failed: \(message)"
            }
        } catch {
            lastError = "Helper captive bypass failed: \(error.localizedDescription)"
        }
    }

    // MARK: - Policies & Latency Probing

    public func refreshPolicies(silent: Bool = false) async {
        do {
            let response = try await controlTransport.send(.listPolicies)
            switch response {
            case let .policies(snapshot):
                policies = snapshot
                avoidedPolicies = Array(
                    Set(
                        snapshot.proxies.filter(\.avoided).map(\.name)
                            + snapshot.groups.flatMap { $0.members.filter(\.avoided).map(\.name) }
                    )
                ).sorted()
                daemonReachable = true
            case let .error(code, message):
                let msg = "Failed to load policies (\(code.rawValue)): \(message)"
                if silent {
                    connectionError = msg
                } else {
                    lastError = msg
                }
            default:
                break
            }
        } catch {
            if isDisconnectError(error) {
                daemonReachable = false
            }
            connectionError = error.localizedDescription
        }
    }

    public func selectGroupMember(group: String, member: String) async {
        await performControlMutation(.selectGroupMember(group: group, member: member))
        await refreshPolicies()
    }

    @discardableResult
    public func testPolicyLatency(policy: String, udp: Bool = false) async -> [LatencyProbeResult] {
        do {
            let response = try await controlTransport.send(
                .testPolicyLatency(policy: policy, udp: udp)
            )
            switch response {
            case let .latencyResults(results):
                await refreshPolicies()
                return results
            case let .error(code, message):
                lastError = "Latency probe failed (\(code.rawValue)): \(message)"
                return []
            default:
                return []
            }
        } catch {
            lastError = error.localizedDescription
            return []
        }
    }

    @discardableResult
    public func testGroupLatency(group: String, udp: Bool = false) async -> [LatencyProbeResult] {
        do {
            let response = try await controlTransport.send(
                .testGroupLatency(group: group, udp: udp)
            )
            switch response {
            case let .latencyResults(results):
                await refreshPolicies()
                return results
            case let .error(code, message):
                lastError = "Group latency probe failed (\(code.rawValue)): \(message)"
                return []
            default:
                return []
            }
        } catch {
            lastError = error.localizedDescription
            return []
        }
    }

    // MARK: - Activity & Connection Management

    public func refreshConnections(filter: ConnectionFilter? = nil) async {
        let effectiveFilter = filter ?? connectionFilter
        if let filter {
            connectionFilter = filter
        }
        do {
            let response = try await controlTransport.send(
                .listConnections(filter: effectiveFilter)
            )
            switch response {
            case let .connections(rows):
                ingestConnectionRows(rows, forceApplyToTable: true)
                lastError = nil
            case let .error(code, message):
                lastError = "Failed to load connections (\(code.rawValue)): \(message)"
            default:
                break
            }
        } catch {
            lastError = error.localizedDescription
        }
    }

    public func killConnection(flowId: UInt64) async {
        do {
            let response = try await controlTransport.send(.killConnection(flowId: flowId))
            switch response {
            case .killed:
                lastError = nil
                await refreshConnections()
            case let .error(code, message):
                lastError = "Kill flow failed (\(code.rawValue)): \(message)"
            default:
                break
            }
        } catch {
            lastError = error.localizedDescription
        }
    }

    public func drainPolicy(_ policy: String) async {
        do {
            let response = try await controlTransport.send(.drainPolicy(policy: policy))
            switch response {
            case .killed:
                lastError = nil
                await refreshConnections()
            case let .error(code, message):
                lastError = "Drain policy failed (\(code.rawValue)): \(message)"
            default:
                break
            }
        } catch {
            lastError = error.localizedDescription
        }
    }

    // MARK: - Profiles, Two-Way CST Configuration & Raw Editor

    public func refreshProfiles() async {
        do {
            let response = try await controlTransport.send(.listProfiles)
            switch response {
            case let .profiles(list):
                profiles = list
            case let .error(code, message):
                lastError = "Failed to list profiles (\(code.rawValue)): \(message)"
            default:
                break
            }
        } catch {
            lastError = error.localizedDescription
        }
    }

    public func switchProfile(name: String) async {
        overviewGeneration &+= 1
        isBusy = true
        defer { isBusy = false }
        do {
            let response = try await controlTransport.send(.switchProfile(name: name))
            switch response {
            case let .compiledProfile(view):
                compiledProfile = view
                lastError = nil
                // Clear dirty flag before force-reloading so Profile A's draft never overwrites B.
                rawProfileDirty = false
                await refreshRawProfile(force: true)
                await refreshProfiles()
                await refreshOverview()
                await refreshPolicies()
                await refreshExternalResources(name: nil, fetchRemote: false)
                await refreshModules()
                await refreshTelegramLinks(regenerateSecret: false, coverDomain: nil)
            case let .error(code, message):
                lastError = "Failed to switch profile (\(code.rawValue)): \(message)"
                return
            default:
                lastError = "Unexpected response to switch_profile"
                return
            }
        } catch {
            if isDisconnectError(error) {
                daemonReachable = false
            }
            lastError = error.localizedDescription
        }
    }

    public func reloadProfile() async {
        overviewGeneration &+= 1
        isBusy = true
        defer { isBusy = false }
        do {
            let response = try await controlTransport.send(.reloadProfile)
            switch response {
            case let .compiledProfile(view):
                compiledProfile = view
                lastError = nil
                await refreshRawProfile(force: true)
                await refreshOverview()
                await refreshPolicies()
            case let .error(code, message):
                lastError = "Reload failed (\(code.rawValue)): \(message)"
            default:
                break
            }
        } catch {
            if isDisconnectError(error) {
                daemonReachable = false
            }
            lastError = error.localizedDescription
        }
    }

    public func loadConfiguration() async {
        await refreshDaemonSettings()
        await refreshProfiles()
        await refreshCompiledProfile()
        await refreshRawProfile(force: !rawProfileDirty)
        await refreshExternalResources(fetchRemote: false)
        await refreshModules()
        await refreshTelegramLinks(regenerateSecret: false, coverDomain: nil)
    }

    public func refreshDaemonSettings() async {
        do {
            let response = try await controlTransport.send(.getDaemonSettings)
            switch response {
            case let .daemonSettings(settings):
                daemonSettings = settings
            case let .error(code, message):
                lastError = "Failed to load daemon settings (\(code.rawValue)): \(message)"
            default:
                break
            }
        } catch {
            if isDisconnectError(error) {
                daemonReachable = false
            }
            connectionError = error.localizedDescription
        }
    }

    @discardableResult
    public func updateDaemonSettings(_ patch: DaemonSettingsPatch) async -> Bool {
        isBusy = true
        defer { isBusy = false }
        do {
            let response = try await controlTransport.send(.updateDaemonSettings(patch))
            switch response {
            case let .daemonSettings(settings):
                daemonSettings = settings
                lastError = nil
                if patch.profileDir != nil {
                    rawProfileDirty = false
                    await refreshProfiles()
                    await refreshCompiledProfile()
                    await refreshRawProfile(force: true)
                    await refreshOverview()
                    await refreshPolicies()
                }
                return true
            case let .error(code, message):
                lastError = "Failed to update settings (\(code.rawValue)): \(message)"
                return false
            default:
                lastError = "Unexpected response to update_daemon_settings"
                return false
            }
        } catch {
            lastError = error.localizedDescription
            return false
        }
    }

    @discardableResult
    public func createProfile(name: String) async -> Bool {
        isBusy = true
        defer { isBusy = false }
        do {
            let response = try await controlTransport.send(.createProfile(name: name))
            switch response {
            case let .profiles(list):
                profiles = list
                lastError = nil
                return true
            case let .error(code, message):
                lastError = "Failed to create profile (\(code.rawValue)): \(message)"
                return false
            default:
                return false
            }
        } catch {
            lastError = error.localizedDescription
            return false
        }
    }

    @discardableResult
    public func deleteProfile(name: String) async -> Bool {
        isBusy = true
        defer { isBusy = false }
        do {
            let response = try await controlTransport.send(.deleteProfile(name: name))
            switch response {
            case let .profiles(list):
                profiles = list
                lastError = nil
                return true
            case let .error(code, message):
                lastError = "Failed to delete profile (\(code.rawValue)): \(message)"
                return false
            default:
                return false
            }
        } catch {
            lastError = error.localizedDescription
            return false
        }
    }

    @discardableResult
    public func installProfileFromUrl(
        url: String,
        name: String?,
        activate: Bool
    ) async -> Bool {
        isBusy = true
        defer { isBusy = false }
        do {
            let response = try await controlTransport.send(
                .installProfileFromUrl(url: url, name: name, activate: activate)
            )
            switch response {
            case let .profiles(list):
                profiles = list
                lastError = nil
                if activate {
                    rawProfileDirty = false
                    await refreshCompiledProfile()
                    await refreshRawProfile(force: true)
                    await refreshOverview()
                    await refreshPolicies()
                    await refreshDaemonSettings()
                }
                return true
            case let .error(code, message):
                lastError = "Install profile failed (\(code.rawValue)): \(message)"
                return false
            default:
                return false
            }
        } catch {
            lastError = error.localizedDescription
            return false
        }
    }

    @discardableResult
    public func updateGeoIpDatabase() async -> Bool {
        isBusy = true
        defer { isBusy = false }
        do {
            let response = try await controlTransport.send(.refreshExternalResources(name: "mmdb"))
            switch response {
            case let .externalResources(items):
                externalResources = items
                lastError = nil
                await refreshDaemonSettings()
                return true
            case let .error(code, message):
                lastError = "GeoIP update failed (\(code.rawValue)): \(message)"
                return false
            default:
                return false
            }
        } catch {
            lastError = error.localizedDescription
            return false
        }
    }

    public func refreshModules() async {
        do {
            let response = try await controlTransport.send(.listModules)
            switch response {
            case let .modules(list):
                modules = list
            case let .error(code, message):
                lastError = "Failed to load modules (\(code.rawValue)): \(message)"
            default:
                break
            }
        } catch {
            lastError = error.localizedDescription
        }
    }

    public func setModuleEnabled(id: String, enabled: Bool) async {
        isBusy = true
        defer { isBusy = false }
        let idx = modules.firstIndex(where: { $0.id == id })
        let previous = idx.map { modules[$0].enabled }
        if let idx {
            modules[idx].enabled = enabled
        }
        let ok = await performControlMutation(.setModuleEnabled(id: id, enabled: enabled))
        if !ok, let idx, let previous, modules.indices.contains(idx), modules[idx].id == id {
            modules[idx].enabled = previous
        }
        await refreshModules()
        await refreshCompiledProfile()
        await refreshPolicies()
        await refreshOverview()
    }

    @discardableResult
    public func installModule(
        id: String?,
        content: String?,
        url: String?,
        enabled: Bool = true
    ) async -> Bool {
        isBusy = true
        defer { isBusy = false }
        do {
            let response = try await controlTransport.send(
                .installModule(id: id, content: content, url: url, enabled: enabled)
            )
            switch response {
            case .moduleInstalled:
                lastError = nil
                await refreshModules()
                await refreshCompiledProfile()
                await refreshPolicies()
                await refreshOverview()
                return true
            case let .error(code, message):
                lastError = "Install module failed (\(code.rawValue)): \(message)"
                return false
            default:
                lastError = "Unexpected response to install_module"
                return false
            }
        } catch {
            lastError = error.localizedDescription
            return false
        }
    }

    public func removeModule(id: String) async {
        isBusy = true
        defer { isBusy = false }
        await performControlMutation(.removeModule(id: id))
        await refreshModules()
        await refreshCompiledProfile()
        await refreshPolicies()
        await refreshOverview()
    }

    /// Replaces argument overrides for an installed `.sgmodule` overlay and refreshes the compiled
    /// profile (`V010`).
    @discardableResult
    public func setModuleArguments(id: String, arguments: [String: String]) async -> Bool {
        isBusy = true
        defer { isBusy = false }
        do {
            let response = try await controlTransport.send(
                .setModuleArguments(id: id, arguments: arguments)
            )
            switch response {
            case let .modules(list):
                modules = list
                lastError = nil
                await refreshCompiledProfile()
                await refreshPolicies()
                await refreshOverview()
                return true
            case let .error(code, message):
                lastError = "Failed to update module arguments (\(code.rawValue)): \(message)"
                return false
            default:
                lastError = "Unexpected response to set_module_arguments"
                return false
            }
        } catch {
            lastError = error.localizedDescription
            return false
        }
    }

    /// Loads raw `.sgmodule` source text for an installed module by id (`V011`).
    public func loadModuleContent(id: String) async -> String? {
        do {
            let response = try await controlTransport.send(.getModuleContent(id: id))
            switch response {
            case let .moduleContent(_, content):
                lastError = nil
                return content
            case let .error(code, message):
                lastError = "Load module \(id) failed (\(code.rawValue)): \(message)"
                return nil
            default:
                return nil
            }
        } catch {
            lastError = error.localizedDescription
            return nil
        }
    }

    /// Persists edited `.sgmodule` source text for an installed module and reloads the compiled
    /// runtime overlay (`V011`).
    @discardableResult
    public func saveModuleContent(id: String, content: String) async -> Bool {
        isBusy = true
        defer { isBusy = false }
        do {
            let response = try await controlTransport.send(
                .saveModuleContent(id: id, content: content)
            )
            switch response {
            case let .moduleInstalled(updated):
                if let idx = modules.firstIndex(where: { $0.id == updated.id }) {
                    modules[idx] = updated
                } else {
                    modules.append(updated)
                }
                lastError = nil
                await refreshModules()
                await refreshCompiledProfile()
                await refreshOverview()
                return true
            case let .error(code, message):
                lastError = "Save module \(id) failed (\(code.rawValue)): \(message)"
                return false
            default:
                lastError = "Unexpected response to save_module_content"
                return false
            }
        } catch {
            lastError = error.localizedDescription
            return false
        }
    }

    // MARK: - Rule Hit Counters, Ephemeral Temp Rules, & Fake-IP Diagnostics

    public func refreshRuleStats(reset: Bool = false, silent: Bool = false) async {
        do {
            let response = try await controlTransport.send(.ruleStats(reset: reset))
            switch response {
            case let .ruleStats(items):
                ruleStats = items
                if !silent { lastError = nil }
            case let .error(code, message):
                let msg = "Failed to load rule stats (\(code.rawValue)): \(message)"
                if silent { connectionError = msg } else { lastError = msg }
            default:
                break
            }
        } catch {
            if isDisconnectError(error) { daemonReachable = false }
            if silent { connectionError = error.localizedDescription } else { lastError = error.localizedDescription }
        }
    }

    public func refreshTempRules() async {
        do {
            let response = try await controlTransport.send(.listTempRules)
            switch response {
            case let .tempRules(items):
                tempRules = items
                lastError = nil
            case let .error(code, message):
                lastError = "Failed to load temporary rules (\(code.rawValue)): \(message)"
            default:
                break
            }
        } catch {
            lastError = error.localizedDescription
        }
    }

    @discardableResult
    public func addTempRule(_ ruleLine: String) async -> Bool {
        let trimmed = ruleLine.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return false }
        do {
            let response = try await controlTransport.send(.addTempRule(ruleLine: trimmed))
            switch response {
            case let .tempRules(items):
                tempRules = items
                lastError = nil
                await refreshRuleStats(reset: false)
                return true
            case let .error(code, message):
                lastError = "Failed to add temporary rule (\(code.rawValue)): \(message)"
                return false
            default:
                return false
            }
        } catch {
            lastError = error.localizedDescription
            return false
        }
    }

    public func removeTempRule(_ target: String) async {
        do {
            let response = try await controlTransport.send(.removeTempRule(target: target))
            switch response {
            case let .tempRules(items):
                tempRules = items
                lastError = nil
                await refreshRuleStats(reset: false)
            case let .error(code, message):
                lastError = "Failed to remove temporary rule (\(code.rawValue)): \(message)"
            default:
                break
            }
        } catch {
            lastError = error.localizedDescription
        }
    }

    public func clearTempRules() async {
        do {
            let response = try await controlTransport.send(.clearTempRules)
            switch response {
            case let .tempRules(items):
                tempRules = items
                lastError = nil
                await refreshRuleStats(reset: false)
            case let .error(code, message):
                lastError = "Failed to clear temporary rules (\(code.rawValue)): \(message)"
            default:
                break
            }
        } catch {
            lastError = error.localizedDescription
        }
    }

    public func refreshFakeIp(query: String? = nil, limit: Int = 200) async {
        let trimmed = query?.trimmingCharacters(in: .whitespacesAndNewlines)
        let effectiveQuery = (trimmed?.isEmpty == true) ? nil : trimmed
        do {
            let response = try await controlTransport.send(
                .queryFakeIp(query: effectiveQuery, limit: limit)
            )
            switch response {
            case let .fakeIpEntries(items):
                fakeIpEntries = items
                lastError = nil
            case let .error(code, message):
                lastError = "Failed to query Fake-IP table (\(code.rawValue)): \(message)"
            default:
                break
            }
        } catch {
            lastError = error.localizedDescription
        }
    }

    @discardableResult
    public func flushDns() async -> Int? {
        do {
            let response = try await controlTransport.send(.flushDns)
            switch response {
            case let .dnsFlushed(cleared):
                lastError = nil
                await refreshFakeIp(query: nil, limit: 200)
                return cleared
            case let .error(code, message):
                lastError = "DNS flush failed (\(code.rawValue)): \(message)"
                return nil
            default:
                return nil
            }
        } catch {
            lastError = error.localizedDescription
            return nil
        }
    }

    public func runExplainRule(
        host: String,
        port: UInt16,
        protocolKind: TransportProtocol,
        processName: String?,
        inboundPort: UInt16?
    ) async {
        let trimmedProcess = processName?.trimmingCharacters(in: .whitespacesAndNewlines)
        let proc = (trimmedProcess?.isEmpty == true) ? nil : trimmedProcess
        do {
            let response = try await controlTransport.send(
                .explainRule(
                    host: host.trimmingCharacters(in: .whitespacesAndNewlines),
                    port: port,
                    protocolKind: protocolKind,
                    processName: proc,
                    inboundPort: inboundPort
                )
            )
            switch response {
            case let .ruleExplain(report):
                ruleExplainResult = report
                lastError = nil
            case let .error(code, message):
                lastError = "Rule explain failed (\(code.rawValue)): \(message)"
            default:
                break
            }
        } catch {
            lastError = error.localizedDescription
        }
    }

    public func refreshCompiledProfile() async {
        do {
            let response = try await controlTransport.send(.getCompiledProfile)
            switch response {
            case let .compiledProfile(view):
                compiledProfile = view
                lastError = nil
            case let .error(code, message):
                lastError = "Failed to load compiled profile (\(code.rawValue)): \(message)"
            default:
                break
            }
        } catch {
            lastError = error.localizedDescription
        }
    }

    public func refreshRawProfile(force: Bool = false) async {
        if rawProfileDirty && !force {
            return
        }
        do {
            let response = try await controlTransport.send(.getRawProfile)
            switch response {
            case let .rawProfile(name, content):
                rawProfileName = name
                rawProfileText = content
                rawProfileDirty = false
                lastError = nil
            case let .error(code, message):
                lastError = "Failed to load raw profile (\(code.rawValue)): \(message)"
            default:
                break
            }
        } catch {
            lastError = error.localizedDescription
        }
    }

    public func updateRawProfileDraft(_ text: String) {
        if rawProfileText != text {
            rawProfileText = text
            rawProfileDirty = true
        }
    }

    @discardableResult
    public func saveRawProfile() async -> Bool {
        isBusy = true
        defer { isBusy = false }
        do {
            let response = try await controlTransport.send(.saveRawProfile(content: rawProfileText))
            switch response {
            case let .compiledProfile(view):
                compiledProfile = view
                rawProfileDirty = false
                lastError = nil
                await refreshPolicies()
                await refreshOverview()
                return true
            case let .error(code, message):
                lastError = "Validation error (\(code.rawValue)): \(message)"
                return false
            default:
                lastError = "Unexpected response to save_raw_profile"
                return false
            }
        } catch {
            lastError = error.localizedDescription
            return false
        }
    }

    @discardableResult
    public func applyMutations(_ mutations: [ConfigMutation]) async -> Bool {
        guard !mutations.isEmpty else { return true }
        isBusy = true
        defer { isBusy = false }
        do {
            let response = try await controlTransport.send(
                .applyConfigMutations(mutations: mutations)
            )
            switch response {
            case let .compiledProfile(view):
                compiledProfile = view
                lastError = nil
                await refreshRawProfile(force: true)
                await refreshPolicies()
                await refreshOverview()
                return true
            case let .error(code, message):
                lastError = "Configuration mutation rejected (\(code.rawValue)): \(message)"
                return false
            default:
                lastError = "Unexpected response to apply_config_mutations"
                return false
            }
        } catch {
            if isDisconnectError(error) {
                daemonReachable = false
            }
            lastError = error.localizedDescription
            return false
        }
    }

    /// Toggles a compiled rule using its exact CST slot index so inert unsupported rules stay
    /// undisturbed (V001).
    @discardableResult
    public func setRuleEnabled(_ rule: ParsedRuleLine, enabled: Bool) async -> Bool {
        await applyMutations([.setRuleEnabled(index: rule.cstIndex, enabled: enabled)])
    }

    /// Removes a compiled rule using its exact CST slot index so inert unsupported rules stay
    /// undisturbed (V001).
    @discardableResult
    public func removeRule(_ rule: ParsedRuleLine) async -> Bool {
        await applyMutations([.removeRule(index: rule.cstIndex)])
    }

    /// Swaps two editable profile rules by their CST slot indices while anchoring inert unsupported
    /// rules (`URL-REGEX`, `USER-AGENT`) and skipping read-only runtime `.sgmodule` overlay rows
    /// (`isModuleRule == true`) so base profile CST slots stay aligned (V001, V003).
    @discardableResult
    public func reorderCompiledRule(at index: Int, delta: Int) async -> Bool {
        let rules = compiledProfile?.rules ?? []
        guard rules.indices.contains(index), !rules[index].isModuleRule else {
            return false
        }
        let editableIndices = rules.indices.filter { !rules[$0].isModuleRule }
        guard let editablePos = editableIndices.firstIndex(of: index) else {
            return false
        }
        let targetEditablePos = editablePos + delta
        guard editableIndices.indices.contains(targetEditablePos) else {
            return false
        }
        let targetIndex = editableIndices[targetEditablePos]
        let editableRules = editableIndices.map { rules[$0] }
        let totalSlots = max(
            compiledProfile?.totalCstRules ?? editableRules.count,
            (editableRules.map(\.cstIndex).max().map { $0 + 1 }) ?? editableRules.count
        )
        let fromSlot = rules[index].cstIndex
        let toSlot = rules[targetIndex].cstIndex
        guard fromSlot >= 0, fromSlot < totalSlots, toSlot >= 0, toSlot < totalSlots else {
            return false
        }
        var perm = Array(0..<totalSlots)
        perm.swapAt(fromSlot, toSlot)
        return await applyMutations([.reorderRules(permutation: perm)])
    }

    // MARK: - Telegram MTProto Links & Surge Import Wizard

    public func refreshTelegramLinks(regenerateSecret: Bool, coverDomain: String?) async {
        do {
            let response = try await controlTransport.send(
                .getTelegramLinks(regenerateSecret: regenerateSecret, coverDomain: coverDomain)
            )
            switch response {
            case let .telegramLinks(payload):
                telegramLinks = payload
                lastError = nil
                if regenerateSecret {
                    await refreshCompiledProfile()
                    await refreshRawProfile(force: true)
                }
            case let .error(code, message):
                lastError = "Telegram links error (\(code.rawValue)): \(message)"
            default:
                break
            }
        } catch {
            lastError = error.localizedDescription
        }
    }

    public func regenerateTelegramSecret(coverDomain: String?) async {
        let trimmed = coverDomain?.trimmingCharacters(in: .whitespacesAndNewlines)
        let domain = (trimmed?.isEmpty == true) ? nil : trimmed
        await refreshTelegramLinks(regenerateSecret: true, coverDomain: domain)
    }

    public func previewSurgeImport(
        surgeConf: String,
        bautaTomls: [String: String],
        detachedFiles: [String: String] = [:]
    ) async {
        isBusy = true
        defer { isBusy = false }
        do {
            let response = try await controlTransport.send(
                .previewSurgeImport(
                    surgeConf: surgeConf,
                    bautaTomls: bautaTomls,
                    detachedFiles: detachedFiles
                )
            )
            switch response {
            case let .surgeImportPreview(preview):
                surgeImportPreview = preview
                lastError = nil
            case let .error(code, message):
                lastError = "Import preview failed (\(code.rawValue)): \(message)"
            default:
                break
            }
        } catch {
            lastError = error.localizedDescription
        }
    }

    @discardableResult
    public func applySurgeImport(
        profileName: String,
        surgeConf: String,
        bautaTomls: [String: String],
        detachedFiles: [String: String] = [:]
    ) async -> ImportReport? {
        isBusy = true
        defer { isBusy = false }
        do {
            let response = try await controlTransport.send(
                .applySurgeImport(
                    profileName: profileName,
                    surgeConf: surgeConf,
                    bautaTomls: bautaTomls,
                    detachedFiles: detachedFiles
                )
            )
            switch response {
            case let .surgeImportApplied(_, report):
                lastError = nil
                await refreshProfiles()
                await refreshDetachedConfigs()
                return report
            case let .error(code, message):
                lastError = "Import failed (\(code.rawValue)): \(message)"
                return nil
            default:
                return nil
            }
        } catch {
            lastError = error.localizedDescription
            return nil
        }
    }

    // MARK: - Profile Sanitize, Detached .dconf Files & System Doctor (V011)

    public func refreshDoctor() async {
        do {
            let response = try await controlTransport.send(.doctor)
            switch response {
            case let .doctor(report):
                doctorReport = report
                lastError = nil
            case let .error(code, message):
                lastError = "Doctor failed (\(code.rawValue)): \(message)"
            default:
                break
            }
        } catch {
            lastError = error.localizedDescription
        }
    }

    @discardableResult
    public func sanitizeProfile(name: String? = nil) async -> SanitizeSummary? {
        isBusy = true
        defer { isBusy = false }
        do {
            let response = try await controlTransport.send(.sanitizeProfile(name: name))
            switch response {
            case let .profileSanitized(_, summary):
                lastError = nil
                await refreshCompiledProfile()
                await refreshRawProfile(force: true)
                await refreshProfiles()
                await refreshPolicies()
                await refreshDetachedConfigs()
                return summary
            case let .error(code, message):
                lastError = "Sanitize failed (\(code.rawValue)): \(message)"
                return nil
            default:
                return nil
            }
        } catch {
            lastError = error.localizedDescription
            return nil
        }
    }

    public func refreshDetachedConfigs(silent: Bool = false) async {
        do {
            let response = try await controlTransport.send(.listDetachedConfigs)
            switch response {
            case let .detachedConfigs(items):
                detachedConfigs = items
                if !silent { lastError = nil }
            case let .error(code, message):
                let msg = "Detached configs failed (\(code.rawValue)): \(message)"
                if silent { connectionError = msg } else { lastError = msg }
            default:
                break
            }
        } catch {
            if isDisconnectError(error) { daemonReachable = false }
            if silent { connectionError = error.localizedDescription } else { lastError = error.localizedDescription }
        }
    }

    public func loadDetachedConfig(filename: String) async -> String? {
        do {
            let response = try await controlTransport.send(.getDetachedConfig(filename: filename))
            switch response {
            case let .detachedConfig(_, content):
                lastError = nil
                return content
            case let .error(code, message):
                lastError = "Read \(filename) failed (\(code.rawValue)): \(message)"
                return nil
            default:
                return nil
            }
        } catch {
            lastError = error.localizedDescription
            return nil
        }
    }

    @discardableResult
    public func saveDetachedConfig(filename: String, content: String) async -> Bool {
        isBusy = true
        defer { isBusy = false }
        do {
            let response = try await controlTransport.send(
                .saveDetachedConfig(filename: filename, content: content)
            )
            switch response {
            case let .compiledProfile(view):
                compiledProfile = view
                lastError = nil
                await refreshDetachedConfigs()
                await refreshPolicies()
                return true
            case .ok:
                lastError = nil
                await refreshCompiledProfile()
                await refreshDetachedConfigs()
                await refreshPolicies()
                return true
            case let .error(code, message):
                lastError = "Save \(filename) failed (\(code.rawValue)): \(message)"
                return false
            default:
                return false
            }
        } catch {
            lastError = error.localizedDescription
            return false
        }
    }

    @discardableResult
    public func deleteDetachedConfig(filename: String) async -> Bool {
        isBusy = true
        defer { isBusy = false }
        do {
            let response = try await controlTransport.send(
                .deleteDetachedConfig(filename: filename)
            )
            switch response {
            case let .detachedConfigs(items):
                detachedConfigs = items
                lastError = nil
                return true
            case .ok:
                lastError = nil
                await refreshDetachedConfigs()
                return true
            case let .error(code, message):
                lastError = "Delete \(filename) failed (\(code.rawValue)): \(message)"
                return false
            default:
                return false
            }
        } catch {
            lastError = error.localizedDescription
            return false
        }
    }

    // MARK: - External Resources & Remote Module Refresh

    public func refreshExternalResources(name: String? = nil, fetchRemote: Bool = true) async {
        do {
            let request: ControlRequest = fetchRemote
                ? .refreshExternalResources(name: name)
                : .listExternalResources
            let response = try await controlTransport.send(request)
            switch response {
            case let .externalResources(items):
                externalResources = items
                lastError = nil
                if fetchRemote {
                    await refreshModules()
                    await refreshPolicies()
                    await refreshCompiledProfile()
                }
            case let .error(code, message):
                lastError = "External resources error (\(code.rawValue)): \(message)"
            default:
                break
            }
        } catch {
            lastError = error.localizedDescription
        }
    }

    /// Refreshes one remote HTTP(S) `.sgmodule` (when `id` is provided) or all remote modules
    /// (when `id` is `nil`) via the daemon's conditional ETag fetcher and reloads `store.modules`
    /// (`V011`).
    @discardableResult
    public func refreshRemoteModules(id: String? = nil) async -> Bool {
        isBusy = true
        defer { isBusy = false }
        do {
            let response = try await controlTransport.send(.refreshExternalResources(name: id))
            switch response {
            case let .externalResources(items):
                externalResources = items
                lastError = nil
                await refreshModules()
                await refreshCompiledProfile()
                await refreshPolicies()
                return true
            case let .error(code, message):
                lastError = "Module refresh failed (\(code.rawValue)): \(message)"
                return false
            default:
                return false
            }
        } catch {
            lastError = error.localizedDescription
            return false
        }
    }

    // MARK: - Diagnostics Bench & Incremental Logs

    public func runDryRunRule(
        host: String,
        port: UInt16,
        protocolKind: TransportProtocol,
        processName: String?,
        inboundPort: UInt16?
    ) async {
        let trimmedProcess = processName?.trimmingCharacters(in: .whitespacesAndNewlines)
        let proc = (trimmedProcess?.isEmpty == true) ? nil : trimmedProcess
        do {
            let response = try await controlTransport.send(
                .dryRunRule(
                    host: host.trimmingCharacters(in: .whitespacesAndNewlines),
                    port: port,
                    protocolKind: protocolKind,
                    processName: proc,
                    inboundPort: inboundPort
                )
            )
            switch response {
            case let .dryRunRule(result):
                dryRunResult = result
                lastError = nil
            case let .error(code, message):
                lastError = "Dry-run failed (\(code.rawValue)): \(message)"
            default:
                break
            }
        } catch {
            lastError = error.localizedDescription
        }
    }

    public func runDnsProbe(domain: String, recordType: String) async {
        do {
            let response = try await controlTransport.send(
                .probeDns(
                    domain: domain.trimmingCharacters(in: .whitespacesAndNewlines),
                    recordType: recordType.uppercased()
                )
            )
            switch response {
            case let .dnsProbe(result):
                dnsProbeResult = result
                lastError = nil
            case let .error(code, message):
                lastError = "DNS probe failed (\(code.rawValue)): \(message)"
            default:
                break
            }
        } catch {
            lastError = error.localizedDescription
        }
    }

    /// Queries redacted logs incrementally using the `after_seq` cursor unless `reset == true`.
    public func refreshLogs(reset: Bool = false, limit: Int = 200, silent: Bool = false) async {
        if reset {
            logGeneration &+= 1
            logs = []
            logCursorSeq = nil
        }
        // Capture generation so older in-flight queries cannot append rows after a filter reset.
        let gen = logGeneration
        let sub = logSubsystemFilter.trimmingCharacters(in: .whitespacesAndNewlines)
        do {
            let response = try await controlTransport.send(
                .queryLogs(
                    minLevel: logLevelFilter?.rawValue,
                    subsystem: sub.isEmpty ? nil : sub,
                    afterSeq: logCursorSeq,
                    limit: limit
                )
            )
            guard gen == logGeneration else { return }
            switch response {
            case let .logs(entries):
                if !entries.isEmpty {
                    let existing = Set(logs.map(\.seq))
                    let fresh = entries.filter { !existing.contains($0.seq) }
                    logs.append(contentsOf: fresh)
                    if logs.count > Self.maxRetainedLogs {
                        logs.removeFirst(logs.count - Self.maxRetainedLogs)
                    }
                    if let maxSeq = entries.map(\.seq).max() {
                        logCursorSeq = max(logCursorSeq ?? 0, maxSeq)
                    }
                }
                if !silent { lastError = nil }
            case let .error(code, message):
                let msg = "Log query failed (\(code.rawValue)): \(message)"
                if silent { connectionError = msg } else { lastError = msg }
            default:
                break
            }
        } catch {
            guard gen == logGeneration else { return }
            if isDisconnectError(error) {
                daemonReachable = false
            }
            if silent {
                connectionError = error.localizedDescription
            } else {
                lastError = error.localizedDescription
            }
        }
    }

    /// Exports a pretty-printed, secret-redacted JSON diagnostics bundle from `velumd`.
    public func exportDiagnosticsJSON() async -> String? {
        do {
            let response = try await controlTransport.send(.exportDiagnosticsBundle)
            switch response {
            case let .diagnosticsBundle(bundle):
                let encoder = JSONEncoder()
                encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
                let data = try encoder.encode(bundle)
                lastError = nil
                return String(data: data, encoding: .utf8)
            case let .error(code, message):
                lastError = "Export failed (\(code.rawValue)): \(message)"
                return nil
            default:
                return nil
            }
        } catch {
            lastError = error.localizedDescription
            return nil
        }
    }

    // MARK: - Private Helpers

    /// Background poll helper for connections so menu bar Top Clients, Activity, and Process
    /// stay warm without clobbering user-visible `lastError` when the daemon is offline.
    private func pollConnectionsSilently() async {
        do {
            let response = try await controlTransport.send(
                .listConnections(filter: ConnectionFilter(activeOnly: false))
            )
            if case let .connections(rows) = response {
                ingestConnectionRows(rows, forceApplyToTable: false)
            }
        } catch {
            if isDisconnectError(error) {
                daemonReachable = false
            }
        }
    }

    /// Background poll helper for runtime modules so the menu bar Modules submenu stays warm.
    private func pollModulesSilently() async {
        do {
            let response = try await controlTransport.send(.listModules)
            if case let .modules(list) = response {
                modules = list
            }
        } catch {
            if isDisconnectError(error) {
                daemonReachable = false
            }
        }
    }

    /// Returns `true` only for hard socket disconnects (`connectFailed`, `unexpectedEOF`, or
    /// `EPIPE`/`ECONNRESET`), preventing slow-RPC read timeouts from marking `velumd` offline.
    private func isDisconnectError(_ error: Error) -> Bool {
        guard let transportError = error as? VelumTransportError else {
            return false
        }
        switch transportError {
        case .connectFailed, .unexpectedEOF:
            return true
        case let .ioFailed(code, _):
            return code == EPIPE || code == ECONNRESET
        default:
            return false
        }
    }

    /// Updates live per-flow and per-process `B/s` deltas from `rows` using a monotonic clock and
    /// preserves `connections` unchanged while `isRequestsPaused` is active (`V008`).
    public func ingestConnectionRows(
        _ rows: [ConnectionSnapshot],
        forceApplyToTable: Bool = false,
        now: ContinuousClock.Instant = ContinuousClock.now
    ) {
        let elapsedSecs: Double = {
            guard let prev = previousFlowSampleInstant else { return 0 }
            let dur = prev.duration(to: now)
            let raw = Double(dur.components.seconds) + Double(dur.components.attoseconds) * 1e-18
            return raw
        }()

        let isFirstSample = previousFlowSampleInstant == nil
        let canComputeRates = !isFirstSample && elapsedSecs >= 0.2

        if isFirstSample || canComputeRates {
            var nextCounters: [UInt64: PreviousFlowCounters] = [:]
            nextCounters.reserveCapacity(rows.count)
            var nextFlowRates: [UInt64: FlowRateSample] = [:]
            var nextProcessRates: [String: (tx: UInt64, rx: UInt64)] = [:]

            for row in rows {
                nextCounters[row.flowId] = PreviousFlowCounters(
                    txBytes: row.txBytes,
                    rxBytes: row.rxBytes
                )
                let sample: FlowRateSample
                if canComputeRates,
                   row.active,
                   let prev = previousFlowCounters[row.flowId]
                {
                    let dTx = row.txBytes >= prev.txBytes ? row.txBytes - prev.txBytes : 0
                    let dRx = row.rxBytes >= prev.rxBytes ? row.rxBytes - prev.rxBytes : 0
                    let txRate = UInt64(Double(dTx) / elapsedSecs)
                    let rxRate = UInt64(Double(dRx) / elapsedSecs)
                    sample = FlowRateSample(txBps: txRate, rxBps: rxRate)
                } else {
                    sample = FlowRateSample()
                }
                nextFlowRates[row.flowId] = sample

                let procKey = row.clientDisplayName
                let cur = nextProcessRates[procKey] ?? (0, 0)
                nextProcessRates[procKey] = (cur.tx &+ sample.txBps, cur.rx &+ sample.rxBps)
            }

            previousFlowCounters = nextCounters
            previousFlowSampleInstant = now
            flowRates = nextFlowRates
            processRates = nextProcessRates.mapValues { FlowRateSample(txBps: $0.tx, rxBps: $0.rx) }
        }

        if isRequestsPaused && !forceApplyToTable {
            pausedConnectionsBuffer = rows
        } else {
            connections = rows
            pausedConnectionsBuffer = nil
            if let selectedFlowId, !rows.contains(where: { $0.flowId == selectedFlowId }) {
                self.selectedFlowId = nil
            }
        }
    }

    @discardableResult
    private func performControlMutation(_ request: ControlRequest) async -> Bool {
        do {
            let response = try await controlTransport.send(request)
            switch response {
            case .ok:
                lastError = nil
                return true
            case let .error(code, message):
                lastError = "Request failed (\(code.rawValue)): \(message)"
                return false
            default:
                return true
            }
        } catch {
            if isDisconnectError(error) {
                daemonReachable = false
            }
            lastError = error.localizedDescription
            return false
        }
    }

    // MARK: - V009 Policy-Avoid, Smart Decisions, Active Diagnostics, GeoIP, PCAP & Performance

    public func refreshAvoidedPolicies() async {
        do {
            let response = try await controlTransport.send(.listAvoidedPolicies)
            switch response {
            case let .avoidedPolicies(list):
                avoidedPolicies = list
                lastError = nil
            case let .error(code, message):
                lastError = "Failed to load avoided policies (\(code.rawValue)): \(message)"
            default:
                break
            }
        } catch {
            lastError = error.localizedDescription
        }
    }

    public func setPolicyAvoided(policy: String, avoided: Bool) async {
        do {
            let response = try await controlTransport.send(
                .setPolicyAvoided(policy: policy, avoided: avoided)
            )
            switch response {
            case let .avoidedPolicies(list):
                avoidedPolicies = list
                lastError = nil
                await refreshPolicies()
            case let .error(code, message):
                lastError = "Failed to update policy-avoid (\(code.rawValue)): \(message)"
            default:
                break
            }
        } catch {
            lastError = error.localizedDescription
        }
    }

    public func clearAvoidedPolicies() async {
        do {
            let response = try await controlTransport.send(.clearAvoidedPolicies)
            switch response {
            case let .avoidedPolicies(list):
                avoidedPolicies = list
                lastError = nil
                await refreshPolicies()
            case let .error(code, message):
                lastError = "Failed to clear avoided policies (\(code.rawValue)): \(message)"
            default:
                break
            }
        } catch {
            lastError = error.localizedDescription
        }
    }

    public func refreshSmartDecisions(group: String? = nil, limit: Int = 100) async {
        do {
            let response = try await controlTransport.send(
                .listSmartDecisions(group: group, limit: limit)
            )
            switch response {
            case let .smartDecisions(entries):
                smartDecisions = entries
                lastError = nil
            case let .error(code, message):
                lastError = "Failed to load Smart decisions (\(code.rawValue)): \(message)"
            default:
                break
            }
        } catch {
            lastError = error.localizedDescription
        }
    }

    @discardableResult
    public func diagnosePolicy(
        _ policy: String,
        traceUrl: String? = nil,
        stunServer: String? = nil
    ) async -> PolicyDiagnosticsReport? {
        isDiagnosingPolicy = true
        defer { isDiagnosingPolicy = false }
        do {
            let response = try await controlTransport.send(
                .diagnosePolicy(policy: policy, traceUrl: traceUrl, stunServer: stunServer)
            )
            switch response {
            case let .policyDiagnostics(report):
                policyDiagnostics = report
                lastError = nil
                return report
            case let .error(code, message):
                lastError = "Policy diagnostics failed (\(code.rawValue)): \(message)"
                return nil
            default:
                return nil
            }
        } catch {
            lastError = error.localizedDescription
            return nil
        }
    }

    @discardableResult
    public func lookupGeoIp(_ ip: String) async -> GeoIpLookupView? {
        let trimmed = ip.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }
        do {
            let response = try await controlTransport.send(.lookupGeoIp(ip: trimmed))
            switch response {
            case let .geoIpLookup(view):
                geoIpLookupResult = view
                lastError = nil
                return view
            case let .error(code, message):
                lastError = "GeoIP lookup failed (\(code.rawValue)): \(message)"
                return nil
            default:
                return nil
            }
        } catch {
            lastError = error.localizedDescription
            return nil
        }
    }

    public func refreshPcapStatus(silent: Bool = false) async {
        do {
            let response = try await controlTransport.send(.getPcapStatus)
            switch response {
            case let .pcapStatus(status):
                pcapStatus = status
            case let .error(code, message):
                let msg = "PCAP status failed (\(code.rawValue)): \(message)"
                if silent { connectionError = msg } else { lastError = msg }
            default:
                break
            }
        } catch {
            if isDisconnectError(error) {
                daemonReachable = false
            }
            if silent { connectionError = error.localizedDescription }
        }
    }

    public func startPcapCapture(
        maxBytes: UInt64? = 8 * 1024 * 1024,
        maxPackets: UInt64? = 10_000,
        durationSecs: UInt32? = 60
    ) async {
        do {
            let response = try await controlTransport.send(
                .startPcapCapture(
                    maxBytes: maxBytes,
                    maxPackets: maxPackets,
                    durationSecs: durationSecs
                )
            )
            switch response {
            case let .pcapStatus(status):
                pcapStatus = status
                lastError = nil
            case let .error(code, message):
                lastError = "PCAP start failed (\(code.rawValue)): \(message)"
            default:
                break
            }
        } catch {
            lastError = error.localizedDescription
        }
    }

    public func stopPcapCapture() async {
        do {
            let response = try await controlTransport.send(.stopPcapCapture)
            switch response {
            case let .pcapStatus(status):
                pcapStatus = status
                lastError = nil
            case let .error(code, message):
                lastError = "PCAP stop failed (\(code.rawValue)): \(message)"
            default:
                break
            }
        } catch {
            lastError = error.localizedDescription
        }
    }

    public func refreshEnginePerformance(silent: Bool = false) async {
        do {
            let response = try await controlTransport.send(.getEnginePerformance)
            switch response {
            case let .enginePerformance(report):
                enginePerformance = report
            case let .error(code, message):
                let msg = "Engine performance query failed (\(code.rawValue)): \(message)"
                if silent { connectionError = msg } else { lastError = msg }
            default:
                break
            }
        } catch {
            if isDisconnectError(error) {
                daemonReachable = false
            }
            if silent { connectionError = error.localizedDescription }
        }
    }

    // MARK: - V010 Persistent Traffic Statistics

    public func refreshTrafficStats(period: TrafficStatPeriod? = nil, silent: Bool = false) async {
        let targetPeriod = period ?? selectedTrafficPeriod
        selectedTrafficPeriod = targetPeriod
        do {
            let response = try await controlTransport.send(.getTrafficStats(period: targetPeriod))
            switch response {
            case let .trafficStats(report):
                trafficStats = report
                if !silent { lastError = nil }
            case let .error(code, message):
                let msg = "Failed to load traffic statistics (\(code.rawValue)): \(message)"
                if silent { connectionError = msg } else { lastError = msg }
            default:
                break
            }
        } catch {
            if isDisconnectError(error) {
                daemonReachable = false
            }
            if silent { connectionError = error.localizedDescription }
        }
    }

    public func resetTrafficStats() async {
        do {
            let response = try await controlTransport.send(.resetTrafficStats)
            switch response {
            case let .trafficStats(report):
                trafficStats = report
                lastError = nil
            case let .error(code, message):
                lastError = "Failed to reset traffic statistics (\(code.rawValue)): \(message)"
            default:
                break
            }
        } catch {
            lastError = error.localizedDescription
        }
    }
}
