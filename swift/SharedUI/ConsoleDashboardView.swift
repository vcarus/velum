#if canImport(SwiftUI)
#if os(macOS)
import AppKit
#endif
import SwiftUI

/// Pure real-time `Activity` console (`Cmd+1`) pairing two takeover cards (`System Proxy` and
/// `Enhanced Mode`), a unified `Throughput + Connectivity` hero card with exact `HH:mm:ss`
/// click-to-pin waveform focus, and a live `Active Session Activity` split band (`V008`, `V011`).
public struct ConsoleDashboardView: View {
    @Bindable public var store: VelumStore
    @Bindable public var navigation: VelumNavigationState

    private enum LiveRankingTab: String, CaseIterable, Identifiable {
        case clients = "Clients"
        case hosts = "Hosts"
        case policies = "Policies"

        var id: String { rawValue }
    }

    private struct LiveRankingRow: Identifiable {
        let name: String
        let path: String?
        let liveBps: UInt64
        let activeFlows: Int
        let totalFlows: Int
        let totalBytes: UInt64
        var id: String { name }
    }

    @State private var preferences = VelumPreferences.shared
    @State private var rankingTab: LiveRankingTab = .clients
    @State private var isBenchmarking: Bool = false
    @State private var copiedShellBanner: Bool = false

    public init(store: VelumStore, navigation: VelumNavigationState) {
        self.store = store
        self.navigation = navigation
    }

    private var visibleGroups: [ProxyGroupCard] {
        store.policies.groups.filter { !$0.hidden }
    }

    private var primaryGroup: ProxyGroupCard? {
        if store.activeOutboundMode == .global,
           let target = store.activeGlobalPolicy,
           let grp = visibleGroups.first(where: { $0.name == target })
        {
            return grp
        }
        return visibleGroups.first
    }

    private var isCaptiveBypassActive: Bool {
        if case .captivePortalBypass = store.effectiveLockdownState {
            return true
        }
        return false
    }

    public var body: some View {
        VStack(spacing: 12) {
            statusCardsRow
            unifiedHeroCard
                .frame(height: 204)
            liveSessionBand
                .frame(maxWidth: .infinity, maxHeight: .infinity)
        }
        .padding(16)
        .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .top)
        .velumCanvasBackground()
        .task {
            await store.refreshOverview()
            await store.refreshPolicies()
            if store.connections.isEmpty {
                await store.refreshConnections(filter: ConnectionFilter(activeOnly: false))
            }
        }
    }

    // MARK: - Row 1: Two Equal Takeover Status Cards

    private var statusCardsRow: some View {
        HStack(spacing: 12) {
            systemProxyCard
            enhancedModeCard
        }
    }

    private var systemProxyCard: some View {
        let sysEnabled = store.overview?.systemProxyEnabled ?? false
        return HStack(spacing: 10) {
            ZStack {
                RoundedRectangle(cornerRadius: 8, style: .continuous)
                    .fill(sysEnabled ? Color.accentColor.opacity(0.14) : Color.primary.opacity(0.06))
                    .frame(width: 34, height: 34)
                Image(systemName: "network")
                    .font(.system(size: 15, weight: .semibold))
                    .foregroundStyle(sysEnabled ? Color.accentColor : Color.secondary)
            }

            VStack(alignment: .leading, spacing: 2) {
                Text("System Proxy")
                    .font(.system(size: 13.5, weight: .semibold))
                    .foregroundStyle(.primary)
                    .lineLimit(1)
                    .fixedSize(horizontal: true, vertical: false)
                Text(store.primaryHttpListen)
                    .font(.system(size: 11.5).monospaced())
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
                    .fixedSize(horizontal: true, vertical: false)
                    #if !os(tvOS)
                    .help(store.primaryHttpListen)
                    #endif
            }

            Spacer(minLength: 6)

            #if os(macOS)
            Button(copiedShellBanner ? "Copied" : "Copy Shell") {
                NSPasteboard.general.clearContents()
                NSPasteboard.general.setString(store.shellExportCommand, forType: .string)
                copiedShellBanner = true
                Task {
                    try? await Task.sleep(for: .seconds(1.5))
                    copiedShellBanner = false
                }
            }
            .buttonStyle(.bordered)
            .controlSize(.small)
            .fixedSize(horizontal: true, vertical: false)
            .help(store.shellExportCommand)
            #endif

            Toggle(
                "System Proxy",
                isOn: Binding(
                    get: { sysEnabled },
                    set: { next in Task { await store.setSystemProxy(next) } }
                )
            )
            .toggleStyle(.switch)
            .labelsHidden()
        }
        .frame(maxWidth: .infinity)
        .velumPane(padding: 12)
    }

    private var enhancedModeCard: some View {
        let ov = store.overview
        let enhEnabled = ov?.enhancedModeEnabled ?? false
        let utunSummary: String = {
            if let utun = ov?.utunInterface, !utun.isEmpty {
                let mtuSuffix = ov?.utunMtu.map { " \u{00B7} MTU \($0)" } ?? ""
                return "\(utun)\(mtuSuffix)"
            }
            return enhEnabled ? "Virtual interface active" : "Virtual interface inactive"
        }()

        return HStack(spacing: 10) {
            ZStack {
                RoundedRectangle(cornerRadius: 8, style: .continuous)
                    .fill(enhEnabled ? Color.green.opacity(0.14) : Color.primary.opacity(0.06))
                    .frame(width: 34, height: 34)
                Image(systemName: "shield.lefthalf.filled")
                    .font(.system(size: 15, weight: .semibold))
                    .foregroundStyle(enhEnabled ? Color.green : Color.secondary)
            }

            VStack(alignment: .leading, spacing: 3) {
                HStack(spacing: 6) {
                    Text("Enhanced Mode")
                        .font(.system(size: 13.5, weight: .semibold))
                        .foregroundStyle(.primary)
                        .lineLimit(1)
                        .fixedSize(horizontal: true, vertical: false)
                    LockdownBadgeView(state: store.effectiveLockdownState)
                }
                Text(utunSummary)
                    .font(.system(size: 11.5).monospaced())
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
                    .fixedSize(horizontal: true, vertical: false)
                    #if !os(tvOS)
                    .help(utunSummary)
                    #endif
            }

            Spacer(minLength: 6)

            if enhEnabled || isCaptiveBypassActive {
                Button(isCaptiveBypassActive ? "End Bypass" : "Wi-Fi Bypass") {
                    Task {
                        if isCaptiveBypassActive {
                            await store.setLockdown(true)
                        } else {
                            await store.triggerCaptiveBypass(durationSecs: 300)
                        }
                    }
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
                .fixedSize(horizontal: true, vertical: false)
            }

            Toggle(
                "Enhanced Mode",
                isOn: Binding(
                    get: { enhEnabled },
                    set: { next in Task { await store.setEnhancedMode(next) } }
                )
            )
            .toggleStyle(.switch)
            .labelsHidden()
        }
        .frame(maxWidth: .infinity)
        .velumPane(padding: 12)
    }

    // MARK: - Row 2: Unified Real-Time Throughput + Outbound Mode & Connectivity Hero Card

    private var unifiedHeroCard: some View {
        GeometryReader { geo in
            let innerWidth = max(geo.size.width - 28, 320)
            let leftWidth = max(innerWidth * 0.64 - 12, 240)
            let rightWidth = max(innerWidth - leftWidth - 25, 190)

            HStack(spacing: 12) {
                waveformSection
                    .frame(width: leftWidth, height: max(geo.size.height - 28, 120))
                Divider()
                connectivitySection
                    .frame(width: rightWidth, height: max(geo.size.height - 28, 120))
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)
            .velumPane(padding: 14)
        }
    }

    private var waveformSection: some View {
        let ov = store.overview
        let downSamples = ov?.sparklineDownBps ?? []
        let upSamples = ov?.sparklineUpBps ?? []
        let downPeak = downSamples.max() ?? 0
        let upPeak = upSamples.max() ?? 0
        let uploadCoral = Color(.sRGB, red: 0.96, green: 0.36, blue: 0.24, opacity: 1.0)

        return VStack(alignment: .leading, spacing: 8) {
            HStack(alignment: .firstTextBaseline, spacing: 14) {
                // Keep a stable minimum width on the Download rate cluster so Upload never jitters
                // horizontally as byte units change (`B/s` <-> `MB/s`) (`V011`).
                HStack(alignment: .firstTextBaseline, spacing: 5) {
                    Text("\u{2193}")
                        .font(.system(size: 15, weight: .bold))
                        .foregroundStyle(.blue)
                    Text(VelumFormatters.rate(ov?.downloadBps ?? 0))
                        .font(.system(size: 20, weight: .semibold).monospacedDigit())
                        .foregroundStyle(.primary)
                        .lineLimit(1)
                    Text("Peak \(VelumFormatters.compactRate(downPeak))")
                        .font(.system(size: 11).monospacedDigit())
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                }
                .frame(minWidth: 196, alignment: .leading)

                HStack(alignment: .firstTextBaseline, spacing: 5) {
                    Text("\u{2191}")
                        .font(.system(size: 15, weight: .bold))
                        .foregroundStyle(uploadCoral)
                    Text(VelumFormatters.rate(ov?.uploadBps ?? 0))
                        .font(.system(size: 20, weight: .semibold).monospacedDigit())
                        .foregroundStyle(.primary)
                        .lineLimit(1)
                    Text("Peak \(VelumFormatters.compactRate(upPeak))")
                        .font(.system(size: 11).monospacedDigit())
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                }

                Spacer(minLength: 4)
            }
            .lineLimit(1)
            .minimumScaleFactor(0.85)

            MonotoneWaveformCanvas(
                uploadSamples: upSamples,
                downloadSamples: downSamples,
                latestSampleSeq: ov?.sparklineSampleSeq ?? 0,
                latestSampleUnixSecs: ov?.sparklineLatestUnixSecs ?? 0,
                uploadColor: uploadCoral,
                downloadColor: .blue
            )
            .frame(maxWidth: .infinity, maxHeight: .infinity)
        }
    }

    /// Resolves the transitive selected leaf member for nested `[Proxy Group]` chains so `Active
    /// Policy` displays the actual measured leaf RTT instead of `--` (`V011`).
    private func resolveTransitiveSelectedMember(
        in group: ProxyGroupCard
    ) -> (displayName: String, member: GroupMemberStatus?) {
        let groupsByName = Dictionary(
            uniqueKeysWithValues: store.policies.groups.map { ($0.name, $0) }
        )
        var visited: Set<String> = [group.name]
        var currentGroup = group
        var displayName = group.selected ?? group.name

        for _ in 0..<8 {
            guard let sel = currentGroup.selected else { return (displayName, nil) }
            displayName = sel
            let directMember = currentGroup.members.first(where: { $0.name == sel })
            if let directMember,
               directMember.tcpRttMs != nil || directMember.lastProbeFailed || directMember.inCooldown
            {
                return (displayName, directMember)
            }
            if let nested = groupsByName[sel], visited.insert(nested.name).inserted {
                currentGroup = nested
                continue
            }
            return (displayName, directMember)
        }
        return (displayName, nil)
    }

    private var connectivitySection: some View {
        let ov = store.overview
        let proxyDomain = VelumLatencyClassifier.Domain.proxyBenchmark(
            goodMs: preferences.proxyGoodRttMs,
            warnMs: preferences.proxyWarnRttMs
        )
        let resolvedPrimary: (displayName: String, member: GroupMemberStatus?)? = primaryGroup.map {
            resolveTransitiveSelectedMember(in: $0)
        }
        let activeMember = resolvedPrimary?.member
        let activeState = VelumLatencyClassifier.classify(
            rttMs: activeMember?.tcpRttMs,
            failed: activeMember?.lastProbeFailed ?? false,
            inCooldown: activeMember?.inCooldown ?? false,
            isProbing: isBenchmarking,
            domain: proxyDomain
        )
        let tier1State = VelumLatencyClassifier.classify(
            rttMs: ov?.tier1DnsRttMs,
            domain: .connectivityQuality
        )
        let tier2State = VelumLatencyClassifier.classify(
            rttMs: ov?.tier2DnsRttMs,
            domain: proxyDomain
        )

        return VStack(alignment: .leading, spacing: 10) {
            VStack(alignment: .leading, spacing: 6) {
                VelumSectionEyebrow("Outbound Mode")

                Picker(
                    "Outbound Mode",
                    selection: Binding(
                        get: { store.activeOutboundMode },
                        set: { mode in Task { await store.setOutboundMode(mode) } }
                    )
                ) {
                    Text("Direct").tag(OutboundMode.direct)
                    Text("Rule").tag(OutboundMode.rule)
                    Text("Global").tag(OutboundMode.global)
                }
                .pickerStyle(.segmented)
                .labelsHidden()
                .controlSize(.small)
            }

            Divider()

            VStack(spacing: 8) {
                switch store.activeOutboundMode {
                case .direct:
                    HStack {
                        Text("Active Route")
                            .font(.system(size: 12))
                            .foregroundStyle(.secondary)
                            .lineLimit(1)
                        Spacer(minLength: 4)
                        CapabilityChip("DIRECT", tint: .teal)
                    }
                case .global:
                    HStack {
                        Text("Global Proxy")
                            .font(.system(size: 12))
                            .foregroundStyle(.secondary)
                            .lineLimit(1)
                        Spacer(minLength: 4)
                        Menu {
                            ForEach(store.globalPolicyCandidates, id: \.self) { candidate in
                                Button {
                                    Task {
                                        await store.setOutboundMode(
                                            .global,
                                            globalPolicy: candidate
                                        )
                                    }
                                } label: {
                                    if candidate == (store.activeGlobalPolicy ?? "DIRECT") {
                                        Label(candidate, systemImage: "checkmark")
                                    } else {
                                        Text(candidate)
                                    }
                                }
                            }
                        } label: {
                            Text(store.activeGlobalPolicy ?? "DIRECT")
                                .font(.caption.weight(.medium))
                                .lineLimit(1)
                        }
                        .controlSize(.small)
                        .fixedSize(horizontal: true, vertical: false)
                    }
                case .rule:
                    let activePolicyTitle = resolvedPrimary.map {
                        "Active Policy (\($0.displayName))"
                    } ?? "Active Policy"
                    HStack {
                        Text(activePolicyTitle)
                            .font(.system(size: 12))
                            .foregroundStyle(.secondary)
                            .lineLimit(1)
                            .truncationMode(.middle)
                            #if !os(tvOS)
                            .help(activePolicyTitle)
                            #endif
                        Spacer(minLength: 4)
                        VelumLatencyPillView(state: activeState, untestedPlaceholder: "--")
                        Button(isBenchmarking ? "..." : "Test") {
                            runPrimaryBenchmark()
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.mini)
                        .fixedSize(horizontal: true, vertical: false)
                        .disabled(isBenchmarking || primaryGroup == nil)
                    }
                }

                healthRow(title: "Connectivity (DoQ)", state: tier1State)
                healthRow(title: "Rule DNS", state: tier2State)
            }

            Spacer(minLength: 0)
        }
    }

    private func healthRow(title: String, state: VelumLatencyClassifier.BadgeState) -> some View {
        HStack(spacing: 6) {
            Text(title)
                .font(.caption)
                .foregroundStyle(.secondary)
                .lineLimit(1)
                .truncationMode(.middle)
            Spacer()
            VelumLatencyPillView(state: state, untestedPlaceholder: "--")
        }
    }

    private func runPrimaryBenchmark() {
        guard let group = primaryGroup else { return }
        isBenchmarking = true
        Task {
            defer { isBenchmarking = false }
            _ = await store.testGroupLatency(group: group.name, udp: false)
        }
    }

    // MARK: - Row 3: Live Active Session Activity Band (~34% Overview / ~66% Scrollable Ranking)

    private var liveSessionBand: some View {
        GeometryReader { geo in
            let availWidth = max(geo.size.width - 12, 480)
            let leftWidth = min(max(availWidth * 0.34, 260), 340)

            HStack(alignment: .top, spacing: 12) {
                liveSessionOverviewCard
                    .frame(width: leftWidth, height: geo.size.height)
                liveActiveRankingCard
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
            }
        }
    }

    private var liveSessionOverviewCard: some View {
        let ov = store.overview
        let totals = ov?.trafficTotals ?? TrafficTotals()
        let directBytes = totals.directTx &+ totals.directRx
        let proxyBytes = totals.proxyTx &+ totals.proxyRx
        let totalBytes = directBytes &+ proxyBytes
        let uploadBytes = totals.directTx &+ totals.proxyTx
        let downloadBytes = totals.directRx &+ totals.proxyRx
        let proxyRatio = totalBytes > 0 ? Double(proxyBytes) / Double(totalBytes) : 0.0
        let activeTcp = ov?.activeTcpFlows ?? 0
        let activeUdp = ov?.activeUdpFlows ?? 0

        return VStack(alignment: .leading, spacing: 12) {
            HStack {
                VelumSectionEyebrow("Live Session Overview")
                Spacer()
                if let uptime = ov?.uptimeSecs {
                    Text("Up \(VelumFormatters.duration(uptime))")
                        .font(.caption2.monospacedDigit())
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                }
            }

            VStack(alignment: .leading, spacing: 6) {
                HStack(alignment: .firstTextBaseline) {
                    Text(VelumFormatters.bytes(totalBytes))
                        .font(.system(size: 20, weight: .semibold).monospacedDigit())
                    Spacer()
                    Text("Proxy \(Int(round(proxyRatio * 100)))%")
                        .font(.caption.monospacedDigit())
                        .foregroundStyle(.secondary)
                }

                GeometryReader { geo in
                    HStack(spacing: 1) {
                        if totalBytes == 0 {
                            Rectangle()
                                .fill(Color.primary.opacity(0.10))
                                .frame(maxWidth: .infinity)
                        } else {
                            if proxyBytes > 0 {
                                Rectangle()
                                    .fill(Color.accentColor)
                                    .frame(width: geo.size.width * CGFloat(proxyRatio))
                            }
                            if directBytes > 0 {
                                Rectangle()
                                    .fill(Color.teal.opacity(0.75))
                                    .frame(maxWidth: .infinity)
                            }
                        }
                    }
                    .clipShape(Capsule())
                }
                .frame(height: 6)

                HStack {
                    Text("PROXY \(VelumFormatters.bytes(proxyBytes))")
                        .font(.system(size: 10.5).monospacedDigit())
                        .foregroundStyle(.secondary)
                    Spacer()
                    Text("DIRECT \(VelumFormatters.bytes(directBytes))")
                        .font(.system(size: 10.5).monospacedDigit())
                        .foregroundStyle(.secondary)
                }
            }

            LazyVGrid(
                columns: [
                    GridItem(.flexible(), spacing: 8),
                    GridItem(.flexible(), spacing: 8),
                ],
                spacing: 8
            ) {
                metricCell("Active TCP", value: "\(activeTcp)")
                metricCell("Active UDP", value: "\(activeUdp)")
                metricCell("Session Up", value: VelumFormatters.bytes(uploadBytes))
                metricCell("Session Down", value: VelumFormatters.bytes(downloadBytes))
                metricCell("DNS Queries", value: "\(totals.dnsQueries)")
                metricCell("Rejected", value: "\(totals.rejectedFlows)")
            }

            Spacer(minLength: 4)

            HStack(spacing: 8) {
                Button {
                    navigation.openRequests(client: nil)
                } label: {
                    HStack(spacing: 6) {
                        Image(systemName: "list.bullet.rectangle")
                        Text("Open Dashboard")
                        Spacer(minLength: 4)
                        Text("\u{2318}D")
                            .font(.caption2.monospaced())
                            .foregroundStyle(.secondary)
                    }
                    .frame(maxWidth: .infinity)
                }
                .buttonStyle(.bordered)
                .controlSize(.regular)

                Button {
                    navigation.selectedSection = .traffic
                } label: {
                    Text("Analytics")
                        .lineLimit(1)
                }
                .buttonStyle(.bordered)
                .controlSize(.regular)
                .fixedSize(horizontal: true, vertical: false)
                #if !os(tvOS)
                .help("Open multi-period Traffic Analytics (Cmd+2)")
                #endif
            }
        }
        .velumPane(padding: 12)
    }

    private func metricCell(_ label: String, value: String) -> some View {
        HStack(spacing: 4) {
            Text(label)
                .font(.caption2)
                .foregroundStyle(.secondary)
                .lineLimit(1)
            Spacer(minLength: 4)
            Text(value)
                .font(.caption.weight(.semibold).monospacedDigit())
                .lineLimit(1)
                .fixedSize(horizontal: true, vertical: false)
        }
        .padding(.horizontal, 8)
        .padding(.vertical, 6)
        .background(
            Color.primary.opacity(0.035),
            in: RoundedRectangle(cornerRadius: 6, style: .continuous)
        )
    }

    // MARK: - Right Card: Scrollable Live Active Ranking (All Session Entries)

    private var liveRankingRows: [LiveRankingRow] {
        switch rankingTab {
        case .clients:
            var map: [String: (path: String?, active: Int, total: Int, bytes: UInt64)] = [:]
            for conn in store.connections {
                let key = conn.clientDisplayName
                let cur = map[key] ?? (conn.processPath, 0, 0, 0)
                map[key] = (
                    cur.path ?? conn.processPath,
                    cur.active + (conn.active ? 1 : 0),
                    cur.total + 1,
                    cur.bytes &+ conn.txBytes &+ conn.rxBytes
                )
            }
            return map.map { name, info in
                LiveRankingRow(
                    name: name,
                    path: info.path,
                    liveBps: store.processRates[name]?.totalBps ?? 0,
                    activeFlows: info.active,
                    totalFlows: info.total,
                    totalBytes: info.bytes
                )
            }
            .sorted { lhs, rhs in
                if lhs.liveBps != rhs.liveBps { return lhs.liveBps > rhs.liveBps }
                if lhs.totalBytes != rhs.totalBytes { return lhs.totalBytes > rhs.totalBytes }
                return lhs.name < rhs.name
            }

        case .hosts:
            var map: [String: (live: UInt64, active: Int, total: Int, bytes: UInt64)] = [:]
            for conn in store.connections {
                let rate = store.flowRates[conn.flowId]?.totalBps ?? 0
                let cur = map[conn.targetHost] ?? (0, 0, 0, 0)
                map[conn.targetHost] = (
                    cur.live &+ rate,
                    cur.active + (conn.active ? 1 : 0),
                    cur.total + 1,
                    cur.bytes &+ conn.txBytes &+ conn.rxBytes
                )
            }
            return map.map { host, info in
                LiveRankingRow(
                    name: host,
                    path: nil,
                    liveBps: info.live,
                    activeFlows: info.active,
                    totalFlows: info.total,
                    totalBytes: info.bytes
                )
            }
            .sorted { lhs, rhs in
                if lhs.liveBps != rhs.liveBps { return lhs.liveBps > rhs.liveBps }
                if lhs.totalBytes != rhs.totalBytes { return lhs.totalBytes > rhs.totalBytes }
                return lhs.name < rhs.name
            }

        case .policies:
            var map: [String: (live: UInt64, active: Int, total: Int, bytes: UInt64)] = [:]
            for conn in store.connections {
                let rate = store.flowRates[conn.flowId]?.totalBps ?? 0
                let key = conn.outboundChain.last ?? conn.ruleAction
                let cur = map[key] ?? (0, 0, 0, 0)
                map[key] = (
                    cur.live &+ rate,
                    cur.active + (conn.active ? 1 : 0),
                    cur.total + 1,
                    cur.bytes &+ conn.txBytes &+ conn.rxBytes
                )
            }
            return map.map { policy, info in
                LiveRankingRow(
                    name: policy,
                    path: nil,
                    liveBps: info.live,
                    activeFlows: info.active,
                    totalFlows: info.total,
                    totalBytes: info.bytes
                )
            }
            .sorted { lhs, rhs in
                if lhs.liveBps != rhs.liveBps { return lhs.liveBps > rhs.liveBps }
                if lhs.totalBytes != rhs.totalBytes { return lhs.totalBytes > rhs.totalBytes }
                return lhs.name < rhs.name
            }
        }
    }

    private var liveActiveRankingCard: some View {
        let rows = liveRankingRows
        let maxBytes = max(rows.map(\.totalBytes).max() ?? 1, 1)

        return VStack(alignment: .leading, spacing: 10) {
            HStack(spacing: 10) {
                VelumSectionEyebrow("Live Active Ranking")
                Text("\(rows.count)")
                    .font(.caption.monospacedDigit())
                    .foregroundStyle(.secondary)
                Spacer()
                Picker("Dimension", selection: $rankingTab) {
                    ForEach(LiveRankingTab.allCases) { tab in
                        Text(tab.rawValue).tag(tab)
                    }
                }
                .pickerStyle(.segmented)
                .labelsHidden()
                .controlSize(.small)
                .frame(width: 210)
            }

            if rows.isEmpty {
                ContentUnavailableView(
                    "No Live Session Traffic",
                    systemImage: "waveform.path.ecg"
                )
                .frame(maxWidth: .infinity, maxHeight: .infinity)
            } else {
                ScrollView {
                    LazyVStack(spacing: 4) {
                        ForEach(rows) { row in
                            liveRankingRowView(row, maxBytes: maxBytes)
                        }
                    }
                }
            }
        }
        .velumPane(padding: 12)
    }

    private func liveRankingRowView(_ row: LiveRankingRow, maxBytes: UInt64) -> some View {
        let barFrac = maxBytes > 0 ? CGFloat(Double(row.totalBytes) / Double(maxBytes)) : 0
        return Button {
            switch rankingTab {
            case .clients:
                navigation.openRequests(client: row.name)
            case .hosts, .policies:
                navigation.selectedSection = .traffic
            }
        } label: {
            VStack(alignment: .leading, spacing: 4) {
                HStack(spacing: 8) {
                    if rankingTab == .clients {
                        VelumProcessIconView(
                            processName: row.name,
                            processPath: row.path,
                            size: 16
                        )
                    } else {
                        Image(
                            systemName: rankingTab == .hosts
                                ? "globe"
                                : "arrow.triangle.branch"
                        )
                        .font(.system(size: 11.5))
                        .foregroundStyle(.secondary)
                        .frame(width: 16, height: 16)
                    }

                    Text(row.name)
                        .font(
                            rankingTab == .hosts
                                ? .system(size: 12, weight: .medium).monospaced()
                                : .system(size: 12.5, weight: .medium)
                        )
                        .foregroundStyle(.primary)
                        .lineLimit(1)
                        .truncationMode(.middle)

                    if row.activeFlows > 0 {
                        Circle()
                            .fill(Color.green)
                            .frame(width: 5.5, height: 5.5)
                    }

                    Spacer(minLength: 8)

                    if row.liveBps > 0 {
                        Text(VelumFormatters.compactRate(row.liveBps))
                            .font(.caption.weight(.semibold).monospacedDigit())
                            .foregroundStyle(Color.accentColor)
                            .lineLimit(1)
                            .fixedSize(horizontal: true, vertical: false)
                    }

                    Text(VelumFormatters.bytes(row.totalBytes))
                        .font(.caption.monospacedDigit())
                        .foregroundStyle(.secondary)
                        .frame(minWidth: 62, alignment: .trailing)

                    Text("\(row.activeFlows)/\(row.totalFlows)")
                        .font(.caption2.monospacedDigit())
                        .foregroundStyle(.tertiary)
                        .frame(minWidth: 34, alignment: .trailing)
                }

                GeometryReader { geo in
                    ZStack(alignment: .leading) {
                        Capsule()
                            .fill(Color.primary.opacity(0.055))
                        Capsule()
                            .fill(
                                row.liveBps > 0
                                    ? Color.accentColor.opacity(0.75)
                                    : Color.accentColor.opacity(0.35)
                            )
                            .frame(width: max(geo.size.width * barFrac, row.totalBytes > 0 ? 3 : 0))
                    }
                }
                .frame(height: 3)
            }
            .padding(.horizontal, 8)
            .padding(.vertical, 6)
            .background(
                Color.primary.opacity(0.025),
                in: RoundedRectangle(cornerRadius: 6, style: .continuous)
            )
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        #if !os(tvOS)
        .help(
            rankingTab == .clients
                ? "\(row.name) (\(row.activeFlows) active / \(row.totalFlows) flows) - Click to inspect in Dashboard"
                : "\(row.name) (\(row.activeFlows) active / \(row.totalFlows) flows)"
        )
        #endif
    }
}
#endif
