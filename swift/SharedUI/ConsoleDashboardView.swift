#if canImport(SwiftUI)
#if os(macOS)
import AppKit
#endif
import SwiftUI

/// Single-screen calm Apple/Surge `Activity` console (`Cmd+1`) with 2 equal takeover status cards,
/// a unified `Throughput + Connectivity` hero card, and 2 equal analytics cards on an elevated
/// canvas with zero nested wells (`V008`, `V010`, `V011`).
public struct ConsoleDashboardView: View {
    @Bindable public var store: VelumStore
    @Bindable public var navigation: VelumNavigationState

    private enum TrafficScope: String, CaseIterable, Identifiable {
        case session = "Session"
        case today = "Today"
        case thisMonth = "Month"
        case lastMonth = "Last Mo"

        var id: String { rawValue }

        var statPeriod: TrafficStatPeriod? {
            switch self {
            case .session: return nil
            case .today: return .today
            case .thisMonth: return .thisMonth
            case .lastMonth: return .lastMonth
            }
        }
    }

    private enum TopTrafficTab: String, CaseIterable, Identifiable {
        case clients = "Clients"
        case hosts = "Hosts"
        case policies = "Policies"

        var id: String { rawValue }
    }

    private struct TopTrafficRow: Identifiable {
        let name: String
        let path: String?
        let liveBps: UInt64
        let requests: UInt64
        let totalBytes: UInt64
        var id: String { name }
    }

    @State private var preferences = VelumPreferences.shared
    @State private var trafficScope: TrafficScope = .today
    @State private var topTab: TopTrafficTab = .clients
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
                .frame(height: 200)
            trafficSplitBand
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
            if let period = trafficScope.statPeriod {
                await store.refreshTrafficStats(period: period)
            }
        }
        .onChange(of: trafficScope) { _, next in
            if let period = next.statPeriod {
                Task { await store.refreshTrafficStats(period: period) }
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

    // MARK: - Row 2: Unified Throughput & Connectivity Hero Card (64% / 36%)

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
            HStack(alignment: .firstTextBaseline, spacing: 18) {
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
                uploadColor: uploadCoral,
                downloadColor: .blue
            )
            .frame(maxWidth: .infinity, maxHeight: .infinity)
        }
    }

    private var connectivitySection: some View {
        let ov = store.overview
        let proxyDomain = VelumLatencyClassifier.Domain.proxyBenchmark(
            goodMs: preferences.proxyGoodRttMs,
            warnMs: preferences.proxyWarnRttMs
        )
        let activeMember: GroupMemberStatus? = {
            guard let grp = primaryGroup, let sel = grp.selected else { return nil }
            return grp.members.first(where: { $0.name == sel })
        }()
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
                    let activePolicyTitle = activeMember.map { "Active Policy (\($0.name))" } ?? "Active Policy"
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

    // MARK: - Bottom 2-Column Split: Traffic Statistics & Top Traffic

    private var trafficSplitBand: some View {
        HStack(alignment: .top, spacing: 12) {
            trafficStatisticsCard
                .frame(maxWidth: .infinity, maxHeight: .infinity)
            topTrafficCard
                .frame(maxWidth: .infinity, maxHeight: .infinity)
        }
    }

    private var activePeriodSummary: TrafficPeriodSummary? {
        guard let stats = store.trafficStats else { return nil }
        switch trafficScope {
        case .session: return nil
        case .today: return stats.todaySummary
        case .thisMonth: return stats.thisMonthSummary
        case .lastMonth: return stats.lastMonthSummary
        }
    }

    private var trafficStatisticsCard: some View {
        let ov = store.overview
        let sessionTotals = ov?.trafficTotals ?? TrafficTotals()
        let directBytes: UInt64
        let proxyBytes: UInt64
        let totalBytes: UInt64
        let uploadBytes: UInt64
        let downloadBytes: UInt64
        let requestMetricTitle: String
        let requestMetricValue: String
        let fourthMetricTitle: String
        let fourthMetricValue: String

        if trafficScope == .session {
            directBytes = sessionTotals.directTx &+ sessionTotals.directRx
            proxyBytes = sessionTotals.proxyTx &+ sessionTotals.proxyRx
            totalBytes = directBytes &+ proxyBytes
            uploadBytes = sessionTotals.directTx &+ sessionTotals.proxyTx
            downloadBytes = sessionTotals.directRx &+ sessionTotals.proxyRx
            let activeFlows = (ov?.activeTcpFlows ?? 0) + (ov?.activeUdpFlows ?? 0)
            requestMetricTitle = "Active Flows"
            requestMetricValue = "\(activeFlows)"
            fourthMetricTitle = "DNS / Rejected"
            fourthMetricValue = "\(sessionTotals.dnsQueries) / \(sessionTotals.rejectedFlows)"
        } else {
            let summary = activePeriodSummary ?? TrafficPeriodSummary()
            directBytes = summary.directBytes
            proxyBytes = summary.proxyBytes
            totalBytes = summary.totalBytes
            uploadBytes = summary.totalTx
            downloadBytes = summary.totalRx
            requestMetricTitle = "Requests"
            requestMetricValue = "\(summary.requests)"
            fourthMetricTitle = "DNS / Rejected"
            fourthMetricValue = "\(sessionTotals.dnsQueries) / \(sessionTotals.rejectedFlows)"
        }

        let proxyRatio = totalBytes > 0 ? Double(proxyBytes) / Double(totalBytes) : 0.0

        return VStack(alignment: .leading, spacing: 10) {
            HStack(spacing: 8) {
                VelumSectionEyebrow("Traffic Summary")
                Spacer()
                if trafficScope != .session {
                    Menu {
                        Button("Reset History", role: .destructive) {
                            Task { await store.resetTrafficStats() }
                        }
                    } label: {
                        Image(systemName: "ellipsis.circle")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                    #if os(macOS)
                    .menuStyle(.borderlessButton)
                    #endif
                    .fixedSize()
                }
            }

            Picker("Scope", selection: $trafficScope) {
                ForEach(TrafficScope.allCases) { scope in
                    Text(scope.rawValue).tag(scope)
                }
            }
            .pickerStyle(.segmented)
            .labelsHidden()
            .controlSize(.small)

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
                .frame(height: 7)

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
                metricCell("Upload", value: VelumFormatters.bytes(uploadBytes))
                metricCell("Download", value: VelumFormatters.bytes(downloadBytes))
                metricCell(requestMetricTitle, value: requestMetricValue)
                metricCell(fourthMetricTitle, value: fourthMetricValue)
            }

            if trafficScope == .today {
                hourlyMiniChart(buckets: store.trafficStats?.todayHourly ?? [])
            }

            Spacer(minLength: 0)
        }
        .velumPane(padding: 12)
    }

    private func hourlyMiniChart(buckets: [HourlyTrafficBucket]) -> some View {
        let byHour: [UInt8: HourlyTrafficBucket] = Dictionary(
            uniqueKeysWithValues: buckets.map { ($0.hour, $0) }
        )
        let ordered = (UInt8(0)..<24).map { hour in
            byHour[hour] ?? HourlyTrafficBucket(hour: hour)
        }
        let maxTotal = max(ordered.map(\.totalBytes).max() ?? 1, 1)

        return VStack(alignment: .leading, spacing: 4) {
            HStack {
                Text("Hourly Distribution (00:00 - 23:00)")
                    .font(.caption2)
                    .foregroundStyle(.secondary)
                Spacer()
                Text("Peak \(VelumFormatters.bytes(ordered.map(\.totalBytes).max() ?? 0))")
                    .font(.caption2.monospacedDigit())
                    .foregroundStyle(.secondary)
            }

            GeometryReader { geo in
                let barSpacing: CGFloat = 2
                let barWidth = max((geo.size.width - barSpacing * 23) / 24, 2)
                HStack(alignment: .bottom, spacing: barSpacing) {
                    ForEach(ordered) { bucket in
                        let ratio = CGFloat(Double(bucket.totalBytes) / Double(maxTotal))
                        let totalHeight = bucket.totalBytes > 0
                            ? max(geo.size.height * ratio, 3)
                            : 2
                        let proxyFrac = bucket.totalBytes > 0
                            ? CGFloat(Double(bucket.proxyBytes) / Double(bucket.totalBytes))
                            : 0
                        VStack(spacing: 0) {
                            if bucket.totalBytes == 0 {
                                RoundedRectangle(cornerRadius: 1.5)
                                    .fill(Color.primary.opacity(0.08))
                                    .frame(width: barWidth, height: 2)
                            } else {
                                Rectangle()
                                    .fill(Color.teal.opacity(0.75))
                                    .frame(width: barWidth, height: totalHeight * (1 - proxyFrac))
                                Rectangle()
                                    .fill(Color.accentColor)
                                    .frame(width: barWidth, height: totalHeight * proxyFrac)
                            }
                        }
                        .clipShape(RoundedRectangle(cornerRadius: 1.5, style: .continuous))
                    }
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .bottom)
            }
            .frame(height: 46)
        }
        .padding(.top, 2)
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

    // MARK: - Right Card: Top Traffic

    private var topRows: [TopTrafficRow] {
        if trafficScope == .session {
            return sessionTopRows
        }
        guard let stats = store.trafficStats else { return [] }
        let entries: [TrafficDimensionEntry]
        switch topTab {
        case .clients: entries = stats.byProcess
        case .hosts: entries = stats.byHost
        case .policies: entries = stats.byPolicy
        }
        return entries.map { entry in
            TopTrafficRow(
                name: entry.name,
                path: entry.path,
                liveBps: 0,
                requests: entry.requests,
                totalBytes: entry.totalBytes
            )
        }
    }

    private var sessionTopRows: [TopTrafficRow] {
        switch topTab {
        case .clients:
            var map: [String: (path: String?, reqs: UInt64, bytes: UInt64)] = [:]
            for conn in store.connections {
                let key = conn.processName ?? "System"
                let cur = map[key] ?? (conn.processPath, 0, 0)
                map[key] = (
                    cur.path ?? conn.processPath,
                    cur.reqs &+ 1,
                    cur.bytes &+ conn.txBytes &+ conn.rxBytes
                )
            }
            return map.map { name, info in
                TopTrafficRow(
                    name: name,
                    path: info.path,
                    liveBps: store.processRates[name]?.totalBps ?? 0,
                    requests: info.reqs,
                    totalBytes: info.bytes
                )
            }
            .sorted { lhs, rhs in
                if lhs.liveBps != rhs.liveBps { return lhs.liveBps > rhs.liveBps }
                if lhs.totalBytes != rhs.totalBytes { return lhs.totalBytes > rhs.totalBytes }
                return lhs.name < rhs.name
            }
        case .hosts:
            var map: [String: (live: UInt64, reqs: UInt64, bytes: UInt64)] = [:]
            for conn in store.connections {
                let rate = store.flowRates[conn.flowId]?.totalBps ?? 0
                let cur = map[conn.targetHost] ?? (0, 0, 0)
                map[conn.targetHost] = (
                    cur.live &+ rate,
                    cur.reqs &+ 1,
                    cur.bytes &+ conn.txBytes &+ conn.rxBytes
                )
            }
            return map.map { host, info in
                TopTrafficRow(
                    name: host,
                    path: nil,
                    liveBps: info.live,
                    requests: info.reqs,
                    totalBytes: info.bytes
                )
            }
            .sorted { lhs, rhs in
                if lhs.liveBps != rhs.liveBps { return lhs.liveBps > rhs.liveBps }
                if lhs.totalBytes != rhs.totalBytes { return lhs.totalBytes > rhs.totalBytes }
                return lhs.name < rhs.name
            }
        case .policies:
            var map: [String: (live: UInt64, reqs: UInt64, bytes: UInt64)] = [:]
            for conn in store.connections {
                let rate = store.flowRates[conn.flowId]?.totalBps ?? 0
                let key = conn.outboundChain.last ?? conn.ruleAction
                let cur = map[key] ?? (0, 0, 0)
                map[key] = (
                    cur.live &+ rate,
                    cur.reqs &+ 1,
                    cur.bytes &+ conn.txBytes &+ conn.rxBytes
                )
            }
            return map.map { policy, info in
                TopTrafficRow(
                    name: policy,
                    path: nil,
                    liveBps: info.live,
                    requests: info.reqs,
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

    private var topTrafficCard: some View {
        let items = Array(topRows.prefix(5))
        let maxVolume = max(items.map(\.totalBytes).max() ?? 1, 1)

        return VStack(alignment: .leading, spacing: 10) {
            HStack {
                VelumSectionEyebrow("Top Traffic")
                Spacer()
                Picker("Dimension", selection: $topTab) {
                    ForEach(TopTrafficTab.allCases) { item in
                        Text(item.rawValue).tag(item)
                    }
                }
                .pickerStyle(.segmented)
                .labelsHidden()
                .controlSize(.mini)
                .frame(width: 190)
            }

            if items.isEmpty {
                Spacer()
                Text("No traffic recorded for \(trafficScope.rawValue.lowercased()).")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .frame(maxWidth: .infinity, alignment: .center)
                Spacer()
            } else {
                VStack(spacing: 9) {
                    ForEach(items) { row in
                        Button {
                            if topTab == .clients {
                                navigation.openProcess(row.name)
                            } else {
                                navigation.openRequests(client: nil)
                            }
                        } label: {
                            VStack(alignment: .leading, spacing: 4) {
                                HStack(spacing: 6) {
                                    if topTab == .clients {
                                        VelumProcessIconView(
                                            processName: row.name,
                                            processPath: row.path,
                                            size: 16
                                        )
                                    } else if topTab == .hosts {
                                        Image(systemName: "globe")
                                            .font(.caption)
                                            .foregroundStyle(.secondary)
                                    } else {
                                        Image(systemName: "arrow.triangle.branch")
                                            .font(.caption)
                                            .foregroundStyle(.secondary)
                                    }

                                    Text(row.name)
                                        .font(.caption.weight(.medium))
                                        .foregroundStyle(.primary)
                                        .lineLimit(1)
                                        .truncationMode(.middle)

                                    Spacer(minLength: 4)

                                    if row.liveBps > 0 {
                                        Text(VelumFormatters.compactRate(row.liveBps))
                                            .font(.caption2.weight(.semibold).monospacedDigit())
                                            .foregroundStyle(Color.accentColor)
                                    }

                                    Text("\(row.requests) req")
                                        .font(.caption2.monospacedDigit())
                                        .foregroundStyle(.tertiary)

                                    Text(VelumFormatters.bytes(row.totalBytes))
                                        .font(.caption2.weight(.medium).monospacedDigit())
                                        .foregroundStyle(.secondary)
                                }

                                GeometryReader { geo in
                                    let ratio = CGFloat(Double(row.totalBytes) / Double(maxVolume))
                                    ZStack(alignment: .leading) {
                                        Capsule().fill(Color.primary.opacity(0.07))
                                        Capsule()
                                            .fill(Color.accentColor.opacity(0.65))
                                            .frame(width: max(geo.size.width * ratio, 4))
                                    }
                                }
                                .frame(height: 4)
                            }
                            .contentShape(Rectangle())
                        }
                        .buttonStyle(.plain)
                        #if !os(tvOS)
                        .help(row.path.map { "\(row.name)\n\($0)" } ?? row.name)
                        #endif
                    }
                }
                Spacer(minLength: 0)
            }
        }
        .velumPane(padding: 12)
    }
}
#endif
