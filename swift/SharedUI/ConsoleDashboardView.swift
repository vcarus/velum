#if canImport(SwiftUI)
import SwiftUI

/// Single-screen zero-scroll high-density home console (`Cmd+1`) unifying network takeover,
/// monotone Hermite throughput waveform, upstream health distribution, pinned policy controls,
/// top active clients/hosts, and traffic/endpoint copy chips (`V008`).
public struct ConsoleDashboardView: View {
    @Bindable public var store: VelumStore
    @Bindable public var navigation: VelumNavigationState

    private enum TopClientsTab: String, CaseIterable, Identifiable {
        case clients = "Clients"
        case hosts = "Hosts"
        var id: String { rawValue }
    }

    @State private var preferences = VelumPreferences.shared
    @State private var topTab: TopClientsTab = .clients
    @State private var isBenchmarking: Bool = false
    @State private var copiedChip: String? = nil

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
            takeoverControlStrip
            waveformAndHealthBand
                .frame(height: 205)
            operationalGridBand
                .frame(maxWidth: .infinity, maxHeight: .infinity)
        }
        .padding(14)
        .task {
            await store.refreshOverview()
            await store.refreshPolicies()
            if store.connections.isEmpty {
                await store.refreshConnections(filter: ConnectionFilter(activeOnly: false))
            }
            if store.profiles.isEmpty {
                await store.refreshProfiles()
            }
            if store.telegramLinks == nil {
                await store.refreshTelegramLinks(regenerateSecret: false, coverDomain: nil)
            }
        }
    }

    // MARK: - Band 1: Compact Takeover & Routing Control Strip

    private var takeoverControlStrip: some View {
        let ov = store.overview
        let sysEnabled = ov?.systemProxyEnabled ?? false
        let enhEnabled = ov?.enhancedModeEnabled ?? false
        let lockdownArmed: Bool = {
            switch store.effectiveLockdownState {
            case .armedLockdown, .lockdownHold, .captivePortalBypass:
                return true
            case .disarmed, .armedFailOpen:
                return false
            }
        }()

        return HStack(spacing: 10) {
            // System Proxy
            HStack(spacing: 6) {
                Toggle(
                    "System Proxy",
                    isOn: Binding(
                        get: { sysEnabled },
                        set: { next in Task { await store.setSystemProxy(next) } }
                    )
                )
                .toggleStyle(.switch)
                .controlSize(.mini)
                .font(.caption.weight(.medium))

                Text(store.primaryHttpListen)
                    .font(.system(size: 10.5).monospaced())
                    .foregroundStyle(.secondary)
                    .padding(.horizontal, 6)
                    .padding(.vertical, 2)
                    .background(Color.primary.opacity(0.05), in: Capsule())
            }

            Divider().frame(height: 18)

            // Enhanced Mode + utun + Wi-Fi Bypass
            HStack(spacing: 6) {
                Toggle(
                    "Enhanced Mode",
                    isOn: Binding(
                        get: { enhEnabled },
                        set: { next in Task { await store.setEnhancedMode(next) } }
                    )
                )
                .toggleStyle(.switch)
                .controlSize(.mini)
                .font(.caption.weight(.medium))

                if let utun = ov?.utunInterface, !utun.isEmpty {
                    let mtuSuffix = ov?.utunMtu.map { " \($0)" } ?? ""
                    Text("\(utun)\(mtuSuffix)")
                        .font(.system(size: 10.5).monospaced())
                        .foregroundStyle(.secondary)
                }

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
                    .controlSize(.mini)
                }
            }

            Divider().frame(height: 18)

            // VIF Lockdown
            HStack(spacing: 6) {
                Toggle(
                    "VIF Lockdown",
                    isOn: Binding(
                        get: { lockdownArmed },
                        set: { next in Task { await store.setLockdown(next) } }
                    )
                )
                .toggleStyle(.switch)
                .controlSize(.mini)
                .font(.caption.weight(.medium))

                LockdownBadgeView(state: store.effectiveLockdownState)

                if store.isInLockdownHold {
                    Button("Unlock", role: .destructive) {
                        Task { await store.setLockdown(false) }
                    }
                    .buttonStyle(.borderedProminent)
                    .tint(.red)
                    .controlSize(.mini)
                }
            }

            Spacer(minLength: 6)

            // Outbound Mode
            HStack(spacing: 6) {
                Picker(
                    "Mode",
                    selection: Binding(
                        get: { store.activeOutboundMode },
                        set: { mode in Task { await store.setOutboundMode(mode) } }
                    )
                ) {
                    Text("Direct").tag(OutboundMode.direct)
                    Text("Global").tag(OutboundMode.global)
                    Text("Rule").tag(OutboundMode.rule)
                }
                .pickerStyle(.segmented)
                .labelsHidden()
                .controlSize(.small)
                .frame(width: 175)

                if store.activeOutboundMode == .global {
                    Menu {
                        ForEach(store.globalPolicyCandidates, id: \.self) { candidate in
                            Button(candidate) {
                                Task { await store.setOutboundMode(.global, globalPolicy: candidate) }
                            }
                        }
                    } label: {
                        Text(store.activeGlobalPolicy ?? "DIRECT")
                            .font(.caption.weight(.medium))
                            .lineLimit(1)
                    }
                    .controlSize(.small)
                    .frame(maxWidth: 110)
                }
            }

            // Active Profile Switcher
            Menu {
                ForEach(store.profiles) { profile in
                    Button {
                        Task { await store.switchProfile(name: profile.name) }
                    } label: {
                        if profile.active {
                            Label(profile.name, systemImage: "checkmark")
                        } else {
                            Text(profile.name)
                        }
                    }
                }
                if !store.profiles.isEmpty {
                    Divider()
                }
                Button("Reload Active Profile") {
                    Task { await store.reloadProfile() }
                }
            } label: {
                HStack(spacing: 4) {
                    Image(systemName: "doc.text")
                        .font(.caption2)
                    Text(store.activeProfileName.isEmpty ? "Profile" : store.activeProfileName)
                        .font(.caption.weight(.medium))
                        .lineLimit(1)
                }
            }
            .controlSize(.small)
        }
        .velumPane(padding: 10)
    }

    // MARK: - Band 2: Waveform & Upstream Health Split

    private var waveformAndHealthBand: some View {
        GeometryReader { geo in
            let leftWidth = max((geo.size.width - 12) * 0.66, 260)
            let rightWidth = max(geo.size.width - leftWidth - 12, 200)
            HStack(spacing: 12) {
                waveformPane
                    .frame(width: leftWidth, height: geo.size.height)
                upstreamHealthPane
                    .frame(width: rightWidth, height: geo.size.height)
            }
        }
    }

    private var waveformPane: some View {
        let ov = store.overview
        let downSamples = ov?.sparklineDownBps ?? []
        let upSamples = ov?.sparklineUpBps ?? []
        let downPeak = downSamples.max() ?? 0
        let upPeak = upSamples.max() ?? 0
        let uploadCoral = Color(.sRGB, red: 0.96, green: 0.36, blue: 0.24, opacity: 1.0)

        return VStack(alignment: .leading, spacing: 8) {
            HStack(alignment: .firstTextBaseline, spacing: 18) {
                HStack(alignment: .firstTextBaseline, spacing: 6) {
                    Text("\u{2193}")
                        .font(.headline.weight(.bold))
                        .foregroundStyle(.blue)
                    Text(VelumFormatters.rate(ov?.downloadBps ?? 0))
                        .font(.system(size: 19, weight: .semibold).monospacedDigit())
                        .foregroundStyle(.primary)
                    Text("Peak \(VelumFormatters.compactRate(downPeak))")
                        .font(.caption2.monospacedDigit())
                        .foregroundStyle(.secondary)
                }

                HStack(alignment: .firstTextBaseline, spacing: 6) {
                    Text("\u{2191}")
                        .font(.headline.weight(.bold))
                        .foregroundStyle(uploadCoral)
                    Text(VelumFormatters.rate(ov?.uploadBps ?? 0))
                        .font(.system(size: 19, weight: .semibold).monospacedDigit())
                        .foregroundStyle(.primary)
                    Text("Peak \(VelumFormatters.compactRate(upPeak))")
                        .font(.caption2.monospacedDigit())
                        .foregroundStyle(.secondary)
                }

                Spacer()

                Text("60s Throughput")
                    .font(.caption2)
                    .foregroundStyle(.secondary)
            }

            MonotoneWaveformCanvas(
                uploadSamples: upSamples,
                downloadSamples: downSamples,
                uploadColor: uploadCoral,
                downloadColor: .blue
            )
            .frame(maxWidth: .infinity, maxHeight: .infinity)
            .velumWell(padding: 8)
        }
        .velumPane(padding: 12)
    }

    private var upstreamHealthPane: some View {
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

        return VStack(alignment: .leading, spacing: 8) {
            HStack {
                VelumSectionEyebrow("Upstream Health")
                Spacer()
                Button(isBenchmarking ? "Testing..." : "Benchmark") {
                    runPrimaryBenchmark()
                }
                .buttonStyle(.bordered)
                .controlSize(.mini)
                .disabled(isBenchmarking || primaryGroup == nil)
            }

            VStack(spacing: 6) {
                healthRow(
                    title: activeMember.map { "Active (\($0.name))" } ?? "Active Policy",
                    state: activeState
                )
                healthRow(
                    title: "Connectivity (Tier-1 DoQ)",
                    state: tier1State
                )
                healthRow(
                    title: "Rule DNS (Tier-2)",
                    state: tier2State
                )
            }

            Divider()

            nodeHealthDistribution(group: primaryGroup, domain: proxyDomain)
            Spacer(minLength: 0)
        }
        .velumPane(padding: 12)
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

    private func nodeHealthDistribution(
        group: ProxyGroupCard?,
        domain: VelumLatencyClassifier.Domain
    ) -> some View {
        let members = group?.members ?? []
        var goodCount = 0
        var warnCount = 0
        var badCount = 0
        var untestedCount = 0
        for m in members {
            switch VelumLatencyClassifier.classify(
                rttMs: m.tcpRttMs,
                failed: m.lastProbeFailed,
                inCooldown: m.inCooldown,
                domain: domain
            ) {
            case .measured(_, .good): goodCount += 1
            case .measured(_, .warn): warnCount += 1
            case .measured(_, .critical), .failed: badCount += 1
            case .untested, .probing: untestedCount += 1
            }
        }
        let total = max(members.count, 1)

        return VStack(alignment: .leading, spacing: 5) {
            HStack {
                Text(group?.name ?? "No Group")
                    .font(.caption2.weight(.semibold))
                    .foregroundStyle(.secondary)
                Spacer()
                Text("\(members.count) nodes")
                    .font(.caption2.monospacedDigit())
                    .foregroundStyle(.secondary)
            }

            GeometryReader { geo in
                HStack(spacing: 1) {
                    if goodCount > 0 {
                        Rectangle()
                            .fill(VelumLatencyClassifier.goodFill.swiftUIColor)
                            .frame(width: geo.size.width * CGFloat(goodCount) / CGFloat(total))
                    }
                    if warnCount > 0 {
                        Rectangle()
                            .fill(VelumLatencyClassifier.warnFill.swiftUIColor)
                            .frame(width: geo.size.width * CGFloat(warnCount) / CGFloat(total))
                    }
                    if badCount > 0 {
                        Rectangle()
                            .fill(VelumLatencyClassifier.criticalFill.swiftUIColor)
                            .frame(width: geo.size.width * CGFloat(badCount) / CGFloat(total))
                    }
                    if untestedCount > 0 || members.isEmpty {
                        Rectangle()
                            .fill(Color.primary.opacity(0.12))
                            .frame(maxWidth: .infinity)
                    }
                }
                .clipShape(Capsule())
            }
            .frame(height: 6)

            HStack(spacing: 10) {
                distLegend(count: goodCount, color: VelumLatencyClassifier.goodFill.swiftUIColor, label: "Fast")
                distLegend(count: warnCount, color: VelumLatencyClassifier.warnFill.swiftUIColor, label: "Warn")
                distLegend(count: badCount, color: VelumLatencyClassifier.criticalFill.swiftUIColor, label: "Fail")
                distLegend(count: untestedCount, color: .secondary.opacity(0.5), label: "Idle")
            }
        }
    }

    private func distLegend(count: Int, color: Color, label: String) -> some View {
        HStack(spacing: 3) {
            Circle().fill(color).frame(width: 6, height: 6)
            Text("\(count) \(label)")
                .font(.system(size: 10).monospacedDigit())
                .foregroundStyle(.secondary)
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

    // MARK: - Band 3: 3-Column Live Operational Grid

    private var operationalGridBand: some View {
        HStack(alignment: .top, spacing: 12) {
            pinnedPolicyGroupsColumn
                .frame(maxWidth: .infinity, maxHeight: .infinity)
            topActiveClientsColumn
                .frame(maxWidth: .infinity, maxHeight: .infinity)
            trafficAndEndpointsColumn
                .frame(maxWidth: .infinity, maxHeight: .infinity)
        }
    }

    // Column 1: Pinned Policy Groups
    private var pinnedPolicyGroupsColumn: some View {
        let proxyDomain = VelumLatencyClassifier.Domain.proxyBenchmark(
            goodMs: preferences.proxyGoodRttMs,
            warnMs: preferences.proxyWarnRttMs
        )
        let pinned = Array(visibleGroups.prefix(3))

        return VStack(alignment: .leading, spacing: 10) {
            HStack {
                VelumSectionEyebrow("Pinned Policy Groups")
                Spacer()
                Button("All Policies ->") {
                    navigation.openPolicies()
                }
                .buttonStyle(.borderless)
                .font(.caption.weight(.medium))
            }

            if pinned.isEmpty {
                Spacer()
                Text("No visible policy groups.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .frame(maxWidth: .infinity, alignment: .center)
                Spacer()
            } else {
                VStack(spacing: 8) {
                    ForEach(pinned) { group in
                        let selectedMember = group.members.first(where: { $0.name == group.selected })
                        let badgeState = VelumLatencyClassifier.classify(
                            rttMs: selectedMember?.tcpRttMs,
                            failed: selectedMember?.lastProbeFailed ?? false,
                            inCooldown: selectedMember?.inCooldown ?? false,
                            domain: proxyDomain
                        )

                        VStack(alignment: .leading, spacing: 6) {
                            HStack(spacing: 6) {
                                Text(group.name)
                                    .font(.subheadline.weight(.semibold))
                                    .lineLimit(1)
                                Text(group.kind == .smart ? "Smart" : "Select")
                                    .font(.caption2)
                                    .foregroundStyle(.secondary)
                                Spacer()
                                VelumLatencyPillView(state: badgeState, untestedPlaceholder: "--")
                            }

                            HStack(spacing: 8) {
                                if group.kind == .select {
                                    Menu {
                                        ForEach(group.members) { member in
                                            Button {
                                                Task {
                                                    await store.selectGroupMember(
                                                        group: group.name,
                                                        member: member.name
                                                    )
                                                }
                                            } label: {
                                                if group.selected == member.name {
                                                    Label(member.name, systemImage: "checkmark")
                                                } else {
                                                    Text(member.name)
                                                }
                                            }
                                        }
                                    } label: {
                                        HStack(spacing: 4) {
                                            Text(group.selected ?? "Select...")
                                                .font(.caption.weight(.medium))
                                                .lineLimit(1)
                                            Spacer(minLength: 4)
                                        }
                                    }
                                    .controlSize(.small)
                                } else {
                                    Text(group.selected ?? "Auto")
                                        .font(.caption.weight(.medium))
                                        .foregroundStyle(.secondary)
                                        .lineLimit(1)
                                    Spacer()
                                    Button("Benchmark") {
                                        Task {
                                            _ = await store.testGroupLatency(
                                                group: group.name,
                                                udp: false
                                            )
                                        }
                                    }
                                    .buttonStyle(.bordered)
                                    .controlSize(.mini)
                                }
                            }
                        }
                        .velumWell(padding: 8)
                    }
                }
                Spacer(minLength: 0)
            }
        }
        .velumPane(padding: 12)
    }

    // Column 2: Top Active Clients / Hosts
    private struct TopTrafficRow: Identifiable {
        let name: String
        let path: String?
        let liveBps: UInt64
        let totalBytes: UInt64
        var id: String { name }
    }

    private var topRows: [TopTrafficRow] {
        switch topTab {
        case .clients:
            var map: [String: (path: String?, bytes: UInt64)] = [:]
            for conn in store.connections {
                let key = conn.processName ?? "System"
                let cur = map[key] ?? (conn.processPath, 0)
                map[key] = (cur.path ?? conn.processPath, cur.bytes &+ conn.txBytes &+ conn.rxBytes)
            }
            return map.map { name, info in
                TopTrafficRow(
                    name: name,
                    path: info.path,
                    liveBps: store.processRates[name]?.totalBps ?? 0,
                    totalBytes: info.bytes
                )
            }
            .sorted { lhs, rhs in
                if lhs.liveBps != rhs.liveBps { return lhs.liveBps > rhs.liveBps }
                if lhs.totalBytes != rhs.totalBytes { return lhs.totalBytes > rhs.totalBytes }
                return lhs.name < rhs.name
            }
        case .hosts:
            var map: [String: (live: UInt64, bytes: UInt64)] = [:]
            for conn in store.connections {
                let rate = store.flowRates[conn.flowId]?.totalBps ?? 0
                let cur = map[conn.targetHost] ?? (0, 0)
                map[conn.targetHost] = (cur.live &+ rate, cur.bytes &+ conn.txBytes &+ conn.rxBytes)
            }
            return map.map { host, info in
                TopTrafficRow(
                    name: host,
                    path: nil,
                    liveBps: info.live,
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

    private var topActiveClientsColumn: some View {
        let items = Array(topRows.prefix(5))
        let maxVolume = max(items.map(\.totalBytes).max() ?? 1, 1)

        return VStack(alignment: .leading, spacing: 10) {
            HStack {
                VelumSectionEyebrow("Top Active Clients")
                Spacer()
                Picker("Category", selection: $topTab) {
                    ForEach(TopClientsTab.allCases) { item in
                        Text(item.rawValue).tag(item)
                    }
                }
                .pickerStyle(.segmented)
                .labelsHidden()
                .controlSize(.mini)
                .frame(width: 120)
            }

            if items.isEmpty {
                Spacer()
                Text("No active flows recorded.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .frame(maxWidth: .infinity, alignment: .center)
                Spacer()
            } else {
                VStack(spacing: 8) {
                    ForEach(items) { row in
                        Button {
                            if topTab == .clients {
                                navigation.openRequests(client: row.name)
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
                                    } else {
                                        Image(systemName: "globe")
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
                                    Text(VelumFormatters.bytes(row.totalBytes))
                                        .font(.caption2.monospacedDigit())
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
                    }
                }
                Spacer(minLength: 0)
            }
        }
        .velumPane(padding: 12)
    }

    // Column 3: Traffic & Endpoints
    private var trafficAndEndpointsColumn: some View {
        let ov = store.overview
        let totals = ov?.trafficTotals ?? TrafficTotals()
        let directBytes = totals.directTx &+ totals.directRx
        let proxyBytes = totals.proxyTx &+ totals.proxyRx
        let totalBytes = directBytes &+ proxyBytes
        let proxyRatio = totalBytes > 0 ? Double(proxyBytes) / Double(totalBytes) : 0.0

        return VStack(alignment: .leading, spacing: 10) {
            VelumSectionEyebrow("Traffic & Endpoints")

            VStack(alignment: .leading, spacing: 6) {
                HStack(alignment: .firstTextBaseline) {
                    Text(VelumFormatters.bytes(totalBytes))
                        .font(.title3.weight(.semibold).monospacedDigit())
                    Spacer()
                    Text("Proxy \(Int(round(proxyRatio * 100)))%")
                        .font(.caption2.monospacedDigit())
                        .foregroundStyle(.secondary)
                }

                GeometryReader { geo in
                    HStack(spacing: 1) {
                        Rectangle()
                            .fill(Color.accentColor)
                            .frame(width: geo.size.width * CGFloat(proxyRatio))
                        Rectangle()
                            .fill(Color.teal.opacity(0.75))
                            .frame(maxWidth: .infinity)
                    }
                    .clipShape(Capsule())
                }
                .frame(height: 6)

                HStack {
                    Text("PROXY \(VelumFormatters.bytes(proxyBytes))")
                        .font(.system(size: 10).monospacedDigit())
                        .foregroundStyle(.secondary)
                    Spacer()
                    Text("DIRECT \(VelumFormatters.bytes(directBytes))")
                        .font(.system(size: 10).monospacedDigit())
                        .foregroundStyle(.secondary)
                }
            }
            .velumWell(padding: 8)

            LazyVGrid(
                columns: [
                    GridItem(.flexible(), spacing: 6),
                    GridItem(.flexible(), spacing: 6),
                ],
                spacing: 6
            ) {
                miniCounter("TCP Active", value: "\(ov?.activeTcpFlows ?? 0)")
                miniCounter("UDP Active", value: "\(ov?.activeUdpFlows ?? 0)")
                miniCounter("DNS Queries", value: "\(totals.dnsQueries)")
                miniCounter("Rejected", value: "\(totals.rejectedFlows)")
            }

            Divider()

            VStack(alignment: .leading, spacing: 6) {
                VelumSectionEyebrow("Quick Copy")
                HStack(spacing: 6) {
                    copyChip(id: "http", title: "HTTP", payload: "http://\(store.primaryHttpListen)")
                    copyChip(id: "socks5", title: "SOCKS5", payload: "socks5://\(store.primarySocks5Listen)")
                    copyChip(id: "shell", title: "Shell Export", payload: store.shellExportCommand)
                    if let tgLink = store.telegramLinks?.links.first {
                        copyChip(id: "tg", title: "tg://", payload: tgLink)
                    }
                }
            }

            Spacer(minLength: 0)
        }
        .velumPane(padding: 12)
    }

    private func miniCounter(_ label: String, value: String) -> some View {
        HStack {
            Text(label)
                .font(.caption2)
                .foregroundStyle(.secondary)
            Spacer()
            Text(value)
                .font(.caption.weight(.semibold).monospacedDigit())
        }
        .padding(.horizontal, 8)
        .padding(.vertical, 5)
        .background(Color.primary.opacity(0.035), in: RoundedRectangle(cornerRadius: 6, style: .continuous))
    }

    private func copyChip(id: String, title: String, payload: String) -> some View {
        Button {
            VelumClipboard.copy(payload)
            copiedChip = id
        } label: {
            Text(copiedChip == id ? "Copied" : title)
                .font(.caption2.weight(.medium))
                .lineLimit(1)
        }
        .buttonStyle(.bordered)
        .controlSize(.mini)
    }
}
#endif
