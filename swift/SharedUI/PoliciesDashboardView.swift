#if canImport(SwiftUI)
import SwiftUI

/// High-density `Policies` section (`Cmd+2`) featuring Outbound Mode switching, `Cmd+F` node
/// filtering, profile/latency sorting, inline group health counts, 64pt uniform member tiles with
/// solid two-domain `VelumLatencyPillView` badges, and CST group/proxy editing (`V001`, `V008`).
public struct PoliciesDashboardView: View {
    @Bindable public var store: VelumStore
    public var navigation: VelumNavigationState?

    private enum MemberSortOrder: String, CaseIterable, Identifiable {
        case profile = "Profile"
        case latency = "Latency"
        var id: String { rawValue }
    }

    @State private var preferences = VelumPreferences.shared
    @State private var searchText: String = ""
    @State private var sortOrder: MemberSortOrder = .profile
    @State private var probingTargets: Set<String> = []
    @State private var showStandaloneProxies: Bool = false
    @State private var editingProxy: ProxyView? = nil
    @State private var showAddProxySheet: Bool = false
    @State private var editingGroup: ProxyGroupView? = nil
    @State private var showAddGroupSheet: Bool = false
    @FocusState private var isSearchFocused: Bool

    public init(store: VelumStore, navigation: VelumNavigationState? = nil) {
        self.store = store
        self.navigation = navigation
    }

    private var proxyDomain: VelumLatencyClassifier.Domain {
        .proxyBenchmark(
            goodMs: preferences.proxyGoodRttMs,
            warnMs: preferences.proxyWarnRttMs
        )
    }

    private var visibleGroups: [ProxyGroupCard] {
        store.policies.groups.filter { store.showHiddenGroups || !$0.hidden }
    }

    private var standaloneProxyByName: [String: ProxyView] {
        Dictionary(
            uniqueKeysWithValues: (store.compiledProfile?.proxies ?? []).map { ($0.name, $0) }
        )
    }

    private var groupViewByName: [String: ProxyGroupView] {
        Dictionary(
            uniqueKeysWithValues: (store.compiledProfile?.proxyGroups ?? []).map { ($0.name, $0) }
        )
    }

    private var groupKindByName: [String: ProxyGroupKind] {
        Dictionary(
            uniqueKeysWithValues: store.policies.groups.map { ($0.name, $0.kind) }
        )
    }

    public var body: some View {
        VStack(spacing: 0) {
            modeToolbar
            Divider()
            ScrollView {
                VStack(alignment: .leading, spacing: 18) {
                    if visibleGroups.isEmpty {
                        ContentUnavailableView(
                            "No Visible Policy Groups",
                            systemImage: "arrow.triangle.branch"
                        )
                        .padding(.vertical, 32)
                    } else {
                        ForEach(visibleGroups) { group in
                            let filtered = filteredMembers(for: group)
                            if searchText.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
                                || !filtered.isEmpty
                                || group.name.localizedCaseInsensitiveContains(searchText)
                            {
                                groupSection(group, members: filtered)
                            }
                        }
                    }

                    standaloneProxiesDisclosure
                }
                .padding(16)
            }
        }
        .task {
            await store.refreshPolicies()
            if store.compiledProfile == nil {
                await store.refreshCompiledProfile()
            }
        }
        .onChange(of: navigation?.searchFocusGeneration ?? 0) { _, _ in
            isSearchFocused = true
        }
        .sheet(item: $editingProxy) { proxy in
            ProxyEditorSheet(
                store: store,
                existing: proxy,
                isPresented: Binding(
                    get: { editingProxy != nil },
                    set: { shown in if !shown { editingProxy = nil } }
                )
            )
        }
        .sheet(isPresented: $showAddProxySheet) {
            ProxyEditorSheet(
                store: store,
                existing: nil,
                isPresented: $showAddProxySheet
            )
        }
        .sheet(item: $editingGroup) { grp in
            ProxyGroupEditorSheet(
                store: store,
                existing: grp,
                isPresented: Binding(
                    get: { editingGroup != nil },
                    set: { shown in if !shown { editingGroup = nil } }
                )
            )
        }
        .sheet(isPresented: $showAddGroupSheet) {
            ProxyGroupEditorSheet(
                store: store,
                existing: nil,
                isPresented: $showAddGroupSheet
            )
        }
    }

    // MARK: - Top Outbound Mode & Filter Bar

    private var modeToolbar: some View {
        HStack(spacing: 10) {
            Picker(
                "Outbound Mode",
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
            .frame(width: 195)

            if store.activeOutboundMode == .global {
                let candidates = store.globalPolicyCandidates
                Picker(
                    "Global Target",
                    selection: Binding(
                        get: { store.activeGlobalPolicy ?? candidates.first ?? "DIRECT" },
                        set: { target in
                            Task { await store.setOutboundMode(.global, globalPolicy: target) }
                        }
                    )
                ) {
                    ForEach(candidates, id: \.self) { name in
                        Text(name).tag(name)
                    }
                }
                .labelsHidden()
                .controlSize(.small)
                .frame(maxWidth: 150)
            }

            TextField("Filter policies...", text: $searchText)
                .velumRoundedTextField()
                .controlSize(.small)
                .focused($isSearchFocused)
                .frame(maxWidth: 210)

            Picker("Sort", selection: $sortOrder) {
                ForEach(MemberSortOrder.allCases) { item in
                    Text(item.rawValue).tag(item)
                }
            }
            .pickerStyle(.segmented)
            .labelsHidden()
            .controlSize(.small)
            .frame(width: 130)

            Spacer()

            Toggle("Show Hidden", isOn: $store.showHiddenGroups)
                #if os(macOS)
                .toggleStyle(.checkbox)
                #endif
                .controlSize(.small)

            Button("+ Group...") {
                showAddGroupSheet = true
            }
            .buttonStyle(.bordered)
            .controlSize(.small)

            Button(probingTargets.contains("all") ? "Testing..." : "Benchmark All") {
                benchmarkAllVisibleGroups()
            }
            .buttonStyle(.borderedProminent)
            .controlSize(.small)
            .disabled(probingTargets.contains("all") || visibleGroups.isEmpty)
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 10)
    }

    // MARK: - Group Section & Uniform 64pt Member Tiles

    private func filteredMembers(for group: ProxyGroupCard) -> [GroupMemberStatus] {
        let query = searchText.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let base: [GroupMemberStatus]
        if query.isEmpty || group.name.lowercased().contains(query) {
            base = group.members
        } else {
            base = group.members.filter { member in
                member.name.lowercased().contains(query)
                    || protocolSummary(for: member).lowercased().contains(query)
            }
        }
        switch sortOrder {
        case .profile:
            return base
        case .latency:
            return base.sorted { lhs, rhs in
                let lScore = latencySortKey(lhs)
                let rScore = latencySortKey(rhs)
                if lScore != rScore { return lScore < rScore }
                return lhs.name < rhs.name
            }
        }
    }

    private func latencySortKey(_ member: GroupMemberStatus) -> UInt64 {
        if member.lastProbeFailed || member.inCooldown {
            return UInt64.max - 1
        }
        return member.tcpRttMs ?? (UInt64.max - 2)
    }

    private func groupSection(_ group: ProxyGroupCard, members: [GroupMemberStatus]) -> some View {
        let strategySubtitle: String = {
            switch group.kind {
            case .select:
                return "Select"
            case .smart:
                if let active = group.selected {
                    return "Smart · \(active)"
                }
                return "Smart"
            }
        }()
        let counts = healthCounts(for: group.members)

        return VStack(alignment: .leading, spacing: 10) {
            HStack(alignment: .center, spacing: 8) {
                Text(group.name)
                    .font(.headline)
                Text(strategySubtitle)
                    .font(.caption)
                    .foregroundStyle(.secondary)
                if group.hidden {
                    CapabilityChip("Hidden", tint: .secondary)
                }

                // Inline green / amber / red health summary pills
                HStack(spacing: 4) {
                    if counts.good > 0 {
                        healthCountPill(counts.good, fill: VelumLatencyClassifier.goodFill)
                    }
                    if counts.warn > 0 {
                        healthCountPill(counts.warn, fill: VelumLatencyClassifier.warnFill)
                    }
                    if counts.bad > 0 {
                        healthCountPill(counts.bad, fill: VelumLatencyClassifier.criticalFill)
                    }
                }

                Spacer()

                if let groupView = groupViewByName[group.name] {
                    Button("Edit") {
                        editingGroup = groupView
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.mini)
                }

                Button(probingTargets.contains("group:\(group.name)") ? "Testing..." : "Benchmark") {
                    Task {
                        let key = "group:\(group.name)"
                        probingTargets.insert(key)
                        _ = await store.testGroupLatency(group: group.name, udp: false)
                        probingTargets.remove(key)
                    }
                }
                .buttonStyle(.bordered)
                .controlSize(.mini)
                .disabled(probingTargets.contains("group:\(group.name)"))
            }

            LazyVGrid(
                columns: [GridItem(.adaptive(minimum: 165, maximum: 215), spacing: 10)],
                alignment: .leading,
                spacing: 10
            ) {
                ForEach(members) { member in
                    memberTile(group: group, member: member)
                }
            }
        }
        .velumPane(padding: 12)
    }

    private func healthCounts(for members: [GroupMemberStatus]) -> (good: Int, warn: Int, bad: Int) {
        var good = 0
        var warn = 0
        var bad = 0
        for m in members {
            switch VelumLatencyClassifier.classify(
                rttMs: m.tcpRttMs,
                failed: m.lastProbeFailed,
                inCooldown: m.inCooldown,
                domain: proxyDomain
            ) {
            case .measured(_, .good): good += 1
            case .measured(_, .warn): warn += 1
            case .measured(_, .critical), .failed: bad += 1
            case .untested, .probing: break
            }
        }
        return (good, warn, bad)
    }

    private func healthCountPill(_ count: Int, fill: VelumLatencyClassifier.SrgbColor) -> some View {
        Text("\(count)")
            .font(.system(size: 10, weight: .semibold).monospacedDigit())
            .foregroundStyle(Color.white)
            .padding(.horizontal, 5)
            .frame(height: 15)
            .background(fill.swiftUIColor, in: Capsule())
    }

    private func memberTile(group: ProxyGroupCard, member: GroupMemberStatus) -> some View {
        let isSelected = group.selected == member.name
        let isSelectHighlight = isSelected && group.kind == .select
        let isSmartActive = isSelected && group.kind == .smart
        let isProbing =
            probingTargets.contains("policy:\(member.name)")
            || probingTargets.contains("group:\(group.name)")
            || probingTargets.contains("all")
        let subtitle = protocolSummary(for: member)
        let badgeState = VelumLatencyClassifier.classify(
            rttMs: member.tcpRttMs,
            failed: member.lastProbeFailed,
            inCooldown: member.inCooldown,
            isProbing: isProbing,
            domain: proxyDomain
        )

        return Button {
            if group.kind == .select {
                Task { await store.selectGroupMember(group: group.name, member: member.name) }
            } else {
                Task { await probeSinglePolicy(member.name, udp: false) }
            }
        } label: {
            VStack(alignment: .leading, spacing: 3) {
                HStack(spacing: 4) {
                    Text(subtitle)
                        .font(.system(size: 10))
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                    Spacer(minLength: 2)
                    if isSmartActive {
                        Circle()
                            .fill(Color.accentColor)
                            .frame(width: 6, height: 6)
                    }
                }

                Text(member.name)
                    .font(.system(size: 13, weight: isSelected ? .semibold : .medium))
                    .foregroundStyle(.primary)
                    .lineLimit(1)
                    .truncationMode(.tail)

                Spacer(minLength: 0)

                HStack(spacing: 6) {
                    VelumLatencyPillView(state: badgeState, untestedPlaceholder: "--")
                    if let udp = member.udpRttMs, !isProbing {
                        Text("UDP \(udp) ms")
                            .font(.system(size: 9.5).monospacedDigit())
                            .foregroundStyle(.secondary)
                    }
                    Spacer(minLength: 0)
                }
            }
            .padding(.horizontal, 10)
            .padding(.vertical, 7)
            .frame(maxWidth: .infinity, minHeight: 64, maxHeight: 64, alignment: .topLeading)
            .background(
                RoundedRectangle(cornerRadius: 8, style: .continuous)
                    .fill(
                        isSelectHighlight
                            ? Color.accentColor.opacity(0.14)
                            : Color.primary.opacity(0.032)
                    )
            )
            .overlay(
                RoundedRectangle(cornerRadius: 8, style: .continuous)
                    .strokeBorder(
                        (isSelectHighlight || isSmartActive)
                            ? Color.accentColor.opacity(0.75)
                            : Color.primary.opacity(0.09),
                        lineWidth: (isSelectHighlight || isSmartActive) ? 1.25 : 0.75
                    )
            )
        }
        .buttonStyle(.plain)
        .contextMenu {
            Button("Test TCP Latency") {
                Task { await probeSinglePolicy(member.name, udp: false) }
            }
            Button("Test UDP Latency") {
                Task { await probeSinglePolicy(member.name, udp: true) }
            }
            Button("Drain Active Flows") {
                Task { await store.drainPolicy(member.name) }
            }
            Divider()
            Button("Copy Policy Name") {
                VelumClipboard.copy(member.name)
            }
            if let proxyView = standaloneProxyByName[member.name] {
                Button("Edit Proxy...") {
                    editingProxy = proxyView
                }
            }
            if let groupView = groupViewByName[group.name] {
                Button("Edit Group...") {
                    editingGroup = groupView
                }
            }
        }
    }

    private func protocolSummary(for member: GroupMemberStatus) -> String {
        let base: String = {
            if member.name.caseInsensitiveCompare("DIRECT") == .orderedSame { return "DIRECT" }
            if member.name.caseInsensitiveCompare("REJECT") == .orderedSame { return "REJECT" }
            if let nestedKind = groupKindByName[member.name] {
                return nestedKind == .smart ? "Smart" : "Select"
            }
            if let proxy = standaloneProxyByName[member.name] {
                return formattedProtocolName(proxy.kind)
            }
            if let firstChip = member.protocolChips.first {
                return formattedProtocolName(firstChip)
            }
            return "Policy"
        }()

        if let via = member.underlyingProxy, !via.isEmpty {
            return "\(base) · via \(via)"
        }
        return base
    }

    private func formattedProtocolName(_ raw: String) -> String {
        switch raw.lowercased() {
        case "bauta": return "Bauta"
        case "masque": return "MASQUE"
        case "ss": return "Shadowsocks"
        case "direct": return "DIRECT"
        case "reject", "reject-tinygif", "reject-drop": return "REJECT"
        default: return raw
        }
    }

    private func probeSinglePolicy(_ policy: String, udp: Bool) async {
        let key = "policy:\(policy)"
        probingTargets.insert(key)
        _ = await store.testPolicyLatency(policy: policy, udp: udp)
        probingTargets.remove(key)
    }

    private func benchmarkAllVisibleGroups() {
        let targets = visibleGroups.map(\.name)
        guard !targets.isEmpty else { return }
        probingTargets.insert("all")
        Task {
            defer { probingTargets.remove("all") }
            for name in targets {
                _ = await store.testGroupLatency(group: name, udp: false)
            }
        }
    }

    // MARK: - Collapsible Standalone Proxies

    private var filteredStandaloneProxies: [PolicyCard] {
        let query = searchText.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let base = query.isEmpty
            ? store.policies.proxies
            : store.policies.proxies.filter {
                $0.name.lowercased().contains(query) || $0.kind.lowercased().contains(query)
            }
        switch sortOrder {
        case .profile:
            return base
        case .latency:
            return base.sorted { lhs, rhs in
                let l = lhs.lastProbeFailed ? UInt64.max - 1 : (lhs.tcpRttMs ?? UInt64.max - 2)
                let r = rhs.lastProbeFailed ? UInt64.max - 1 : (rhs.tcpRttMs ?? UInt64.max - 2)
                return l != r ? l < r : lhs.name < rhs.name
            }
        }
    }

    private var standaloneProxiesDisclosure: some View {
        VStack(alignment: .leading, spacing: 10) {
            Button {
                showStandaloneProxies.toggle()
            } label: {
                HStack(spacing: 6) {
                    Image(systemName: showStandaloneProxies ? "chevron.down" : "chevron.right")
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(.secondary)
                        .frame(width: 12)
                    Text("Standalone Proxies (\(store.policies.proxies.count))")
                        .font(.subheadline.weight(.semibold))
                        .foregroundStyle(.secondary)
                    Spacer()
                }
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)

            if showStandaloneProxies {
                VStack(alignment: .leading, spacing: 8) {
                    HStack {
                        Text("\(filteredStandaloneProxies.count) standalone definitions")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                        Spacer()
                        Button {
                            showAddProxySheet = true
                        } label: {
                            Label("Add Proxy...", systemImage: "plus")
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.small)
                    }
                    .padding(.top, 2)

                    LazyVGrid(
                        columns: [GridItem(.adaptive(minimum: 185, maximum: 235), spacing: 10)],
                        alignment: .leading,
                        spacing: 10
                    ) {
                        ForEach(filteredStandaloneProxies) { proxy in
                            standaloneProxyTile(proxy)
                        }
                    }
                }
            }
        }
        .velumPane(padding: 12)
    }

    private func standaloneProxyTile(_ proxy: PolicyCard) -> some View {
        let isProbing = probingTargets.contains("policy:\(proxy.name)")
        let protoText: String = {
            let base = formattedProtocolName(proxy.kind)
            if let via = proxy.underlyingProxy, !via.isEmpty {
                return "\(base) · via \(via)"
            }
            return base
        }()
        let badgeState = VelumLatencyClassifier.classify(
            rttMs: proxy.tcpRttMs,
            failed: proxy.lastProbeFailed,
            isProbing: isProbing,
            domain: proxyDomain
        )

        return Button {
            Task { await probeSinglePolicy(proxy.name, udp: false) }
        } label: {
            VStack(alignment: .leading, spacing: 3) {
                Text(protoText)
                    .font(.system(size: 10))
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
                Text(proxy.name)
                    .font(.system(size: 13, weight: .medium))
                    .foregroundStyle(.primary)
                    .lineLimit(1)
                Spacer(minLength: 0)
                VelumLatencyPillView(state: badgeState, untestedPlaceholder: "--")
            }
            .padding(.horizontal, 10)
            .padding(.vertical, 7)
            .frame(maxWidth: .infinity, minHeight: 64, maxHeight: 64, alignment: .topLeading)
            .background(
                RoundedRectangle(cornerRadius: 8, style: .continuous)
                    .fill(Color.primary.opacity(0.032))
            )
            .overlay(
                RoundedRectangle(cornerRadius: 8, style: .continuous)
                    .strokeBorder(Color.primary.opacity(0.09), lineWidth: 0.75)
            )
        }
        .buttonStyle(.plain)
        .contextMenu {
            Button("Test TCP Latency") {
                Task { await probeSinglePolicy(proxy.name, udp: false) }
            }
            if proxy.supportsUdp {
                Button("Test UDP Latency") {
                    Task { await probeSinglePolicy(proxy.name, udp: true) }
                }
            }
            Button("Drain Active Flows") {
                Task { await store.drainPolicy(proxy.name) }
            }
            Divider()
            if let view = standaloneProxyByName[proxy.name] {
                Button("Edit Proxy...") {
                    editingProxy = view
                }
                Button("Delete Proxy", role: .destructive) {
                    Task { await store.applyMutations([.removeProxy(name: proxy.name)]) }
                }
            }
        }
    }
}
#endif
