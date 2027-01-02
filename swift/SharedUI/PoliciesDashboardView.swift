#if canImport(SwiftUI)
import SwiftUI

/// High-density `Policies` section (`Cmd+2`) featuring Outbound Mode switching, `Cmd+F` node
/// filtering, profile/latency sorting, inline group health counts, 64pt uniform member tiles with
/// solid two-domain `VelumLatencyPillView` badges, and CST group/proxy editing (`V001`, `V008`).
public struct PoliciesDashboardView: View {
    @Bindable public var store: VelumStore
    public var navigation: VelumNavigationState?

    private enum MemberSortOrder: String, CaseIterable, Identifiable {
        case profile = "Order"
        case latency = "Latency"
        var id: String { rawValue }
    }

    private struct PolicyDiagnosticTarget: Identifiable {
        let name: String
        var id: String { name }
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
    @State private var showSmartDecisionsSheet: Bool = false
    @State private var smartDecisionsInitialGroup: String? = nil
    @State private var diagnosingPolicyTarget: PolicyDiagnosticTarget? = nil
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
            #if !os(macOS)
            modeToolbar
            Divider()
            #endif
            ScrollView {
                VStack(alignment: .leading, spacing: 14) {
                    if store.activeOutboundMode == .direct {
                        HStack(spacing: 8) {
                            Image(systemName: "arrow.right.circle.fill")
                                .foregroundStyle(.teal)
                            Text("Direct Outbound mode is active. All connections bypass rules and proxy groups.")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                            Spacer()
                        }
                        .velumPane(padding: 12)
                    } else if store.activeOutboundMode == .global {
                        globalProxySectionCard
                    }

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
            .velumCanvasBackground()
        }
        #if os(macOS)
        .toolbar {
            ToolbarItem(placement: .principal) {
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
                .frame(width: 162)
            }

            ToolbarItemGroup(placement: .primaryAction) {
                Picker("Sort", selection: $sortOrder) {
                    ForEach(MemberSortOrder.allCases) { item in
                        Text(item.rawValue).tag(item)
                    }
                }
                .pickerStyle(.segmented)
                .labelsHidden()
                .frame(width: 120)

                VelumSearchField(
                    prompt: "Filter nodes",
                    text: $searchText,
                    width: 162,
                    isFocused: $isSearchFocused
                )

                Menu {
                    Button {
                        store.showHiddenGroups.toggle()
                    } label: {
                        if store.showHiddenGroups {
                            Label("Show Hidden Groups", systemImage: "checkmark")
                        } else {
                            Text("Show Hidden Groups")
                        }
                    }

                    if store.policies.groups.contains(where: { $0.kind == .smart }) {
                        Button("Smart Decisions Log...") {
                            smartDecisionsInitialGroup = nil
                            showSmartDecisionsSheet = true
                        }
                    }

                    if !store.avoidedPolicies.isEmpty {
                        Divider()
                        Button(
                            "Clear Avoided Policies (\(store.avoidedPolicies.count))",
                            role: .destructive
                        ) {
                            Task { await store.clearAvoidedPolicies() }
                        }
                    }
                } label: {
                    Image(systemName: "ellipsis.circle")
                }
                .help("Policy Options")

                Menu {
                    Button("New Policy Group...") { showAddGroupSheet = true }
                    Button("New Proxy...") { showAddProxySheet = true }
                } label: {
                    HStack(spacing: 4) {
                        Image(systemName: "plus")
                            .font(.system(size: 11, weight: .semibold))
                        Text("Add")
                            .font(.system(size: 12, weight: .medium))
                    }
                    .foregroundStyle(Color.primary)
                    .padding(.horizontal, 9)
                    .padding(.vertical, 5)
                    .background(
                        RoundedRectangle(cornerRadius: 6, style: .continuous)
                            .fill(Color.primary.opacity(0.07))
                    )
                    .overlay(
                        RoundedRectangle(cornerRadius: 6, style: .continuous)
                            .strokeBorder(Color.primary.opacity(0.14), lineWidth: 1)
                    )
                }
                .menuStyle(.borderlessButton)
                .fixedSize()
                .help("Add Policy Group or Proxy")

                VelumToolbarPrimaryButton(
                    title: probingTargets.contains("all") ? "Testing..." : "Benchmark All",
                    systemImage: "bolt.horizontal",
                    isDisabled: probingTargets.contains("all") || visibleGroups.isEmpty
                ) {
                    benchmarkAllVisibleGroups()
                }
            }
        }
        #endif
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
        .sheet(isPresented: $showSmartDecisionsSheet) {
            SmartDecisionsSheet(
                store: store,
                initialGroup: smartDecisionsInitialGroup
            ) {
                showSmartDecisionsSheet = false
            }
        }
        .sheet(item: $diagnosingPolicyTarget) { target in
            PolicyDiagnosticsSheet(
                store: store,
                policyName: target.name
            ) {
                diagnosingPolicyTarget = nil
            }
        }
    }

    // MARK: - Top Filter & Action Toolbar

    private var modeToolbar: some View {
        HStack(spacing: 10) {
            VelumSearchField(
                prompt: "Filter nodes",
                text: $searchText,
                width: 220,
                isFocused: $isSearchFocused
            )

            Picker("Sort", selection: $sortOrder) {
                ForEach(MemberSortOrder.allCases) { item in
                    Text(item.rawValue).tag(item)
                }
            }
            .pickerStyle(.segmented)
            .labelsHidden()
            .controlSize(.small)
            .frame(width: 135)

            Spacer()

            if !store.avoidedPolicies.isEmpty {
                Button("Clear Avoided (\(store.avoidedPolicies.count))") {
                    Task { await store.clearAvoidedPolicies() }
                }
                .buttonStyle(.bordered)
                .tint(.orange)
                .controlSize(.small)
            }

            Menu {
                Button {
                    store.showHiddenGroups.toggle()
                } label: {
                    if store.showHiddenGroups {
                        Label("Show Hidden Groups", systemImage: "checkmark")
                    } else {
                        Text("Show Hidden Groups")
                    }
                }

                if store.policies.groups.contains(where: { $0.kind == .smart }) {
                    Button("Smart Group Decisions...") {
                        smartDecisionsInitialGroup = nil
                        showSmartDecisionsSheet = true
                    }
                }

                Divider()

                Button("New Policy Group...") {
                    showAddGroupSheet = true
                }

                Button("New Proxy...") {
                    showAddProxySheet = true
                }
            } label: {
                Label("Options", systemImage: "ellipsis.circle")
            }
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

    private var globalProxySectionCard: some View {
        let activeTarget = store.activeGlobalPolicy ?? "DIRECT"
        let query = searchText.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let candidates = store.globalPolicyCandidates.filter { name in
            query.isEmpty || name.lowercased().contains(query)
        }
        let proxyCardByName = Dictionary(
            uniqueKeysWithValues: store.policies.proxies.map { ($0.name, $0) }
        )

        return VStack(alignment: .leading, spacing: 10) {
            HStack(alignment: .center, spacing: 8) {
                Text("Global Proxy")
                    .font(.headline)
                    .lineLimit(1)
                Text("All traffic forwards through \(activeTarget)")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
                    .truncationMode(.middle)
                Spacer()
            }

            LazyVGrid(
                columns: [GridItem(.adaptive(minimum: 165, maximum: 215), spacing: 10)],
                alignment: .leading,
                spacing: 10
            ) {
                ForEach(candidates, id: \.self) { candidate in
                    let isSelected = (candidate == activeTarget)
                    let proxy = proxyCardByName[candidate]
                    let badgeState = VelumLatencyClassifier.classify(
                        rttMs: proxy?.tcpRttMs,
                        failed: proxy?.lastProbeFailed ?? false,
                        isProbing: probingTargets.contains("policy:\(candidate)"),
                        domain: proxyDomain
                    )
                    let subtitle: String = {
                        if candidate.caseInsensitiveCompare("DIRECT") == .orderedSame {
                            return "DIRECT"
                        }
                        if let kind = groupKindByName[candidate] {
                            return kind == .smart ? "Smart Group" : "Select Group"
                        }
                        if let p = proxy {
                            return formattedProtocolName(p.kind)
                        }
                        return "Policy"
                    }()

                    Button {
                        Task {
                            await store.setOutboundMode(.global, globalPolicy: candidate)
                        }
                    } label: {
                        VStack(alignment: .leading, spacing: 5) {
                            HStack(spacing: 6) {
                                Text(candidate)
                                    .font(.system(size: 13, weight: isSelected ? .semibold : .medium))
                                    .foregroundStyle(.primary)
                                    .lineLimit(1)
                                    .truncationMode(.tail)
                                Spacer(minLength: 4)
                                VelumLatencyPillView(state: badgeState, untestedPlaceholder: nil)
                            }
                            Text(subtitle)
                                .font(.system(size: 11))
                                .foregroundStyle(.secondary)
                                .lineLimit(1)
                        }
                        .padding(.horizontal, 10)
                        .padding(.vertical, 6)
                        .frame(maxWidth: .infinity, minHeight: 52, maxHeight: 52, alignment: .leading)
                        .background(
                            RoundedRectangle(cornerRadius: 8, style: .continuous)
                                .fill(
                                    isSelected
                                        ? Color.accentColor.opacity(0.11)
                                        : Color.primary.opacity(0.03)
                                )
                        )
                        .overlay(
                            RoundedRectangle(cornerRadius: 8, style: .continuous)
                                .strokeBorder(
                                    isSelected
                                        ? Color.accentColor.opacity(0.8)
                                        : Color.primary.opacity(0.08),
                                    lineWidth: isSelected ? 1.25 : 0.75
                                )
                        )
                    }
                    .buttonStyle(.plain)
                    #if !os(tvOS)
                    .help("\(candidate) (\(subtitle))")
                    #endif
                }
            }
        }
        .velumPane(padding: 12)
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
                    .lineLimit(1)
                Text(strategySubtitle)
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
                    .truncationMode(.middle)
                if group.hidden {
                    CapabilityChip("Hidden", tint: .secondary)
                }

                // Inline green / amber / red health summary pills with non-color-only symbols.
                HStack(spacing: 4) {
                    if counts.good > 0 {
                        healthCountPill(
                            counts.good,
                            symbol: "checkmark",
                            accessibilityStatus: "fast",
                            fill: VelumLatencyClassifier.goodFill
                        )
                    }
                    if counts.warn > 0 {
                        healthCountPill(
                            counts.warn,
                            symbol: "exclamationmark",
                            accessibilityStatus: "moderate",
                            fill: VelumLatencyClassifier.warnFill
                        )
                    }
                    if counts.bad > 0 {
                        healthCountPill(
                            counts.bad,
                            symbol: "xmark",
                            accessibilityStatus: "slow or failed",
                            fill: VelumLatencyClassifier.criticalFill
                        )
                    }
                }
                #if !os(tvOS)
                .help("\(counts.good) fast, \(counts.warn) moderate, \(counts.bad) slow or failed")
                #endif

                Spacer()

                if group.kind == .smart {
                    Button("Smart Decisions...") {
                        smartDecisionsInitialGroup = group.name
                        showSmartDecisionsSheet = true
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.mini)
                    .fixedSize(horizontal: true, vertical: false)
                }

                if let groupView = groupViewByName[group.name] {
                    Button("Edit") {
                        editingGroup = groupView
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.mini)
                    .fixedSize(horizontal: true, vertical: false)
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
                .fixedSize(horizontal: true, vertical: false)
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

    private func healthCountPill(
        _ count: Int,
        symbol: String,
        accessibilityStatus: String,
        fill: VelumLatencyClassifier.SrgbColor
    ) -> some View {
        HStack(spacing: 2.5) {
            Image(systemName: symbol)
                .font(.system(size: 8.5, weight: .bold))
            Text("\(count)")
                .font(.system(size: 10, weight: .semibold).monospacedDigit())
        }
        .foregroundStyle(Color.white)
        .padding(.horizontal, 5.5)
        .frame(height: 15)
        .background(fill.swiftUIColor, in: Capsule())
        .accessibilityElement(children: .ignore)
        .accessibilityLabel("\(count) \(accessibilityStatus)")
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
            VStack(alignment: .leading, spacing: 5) {
                HStack(spacing: 6) {
                    Text(member.name)
                        .font(.system(size: 13, weight: isSelected ? .semibold : .medium))
                        .foregroundStyle(.primary)
                        .lineLimit(1)
                        .truncationMode(.tail)
                    Spacer(minLength: 4)
                    VelumLatencyPillView(state: badgeState, untestedPlaceholder: "--")
                }

                HStack(spacing: 4) {
                    Text(subtitle)
                        .font(.system(size: 11))
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                        .truncationMode(.tail)
                    Spacer(minLength: 2)
                    if member.avoided {
                        avoidedTagView
                    }
                    if isSmartActive {
                        Circle()
                            .fill(Color.accentColor)
                            .frame(width: 6, height: 6)
                    }
                }
            }
            .padding(.horizontal, 10)
            .padding(.vertical, 6)
            .frame(maxWidth: .infinity, minHeight: 52, maxHeight: 52, alignment: .leading)
            .background(
                RoundedRectangle(cornerRadius: 8, style: .continuous)
                    .fill(
                        isSelectHighlight
                            ? Color.accentColor.opacity(0.11)
                            : Color.primary.opacity(0.03)
                    )
            )
            .overlay(
                RoundedRectangle(cornerRadius: 8, style: .continuous)
                    .strokeBorder(
                        isSelectHighlight
                            ? Color.accentColor.opacity(0.8)
                            : (isSmartActive
                                ? Color.accentColor.opacity(0.5)
                                : Color.primary.opacity(0.08)),
                        lineWidth: (isSelectHighlight || isSmartActive) ? 1.25 : 0.75
                    )
            )
        }
        .buttonStyle(.plain)
        #if !os(tvOS)
        .help("\(member.name) (\(subtitle))")
        #endif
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
            if member.name.caseInsensitiveCompare("REJECT") != .orderedSame {
                Divider()
                Button(member.avoided ? "Stop Avoiding Policy" : "Avoid Policy") {
                    Task {
                        await store.setPolicyAvoided(
                            policy: member.name,
                            avoided: !member.avoided
                        )
                    }
                }
                Button("Diagnose Policy...") {
                    diagnosingPolicyTarget = PolicyDiagnosticTarget(name: member.name)
                }
            }
            if group.kind == .smart {
                Button("Smart Decisions...") {
                    smartDecisionsInitialGroup = group.name
                    showSmartDecisionsSheet = true
                }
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
                HStack(spacing: 4) {
                    Text(protoText)
                        .font(.system(size: 10))
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                    Spacer(minLength: 2)
                    if proxy.avoided {
                        avoidedTagView
                    }
                }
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
        #if !os(tvOS)
        .help("\(proxy.name) (\(protoText))")
        #endif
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
            if proxy.name.caseInsensitiveCompare("REJECT") != .orderedSame
                && !proxy.kind.lowercased().hasPrefix("reject")
            {
                Divider()
                Button(proxy.avoided ? "Stop Avoiding Policy" : "Avoid Policy") {
                    Task {
                        await store.setPolicyAvoided(
                            policy: proxy.name,
                            avoided: !proxy.avoided
                        )
                    }
                }
                Button("Diagnose Policy...") {
                    diagnosingPolicyTarget = PolicyDiagnosticTarget(name: proxy.name)
                }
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

    private var avoidedTagView: some View {
        Text("Avoid")
            .font(.system(size: 9, weight: .semibold))
            .foregroundStyle(Color.white)
            .padding(.horizontal, 5)
            .frame(height: 14)
            .background(VelumLatencyClassifier.warnFill.swiftUIColor, in: Capsule())
    }
}

/// Modal audit sheet listing recent `SmartGroup` per-site routing switches (`V009`).
public struct SmartDecisionsSheet: View {
    @Bindable public var store: VelumStore
    public let initialGroup: String?
    public let onClose: () -> Void

    @State private var selectedGroup: String = ""

    public init(
        store: VelumStore,
        initialGroup: String? = nil,
        onClose: @escaping () -> Void
    ) {
        self.store = store
        self.initialGroup = initialGroup
        self.onClose = onClose
        self._selectedGroup = State(initialValue: initialGroup ?? "")
    }

    private struct IndexedDecisionRow: Identifiable {
        let index: Int
        let entry: SmartDecisionEntry
        var id: String { "\(index)-\(entry.id)" }
    }

    private var indexedDecisions: [IndexedDecisionRow] {
        store.smartDecisions.enumerated().map {
            IndexedDecisionRow(index: $0.offset, entry: $0.element)
        }
    }

    private var smartGroups: [String] {
        store.policies.groups.filter { $0.kind == .smart }.map(\.name)
    }

    public var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack(spacing: 10) {
                Text("Smart Group Decisions")
                    .font(.title3.weight(.semibold))
                Spacer()
                Picker("Group", selection: $selectedGroup) {
                    Text("All Groups").tag("")
                    ForEach(smartGroups, id: \.self) { name in
                        Text(name).tag(name)
                    }
                }
                .controlSize(.small)
                .frame(maxWidth: 180)
                .onChange(of: selectedGroup) { _, next in
                    Task {
                        await store.refreshSmartDecisions(
                            group: next.isEmpty ? nil : next,
                            limit: 100
                        )
                    }
                }

                Button("Refresh") {
                    Task {
                        await store.refreshSmartDecisions(
                            group: selectedGroup.isEmpty ? nil : selectedGroup,
                            limit: 100
                        )
                    }
                }
                .buttonStyle(.bordered)
                .controlSize(.small)

                Button("Close") { onClose() }
                    .buttonStyle(.borderedProminent)
                    .controlSize(.small)
            }

            Divider()

            if store.smartDecisions.isEmpty {
                ContentUnavailableView(
                    "No Smart Group Decisions Recorded",
                    systemImage: "arrow.triangle.swap"
                )
                .frame(maxWidth: .infinity, maxHeight: .infinity)
            } else {
                #if os(macOS)
                Table(indexedDecisions) {
                    TableColumn("Time") { row in
                        Text(VelumFormatters.logTimestamp(row.entry.timestampUnixMs))
                            .font(.caption.monospacedDigit())
                            .foregroundStyle(.secondary)
                    }
                    .width(min: 74, ideal: 86, max: 96)

                    TableColumn("Group") { row in
                        Text(row.entry.group)
                            .font(.caption.weight(.medium))
                            .lineLimit(1)
                    }
                    .width(min: 76, ideal: 100, max: 130)

                    TableColumn("Host") { row in
                        Text(row.entry.targetHost)
                            .font(.caption.monospaced())
                            .lineLimit(1)
                            .truncationMode(.middle)
                    }
                    .width(min: 140, ideal: 190)

                    TableColumn("Switch") { row in
                        let prev = row.entry.previousPolicy ?? "--"
                        Text("\(prev) -> \(row.entry.chosenPolicy)")
                            .font(.caption.monospaced())
                            .lineLimit(1)
                            .truncationMode(.middle)
                    }
                    .width(min: 130, ideal: 170)

                    TableColumn("Reason") { row in
                        CapabilityChip(row.entry.reason, tint: .indigo)
                    }
                    .width(min: 92, ideal: 118, max: 150)

                    TableColumn("EWMA") { row in
                        Text(row.entry.chosenEwmaMs.map { "\($0) ms" } ?? "--")
                            .font(.caption.monospacedDigit())
                            .foregroundStyle(.secondary)
                    }
                    .width(min: 56, ideal: 68, max: 82)
                }
                .tableStyle(.inset(alternatesRowBackgrounds: true))
                #else
                List(indexedDecisions) { row in
                    let entry = row.entry
                    VStack(alignment: .leading, spacing: 3) {
                        HStack {
                            Text(entry.targetHost)
                                .font(.caption.monospaced().weight(.medium))
                            Spacer()
                            Text(VelumFormatters.logTimestamp(entry.timestampUnixMs))
                                .font(.caption2.monospacedDigit())
                                .foregroundStyle(.secondary)
                        }
                        HStack(spacing: 6) {
                            Text("\(entry.previousPolicy ?? "--") -> \(entry.chosenPolicy)")
                                .font(.caption.monospaced())
                            CapabilityChip(entry.reason, tint: .indigo)
                            if let ewma = entry.chosenEwmaMs {
                                Text("\(ewma) ms")
                                    .font(.caption2.monospacedDigit())
                                    .foregroundStyle(.secondary)
                            }
                        }
                    }
                }
                #endif
            }
        }
        .padding(18)
        #if os(macOS)
        .frame(minWidth: 740, minHeight: 420)
        #endif
        .task {
            await store.refreshSmartDecisions(
                group: selectedGroup.isEmpty ? nil : selectedGroup,
                limit: 100
            )
        }
    }
}

/// Modal active policy diagnostics sheet running egress IP / GeoIP / HTTP RTT and RFC 5389 STUN
/// UDP NAT behavior classification through a selected policy (`V009`).
public struct PolicyDiagnosticsSheet: View {
    @Bindable public var store: VelumStore
    public let policyName: String
    public let onClose: () -> Void

    public init(
        store: VelumStore,
        policyName: String,
        onClose: @escaping () -> Void
    ) {
        self.store = store
        self.policyName = policyName
        self.onClose = onClose
    }

    private var matchingReport: PolicyDiagnosticsReport? {
        guard let report = store.policyDiagnostics, report.policy == policyName else { return nil }
        return report
    }

    public var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack {
                VStack(alignment: .leading, spacing: 2) {
                    Text("Policy Diagnostics")
                        .font(.title3.weight(.semibold))
                    Text(policyName)
                        .font(.caption.monospaced())
                        .foregroundStyle(.secondary)
                }
                Spacer()
                Button("Re-test") {
                    Task { _ = await store.diagnosePolicy(policyName) }
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
                .disabled(store.isDiagnosingPolicy)

                Button("Close") { onClose() }
                    .buttonStyle(.borderedProminent)
                    .controlSize(.small)
            }

            Divider()

            if store.isDiagnosingPolicy {
                HStack(spacing: 10) {
                    ProgressView()
                        .controlSize(.small)
                    Text("Probing egress IP, HTTP trace, and STUN UDP NAT type via \(policyName)...")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
                .frame(maxWidth: .infinity, minHeight: 160, alignment: .center)
            } else if let report = matchingReport {
                VStack(alignment: .leading, spacing: 10) {
                    diagnosticRow(
                        "Outbound Chain",
                        report.outboundChain.isEmpty
                            ? report.policy
                            : report.outboundChain.joined(separator: " -> ")
                    )
                    diagnosticRow("External Egress IP", report.externalIp ?? "--")
                    diagnosticRow("Country / ASN / Org", geoSummary(for: report))
                    diagnosticRow(
                        "Trace POP & HTTP RTT",
                        "\(report.traceColo ?? "--") · \(report.httpRttMs.map { "\($0) ms" } ?? "--")"
                    )

                    Divider()

                    HStack(alignment: .center, spacing: 8) {
                        Text("UDP NAT Type")
                            .font(.caption.weight(.semibold))
                            .foregroundStyle(.secondary)
                        Spacer()
                        CapabilityChip(
                            report.stunNatType.displayLabel,
                            tint: report.stunNatType.isHealthyForQuicAndGaming ? .green : .orange
                        )
                    }
                    diagnosticRow("STUN Mapped Address", report.stunMappedAddr ?? "--")
                    diagnosticRow(
                        "STUN UDP RTT",
                        stunRttSummary(for: report)
                    )

                    if let httpErr = report.httpError, !httpErr.isEmpty {
                        diagnosticErrorBanner("HTTP Trace Error", message: httpErr)
                    }
                    if let stunErr = report.stunError, !stunErr.isEmpty {
                        diagnosticErrorBanner("STUN Probe Error", message: stunErr)
                    }
                }
                .velumPane(padding: 12)
            } else {
                ContentUnavailableView(
                    "No Diagnostic Report",
                    systemImage: "waveform.path.ecg"
                )
                .frame(maxWidth: .infinity, minHeight: 160)
            }

            Spacer(minLength: 0)
        }
        .padding(18)
        #if os(macOS)
        .frame(minWidth: 500, minHeight: 340)
        #endif
        .task {
            _ = await store.diagnosePolicy(policyName)
        }
    }

    private func diagnosticRow(_ label: String, _ value: String) -> some View {
        HStack(alignment: .firstTextBaseline, spacing: 10) {
            Text(label)
                .font(.caption.weight(.semibold))
                .foregroundStyle(.secondary)
            Spacer()
            Text(value)
                .font(.caption.monospaced())
                .multilineTextAlignment(.trailing)
                #if !os(tvOS)
                .textSelection(.enabled)
                #endif
        }
    }

    private func diagnosticErrorBanner(_ title: String, message: String) -> some View {
        VStack(alignment: .leading, spacing: 2) {
            Text(title)
                .font(.caption2.weight(.semibold))
                .foregroundStyle(.red)
            Text(message)
                .font(.caption2.monospaced())
                .foregroundStyle(.red)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(8)
        .background(Color.red.opacity(0.08), in: RoundedRectangle(cornerRadius: 6))
    }

    private func geoSummary(for report: PolicyDiagnosticsReport) -> String {
        var parts: [String] = []
        if let country = report.externalCountry, !country.isEmpty {
            parts.append(country)
        }
        if let asn = report.externalAsn {
            parts.append("AS\(asn)")
        }
        if let org = report.externalAsOrg, !org.isEmpty {
            parts.append(org)
        }
        return parts.isEmpty ? "--" : parts.joined(separator: " · ")
    }

    private func stunRttSummary(for report: PolicyDiagnosticsReport) -> String {
        let rtt = report.stunRttMs.map { "\($0) ms" } ?? "--"
        if let server = report.stunServer, !server.isEmpty {
            return "\(rtt) (\(server))"
        }
        return rtt
    }
}
#endif
