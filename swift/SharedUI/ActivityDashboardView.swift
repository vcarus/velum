#if canImport(SwiftUI)
import SwiftUI

/// High-density `Velum Dashboard` request stream (`Cmd+D`) pairing a process icon sidebar, native
/// AppKit `NSTableView` bridge (`VelumPlatformBridge.requestsTableBuilder`) with separate `Up` and
/// `Down` live rate columns, Pause/Resume stream freeze, and a bottom horizontal Decision Inspector
/// drawer that never obscures table columns (`V001`, `V008`, `V011`).
public struct ActivityDashboardView: View {
    @Bindable public var store: VelumStore
    public var navigation: VelumNavigationState?

    private enum ScopeFilter: String, CaseIterable, Identifiable {
        case recent = "All"
        case active = "Active"
        case dns = "DNS"
        var id: String { rawValue }
    }

    public enum DnsCategory: String, CaseIterable, Identifiable, Sendable {
        case all = "All Records"
        case resolvedCache = "Resolved Cache"
        case staticHost = "Static [Host]"
        case fakeIpPool = "Fake-IP Pool"

        public var id: String { rawValue }

        public var symbolName: String {
            switch self {
            case .all: return "square.grid.2x2"
            case .resolvedCache: return "globe"
            case .staticHost: return "doc.text"
            case .fakeIpPool: return "network.badge.shield.half.filled"
            }
        }

        public func matches(_ entry: FakeIpEntry) -> Bool {
            switch self {
            case .all:
                return true
            case .resolvedCache:
                return entry.kind == "Real-IP Cache"
            case .staticHost:
                return entry.kind == "Static [Host]"
            case .fakeIpPool:
                return entry.kind == "Fake-IP" || !(entry.fakeIp ?? "").isEmpty
            }
        }
    }

    /// Filters and deterministically orders DNS entries so real resolved results (`Real-IP Cache`)
    /// and `Static [Host]` entries always appear strictly ahead of pure `Fake-IP` rows while
    /// preserving backend MRU order within each bucket (`V011`).
    nonisolated public static func filterAndSortDnsEntries(
        _ entries: [FakeIpEntry],
        category: DnsCategory,
        query: String
    ) -> [FakeIpEntry] {
        let trimmed = query.trimmingCharacters(in: .whitespacesAndNewlines)
        let filtered = entries.enumerated().filter { _, entry in
            guard category.matches(entry) else { return false }
            if trimmed.isEmpty { return true }
            return entry.domain.localizedCaseInsensitiveContains(trimmed)
                || entry.server.localizedCaseInsensitiveContains(trimmed)
                || (entry.resolvedResult?.localizedCaseInsensitiveContains(trimmed) ?? false)
                || (entry.fakeIp?.localizedCaseInsensitiveContains(trimmed) ?? false)
                || entry.ip.localizedCaseInsensitiveContains(trimmed)
                || entry.source.localizedCaseInsensitiveContains(trimmed)
                || entry.recordType.localizedCaseInsensitiveContains(trimmed)
        }
        return filtered
            .sorted { lhs, rhs in
                let lp = dnsSortPriority(lhs.element)
                let rp = dnsSortPriority(rhs.element)
                if lp != rp { return lp < rp }
                return lhs.offset < rhs.offset
            }
            .map(\.element)
    }

    nonisolated private static func dnsSortPriority(_ entry: FakeIpEntry) -> Int {
        switch entry.kind {
        case "Real-IP Cache": return 0
        case "Static [Host]": return 1
        default: return 2
        }
    }

    @State private var scope: ScopeFilter = .recent
    @State private var dnsCategory: DnsCategory = .all
    @State private var isFlushingDns: Bool = false
    @State private var dnsFlushNotice: String? = nil
    @State private var searchText: String = ""
    @State private var policyFilter: String = ""
    @State private var showClientSidebar: Bool = true
    @State private var showInspector: Bool = true
    @State private var localClientFilter: String? = nil
    @State private var localRuleSeed: RuleCreationSeed? = nil
    @FocusState private var isSearchFocused: Bool

    public init(store: VelumStore, navigation: VelumNavigationState? = nil) {
        self.store = store
        self.navigation = navigation
    }

    private var activeClientFilter: String? {
        navigation?.requestsClientFilter ?? localClientFilter
    }

    private func setClientFilter(_ value: String?) {
        localClientFilter = value
        navigation?.requestsClientFilter = value
    }

    private func triggerRuleCreator(_ seed: RuleCreationSeed) {
        if let navigation {
            navigation.presentRuleCreator(seed)
        } else {
            localRuleSeed = seed
        }
    }

    private var availablePolicies: [String] {
        var names = Set<String>(["DIRECT", "REJECT"])
        for grp in store.policies.groups { names.insert(grp.name) }
        for proxy in store.policies.proxies { names.insert(proxy.name) }
        for conn in store.connections { names.insert(conn.ruleAction) }
        return names.sorted()
    }

    private struct ClientBucket: Identifiable {
        let name: String
        let samplePath: String?
        let count: Int
        let hasActive: Bool
        var id: String { name }
    }

    private var clientBuckets: [ClientBucket] {
        var map: [String: (path: String?, count: Int, active: Bool)] = [:]
        for conn in store.connections {
            if scope == .active && !conn.active { continue }
            let name = conn.clientDisplayName
            let cur = map[name] ?? (conn.processPath, 0, false)
            map[name] = (cur.path ?? conn.processPath, cur.count + 1, cur.active || conn.active)
        }
        return map
            .map { name, info in
                ClientBucket(
                    name: name,
                    samplePath: info.path,
                    count: info.count,
                    hasActive: info.active
                )
            }
            .sorted { lhs, rhs in
                if lhs.count != rhs.count { return lhs.count > rhs.count }
                return lhs.name < rhs.name
            }
    }

    private var filteredConnections: [ConnectionSnapshot] {
        let query = searchText.trimmingCharacters(in: .whitespacesAndNewlines)
        let selectedClient = activeClientFilter
        let queryHasColon = query.contains(":")
        return store.connections.filter { conn in
            if scope == .active && !conn.active {
                return false
            }
            if !policyFilter.isEmpty && conn.ruleAction != policyFilter {
                return false
            }
            if let selectedClient, conn.clientDisplayName != selectedClient {
                return false
            }
            if !query.isEmpty {
                if conn.targetHost.localizedCaseInsensitiveContains(query)
                    || conn.clientDisplayName.localizedCaseInsensitiveContains(query)
                    || conn.ruleSummary.localizedCaseInsensitiveContains(query)
                    || conn.ruleAction.localizedCaseInsensitiveContains(query)
                    || conn.outboundChain.contains(where: { $0.localizedCaseInsensitiveContains(query) })
                {
                    return true
                }
                if queryHasColon,
                   "\(conn.targetHost):\(conn.targetPort)".localizedCaseInsensitiveContains(query)
                {
                    return true
                }
                return false
            }
            return true
        }
    }

    private var filteredDnsEntries: [FakeIpEntry] {
        Self.filterAndSortDnsEntries(store.fakeIpEntries, category: dnsCategory, query: searchText)
    }

    public var body: some View {
        VStack(spacing: 0) {
            #if !os(macOS)
            toolbar
            Divider()
            #endif
            if scope == .dns {
                dnsContentLayout
            } else {
                contentLayout
            }
        }
        #if os(macOS)
        .toolbar {
            ToolbarItem(placement: .navigation) {
                Button {
                    showClientSidebar.toggle()
                } label: {
                    Image(systemName: "sidebar.left")
                }
                .help(
                    showClientSidebar
                        ? (scope == .dns ? "Hide DNS Categories Sidebar" : "Hide Clients Sidebar")
                        : (scope == .dns ? "Show DNS Categories Sidebar" : "Show Clients Sidebar")
                )
            }

            ToolbarItem(placement: .principal) {
                Picker("Scope", selection: $scope) {
                    ForEach(ScopeFilter.allCases) { item in
                        Text(item.rawValue).tag(item)
                    }
                }
                .pickerStyle(.segmented)
                .labelsHidden()
                .frame(width: 168)
            }

            ToolbarItemGroup(placement: .primaryAction) {
                if scope == .dns {
                    VelumSearchField(
                        prompt: "Filter domain or IP",
                        text: $searchText,
                        width: 204,
                        isFocused: $isSearchFocused
                    )

                    Button {
                        Task { await store.refreshFakeIp(query: nil, limit: 500) }
                    } label: {
                        Image(systemName: "arrow.clockwise")
                    }
                    .help("Refresh DNS cache")

                    VelumToolbarPrimaryButton(
                        title: isFlushingDns ? "Flushing..." : "Flush DNS Cache",
                        systemImage: "trash",
                        isDisabled: isFlushingDns
                    ) {
                        flushDnsCache()
                    }
                } else {
                    Menu {
                        Button("All Policies") { policyFilter = "" }
                        Divider()
                        ForEach(availablePolicies, id: \.self) { name in
                            Button(name) { policyFilter = name }
                        }
                        if !policyFilter.isEmpty {
                            Divider()
                            Button("Drain \(policyFilter)", role: .destructive) {
                                Task { await store.drainPolicy(policyFilter) }
                            }
                        }
                    } label: {
                        Label(
                            policyFilter.isEmpty ? "Policy" : policyFilter,
                            systemImage: "line.3.horizontal.decrease.circle"
                        )
                    }

                    VelumSearchField(
                        prompt: "Filter host, client, rule",
                        text: $searchText,
                        width: 184,
                        isFocused: $isSearchFocused
                    )

                    Button {
                        store.isRequestsPaused.toggle()
                    } label: {
                        Image(systemName: store.isRequestsPaused ? "play.fill" : "pause.fill")
                    }
                    .tint(store.isRequestsPaused ? .orange : nil)
                    .help(
                        store.isRequestsPaused
                            ? "Resume live request updates"
                            : "Freeze live request list"
                    )

                    Button {
                        Task {
                            await store.refreshConnections(
                                filter: ConnectionFilter(activeOnly: false)
                            )
                        }
                    } label: {
                        Image(systemName: "arrow.clockwise")
                    }
                    .help("Refresh requests")

                    Button {
                        if store.selectedConnection == nil {
                            if let firstId = filteredConnections.first?.flowId {
                                store.selectedFlowId = firstId
                                showInspector = true
                            }
                        } else {
                            showInspector.toggle()
                        }
                    } label: {
                        Image(systemName: "rectangle.bottomthird.inset.filled")
                    }
                    .accessibilityLabel(
                        showInspector && store.selectedConnection != nil
                            ? "Hide Flow Inspector"
                            : "Show Flow Inspector"
                    )
                    .help(
                        showInspector && store.selectedConnection != nil
                            ? "Hide Flow Inspector"
                            : "Show Flow Inspector"
                    )
                }
            }
        }
        #endif
        .task {
            if store.connections.isEmpty {
                await store.refreshConnections(filter: ConnectionFilter(activeOnly: false))
            }
        }
        .task(id: scope) {
            guard scope == .dns else { return }
            while !Task.isCancelled {
                await store.refreshFakeIp(query: nil, limit: 500)
                try? await Task.sleep(for: .seconds(3))
            }
        }
        .onChange(of: navigation?.searchFocusGeneration ?? 0) { _, _ in
            isSearchFocused = true
        }
        .onChange(of: store.selectedFlowId) { _, next in
            if next != nil {
                showInspector = true
            }
        }
        .sheet(item: $localRuleSeed) { seed in
            RuleEditorSheet(store: store, seed: seed) {
                localRuleSeed = nil
            }
            .velumPresentationAppearance()
        }
    }

    private var toolbar: some View {
        HStack(spacing: 10) {
            Picker("Scope", selection: $scope) {
                ForEach(ScopeFilter.allCases) { item in
                    Text(item.rawValue).tag(item)
                }
            }
            .pickerStyle(.segmented)
            .labelsHidden()
            .controlSize(.small)
            .frame(width: 140)

            Picker("Policy", selection: $policyFilter) {
                Text("All Policies").tag("")
                ForEach(availablePolicies, id: \.self) { name in
                    Text(name).tag(name)
                }
            }
            .controlSize(.small)
            .frame(maxWidth: 165)

            VelumSearchField(
                prompt: "Filter host, client, rule",
                text: $searchText,
                width: nil,
                isFocused: $isSearchFocused
            )

            Button {
                store.isRequestsPaused.toggle()
            } label: {
                Label(
                    store.isRequestsPaused ? "Resume" : "Pause",
                    systemImage: store.isRequestsPaused ? "play.fill" : "pause.fill"
                )
            }
            .buttonStyle(.bordered)
            .tint(store.isRequestsPaused ? .orange : nil)
            .controlSize(.small)
            .help(store.isRequestsPaused ? "Resume live request updates" : "Freeze live request list")

            if !policyFilter.isEmpty {
                Button("Drain \(policyFilter)") {
                    Task { await store.drainPolicy(policyFilter) }
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
            }

            Button {
                Task {
                    await store.refreshConnections(filter: ConnectionFilter(activeOnly: false))
                }
            } label: {
                Image(systemName: "arrow.clockwise")
            }
            .buttonStyle(.bordered)
            .controlSize(.small)
            .help("Refresh requests")
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 10)
    }

    private var contentLayout: some View {
        HStack(spacing: 0) {
            #if os(macOS)
            if showClientSidebar {
                clientSidebar
                    .frame(width: 176)
                Divider()
            }
            #endif

            VStack(spacing: 0) {
                if let activeClient = activeClientFilter, !showClientSidebar {
                    HStack(spacing: VelumHIG.spacingSM) {
                        Image(systemName: "line.3.horizontal.decrease.circle.fill")
                            .font(.caption)
                            .foregroundStyle(Color.accentColor)
                        Text("Client: \(activeClient)")
                            .font(.caption.weight(.medium))
                            .lineLimit(1)
                        Spacer()
                        Button("Show All") {
                            setClientFilter(nil)
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.mini)
                    }
                    .padding(.horizontal, VelumHIG.spacingMD)
                    .padding(.vertical, 6)
                    .background(Color.accentColor.opacity(0.08))
                    Divider()
                }

                connectionsTable
                    .frame(maxWidth: .infinity, maxHeight: .infinity)

                if showInspector, let selected = store.selectedConnection {
                    Divider()
                    DecisionInspectorView(
                        connection: selected,
                        liveRate: store.displayedFlowRates[selected.flowId],
                        primaryInterface: store.livePrimaryInterface,
                        onCreateHostRule: { conn in
                            triggerRuleCreator(Self.makeFlowRuleSeed(for: conn))
                        },
                        onCreateProcessRule: { conn in
                            guard let proc = conn.processName, !proc.isEmpty else { return }
                            let hostKind = HostLiteralClassifier.classify(conn.targetHost)
                            triggerRuleCreator(
                                RuleCreationSeed(
                                    kind: .processName,
                                    pattern: proc,
                                    suggestedPolicy: conn.ruleAction,
                                    contextHost: hostKind == .domain ? conn.targetHost : nil,
                                    contextProcessName: proc
                                )
                            )
                        },
                        onKill: { flowId in
                            Task { await store.killConnection(flowId: flowId) }
                        },
                        onDrainPolicy: { policy in
                            Task { await store.drainPolicy(policy) }
                        },
                        onClose: {
                            store.selectedFlowId = nil
                        }
                    )
                    #if os(macOS)
                    .frame(height: 196)
                    #else
                    .frame(maxHeight: 240)
                    #endif
                    .velumCanvasBackground()
                }
            }
        }
    }

    // MARK: - DNS Resolution View (`All | Active | DNS`)

    private func flushDnsCache() {
        guard !isFlushingDns else { return }
        isFlushingDns = true
        Task {
            defer { isFlushingDns = false }
            if let cleared = await store.flushDns() {
                dnsFlushNotice = "Flushed \(cleared) cached DNS records"
                try? await Task.sleep(for: .seconds(2.5))
                if dnsFlushNotice == "Flushed \(cleared) cached DNS records" {
                    dnsFlushNotice = nil
                }
            }
        }
    }

    private func dnsRecordTypeTint(_ recordType: String) -> Color {
        switch recordType.uppercased() {
        case "A": return .blue
        case "AAAA": return .purple
        case "HOST": return .teal
        default: return .secondary
        }
    }

    private func dnsTtlLabel(for entry: FakeIpEntry) -> String {
        if let ttl = entry.ttlSecs {
            return "\(ttl)s"
        }
        return entry.kind == "Static [Host]" ? "Static" : "Pool"
    }

    private var dnsContentLayout: some View {
        HStack(spacing: 0) {
            #if os(macOS)
            if showClientSidebar {
                dnsCategorySidebar
                    .frame(width: 196)
                Divider()
            }
            #endif

            VStack(spacing: 0) {
                if let notice = dnsFlushNotice {
                    HStack(spacing: VelumHIG.spacingSM) {
                        Image(systemName: "checkmark.circle.fill")
                            .font(.caption)
                            .foregroundStyle(.green)
                        Text(notice)
                            .font(.caption.weight(.medium))
                        Spacer()
                        Button {
                            dnsFlushNotice = nil
                        } label: {
                            Image(systemName: "xmark")
                                .font(.caption2)
                        }
                        .buttonStyle(.plain)
                    }
                    .padding(.horizontal, VelumHIG.spacingMD)
                    .padding(.vertical, 6)
                    .background(Color.green.opacity(0.10))
                    Divider()
                }

                #if !os(macOS)
                HStack(spacing: 8) {
                    Picker("Category", selection: $dnsCategory) {
                        ForEach(DnsCategory.allCases) { category in
                            Text(category.rawValue).tag(category)
                        }
                    }
                    .pickerStyle(.segmented)
                    .labelsHidden()
                    .controlSize(.small)

                    Button(isFlushingDns ? "Flushing..." : "Flush DNS Cache") {
                        flushDnsCache()
                    }
                    .buttonStyle(.borderedProminent)
                    .controlSize(.small)
                    .disabled(isFlushingDns)
                }
                .padding(.horizontal, 14)
                .padding(.vertical, 8)
                Divider()
                #endif

                dnsTableView
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
            }
        }
    }

    #if os(macOS)
    private var dnsCategorySidebar: some View {
        List {
            ForEach(DnsCategory.allCases) { category in
                let count = store.fakeIpEntries.filter { category.matches($0) }.count
                let isSelected = dnsCategory == category
                HStack(spacing: 6) {
                    Image(systemName: category.symbolName)
                        .font(.caption)
                        .foregroundStyle(isSelected ? Color.accentColor : Color.secondary)
                        .frame(width: 15, height: 15)

                    Text(category.rawValue)
                        .font(.caption.weight(isSelected ? .semibold : .regular))
                        .foregroundStyle(isSelected ? Color.accentColor : Color.primary)
                        .lineLimit(1)
                        .truncationMode(.tail)

                    Spacer(minLength: 2)

                    Text("\(count)")
                        .font(.caption2.monospacedDigit())
                        .foregroundStyle(.secondary)
                }
                .padding(.horizontal, 6)
                .padding(.vertical, 3)
                .background(
                    isSelected ? Color.accentColor.opacity(0.14) : Color.clear,
                    in: RoundedRectangle(cornerRadius: 5, style: .continuous)
                )
                .contentShape(Rectangle())
                .help("\(category.rawValue) (\(count))")
                .onTapGesture { dnsCategory = category }
            }
        }
        .listStyle(.sidebar)
    }
    #endif

    @ViewBuilder
    private var dnsTableView: some View {
        let rows = filteredDnsEntries
        #if os(macOS)
        if let builder = VelumPlatformBridge.dnsTableBuilder {
            builder(rows) { seed in
                triggerRuleCreator(seed)
            }
        } else if rows.isEmpty {
            ContentUnavailableView("No Cached DNS Records", systemImage: "globe")
                .frame(maxWidth: .infinity, maxHeight: .infinity)
        } else {
            Table(rows) {
                TableColumn("Domain") { entry in
                    Text(entry.domain)
                        .font(.system(size: 11.5, design: .monospaced))
                        .lineLimit(1)
                        .truncationMode(.middle)
                        .textSelection(.enabled)
                        .help(entry.domain)
                        .contextMenu { dnsRowContextMenu(entry) }
                }
                .width(min: 140, ideal: 215, max: 440)

                TableColumn("Type") { entry in
                    CapabilityChip(entry.recordType, tint: dnsRecordTypeTint(entry.recordType))
                        .contextMenu { dnsRowContextMenu(entry) }
                }
                .width(min: 46, ideal: 54, max: 72)

                TableColumn("Server") { entry in
                    let serverDisplay = entry.server.isEmpty
                        ? (entry.kind == "Fake-IP" ? "Remote Proxy" : entry.source)
                        : entry.server
                    Text(serverDisplay)
                        .font(
                            entry.server.isEmpty
                                ? .caption
                                : .system(size: 11.5, design: .monospaced)
                        )
                        .foregroundStyle(serverDisplay == "Remote Proxy" ? .tertiary : .secondary)
                        .lineLimit(1)
                        .truncationMode(.middle)
                        .help(serverDisplay)
                        .contextMenu { dnsRowContextMenu(entry) }
                }
                .width(min: 120, ideal: 185, max: 340)

                TableColumn("Resolved Result") { entry in
                    if let resolved = entry.resolvedResult, !resolved.isEmpty {
                        Text(resolved)
                            .font(.system(size: 11.5, design: .monospaced))
                            .lineLimit(1)
                            .truncationMode(.tail)
                            .textSelection(.enabled)
                            .help(resolved)
                            .contextMenu { dnsRowContextMenu(entry) }
                    } else {
                        Text("Resolved on Proxy")
                            .font(.caption)
                            .foregroundStyle(.tertiary)
                            .lineLimit(1)
                            .contextMenu { dnsRowContextMenu(entry) }
                    }
                }
                .width(min: 150, ideal: 235, max: 520)

                TableColumn("Fake-IP") { entry in
                    if let fakeIp = entry.fakeIp, !fakeIp.isEmpty {
                        Text(fakeIp)
                            .font(.system(size: 11.5, design: .monospaced))
                            .foregroundStyle(.secondary)
                            .lineLimit(1)
                            .textSelection(.enabled)
                            .help(fakeIp)
                            .contextMenu { dnsRowContextMenu(entry) }
                    } else {
                        Text("--")
                            .font(.system(size: 11.5, design: .monospaced))
                            .foregroundStyle(.tertiary)
                            .lineLimit(1)
                            .contextMenu { dnsRowContextMenu(entry) }
                    }
                }
                .width(min: 96, ideal: 116, max: 150)

                TableColumn("TTL") { entry in
                    Text(dnsTtlLabel(for: entry))
                        .font(.system(size: 11.5).monospacedDigit())
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                        .contextMenu { dnsRowContextMenu(entry) }
                }
                .width(min: 50, ideal: 64, max: 90)
            }
            .tableStyle(.inset(alternatesRowBackgrounds: true))
        }
        #else
        if rows.isEmpty {
            ContentUnavailableView("No Cached DNS Records", systemImage: "globe")
                .frame(maxWidth: .infinity, maxHeight: .infinity)
        } else {
            List(rows) { entry in
                let serverDisplay = entry.server.isEmpty
                    ? (entry.kind == "Fake-IP" ? "Remote Proxy" : entry.source)
                    : entry.server
                let resolvedDisplay = (entry.resolvedResult?.isEmpty == false)
                    ? (entry.resolvedResult ?? "")
                    : "Resolved on Proxy"
                HStack(spacing: 8) {
                    VStack(alignment: .leading, spacing: 2) {
                        HStack(spacing: 6) {
                            Text(entry.domain)
                                .font(.caption.monospaced())
                                .lineLimit(1)
                                .truncationMode(.middle)
                            CapabilityChip(entry.recordType, tint: dnsRecordTypeTint(entry.recordType))
                        }
                        Text("\(resolvedDisplay) \u{00B7} \(serverDisplay)")
                            .font(.caption2.monospaced())
                            .foregroundStyle(.secondary)
                            .lineLimit(1)
                            .truncationMode(.tail)
                    }
                    Spacer()
                    Text(dnsTtlLabel(for: entry))
                        .font(.caption2.monospacedDigit())
                        .foregroundStyle(.secondary)
                }
                .contextMenu { dnsRowContextMenu(entry) }
            }
        }
        #endif
    }

    @ViewBuilder
    private func dnsRowContextMenu(_ entry: FakeIpEntry) -> some View {
        Button("Copy Domain") {
            VelumClipboard.copy(entry.domain)
        }
        Button("Copy Resolved Result") {
            if let resolved = entry.resolvedResult, !resolved.isEmpty {
                VelumClipboard.copy(resolved)
            }
        }
        .disabled((entry.resolvedResult ?? "").isEmpty)
        Button("Copy Fake-IP") {
            if let fakeIp = entry.fakeIp, !fakeIp.isEmpty {
                VelumClipboard.copy(fakeIp)
            }
        }
        .disabled((entry.fakeIp ?? "").isEmpty)
        Button("Copy DNS Server") {
            if !entry.server.isEmpty {
                VelumClipboard.copy(entry.server)
            }
        }
        .disabled(entry.server.isEmpty)
        Divider()
        Button("New Rule...") {
            triggerRuleCreator(
                HostLiteralClassifier.suggestedDomainRuleSeed(
                    host: entry.domain,
                    suggestedPolicy: "DIRECT"
                )
            )
        }
    }

    /// Builds a smart `RuleCreationSeed` from a flow (using `IP-CIDR` / `IP-CIDR6` when the target
    /// is an IP literal and registrable `DOMAIN-SUFFIX` when it is a hostname) while carrying both
    /// host and process context so switching `Rule Type` inside `RuleEditorSheet` auto-fills
    /// seamlessly (`V011`).
    public static func makeFlowRuleSeed(for conn: ConnectionSnapshot) -> RuleCreationSeed {
        HostLiteralClassifier.suggestedDomainRuleSeed(
            host: conn.targetHost,
            suggestedPolicy: conn.ruleAction,
            processName: conn.processName
        )
    }

    #if os(macOS)
    private var clientSidebar: some View {
        let totalCount = scope == .active
            ? store.connections.filter(\.active).count
            : store.connections.count

        return List {
            clientRow(
                label: "All Clients",
                path: nil,
                count: totalCount,
                hasActive: false,
                isAllRow: true,
                isSelected: activeClientFilter == nil
            )
            .onTapGesture { setClientFilter(nil) }

            ForEach(clientBuckets) { bucket in
                clientRow(
                    label: bucket.name,
                    path: bucket.samplePath,
                    count: bucket.count,
                    hasActive: bucket.hasActive,
                    isAllRow: false,
                    isSelected: activeClientFilter == bucket.name
                )
                .onTapGesture { setClientFilter(bucket.name) }
            }
        }
        .listStyle(.sidebar)
    }

    private func clientRow(
        label: String,
        path: String?,
        count: Int,
        hasActive: Bool,
        isAllRow: Bool,
        isSelected: Bool
    ) -> some View {
        HStack(spacing: 6) {
            if isAllRow {
                Image(systemName: "square.grid.2x2")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .frame(width: 15, height: 15)
            } else {
                VelumProcessIconView(processName: label, processPath: path, size: 15)
            }

            Text(label)
                .font(.caption.weight(isSelected ? .semibold : .regular))
                .foregroundStyle(isSelected ? Color.accentColor : Color.primary)
                .lineLimit(1)
                .truncationMode(.middle)

            Spacer(minLength: 2)

            if hasActive {
                Circle()
                    .fill(Color.green)
                    .frame(width: 5, height: 5)
            }

            Text("\(count)")
                .font(.caption2.monospacedDigit())
                .foregroundStyle(.secondary)
        }
        .padding(.horizontal, 6)
        .padding(.vertical, 3)
        .background(
            isSelected ? Color.accentColor.opacity(0.14) : Color.clear,
            in: RoundedRectangle(cornerRadius: 5, style: .continuous)
        )
        .contentShape(Rectangle())
        .help(
            isAllRow
                ? "Show requests from all clients (\(count))"
                : (path.map { "\(label)\n\($0)" } ?? label)
        )
    }
    #endif

    @ViewBuilder
    private var connectionsTable: some View {
        let rows = filteredConnections
        if let builder = VelumPlatformBridge.requestsTableBuilder, let navigation {
            builder(store, navigation, rows)
        } else if rows.isEmpty {
            ContentUnavailableView(
                "No Matching Requests",
                systemImage: "list.bullet.rectangle"
            )
            .frame(maxWidth: .infinity, maxHeight: .infinity)
        } else {
            #if os(macOS)
            Table(rows, selection: $store.selectedFlowId) {
                TableColumn("ID") { conn in
                    HStack(spacing: 5) {
                        Circle()
                            .fill(conn.active ? Color.green : Color.secondary.opacity(0.35))
                            .frame(width: 6, height: 6)
                        Text("\(conn.flowId)")
                            .font(.caption.monospacedDigit())
                            .foregroundStyle(.secondary)
                    }
                }
                .width(min: 52, ideal: 62, max: 80)

                TableColumn("Client") { conn in
                    HStack(spacing: 5) {
                        VelumProcessIconView(
                            processName: conn.processName,
                            processPath: conn.processPath,
                            size: 14
                        )
                        Text(conn.processName ?? "System")
                            .font(.caption)
                            .lineLimit(1)
                    }
                }
                .width(min: 85, ideal: 115, max: 160)

                TableColumn("Rule") { conn in
                    Text(conn.ruleSummary)
                        .font(.caption.monospaced())
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                        .truncationMode(.middle)
                }
                .width(min: 110, ideal: 165)

                TableColumn("Policy") { conn in
                    Text(conn.ruleAction)
                        .font(.caption.weight(.medium))
                        .foregroundStyle(policyColor(conn.ruleAction))
                        .lineLimit(1)
                }
                .width(min: 68, ideal: 95, max: 140)

                TableColumn("Up") { conn in
                    let upBps = store.displayedFlowRates[conn.flowId]?.txBps ?? 0
                    Text(upBps > 0 ? VelumFormatters.compactRate(upBps) : "-")
                        .font(.caption.monospacedDigit())
                        .foregroundStyle(upBps > 0 ? Color.accentColor : Color.secondary)
                        .lineLimit(1)
                }
                .width(min: 56, ideal: 70, max: 90)

                TableColumn("Down") { conn in
                    let downBps = store.displayedFlowRates[conn.flowId]?.rxBps ?? 0
                    Text(downBps > 0 ? VelumFormatters.compactRate(downBps) : "-")
                        .font(.caption.monospacedDigit())
                        .foregroundStyle(downBps > 0 ? Color.accentColor : Color.secondary)
                        .lineLimit(1)
                }
                .width(min: 56, ideal: 70, max: 90)

                TableColumn("Traffic") { conn in
                    Text(VelumFormatters.bytes(conn.txBytes &+ conn.rxBytes))
                        .font(.caption.monospacedDigit())
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                }
                .width(min: 58, ideal: 70, max: 88)

                TableColumn("Target") { conn in
                    Text("\(conn.targetHost):\(conn.targetPort)")
                        .font(.caption.monospaced())
                        .lineLimit(1)
                        .truncationMode(.middle)
                }
                .width(min: 150, ideal: 240)
            }
            .tableStyle(.inset(alternatesRowBackgrounds: true))
            #else
            List(rows, selection: $store.selectedFlowId) { conn in
                HStack(spacing: 8) {
                    Circle()
                        .fill(conn.active ? Color.green : Color.secondary.opacity(0.4))
                        .frame(width: 7, height: 7)
                    VStack(alignment: .leading, spacing: 2) {
                        Text("\(conn.targetHost):\(conn.targetPort)")
                            .font(.subheadline.monospaced())
                            .lineLimit(1)
                        Text("\(conn.processName ?? "System") · \(conn.ruleAction) · \(conn.protocolKind.displayName)")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                    Spacer()
                    let sample = store.flowRates[conn.flowId]
                    VStack(alignment: .trailing, spacing: 2) {
                        if let sample, sample.totalBps > 0 {
                            Text(
                                "\u{2191} \(VelumFormatters.compactRate(sample.txBps)) \u{2193} \(VelumFormatters.compactRate(sample.rxBps))"
                            )
                            .font(.caption2.weight(.semibold).monospacedDigit())
                            .foregroundStyle(Color.accentColor)
                            .lineLimit(1)
                        }
                        Text(VelumFormatters.bytes(conn.txBytes &+ conn.rxBytes))
                            .font(.caption.monospacedDigit())
                            .foregroundStyle(.secondary)
                    }
                }
                .tag(conn.flowId)
            }
            #endif
        }
    }

    private func policyColor(_ action: String) -> Color {
        if action.caseInsensitiveCompare("REJECT") == .orderedSame { return .red }
        if action.caseInsensitiveCompare("DIRECT") == .orderedSame { return .teal }
        return .primary
    }
}

/// Bottom collapsible Decision Inspector drawer showing 3-column flow attribution, separate live
/// upload/download rates, Finder reveal, and one-click rule creation without narrowing the main
/// request table (`V001`, `V008`, `V011`).
public struct DecisionInspectorView: View {
    public let connection: ConnectionSnapshot?
    public let liveRate: FlowRateSample?
    public let primaryInterface: String?
    public let onCreateHostRule: ((ConnectionSnapshot) -> Void)?
    public let onCreateProcessRule: ((ConnectionSnapshot) -> Void)?
    public let onKill: (UInt64) -> Void
    public let onDrainPolicy: (String) -> Void
    public let onClose: (() -> Void)?

    public init(
        connection: ConnectionSnapshot?,
        liveRate: FlowRateSample? = nil,
        primaryInterface: String?,
        onCreateHostRule: ((ConnectionSnapshot) -> Void)? = nil,
        onCreateProcessRule: ((ConnectionSnapshot) -> Void)? = nil,
        onKill: @escaping (UInt64) -> Void,
        onDrainPolicy: @escaping (String) -> Void,
        onClose: (() -> Void)? = nil
    ) {
        self.connection = connection
        self.liveRate = liveRate
        self.primaryInterface = primaryInterface
        self.onCreateHostRule = onCreateHostRule
        self.onCreateProcessRule = onCreateProcessRule
        self.onKill = onKill
        self.onDrainPolicy = onDrainPolicy
        self.onClose = onClose
    }

    public var body: some View {
        if let conn = connection {
            #if os(macOS)
            macHorizontalDrawer(conn)
            #else
            compactVerticalInspector(conn)
            #endif
        } else {
            ContentUnavailableView(
                "Select a Request",
                systemImage: "magnifyingglass"
            )
            .frame(maxWidth: .infinity, maxHeight: .infinity)
        }
    }

    #if os(macOS)
    private func macHorizontalDrawer(_ conn: ConnectionSnapshot) -> some View {
        let upBps = liveRate?.txBps ?? 0
        let downBps = liveRate?.rxBps ?? 0

        return VStack(alignment: .leading, spacing: 0) {
            HStack(spacing: 8) {
                VelumProcessIconView(
                    processName: conn.processName,
                    processPath: conn.processPath,
                    size: 18
                )
                Circle()
                    .fill(conn.active ? Color.green : Color.secondary.opacity(0.4))
                    .frame(width: 6, height: 6)
                Text("Flow #\(conn.flowId)")
                    .font(.system(size: 13, weight: .semibold).monospacedDigit())
                    .lineLimit(1)
                    .fixedSize(horizontal: true, vertical: false)

                Text("\(conn.targetHost):\(conn.targetPort)")
                    .font(.caption.monospaced())
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
                    .truncationMode(.middle)
                    .help("\(conn.targetHost):\(conn.targetPort)")

                Spacer(minLength: 8)

                if let onCreateHostRule {
                    Button {
                        onCreateHostRule(conn)
                    } label: {
                        Label("New Rule...", systemImage: "plus.circle")
                            .lineLimit(1)
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                    .fixedSize(horizontal: true, vertical: false)
                    .help("Create a routing rule from this flow")
                }

                if let onCreateProcessRule, let proc = conn.processName, !proc.isEmpty {
                    Button {
                        onCreateProcessRule(conn)
                    } label: {
                        Label("Process Rule...", systemImage: "app.badge.checkmark")
                            .lineLimit(1)
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                    .fixedSize(horizontal: true, vertical: false)
                    .help("Create a PROCESS-NAME rule for \(proc)")
                }

                if let path = conn.processPath, !path.isEmpty {
                    Button {
                        VelumPlatformBridge.revealProcessInFinder?(path)
                    } label: {
                        Label("Reveal", systemImage: "folder")
                            .lineLimit(1)
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                    .fixedSize(horizontal: true, vertical: false)
                    .help("Reveal \(path) in Finder")
                }

                Button("Drain Policy") {
                    onDrainPolicy(conn.ruleAction)
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
                .fixedSize(horizontal: true, vertical: false)
                .help("Terminate all active flows using \(conn.ruleAction)")

                if conn.active {
                    Button("Terminate", role: .destructive) {
                        onKill(conn.flowId)
                    }
                    .buttonStyle(.bordered)
                    .tint(.red)
                    .controlSize(.small)
                    .fixedSize(horizontal: true, vertical: false)
                    .help("Terminate Flow #\(conn.flowId)")
                }

                if let onClose {
                    Button {
                        onClose()
                    } label: {
                        Image(systemName: "xmark")
                            .font(.caption.weight(.semibold))
                    }
                    .buttonStyle(.borderless)
                    .help("Close Flow Inspector (Esc)")
                }
            }
            .padding(.horizontal, 14)
            .padding(.vertical, 8)

            Divider()

            GeometryReader { geo in
                let availWidth = max(geo.size.width - 28, 640)
                let col1Width = min(max(availWidth * 0.26, 220), 310)
                let col3Width = min(max(availWidth * 0.27, 268), 336)

                ScrollView(.vertical) {
                    HStack(alignment: .top, spacing: 14) {
                        // Column 1: Compact endpoint & process attribution
                        VStack(alignment: .leading, spacing: 6) {
                            compactKeyValueRow(
                                "Target",
                                "\(conn.targetHost):\(conn.targetPort)",
                                labelWidth: 58
                            )
                            if let dstIp = conn.dstIp, !dstIp.isEmpty {
                                compactKeyValueRow("Dest IP", dstIp, labelWidth: 58)
                            }
                            if conn.dstCountry != nil
                                || conn.dstAsn != nil
                                || !(conn.dstAsOrg ?? "").isEmpty
                            {
                                inlineGeoIpRow(conn, labelWidth: 58)
                            }
                            compactKeyValueRow(
                                "Process",
                                conn.processPid.map { "\(conn.clientDisplayName) (\($0))" }
                                    ?? conn.clientDisplayName,
                                labelWidth: 58
                            )
                            compactKeyValueRow(
                                "Inbound",
                                "\(conn.inbound.displayLabel) \u{00B7} \(conn.domainSource?.displayLabel ?? "Literal IP")",
                                labelWidth: 58
                            )
                        }
                        .frame(width: col1Width, alignment: .topLeading)

                        Divider()

                        // Column 2: Flexible routing & outbound chain (absorbs wide-window space)
                        VStack(alignment: .leading, spacing: 6) {
                            compactKeyValueRow(
                                "Policy",
                                "\(conn.ruleAction) (\(conn.evalMicros) us)",
                                labelWidth: 58
                            )
                            compactKeyValueRow("Rule", conn.ruleSummary, labelWidth: 58)
                            if let setName = conn.ruleSetName {
                                let suffix = conn.ruleSetLine.map { ":\($0)" } ?? ""
                                compactKeyValueRow(
                                    "Rule Set",
                                    "\(setName)\(suffix)",
                                    labelWidth: 58
                                )
                            }
                            compactKeyValueRow(
                                "Chain",
                                chainDisplayHops(for: conn).joined(separator: " -> "),
                                labelWidth: 58
                            )
                        }
                        .frame(maxWidth: .infinity, alignment: .topLeading)

                        Divider()

                        // Column 3: Throughput & timing waterfall
                        VStack(alignment: .leading, spacing: 6) {
                            compactKeyValueRow(
                                "Live Rate",
                                "Up \(VelumFormatters.compactRate(upBps)) / Down \(VelumFormatters.compactRate(downBps))",
                                labelWidth: 66
                            )
                            compactKeyValueRow(
                                "Traffic",
                                "Up \(VelumFormatters.bytes(conn.txBytes)) / Down \(VelumFormatters.bytes(conn.rxBytes))",
                                labelWidth: 66
                            )
                            let hs = conn.handshakeMs.map { "\($0) ms" } ?? "--"
                            let rtt = conn.rttMs.map { "\($0) ms" } ?? "--"
                            compactKeyValueRow(
                                "Handshake",
                                "\(hs) / RTT \(rtt)",
                                labelWidth: 66
                            )
                            if let waterfall = flowTimingWaterfall(for: conn) {
                                compactWaterfallBar(waterfall)
                            }
                        }
                        .frame(width: col3Width, alignment: .topLeading)
                    }
                    .padding(.horizontal, 14)
                    .padding(.vertical, 10)
                }
            }
        }
    }

    private func compactKeyValueRow(
        _ label: String,
        _ value: String,
        labelWidth: CGFloat = 68
    ) -> some View {
        HStack(alignment: .firstTextBaseline, spacing: 8) {
            Text(label)
                .font(.caption2.weight(.semibold))
                .foregroundStyle(.secondary)
                .lineLimit(1)
                .frame(width: labelWidth, alignment: .leading)
            Text(value)
                .font(.caption.monospaced())
                .lineLimit(2)
                .truncationMode(.middle)
                .textSelection(.enabled)
                .help(value)
                .frame(maxWidth: .infinity, alignment: .leading)
        }
    }

    private func inlineGeoIpRow(_ conn: ConnectionSnapshot, labelWidth: CGFloat = 68) -> some View {
        HStack(alignment: .center, spacing: 8) {
            Text("GeoIP")
                .font(.caption2.weight(.semibold))
                .foregroundStyle(.secondary)
                .lineLimit(1)
                .frame(width: labelWidth, alignment: .leading)
            HStack(spacing: 5) {
                if let country = conn.dstCountry, !country.isEmpty {
                    CapabilityChip(country, tint: .blue)
                }
                if let asn = conn.dstAsn {
                    CapabilityChip("AS\(asn)", tint: .indigo)
                }
                if let org = conn.dstAsOrg, !org.isEmpty {
                    Text(org)
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                        .truncationMode(.tail)
                        .help(org)
                }
            }
            .frame(maxWidth: .infinity, alignment: .leading)
        }
    }

    private func compactWaterfallBar(_ waterfall: VelumTimingWaterfall) -> some View {
        VStack(alignment: .leading, spacing: 5) {
            GeometryReader { geo in
                HStack(spacing: 1.5) {
                    ForEach(waterfall.segments) { seg in
                        Rectangle()
                            .fill(waterfallColor(seg.kind))
                            .frame(width: max(geo.size.width * CGFloat(seg.fraction) - 1.5, 3))
                    }
                }
            }
            .frame(height: 6)
            .clipShape(Capsule())

            HStack(spacing: 10) {
                ForEach(waterfall.segments) { seg in
                    HStack(spacing: 3.5) {
                        Circle()
                            .fill(waterfallColor(seg.kind))
                            .frame(width: 5.5, height: 5.5)
                        Text("\(seg.kind.displayLabel) \(seg.formattedDuration)")
                            .font(.caption2.monospacedDigit())
                            .foregroundStyle(.secondary)
                            .lineLimit(1)
                            .fixedSize(horizontal: true, vertical: false)
                    }
                }
                Spacer(minLength: 0)
            }
        }
        .padding(.top, 2)
    }
    #endif

    private func compactVerticalInspector(_ conn: ConnectionSnapshot) -> some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 11) {
                HStack(spacing: 8) {
                    VelumProcessIconView(
                        processName: conn.processName,
                        processPath: conn.processPath,
                        size: 20
                    )
                    VStack(alignment: .leading, spacing: 1) {
                        HStack(spacing: 5) {
                            Circle()
                                .fill(conn.active ? Color.green : Color.secondary.opacity(0.4))
                                .frame(width: 6, height: 6)
                            Text("Flow #\(conn.flowId)")
                                .font(.headline.monospacedDigit())
                                .lineLimit(1)
                        }
                        if let rate = liveRate, rate.totalBps > 0 {
                            Text(
                                "\u{2191} \(VelumFormatters.compactRate(rate.txBps)) / \u{2193} \(VelumFormatters.compactRate(rate.rxBps))"
                            )
                            .font(.caption2.monospacedDigit())
                            .foregroundStyle(Color.accentColor)
                            .lineLimit(1)
                        }
                    }
                    Spacer()
                    if let onClose {
                        Button {
                            onClose()
                        } label: {
                            Image(systemName: "xmark")
                                .font(.caption.weight(.semibold))
                        }
                        .buttonStyle(.borderless)
                    }
                }

                Divider()

                VStack(alignment: .leading, spacing: 6) {
                    detailRow("Target", "\(conn.targetHost):\(conn.targetPort)")
                    if let dstIp = conn.dstIp, !dstIp.isEmpty {
                        detailRow("Destination IP", dstIp)
                    }
                    if conn.dstCountry != nil
                        || conn.dstAsn != nil
                        || !(conn.dstAsOrg ?? "").isEmpty
                    {
                        geoIpAttributionRow(conn)
                    }
                    detailRow(
                        "Process / PID",
                        conn.processPid.map { "\(conn.clientDisplayName) (\($0))" }
                            ?? conn.clientDisplayName
                    )
                    detailRow("Inbound", conn.inbound.displayLabel)
                    detailRow("Domain Source", conn.domainSource?.displayLabel ?? "Literal IP")
                }

                Divider()

                VStack(alignment: .leading, spacing: 6) {
                    detailRow("Policy", conn.ruleAction)
                    detailRow("Matched Rule", conn.ruleSummary)
                    detailRow("Eval Time", "\(conn.evalMicros) us")
                    if let setName = conn.ruleSetName {
                        let suffix = conn.ruleSetLine.map { ":\($0)" } ?? ""
                        detailRow("Rule Set", "\(setName)\(suffix)")
                    }
                    detailRow("Outbound Chain", chainDisplayHops(for: conn).joined(separator: " -> "))
                }

                Divider()

                VStack(alignment: .leading, spacing: 6) {
                    let upBps = liveRate?.txBps ?? 0
                    let downBps = liveRate?.rxBps ?? 0
                    detailRow(
                        "Live Rate",
                        "Up \(VelumFormatters.compactRate(upBps)) / Down \(VelumFormatters.compactRate(downBps))"
                    )
                    detailRow(
                        "Traffic",
                        "Up \(VelumFormatters.bytes(conn.txBytes)) / Down \(VelumFormatters.bytes(conn.rxBytes))"
                    )
                    let hs = conn.handshakeMs.map { "\($0) ms" } ?? "--"
                    let rtt = conn.rttMs.map { "\($0) ms" } ?? "--"
                    detailRow("Handshake / RTT", "\(hs) / \(rtt)")
                    if let waterfall = flowTimingWaterfall(for: conn) {
                        timingWaterfallCard(waterfall)
                    }
                }

                Divider()

                VStack(alignment: .leading, spacing: 6) {
                    if let onCreateHostRule {
                        Button {
                            onCreateHostRule(conn)
                        } label: {
                            Label("New Rule...", systemImage: "plus.circle")
                                .frame(maxWidth: .infinity, alignment: .leading)
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.small)
                    }
                    if let onCreateProcessRule, let proc = conn.processName, !proc.isEmpty {
                        Button {
                            onCreateProcessRule(conn)
                        } label: {
                            Label("New Process Rule...", systemImage: "app.badge.checkmark")
                                .frame(maxWidth: .infinity, alignment: .leading)
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.small)
                    }
                    HStack(spacing: 8) {
                        if conn.active {
                            Button("Terminate Flow", role: .destructive) {
                                onKill(conn.flowId)
                            }
                            .buttonStyle(.bordered)
                            .tint(.red)
                            .controlSize(.small)
                        }
                        Button("Drain Policy") {
                            onDrainPolicy(conn.ruleAction)
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.small)
                    }
                }
            }
            .padding(14)
        }
    }

    private func chainDisplayHops(for conn: ConnectionSnapshot) -> [String] {
        var hops: [String] = []
        hops.append(contentsOf: conn.outboundChain)
        if let iface = primaryInterface, !iface.isEmpty {
            hops.append(iface)
        }
        return hops.isEmpty ? [conn.ruleAction] : hops
    }

    private func geoIpAttributionRow(_ conn: ConnectionSnapshot) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            Text("GeoIP / ASN")
                .font(.caption2.weight(.semibold))
                .foregroundStyle(.secondary)
            HStack(spacing: 5) {
                if let country = conn.dstCountry, !country.isEmpty {
                    CapabilityChip(country, tint: .blue)
                }
                if let asn = conn.dstAsn {
                    CapabilityChip("AS\(asn)", tint: .indigo)
                }
                if let org = conn.dstAsOrg, !org.isEmpty {
                    Text(org)
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                        .truncationMode(.tail)
                }
            }
        }
    }

    private func flowTimingWaterfall(for conn: ConnectionSnapshot) -> VelumTimingWaterfall? {
        let hasAnyPhase =
            conn.dnsResolveMs != nil
            || conn.handshakeMs != nil
            || conn.firstByteMs != nil
            || conn.evalMicros > 0
        guard hasAnyPhase else { return nil }
        return VelumTimingWaterfall(
            dnsResolveMs: conn.dnsResolveMs,
            evalMicros: conn.evalMicros,
            handshakeMs: conn.handshakeMs,
            firstByteMs: conn.firstByteMs
        )
    }

    private func timingWaterfallCard(_ waterfall: VelumTimingWaterfall) -> some View {
        VStack(alignment: .leading, spacing: 7) {
            HStack {
                Text("Timing Waterfall")
                    .font(.caption2.weight(.semibold))
                    .foregroundStyle(.secondary)
                Spacer()
                Text(
                    waterfall.totalMicros < 1_000
                        ? "\(waterfall.totalMicros) us"
                        : "\(waterfall.totalMicros / 1_000) ms"
                )
                .font(.caption2.monospacedDigit())
                .foregroundStyle(.secondary)
            }

            GeometryReader { geo in
                HStack(spacing: 1.5) {
                    ForEach(waterfall.segments) { seg in
                        Rectangle()
                            .fill(waterfallColor(seg.kind))
                            .frame(width: max(geo.size.width * CGFloat(seg.fraction) - 1.5, 3))
                    }
                }
            }
            .frame(height: 8)
            .clipShape(Capsule())

            LazyVGrid(
                columns: [
                    GridItem(.flexible(), alignment: .leading),
                    GridItem(.flexible(), alignment: .leading),
                ],
                alignment: .leading,
                spacing: 4
            ) {
                ForEach(waterfall.segments) { seg in
                    HStack(spacing: 4) {
                        Circle()
                            .fill(waterfallColor(seg.kind))
                            .frame(width: 6, height: 6)
                        Text(seg.kind.displayLabel)
                            .font(.caption2.weight(.medium))
                            .foregroundStyle(.secondary)
                        Text(seg.formattedDuration)
                            .font(.caption2.monospacedDigit())
                            .foregroundStyle(.primary)
                    }
                }
            }
        }
        .velumWell(padding: 8)
    }

    private func waterfallColor(_ kind: VelumTimingWaterfall.StageKind) -> Color {
        switch kind {
        case .dns: return .blue
        case .rule: return .purple
        case .dial: return .orange
        case .ttfb: return .green
        }
    }

    private func detailRow(_ label: String, _ value: String) -> some View {
        VStack(alignment: .leading, spacing: 2) {
            Text(label)
                .font(.caption2.weight(.semibold))
                .foregroundStyle(.secondary)
            Text(value)
                .font(.caption.monospaced())
                #if !os(tvOS)
                .textSelection(.enabled)
                #endif
                .frame(maxWidth: .infinity, alignment: .leading)
        }
    }
}
#endif
