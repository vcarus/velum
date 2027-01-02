#if canImport(SwiftUI)
import SwiftUI

/// High-density `Requests` section (`Cmd+3`) pairing a process icon sidebar, native AppKit
/// `NSTableView` bridge (`VelumPlatformBridge.requestsTableBuilder`), Pause/Resume stream freeze,
/// and a right Decision Inspector with one-click rule creation (`V001`, `V008`).
public struct ActivityDashboardView: View {
    @Bindable public var store: VelumStore
    public var navigation: VelumNavigationState?

    private enum ScopeFilter: String, CaseIterable, Identifiable {
        case recent = "Recent"
        case active = "Active"
        var id: String { rawValue }
    }

    @State private var scope: ScopeFilter = .recent
    @State private var searchText: String = ""
    @State private var policyFilter: String = ""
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
            let name = conn.processName ?? "System / Unknown"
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
        let query = searchText.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let selectedClient = activeClientFilter
        return store.connections.filter { conn in
            if scope == .active && !conn.active {
                return false
            }
            if !policyFilter.isEmpty && conn.ruleAction != policyFilter {
                return false
            }
            if let selectedClient {
                let proc = conn.processName ?? "System / Unknown"
                if proc != selectedClient {
                    return false
                }
            }
            if !query.isEmpty {
                let haystacks: [String] = [
                    conn.targetHost,
                    "\(conn.targetHost):\(conn.targetPort)",
                    conn.processName ?? "",
                    conn.ruleSummary,
                    conn.ruleAction,
                    conn.outboundChain.joined(separator: " "),
                ]
                if !haystacks.contains(where: { $0.lowercased().contains(query) }) {
                    return false
                }
            }
            return true
        }
    }

    public var body: some View {
        VStack(spacing: 0) {
            toolbar
            Divider()
            contentLayout
        }
        .task {
            await store.refreshConnections(filter: ConnectionFilter(activeOnly: false))
        }
        .onChange(of: navigation?.searchFocusGeneration ?? 0) { _, _ in
            isSearchFocused = true
        }
        .sheet(item: $localRuleSeed) { seed in
            RuleEditorSheet(store: store, seed: seed) {
                localRuleSeed = nil
            }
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

            TextField("Filter host, process, rule, policy...", text: $searchText)
                .velumRoundedTextField()
                .controlSize(.small)
                .focused($isSearchFocused)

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
            clientSidebar
                .frame(width: 185)
            Divider()
            #endif

            connectionsTable
                .frame(maxWidth: .infinity, maxHeight: .infinity)

            if let selected = store.selectedConnection {
                Divider()
                DecisionInspectorView(
                    connection: selected,
                    liveRate: store.flowRates[selected.flowId],
                    primaryInterface: store.overview?.primaryInterface,
                    onCreateHostRule: { conn in
                        triggerRuleCreator(
                            RuleCreationSeed(
                                kind: .domainSuffix,
                                pattern: conn.targetHost,
                                suggestedPolicy: conn.ruleAction
                            )
                        )
                    },
                    onCreateProcessRule: { conn in
                        triggerRuleCreator(
                            RuleCreationSeed(
                                kind: .processName,
                                pattern: conn.processName ?? "",
                                suggestedPolicy: conn.ruleAction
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
                .frame(width: 290)
            }
        }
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

                TableColumn("Speed") { conn in
                    let bps = store.flowRates[conn.flowId]?.totalBps ?? 0
                    Text(bps > 0 ? VelumFormatters.compactRate(bps) : "-")
                        .font(.caption.monospacedDigit())
                        .foregroundStyle(bps > 0 ? Color.accentColor : Color.secondary)
                        .lineLimit(1)
                }
                .width(min: 58, ideal: 72, max: 88)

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
                    let bps = store.flowRates[conn.flowId]?.totalBps ?? 0
                    VStack(alignment: .trailing, spacing: 2) {
                        if bps > 0 {
                            Text(VelumFormatters.compactRate(bps))
                                .font(.caption2.weight(.semibold).monospacedDigit())
                                .foregroundStyle(Color.accentColor)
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

/// Right collapsible Decision Inspector showing flow attribution, live per-flow rates, Finder
/// reveal, and one-click rule creation (`V001`, `V008`).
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
                            }
                            if let rate = liveRate, rate.totalBps > 0 {
                                Text(
                                    "\u{2191} \(VelumFormatters.compactRate(rate.txBps)) / \u{2193} \(VelumFormatters.compactRate(rate.rxBps))"
                                )
                                .font(.caption2.monospacedDigit())
                                .foregroundStyle(Color.accentColor)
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
                            .help("Close inspector")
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
                            conn.processPid.map { "\(conn.processName ?? "Unknown") (\($0))" }
                                ?? (conn.processName ?? "Unknown")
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
                                Label("New Host Rule...", systemImage: "plus.circle")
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
                        #if os(macOS)
                        if let path = conn.processPath, !path.isEmpty {
                            Button {
                                VelumPlatformBridge.revealProcessInFinder?(path)
                            } label: {
                                Label("Reveal in Finder", systemImage: "folder")
                                    .frame(maxWidth: .infinity, alignment: .leading)
                            }
                            .buttonStyle(.bordered)
                            .controlSize(.small)
                        }
                        #endif

                        HStack(spacing: 8) {
                            if conn.active {
                                Button("Terminate Flow", role: .destructive) {
                                    onKill(conn.flowId)
                                }
                                .buttonStyle(.borderedProminent)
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
        } else {
            ContentUnavailableView(
                "Select a Request",
                systemImage: "magnifyingglass"
            )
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
