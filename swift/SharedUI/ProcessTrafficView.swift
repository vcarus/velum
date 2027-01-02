#if canImport(SwiftUI)
import SwiftUI

/// High-density `Processes` section (`Cmd+4`) aggregating live per-process throughput (`B/s`) as
/// well as persisted Surge-style per-process traffic (`Today`, `Month`, `Last Mo`), native app
/// icons, Finder reveal, one-click `PROCESS-NAME` rule creation, and cross-navigation into
/// `Requests` (`V001`, `V008`, `V010`).
public struct ProcessTrafficView: View {
    @Bindable public var store: VelumStore
    public var navigation: VelumNavigationState?

    private enum ProcessScope: String, CaseIterable, Identifiable {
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

    private enum SortOrder: String, CaseIterable, Identifiable {
        case speed = "Speed"
        case totalBytes = "Traffic"
        case activeFlows = "Active"
        var id: String { rawValue }
    }

    private struct ProcessSummary: Identifiable, Hashable {
        let name: String
        let activeCount: Int
        let totalCount: UInt64
        let liveBps: UInt64
        let txBytes: UInt64
        let rxBytes: UInt64
        let path: String?

        var id: String { name }
        var totalBytes: UInt64 { txBytes &+ rxBytes }
    }

    @State private var scope: ProcessScope = .session
    @State private var sortOrder: SortOrder = .speed
    @State private var searchText: String = ""
    @State private var localSelectedProcess: String? = nil
    @State private var localRuleSeed: RuleCreationSeed? = nil
    @FocusState private var isSearchFocused: Bool

    public init(store: VelumStore, navigation: VelumNavigationState? = nil) {
        self.store = store
        self.navigation = navigation
    }

    private var selectedProcessBinding: Binding<String?> {
        Binding(
            get: { navigation?.selectedProcessName ?? localSelectedProcess },
            set: { newValue in
                localSelectedProcess = newValue
                navigation?.selectedProcessName = newValue
            }
        )
    }

    private func triggerRuleCreator(_ seed: RuleCreationSeed) {
        if let navigation {
            navigation.presentRuleCreator(seed)
        } else {
            localRuleSeed = seed
        }
    }

    private var summaries: [ProcessSummary] {
        let query = searchText.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()

        if scope != .session {
            let rows = store.trafficStats?.byProcess ?? []
            let filtered: [ProcessSummary] = rows.compactMap { entry in
                if !query.isEmpty && !entry.name.lowercased().contains(query) {
                    return nil
                }
                return ProcessSummary(
                    name: entry.name,
                    activeCount: 0,
                    totalCount: entry.requests,
                    liveBps: 0,
                    txBytes: entry.txBytes,
                    rxBytes: entry.rxBytes,
                    path: entry.path
                )
            }
            return filtered.sorted { lhs, rhs in
                if lhs.totalBytes != rhs.totalBytes { return lhs.totalBytes > rhs.totalBytes }
                if lhs.totalCount != rhs.totalCount { return lhs.totalCount > rhs.totalCount }
                return lhs.name < rhs.name
            }
        }

        var grouped: [String: [ConnectionSnapshot]] = [:]
        for conn in store.connections {
            let name = conn.processName ?? "System / Unknown"
            grouped[name, default: []].append(conn)
        }
        let items: [ProcessSummary] = grouped.compactMap { name, rows in
            if !query.isEmpty && !name.lowercased().contains(query) {
                return nil
            }
            var tx: UInt64 = 0
            var rx: UInt64 = 0
            var active = 0
            for r in rows {
                tx &+= r.txBytes
                rx &+= r.rxBytes
                if r.active { active += 1 }
            }
            let path = rows.compactMap(\.processPath).first
            let rateKey = rows.first?.processName ?? "System"
            let liveBps = store.processRates[rateKey]?.totalBps ?? 0
            return ProcessSummary(
                name: name,
                activeCount: active,
                totalCount: UInt64(rows.count),
                liveBps: liveBps,
                txBytes: tx,
                rxBytes: rx,
                path: path
            )
        }

        return items.sorted { lhs, rhs in
            switch sortOrder {
            case .speed:
                if lhs.liveBps != rhs.liveBps { return lhs.liveBps > rhs.liveBps }
                if lhs.totalBytes != rhs.totalBytes { return lhs.totalBytes > rhs.totalBytes }
                return lhs.name < rhs.name
            case .totalBytes:
                if lhs.totalBytes != rhs.totalBytes { return lhs.totalBytes > rhs.totalBytes }
                if lhs.activeCount != rhs.activeCount { return lhs.activeCount > rhs.activeCount }
                return lhs.name < rhs.name
            case .activeFlows:
                if lhs.activeCount != rhs.activeCount { return lhs.activeCount > rhs.activeCount }
                if lhs.totalBytes != rhs.totalBytes { return lhs.totalBytes > rhs.totalBytes }
                return lhs.name < rhs.name
            }
        }
    }

    private var selectedSummary: ProcessSummary? {
        let current = selectedProcessBinding.wrappedValue
        if let current, let match = summaries.first(where: { $0.name == current }) {
            return match
        }
        return summaries.first
    }

    public var body: some View {
        HStack(spacing: 0) {
            leftProcessList
                .frame(
                    minWidth: 248,
                    idealWidth: 264,
                    maxWidth: 280,
                    maxHeight: .infinity,
                    alignment: .top
                )
            Divider()
            rightProcessDetail
                .frame(maxWidth: .infinity, maxHeight: .infinity)
                .velumCanvasBackground()
        }
        #if os(macOS)
        .toolbar {
            ToolbarItem(placement: .principal) {
                Picker("Scope", selection: $scope) {
                    ForEach(ProcessScope.allCases) { item in
                        Text(item.rawValue).tag(item)
                    }
                }
                .pickerStyle(.segmented)
                .labelsHidden()
                .frame(width: 230)
            }

            ToolbarItemGroup(placement: .primaryAction) {
                if scope == .session {
                    Picker("Sort", selection: $sortOrder) {
                        ForEach(SortOrder.allCases) { order in
                            Text(order.rawValue).tag(order)
                        }
                    }
                    .pickerStyle(.segmented)
                    .labelsHidden()
                    .frame(width: 170)
                }

                VelumSearchField(
                    prompt: "Filter processes",
                    text: $searchText,
                    width: 168,
                    isFocused: $isSearchFocused
                )
            }
        }
        #endif
        .task {
            if store.connections.isEmpty {
                await store.refreshConnections(filter: ConnectionFilter(activeOnly: false))
            }
            if let period = scope.statPeriod {
                await store.refreshTrafficStats(period: period)
            }
            if selectedProcessBinding.wrappedValue == nil {
                selectedProcessBinding.wrappedValue = summaries.first?.name
            }
        }
        .onChange(of: scope) { _, next in
            if let period = next.statPeriod {
                Task { await store.refreshTrafficStats(period: period) }
            }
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

    private var leftProcessList: some View {
        VStack(spacing: 0) {
            #if !os(macOS)
            VStack(spacing: 8) {
                Picker("Scope", selection: $scope) {
                    ForEach(ProcessScope.allCases) { item in
                        Text(item.rawValue).tag(item)
                    }
                }
                .pickerStyle(.segmented)
                .labelsHidden()
                .controlSize(.small)

                VelumSearchField(
                    prompt: "Filter processes",
                    text: $searchText,
                    width: nil,
                    isFocused: $isSearchFocused
                )

                if scope == .session {
                    Picker("Sort", selection: $sortOrder) {
                        ForEach(SortOrder.allCases) { order in
                            Text(order.rawValue).tag(order)
                        }
                    }
                    .pickerStyle(.segmented)
                    .labelsHidden()
                    .controlSize(.small)
                }
            }
            .padding(10)

            Divider()
            #endif

            if summaries.isEmpty {
                ContentUnavailableView("No Process Traffic", systemImage: "terminal")
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
            } else {
                List(summaries, selection: selectedProcessBinding) { item in
                    HStack(spacing: 8) {
                        VelumProcessIconView(
                            processName: item.name,
                            processPath: item.path,
                            size: 20
                        )
                        VStack(alignment: .leading, spacing: 2) {
                            Text(item.name)
                                .font(.subheadline.weight(.medium))
                                .lineLimit(1)
                            if scope == .session {
                                Text("\(item.activeCount) / \(item.totalCount) flows")
                                    .font(.caption2.monospacedDigit())
                                    .foregroundStyle(.secondary)
                            } else {
                                Text("\(item.totalCount) requests")
                                    .font(.caption2.monospacedDigit())
                                    .foregroundStyle(.secondary)
                            }
                        }
                        Spacer()
                        VStack(alignment: .trailing, spacing: 2) {
                            if item.liveBps > 0 {
                                Text(VelumFormatters.compactRate(item.liveBps))
                                    .font(.caption2.weight(.semibold).monospacedDigit())
                                    .foregroundStyle(Color.accentColor)
                            }
                            Text(VelumFormatters.bytes(item.totalBytes))
                                .font(.caption.monospacedDigit())
                                .foregroundStyle(.secondary)
                        }
                    }
                    .padding(.vertical, 2)
                    .tag(item.name)
                    #if !os(tvOS)
                    .help(item.path.map { "\(item.name)\n\($0)" } ?? item.name)
                    #endif
                }
                #if os(macOS)
                .listStyle(.inset)
                #endif
            }
        }
    }

    @ViewBuilder
    private var rightProcessDetail: some View {
        if let proc = selectedSummary {
            let rows = store.connections.filter { ($0.processName ?? "System / Unknown") == proc.name }
            let topHosts = aggregateHosts(rows)
            let policyBreakdown = aggregatePolicies(rows)

            ScrollView {
                VStack(alignment: .leading, spacing: 14) {
                    VStack(alignment: .leading, spacing: 10) {
                        HStack(alignment: .center, spacing: 12) {
                            VelumProcessIconView(
                                processName: proc.name,
                                processPath: proc.path,
                                size: 32
                            )
                            VStack(alignment: .leading, spacing: 2) {
                                Text(proc.name)
                                    .font(.title3.weight(.semibold))
                                    .lineLimit(1)
                                    .truncationMode(.middle)
                                    #if !os(tvOS)
                                    .help(proc.name)
                                    #endif
                                if let path = proc.path, !path.isEmpty {
                                    Text(path)
                                        .font(.caption.monospaced())
                                        .foregroundStyle(.secondary)
                                        .lineLimit(1)
                                        .truncationMode(.middle)
                                        .help(path)
                                }
                            }
                            Spacer(minLength: 0)
                        }

                        HStack(spacing: 8) {
                            Button {
                                triggerRuleCreator(
                                    RuleCreationSeed(
                                        kind: .processName,
                                        pattern: proc.name,
                                        suggestedPolicy: policyBreakdown.first?.name ?? "DIRECT",
                                        contextHost: topHosts.first?.name,
                                        contextProcessName: proc.name
                                    )
                                )
                            } label: {
                                Label("New Rule...", systemImage: "plus.circle")
                                    .lineLimit(1)
                            }
                            .buttonStyle(.bordered)
                            .controlSize(.small)
                            .fixedSize(horizontal: true, vertical: false)
                            #if !os(tvOS)
                            .help("Create a routing rule for \(proc.name)")
                            #endif

                            #if os(macOS)
                            if let path = proc.path, !path.isEmpty {
                                Button {
                                    VelumPlatformBridge.revealProcessInFinder?(path)
                                } label: {
                                    Label("Reveal in Finder", systemImage: "folder")
                                        .lineLimit(1)
                                }
                                .buttonStyle(.bordered)
                                .controlSize(.small)
                                .fixedSize(horizontal: true, vertical: false)
                            }
                            #endif

                            Spacer(minLength: 4)

                            if let navigation {
                                Button {
                                    navigation.openRequests(client: proc.name)
                                } label: {
                                    Label(
                                        "Inspect in Dashboard",
                                        systemImage: "arrow.up.forward.square"
                                    )
                                    .lineLimit(1)
                                }
                                .buttonStyle(.borderedProminent)
                                .controlSize(.small)
                                .fixedSize(horizontal: true, vertical: false)
                            }
                        }
                    }

                    LazyVGrid(
                        columns: [
                            GridItem(.flexible(minimum: 115), spacing: 10),
                            GridItem(.flexible(minimum: 115), spacing: 10),
                            GridItem(.flexible(minimum: 115), spacing: 10),
                            GridItem(.flexible(minimum: 115), spacing: 10),
                        ],
                        spacing: 10
                    ) {
                        if scope == .session {
                            kpiWell(
                                title: "Live Rate",
                                value: proc.liveBps > 0 ? VelumFormatters.compactRate(proc.liveBps) : "0 B/s",
                                accent: proc.liveBps > 0
                            )
                        } else {
                            kpiWell(
                                title: "Total (\(scope.rawValue))",
                                value: VelumFormatters.bytes(proc.totalBytes),
                                accent: true
                            )
                        }
                        kpiWell(title: "Upload", value: VelumFormatters.bytes(proc.txBytes))
                        kpiWell(title: "Download", value: VelumFormatters.bytes(proc.rxBytes))
                        kpiWell(
                            title: scope == .session ? "Active / Total Flows" : "Requests",
                            value: scope == .session
                                ? "\(proc.activeCount) / \(proc.totalCount)"
                                : "\(proc.totalCount)"
                        )
                    }

                    if !rows.isEmpty {
                        HStack(alignment: .top, spacing: 12) {
                            VStack(alignment: .leading, spacing: 8) {
                                VelumSectionEyebrow("Live Session Target Hosts")
                                ForEach(topHosts.prefix(14), id: \.name) { item in
                                    HStack {
                                        Text(item.name)
                                            .font(.caption.monospaced())
                                            .lineLimit(1)
                                            .truncationMode(.middle)
                                            #if !os(tvOS)
                                            .help(item.name)
                                            #endif
                                        Spacer()
                                        Text("\(item.count) \u{00B7} \(VelumFormatters.bytes(item.bytes))")
                                            .font(.caption.monospacedDigit())
                                            .foregroundStyle(.secondary)
                                    }
                                }
                            }
                            .frame(maxWidth: .infinity, alignment: .topLeading)
                            .velumPane()

                            VStack(alignment: .leading, spacing: 8) {
                                VelumSectionEyebrow("Live Session Policies")
                                ForEach(policyBreakdown.prefix(14), id: \.name) { item in
                                    HStack {
                                        Text(item.name)
                                            .font(.caption.weight(.medium))
                                            .lineLimit(1)
                                            #if !os(tvOS)
                                            .help(item.name)
                                            #endif
                                        Spacer()
                                        Text("\(item.count) \u{00B7} \(VelumFormatters.bytes(item.bytes))")
                                            .font(.caption.monospacedDigit())
                                            .foregroundStyle(.secondary)
                                    }
                                }
                            }
                            .frame(maxWidth: 250, alignment: .topLeading)
                            .velumPane()
                        }
                    } else if scope != .session {
                        Text("Persisted period totals are aggregated per process. Switch to Session to inspect active flows and target hosts.")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                            .velumPane()
                    }
                }
                .padding(16)
            }
        } else {
            ContentUnavailableView("Select a Process", systemImage: "terminal")
                .frame(maxWidth: .infinity, maxHeight: .infinity)
        }
    }

    private func kpiWell(title: String, value: String, accent: Bool = false) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(title)
                .font(.caption2)
                .foregroundStyle(.secondary)
                .lineLimit(1)
            Text(value)
                .font(.headline.weight(.semibold).monospacedDigit())
                .foregroundStyle(accent ? Color.accentColor : Color.primary)
                .lineLimit(1)
                .minimumScaleFactor(0.85)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .velumPane(padding: 10)
    }

    private struct BucketStat {
        let name: String
        let count: Int
        let bytes: UInt64
    }

    private func aggregateHosts(_ rows: [ConnectionSnapshot]) -> [BucketStat] {
        var map: [String: (Int, UInt64)] = [:]
        for r in rows {
            let cur = map[r.targetHost] ?? (0, 0)
            map[r.targetHost] = (cur.0 + 1, cur.1 &+ r.txBytes &+ r.rxBytes)
        }
        return map
            .map { BucketStat(name: $0.key, count: $0.value.0, bytes: $0.value.1) }
            .sorted { $0.bytes != $1.bytes ? $0.bytes > $1.bytes : $0.count > $1.count }
    }

    private func aggregatePolicies(_ rows: [ConnectionSnapshot]) -> [BucketStat] {
        var map: [String: (Int, UInt64)] = [:]
        for r in rows {
            let cur = map[r.ruleAction] ?? (0, 0)
            map[r.ruleAction] = (cur.0 + 1, cur.1 &+ r.txBytes &+ r.rxBytes)
        }
        return map
            .map { BucketStat(name: $0.key, count: $0.value.0, bytes: $0.value.1) }
            .sorted { $0.bytes != $1.bytes ? $0.bytes > $1.bytes : $0.count > $1.count }
    }
}
#endif
