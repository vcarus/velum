#if canImport(SwiftUI)
import SwiftUI

/// Multi-period, multi-dimension `Traffic` analytics view (`Cmd+2`) supporting `Session`, `Today`,
/// `Month`, and `Last Mo` periods across `Clients`, `Hosts`, and `Policies`, with period-coherent
/// summaries, a 24-hour `Hourly Distribution` chart on `Today`, and safe history reset confirmation
/// (`V008`, `V010`, `V011`).
public struct ProcessTrafficView: View {
    @Bindable public var store: VelumStore
    public var navigation: VelumNavigationState?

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

    private enum DimensionTab: String, CaseIterable, Identifiable {
        case clients = "Clients"
        case hosts = "Hosts"
        case policies = "Policies"

        var id: String { rawValue }
    }

    private enum SortOrder: String, CaseIterable, Identifiable {
        case liveSpeed = "Live Speed"
        case totalTraffic = "Total Traffic"
        case activeFlows = "Active Flows"
        case upload = "Upload"
        case download = "Download"
        case requests = "Requests"

        var id: String { rawValue }

        static func validOrders(for scope: TrafficScope) -> [SortOrder] {
            if scope == .session {
                return [.liveSpeed, .totalTraffic, .activeFlows, .requests]
            }
            return [.totalTraffic, .upload, .download, .requests]
        }
    }

    private struct RankedEntry: Identifiable, Hashable {
        let name: String
        let path: String?
        let activeFlows: Int
        let requests: UInt64
        let liveBps: UInt64
        let txBytes: UInt64
        let rxBytes: UInt64

        var id: String { name }
        var totalBytes: UInt64 { txBytes &+ rxBytes }
    }

    private struct PeriodSummaryMetrics {
        let directBytes: UInt64
        let proxyBytes: UInt64
        let totalBytes: UInt64
        let uploadBytes: UInt64
        let downloadBytes: UInt64
        let requests: UInt64
        let requestsLabel: String
    }

    @State private var scope: TrafficScope = .today
    @State private var dimension: DimensionTab = .clients
    @State private var sortOrder: SortOrder = .totalTraffic
    @State private var searchText: String = ""
    @State private var localSelectedItem: String? = nil
    @State private var localRuleSeed: RuleCreationSeed? = nil
    @State private var showResetConfirmation: Bool = false
    @FocusState private var isSearchFocused: Bool

    public init(store: VelumStore, navigation: VelumNavigationState? = nil) {
        self.store = store
        self.navigation = navigation
    }

    private var selectedItemBinding: Binding<String?> {
        Binding(
            get: {
                if dimension == .clients, let navProc = navigation?.selectedProcessName {
                    return navProc
                }
                return localSelectedItem
            },
            set: { newValue in
                localSelectedItem = newValue
                if dimension == .clients {
                    navigation?.selectedProcessName = newValue
                }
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

    private var periodMetrics: PeriodSummaryMetrics {
        if scope == .session {
            let totals = store.overview?.trafficTotals ?? TrafficTotals()
            let direct = totals.directTx &+ totals.directRx
            let proxy = totals.proxyTx &+ totals.proxyRx
            let activeFlows = (store.overview?.activeTcpFlows ?? 0)
                + (store.overview?.activeUdpFlows ?? 0)
            return PeriodSummaryMetrics(
                directBytes: direct,
                proxyBytes: proxy,
                totalBytes: direct &+ proxy,
                uploadBytes: totals.directTx &+ totals.proxyTx,
                downloadBytes: totals.directRx &+ totals.proxyRx,
                requests: UInt64(max(activeFlows, 0)),
                requestsLabel: "Active Flows"
            )
        }
        let summary: TrafficPeriodSummary = {
            guard let stats = store.trafficStats else { return TrafficPeriodSummary() }
            switch scope {
            case .session: return TrafficPeriodSummary()
            case .today: return stats.todaySummary
            case .thisMonth: return stats.thisMonthSummary
            case .lastMonth: return stats.lastMonthSummary
            }
        }()
        return PeriodSummaryMetrics(
            directBytes: summary.directBytes,
            proxyBytes: summary.proxyBytes,
            totalBytes: summary.totalBytes,
            uploadBytes: summary.totalTx,
            downloadBytes: summary.totalRx,
            requests: summary.requests,
            requestsLabel: "Requests"
        )
    }

    private var rankedEntries: [RankedEntry] {
        let query = searchText.trimmingCharacters(in: .whitespacesAndNewlines)

        let raw: [RankedEntry]
        if scope != .session {
            let source: [TrafficDimensionEntry] = {
                guard let stats = store.trafficStats else { return [] }
                switch dimension {
                case .clients: return stats.byProcess
                case .hosts: return stats.byHost
                case .policies: return stats.byPolicy
                }
            }()
            raw = source.compactMap { entry in
                if !query.isEmpty && !entry.name.localizedCaseInsensitiveContains(query) {
                    return nil
                }
                return RankedEntry(
                    name: entry.name,
                    path: entry.path,
                    activeFlows: 0,
                    requests: entry.requests,
                    liveBps: 0,
                    txBytes: entry.txBytes,
                    rxBytes: entry.rxBytes
                )
            }
        } else {
            switch dimension {
            case .clients:
                var grouped: [String: (path: String?, active: Int, reqs: UInt64, tx: UInt64, rx: UInt64)] = [:]
                for conn in store.connections {
                    let key = conn.clientDisplayName
                    let cur = grouped[key] ?? (conn.processPath, 0, 0, 0, 0)
                    grouped[key] = (
                        cur.path ?? conn.processPath,
                        cur.active + (conn.active ? 1 : 0),
                        cur.reqs &+ 1,
                        cur.tx &+ conn.txBytes,
                        cur.rx &+ conn.rxBytes
                    )
                }
                raw = grouped.compactMap { name, info in
                    if !query.isEmpty && !name.localizedCaseInsensitiveContains(query) {
                        return nil
                    }
                    return RankedEntry(
                        name: name,
                        path: info.path,
                        activeFlows: info.active,
                        requests: info.reqs,
                        liveBps: store.processRates[name]?.totalBps ?? 0,
                        txBytes: info.tx,
                        rxBytes: info.rx
                    )
                }
            case .hosts:
                var grouped: [String: (active: Int, reqs: UInt64, live: UInt64, tx: UInt64, rx: UInt64)] = [:]
                for conn in store.connections {
                    let key = conn.targetHost
                    let cur = grouped[key] ?? (0, 0, 0, 0, 0)
                    let rate = store.flowRates[conn.flowId]?.totalBps ?? 0
                    grouped[key] = (
                        cur.active + (conn.active ? 1 : 0),
                        cur.reqs &+ 1,
                        cur.live &+ rate,
                        cur.tx &+ conn.txBytes,
                        cur.rx &+ conn.rxBytes
                    )
                }
                raw = grouped.compactMap { name, info in
                    if !query.isEmpty && !name.localizedCaseInsensitiveContains(query) {
                        return nil
                    }
                    return RankedEntry(
                        name: name,
                        path: nil,
                        activeFlows: info.active,
                        requests: info.reqs,
                        liveBps: info.live,
                        txBytes: info.tx,
                        rxBytes: info.rx
                    )
                }
            case .policies:
                var grouped: [String: (active: Int, reqs: UInt64, live: UInt64, tx: UInt64, rx: UInt64)] = [:]
                for conn in store.connections {
                    let key = conn.outboundChain.last ?? conn.ruleAction
                    let cur = grouped[key] ?? (0, 0, 0, 0, 0)
                    let rate = store.flowRates[conn.flowId]?.totalBps ?? 0
                    grouped[key] = (
                        cur.active + (conn.active ? 1 : 0),
                        cur.reqs &+ 1,
                        cur.live &+ rate,
                        cur.tx &+ conn.txBytes,
                        cur.rx &+ conn.rxBytes
                    )
                }
                raw = grouped.compactMap { name, info in
                    if !query.isEmpty && !name.localizedCaseInsensitiveContains(query) {
                        return nil
                    }
                    return RankedEntry(
                        name: name,
                        path: nil,
                        activeFlows: info.active,
                        requests: info.reqs,
                        liveBps: info.live,
                        txBytes: info.tx,
                        rxBytes: info.rx
                    )
                }
            }
        }

        return raw.sorted { lhs, rhs in
            switch sortOrder {
            case .liveSpeed:
                if lhs.liveBps != rhs.liveBps { return lhs.liveBps > rhs.liveBps }
                if lhs.totalBytes != rhs.totalBytes { return lhs.totalBytes > rhs.totalBytes }
                return lhs.name < rhs.name
            case .totalTraffic:
                if lhs.totalBytes != rhs.totalBytes { return lhs.totalBytes > rhs.totalBytes }
                if lhs.requests != rhs.requests { return lhs.requests > rhs.requests }
                return lhs.name < rhs.name
            case .activeFlows:
                if lhs.activeFlows != rhs.activeFlows { return lhs.activeFlows > rhs.activeFlows }
                if lhs.totalBytes != rhs.totalBytes { return lhs.totalBytes > rhs.totalBytes }
                return lhs.name < rhs.name
            case .upload:
                if lhs.txBytes != rhs.txBytes { return lhs.txBytes > rhs.txBytes }
                if lhs.totalBytes != rhs.totalBytes { return lhs.totalBytes > rhs.totalBytes }
                return lhs.name < rhs.name
            case .download:
                if lhs.rxBytes != rhs.rxBytes { return lhs.rxBytes > rhs.rxBytes }
                if lhs.totalBytes != rhs.totalBytes { return lhs.totalBytes > rhs.totalBytes }
                return lhs.name < rhs.name
            case .requests:
                if lhs.requests != rhs.requests { return lhs.requests > rhs.requests }
                if lhs.totalBytes != rhs.totalBytes { return lhs.totalBytes > rhs.totalBytes }
                return lhs.name < rhs.name
            }
        }
    }

    private var selectedEntry: RankedEntry? {
        let current = selectedItemBinding.wrappedValue
        if let current, let match = rankedEntries.first(where: { $0.name == current }) {
            return match
        }
        return rankedEntries.first
    }

    public var body: some View {
        HStack(spacing: 0) {
            leftRankingColumn
                .frame(
                    minWidth: 276,
                    idealWidth: 288,
                    maxWidth: 300,
                    maxHeight: .infinity,
                    alignment: .top
                )
            Divider()
            rightAnalyticsColumn
                .frame(maxWidth: .infinity, maxHeight: .infinity)
                .velumCanvasBackground()
        }
        #if os(macOS)
        .toolbar {
            ToolbarItem(placement: .principal) {
                Picker("Period", selection: $scope) {
                    ForEach(TrafficScope.allCases) { item in
                        Text(item.rawValue).tag(item)
                    }
                }
                .pickerStyle(.segmented)
                .labelsHidden()
                .frame(width: 236)
            }

            ToolbarItemGroup(placement: .primaryAction) {
                VelumSearchField(
                    prompt: "Filter traffic",
                    text: $searchText,
                    width: 168,
                    isFocused: $isSearchFocused
                )

                Menu {
                    ForEach(SortOrder.validOrders(for: scope)) { order in
                        Button {
                            sortOrder = order
                        } label: {
                            if sortOrder == order {
                                Label(order.rawValue, systemImage: "checkmark")
                            } else {
                                Text(order.rawValue)
                            }
                        }
                    }
                } label: {
                    Image(systemName: "arrow.up.arrow.down")
                }
                .help("Sort Traffic (\(sortOrder.rawValue))")

                Menu {
                    Button("Refresh Statistics") {
                        Task {
                            if let period = scope.statPeriod {
                                await store.refreshTrafficStats(period: period)
                            } else {
                                await store.refreshConnections(filter: ConnectionFilter(activeOnly: false))
                            }
                        }
                    }
                    Divider()
                    Button("Reset Traffic History...", role: .destructive) {
                        showResetConfirmation = true
                    }
                } label: {
                    Image(systemName: "ellipsis.circle")
                }
                .help("Traffic Options")
            }
        }
        #endif
        .task {
            if navigation?.selectedProcessName != nil {
                dimension = .clients
                scope = .session
                sortOrder = .liveSpeed
            }
            if store.connections.isEmpty {
                await store.refreshConnections(filter: ConnectionFilter(activeOnly: false))
            }
            if let period = scope.statPeriod,
               store.trafficStats == nil || store.selectedTrafficPeriod != period
            {
                await store.refreshTrafficStats(period: period)
            }
            if selectedItemBinding.wrappedValue == nil {
                selectedItemBinding.wrappedValue = rankedEntries.first?.name
            }
        }
        .onChange(of: scope) { _, next in
            let valid = SortOrder.validOrders(for: next)
            if !valid.contains(sortOrder) {
                sortOrder = valid.first ?? .totalTraffic
            }
            if let period = next.statPeriod {
                Task { await store.refreshTrafficStats(period: period) }
            }
        }
        .onChange(of: dimension) { _, _ in
            localSelectedItem = rankedEntries.first?.name
        }
        .onChange(of: navigation?.searchFocusGeneration ?? 0) { _, _ in
            isSearchFocused = true
        }
        .sheet(item: $localRuleSeed) { seed in
            RuleEditorSheet(store: store, seed: seed) {
                localRuleSeed = nil
            }
            .velumPresentationAppearance()
        }
        .alert("Reset Traffic History?", isPresented: $showResetConfirmation) {
            Button("Cancel", role: .cancel) {}
            Button("Reset History", role: .destructive) {
                Task { await store.resetTrafficStats() }
            }
        } message: {
            Text("This clears persisted Today, Month, and Last Month traffic counters in velumd. Live session counters are unaffected.")
        }
    }

    // MARK: - Left Column: Dimension Picker + Split Bar + Full Ranked List

    private var leftRankingColumn: some View {
        let metrics = periodMetrics
        let entries = rankedEntries
        let maxBytes = max(entries.map(\.totalBytes).max() ?? 1, 1)
        let proxyRatio = metrics.totalBytes > 0
            ? Double(metrics.proxyBytes) / Double(metrics.totalBytes)
            : 0.0

        return VStack(spacing: 0) {
            VStack(alignment: .leading, spacing: 8) {
                #if !os(macOS)
                Picker("Period", selection: $scope) {
                    ForEach(TrafficScope.allCases) { item in
                        Text(item.rawValue).tag(item)
                    }
                }
                .pickerStyle(.segmented)
                .labelsHidden()
                .controlSize(.small)

                VelumSearchField(
                    prompt: "Filter traffic",
                    text: $searchText,
                    width: nil,
                    isFocused: $isSearchFocused
                )
                #endif

                Picker("Dimension", selection: $dimension) {
                    ForEach(DimensionTab.allCases) { tab in
                        Text(tab.rawValue).tag(tab)
                    }
                }
                .pickerStyle(.segmented)
                .labelsHidden()
                .controlSize(.small)

                VStack(alignment: .leading, spacing: 4) {
                    HStack(alignment: .firstTextBaseline) {
                        Text(VelumFormatters.bytes(metrics.totalBytes))
                            .font(.subheadline.weight(.semibold).monospacedDigit())
                        Spacer()
                        Text("Proxy \(Int(round(proxyRatio * 100)))%")
                            .font(.caption2.monospacedDigit())
                            .foregroundStyle(.secondary)
                    }

                    GeometryReader { geo in
                        HStack(spacing: 1) {
                            if metrics.totalBytes == 0 {
                                Rectangle()
                                    .fill(Color.primary.opacity(0.10))
                                    .frame(maxWidth: .infinity)
                            } else {
                                if metrics.proxyBytes > 0 {
                                    Rectangle()
                                        .fill(Color.accentColor)
                                        .frame(width: geo.size.width * CGFloat(proxyRatio))
                                }
                                if metrics.directBytes > 0 {
                                    Rectangle()
                                        .fill(Color.teal.opacity(0.75))
                                        .frame(maxWidth: .infinity)
                                }
                            }
                        }
                        .clipShape(Capsule())
                    }
                    .frame(height: 5)
                }
            }
            .padding(10)

            Divider()

            if entries.isEmpty {
                ContentUnavailableView(
                    "No \(dimension.rawValue) Traffic",
                    systemImage: "chart.bar.xaxis"
                )
                .frame(maxWidth: .infinity, maxHeight: .infinity)
            } else {
                List(entries, selection: selectedItemBinding) { item in
                    let barFrac = maxBytes > 0
                        ? CGFloat(Double(item.totalBytes) / Double(maxBytes))
                        : 0
                    VStack(alignment: .leading, spacing: 4) {
                        HStack(spacing: 8) {
                            if dimension == .clients {
                                VelumProcessIconView(
                                    processName: item.name,
                                    processPath: item.path,
                                    size: 18
                                )
                            } else {
                                Image(
                                    systemName: dimension == .hosts
                                        ? "globe"
                                        : "arrow.triangle.branch"
                                )
                                .font(.caption)
                                .foregroundStyle(.secondary)
                                .frame(width: 18, height: 18)
                            }

                            VStack(alignment: .leading, spacing: 1) {
                                Text(item.name)
                                    .font(
                                        dimension == .hosts
                                            ? .caption.weight(.medium).monospaced()
                                            : .subheadline.weight(.medium)
                                    )
                                    .lineLimit(1)
                                    .truncationMode(.middle)
                                if scope == .session {
                                    Text("\(item.activeFlows) / \(item.requests) flows")
                                        .font(.caption2.monospacedDigit())
                                        .foregroundStyle(.secondary)
                                } else {
                                    Text("\(item.requests) requests")
                                        .font(.caption2.monospacedDigit())
                                        .foregroundStyle(.secondary)
                                }
                            }

                            Spacer(minLength: 4)

                            VStack(alignment: .trailing, spacing: 1) {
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

                        GeometryReader { geo in
                            ZStack(alignment: .leading) {
                                Capsule()
                                    .fill(Color.primary.opacity(0.06))
                                Capsule()
                                    .fill(Color.accentColor.opacity(0.55))
                                    .frame(
                                        width: max(geo.size.width * barFrac, item.totalBytes > 0 ? 3 : 0)
                                    )
                            }
                        }
                        .frame(height: 3)
                    }
                    .padding(.vertical, 3)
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

    // MARK: - Right Column: Period Summary (+ Today Hourly Chart) + Period-Coherent Detail

    private var rightAnalyticsColumn: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 14) {
                periodSummaryCard
                selectedEntryDetailCard
            }
            .padding(16)
        }
    }

    private var periodSummaryCard: some View {
        let metrics = periodMetrics
        let proxyRatio = metrics.totalBytes > 0
            ? Double(metrics.proxyBytes) / Double(metrics.totalBytes)
            : 0.0
        let directRatio = metrics.totalBytes > 0 ? 1.0 - proxyRatio : 0.0

        return VStack(alignment: .leading, spacing: 12) {
            HStack(alignment: .firstTextBaseline) {
                VelumSectionEyebrow("\(scope.rawValue) Summary")
                Spacer()
                Text(
                    "Proxy \(VelumFormatters.bytes(metrics.proxyBytes)) (\(Int(round(proxyRatio * 100)))%) \u{00B7} Direct \(VelumFormatters.bytes(metrics.directBytes)) (\(Int(round(directRatio * 100)))%)"
                )
                .font(.caption.monospacedDigit())
                .foregroundStyle(.secondary)
                .lineLimit(1)
            }

            LazyVGrid(
                columns: [
                    GridItem(.flexible(minimum: 110), spacing: 10),
                    GridItem(.flexible(minimum: 110), spacing: 10),
                    GridItem(.flexible(minimum: 110), spacing: 10),
                    GridItem(.flexible(minimum: 110), spacing: 10),
                ],
                spacing: 10
            ) {
                summaryStatBox(
                    title: "Total",
                    value: VelumFormatters.bytes(metrics.totalBytes),
                    accent: true
                )
                summaryStatBox(title: "Upload", value: VelumFormatters.bytes(metrics.uploadBytes))
                summaryStatBox(title: "Download", value: VelumFormatters.bytes(metrics.downloadBytes))
                summaryStatBox(title: metrics.requestsLabel, value: "\(metrics.requests)")
            }

            if scope == .today {
                hourlyDistributionChart(buckets: store.trafficStats?.todayHourly ?? [])
            }
        }
        .velumPane(padding: 14)
    }

    private func summaryStatBox(title: String, value: String, accent: Bool = false) -> some View {
        VStack(alignment: .leading, spacing: 3) {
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
        .padding(.horizontal, 10)
        .padding(.vertical, 8)
        .background(
            Color.primary.opacity(0.035),
            in: RoundedRectangle(cornerRadius: 7, style: .continuous)
        )
    }

    private func hourlyDistributionChart(buckets: [HourlyTrafficBucket]) -> some View {
        let byHour: [UInt8: HourlyTrafficBucket] = Dictionary(
            uniqueKeysWithValues: buckets.map { ($0.hour, $0) }
        )
        let ordered = (UInt8(0)..<24).map { hour in
            byHour[hour] ?? HourlyTrafficBucket(hour: hour)
        }
        let peakBytes = ordered.map(\.totalBytes).max() ?? 0
        let maxTotal = max(peakBytes, 1)

        return VStack(alignment: .leading, spacing: 6) {
            HStack {
                Text("Hourly Distribution (00:00 - 23:00)")
                    .font(.caption.weight(.medium))
                    .foregroundStyle(.secondary)
                Spacer()
                HStack(spacing: 10) {
                    HStack(spacing: 4) {
                        Circle().fill(Color.accentColor).frame(width: 6, height: 6)
                        Text("Proxy").font(.caption2).foregroundStyle(.secondary)
                    }
                    HStack(spacing: 4) {
                        Circle().fill(Color.teal.opacity(0.75)).frame(width: 6, height: 6)
                        Text("Direct").font(.caption2).foregroundStyle(.secondary)
                    }
                    Text("Peak \(VelumFormatters.bytes(peakBytes))")
                        .font(.caption2.monospacedDigit())
                        .foregroundStyle(.secondary)
                }
            }

            GeometryReader { geo in
                let barSpacing: CGFloat = 3
                let barWidth = max((geo.size.width - barSpacing * 23) / 24, 3)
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
                        .clipShape(RoundedRectangle(cornerRadius: 2, style: .continuous))
                        #if !os(tvOS)
                        .help(
                            String(
                                format: "%02d:00 - Proxy %@ / Direct %@",
                                bucket.hour,
                                VelumFormatters.bytes(bucket.proxyBytes),
                                VelumFormatters.bytes(bucket.directBytes)
                            )
                        )
                        #endif
                    }
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .bottom)
            }
            .frame(height: 68)

            HStack {
                Text("00:00")
                Spacer()
                Text("06:00")
                Spacer()
                Text("12:00")
                Spacer()
                Text("18:00")
                Spacer()
                Text("23:00")
            }
            .font(.system(size: 9.5).monospacedDigit())
            .foregroundStyle(.tertiary)
        }
        .padding(.top, 4)
    }

    @ViewBuilder
    private var selectedEntryDetailCard: some View {
        if let item = selectedEntry {
            let periodTotal = periodMetrics.totalBytes
            let sharePct = periodTotal > 0
                ? (Double(item.totalBytes) / Double(periodTotal)) * 100.0
                : 0.0
            let sessionRows: [ConnectionSnapshot] = {
                guard scope == .session else { return [] }
                switch dimension {
                case .clients:
                    return store.connections.filter { $0.clientDisplayName == item.name }
                case .hosts:
                    return store.connections.filter { $0.targetHost == item.name }
                case .policies:
                    return store.connections.filter {
                        ($0.outboundChain.last ?? $0.ruleAction) == item.name
                    }
                }
            }()
            let topHosts = aggregateHosts(sessionRows)
            let policyBreakdown = aggregatePolicies(sessionRows)

            VStack(alignment: .leading, spacing: 14) {
                HStack(alignment: .center, spacing: 12) {
                    if dimension == .clients {
                        VelumProcessIconView(
                            processName: item.name,
                            processPath: item.path,
                            size: 30
                        )
                    } else {
                        ZStack {
                            RoundedRectangle(cornerRadius: 7, style: .continuous)
                                .fill(Color.accentColor.opacity(0.12))
                                .frame(width: 30, height: 30)
                            Image(
                                systemName: dimension == .hosts
                                    ? "globe"
                                    : "arrow.triangle.branch"
                            )
                            .font(.system(size: 14, weight: .semibold))
                            .foregroundStyle(Color.accentColor)
                        }
                    }

                    VStack(alignment: .leading, spacing: 2) {
                        Text(item.name)
                            .font(
                                dimension == .hosts
                                    ? .headline.weight(.semibold).monospaced()
                                    : .title3.weight(.semibold)
                            )
                            .lineLimit(1)
                            .truncationMode(.middle)
                            #if !os(tvOS)
                            .help(item.name)
                            #endif
                        if let path = item.path, !path.isEmpty {
                            Text(path)
                                .font(.caption.monospaced())
                                .foregroundStyle(.secondary)
                                .lineLimit(1)
                                .truncationMode(.middle)
                                #if !os(tvOS)
                                .help(path)
                                #endif
                        } else {
                            Text(
                                String(
                                    format: "%.1f%% of %@ traffic",
                                    sharePct,
                                    scope.rawValue
                                )
                            )
                            .font(.caption.monospacedDigit())
                            .foregroundStyle(.secondary)
                        }
                    }

                    Spacer(minLength: 8)
                }

                HStack(spacing: 8) {
                    if dimension == .clients {
                        Button {
                            triggerRuleCreator(
                                RuleCreationSeed(
                                    kind: .processName,
                                    pattern: item.name,
                                    suggestedPolicy: policyBreakdown.first?.name ?? "DIRECT",
                                    contextHost: topHosts.first?.name,
                                    contextProcessName: item.name
                                )
                            )
                        } label: {
                            Label("New Rule...", systemImage: "plus.circle")
                                .lineLimit(1)
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.small)
                        .fixedSize(horizontal: true, vertical: false)
                    } else if dimension == .hosts {
                        Button {
                            triggerRuleCreator(
                                HostLiteralClassifier.suggestedDomainRuleSeed(
                                    host: item.name,
                                    suggestedPolicy: policyBreakdown.first?.name ?? "DIRECT"
                                )
                            )
                        } label: {
                            Label("New Rule...", systemImage: "plus.circle")
                                .lineLimit(1)
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.small)
                        .fixedSize(horizontal: true, vertical: false)
                    }

                    #if os(macOS)
                    if dimension == .clients, let path = item.path, !path.isEmpty {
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
                            navigation.openRequests(
                                client: dimension == .clients ? item.name : nil
                            )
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

                LazyVGrid(
                    columns: [
                        GridItem(.flexible(minimum: 110), spacing: 10),
                        GridItem(.flexible(minimum: 110), spacing: 10),
                        GridItem(.flexible(minimum: 110), spacing: 10),
                        GridItem(.flexible(minimum: 110), spacing: 10),
                    ],
                    spacing: 10
                ) {
                    summaryStatBox(title: "Upload", value: VelumFormatters.bytes(item.txBytes))
                    summaryStatBox(title: "Download", value: VelumFormatters.bytes(item.rxBytes))
                    summaryStatBox(
                        title: scope == .session ? "Active / Total Flows" : "Requests",
                        value: scope == .session
                            ? "\(item.activeFlows) / \(item.requests)"
                            : "\(item.requests)"
                    )
                    summaryStatBox(
                        title: "Share of \(scope.rawValue)",
                        value: String(format: "%.1f%%", sharePct),
                        accent: sharePct >= 10.0
                    )
                }

                // Strictly period-coherent detail: render live session breakdowns ONLY when
                // viewing `.session`, never mixing live flows under persisted calendar periods.
                if scope == .session && !sessionRows.isEmpty {
                    Divider()
                    HStack(alignment: .top, spacing: 14) {
                        if dimension != .hosts {
                            VStack(alignment: .leading, spacing: 6) {
                                VelumSectionEyebrow("Session Target Hosts")
                                ForEach(topHosts.prefix(12), id: \.name) { row in
                                    HStack {
                                        Text(row.name)
                                            .font(.caption.monospaced())
                                            .lineLimit(1)
                                            .truncationMode(.middle)
                                            #if !os(tvOS)
                                            .help(row.name)
                                            #endif
                                        Spacer()
                                        Text("\(row.count) \u{00B7} \(VelumFormatters.bytes(row.bytes))")
                                            .font(.caption.monospacedDigit())
                                            .foregroundStyle(.secondary)
                                    }
                                }
                            }
                            .frame(maxWidth: .infinity, alignment: .topLeading)
                        }

                        if dimension != .policies {
                            VStack(alignment: .leading, spacing: 6) {
                                VelumSectionEyebrow("Session Policies")
                                ForEach(policyBreakdown.prefix(12), id: \.name) { row in
                                    HStack {
                                        Text(row.name)
                                            .font(.caption.weight(.medium))
                                            .lineLimit(1)
                                            #if !os(tvOS)
                                            .help(row.name)
                                            #endif
                                        Spacer()
                                        Text("\(row.count) \u{00B7} \(VelumFormatters.bytes(row.bytes))")
                                            .font(.caption.monospacedDigit())
                                            .foregroundStyle(.secondary)
                                    }
                                }
                            }
                            .frame(maxWidth: dimension == .hosts ? .infinity : 230, alignment: .topLeading)
                        }
                    }
                }
            }
            .velumPane(padding: 14)
        } else {
            ContentUnavailableView(
                "Select an Entry",
                systemImage: "chart.bar.xaxis"
            )
            .frame(maxWidth: .infinity, minHeight: 180)
            .velumPane(padding: 14)
        }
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
            let key = r.outboundChain.last ?? r.ruleAction
            let cur = map[key] ?? (0, 0)
            map[key] = (cur.0 + 1, cur.1 &+ r.txBytes &+ r.rxBytes)
        }
        return map
            .map { BucketStat(name: $0.key, count: $0.value.0, bytes: $0.value.1) }
            .sorted { $0.bytes != $1.bytes ? $0.bytes > $1.bytes : $0.count > $1.count }
    }
}
#endif
