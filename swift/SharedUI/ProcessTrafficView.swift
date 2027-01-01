#if canImport(SwiftUI)
import SwiftUI

/// Panel 4 (`Process`): aggregates active and recent flows by originating process, showing per-
/// process upload/download totals, top target hosts, policy usage, and one-click jump into
/// `Requests` filtered to that process (V001).
public struct ProcessTrafficView: View {
    @Bindable public var store: VelumStore
    public var navigation: VelumNavigationState?

    private enum SortOrder: String, CaseIterable, Identifiable {
        case totalBytes = "Traffic"
        case activeFlows = "Active"
        var id: String { rawValue }
    }

    private struct ProcessSummary: Identifiable, Hashable {
        let name: String
        let activeCount: Int
        let totalCount: Int
        let txBytes: UInt64
        let rxBytes: UInt64
        let path: String?

        var id: String { name }
        var totalBytes: UInt64 { txBytes &+ rxBytes }
    }

    @State private var sortOrder: SortOrder = .totalBytes
    @State private var searchText: String = ""
    @State private var localSelectedProcess: String?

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

    private var summaries: [ProcessSummary] {
        var grouped: [String: [ConnectionSnapshot]] = [:]
        for conn in store.connections {
            let name = conn.processName ?? "System / Unknown"
            grouped[name, default: []].append(conn)
        }
        let query = searchText.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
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
            return ProcessSummary(
                name: name,
                activeCount: active,
                totalCount: rows.count,
                txBytes: tx,
                rxBytes: rx,
                path: path
            )
        }

        return items.sorted { lhs, rhs in
            switch sortOrder {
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
                .frame(minWidth: 250, idealWidth: 290, maxWidth: 340)
            Divider()
            rightProcessDetail
                .frame(maxWidth: .infinity, maxHeight: .infinity)
        }
        .task {
            if store.connections.isEmpty {
                await store.refreshConnections(filter: ConnectionFilter(activeOnly: false))
            }
            if selectedProcessBinding.wrappedValue == nil {
                selectedProcessBinding.wrappedValue = summaries.first?.name
            }
        }
    }

    private var leftProcessList: some View {
        VStack(spacing: 0) {
            HStack(spacing: 8) {
                TextField("Filter process...", text: $searchText)
                    .textFieldStyle(.roundedBorder)
                Picker("Sort", selection: $sortOrder) {
                    ForEach(SortOrder.allCases) { order in
                        Text(order.rawValue).tag(order)
                    }
                }
                .pickerStyle(.segmented)
                .labelsHidden()
                .controlSize(.small)
                .frame(width: 120)
            }
            .padding(10)

            Divider()

            if summaries.isEmpty {
                ContentUnavailableView("No Process Traffic", systemImage: "terminal")
            } else {
                List(summaries, selection: selectedProcessBinding) { item in
                    HStack(spacing: 8) {
                        Circle()
                            .fill(item.activeCount > 0 ? Color.green : Color.secondary.opacity(0.35))
                            .frame(width: 7, height: 7)
                        VStack(alignment: .leading, spacing: 2) {
                            Text(item.name)
                                .font(.subheadline.weight(.medium))
                                .lineLimit(1)
                            Text("\(item.activeCount) active · \(item.totalCount) flows")
                                .font(.caption2.monospacedDigit())
                                .foregroundStyle(.secondary)
                        }
                        Spacer()
                        Text(VelumFormatters.bytes(item.totalBytes))
                            .font(.caption.monospacedDigit())
                            .foregroundStyle(.secondary)
                    }
                    .padding(.vertical, 2)
                    .tag(item.name)
                }
                .listStyle(.inset)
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
                VStack(alignment: .leading, spacing: 16) {
                    HStack(alignment: .center) {
                        VStack(alignment: .leading, spacing: 3) {
                            Text(proc.name)
                                .font(.title2.weight(.semibold))
                            if let path = proc.path, !path.isEmpty {
                                Text(path)
                                    .font(.caption.monospaced())
                                    .foregroundStyle(.secondary)
                                    .lineLimit(1)
                                    .truncationMode(.middle)
                            }
                        }
                        Spacer()
                        if let navigation {
                            Button {
                                navigation.openRequests(client: proc.name)
                            } label: {
                                Label("View in Requests", systemImage: "list.bullet.rectangle")
                            }
                            .buttonStyle(.borderedProminent)
                            .controlSize(.small)
                        }
                    }

                    LazyVGrid(
                        columns: [
                            GridItem(.flexible(minimum: 130), spacing: 10),
                            GridItem(.flexible(minimum: 130), spacing: 10),
                            GridItem(.flexible(minimum: 130), spacing: 10),
                        ],
                        spacing: 10
                    ) {
                        metricTile(title: "Upload", value: VelumFormatters.bytes(proc.txBytes))
                        metricTile(title: "Download", value: VelumFormatters.bytes(proc.rxBytes))
                        metricTile(title: "Flows", value: "\(proc.activeCount) / \(proc.totalCount)")
                    }

                    HStack(alignment: .top, spacing: 12) {
                        VStack(alignment: .leading, spacing: 8) {
                            Text("Top Target Hosts")
                                .font(.subheadline.weight(.semibold))
                                .foregroundStyle(.secondary)
                            ForEach(topHosts.prefix(12), id: \.name) { item in
                                HStack {
                                    Text(item.name)
                                        .font(.caption.monospaced())
                                        .lineLimit(1)
                                        .truncationMode(.middle)
                                    Spacer()
                                    Text("\(item.count) · \(VelumFormatters.bytes(item.bytes))")
                                        .font(.caption.monospacedDigit())
                                        .foregroundStyle(.secondary)
                                }
                            }
                        }
                        .frame(maxWidth: .infinity, alignment: .topLeading)
                        .velumCard()

                        VStack(alignment: .leading, spacing: 8) {
                            Text("Policies Used")
                                .font(.subheadline.weight(.semibold))
                                .foregroundStyle(.secondary)
                            ForEach(policyBreakdown.prefix(12), id: \.name) { item in
                                HStack {
                                    Text(item.name)
                                        .font(.caption.weight(.medium))
                                        .lineLimit(1)
                                    Spacer()
                                    Text("\(item.count) · \(VelumFormatters.bytes(item.bytes))")
                                        .font(.caption.monospacedDigit())
                                        .foregroundStyle(.secondary)
                                }
                            }
                        }
                        .frame(maxWidth: 240, alignment: .topLeading)
                        .velumCard()
                    }
                }
                .padding(20)
            }
        } else {
            ContentUnavailableView("Select a Process", systemImage: "terminal")
        }
    }

    private func metricTile(title: String, value: String) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(title)
                .font(.caption)
                .foregroundStyle(.secondary)
            Text(value)
                .font(.title3.weight(.semibold).monospacedDigit())
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .velumCard(cornerRadius: 8, padding: 12)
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
