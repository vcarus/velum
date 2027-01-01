#if canImport(SwiftUI)
import SwiftUI

/// Panel 3 (`Requests`): high-density multi-column request/connection inspector with a left client
/// process filter sidebar, macOS `Table`, and right collapsible attribution drawer (V001).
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

    private var availablePolicies: [String] {
        var names = Set<String>(["DIRECT", "REJECT"])
        for grp in store.policies.groups { names.insert(grp.name) }
        for proxy in store.policies.proxies { names.insert(proxy.name) }
        for conn in store.connections { names.insert(conn.ruleAction) }
        return names.sorted()
    }

    private struct ClientBucket: Identifiable {
        let name: String
        let count: Int
        var id: String { name }
    }

    private var clientBuckets: [ClientBucket] {
        var counts: [String: Int] = [:]
        for conn in store.connections {
            if scope == .active && !conn.active { continue }
            let name = conn.processName ?? "System / Unknown"
            counts[name, default: 0] += 1
        }
        return counts
            .map { ClientBucket(name: $0.key, count: $0.value) }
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
            .frame(maxWidth: 170)

            TextField("Filter host, process, rule, policy...", text: $searchText)
                .textFieldStyle(.roundedBorder)
                .controlSize(.small)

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
                .frame(width: 175)
            Divider()
            #endif

            connectionsTable
                .frame(maxWidth: .infinity, maxHeight: .infinity)

            if let selected = store.selectedConnection {
                Divider()
                DecisionInspectorView(
                    connection: selected,
                    primaryInterface: store.overview?.primaryInterface,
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
                .frame(width: 280)
            }
        }
    }

    #if os(macOS)
    private var clientSidebar: some View {
        let totalCount = scope == .active
            ? store.connections.filter(\.active).count
            : store.connections.count

        return List {
            clientRow(label: "All Clients", count: totalCount, isSelected: activeClientFilter == nil)
                .onTapGesture { setClientFilter(nil) }

            ForEach(clientBuckets) { bucket in
                clientRow(
                    label: bucket.name,
                    count: bucket.count,
                    isSelected: activeClientFilter == bucket.name
                )
                .onTapGesture { setClientFilter(bucket.name) }
            }
        }
        .listStyle(.sidebar)
    }

    private func clientRow(label: String, count: Int, isSelected: Bool) -> some View {
        HStack(spacing: 6) {
            Text(label)
                .font(.caption.weight(isSelected ? .semibold : .regular))
                .foregroundStyle(isSelected ? Color.accentColor : Color.primary)
                .lineLimit(1)
                .truncationMode(.middle)
            Spacer()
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
        if rows.isEmpty {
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
                    Text(conn.processName ?? "System")
                        .font(.caption)
                        .lineLimit(1)
                }
                .width(min: 80, ideal: 110, max: 160)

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
                    Text(VelumFormatters.bytes(conn.txBytes))
                        .font(.caption.monospacedDigit())
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                }
                .width(min: 56, ideal: 68, max: 84)

                TableColumn("Down") { conn in
                    Text(VelumFormatters.bytes(conn.rxBytes))
                        .font(.caption.monospacedDigit())
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                }
                .width(min: 56, ideal: 68, max: 84)

                TableColumn("Proto") { conn in
                    Text(conn.protocolKind.displayName)
                        .font(.caption2.monospaced())
                        .foregroundStyle(.secondary)
                }
                .width(min: 42, ideal: 48, max: 56)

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
                    Text(VelumFormatters.bytes(conn.txBytes &+ conn.rxBytes))
                        .font(.caption.monospacedDigit())
                        .foregroundStyle(.secondary)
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

/// Right collapsible Decision Inspector showing concise key-value flow attribution (V001).
public struct DecisionInspectorView: View {
    public let connection: ConnectionSnapshot?
    public let primaryInterface: String?
    public let onKill: (UInt64) -> Void
    public let onDrainPolicy: (String) -> Void
    public let onClose: (() -> Void)?

    public init(
        connection: ConnectionSnapshot?,
        primaryInterface: String?,
        onKill: @escaping (UInt64) -> Void,
        onDrainPolicy: @escaping (String) -> Void,
        onClose: (() -> Void)? = nil
    ) {
        self.connection = connection
        self.primaryInterface = primaryInterface
        self.onKill = onKill
        self.onDrainPolicy = onDrainPolicy
        self.onClose = onClose
    }

    public var body: some View {
        if let conn = connection {
            ScrollView {
                VStack(alignment: .leading, spacing: 12) {
                    HStack {
                        HStack(spacing: 6) {
                            Circle()
                                .fill(conn.active ? Color.green : Color.secondary.opacity(0.4))
                                .frame(width: 7, height: 7)
                            Text("Flow #\(conn.flowId)")
                                .font(.headline.monospacedDigit())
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

                    VStack(alignment: .leading, spacing: 7) {
                        detailRow("Target", "\(conn.targetHost):\(conn.targetPort)")
                        detailRow("Protocol", conn.protocolKind.displayName)
                        detailRow(
                            "Process / PID",
                            conn.processPid.map { "\(conn.processName ?? "Unknown") (\($0))" }
                                ?? (conn.processName ?? "Unknown")
                        )
                        if let path = conn.processPath, !path.isEmpty {
                            detailRow("Path", path)
                        }
                        detailRow("Inbound", conn.inbound.displayLabel)
                        if let src = conn.srcAddr {
                            detailRow("Client", src)
                        }
                        detailRow("Domain Source", conn.domainSource?.displayLabel ?? "Literal IP")
                    }

                    Divider()

                    VStack(alignment: .leading, spacing: 7) {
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

                    VStack(alignment: .leading, spacing: 7) {
                        detailRow(
                            "Traffic",
                            "Up \(VelumFormatters.bytes(conn.txBytes)) / Down \(VelumFormatters.bytes(conn.rxBytes))"
                        )
                        detailRow("Handshake", conn.handshakeMs.map { "\($0) ms" } ?? "--")
                        detailRow("RTT", conn.rttMs.map { "\($0) ms" } ?? "--")
                    }

                    Divider()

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

    private func detailRow(_ label: String, _ value: String) -> some View {
        VStack(alignment: .leading, spacing: 2) {
            Text(label)
                .font(.caption2.weight(.semibold))
                .foregroundStyle(.secondary)
            Text(value)
                .font(.caption.monospaced())
                .textSelection(.enabled)
                .frame(maxWidth: .infinity, alignment: .leading)
        }
    }
}
#endif
