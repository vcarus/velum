#if canImport(SwiftUI)
import SwiftUI

/// Page 3 of the Velum Dashboard: searchable active + recent connections list paired with the
/// Decision Inspector showing process attribution, domain recovery, matched rule, and full chain
/// (V001).
public struct ActivityDashboardView: View {
    @Bindable public var store: VelumStore
    @State private var searchText: String = ""
    @State private var activeOnly: Bool = false
    @State private var policyFilter: String = ""

    public init(store: VelumStore) {
        self.store = store
    }

    private var availablePolicies: [String] {
        var names = Set<String>(["DIRECT", "REJECT"])
        for grp in store.policies.groups { names.insert(grp.name) }
        for proxy in store.policies.proxies { names.insert(proxy.name) }
        for conn in store.connections { names.insert(conn.ruleAction) }
        return names.sorted()
    }

    public var body: some View {
        VStack(spacing: 0) {
            toolbar
            Divider()
            contentLayout
        }
        .task {
            await applyFilters()
        }
    }

    private var toolbar: some View {
        HStack(spacing: 10) {
            TextField("Search process, host, rule, or policy...", text: $searchText)
                .textFieldStyle(.roundedBorder)
                .onSubmit {
                    Task { await applyFilters() }
                }

            Toggle("Active Only", isOn: $activeOnly)
                .onChange(of: activeOnly) { _, _ in
                    Task { await applyFilters() }
                }

            Picker("Policy", selection: $policyFilter) {
                Text("All Policies").tag("")
                ForEach(availablePolicies, id: \.self) { name in
                    Text(name).tag(name)
                }
            }
            .frame(maxWidth: 180)
            .onChange(of: policyFilter) { _, _ in
                Task { await applyFilters() }
            }

            if !policyFilter.isEmpty {
                Button("Drain \(policyFilter)") {
                    Task { await store.drainPolicy(policyFilter) }
                }
                .buttonStyle(.bordered)
                .tint(.orange)
            }

            Button {
                Task { await applyFilters() }
            } label: {
                Label("Refresh", systemImage: "arrow.clockwise")
            }
            .buttonStyle(.bordered)
        }
        .padding(14)
    }

    private var contentLayout: some View {
        HStack(spacing: 0) {
            connectionList
                .frame(minWidth: 360, maxWidth: .infinity)
            Divider()
            DecisionInspectorView(
                connection: store.selectedConnection,
                primaryInterface: store.overview?.primaryInterface,
                onKill: { flowId in
                    Task { await store.killConnection(flowId: flowId) }
                },
                onDrainPolicy: { policy in
                    Task { await store.drainPolicy(policy) }
                }
            )
            .frame(minWidth: 300, maxWidth: 420)
        }
    }

    private var connectionList: some View {
        Group {
            if store.connections.isEmpty {
                ContentUnavailableView(
                    "No Matching Connections",
                    systemImage: "list.bullet.rectangle",
                    description: Text("Active and recently closed flows appear here.")
                )
            } else {
                List(selection: $store.selectedFlowId) {
                    ForEach(store.connections) { conn in
                        connectionRow(conn)
                            .tag(conn.flowId)
                    }
                }
            }
        }
    }

    private func connectionRow(_ conn: ConnectionSnapshot) -> some View {
        HStack(spacing: 10) {
            Circle()
                .fill(conn.active ? Color.green : Color.secondary.opacity(0.4))
                .frame(width: 8, height: 8)

            VStack(alignment: .leading, spacing: 2) {
                HStack(spacing: 6) {
                    Text("\(conn.targetHost):\(conn.targetPort)")
                        .font(.subheadline.weight(.medium))
                        .lineLimit(1)
                    CapabilityChip(conn.protocolKind.displayName, tint: .blue)
                    CapabilityChip(conn.inbound.displayLabel, tint: .teal)
                }
                HStack(spacing: 8) {
                    Text(conn.processName ?? "Unknown Process")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                    Text(conn.ruleAction)
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(.indigo)
                    if let source = conn.domainSource {
                        Text(source.displayLabel)
                            .font(.caption2)
                            .foregroundStyle(.secondary)
                    }
                }
            }

            Spacer()

            VStack(alignment: .trailing, spacing: 2) {
                Text(
                    "Up \(VelumFormatters.bytes(conn.txBytes)) / Down \(VelumFormatters.bytes(conn.rxBytes))"
                )
                .font(.caption2.monospacedDigit())
                .foregroundStyle(.secondary)
                if let rtt = conn.rttMs {
                    RttPillView(rttMs: rtt)
                }
            }

            if conn.active {
                Button(role: .destructive) {
                    Task { await store.killConnection(flowId: conn.flowId) }
                } label: {
                    Image(systemName: "xmark.circle")
                }
                .buttonStyle(.borderless)
                .help("Terminate flow #\(conn.flowId)")
            }
        }
        .padding(.vertical, 3)
    }

    private func applyFilters() async {
        let trimmedQuery = searchText.trimmingCharacters(in: .whitespacesAndNewlines)
        let filter = ConnectionFilter(
            query: trimmedQuery.isEmpty ? nil : trimmedQuery,
            activeOnly: activeOnly,
            policy: policyFilter.isEmpty ? nil : policyFilter
        )
        await store.refreshConnections(filter: filter)
    }
}

/// Right-hand Decision Inspector showing complete process, domain-recovery, rule-match, and
/// outbound chain attribution for a selected flow (V001).
public struct DecisionInspectorView: View {
    public let connection: ConnectionSnapshot?
    public let primaryInterface: String?
    public let onKill: (UInt64) -> Void
    public let onDrainPolicy: (String) -> Void

    public init(
        connection: ConnectionSnapshot?,
        primaryInterface: String?,
        onKill: @escaping (UInt64) -> Void,
        onDrainPolicy: @escaping (String) -> Void
    ) {
        self.connection = connection
        self.primaryInterface = primaryInterface
        self.onKill = onKill
        self.onDrainPolicy = onDrainPolicy
    }

    public var body: some View {
        if let conn = connection {
            ScrollView {
                VStack(alignment: .leading, spacing: 14) {
                    HStack {
                        Text("Decision Inspector")
                            .font(.headline)
                        Spacer()
                        CapabilityChip(
                            conn.active ? "ACTIVE" : "CLOSED",
                            tint: conn.active ? .green : .secondary
                        )
                    }

                    sectionCard("Source & Process") {
                        detailRow("Flow ID", "#\(conn.flowId)")
                        detailRow("Process", conn.processName ?? "Unknown")
                        if let pid = conn.processPid {
                            detailRow("PID", "\(pid)")
                        }
                        if let path = conn.processPath {
                            detailRow("Executable", path)
                        }
                        detailRow("Inbound", conn.inbound.displayLabel)
                        if let src = conn.srcAddr {
                            detailRow("Client Socket", src)
                        }
                    }

                    sectionCard("Target & Domain Recovery") {
                        detailRow("Destination", "\(conn.targetHost):\(conn.targetPort)")
                        detailRow("Transport", conn.protocolKind.displayName)
                        detailRow("Domain Source", conn.domainSource?.displayLabel ?? "Literal IP")
                    }

                    sectionCard("Matched Rule") {
                        detailRow("Action", conn.ruleAction)
                        detailRow("Rule", conn.ruleSummary)
                        detailRow("Rule Index / Line", "#\(conn.ruleIndex) (line \(conn.ruleLine))")
                        if let setName = conn.ruleSetName {
                            let lineSuffix = conn.ruleSetLine.map { ":\($0)" } ?? ""
                            detailRow("RULE-SET", "\(setName)\(lineSuffix)")
                        }
                        detailRow("Eval Time", "\(conn.evalMicros) us")
                    }

                    sectionCard("Outbound Chain") {
                        let hops = chainDisplayHops(for: conn)
                        Text(hops.joined(separator: " -> "))
                            .font(.caption.monospaced())
                            .padding(8)
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .background(.quaternary.opacity(0.6), in: RoundedRectangle(cornerRadius: 8))
                    }

                    sectionCard("Timing & Traffic") {
                        detailRow("Handshake", conn.handshakeMs.map { "\($0) ms" } ?? "--")
                        detailRow("Path RTT", conn.rttMs.map { "\($0) ms" } ?? "--")
                        detailRow("TX Bytes", VelumFormatters.bytes(conn.txBytes))
                        detailRow("RX Bytes", VelumFormatters.bytes(conn.rxBytes))
                    }

                    HStack(spacing: 10) {
                        if conn.active {
                            Button("Kill Flow", role: .destructive) {
                                onKill(conn.flowId)
                            }
                            .buttonStyle(.borderedProminent)
                        }
                        Button("Drain \(conn.ruleAction)") {
                            onDrainPolicy(conn.ruleAction)
                        }
                        .buttonStyle(.bordered)
                    }
                }
                .padding(16)
            }
        } else {
            ContentUnavailableView(
                "Select a Connection",
                systemImage: "magnifyingglass.circle",
                description: Text("Inspect process attribution, matched rule, and outbound chain.")
            )
        }
    }

    private func chainDisplayHops(for conn: ConnectionSnapshot) -> [String] {
        var hops: [String] = [conn.processName ?? "App"]
        hops.append(contentsOf: conn.outboundChain)
        if let iface = primaryInterface, !iface.isEmpty {
            hops.append(iface)
        }
        return hops
    }

    private func sectionCard<Content: View>(
        _ title: String,
        @ViewBuilder content: () -> Content
    ) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            Text(title)
                .font(.caption.weight(.semibold))
                .foregroundStyle(.secondary)
            content()
        }
        .padding(12)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(.quaternary.opacity(0.4), in: RoundedRectangle(cornerRadius: 10))
    }

    private func detailRow(_ label: String, _ value: String) -> some View {
        HStack(alignment: .top) {
            Text(label)
                .font(.caption)
                .foregroundStyle(.secondary)
                .frame(width: 110, alignment: .leading)
            Text(value)
                .font(.caption.monospaced())
                .frame(maxWidth: .infinity, alignment: .leading)
        }
    }
}
#endif
