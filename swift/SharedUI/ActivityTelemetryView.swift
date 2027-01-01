#if canImport(SwiftUI)
import SwiftUI

/// Panel 1 (`Activity`): real-time telemetry dashboard showing interface/mode metadata, latency
/// probe card, dedicated Upload and Download sparkline cards, active connection counts, Top Traffic
/// breakdown, and cumulative Direct vs Proxy proportion bar (V001).
public struct ActivityTelemetryView: View {
    @Bindable public var store: VelumStore

    private enum TopTrafficCategory: String, CaseIterable, Identifiable {
        case client = "Client"
        case domain = "Domain"
        case policy = "Policy"
        var id: String { rawValue }
    }

    @State private var topCategory: TopTrafficCategory = .client
    @State private var isProbingLatency: Bool = false

    public init(store: VelumStore) {
        self.store = store
    }

    public var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 14) {
                metadataStrip
                topMetricRow
                middleRow
                totalTrafficCard
            }
            .padding(20)
        }
        .task {
            await store.refreshOverview()
            await store.refreshPolicies()
            if store.connections.isEmpty {
                await store.refreshConnections(filter: ConnectionFilter(activeOnly: false))
            }
        }
    }

    // MARK: - Top 4-Column Metadata Bar

    private var metadataStrip: some View {
        let ov = store.overview
        let ifaceValue: String = {
            let parts = [ov?.primaryInterface, ov?.utunInterface].compactMap { $0 }.filter { !$0.isEmpty }
            return parts.isEmpty ? "None" : parts.joined(separator: " / ")
        }()
        let securityValue: String = {
            switch store.effectiveLockdownState {
            case .armedLockdown: return "Lockdown Armed"
            case .lockdownHold: return "Traffic Locked"
            case .armedFailOpen: return "DNS Guard Only"
            case let .captivePortalBypass(rem): return "Wi-Fi Bypass (\(rem)s)"
            case .disarmed: return "Disarmed"
            }
        }()
        let securityColor: Color = {
            switch store.effectiveLockdownState {
            case .armedLockdown: return .green
            case .lockdownHold: return .red
            case .armedFailOpen, .captivePortalBypass: return .orange
            case .disarmed: return .secondary
            }
        }()

        return HStack(spacing: 0) {
            metadataCell(title: "INTERFACE", value: ifaceValue, valueColor: .primary)
            Divider().frame(height: 28)
            metadataCell(title: "PROFILE", value: store.activeProfileName.isEmpty ? "--" : store.activeProfileName, valueColor: .primary)
            Divider().frame(height: 28)
            metadataCell(title: "OUTBOUND MODE", value: store.activeOutboundMode.displayName, valueColor: .primary)
            Divider().frame(height: 28)
            metadataCell(title: "SECURITY", value: securityValue, valueColor: securityColor)
        }
        .velumCard(cornerRadius: 10, padding: 10)
    }

    private func metadataCell(title: String, value: String, valueColor: Color) -> some View {
        VStack(alignment: .leading, spacing: 3) {
            Text(title)
                .font(.system(size: 10, weight: .semibold))
                .foregroundStyle(.secondary)
            Text(value)
                .font(.system(size: 12, weight: .medium).monospacedDigit())
                .foregroundStyle(valueColor)
                .lineLimit(1)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(.horizontal, 10)
    }

    // MARK: - Row 1: Latency, Upload, Download

    private var topMetricRow: some View {
        let columns = [
            GridItem(.flexible(minimum: 220), spacing: 12),
            GridItem(.flexible(minimum: 220), spacing: 12),
            GridItem(.flexible(minimum: 220), spacing: 12),
        ]
        return LazyVGrid(columns: columns, spacing: 12) {
            latencyCard
            throughputCard(
                title: "Upload",
                bps: store.overview?.uploadBps ?? 0,
                samples: store.overview?.sparklineUpBps ?? [],
                color: .teal
            )
            throughputCard(
                title: "Download",
                bps: store.overview?.downloadBps ?? 0,
                samples: store.overview?.sparklineDownBps ?? [],
                color: .blue
            )
        }
    }

    private var primaryPolicyGroup: ProxyGroupCard? {
        if let global = store.activeGlobalPolicy,
           let matched = store.policies.groups.first(where: { $0.name == global })
        {
            return matched
        }
        return store.policies.groups.first(where: { !$0.hidden }) ?? store.policies.groups.first
    }

    private var primaryActivePolicyRttMs: UInt64? {
        if let group = primaryPolicyGroup {
            return group.selectedMemberRttMs
        }
        return store.policies.proxies.first(where: { $0.tcpRttMs != nil })?.tcpRttMs
    }

    private var latencyCard: some View {
        let ov = store.overview
        let primaryRtt = primaryActivePolicyRttMs ?? ov?.tier1DnsRttMs
        return VStack(alignment: .leading, spacing: 10) {
            HStack {
                Text("Latency")
                    .font(.subheadline.weight(.semibold))
                    .foregroundStyle(.secondary)
                Spacer()
                Button {
                    Task { await runQuickProbe() }
                } label: {
                    Text(isProbingLatency ? "Probing..." : "Probe")
                        .font(.caption.weight(.medium))
                }
                .buttonStyle(.bordered)
                .controlSize(.mini)
                .disabled(isProbingLatency)
            }

            HStack(alignment: .firstTextBaseline, spacing: 4) {
                Text(primaryRtt.map(String.init) ?? "--")
                    .font(.system(size: 28, weight: .semibold, design: .rounded).monospacedDigit())
                    .foregroundStyle(VelumLatencyStyle.color(for: primaryRtt))
                Text("ms")
                    .font(.caption.weight(.medium))
                    .foregroundStyle(.secondary)
            }

            Spacer(minLength: 8)

            HStack(spacing: 8) {
                miniStatColumn(
                    label: "Tier-1 DoQ",
                    value: ov?.tier1DnsRttMs.map { "\($0) ms" } ?? "--"
                )
                miniStatColumn(
                    label: "Tier-2 DNS",
                    value: ov?.tier2DnsRttMs.map { "\($0) ms" } ?? "--"
                )
                miniStatColumn(
                    label: "Active Policy",
                    value: primaryActivePolicyRttMs.map { "\($0) ms" } ?? "--"
                )
            }
        }
        .frame(maxWidth: .infinity, minHeight: 144, alignment: .topLeading)
        .velumCard()
    }

    private func throughputCard(
        title: String,
        bps: UInt64,
        samples: [UInt64],
        color: Color
    ) -> some View {
        let peak = samples.max() ?? 0
        return VStack(alignment: .leading, spacing: 8) {
            HStack(alignment: .firstTextBaseline) {
                Text(title)
                    .font(.subheadline.weight(.semibold))
                    .foregroundStyle(.secondary)
                Spacer()
                Text("Peak \(VelumFormatters.rate(peak))")
                    .font(.caption2.monospacedDigit())
                    .foregroundStyle(.secondary)
            }

            Text(VelumFormatters.rate(bps))
                .font(.system(size: 24, weight: .semibold, design: .rounded).monospacedDigit())
                .lineLimit(1)

            Spacer(minLength: 4)

            SingleSeriesSparklineCanvas(samples: samples, color: color)
                .frame(height: 54)
        }
        .frame(maxWidth: .infinity, minHeight: 144, alignment: .topLeading)
        .velumCard()
    }

    // MARK: - Row 2: Active Connections & Top Traffic

    private var middleRow: some View {
        let columns = [
            GridItem(.flexible(minimum: 260), spacing: 12),
            GridItem(.flexible(minimum: 320), spacing: 12),
        ]
        return LazyVGrid(columns: columns, alignment: .leading, spacing: 12) {
            activeConnectionsCard
            topTrafficCard
        }
    }

    private var activeConnectionsCard: some View {
        let tcp = store.overview?.activeTcpFlows ?? 0
        let udp = store.overview?.activeUdpFlows ?? 0
        let total = tcp + udp
        let distinctProcesses = Set(
            store.connections
                .filter(\.active)
                .map { $0.processName ?? "System / Unknown" }
        ).count

        return VStack(alignment: .leading, spacing: 12) {
            Text("Active Connections")
                .font(.subheadline.weight(.semibold))
                .foregroundStyle(.secondary)

            Text("\(total)")
                .font(.system(size: 32, weight: .semibold, design: .rounded).monospacedDigit())

            Spacer(minLength: 16)

            Divider()

            HStack(spacing: 12) {
                miniStatColumn(label: "TCP", value: "\(tcp)")
                miniStatColumn(label: "UDP", value: "\(udp)")
                miniStatColumn(label: "Processes", value: "\(distinctProcesses)")
            }
        }
        .frame(maxWidth: .infinity, minHeight: 196, alignment: .topLeading)
        .velumCard()
    }

    private struct RankedTrafficItem: Identifiable {
        let name: String
        let bytes: UInt64
        var id: String { name }
    }

    private var rankedTopTraffic: [RankedTrafficItem] {
        var totals: [String: UInt64] = [:]
        for conn in store.connections {
            let key: String
            switch topCategory {
            case .client:
                key = conn.processName ?? "System / Unknown"
            case .domain:
                key = conn.targetHost
            case .policy:
                key = conn.ruleAction
            }
            totals[key, default: 0] &+= (conn.txBytes &+ conn.rxBytes)
        }
        return totals
            .map { RankedTrafficItem(name: $0.key, bytes: $0.value) }
            .sorted { lhs, rhs in
                if lhs.bytes != rhs.bytes { return lhs.bytes > rhs.bytes }
                return lhs.name < rhs.name
            }
            .prefix(6)
            .map { $0 }
    }

    private var topTrafficCard: some View {
        let items = rankedTopTraffic
        return VStack(alignment: .leading, spacing: 10) {
            HStack {
                Text("Top Traffic")
                    .font(.subheadline.weight(.semibold))
                    .foregroundStyle(.secondary)
                Spacer()
                Picker("Category", selection: $topCategory) {
                    ForEach(TopTrafficCategory.allCases) { category in
                        Text(category.rawValue).tag(category)
                    }
                }
                .pickerStyle(.segmented)
                .labelsHidden()
                .controlSize(.small)
                .frame(maxWidth: 210)
            }

            if items.isEmpty {
                Spacer()
                Text("No recorded flow traffic yet.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .frame(maxWidth: .infinity, alignment: .center)
                Spacer()
            } else {
                VStack(spacing: 6) {
                    ForEach(items) { item in
                        HStack(spacing: 8) {
                            Text(item.name)
                                .font(.caption.weight(.medium))
                                .lineLimit(1)
                                .truncationMode(.middle)
                            Spacer()
                            Text(VelumFormatters.bytes(item.bytes))
                                .font(.caption.monospacedDigit())
                                .foregroundStyle(.secondary)
                        }
                    }
                }
            }
        }
        .frame(maxWidth: .infinity, minHeight: 196, alignment: .topLeading)
        .velumCard()
    }

    // MARK: - Row 3: Total Traffic Proportion Bar

    private var totalTrafficCard: some View {
        let totals = store.overview?.trafficTotals ?? TrafficTotals()
        let directTotal = totals.directTx &+ totals.directRx
        let proxyTotal = totals.proxyTx &+ totals.proxyRx
        let combined = directTotal &+ proxyTotal
        let directRatio: Double = combined > 0 ? Double(directTotal) / Double(combined) : 0.0
        let proxyRatio: Double = combined > 0 ? Double(proxyTotal) / Double(combined) : 0.0

        return VStack(alignment: .leading, spacing: 10) {
            HStack(alignment: .firstTextBaseline) {
                Text("Total Traffic")
                    .font(.subheadline.weight(.semibold))
                    .foregroundStyle(.secondary)
                Spacer()
                Text(
                    "DNS \(totals.dnsQueries) · Rejected \(totals.rejectedFlows)"
                )
                .font(.caption.monospacedDigit())
                .foregroundStyle(.secondary)
            }

            Text(VelumFormatters.bytes(combined))
                .font(.system(size: 26, weight: .semibold, design: .rounded).monospacedDigit())

            GeometryReader { geo in
                let width = max(geo.size.width, 1)
                let directWidth = combined > 0 ? width * directRatio : 0
                let proxyWidth = combined > 0 ? width * proxyRatio : 0
                HStack(spacing: combined > 0 && directTotal > 0 && proxyTotal > 0 ? 2 : 0) {
                    if directTotal > 0 {
                        RoundedRectangle(cornerRadius: 3, style: .continuous)
                            .fill(Color.teal.opacity(0.85))
                            .frame(width: max(directWidth, 4))
                    }
                    if proxyTotal > 0 {
                        RoundedRectangle(cornerRadius: 3, style: .continuous)
                            .fill(Color.accentColor)
                            .frame(width: max(proxyWidth, 4))
                    }
                    if combined == 0 {
                        RoundedRectangle(cornerRadius: 3, style: .continuous)
                            .fill(Color.secondary.opacity(0.18))
                    }
                }
            }
            .frame(height: 8)

            HStack(spacing: 18) {
                HStack(spacing: 6) {
                    Circle().fill(Color.teal.opacity(0.85)).frame(width: 7, height: 7)
                    Text("DIRECT \(VelumFormatters.bytes(directTotal))")
                        .font(.caption.monospacedDigit())
                        .foregroundStyle(.secondary)
                }
                HStack(spacing: 6) {
                    Circle().fill(Color.accentColor).frame(width: 7, height: 7)
                    Text("PROXY \(VelumFormatters.bytes(proxyTotal))")
                        .font(.caption.monospacedDigit())
                        .foregroundStyle(.secondary)
                }
                Spacer()
                if let uptime = store.overview?.uptimeSecs {
                    Text("Uptime \(VelumFormatters.duration(uptime))")
                        .font(.caption.monospacedDigit())
                        .foregroundStyle(.secondary)
                }
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .velumCard()
    }

    private func miniStatColumn(label: String, value: String) -> some View {
        VStack(alignment: .leading, spacing: 2) {
            Text(label)
                .font(.caption2)
                .foregroundStyle(.secondary)
                .lineLimit(1)
            Text(value)
                .font(.caption.weight(.semibold).monospacedDigit())
                .lineLimit(1)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
    }

    private func runQuickProbe() async {
        isProbingLatency = true
        defer { isProbingLatency = false }
        if let group = primaryPolicyGroup {
            _ = await store.testGroupLatency(group: group.name, udp: false)
        } else if let proxy = store.policies.proxies.first {
            _ = await store.testPolicyLatency(policy: proxy.name, udp: false)
        }
        await store.refreshOverview()
    }
}
#endif
