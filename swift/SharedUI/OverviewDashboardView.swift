#if canImport(SwiftUI)
import SwiftUI

/// Page 1 of the Velum Dashboard: live throughput sparkline, cumulative traffic breakdowns,
/// system health telemetry, and emergency `LockdownHold` / NTP clock-skew banners (V001).
public struct OverviewDashboardView: View {
    @Bindable public var store: VelumStore

    public init(store: VelumStore) {
        self.store = store
    }

    public var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 16) {
                alertBanners
                headerBar
                throughputCard
                trafficBreakdownGrid
                systemHealthGrid
            }
            .padding(20)
        }
        .task {
            await store.refreshOverview()
        }
    }

    private var isCaptiveBypassActive: Bool {
        if case .captivePortalBypass = store.effectiveLockdownState {
            return true
        }
        return false
    }

    @ViewBuilder
    private var alertBanners: some View {
        if store.isInLockdownHold {
            HStack(spacing: 10) {
                Image(systemName: "exclamationmark.shield.fill")
                    .foregroundStyle(.white)
                Text("Traffic Locked")
                    .font(.subheadline.weight(.semibold))
                    .foregroundStyle(.white)
                Spacer()
                Button("Unlock") {
                    Task { await store.emergencyDisarmViaHelper() }
                }
                .buttonStyle(.borderedProminent)
                .tint(.white)
                .foregroundStyle(.red)
                .controlSize(.small)
            }
            .padding(12)
            .background(Color.red, in: RoundedRectangle(cornerRadius: 10))
        }

        if case let .captivePortalBypass(remaining) = store.effectiveLockdownState {
            HStack(spacing: 10) {
                Image(systemName: "wifi.exclamationmark")
                    .foregroundStyle(.orange)
                Text("Wi-Fi Bypass (\(remaining)s)")
                    .font(.subheadline.weight(.medium))
                Spacer()
                Button("End") {
                    Task { await store.setLockdown(true) }
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
            }
            .padding(10)
            .background(Color.orange.opacity(0.14), in: RoundedRectangle(cornerRadius: 10))
        }

        if let reloadErr = store.overview?.lastReloadError, !reloadErr.isEmpty {
            HStack(spacing: 10) {
                Image(systemName: "exclamationmark.triangle.fill")
                    .foregroundStyle(.orange)
                VStack(alignment: .leading, spacing: 2) {
                    Text("Reload Failed")
                        .font(.subheadline.weight(.semibold))
                    Text(reloadErr)
                        .font(.caption.monospaced())
                        .foregroundStyle(.secondary)
                        .lineLimit(2)
                }
                Spacer()
                Button("Retry") {
                    Task { await store.reloadProfile() }
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
            }
            .padding(10)
            .background(Color.orange.opacity(0.14), in: RoundedRectangle(cornerRadius: 10))
        }

        if let skew = store.overview?.clockSkewWarning, !skew.isEmpty {
            HStack(spacing: 10) {
                Image(systemName: "clock.badge.exclamationmark")
                    .foregroundStyle(.orange)
                Text("Clock Skew: \(skew)")
                    .font(.subheadline)
                Spacer()
            }
            .padding(10)
            .background(Color.yellow.opacity(0.16), in: RoundedRectangle(cornerRadius: 10))
        }

        if !store.daemonReachable {
            HStack(spacing: 10) {
                Image(systemName: "bolt.horizontal.circle")
                    .foregroundStyle(.secondary)
                Text("Daemon Offline")
                    .font(.subheadline.weight(.medium))
                Spacer()
                Button("Retry") {
                    Task { await store.refreshOverview() }
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
            }
            .padding(10)
            .background(Color.secondary.opacity(0.12), in: RoundedRectangle(cornerRadius: 10))
        }
    }

    private var headerBar: some View {
        HStack(alignment: .center, spacing: 12) {
            HStack(spacing: 8) {
                LockdownBadgeView(state: store.effectiveLockdownState)
                if let ov = store.overview {
                    Text(ov.activeProfile)
                        .font(.headline)
                    Text("v\(ov.daemonVersion)")
                        .font(.caption.monospaced())
                        .foregroundStyle(.secondary)
                }
            }
            Spacer()
            HStack(spacing: 12) {
                Toggle(
                    "System Proxy",
                    isOn: Binding(
                        get: { store.overview?.systemProxyEnabled ?? false },
                        set: { value in Task { await store.setSystemProxy(value) } }
                    )
                )
                .toggleStyle(.switch)

                Toggle(
                    "Enhanced Mode",
                    isOn: Binding(
                        get: { store.overview?.enhancedModeEnabled ?? false },
                        set: { value in Task { await store.setEnhancedMode(value) } }
                    )
                )
                .toggleStyle(.switch)

                if store.overview?.enhancedModeEnabled == true && !isCaptiveBypassActive {
                    Button {
                        Task { await store.triggerCaptiveBypass(durationSecs: 300) }
                    } label: {
                        Label("Wi-Fi Bypass", systemImage: "wifi")
                    }
                    .buttonStyle(.bordered)
                }
            }
        }
    }

    private var throughputCard: some View {
        let ov = store.overview
        return VStack(alignment: .leading, spacing: 12) {
            HStack {
                Text("Real-Time Throughput (60s)")
                    .font(.headline)
                Spacer()
                HStack(spacing: 16) {
                    Label(
                        VelumFormatters.rate(ov?.uploadBps ?? 0),
                        systemImage: "arrow.up.circle.fill"
                    )
                    .foregroundStyle(.teal)
                    .font(.subheadline.monospacedDigit().weight(.semibold))

                    Label(
                        VelumFormatters.rate(ov?.downloadBps ?? 0),
                        systemImage: "arrow.down.circle.fill"
                    )
                    .foregroundStyle(.blue)
                    .font(.subheadline.monospacedDigit().weight(.semibold))
                }
            }

            ThroughputSparklineCanvas(
                uploadSamples: ov?.sparklineUpBps ?? [],
                downloadSamples: ov?.sparklineDownBps ?? []
            )
            .frame(height: 110)

            HStack(spacing: 18) {
                Label("Active TCP: \(ov?.activeTcpFlows ?? 0)", systemImage: "network")
                Label("Active UDP: \(ov?.activeUdpFlows ?? 0)", systemImage: "dot.radiowaves.left.and.right")
                if let iface = ov?.primaryInterface {
                    Label("Egress: \(iface)", systemImage: "cable.connector")
                }
                Spacer()
                if let uptime = ov?.uptimeSecs {
                    Text("Uptime \(VelumFormatters.duration(uptime))")
                        .foregroundStyle(.secondary)
                }
            }
            .font(.caption.monospacedDigit())
            .foregroundStyle(.secondary)
        }
        .padding(16)
        .background(.quaternary.opacity(0.45), in: RoundedRectangle(cornerRadius: 12))
    }

    private var trafficBreakdownGrid: some View {
        let totals = store.overview?.trafficTotals ?? TrafficTotals()
        return LazyVGrid(
            columns: [GridItem(.adaptive(minimum: 220), spacing: 12)],
            spacing: 12
        ) {
            metricCard(
                title: "Proxied Traffic",
                primary: VelumFormatters.bytes(totals.proxyTx + totals.proxyRx),
                detail: "Up \(VelumFormatters.bytes(totals.proxyTx)) · Down \(VelumFormatters.bytes(totals.proxyRx))",
                symbol: "arrow.triangle.branch"
            )
            metricCard(
                title: "Direct Traffic",
                primary: VelumFormatters.bytes(totals.directTx + totals.directRx),
                detail: "Up \(VelumFormatters.bytes(totals.directTx)) · Down \(VelumFormatters.bytes(totals.directRx))",
                symbol: "arrow.right.circle"
            )
            metricCard(
                title: "Rejected Flows",
                primary: "\(totals.rejectedFlows)",
                detail: nil,
                symbol: "hand.raised"
            )
            metricCard(
                title: "DNS Queries",
                primary: "\(totals.dnsQueries)",
                detail: "TCP \(VelumFormatters.bytes(totals.tcpTx + totals.tcpRx)) · UDP \(VelumFormatters.bytes(totals.udpTx + totals.udpRx))",
                symbol: "waveform.path.ecg"
            )
        }
    }

    private var systemHealthGrid: some View {
        let ov = store.overview
        let utunLabel: String? = {
            guard let utun = ov?.utunInterface else { return nil }
            if let mtu = ov?.utunMtu {
                return "\(utun) (MTU \(mtu))"
            }
            return utun
        }()

        return VStack(alignment: .leading, spacing: 10) {
            Text("System Health")
                .font(.headline)

            LazyVGrid(
                columns: [GridItem(.adaptive(minimum: 220), spacing: 12)],
                spacing: 12
            ) {
                metricCard(
                    title: "Interfaces",
                    primary: ov?.primaryInterface ?? "None",
                    detail: utunLabel,
                    symbol: "point.3.connected.trianglepath.dotted"
                )
                metricCard(
                    title: "Tier-1 DoQ",
                    primary: ov?.tier1DnsRttMs.map { "\($0) ms" } ?? "--",
                    detail: nil,
                    symbol: "bolt.shield"
                )
                metricCard(
                    title: "Tier-2 DNS",
                    primary: ov?.tier2DnsRttMs.map { "\($0) ms" } ?? "--",
                    detail: nil,
                    symbol: "globe"
                )
                metricCard(
                    title: "pf Anchor",
                    primary: store.effectivePfAnchorActive ? "Loaded" : "Inactive",
                    detail: store.effectiveLockdownState.displayLabel,
                    symbol: "checkmark.shield",
                    isError: store.isInLockdownHold
                )
            }
        }
    }

    private func metricCard(
        title: String,
        primary: String,
        detail: String?,
        symbol: String,
        isError: Bool = false
    ) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack {
                Label(title, systemImage: symbol)
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(.secondary)
                Spacer()
            }
            Text(primary)
                .font(.title3.monospacedDigit().weight(.semibold))
                .foregroundStyle(isError ? Color.red : Color.primary)
            if let detail, !detail.isEmpty {
                Text(detail)
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .lineLimit(2)
            }
        }
        .padding(14)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(.quaternary.opacity(0.45), in: RoundedRectangle(cornerRadius: 12))
    }
}
#endif
