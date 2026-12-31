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

    @ViewBuilder
    private var alertBanners: some View {
        if store.isInLockdownHold {
            HStack(spacing: 12) {
                Image(systemName: "exclamationmark.shield.fill")
                    .font(.title2)
                    .foregroundStyle(.white)
                VStack(alignment: .leading, spacing: 2) {
                    Text("Fail-Closed Lockdown Hold Active")
                        .font(.headline)
                        .foregroundStyle(.white)
                    Text(
                        "velumd disconnected while vif-lockdown was armed. Non-_velum egress stays blocked until velumd reconnects or you unlock via velum-helper."
                    )
                    .font(.caption)
                    .foregroundStyle(.white.opacity(0.92))
                }
                Spacer()
                Button("Unlock Lockdown") {
                    Task { await store.emergencyDisarmViaHelper() }
                }
                .buttonStyle(.borderedProminent)
                .tint(.white)
                .foregroundStyle(.red)
            }
            .padding(14)
            .background(Color.red.gradient, in: RoundedRectangle(cornerRadius: 12))
        }

        if case let .captivePortalBypass(remaining) = store.effectiveLockdownState {
            HStack(spacing: 12) {
                Image(systemName: "wifi.exclamationmark")
                    .foregroundStyle(.orange)
                Text(
                    "Captive-Portal Bypass active: \(remaining)s remaining before vif-lockdown automatically re-arms."
                )
                .font(.subheadline)
                Spacer()
                Button("Re-Arm Now") {
                    Task { await store.setLockdown(true) }
                }
                .buttonStyle(.bordered)
            }
            .padding(12)
            .background(Color.orange.opacity(0.14), in: RoundedRectangle(cornerRadius: 10))
        }

        if let skew = store.overview?.clockSkewWarning, !skew.isEmpty {
            HStack(spacing: 10) {
                Image(systemName: "clock.badge.exclamationmark")
                    .foregroundStyle(.orange)
                Text("NTP Clock-Skew Warning: \(skew)")
                    .font(.subheadline)
                Spacer()
            }
            .padding(12)
            .background(Color.yellow.opacity(0.18), in: RoundedRectangle(cornerRadius: 10))
        }

        if !store.daemonReachable {
            HStack(spacing: 10) {
                Image(systemName: "bolt.horizontal.circle")
                    .foregroundStyle(.secondary)
                Text("velumd is unreachable on \(VelumSocketPaths.defaultControlSocket).")
                    .font(.subheadline)
                Spacer()
                Button("5-min Wi-Fi Login Bypass") {
                    Task { await store.triggerCaptiveBypass(durationSecs: 300) }
                }
                .buttonStyle(.bordered)
                Button("Retry") {
                    Task { await store.refreshOverview() }
                }
                .buttonStyle(.bordered)
            }
            .padding(12)
            .background(Color.secondary.opacity(0.12), in: RoundedRectangle(cornerRadius: 10))
        }
    }

    private var headerBar: some View {
        HStack(alignment: .center, spacing: 12) {
            VStack(alignment: .leading, spacing: 4) {
                Text("Overview")
                    .font(.largeTitle.bold())
                HStack(spacing: 8) {
                    LockdownBadgeView(state: store.effectiveLockdownState)
                    if let ov = store.overview {
                        Text("Profile: \(ov.activeProfile)")
                            .font(.subheadline)
                            .foregroundStyle(.secondary)
                        Text("v\(ov.daemonVersion)")
                            .font(.caption.monospaced())
                            .foregroundStyle(.secondary)
                    }
                }
            }
            Spacer()
            HStack(spacing: 10) {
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

                Button {
                    Task { await store.triggerCaptiveBypass(durationSecs: 300) }
                } label: {
                    Label("5-min Bypass", systemImage: "wifi")
                }
                .buttonStyle(.bordered)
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
                detail: "Up \(VelumFormatters.bytes(totals.proxyTx)) / Down \(VelumFormatters.bytes(totals.proxyRx))",
                symbol: "arrow.triangle.branch",
                tint: .blue
            )
            metricCard(
                title: "Direct Traffic",
                primary: VelumFormatters.bytes(totals.directTx + totals.directRx),
                detail: "Up \(VelumFormatters.bytes(totals.directTx)) / Down \(VelumFormatters.bytes(totals.directRx))",
                symbol: "arrow.right.circle",
                tint: .green
            )
            metricCard(
                title: "Rejected Flows",
                primary: "\(totals.rejectedFlows)",
                detail: "Rule REJECT, block-quic, UDP guard",
                symbol: "hand.raised.fill",
                tint: .red
            )
            metricCard(
                title: "TCP / UDP / DNS",
                primary: "\(totals.dnsQueries) DNS",
                detail: "TCP \(VelumFormatters.bytes(totals.tcpTx + totals.tcpRx)) | UDP \(VelumFormatters.bytes(totals.udpTx + totals.udpRx))",
                symbol: "waveform.path.ecg",
                tint: .teal
            )
        }
    }

    private var systemHealthGrid: some View {
        let ov = store.overview
        let utunLabel: String = {
            if let utun = ov?.utunInterface {
                if let mtu = ov?.utunMtu {
                    return "\(utun) (MTU \(mtu))"
                }
                return utun
            }
            return "Inactive"
        }()

        return VStack(alignment: .leading, spacing: 10) {
            Text("System Health")
                .font(.headline)

            LazyVGrid(
                columns: [GridItem(.adaptive(minimum: 220), spacing: 12)],
                spacing: 12
            ) {
                metricCard(
                    title: "Interfaces & MTU",
                    primary: ov?.primaryInterface ?? "None",
                    detail: "utun: \(utunLabel)",
                    symbol: "point.3.connected.trianglepath.dotted",
                    tint: .indigo
                )
                metricCard(
                    title: "Tier-1 Domestic DoQ",
                    primary: ov?.tier1DnsRttMs.map { "\($0) ms" } ?? "--",
                    detail: "Direct & bootstrap DNS RTT",
                    symbol: "bolt.shield",
                    tint: .green
                )
                metricCard(
                    title: "Tier-2 Proxied DNS",
                    primary: ov?.tier2DnsRttMs.map { "\($0) ms" } ?? "--",
                    detail: "rule-dns-server RTT",
                    symbol: "globe.badge.chevron.backward",
                    tint: .blue
                )
                metricCard(
                    title: "pf Anchor com.velum",
                    primary: store.effectivePfAnchorActive ? "Loaded" : "Inactive",
                    detail: store.effectiveLockdownState.displayLabel,
                    symbol: "checkmark.shield",
                    tint: store.isInLockdownHold ? .red : .green
                )
            }
        }
    }

    private func metricCard(
        title: String,
        primary: String,
        detail: String,
        symbol: String,
        tint: Color
    ) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack {
                Label(title, systemImage: symbol)
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(.secondary)
                Spacer()
            }
            Text(primary)
                .font(.title3.bold().monospacedDigit())
                .foregroundStyle(tint)
            Text(detail)
                .font(.caption)
                .foregroundStyle(.secondary)
                .lineLimit(2)
        }
        .padding(14)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(.quaternary.opacity(0.45), in: RoundedRectangle(cornerRadius: 12))
    }
}
#endif
