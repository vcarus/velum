#if canImport(SwiftUI)
import SwiftUI

/// Reserved Milestone 4 iOS root shell organizing all Velum controls into a 4-tab layout
/// (`Home & Groups`, `Activity`, `Configuration`, `Tools & Logs`) backed by `SharedUI` (V001).
public struct VelumIOSRootView: View {
    @Bindable public var store: VelumStore

    public init(store: VelumStore) {
        self.store = store
    }

    public var body: some View {
        TabView {
            NavigationStack {
                ScrollView {
                    VStack(spacing: 16) {
                        OverviewDashboardView(store: store)
                        PoliciesDashboardView(store: store)
                    }
                }
                .navigationTitle("Velum")
            }
            .tabItem {
                Label("Home & Groups", systemImage: "house.fill")
            }

            NavigationStack {
                ActivityDashboardView(store: store)
                    .navigationTitle("Activity")
            }
            .tabItem {
                Label("Activity", systemImage: "list.bullet.rectangle")
            }

            NavigationStack {
                ConfigurationDashboardView(store: store)
                    .navigationTitle("Configuration")
            }
            .tabItem {
                Label("Configuration", systemImage: "slider.horizontal.3")
            }

            NavigationStack {
                VStack(spacing: 0) {
                    DiagnosticsBenchView(store: store)
                    Divider()
                    LogsDashboardView(store: store)
                }
                .navigationTitle("Tools & Logs")
            }
            .tabItem {
                Label("Tools & Logs", systemImage: "wrench.and.screwdriver")
            }
        }
    }
}

/// Reserved Milestone 4 tvOS Siri-Remote focusable card shell (`Connect & Status`,
/// `Policy Group Cards`, `Live Traffic`, and `Refresh External Resources & Reload`) (V001).
public struct VelumTvOSRootView: View {
    @Bindable public var store: VelumStore
    @State private var refreshStatusMessage: String?

    public init(store: VelumStore) {
        self.store = store
    }

    public var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 28) {
                connectAndStatusCard
                policyGroupCardsSection
                liveTrafficCard
                refreshResourcesCard
            }
            .padding(32)
        }
        .task {
            await store.refreshOverview()
            await store.refreshPolicies()
        }
    }

    private var connectAndStatusCard: some View {
        HStack(spacing: 24) {
            VStack(alignment: .leading, spacing: 8) {
                Text("Velum for Apple TV")
                    .font(.largeTitle.bold())
                LockdownBadgeView(state: store.effectiveLockdownState)
                Text("Active Profile: \(store.activeProfileName)")
                    .font(.headline)
                    .foregroundStyle(.secondary)
            }
            Spacer()
            Button {
                let next = !(store.overview?.enhancedModeEnabled ?? false)
                Task { await store.setEnhancedMode(next) }
            } label: {
                Label(
                    (store.overview?.enhancedModeEnabled ?? false) ? "Disconnect Tunnel" : "Connect Tunnel",
                    systemImage: (store.overview?.enhancedModeEnabled ?? false) ? "stop.circle.fill" : "play.circle.fill"
                )
                .padding(.horizontal, 16)
                .padding(.vertical, 8)
            }
            .buttonStyle(.borderedProminent)
        }
        .padding(24)
        .background(.quaternary.opacity(0.45), in: RoundedRectangle(cornerRadius: 16))
    }

    private var policyGroupCardsSection: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text("Policy Groups")
                .font(.title2.bold())

            ScrollView(.horizontal) {
                HStack(spacing: 18) {
                    ForEach(store.policies.groups.filter { !$0.hidden }) { group in
                        VStack(alignment: .leading, spacing: 10) {
                            HStack {
                                Text(group.name).font(.headline)
                                Spacer()
                                RttPillView(rttMs: group.selectedMemberRttMs)
                            }
                            Text("Active: \(group.selected ?? "None")")
                                .font(.subheadline)
                                .foregroundStyle(.secondary)
                            ForEach(group.members.prefix(4)) { member in
                                Button {
                                    if group.kind == .select {
                                        Task {
                                            await store.selectGroupMember(
                                                group: group.name,
                                                member: member.name
                                            )
                                        }
                                    }
                                } label: {
                                    HStack {
                                        Text(member.name)
                                        Spacer()
                                        RttPillView(rttMs: member.tcpRttMs)
                                    }
                                    .frame(minWidth: 220)
                                }
                                .buttonStyle(.bordered)
                            }
                        }
                        .padding(18)
                        .background(.quaternary.opacity(0.45), in: RoundedRectangle(cornerRadius: 14))
                    }
                }
            }
        }
    }

    private var liveTrafficCard: some View {
        let ov = store.overview
        return VStack(alignment: .leading, spacing: 12) {
            HStack {
                Text("Live Traffic")
                    .font(.title2.bold())
                Spacer()
                Text(
                    "Up \(VelumFormatters.rate(ov?.uploadBps ?? 0)) | Down \(VelumFormatters.rate(ov?.downloadBps ?? 0))"
                )
                .font(.headline.monospacedDigit())
            }
            ThroughputSparklineCanvas(
                uploadSamples: ov?.sparklineUpBps ?? [],
                downloadSamples: ov?.sparklineDownBps ?? []
            )
            .frame(height: 120)
        }
        .padding(24)
        .background(.quaternary.opacity(0.45), in: RoundedRectangle(cornerRadius: 16))
    }

    private var refreshResourcesCard: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("Refresh External Resources & Reload")
                .font(.title2.bold())
            Text(
                "Updates cached rule-sets and policy-paths and reloads the active profile. Remote URL profile pairing is reserved for Milestone 4."
            )
            .font(.subheadline)
            .foregroundStyle(.secondary)
            HStack(spacing: 14) {
                Button("Refresh Resources & Reload") {
                    refreshStatusMessage = "Refreshing external resources and reloading profile..."
                    Task {
                        await store.refreshExternalResources(name: nil, fetchRemote: true)
                        await store.reloadProfile()
                        if let error = store.lastError {
                            refreshStatusMessage = error
                        } else {
                            refreshStatusMessage = "External resources refreshed and profile reloaded."
                        }
                    }
                }
                .buttonStyle(.borderedProminent)
                .disabled(store.isBusy)
            }
            if let refreshStatusMessage {
                Text(refreshStatusMessage)
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
        }
        .padding(24)
        .background(.quaternary.opacity(0.45), in: RoundedRectangle(cornerRadius: 16))
    }
}
#endif
