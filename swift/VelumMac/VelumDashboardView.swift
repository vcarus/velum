#if os(macOS)
import SharedUI
import SwiftUI

/// Seven-section macOS main window with grouped `NavigationSplitView` sidebar, subtle top-right
/// toolbar status dots, and actionable alert banner surfaced only on live errors or lockdown hold
/// (V001).
public struct VelumDashboardView: View {
    @Bindable public var store: VelumStore
    @Bindable public var navigation: VelumNavigationState

    public init(store: VelumStore, navigation: VelumNavigationState = VelumNavigationState()) {
        self.store = store
        self.navigation = navigation
    }

    private var sidebarSelection: Binding<DashboardSection?> {
        Binding(
            get: { navigation.selectedSection },
            set: { next in
                if let next {
                    navigation.selectedSection = next
                    if next != .more {
                        navigation.moreDestination = nil
                    }
                }
            }
        )
    }

    public var body: some View {
        NavigationSplitView {
            List(selection: sidebarSelection) {
                sidebarRow(.activity)
                sidebarRow(.overview)

                Section("Clients") {
                    sidebarRow(.requests)
                    sidebarRow(.process)
                }

                Section("Proxies") {
                    sidebarRow(.policy)
                    sidebarRow(.rule)
                }

                Section("System") {
                    sidebarRow(.more)
                }
            }
            .listStyle(.sidebar)
            .navigationSplitViewColumnWidth(min: 185, ideal: 200, max: 220)
        } detail: {
            VStack(spacing: 0) {
                alertBannerIfNeeded
                detailPanel
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
            }
            .navigationTitle(navigation.selectedSection.rawValue)
            .toolbar {
                ToolbarItem(placement: .automatic) {
                    statusIndicatorsStrip
                }
            }
        }
        .frame(minWidth: 960, minHeight: 640)
        .onAppear {
            store.startPolling()
        }
    }

    private func sidebarRow(_ section: DashboardSection) -> some View {
        Label(section.rawValue, systemImage: section.symbolName)
            .tag(section)
    }

    @ViewBuilder
    private var detailPanel: some View {
        switch navigation.selectedSection {
        case .activity:
            ActivityTelemetryView(store: store)
        case .overview:
            OverviewDashboardView(store: store)
        case .requests:
            ActivityDashboardView(store: store, navigation: navigation)
        case .process:
            ProcessTrafficView(store: store, navigation: navigation)
        case .policy:
            PoliciesDashboardView(store: store)
        case .rule:
            RulesDashboardView(store: store)
        case .more:
            MoreHubView(store: store, navigation: navigation)
        }
    }

    // MARK: - Top Toolbar Subtle Status Strip

    private var statusIndicatorsStrip: some View {
        let sysOn = store.overview?.systemProxyEnabled ?? false
        let enhOn = store.overview?.enhancedModeEnabled ?? false
        let lockdown = store.effectiveLockdownState
        let showLockdownDot: Bool = {
            switch lockdown {
            case .armedLockdown, .lockdownHold, .captivePortalBypass: return true
            case .disarmed, .armedFailOpen: return false
            }
        }()

        return HStack(spacing: 12) {
            statusDot(label: "System Proxy", color: sysOn ? .green : .secondary.opacity(0.45), active: sysOn)
            statusDot(label: "Enhanced Mode", color: enhOn ? .green : .secondary.opacity(0.45), active: enhOn)
            if showLockdownDot {
                let lockColor: Color = {
                    switch lockdown {
                    case .armedLockdown: return .green
                    case .lockdownHold: return .red
                    case .captivePortalBypass: return .orange
                    default: return .secondary
                    }
                }()
                let lockLabel: String = {
                    switch lockdown {
                    case .lockdownHold: return "Locked"
                    case .captivePortalBypass: return "Bypass"
                    default: return "Lockdown"
                    }
                }()
                statusDot(label: lockLabel, color: lockColor, active: true)
            }
        }
    }

    private func statusDot(label: String, color: Color, active: Bool) -> some View {
        HStack(spacing: 5) {
            Circle()
                .fill(color)
                .frame(width: 7, height: 7)
            Text(label)
                .font(.caption)
                .foregroundStyle(active ? .primary : .secondary)
        }
    }

    // MARK: - Actionable Alert Banner (Rendered Only When Active)

    @ViewBuilder
    private var alertBannerIfNeeded: some View {
        if store.isInLockdownHold {
            bannerRow(
                tint: .red,
                solidBackground: true,
                icon: "exclamationmark.shield.fill",
                message: "Traffic Locked (velumd disconnected while VIF lockdown was armed)",
                actionTitle: "Unlock"
            ) {
                Task { await store.emergencyDisarmViaHelper() }
            }
        } else if let reloadErr = store.overview?.lastReloadError, !reloadErr.isEmpty {
            bannerRow(
                tint: .orange,
                solidBackground: false,
                icon: "exclamationmark.triangle.fill",
                message: "Profile reload failed: \(reloadErr)",
                actionTitle: "Retry"
            ) {
                Task { await store.reloadProfile() }
            }
        } else if let err = store.lastError, !err.isEmpty {
            bannerRow(
                tint: .red,
                solidBackground: false,
                icon: "exclamationmark.triangle.fill",
                message: err,
                actionTitle: "Dismiss"
            ) {
                store.dismissError()
            }
        } else if !store.daemonReachable {
            bannerRow(
                tint: .orange,
                solidBackground: false,
                icon: "bolt.horizontal.circle",
                message: "velumd daemon offline",
                actionTitle: "Retry"
            ) {
                Task { await store.refreshOverview() }
            }
        }
    }

    private func bannerRow(
        tint: Color,
        solidBackground: Bool,
        icon: String,
        message: String,
        actionTitle: String,
        action: @escaping () -> Void
    ) -> some View {
        VStack(spacing: 0) {
            HStack(spacing: 10) {
                Image(systemName: icon)
                    .foregroundStyle(solidBackground ? .white : tint)
                Text(message)
                    .font(.caption.weight(.medium))
                    .foregroundStyle(solidBackground ? .white : tint)
                    .lineLimit(2)
                Spacer()
                Button(actionTitle, action: action)
                    .buttonStyle(.bordered)
                    .controlSize(.small)
            }
            .padding(.horizontal, 16)
            .padding(.vertical, 8)
            .background(solidBackground ? tint : tint.opacity(0.12))
            Divider()
        }
    }
}
#endif
