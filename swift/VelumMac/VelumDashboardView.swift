#if os(macOS)
import SharedUI
import SwiftUI

/// Primary macOS dashboard shell featuring a 3-category `NavigationSplitView` sidebar (`MONITOR`,
/// `PROXY`, `SYSTEM`), subtle `Settings` footer launching the dedicated native Preferences window,
/// unified toolbar, `RuleEditorSheet`, and `Cmd+K` Quick Command Palette overlay (`V001`, `V008`,
/// `V011`).
public struct VelumDashboardView: View {
    @Bindable public var store: VelumStore
    @Bindable public var navigation: VelumNavigationState

    @MainActor
    public init(store: VelumStore, navigation: VelumNavigationState = VelumNavigationState()) {
        MacNativeComponentsRegistrar.registerAll()
        self.store = store
        self.navigation = navigation
    }

    private var sidebarSelection: Binding<DashboardSection?> {
        Binding(
            get: {
                navigation.selectedSection == .settings ? nil : navigation.selectedSection
            },
            set: { next in
                if let next {
                    navigation.selectedSection = next
                }
            }
        )
    }

    public var body: some View {
        ZStack {
            NavigationSplitView {
                List(selection: sidebarSelection) {
                    ForEach(SidebarCategory.allCases) { category in
                        Section {
                            ForEach(category.sections) { section in
                                sidebarRow(section)
                                    .tag(section)
                            }
                        } header: {
                            Text(category.rawValue)
                                .font(.system(size: 11, weight: .semibold))
                                .foregroundStyle(.tertiary)
                        }
                    }
                }
                .listStyle(.sidebar)
                .navigationSplitViewColumnWidth(min: 204, ideal: 218, max: 236)
                .safeAreaInset(edge: .bottom, spacing: 0) {
                    sidebarSettingsFooter
                }
            } detail: {
                VStack(spacing: 0) {
                    alertBannerIfNeeded
                    detailPanel
                        .frame(maxWidth: .infinity, maxHeight: .infinity)
                }
                .navigationTitle(navigation.selectedSection.rawValue)
                .toolbar {
                    ToolbarItem(placement: .navigation) {
                        statusIndicatorsStrip
                    }
                }
            }

            if navigation.isCommandPalettePresented {
                MacCommandPaletteView(store: store, navigation: navigation)
                    .transition(.opacity.combined(with: .scale(scale: 0.98)))
                    .zIndex(50)
            }
        }
        .animation(.easeOut(duration: 0.12), value: navigation.isCommandPalettePresented)
        .frame(minWidth: 1040, minHeight: 680)
        .sheet(item: $navigation.pendingRuleSeed) { seed in
            RuleEditorSheet(store: store, seed: seed) {
                navigation.pendingRuleSeed = nil
            }
            .velumPresentationAppearance()
        }
        .onAppear {
            store.isMainWindowVisible = true
            store.activeDashboardSection = navigation.selectedSection
            store.startPolling()
        }
        .onDisappear {
            store.isMainWindowVisible = false
        }
        .onChange(of: navigation.selectedSection) { _, next in
            store.activeDashboardSection = next
        }
    }

    // MARK: - Flattened Sidebar Rows & Pinned Settings Footer

    private func sidebarRow(_ section: DashboardSection) -> some View {
        HStack(spacing: 8) {
            Image(systemName: section.symbolName)
                .font(.system(size: 13))
                .frame(width: 18)
            Text(section.rawValue)
                .font(.system(size: 12.5))
                .lineLimit(1)
            Spacer(minLength: 4)
            sidebarTrailingIndicator(for: section)
        }
        .padding(.vertical, 1)
    }

    @ViewBuilder
    private func sidebarTrailingIndicator(for section: DashboardSection) -> some View {
        switch section {
        case .diagnostics:
            HStack(spacing: 5) {
                if let reloadErr = store.overview?.lastReloadError, !reloadErr.isEmpty {
                    Circle()
                        .fill(Color.orange)
                        .frame(width: 6.5, height: 6.5)
                }
                shortcutHint(section.shortcutKey)
            }
        default:
            shortcutHint(section.shortcutKey)
        }
    }

    private func compactCountPill(_ count: Int) -> some View {
        Text("\(count)")
            .font(.system(size: 10, weight: .semibold).monospacedDigit())
            .lineLimit(1)
            .fixedSize(horizontal: true, vertical: false)
            .foregroundStyle(.secondary)
            .padding(.horizontal, 5.5)
            .padding(.vertical, 1)
            .background(Color.primary.opacity(0.08), in: Capsule())
    }

    private func shortcutHint(_ key: Character) -> some View {
        Text(verbatim: "\u{2318}\(key)")
            .font(.system(size: 10.5, weight: .medium).monospaced())
            .lineLimit(1)
            .fixedSize(horizontal: true, vertical: false)
            .foregroundStyle(.tertiary)
    }

    private var sidebarSettingsFooter: some View {
        let isSettingsSelected = navigation.selectedSection == .settings
        let daemonDotColor: Color = {
            if store.isInLockdownHold { return .red }
            if store.daemonReachable { return .green }
            return .orange
        }()

        return VStack(spacing: 0) {
            Divider()
            VStack(spacing: 2) {
                Button {
                    navigation.openRequests(client: nil)
                } label: {
                    HStack(spacing: 8) {
                        Image(systemName: "list.bullet.rectangle")
                            .font(.system(size: 13))
                            .frame(width: 18)
                        Text("Dashboard")
                            .font(.system(size: 12.5))
                            .lineLimit(1)
                            .fixedSize(horizontal: true, vertical: false)
                        Spacer(minLength: 4)
                        Image(systemName: "arrow.up.forward.square")
                            .font(.system(size: 11))
                            .foregroundStyle(.tertiary)
                        Text("\u{2318}D")
                            .font(.system(size: 10.5, weight: .medium).monospaced())
                            .lineLimit(1)
                            .fixedSize(horizontal: true, vertical: false)
                            .foregroundStyle(.tertiary)
                    }
                    .padding(.horizontal, 10)
                    .padding(.vertical, 6)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .contentShape(Rectangle())
                }
                .buttonStyle(.plain)

                Button {
                    navigation.openSettings(navigation.settingsTab)
                } label: {
                    HStack(spacing: 8) {
                        Image(systemName: DashboardSection.settings.symbolName)
                            .font(.system(size: 13))
                            .frame(width: 18)
                        Text("Settings")
                            .font(.system(size: 12.5, weight: isSettingsSelected ? .semibold : .regular))
                            .lineLimit(1)
                            .fixedSize(horizontal: true, vertical: false)
                        Spacer(minLength: 4)
                        Circle()
                            .fill(daemonDotColor)
                            .frame(width: 6.5, height: 6.5)
                            .help(
                                store.isInLockdownHold
                                    ? "Traffic locked (Lockdown Hold)"
                                    : (store.daemonReachable ? "velumd online" : "velumd offline")
                            )
                        Text("\u{2318},")
                            .font(.system(size: 10.5, weight: .medium).monospaced())
                            .lineLimit(1)
                            .fixedSize(horizontal: true, vertical: false)
                            .foregroundStyle(.tertiary)
                    }
                    .padding(.horizontal, 10)
                    .padding(.vertical, 6)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background(
                        RoundedRectangle(cornerRadius: 6, style: .continuous)
                            .fill(isSettingsSelected ? Color.accentColor.opacity(0.18) : Color.clear)
                    )
                    .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
            }
            .padding(.horizontal, 8)
            .padding(.vertical, 6)
        }
        .background(.bar)
    }

    // MARK: - Detail Router

    @ViewBuilder
    private var detailPanel: some View {
        switch navigation.selectedSection {
        case .activity:
            ConsoleDashboardView(store: store, navigation: navigation)
        case .requests:
            ActivityDashboardView(store: store, navigation: navigation)
        case .traffic:
            ProcessTrafficView(store: store, navigation: navigation)
        case .policies:
            PoliciesDashboardView(store: store, navigation: navigation)
        case .rules:
            RulesDashboardView(store: store, navigation: navigation)
        case .profiles:
            ProfilesDashboardView(store: store, navigation: navigation)
        case .modulesAndHosts:
            ModulesAndHostsDashboardView(store: store, navigation: navigation)
        case .diagnostics:
            DnsLogsDashboardView(store: store, navigation: navigation)
        case .settings:
            SettingsDashboardView(store: store, navigation: navigation)
        }
    }

    // MARK: - Top Toolbar Status Pills & Quick Switcher Trigger

    private var statusIndicatorsStrip: some View {
        let lockdown = store.effectiveLockdownState
        let showEmergencyPill: Bool = {
            switch lockdown {
            case .lockdownHold, .captivePortalBypass: return true
            case .disarmed, .armedFailOpen, .armedLockdown: return false
            }
        }()

        return HStack(spacing: 8) {
            if showEmergencyPill {
                let lockColor: Color = {
                    if case .lockdownHold = lockdown { return .red }
                    return .orange
                }()
                let lockLabel: String = {
                    if case .lockdownHold = lockdown { return "Traffic Locked" }
                    return "Wi-Fi Bypass"
                }()
                statusPill(label: lockLabel, color: lockColor, active: true)
            }

            Button {
                navigation.toggleCommandPalette()
            } label: {
                HStack(spacing: 4) {
                    Image(systemName: "magnifyingglass")
                        .font(.system(size: 10.5, weight: .medium))
                    Text("\u{2318}K")
                        .font(.system(size: 10.5, weight: .medium).monospaced())
                }
                .foregroundStyle(.secondary)
                .padding(.horizontal, 8)
                .padding(.vertical, 3.5)
                .background(Color.primary.opacity(0.06), in: RoundedRectangle(cornerRadius: 6))
            }
            .buttonStyle(.plain)
            .help("Open Quick Switcher (Cmd+K)")
        }
    }

    private func statusPill(label: String, color: Color, active: Bool) -> some View {
        HStack(spacing: 5) {
            Circle()
                .fill(color)
                .frame(width: 6.5, height: 6.5)
            Text(label)
                .font(.system(size: 11, weight: active ? .medium : .regular))
                .lineLimit(1)
                .foregroundStyle(active ? .primary : .secondary)
        }
        .fixedSize(horizontal: true, vertical: false)
        .padding(.horizontal, 7)
        .padding(.vertical, 3)
        .background(Color.primary.opacity(active ? 0.06 : 0.03), in: Capsule())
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
                    .fixedSize(horizontal: true, vertical: false)
            }
            .padding(.horizontal, 16)
            .padding(.vertical, 8)
            .background(solidBackground ? tint : tint.opacity(0.12))
            Divider()
        }
    }
}
#endif
