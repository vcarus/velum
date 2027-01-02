#if os(macOS)
import SharedUI
import SwiftUI

/// Centered floating `Cmd+K` Quick Command Palette supporting keyboard-driven policy switching,
/// core mode actions, profile activation, and section navigation (`V008`).
public struct MacCommandPaletteView: View {
    @Bindable public var store: VelumStore
    @Bindable public var navigation: VelumNavigationState

    @State private var query: String = ""
    @State private var selectedIndex: Int = 0
    @FocusState private var isSearchFocused: Bool

    public init(store: VelumStore, navigation: VelumNavigationState) {
        self.store = store
        self.navigation = navigation
    }

    private struct PaletteCommand: Identifiable {
        let id: String
        let title: String
        let subtitle: String?
        let symbolName: String
        let shortcutHint: String?
        let latencyState: VelumLatencyClassifier.BadgeState?
        let isActiveSelection: Bool
        let keywords: String
        let basePriority: Int
        let action: @MainActor () -> Void
    }

    private var proxyLatencyDomain: VelumLatencyClassifier.Domain {
        let prefs = VelumPreferences.shared
        return .proxyBenchmark(goodMs: prefs.proxyGoodRttMs, warnMs: prefs.proxyWarnRttMs)
    }

    private var allCommands: [PaletteCommand] {
        var items: [PaletteCommand] = []
        let overview = store.overview
        let sysOn = overview?.systemProxyEnabled ?? false
        let enhOn = overview?.enhancedModeEnabled ?? false

        // 1. Core runtime actions
        items.append(
            PaletteCommand(
                id: "action.toggle-system-proxy",
                title: "Toggle System Proxy",
                subtitle: sysOn ? "Currently On" : "Currently Off",
                symbolName: "network",
                shortcutHint: nil,
                latencyState: nil,
                isActiveSelection: sysOn,
                keywords: "system proxy http socks5 toggle",
                basePriority: 100,
                action: {
                    Task { await store.setSystemProxy(!sysOn) }
                }
            )
        )
        items.append(
            PaletteCommand(
                id: "action.toggle-enhanced-mode",
                title: "Toggle Enhanced Mode",
                subtitle: enhOn ? "Currently On (utun)" : "Currently Off",
                symbolName: "shield.lefthalf.filled",
                shortcutHint: nil,
                latencyState: nil,
                isActiveSelection: enhOn,
                keywords: "enhanced mode utun tun vif toggle",
                basePriority: 99,
                action: {
                    Task { await store.setEnhancedMode(!enhOn) }
                }
            )
        )
        items.append(
            PaletteCommand(
                id: "action.mode-rule",
                title: "Rule-Based Outbound Mode",
                subtitle: store.activeOutboundMode == .rule ? "Active" : "Switch outbound mode",
                symbolName: "checklist",
                shortcutHint: nil,
                latencyState: nil,
                isActiveSelection: store.activeOutboundMode == .rule,
                keywords: "outbound mode rule based proxy",
                basePriority: 98,
                action: {
                    Task { await store.setOutboundMode(.rule, globalPolicy: nil) }
                }
            )
        )
        items.append(
            PaletteCommand(
                id: "action.mode-global",
                title: "Global Proxy Outbound Mode",
                subtitle: store.activeOutboundMode == .global ? "Active" : "Route all traffic via global policy",
                symbolName: "globe",
                shortcutHint: nil,
                latencyState: nil,
                isActiveSelection: store.activeOutboundMode == .global,
                keywords: "outbound mode global proxy",
                basePriority: 97,
                action: {
                    let target = store.activeGlobalPolicy ?? store.globalPolicyCandidates.first
                    Task { await store.setOutboundMode(.global, globalPolicy: target) }
                }
            )
        )
        items.append(
            PaletteCommand(
                id: "action.mode-direct",
                title: "Direct Outbound Mode",
                subtitle: store.activeOutboundMode == .direct ? "Active" : "Bypass proxy rules",
                symbolName: "arrow.up.right.square",
                shortcutHint: nil,
                latencyState: nil,
                isActiveSelection: store.activeOutboundMode == .direct,
                keywords: "outbound mode direct bypass",
                basePriority: 96,
                action: {
                    Task { await store.setOutboundMode(.direct, globalPolicy: nil) }
                }
            )
        )
        items.append(
            PaletteCommand(
                id: "action.reload-profile",
                title: "Reload Active Profile",
                subtitle: store.activeProfileName.isEmpty ? nil : store.activeProfileName,
                symbolName: "arrow.clockwise",
                shortcutHint: "\u{2318}R",
                latencyState: nil,
                isActiveSelection: false,
                keywords: "reload profile config conf",
                basePriority: 95,
                action: {
                    Task { await store.reloadProfile() }
                }
            )
        )
        items.append(
            PaletteCommand(
                id: "action.flush-dns",
                title: "Flush DNS & Fake-IP Cache",
                subtitle: "Clear cached DNS answers and Fake-IP mappings",
                symbolName: "trash",
                shortcutHint: nil,
                latencyState: nil,
                isActiveSelection: false,
                keywords: "flush dns fake-ip cache clear",
                basePriority: 94,
                action: {
                    Task { _ = await store.flushDns() }
                }
            )
        )
        items.append(
            PaletteCommand(
                id: "action.pause-requests",
                title: "Toggle Pause Requests Stream",
                subtitle: store.isRequestsPaused ? "Stream paused (Resume)" : "Stream live (Pause)",
                symbolName: store.isRequestsPaused ? "play.circle" : "pause.circle",
                shortcutHint: "Space",
                latencyState: nil,
                isActiveSelection: store.isRequestsPaused,
                keywords: "pause resume requests connections freeze",
                basePriority: 93,
                action: {
                    store.isRequestsPaused.toggle()
                }
            )
        )

        // 2. Navigation commands
        let navEntries: [(String, String, String, String?, @MainActor () -> Void)] = [
            ("nav.activity", "Go to Activity", DashboardSection.activity.symbolName, "\u{2318}1", { navigation.openConsole() }),
            ("nav.traffic", "Go to Traffic", DashboardSection.traffic.symbolName, "\u{2318}2", { navigation.openProcess() }),
            ("nav.policies", "Go to Policies", DashboardSection.policies.symbolName, "\u{2318}3", { navigation.openPolicies() }),
            ("nav.rules", "Go to Rules", DashboardSection.rules.symbolName, "\u{2318}4", { navigation.openRules() }),
            ("nav.resources", "Go to External Resources", "tray.and.arrow.down", nil, { navigation.openExternalResources() }),
            ("nav.profiles", "Go to Profiles", DashboardSection.profiles.symbolName, "\u{2318}5", { navigation.openProfiles() }),
            ("nav.modules-hosts", "Go to Modules & Hosts", DashboardSection.modulesAndHosts.symbolName, "\u{2318}6", { navigation.openModules() }),
            ("nav.diagnostics", "Go to Diagnostics", DashboardSection.diagnostics.symbolName, "\u{2318}7", { navigation.openLogs() }),
            ("nav.requests", "Open Velum Dashboard (Requests)", DashboardSection.requests.symbolName, "\u{2318}D", { navigation.openRequests() }),
            ("nav.settings-general", "Settings: General", SettingsSectionTab.general.symbolName, "\u{2318},", { navigation.openSettings(.general) }),
            ("nav.settings-listeners", "Settings: Listeners & Bypass", SettingsSectionTab.accessPorts.symbolName, nil, { navigation.openSettings(.accessPorts) }),
            ("nav.settings-vif", "Settings: Virtual Interface", SettingsSectionTab.virtualInterface.symbolName, nil, { navigation.openSettings(.virtualInterface) }),
            ("nav.settings-dns", "Settings: DNS & Policy", SettingsSectionTab.dnsHosts.symbolName, nil, { navigation.openSettings(.dnsHosts) }),
            ("nav.settings-appearance", "Settings: Appearance", SettingsSectionTab.appearance.symbolName, nil, { navigation.openSettings(.appearance) }),
        ]
        for (idx, entry) in navEntries.enumerated() {
            items.append(
                PaletteCommand(
                    id: entry.0,
                    title: entry.1,
                    subtitle: "Navigate",
                    symbolName: entry.2,
                    shortcutHint: entry.3,
                    latencyState: nil,
                    isActiveSelection: false,
                    keywords: "navigate view section \(entry.1.lowercased())",
                    basePriority: 85 - idx,
                    action: entry.4
                )
            )
        }

        // 3. Proxy Group member switches and smart group benchmarks
        let domain = proxyLatencyDomain
        for group in store.policies.groups where !group.hidden || store.showHiddenGroups {
            switch group.kind {
            case .select:
                for member in group.members {
                    let isSelected = group.selected == member.name
                    let badge = VelumLatencyClassifier.classify(
                        rttMs: member.tcpRttMs,
                        failed: member.lastProbeFailed,
                        inCooldown: member.inCooldown,
                        domain: domain
                    )
                    items.append(
                        PaletteCommand(
                            id: "policy.\(group.name).\(member.name)",
                            title: "\(group.name) -> \(member.name)",
                            subtitle: isSelected ? "Selected member" : "Switch policy group",
                            symbolName: isSelected ? "checkmark.circle.fill" : "arrow.triangle.branch",
                            shortcutHint: nil,
                            latencyState: badge,
                            isActiveSelection: isSelected,
                            keywords: "policy group select \(group.name) \(member.name)",
                            basePriority: isSelected ? 72 : 70,
                            action: {
                                let gName = group.name
                                let mName = member.name
                                Task { await store.selectGroupMember(group: gName, member: mName) }
                            }
                        )
                    )
                }
            case .smart:
                items.append(
                    PaletteCommand(
                        id: "benchmark.\(group.name)",
                        title: "Benchmark Group: \(group.name)",
                        subtitle: "Smart group (\(group.members.count) members)",
                        symbolName: "speedometer",
                        shortcutHint: nil,
                        latencyState: nil,
                        isActiveSelection: false,
                        keywords: "benchmark test latency smart group \(group.name)",
                        basePriority: 68,
                        action: {
                            let gName = group.name
                            Task { _ = await store.testGroupLatency(group: gName) }
                        }
                    )
                )
            }
        }

        // 4. Installed profiles
        for profile in store.profiles {
            items.append(
                PaletteCommand(
                    id: "profile.\(profile.name)",
                    title: "Activate Profile: \(profile.name)",
                    subtitle: profile.active
                        ? "Active profile"
                        : "\(profile.proxyCount) proxies, \(profile.ruleCount) rules",
                    symbolName: profile.active ? "checkmark.seal.fill" : "doc.text",
                    shortcutHint: nil,
                    latencyState: nil,
                    isActiveSelection: profile.active,
                    keywords: "profile switch activate \(profile.name)",
                    basePriority: 60,
                    action: {
                        let pName = profile.name
                        Task { await store.switchProfile(name: pName) }
                    }
                )
            )
        }

        return items
    }

    private var filteredCommands: [PaletteCommand] {
        let trimmed = query.trimmingCharacters(in: .whitespacesAndNewlines)
        if trimmed.isEmpty {
            return allCommands
        }
        let tokens = trimmed.lowercased().split(separator: " ").map(String.init)
        let scored: [(PaletteCommand, Int)] = allCommands.compactMap { cmd in
            let titleLower = cmd.title.lowercased()
            let haystack = "\(titleLower) \(cmd.subtitle?.lowercased() ?? "") \(cmd.keywords.lowercased())"
            for tok in tokens where !haystack.contains(tok) {
                return nil
            }
            var score = cmd.basePriority
            if titleLower.hasPrefix(trimmed.lowercased()) {
                score += 200
            } else if titleLower.contains(trimmed.lowercased()) {
                score += 120
            } else {
                score += 40
            }
            return (cmd, score)
        }
        return scored.sorted { $0.1 > $1.1 }.map(\.0)
    }

    public var body: some View {
        ZStack(alignment: .top) {
            Color.black.opacity(0.18)
                .ignoresSafeArea()
                .onTapGesture {
                    dismiss()
                }

            VStack(spacing: 0) {
                searchHeader
                Divider()
                resultsList
            }
            .frame(width: 520)
            .background(.regularMaterial, in: RoundedRectangle(cornerRadius: 12, style: .continuous))
            .overlay(
                RoundedRectangle(cornerRadius: 12, style: .continuous)
                    .strokeBorder(Color.primary.opacity(0.14), lineWidth: 1)
            )
            .shadow(color: .black.opacity(0.24), radius: 22, y: 10)
            .padding(.top, 76)
        }
        .onAppear {
            selectedIndex = 0
            isSearchFocused = true
        }
        .onChange(of: query) { _, _ in
            selectedIndex = 0
        }
        .onChange(of: filteredCommands.count) { _, newCount in
            if newCount == 0 {
                selectedIndex = 0
            } else if selectedIndex >= newCount {
                selectedIndex = newCount - 1
            }
        }
        .onKeyPress(.upArrow) {
            moveSelection(delta: -1)
            return .handled
        }
        .onKeyPress(.downArrow) {
            moveSelection(delta: 1)
            return .handled
        }
        .onKeyPress(.return) {
            executeSelected()
            return .handled
        }
        .onKeyPress(.escape) {
            dismiss()
            return .handled
        }
    }

    private var searchHeader: some View {
        HStack(spacing: 10) {
            Image(systemName: "magnifyingglass")
                .font(.system(size: 14, weight: .medium))
                .foregroundStyle(.secondary)
            TextField("Switch policy, run action, or jump to view...", text: $query)
                .textFieldStyle(.plain)
                .font(.system(size: 14))
                .focused($isSearchFocused)
                .onSubmit {
                    executeSelected()
                }
                .onExitCommand {
                    dismiss()
                }
            if !query.isEmpty {
                Button {
                    query = ""
                } label: {
                    Image(systemName: "xmark.circle.fill")
                        .foregroundStyle(.tertiary)
                }
                .buttonStyle(.plain)
            }
            Text("ESC")
                .font(.system(size: 10, weight: .semibold).monospaced())
                .foregroundStyle(.secondary)
                .padding(.horizontal, 5)
                .padding(.vertical, 2)
                .background(Color.primary.opacity(0.08), in: RoundedRectangle(cornerRadius: 4))
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 11)
    }

    private var resultsList: some View {
        let items = filteredCommands
        return Group {
            if items.isEmpty {
                Text("No matching commands or policies")
                    .font(.system(size: 12))
                    .foregroundStyle(.secondary)
                    .frame(maxWidth: .infinity)
                    .padding(.vertical, 28)
            } else {
                ScrollViewReader { proxy in
                    ScrollView {
                        LazyVStack(spacing: 2) {
                            ForEach(Array(items.enumerated()), id: \.element.id) { idx, item in
                                commandRow(item, isHighlighted: idx == selectedIndex)
                                    .id(item.id)
                                    .onTapGesture {
                                        selectedIndex = idx
                                        execute(item)
                                    }
                            }
                        }
                        .padding(6)
                    }
                    .frame(maxHeight: 320)
                    .onChange(of: selectedIndex) { _, nextIdx in
                        if items.indices.contains(nextIdx) {
                            proxy.scrollTo(items[nextIdx].id, anchor: .center)
                        }
                    }
                }
            }
        }
    }

    private func commandRow(_ item: PaletteCommand, isHighlighted: Bool) -> some View {
        HStack(spacing: 10) {
            Image(systemName: item.symbolName)
                .font(.system(size: 13))
                .foregroundStyle(
                    isHighlighted
                        ? Color.accentColor
                        : (item.isActiveSelection ? Color.accentColor : Color.secondary)
                )
                .frame(width: 18)

            VStack(alignment: .leading, spacing: 1) {
                Text(item.title)
                    .font(.system(size: 12.5, weight: isHighlighted ? .semibold : .medium))
                    .foregroundStyle(.primary)
                    .lineLimit(1)
                if let subtitle = item.subtitle, !subtitle.isEmpty {
                    Text(subtitle)
                        .font(.system(size: 10.5))
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                }
            }

            Spacer(minLength: 8)

            if let badge = item.latencyState {
                VelumLatencyPillView(state: badge)
            } else if let shortcut = item.shortcutHint {
                Text(shortcut)
                    .font(.system(size: 10.5, weight: .medium).monospaced())
                    .foregroundStyle(.secondary)
                    .padding(.horizontal, 5)
                    .padding(.vertical, 2)
                    .background(Color.primary.opacity(0.06), in: RoundedRectangle(cornerRadius: 4))
            }
        }
        .padding(.horizontal, 10)
        .padding(.vertical, 6)
        .contentShape(Rectangle())
        .background(
            RoundedRectangle(cornerRadius: 7, style: .continuous)
                .fill(isHighlighted ? Color.accentColor.opacity(0.16) : Color.clear)
        )
    }

    private func moveSelection(delta: Int) {
        let count = filteredCommands.count
        guard count > 0 else { return }
        selectedIndex = (selectedIndex + delta + count) % count
    }

    private func executeSelected() {
        let items = filteredCommands
        guard items.indices.contains(selectedIndex) else {
            dismiss()
            return
        }
        execute(items[selectedIndex])
    }

    private func execute(_ item: PaletteCommand) {
        item.action()
        dismiss()
    }

    private func dismiss() {
        navigation.isCommandPalettePresented = false
    }
}
#endif
