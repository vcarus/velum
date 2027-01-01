#if os(macOS)
import AppKit
import Observation
import SharedUI
import SwiftUI

/// Native AppKit `NSStatusItem` + dynamic `NSMenu` controller modeled after high-density macOS
/// network tools: live shield icon, optional stacked throughput rate in the status bar, hover
/// submenus for Outbound Mode, Policy Groups, Modules, and Profiles, and instant window routing
/// (V001).
@MainActor
public final class StatusBarController: NSObject, NSMenuDelegate {
    private static let rightTabLocation: CGFloat = 268

    public let store: VelumStore
    public let preferences: VelumPreferences
    private let statusItem: NSStatusItem
    private let menu: NSMenu
    private let onShowMainWindow: () -> Void
    private let onOpenRequests: () -> Void
    private let onOpenProcess: (String) -> Void
    private let onOpenModules: () -> Void

    public var showSpeedInMenuBar: Bool {
        get { preferences.showSpeedInMenuBar }
        set {
            preferences.showSpeedInMenuBar = newValue
            refreshStatusBarButton()
        }
    }

    public init(
        store: VelumStore,
        preferences: VelumPreferences = .shared,
        onShowMainWindow: @escaping () -> Void,
        onOpenRequests: @escaping () -> Void = {},
        onOpenProcess: @escaping (String) -> Void = { _ in },
        onOpenModules: @escaping () -> Void = {}
    ) {
        self.store = store
        self.preferences = preferences
        self.onShowMainWindow = onShowMainWindow
        self.onOpenRequests = onOpenRequests
        self.onOpenProcess = onOpenProcess
        self.onOpenModules = onOpenModules
        self.statusItem = NSStatusBar.system.statusItem(withLength: NSStatusItem.variableLength)
        self.menu = NSMenu()
        super.init()

        menu.delegate = self
        menu.autoenablesItems = false
        statusItem.menu = menu

        refreshStatusBarButton()
        startObservingStatusBar()
    }

    /// Re-registers Observation tracking so live lockdown transitions, throughput rates, outbound
    /// mode, and Appearance settings update the menu bar button immediately (V001).
    private func startObservingStatusBar() {
        withObservationTracking {
            _ = store.effectiveLockdownState
            _ = store.overview?.uploadBps
            _ = store.overview?.downloadBps
            _ = store.overview?.systemProxyEnabled
            _ = store.overview?.enhancedModeEnabled
            _ = store.activeOutboundMode
            _ = preferences.showSpeedInMenuBar
            _ = preferences.showOutboundModeInMenuBar
            _ = preferences.grayOutWhenInactive
        } onChange: { [weak self] in
            Task { @MainActor in
                self?.refreshStatusBarButton()
                self?.startObservingStatusBar()
            }
        }
    }

    /// Updates the menu bar shield symbol, disabled appearance, optional compact mode badge
    /// (`R`/`G`/`D`), and optional stacked live throughput readout.
    public func refreshStatusBarButton() {
        guard let button = statusItem.button else { return }

        let symbol = symbolName(for: store.effectiveLockdownState)
        let image = NSImage(systemSymbolName: symbol, accessibilityDescription: "Velum")
        image?.isTemplate = true
        button.image = image
        button.imagePosition = .imageLeading

        let activeTraffic =
            (store.overview?.systemProxyEnabled ?? false)
            || (store.overview?.enhancedModeEnabled ?? false)
        button.appearsDisabled = preferences.grayOutWhenInactive && !activeTraffic

        let modeTag: String? = preferences.showOutboundModeInMenuBar
            ? compactOutboundModeTag(store.activeOutboundMode)
            : nil

        if showSpeedInMenuBar && activeTraffic {
            let up = VelumFormatters.compactRate(store.overview?.uploadBps ?? 0)
            let down = VelumFormatters.compactRate(store.overview?.downloadBps ?? 0)
            let style = NSMutableParagraphStyle()
            style.alignment = .right
            style.maximumLineHeight = 9.5
            style.minimumLineHeight = 9.5
            style.lineSpacing = 0

            let font = NSFont.monospacedDigitSystemFont(ofSize: 8.5, weight: .medium)
            let attrs: [NSAttributedString.Key: Any] = [
                .font: font,
                .paragraphStyle: style,
                .baselineOffset: -1.5,
            ]
            let prefix = modeTag.map { " \($0)" } ?? ""
            button.attributedTitle = NSAttributedString(
                string: "\(prefix) \u{2191} \(up)\n \u{2193} \(down)",
                attributes: attrs
            )
        } else if let modeTag {
            let font = NSFont.monospacedSystemFont(ofSize: 11, weight: .semibold)
            button.attributedTitle = NSAttributedString(
                string: " \(modeTag)",
                attributes: [.font: font]
            )
        } else {
            button.attributedTitle = NSAttributedString(string: "")
            button.title = ""
        }
    }

    private func compactOutboundModeTag(_ mode: OutboundMode) -> String {
        switch mode {
        case .rule: return "R"
        case .global: return "G"
        case .direct: return "D"
        }
    }

    // MARK: - NSMenuDelegate

    public func menuWillOpen(_ menu: NSMenu) {
        rebuildMenu()
        Task {
            await store.refreshOverview()
            await store.refreshPolicies()
        }
    }

    private func rebuildMenu() {
        menu.removeAllItems()

        // 1. Emergency alert items only when active.
        var addedAlert = false
        if store.isInLockdownHold {
            let unlockItem = NSMenuItem(
                title: "Traffic Locked - Click to Unlock",
                action: #selector(handleEmergencyUnlock),
                keyEquivalent: ""
            )
            unlockItem.target = self
            unlockItem.attributedTitle = NSAttributedString(
                string: "Traffic Locked - Click to Unlock",
                attributes: [
                    .font: NSFont.menuFont(ofSize: 13),
                    .foregroundColor: NSColor.systemRed,
                ]
            )
            menu.addItem(unlockItem)
            addedAlert = true
        }
        if case let .captivePortalBypass(remaining) = store.effectiveLockdownState {
            let endBypass = NSMenuItem(
                title: "End Wi-Fi Bypass (\(remaining)s)",
                action: #selector(handleEndCaptiveBypass),
                keyEquivalent: ""
            )
            endBypass.target = self
            menu.addItem(endBypass)
            addedAlert = true
        }
        if let reloadErr = store.overview?.lastReloadError, !reloadErr.isEmpty {
            let truncated = reloadErr.count > 44
                ? String(reloadErr.prefix(44)) + "..."
                : reloadErr
            let errItem = NSMenuItem(
                title: "Reload Failed: \(truncated)",
                action: nil,
                keyEquivalent: ""
            )
            errItem.isEnabled = false
            menu.addItem(errItem)
            addedAlert = true
        }
        if addedAlert {
            menu.addItem(.separator())
        }

        // 2. Show Main Window (Cmd+M).
        let showMain = NSMenuItem(
            title: "Show Main Window",
            action: #selector(handleShowMainWindow),
            keyEquivalent: "m"
        )
        showMain.keyEquivalentModifierMask = .command
        showMain.target = self
        menu.addItem(showMain)

        if preferences.showConnectivityQualityInMenu, let ov = store.overview {
            let dnsQuality: String? = {
                switch (ov.tier1DnsRttMs, ov.tier2DnsRttMs) {
                case let (t1?, t2?): return "DNS \(t1)/\(t2) ms"
                case let (t1?, nil): return "DNS \(t1) ms"
                case let (nil, t2?): return "DNS \(t2) ms"
                case (nil, nil): return nil
                }
            }()
            if let dnsQuality {
                let qualityItem = makeDualColumnItem(
                    left: "Connectivity",
                    right: dnsQuality,
                    rightColor: .secondaryLabelColor,
                    action: nil
                )
                qualityItem.isEnabled = false
                menu.addItem(qualityItem)
            }
        }

        // 3. Separator.
        menu.addItem(.separator())

        // 4. Outbound Mode submenu.
        let modeItem = makeDualColumnItem(
            left: "Outbound Mode",
            right: store.activeOutboundMode.shortTag,
            rightColor: .secondaryLabelColor,
            action: nil
        )
        modeItem.submenu = buildOutboundModeSubmenu()
        menu.addItem(modeItem)

        // 5. Visible Policy Groups with hover submenus.
        let visibleGroups = store.policies.groups.filter { !$0.hidden }
        for group in visibleGroups {
            let groupItem = makeDualColumnItem(
                left: group.name,
                right: group.selected ?? "--",
                rightColor: .secondaryLabelColor,
                action: nil
            )
            groupItem.submenu = buildPolicyGroupSubmenu(group)
            menu.addItem(groupItem)
        }

        // 6-7. Top Clients section (only when active/recent connections exist).
        let topClients = aggregatedTopClients(limit: 5)
        if !topClients.isEmpty {
            menu.addItem(.separator())
            let header = NSMenuItem(title: "Top Clients", action: nil, keyEquivalent: "")
            header.isEnabled = false
            menu.addItem(header)

            for client in topClients {
                let item = makeDualColumnItem(
                    left: client.name,
                    right: VelumFormatters.bytes(client.totalBytes),
                    rightColor: .secondaryLabelColor,
                    action: #selector(handleSelectTopClient(_:))
                )
                item.representedObject = client.name
                menu.addItem(item)
            }
        }

        // 8-9. Requests Inspector (Cmd+D).
        menu.addItem(.separator())
        let requestsItem = NSMenuItem(
            title: "Requests Inspector...",
            action: #selector(handleOpenRequests),
            keyEquivalent: "d"
        )
        requestsItem.keyEquivalentModifierMask = .command
        requestsItem.target = self
        menu.addItem(requestsItem)

        // 10-14. System Proxy, Enhanced Mode, Wi-Fi Bypass, Copy Shell Export.
        menu.addItem(.separator())

        let sysProxyItem = NSMenuItem(
            title: "Set as System Proxy",
            action: #selector(handleToggleSystemProxy),
            keyEquivalent: "s"
        )
        sysProxyItem.keyEquivalentModifierMask = .command
        sysProxyItem.target = self
        sysProxyItem.state = (store.overview?.systemProxyEnabled ?? false) ? .on : .off
        menu.addItem(sysProxyItem)

        let enhancedEnabled = store.overview?.enhancedModeEnabled ?? false
        let enhancedItem = NSMenuItem(
            title: "Enhanced Mode",
            action: #selector(handleToggleEnhancedMode),
            keyEquivalent: "e"
        )
        enhancedItem.keyEquivalentModifierMask = .command
        enhancedItem.target = self
        enhancedItem.state = enhancedEnabled ? .on : .off
        menu.addItem(enhancedItem)

        let inCaptiveBypass: Bool = {
            if case .captivePortalBypass = store.effectiveLockdownState { return true }
            return false
        }()
        if enhancedEnabled && !inCaptiveBypass {
            let bypassItem = NSMenuItem(
                title: "Wi-Fi Login Bypass (5m)",
                action: #selector(handleTriggerCaptiveBypass),
                keyEquivalent: ""
            )
            bypassItem.target = self
            menu.addItem(bypassItem)
        }

        let copyShellItem = NSMenuItem(
            title: "Copy Shell Export Command",
            action: #selector(handleCopyShellExport),
            keyEquivalent: "c"
        )
        copyShellItem.keyEquivalentModifierMask = .command
        copyShellItem.target = self
        menu.addItem(copyShellItem)

        // 15-18. Modules (optional), Profile, Show Speed in Menu Bar.
        menu.addItem(.separator())

        if preferences.showModulesMenuInMenuBar {
            let modulesItem = NSMenuItem(title: "Modules", action: nil, keyEquivalent: "")
            modulesItem.submenu = buildModulesSubmenu()
            menu.addItem(modulesItem)
        }

        let profileItem = makeDualColumnItem(
            left: "Profile",
            right: store.activeProfileName.isEmpty ? "--" : store.activeProfileName,
            rightColor: .secondaryLabelColor,
            action: nil
        )
        profileItem.submenu = buildProfileSubmenu()
        menu.addItem(profileItem)

        let showSpeedItem = NSMenuItem(
            title: "Show Speed in Menu Bar",
            action: #selector(handleToggleShowSpeed),
            keyEquivalent: ""
        )
        showSpeedItem.target = self
        showSpeedItem.state = showSpeedInMenuBar ? .on : .off
        menu.addItem(showSpeedItem)

        // 19-20. Quit Velum (Cmd+Q).
        menu.addItem(.separator())
        let quitItem = NSMenuItem(
            title: "Quit Velum",
            action: #selector(handleQuit),
            keyEquivalent: "q"
        )
        quitItem.keyEquivalentModifierMask = .command
        quitItem.target = self
        menu.addItem(quitItem)
    }

    // MARK: - Submenu Builders

    private func buildOutboundModeSubmenu() -> NSMenu {
        let sub = NSMenu()
        sub.autoenablesItems = false
        let current = store.activeOutboundMode

        let modes: [(OutboundMode, String)] = [
            (.direct, "Direct Outbound"),
            (.global, "Global Proxy"),
            (.rule, "Rule-Based Proxy"),
        ]
        for (mode, title) in modes {
            let item = NSMenuItem(
                title: title,
                action: #selector(handleSelectOutboundMode(_:)),
                keyEquivalent: ""
            )
            item.target = self
            item.representedObject = mode.rawValue
            item.state = current == mode ? .on : .off
            sub.addItem(item)
        }

        let candidates = store.globalPolicyCandidates
        if !candidates.isEmpty {
            sub.addItem(.separator())
            let header = NSMenuItem(title: "Global Target", action: nil, keyEquivalent: "")
            header.isEnabled = false
            sub.addItem(header)

            let activeTarget = store.activeGlobalPolicy
            for candidate in candidates.prefix(20) {
                let targetItem = NSMenuItem(
                    title: candidate,
                    action: #selector(handleSelectGlobalPolicy(_:)),
                    keyEquivalent: ""
                )
                targetItem.target = self
                targetItem.representedObject = candidate
                targetItem.state = activeTarget == candidate ? .on : .off
                sub.addItem(targetItem)
            }
        }
        return sub
    }

    private func buildPolicyGroupSubmenu(_ group: ProxyGroupCard) -> NSMenu {
        let sub = NSMenu()
        sub.autoenablesItems = false

        let testItem = NSMenuItem(
            title: "Test Latency",
            action: #selector(handleTestGroupLatency(_:)),
            keyEquivalent: ""
        )
        testItem.target = self
        testItem.representedObject = group.name
        sub.addItem(testItem)
        sub.addItem(.separator())

        for member in group.members {
            let rightText: String? = {
                if member.inCooldown { return "Cooldown" }
                if let rtt = member.tcpRttMs { return "\(rtt) ms" }
                return nil
            }()
            let rightColor: NSColor = {
                if member.inCooldown { return .systemRed }
                if let rtt = member.tcpRttMs {
                    return rtt < 120 ? .systemGreen : .systemOrange
                }
                return .secondaryLabelColor
            }()
            let item = makeDualColumnItem(
                left: member.name,
                right: rightText,
                rightColor: rightColor,
                action: #selector(handleSelectGroupMember(_:))
            )
            item.state = group.selected == member.name ? .on : .off
            item.representedObject = GroupMemberTarget(
                group: group.name,
                member: member.name,
                isSelectGroup: group.kind == .select
            )
            sub.addItem(item)
        }
        return sub
    }

    private func buildModulesSubmenu() -> NSMenu {
        let sub = NSMenu()
        sub.autoenablesItems = false
        if store.modules.isEmpty {
            let empty = NSMenuItem(title: "No Modules Installed", action: nil, keyEquivalent: "")
            empty.isEnabled = false
            sub.addItem(empty)
        } else {
            for mod in store.modules {
                let item = NSMenuItem(
                    title: mod.name,
                    action: #selector(handleToggleModule(_:)),
                    keyEquivalent: ""
                )
                item.target = self
                item.state = mod.enabled ? .on : .off
                item.representedObject = ModuleToggleTarget(id: mod.id, nextEnabled: !mod.enabled)
                sub.addItem(item)
            }
        }
        sub.addItem(.separator())
        let manage = NSMenuItem(
            title: "Manage Modules...",
            action: #selector(handleOpenModules),
            keyEquivalent: ""
        )
        manage.target = self
        sub.addItem(manage)
        return sub
    }

    private func buildProfileSubmenu() -> NSMenu {
        let sub = NSMenu()
        sub.autoenablesItems = false
        for profile in store.profiles {
            let item = NSMenuItem(
                title: profile.name,
                action: #selector(handleSwitchProfile(_:)),
                keyEquivalent: ""
            )
            item.target = self
            item.state = profile.active ? .on : .off
            item.representedObject = profile.name
            sub.addItem(item)
        }
        if !store.profiles.isEmpty {
            sub.addItem(.separator())
        }
        let reload = NSMenuItem(
            title: "Reload Profile",
            action: #selector(handleReloadProfile),
            keyEquivalent: ""
        )
        reload.target = self
        sub.addItem(reload)
        return sub
    }

    // MARK: - Formatting & Aggregation Helpers

    private struct TopClientEntry {
        let name: String
        let totalBytes: UInt64
    }

    private func aggregatedTopClients(limit: Int) -> [TopClientEntry] {
        var totals: [String: UInt64] = [:]
        for conn in store.connections {
            let name = conn.processName ?? "System"
            totals[name, default: 0] &+= (conn.txBytes &+ conn.rxBytes)
        }
        return totals
            .map { TopClientEntry(name: $0.key, totalBytes: $0.value) }
            .sorted { lhs, rhs in
                if lhs.totalBytes != rhs.totalBytes { return lhs.totalBytes > rhs.totalBytes }
                return lhs.name < rhs.name
            }
            .prefix(limit)
            .map { $0 }
    }

    private func makeDualColumnItem(
        left: String,
        right: String?,
        rightColor: NSColor,
        action: Selector?
    ) -> NSMenuItem {
        let item = NSMenuItem(title: left, action: action, keyEquivalent: "")
        item.target = self

        let style = NSMutableParagraphStyle()
        style.tabStops = [NSTextTab(textAlignment: .right, location: Self.rightTabLocation)]
        style.lineBreakMode = .byTruncatingTail

        let displayLeft: String = {
            guard right != nil, left.count > 24 else { return left }
            return String(left.prefix(23)) + "..."
        }()

        let titleFont = NSFont.menuFont(ofSize: 13)
        let attr = NSMutableAttributedString(
            string: displayLeft,
            attributes: [
                .font: titleFont,
                .paragraphStyle: style,
            ]
        )
        if let right, !right.isEmpty {
            let rightFont = NSFont.monospacedDigitSystemFont(ofSize: 11.5, weight: .regular)
            attr.append(
                NSAttributedString(
                    string: "\t\(right)",
                    attributes: [
                        .font: rightFont,
                        .foregroundColor: rightColor,
                        .paragraphStyle: style,
                    ]
                )
            )
        }
        item.attributedTitle = attr
        return item
    }

    private func symbolName(for state: LockdownState) -> String {
        switch state {
        case .disarmed: return "shield"
        case .armedLockdown: return "lock.shield.fill"
        case .lockdownHold: return "exclamationmark.shield.fill"
        case .armedFailOpen: return "shield.lefthalf.filled"
        case .captivePortalBypass: return "wifi.exclamationmark"
        }
    }

    // MARK: - Menu Action Targets

    private final class GroupMemberTarget: NSObject {
        let group: String
        let member: String
        let isSelectGroup: Bool
        init(group: String, member: String, isSelectGroup: Bool) {
            self.group = group
            self.member = member
            self.isSelectGroup = isSelectGroup
        }
    }

    private final class ModuleToggleTarget: NSObject {
        let id: String
        let nextEnabled: Bool
        init(id: String, nextEnabled: Bool) {
            self.id = id
            self.nextEnabled = nextEnabled
        }
    }

    @objc private func handleEmergencyUnlock() {
        Task { await store.emergencyDisarmViaHelper() }
    }

    @objc private func handleEndCaptiveBypass() {
        Task { await store.setLockdown(true) }
    }

    @objc private func handleShowMainWindow() {
        onShowMainWindow()
    }

    @objc private func handleOpenRequests() {
        onOpenRequests()
    }

    @objc private func handleSelectTopClient(_ sender: NSMenuItem) {
        if let name = sender.representedObject as? String {
            onOpenProcess(name)
        }
    }

    @objc private func handleSelectOutboundMode(_ sender: NSMenuItem) {
        guard let raw = sender.representedObject as? String,
              let mode = OutboundMode(rawValue: raw)
        else { return }
        Task { await store.setOutboundMode(mode) }
    }

    @objc private func handleSelectGlobalPolicy(_ sender: NSMenuItem) {
        guard let policy = sender.representedObject as? String else { return }
        Task { await store.setOutboundMode(.global, globalPolicy: policy) }
    }

    @objc private func handleTestGroupLatency(_ sender: NSMenuItem) {
        guard let group = sender.representedObject as? String else { return }
        Task { _ = await store.testGroupLatency(group: group, udp: false) }
    }

    @objc private func handleSelectGroupMember(_ sender: NSMenuItem) {
        guard let target = sender.representedObject as? GroupMemberTarget else { return }
        if target.isSelectGroup {
            Task { await store.selectGroupMember(group: target.group, member: target.member) }
        } else {
            Task { _ = await store.testPolicyLatency(policy: target.member, udp: false) }
        }
    }

    @objc private func handleToggleSystemProxy() {
        let next = !(store.overview?.systemProxyEnabled ?? false)
        Task { await store.setSystemProxy(next) }
    }

    @objc private func handleToggleEnhancedMode() {
        let next = !(store.overview?.enhancedModeEnabled ?? false)
        Task { await store.setEnhancedMode(next) }
    }

    @objc private func handleTriggerCaptiveBypass() {
        Task { await store.triggerCaptiveBypass(durationSecs: 300) }
    }

    @objc private func handleCopyShellExport() {
        VelumClipboard.copy(store.shellExportCommand)
    }

    @objc private func handleToggleModule(_ sender: NSMenuItem) {
        guard let target = sender.representedObject as? ModuleToggleTarget else { return }
        Task { await store.setModuleEnabled(id: target.id, enabled: target.nextEnabled) }
    }

    @objc private func handleOpenModules() {
        onOpenModules()
    }

    @objc private func handleSwitchProfile(_ sender: NSMenuItem) {
        guard let name = sender.representedObject as? String else { return }
        Task { await store.switchProfile(name: name) }
    }

    @objc private func handleReloadProfile() {
        Task { await store.reloadProfile() }
    }

    @objc private func handleToggleShowSpeed() {
        showSpeedInMenuBar.toggle()
    }

    @objc private func handleQuit() {
        NSApp.terminate(nil)
    }
}
#endif
