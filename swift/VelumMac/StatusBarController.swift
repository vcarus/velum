#if os(macOS)
import AppKit
import Observation
import SharedUI
import SwiftUI

/// Native AppKit `NSStatusItem` + dynamic `NSMenu` controller implementing Apple HIG 256 pt tray
/// proportions, fixed-width zero-jitter status canvas, solid semantic pill badges, non-dismissing
/// interactive rows, and 1 Hz `RunLoop.Mode.common` live refresh while expanded (V001, V008).
@MainActor
public final class StatusBarController: NSObject, NSMenuDelegate {
    private static let menuMinimumWidth: CGFloat = 252
    private static let interactiveRowWidth: CGFloat = 256
    private static let interactiveRowHeight: CGFloat = 24
    private static let rightTabLocation: CGFloat = 196
    private static let iconOnlyStatusLength: CGFloat = 26
    private static let speedStatusLength: CGFloat = 74

    public let store: VelumStore
    public let preferences: VelumPreferences
    private let statusItem: NSStatusItem
    private let menu: NSMenu
    private let onShowMainWindow: () -> Void
    private let onOpenRequests: () -> Void
    private let onOpenProcess: (String) -> Void
    private let onOpenModules: () -> Void
    private let onOpenSettings: () -> Void

    private var isRootMenuOpen = false
    private var menuRefreshTimer: Timer?
    private var probingGroups: Set<String> = []
    private var probingMembers: Set<String> = []

    // Live-updatable references retained while the root menu is open so 1 Hz ticks mutate in place
    // without calling `menu.removeAllItems()` during AppKit event tracking (V008).
    private var outboundModeParentItem: NSMenuItem?
    private var outboundModeRowViews: [OutboundMode: VelumInteractiveMenuRowView] = [:]
    private var globalTargetRowViews: [String: VelumInteractiveMenuRowView] = [:]
    private var connectivityItem: NSMenuItem?
    private var parentGroupItems: [String: NSMenuItem] = [:]
    private var groupBenchmarkRowViews: [String: VelumInteractiveMenuRowView] = [:]
    private var groupMemberRowViews: [String: [String: VelumInteractiveMenuRowView]] = [:]
    private var topClientItems: [NSMenuItem] = []
    private var moduleRowViews: [String: VelumInteractiveMenuRowView] = [:]
    private var systemProxyRowView: VelumInteractiveMenuRowView?
    private var enhancedModeRowView: VelumInteractiveMenuRowView?
    private var showSpeedRowView: VelumInteractiveMenuRowView?

    public var showSpeedInMenuBar: Bool {
        get { preferences.showSpeedInMenuBar }
        set {
            preferences.showSpeedInMenuBar = newValue
            refreshStatusBarButton()
            showSpeedRowView?.updateAccessory(.togglePill(isOn: newValue, keyHint: nil))
        }
    }

    public init(
        store: VelumStore,
        preferences: VelumPreferences = .shared,
        onShowMainWindow: @escaping () -> Void,
        onOpenRequests: @escaping () -> Void = {},
        onOpenProcess: @escaping (String) -> Void = { _ in },
        onOpenModules: @escaping () -> Void = {},
        onOpenSettings: @escaping () -> Void = {}
    ) {
        self.store = store
        self.preferences = preferences
        self.onShowMainWindow = onShowMainWindow
        self.onOpenRequests = onOpenRequests
        self.onOpenProcess = onOpenProcess
        self.onOpenModules = onOpenModules
        self.onOpenSettings = onOpenSettings
        self.statusItem = NSStatusBar.system.statusItem(withLength: Self.iconOnlyStatusLength)
        self.menu = NSMenu()
        super.init()

        menu.delegate = self
        menu.autoenablesItems = false
        menu.minimumWidth = Self.menuMinimumWidth
        statusItem.menu = menu

        refreshStatusBarButton()
        startObservingStatusBar()
    }

    /// Re-registers Observation tracking so live lockdown transitions, throughput rates, outbound
    /// mode, and Appearance settings update the fixed-width menu bar canvas immediately (V001).
    private func startObservingStatusBar() {
        withObservationTracking {
            _ = store.effectiveLockdownState
            _ = store.overview?.uploadBps
            _ = store.overview?.downloadBps
            _ = store.overview?.systemProxyEnabled
            _ = store.overview?.enhancedModeEnabled
            _ = store.activeOutboundMode
            _ = preferences.themeMode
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

    /// Updates the fixed-width `NSStatusItem` canvas (`26 pt` icon-only or `74 pt` with stacked
    /// live throughput), avoiding `NSButton.attributedTitle` baseline jitter (V008).
    public func refreshStatusBarButton() {
        guard let button = statusItem.button else { return }

        let isCaptiveBypass: Bool = {
            if case .captivePortalBypass = store.effectiveLockdownState { return true }
            return false
        }()
        let activeTraffic =
            (store.overview?.systemProxyEnabled ?? false)
            || (store.overview?.enhancedModeEnabled ?? false)
        let shouldShowSpeed = showSpeedInMenuBar && activeTraffic
        let outboundBadge: OutboundMode? = preferences.showOutboundModeInMenuBar
            ? store.activeOutboundMode
            : nil

        statusItem.length = shouldShowSpeed ? Self.speedStatusLength : Self.iconOnlyStatusLength
        button.imagePosition = .imageOnly
        button.title = ""
        button.attributedTitle = NSAttributedString(string: "")
        button.image = VelumBrandAssets.statusBarCanvasImage(
            appearanceOverride: preferences.themeMode,
            lockdownHold: store.isInLockdownHold,
            captiveBypass: isCaptiveBypass,
            outboundModeBadge: outboundBadge,
            showSpeed: shouldShowSpeed,
            uploadBps: store.overview?.uploadBps ?? 0,
            downloadBps: store.overview?.downloadBps ?? 0
        )
        button.appearsDisabled = preferences.grayOutWhenInactive && !activeTraffic
        button.needsDisplay = true
    }

    // MARK: - NSMenuDelegate

    public func menuWillOpen(_ menu: NSMenu) {
        // Ignore submenu open callbacks so only the root menu owns the 1 Hz live refresh timer.
        guard menu === self.menu else { return }
        isRootMenuOpen = true
        store.isTrayMenuOpen = true
        rebuildMenu()
        startMenuRefreshTimer()

        Task { @MainActor [weak self] in
            guard let self else { return }
            await self.store.refreshTrayLiveTelemetry()
            self.applyLiveMenuUpdatesInPlace()
        }
    }

    public func menuDidClose(_ menu: NSMenu) {
        guard menu === self.menu else { return }
        isRootMenuOpen = false
        store.isTrayMenuOpen = false
        stopMenuRefreshTimer()
    }

    private func startMenuRefreshTimer() {
        stopMenuRefreshTimer()
        // Explicitly schedule in `.common` mode so ticks fire during `NSEventTrackingRunLoopMode`.
        let timer = Timer(timeInterval: 1.0, repeats: true) { [weak self] timer in
            guard let self else {
                timer.invalidate()
                return
            }
            Task { @MainActor [weak self] in
                await self?.handleMenuLiveRefreshTick()
            }
        }
        RunLoop.main.add(timer, forMode: .common)
        menuRefreshTimer = timer
    }

    private func stopMenuRefreshTimer() {
        menuRefreshTimer?.invalidate()
        menuRefreshTimer = nil
    }

    private func handleMenuLiveRefreshTick() async {
        guard isRootMenuOpen else { return }
        await store.refreshTrayLiveTelemetry()
        applyLiveMenuUpdatesInPlace()
    }

    private func resetLiveItemReferences() {
        outboundModeParentItem = nil
        outboundModeRowViews.removeAll()
        globalTargetRowViews.removeAll()
        connectivityItem = nil
        parentGroupItems.removeAll()
        groupBenchmarkRowViews.removeAll()
        groupMemberRowViews.removeAll()
        topClientItems.removeAll()
        moduleRowViews.removeAll()
        systemProxyRowView = nil
        enhancedModeRowView = nil
        showSpeedRowView = nil
    }

    private func rebuildMenu() {
        resetLiveItemReferences()
        menu.removeAllItems()

        // Never set `.state = .on` on any root `NSMenuItem` so AppKit reserves zero left checkmark
        // gutter across the 256 pt root menu (V008).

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
            let truncated = reloadErr.count > 36
                ? String(reloadErr.prefix(36)) + "..."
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

        menu.addItem(.separator())

        // 3. Outbound Mode parent item with inline [R]/[G]/[D] pill badge + interactive submenu.
        let modeItem = makeOutboundModeParentItem(mode: store.activeOutboundMode)
        modeItem.submenu = buildOutboundModeSubmenu()
        outboundModeParentItem = modeItem
        menu.addItem(modeItem)

        // 4. Visible Policy Groups with hover submenus.
        let visibleGroups = store.policies.groups.filter { !$0.hidden }
        for group in visibleGroups {
            let groupItem = makeDualColumnItem(
                left: group.name,
                right: group.selected ?? "--",
                rightColor: .secondaryLabelColor,
                action: nil
            )
            groupItem.submenu = buildPolicyGroupSubmenu(group)
            parentGroupItems[group.name] = groupItem
            menu.addItem(groupItem)
        }

        // 5. Connectivity Quality directly below Policy Groups with solid semantic latency pill.
        if preferences.showConnectivityQualityInMenu {
            let qualityItem = makeConnectivityQualityItem()
            connectivityItem = qualityItem
            menu.addItem(qualityItem)
        }

        // 6. Top Clients section sorted by live B/s descending, then cumulative bytes descending.
        let topClients = aggregatedTopClients(limit: 5)
        if !topClients.isEmpty {
            menu.addItem(.separator())
            let header = NSMenuItem(title: "Top Clients", action: nil, keyEquivalent: "")
            header.isEnabled = false
            menu.addItem(header)

            for client in topClients {
                let item = makeTopClientItem(client)
                topClientItems.append(item)
                menu.addItem(item)
            }
        }

        // 7. Requests Inspector (Cmd+D).
        menu.addItem(.separator())
        let requestsItem = NSMenuItem(
            title: "Requests Inspector...",
            action: #selector(handleOpenRequests),
            keyEquivalent: "d"
        )
        requestsItem.keyEquivalentModifierMask = .command
        requestsItem.target = self
        menu.addItem(requestsItem)

        // 8. System Proxy, Enhanced Mode (non-dismissing toggles), Wi-Fi Bypass, Copy Shell Export.
        menu.addItem(.separator())

        let sysProxyEnabled = store.overview?.systemProxyEnabled ?? false
        let sysProxyRow = makeInteractiveRowView(
            title: "Set as System Proxy",
            leading: .none,
            accessory: .togglePill(isOn: sysProxyEnabled, keyHint: "\u{2318}S")
        ) { [weak self] in
            self?.handleInteractiveToggleSystemProxy()
        }
        systemProxyRowView = sysProxyRow
        menu.addItem(wrapInteractiveRow(sysProxyRow))

        let enhancedEnabled = store.overview?.enhancedModeEnabled ?? false
        let enhancedRow = makeInteractiveRowView(
            title: "Enhanced Mode",
            leading: .none,
            accessory: .togglePill(isOn: enhancedEnabled, keyHint: "\u{2318}E")
        ) { [weak self] in
            self?.handleInteractiveToggleEnhancedMode()
        }
        enhancedModeRowView = enhancedRow
        menu.addItem(wrapInteractiveRow(enhancedRow))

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

        // 9. Modules (optional), Profile, Show Speed in Menu Bar (non-dismissing toggle).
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

        let showSpeedRow = makeInteractiveRowView(
            title: "Show Speed in Menu Bar",
            leading: .none,
            accessory: .togglePill(isOn: showSpeedInMenuBar, keyHint: nil)
        ) { [weak self] in
            self?.handleInteractiveToggleShowSpeed()
        }
        showSpeedRowView = showSpeedRow
        menu.addItem(wrapInteractiveRow(showSpeedRow))

        // 10. Settings (Cmd+,) & Quit Velum (Cmd+Q).
        menu.addItem(.separator())
        let settingsItem = NSMenuItem(
            title: "Settings...",
            action: #selector(handleOpenSettings),
            keyEquivalent: ","
        )
        settingsItem.keyEquivalentModifierMask = .command
        settingsItem.target = self
        menu.addItem(settingsItem)

        let quitItem = NSMenuItem(
            title: "Quit Velum",
            action: #selector(handleQuit),
            keyEquivalent: "q"
        )
        quitItem.keyEquivalentModifierMask = .command
        quitItem.target = self
        menu.addItem(quitItem)
    }

    // MARK: - In-Place Live Updates

    /// Mutates live telemetry items in place while the menu stays open during AppKit event tracking
    /// without removing or replacing `NSMenuItem` instances (V008).
    private func applyLiveMenuUpdatesInPlace() {
        guard isRootMenuOpen else { return }

        let currentMode = store.activeOutboundMode
        if let modeParent = outboundModeParentItem {
            modeParent.attributedTitle = makeOutboundModeParentAttributedTitle(mode: currentMode)
        }
        for (mode, rowView) in outboundModeRowViews {
            rowView.updateLeading(.checkmark(mode == currentMode))
        }
        let activeGlobal = store.activeGlobalPolicy
        for (candidate, rowView) in globalTargetRowViews {
            rowView.updateLeading(.checkmark(candidate == activeGlobal))
        }

        if let connectivityItem {
            connectivityItem.attributedTitle = makeConnectivityQualityAttributedTitle()
        }

        for group in store.policies.groups where !group.hidden {
            if let parentItem = parentGroupItems[group.name] {
                parentItem.attributedTitle = makeDualColumnAttributedTitle(
                    left: group.name,
                    right: group.selected ?? "--",
                    rightColor: .secondaryLabelColor
                )
            }
            let groupIsProbing = probingGroups.contains(group.name)
            if let benchRow = groupBenchmarkRowViews[group.name] {
                benchRow.updateTitle(groupIsProbing ? "Benchmarking..." : "Benchmark")
                if groupIsProbing {
                    benchRow.updateAccessory(
                        .customPill(text: "Probing", fill: VelumLatencyClassifier.probingFill)
                    )
                } else {
                    benchRow.updateAccessory(.none)
                }
            }
            if let memberViews = groupMemberRowViews[group.name] {
                for member in group.members {
                    guard let rowView = memberViews[member.name] else { continue }
                    let memberKey = Self.memberProbeKey(group: group.name, member: member.name)
                    let isProbing = groupIsProbing || probingMembers.contains(memberKey)
                    let badgeState = VelumLatencyClassifier.classify(
                        rttMs: member.tcpRttMs,
                        failed: member.lastProbeFailed,
                        inCooldown: member.inCooldown,
                        isProbing: isProbing,
                        domain: .proxyBenchmark(
                            goodMs: preferences.proxyGoodRttMs,
                            warnMs: preferences.proxyWarnRttMs
                        )
                    )
                    rowView.updateTitle(
                        member.avoided ? "\(member.name) (Avoided)" : member.name
                    )
                    rowView.updateLeading(.checkmark(group.selected == member.name))
                    rowView.updateAccessory(.latencyBadge(badgeState))
                }
            }
        }

        if !topClientItems.isEmpty {
            let latestClients = aggregatedTopClients(limit: topClientItems.count)
            for (idx, item) in topClientItems.enumerated() {
                if idx < latestClients.count {
                    let client = latestClients[idx]
                    item.isHidden = false
                    item.representedObject = client.name
                    item.image = MacAppIconCache.shared.icon(
                        processName: client.name,
                        processPath: client.path,
                        pointSize: 16
                    )
                    item.attributedTitle = makeDualColumnAttributedTitle(
                        left: client.name,
                        right: VelumFormatters.compactRate(client.liveBps),
                        rightColor: .secondaryLabelColor
                    )
                } else {
                    item.isHidden = true
                }
            }
        }

        systemProxyRowView?.updateAccessory(
            .togglePill(isOn: store.overview?.systemProxyEnabled ?? false, keyHint: "\u{2318}S")
        )
        enhancedModeRowView?.updateAccessory(
            .togglePill(isOn: store.overview?.enhancedModeEnabled ?? false, keyHint: "\u{2318}E")
        )
        showSpeedRowView?.updateAccessory(
            .togglePill(isOn: showSpeedInMenuBar, keyHint: nil)
        )

        for mod in store.modules {
            moduleRowViews[mod.id]?.updateLeading(.checkmark(mod.enabled))
        }
    }

    // MARK: - Submenu Builders

    private func buildOutboundModeSubmenu() -> NSMenu {
        let sub = NSMenu()
        sub.autoenablesItems = false
        sub.minimumWidth = Self.menuMinimumWidth
        let current = store.activeOutboundMode

        let modes: [(OutboundMode, String)] = [
            (.direct, "Direct Outbound"),
            (.global, "Global Proxy"),
            (.rule, "Rule-Based Proxy"),
        ]
        for (mode, title) in modes {
            let row = makeInteractiveRowView(
                title: title,
                leading: .checkmark(current == mode),
                accessory: .none
            ) { [weak self] in
                self?.handleInteractiveSelectOutboundMode(mode)
            }
            outboundModeRowViews[mode] = row
            sub.addItem(wrapInteractiveRow(row))
        }

        let candidates = store.globalPolicyCandidates
        if !candidates.isEmpty {
            sub.addItem(.separator())
            let header = NSMenuItem(title: "Global Target", action: nil, keyEquivalent: "")
            header.isEnabled = false
            sub.addItem(header)

            let activeTarget = store.activeGlobalPolicy
            for candidate in candidates.prefix(20) {
                let row = makeInteractiveRowView(
                    title: candidate,
                    leading: .checkmark(activeTarget == candidate),
                    accessory: .none
                ) { [weak self] in
                    self?.handleInteractiveSelectGlobalPolicy(candidate)
                }
                globalTargetRowViews[candidate] = row
                sub.addItem(wrapInteractiveRow(row))
            }
        }
        return sub
    }

    private func buildPolicyGroupSubmenu(_ group: ProxyGroupCard) -> NSMenu {
        let sub = NSMenu()
        sub.autoenablesItems = false
        sub.minimumWidth = Self.menuMinimumWidth

        let groupName = group.name
        let isGroupProbing = probingGroups.contains(groupName)
        let benchmarkRow = makeInteractiveRowView(
            title: isGroupProbing ? "Benchmarking..." : "Benchmark",
            leading: .checkmark(false),
            accessory: isGroupProbing
                ? .customPill(text: "Probing", fill: VelumLatencyClassifier.probingFill)
                : .none
        ) { [weak self] in
            self?.handleInteractiveBenchmarkGroup(groupName)
        }
        groupBenchmarkRowViews[groupName] = benchmarkRow
        sub.addItem(wrapInteractiveRow(benchmarkRow))
        sub.addItem(.separator())

        var memberMap: [String: VelumInteractiveMenuRowView] = [:]
        for member in group.members {
            let memberName = member.name
            let memberKey = Self.memberProbeKey(group: groupName, member: memberName)
            let isProbing = isGroupProbing || probingMembers.contains(memberKey)
            let badgeState = VelumLatencyClassifier.classify(
                rttMs: member.tcpRttMs,
                failed: member.lastProbeFailed,
                inCooldown: member.inCooldown,
                isProbing: isProbing,
                domain: .proxyBenchmark(
                    goodMs: preferences.proxyGoodRttMs,
                    warnMs: preferences.proxyWarnRttMs
                )
            )
            let isSelectGroup = group.kind == .select
            let rowTitle = member.avoided ? "\(memberName) (Avoided)" : memberName
            let row = makeInteractiveRowView(
                title: rowTitle,
                leading: .checkmark(group.selected == memberName),
                accessory: .latencyBadge(badgeState)
            ) { [weak self] in
                self?.handleInteractiveGroupMemberClick(
                    group: groupName,
                    member: memberName,
                    isSelectGroup: isSelectGroup
                )
            }
            memberMap[memberName] = row
            sub.addItem(wrapInteractiveRow(row))
        }
        groupMemberRowViews[groupName] = memberMap
        return sub
    }

    private func buildModulesSubmenu() -> NSMenu {
        let sub = NSMenu()
        sub.autoenablesItems = false
        sub.minimumWidth = Self.menuMinimumWidth
        if store.modules.isEmpty {
            let empty = NSMenuItem(title: "No Modules Installed", action: nil, keyEquivalent: "")
            empty.isEnabled = false
            sub.addItem(empty)
        } else {
            for mod in store.modules {
                let modId = mod.id
                let row = makeInteractiveRowView(
                    title: mod.name,
                    leading: .checkmark(mod.enabled),
                    accessory: .none
                ) { [weak self] in
                    self?.handleInteractiveToggleModule(id: modId)
                }
                moduleRowViews[modId] = row
                sub.addItem(wrapInteractiveRow(row))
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
        sub.minimumWidth = Self.menuMinimumWidth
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

    // MARK: - Interactive Row Construction & In-Place Actions

    private func makeInteractiveRowView(
        title: String,
        leading: VelumInteractiveMenuRowView.LeadingStyle,
        accessory: VelumInteractiveMenuRowView.AccessoryStyle,
        onClick: @escaping () -> Void
    ) -> VelumInteractiveMenuRowView {
        VelumInteractiveMenuRowView(
            frame: NSRect(
                x: 0,
                y: 0,
                width: Self.interactiveRowWidth,
                height: Self.interactiveRowHeight
            ),
            title: title,
            leading: leading,
            accessory: accessory,
            onClick: onClick
        )
    }

    private func wrapInteractiveRow(_ rowView: VelumInteractiveMenuRowView) -> NSMenuItem {
        let item = NSMenuItem()
        item.view = rowView
        return item
    }

    private func handleInteractiveToggleSystemProxy() {
        let next = !(store.overview?.systemProxyEnabled ?? false)
        systemProxyRowView?.updateAccessory(.togglePill(isOn: next, keyHint: "\u{2318}S"))
        Task { @MainActor [weak self] in
            guard let self else { return }
            await self.store.setSystemProxy(next)
            self.refreshStatusBarButton()
            self.applyLiveMenuUpdatesInPlace()
        }
    }

    private func handleInteractiveToggleEnhancedMode() {
        let next = !(store.overview?.enhancedModeEnabled ?? false)
        enhancedModeRowView?.updateAccessory(.togglePill(isOn: next, keyHint: "\u{2318}E"))
        Task { @MainActor [weak self] in
            guard let self else { return }
            await self.store.setEnhancedMode(next)
            self.refreshStatusBarButton()
            self.applyLiveMenuUpdatesInPlace()
        }
    }

    private func handleInteractiveToggleShowSpeed() {
        showSpeedInMenuBar.toggle()
    }

    private func handleInteractiveSelectOutboundMode(_ mode: OutboundMode) {
        for (candidateMode, rowView) in outboundModeRowViews {
            rowView.updateLeading(.checkmark(candidateMode == mode))
        }
        outboundModeParentItem?.attributedTitle = makeOutboundModeParentAttributedTitle(mode: mode)
        Task { @MainActor [weak self] in
            guard let self else { return }
            await self.store.setOutboundMode(mode)
            self.refreshStatusBarButton()
            self.applyLiveMenuUpdatesInPlace()
        }
    }

    private func handleInteractiveSelectGlobalPolicy(_ policy: String) {
        for (candidate, rowView) in globalTargetRowViews {
            rowView.updateLeading(.checkmark(candidate == policy))
        }
        for (candidateMode, rowView) in outboundModeRowViews {
            rowView.updateLeading(.checkmark(candidateMode == .global))
        }
        outboundModeParentItem?.attributedTitle = makeOutboundModeParentAttributedTitle(
            mode: .global
        )
        Task { @MainActor [weak self] in
            guard let self else { return }
            await self.store.setOutboundMode(.global, globalPolicy: policy)
            self.refreshStatusBarButton()
            self.applyLiveMenuUpdatesInPlace()
        }
    }

    private func handleInteractiveBenchmarkGroup(_ groupName: String) {
        guard !probingGroups.contains(groupName) else { return }
        probingGroups.insert(groupName)
        if let benchRow = groupBenchmarkRowViews[groupName] {
            benchRow.updateTitle("Benchmarking...")
            benchRow.updateAccessory(
                .customPill(text: "Probing", fill: VelumLatencyClassifier.probingFill)
            )
        }
        if let memberViews = groupMemberRowViews[groupName] {
            for rowView in memberViews.values {
                rowView.updateAccessory(.latencyBadge(.probing))
            }
        }
        Task { @MainActor [weak self] in
            guard let self else { return }
            _ = await self.store.testGroupLatency(group: groupName, udp: false)
            self.probingGroups.remove(groupName)
            self.applyLiveMenuUpdatesInPlace()
        }
    }

    private func handleInteractiveGroupMemberClick(
        group groupName: String,
        member memberName: String,
        isSelectGroup: Bool
    ) {
        if isSelectGroup {
            if let memberViews = groupMemberRowViews[groupName] {
                for (name, rowView) in memberViews {
                    rowView.updateLeading(.checkmark(name == memberName))
                }
            }
            if let parentItem = parentGroupItems[groupName] {
                parentItem.attributedTitle = makeDualColumnAttributedTitle(
                    left: groupName,
                    right: memberName,
                    rightColor: .secondaryLabelColor
                )
            }
            Task { @MainActor [weak self] in
                guard let self else { return }
                await self.store.selectGroupMember(group: groupName, member: memberName)
                self.applyLiveMenuUpdatesInPlace()
            }
        } else {
            let key = Self.memberProbeKey(group: groupName, member: memberName)
            guard !probingMembers.contains(key) else { return }
            probingMembers.insert(key)
            groupMemberRowViews[groupName]?[memberName]?.updateAccessory(.latencyBadge(.probing))
            Task { @MainActor [weak self] in
                guard let self else { return }
                _ = await self.store.testPolicyLatency(policy: memberName, udp: false)
                self.probingMembers.remove(key)
                self.applyLiveMenuUpdatesInPlace()
            }
        }
    }

    private func handleInteractiveToggleModule(id: String) {
        let currentEnabled = store.modules.first(where: { $0.id == id })?.enabled ?? false
        let nextEnabled = !currentEnabled
        moduleRowViews[id]?.updateLeading(.checkmark(nextEnabled))
        Task { @MainActor [weak self] in
            guard let self else { return }
            await self.store.setModuleEnabled(id: id, enabled: nextEnabled)
            self.applyLiveMenuUpdatesInPlace()
        }
    }

    private static func memberProbeKey(group: String, member: String) -> String {
        "\(group)\u{0}\(member)"
    }

    // MARK: - Formatting, Pill Badges & Aggregation Helpers

    private struct TopClientEntry {
        let name: String
        let path: String?
        let liveBps: UInt64
        let totalBytes: UInt64
    }

    private func aggregatedTopClients(limit: Int) -> [TopClientEntry] {
        var totals: [String: UInt64] = [:]
        var paths: [String: String] = [:]
        for conn in store.connections {
            let name = conn.processName ?? "System"
            totals[name, default: 0] &+= (conn.txBytes &+ conn.rxBytes)
            if paths[name] == nil, let path = conn.processPath, !path.isEmpty {
                paths[name] = path
            }
        }
        return totals
            .map { name, totalBytes in
                TopClientEntry(
                    name: name,
                    path: paths[name],
                    liveBps: store.processRates[name]?.totalBps ?? 0,
                    totalBytes: totalBytes
                )
            }
            .sorted { lhs, rhs in
                if lhs.liveBps != rhs.liveBps { return lhs.liveBps > rhs.liveBps }
                if lhs.totalBytes != rhs.totalBytes { return lhs.totalBytes > rhs.totalBytes }
                return lhs.name < rhs.name
            }
            .prefix(limit)
            .map { $0 }
    }

    private func makeTopClientItem(_ client: TopClientEntry) -> NSMenuItem {
        let item = makeDualColumnItem(
            left: client.name,
            right: VelumFormatters.compactRate(client.liveBps),
            rightColor: .secondaryLabelColor,
            action: #selector(handleSelectTopClient(_:))
        )
        item.representedObject = client.name
        item.image = MacAppIconCache.shared.icon(
            processName: client.name,
            processPath: client.path,
            pointSize: 16
        )
        return item
    }

    private func makeOutboundModeParentItem(mode: OutboundMode) -> NSMenuItem {
        let item = NSMenuItem(title: "Outbound Mode", action: nil, keyEquivalent: "")
        item.attributedTitle = makeOutboundModeParentAttributedTitle(mode: mode)
        return item
    }

    private func makeOutboundModeParentAttributedTitle(mode: OutboundMode) -> NSAttributedString {
        let (letter, fill): (String, VelumLatencyClassifier.SrgbColor) = {
            switch mode {
            case .rule:
                return ("R", VelumLatencyClassifier.SrgbColor(red: 0.04, green: 0.52, blue: 1.0))
            case .global:
                return ("G", VelumLatencyClassifier.SrgbColor(red: 0.37, green: 0.36, blue: 0.90))
            case .direct:
                return ("D", VelumLatencyClassifier.SrgbColor(red: 0.16, green: 0.76, blue: 0.64))
            }
        }()
        let pill = Self.makeInlinePillImage(text: letter, fill: fill, minWidth: 18, bold: true)
        return makeDualColumnPillAttributedTitle(left: "Outbound Mode", pillImage: pill)
    }

    private func makeConnectivityQualityItem() -> NSMenuItem {
        let item = NSMenuItem(title: "Connectivity Quality", action: nil, keyEquivalent: "")
        item.isEnabled = false
        item.attributedTitle = makeConnectivityQualityAttributedTitle()
        return item
    }

    private func makeConnectivityQualityAttributedTitle() -> NSAttributedString {
        let bestDnsRtt: UInt64? = {
            guard let ov = store.overview else { return nil }
            switch (ov.tier1DnsRttMs, ov.tier2DnsRttMs) {
            case let (t1?, t2?): return min(t1, t2)
            case let (t1?, nil): return t1
            case let (nil, t2?): return t2
            case (nil, nil): return nil
            }
        }()
        let state = VelumLatencyClassifier.classify(
            rttMs: bestDnsRtt,
            failed: false,
            domain: .connectivityQuality
        )
        if let text = VelumLatencyClassifier.formattedText(for: state),
           let fill = VelumLatencyClassifier.fill(for: state)
        {
            let pill = Self.makeInlinePillImage(text: text, fill: fill, minWidth: 34, bold: false)
            return makeDualColumnPillAttributedTitle(left: "Connectivity Quality", pillImage: pill)
        }
        return makeDualColumnAttributedTitle(
            left: "Connectivity Quality",
            right: "--",
            rightColor: .secondaryLabelColor
        )
    }

    private func makeDualColumnItem(
        left: String,
        right: String?,
        rightColor: NSColor,
        action: Selector?
    ) -> NSMenuItem {
        let item = NSMenuItem(title: left, action: action, keyEquivalent: "")
        item.target = self
        item.attributedTitle = makeDualColumnAttributedTitle(
            left: left,
            right: right,
            rightColor: rightColor
        )
        return item
    }

    private func makeDualColumnAttributedTitle(
        left: String,
        right: String?,
        rightColor: NSColor
    ) -> NSAttributedString {
        let style = NSMutableParagraphStyle()
        style.tabStops = [NSTextTab(textAlignment: .right, location: Self.rightTabLocation)]
        style.lineBreakMode = .byTruncatingTail

        let displayLeft: String = {
            guard right != nil, left.count > 20 else { return left }
            return String(left.prefix(19)) + "..."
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
        return attr
    }

    private func makeDualColumnPillAttributedTitle(
        left: String,
        pillImage: NSImage
    ) -> NSAttributedString {
        let style = NSMutableParagraphStyle()
        style.tabStops = [NSTextTab(textAlignment: .right, location: Self.rightTabLocation)]
        style.lineBreakMode = .byTruncatingTail

        let titleFont = NSFont.menuFont(ofSize: 13)
        let attr = NSMutableAttributedString(
            string: "\(left)\t",
            attributes: [
                .font: titleFont,
                .paragraphStyle: style,
            ]
        )
        let attachment = NSTextAttachment()
        attachment.image = pillImage
        attachment.bounds = CGRect(
            x: 0,
            y: -3.0,
            width: pillImage.size.width,
            height: pillImage.size.height
        )
        let attachmentStr = NSMutableAttributedString(attachment: attachment)
        attachmentStr.addAttribute(
            .paragraphStyle,
            value: style,
            range: NSRange(location: 0, length: attachmentStr.length)
        )
        attr.append(attachmentStr)
        return attr
    }

    /// Renders a 16 pt tall solid rounded-rect pill badge `NSImage` for inline `NSTextAttachment`
    /// placement in standard `NSMenuItem` titles (V008).
    private static func makeInlinePillImage(
        text: String,
        fill: VelumLatencyClassifier.SrgbColor,
        minWidth: CGFloat,
        bold: Bool
    ) -> NSImage {
        let font = NSFont.monospacedDigitSystemFont(ofSize: 11, weight: bold ? .bold : .semibold)
        let textWidth = NSAttributedString(
            string: text,
            attributes: [.font: font]
        ).size().width
        let height: CGFloat = 16
        let width = max(minWidth, ceil(textWidth) + 10)
        let pillSize = NSSize(width: width, height: height)

        let image = NSImage(size: pillSize, flipped: false) { rect in
            let bgColor = NSColor(
                srgbRed: fill.red,
                green: fill.green,
                blue: fill.blue,
                alpha: 1.0
            )
            let path = NSBezierPath(roundedRect: rect, xRadius: 3.5, yRadius: 3.5)
            bgColor.setFill()
            path.fill()

            let drawFont = NSFont.monospacedDigitSystemFont(
                ofSize: 11,
                weight: bold ? .bold : .semibold
            )
            let label = NSAttributedString(
                string: text,
                attributes: [
                    .font: drawFont,
                    .foregroundColor: NSColor.white,
                ]
            )
            let labelSize = label.size()
            label.draw(
                at: NSPoint(
                    x: rect.midX - labelSize.width / 2.0,
                    y: rect.midY - labelSize.height / 2.0
                )
            )
            return true
        }
        image.isTemplate = false
        return image
    }

    // MARK: - Standard Menu Action Targets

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

    @objc private func handleOpenSettings() {
        onOpenSettings()
    }

    @objc private func handleSelectTopClient(_ sender: NSMenuItem) {
        if let name = sender.representedObject as? String {
            onOpenProcess(name)
        }
    }

    @objc private func handleTriggerCaptiveBypass() {
        Task { await store.triggerCaptiveBypass(durationSecs: 300) }
    }

    @objc private func handleCopyShellExport() {
        VelumClipboard.copy(store.shellExportCommand)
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

    @objc private func handleQuit() {
        NSApp.terminate(nil)
    }
}

// MARK: - Non-Dismissing Interactive Menu Row View (V008)

/// Custom `NSMenuItem.view` subclass that handles hover highlights and clicks in place without
/// dismissing the surrounding `NSMenu`, enabling live benchmarking, policy selection, and toggle
/// switches directly inside the tray dropdown (V008).
@MainActor
private final class VelumInteractiveMenuRowView: NSView {
    enum LeadingStyle {
        case none
        case checkmark(Bool)
    }

    enum AccessoryStyle {
        case none
        case togglePill(isOn: Bool, keyHint: String?)
        case latencyBadge(VelumLatencyClassifier.BadgeState)
        case customPill(text: String, fill: VelumLatencyClassifier.SrgbColor)
    }

    private var title: String
    private var leading: LeadingStyle
    private var accessory: AccessoryStyle
    private let onClick: () -> Void

    private var isHovered = false
    private var trackingAreaRef: NSTrackingArea?

    init(
        frame: NSRect,
        title: String,
        leading: LeadingStyle,
        accessory: AccessoryStyle,
        onClick: @escaping () -> Void
    ) {
        self.title = title
        self.leading = leading
        self.accessory = accessory
        self.onClick = onClick
        super.init(frame: frame)
    }

    @available(*, unavailable)
    required init?(coder: NSCoder) {
        fatalError("init(coder:) is not supported")
    }

    func updateTitle(_ newTitle: String) {
        guard title != newTitle else { return }
        title = newTitle
        needsDisplay = true
    }

    func updateLeading(_ newLeading: LeadingStyle) {
        leading = newLeading
        needsDisplay = true
    }

    func updateAccessory(_ newAccessory: AccessoryStyle) {
        accessory = newAccessory
        needsDisplay = true
    }

    override func updateTrackingAreas() {
        super.updateTrackingAreas()
        if let existing = trackingAreaRef {
            removeTrackingArea(existing)
        }
        let area = NSTrackingArea(
            rect: .zero,
            options: [.mouseEnteredAndExited, .activeAlways, .inVisibleRect],
            owner: self,
            userInfo: nil
        )
        addTrackingArea(area)
        trackingAreaRef = area
    }

    override func viewDidMoveToWindow() {
        super.viewDidMoveToWindow()
        if window == nil && isHovered {
            isHovered = false
            needsDisplay = true
        }
    }

    override func mouseEntered(with event: NSEvent) {
        isHovered = true
        needsDisplay = true
    }

    override func mouseExited(with event: NSEvent) {
        isHovered = false
        needsDisplay = true
    }

    override func mouseDown(with event: NSEvent) {
        // Consume mouseDown without forwarding to `super` so AppKit keeps the menu open on click.
    }

    override func mouseUp(with event: NSEvent) {
        let localPoint = convert(event.locationInWindow, from: nil)
        if bounds.contains(localPoint) {
            onClick()
        }
    }

    override func draw(_ dirtyRect: NSRect) {
        super.draw(dirtyRect)

        let textColor: NSColor = isHovered ? .selectedMenuItemTextColor : .labelColor
        if isHovered {
            let highlightRect = bounds.insetBy(dx: 5.0, dy: 1.0)
            let highlightPath = NSBezierPath(roundedRect: highlightRect, xRadius: 5.0, yRadius: 5.0)
            NSColor.selectedContentBackgroundColor.setFill()
            highlightPath.fill()
        }

        // Reserve a fixed 20 pt leading slot for checkmark rows so all flag emojis and node names
        // align along x = 32.0 pt; non-checkmark root rows start at x = 14.0 pt (V008).
        let titleStartX: CGFloat
        switch leading {
        case .none:
            titleStartX = 14.0
        case let .checkmark(checked):
            titleStartX = 32.0
            if checked {
                let checkFont = NSFont.systemFont(ofSize: 12, weight: .semibold)
                let checkStr = NSAttributedString(
                    string: "\u{2713}",
                    attributes: [.font: checkFont, .foregroundColor: textColor]
                )
                let checkSize = checkStr.size()
                checkStr.draw(
                    at: NSPoint(x: 14.0, y: bounds.midY - checkSize.height / 2.0)
                )
            }
        }

        let trailingPadding: CGFloat = 15.0
        var titleMaxX = bounds.width - trailingPadding

        switch accessory {
        case .none:
            break

        case let .togglePill(isOn, keyHint):
            let capsuleWidth: CGFloat = 26.0
            let capsuleHeight: CGFloat = 15.0
            let capsuleX = bounds.width - trailingPadding - capsuleWidth
            let capsuleY = bounds.midY - capsuleHeight / 2.0
            let capsuleRect = NSRect(
                x: capsuleX,
                y: capsuleY,
                width: capsuleWidth,
                height: capsuleHeight
            )
            let capsulePath = NSBezierPath(
                roundedRect: capsuleRect,
                xRadius: capsuleHeight / 2.0,
                yRadius: capsuleHeight / 2.0
            )
            let trackColor: NSColor
            if isOn {
                trackColor = isHovered
                    ? NSColor.white.withAlphaComponent(0.38)
                    : NSColor(srgbRed: 0.04, green: 0.52, blue: 1.0, alpha: 1.0)
            } else {
                trackColor = isHovered
                    ? NSColor.white.withAlphaComponent(0.24)
                    : NSColor.labelColor.withAlphaComponent(0.18)
            }
            trackColor.setFill()
            capsulePath.fill()

            let knobDiameter: CGFloat = 11.0
            let knobInset: CGFloat = 2.0
            let knobX = isOn
                ? (capsuleRect.maxX - knobInset - knobDiameter)
                : (capsuleRect.minX + knobInset)
            let knobRect = NSRect(
                x: knobX,
                y: capsuleRect.midY - knobDiameter / 2.0,
                width: knobDiameter,
                height: knobDiameter
            )
            NSColor.white.setFill()
            NSBezierPath(ovalIn: knobRect).fill()

            titleMaxX = capsuleX - 8.0

            if let keyHint, !keyHint.isEmpty {
                let hintColor: NSColor = isHovered
                    ? NSColor.selectedMenuItemTextColor.withAlphaComponent(0.8)
                    : .tertiaryLabelColor
                let hintFont = NSFont.systemFont(ofSize: 11.5, weight: .regular)
                let hintStr = NSAttributedString(
                    string: keyHint,
                    attributes: [.font: hintFont, .foregroundColor: hintColor]
                )
                let hintSize = hintStr.size()
                let hintX = capsuleX - 8.0 - hintSize.width
                hintStr.draw(at: NSPoint(x: hintX, y: bounds.midY - hintSize.height / 2.0))
                titleMaxX = hintX - 8.0
            }

        case let .latencyBadge(badgeState):
            if let text = VelumLatencyClassifier.formattedText(for: badgeState),
               let fill = VelumLatencyClassifier.fill(for: badgeState)
            {
                let pillRect = drawSolidPill(
                    text: text,
                    fill: fill,
                    trailingPadding: trailingPadding
                )
                titleMaxX = pillRect.minX - 8.0
            }

        case let .customPill(text, fill):
            let pillRect = drawSolidPill(
                text: text,
                fill: fill,
                trailingPadding: trailingPadding
            )
            titleMaxX = pillRect.minX - 8.0
        }

        let titleWidth = max(titleMaxX - titleStartX, 20.0)
        let titleFont = NSFont.menuFont(ofSize: 13)
        let titleStyle = NSMutableParagraphStyle()
        titleStyle.lineBreakMode = .byTruncatingTail
        let titleAttr = NSAttributedString(
            string: title,
            attributes: [
                .font: titleFont,
                .foregroundColor: textColor,
                .paragraphStyle: titleStyle,
            ]
        )
        let titleHeight = titleAttr.size().height
        let titleRect = NSRect(
            x: titleStartX,
            y: bounds.midY - titleHeight / 2.0,
            width: titleWidth,
            height: titleHeight
        )
        titleAttr.draw(with: titleRect, options: [.usesLineFragmentOrigin, .truncatesLastVisibleLine])
    }

    @discardableResult
    private func drawSolidPill(
        text: String,
        fill: VelumLatencyClassifier.SrgbColor,
        trailingPadding: CGFloat
    ) -> NSRect {
        let font = NSFont.monospacedDigitSystemFont(ofSize: 11, weight: .semibold)
        let label = NSAttributedString(
            string: text,
            attributes: [
                .font: font,
                .foregroundColor: NSColor.white,
            ]
        )
        let labelSize = label.size()
        let pillHeight: CGFloat = 16.0
        let pillWidth = max(28.0, ceil(labelSize.width) + 10.0)
        let pillRect = NSRect(
            x: bounds.width - trailingPadding - pillWidth,
            y: bounds.midY - pillHeight / 2.0,
            width: pillWidth,
            height: pillHeight
        )
        let bgColor = NSColor(srgbRed: fill.red, green: fill.green, blue: fill.blue, alpha: 1.0)
        let path = NSBezierPath(roundedRect: pillRect, xRadius: 3.0, yRadius: 3.0)
        bgColor.setFill()
        path.fill()

        label.draw(
            at: NSPoint(
                x: pillRect.midX - labelSize.width / 2.0,
                y: pillRect.midY - labelSize.height / 2.0
            )
        )
        return pillRect
    }
}
#endif
