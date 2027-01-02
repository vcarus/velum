#if os(macOS)
import AppKit
import Observation
import SharedUI
import SwiftUI

/// Native AppKit `NSStatusItem` + unified custom-row `NSMenu` controller matching Surge Mac tray
/// proportions (`264..296 pt`), single-axis `24.0 pt` left alignment, `14.0 pt` right margin,
/// uniform `.labelColor` / `.secondaryLabelColor` typography, non-dismissing toggles/benchmarks,
/// and 1 Hz `RunLoop.Mode.common` live refresh while expanded (`V001`, `V008`, `V010`, `V011`).
@MainActor
public final class StatusBarController: NSObject, NSMenuDelegate {
    private static let rootMenuFixedWidth: CGFloat = 284
    private static let maxTopClients = 5
    private static let submenuMinWidth: CGFloat = 196
    private static let submenuMaxWidth: CGFloat = 288
    private static let rowHeight: CGFloat = 22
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
    private let onOpenExternalResources: () -> Void
    private let onEditProfileInApp: () -> Void
    private let onOpenProfiles: () -> Void

    private struct StatusBarRenderKey: Equatable {
        let appearanceOverride: VelumThemeMode
        let lockdownHold: Bool
        let captiveBypass: Bool
        let outboundModeBadge: OutboundMode?
        let showSpeed: Bool
        let upRateText: String
        let downRateText: String
        let appearsDisabled: Bool
    }

    private var isRootMenuOpen = false
    private var isProbingConnectivity = false
    private var menuRefreshTimer: Timer?
    private var probingGroups: Set<String> = []
    private var probingMembers: Set<String> = []
    private var lastStatusBarRenderKey: StatusBarRenderKey?

    // Live-updatable row references retained while the root menu is open so 1 Hz ticks mutate in
    // place without calling `menu.removeAllItems()` during AppKit event tracking (`V008`).
    private var outboundModeParentRow: VelumMenuRowView?
    private var outboundModeRowViews: [OutboundMode: VelumMenuRowView] = [:]
    private var globalProxySeparatorItem: NSMenuItem?
    private var globalProxyMenuItem: NSMenuItem?
    private var globalProxyParentRow: VelumMenuRowView?
    private var globalTargetRowViews: [String: VelumMenuRowView] = [:]
    private var connectivityRowView: VelumMenuRowView?
    private var parentGroupRows: [String: VelumMenuRowView] = [:]
    private var groupBenchmarkRowViews: [String: VelumMenuRowView] = [:]
    private var groupMemberRowViews: [String: [String: VelumMenuRowView]] = [:]
    private var topClientsSeparatorItem: NSMenuItem?
    private var topClientsHeaderItem: NSMenuItem?
    private var topClientItems: [(item: NSMenuItem, row: VelumMenuRowView)] = []
    private var moduleRowViews: [String: VelumMenuRowView] = [:]
    private var profileParentRow: VelumMenuRowView?
    private var systemProxyRowView: VelumMenuRowView?
    private var enhancedModeRowView: VelumMenuRowView?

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
        onOpenModules: @escaping () -> Void = {},
        onOpenSettings: @escaping () -> Void = {},
        onOpenExternalResources: @escaping () -> Void = {},
        onEditProfileInApp: @escaping () -> Void = {},
        onOpenProfiles: @escaping () -> Void = {}
    ) {
        self.store = store
        self.preferences = preferences
        self.onShowMainWindow = onShowMainWindow
        self.onOpenRequests = onOpenRequests
        self.onOpenProcess = onOpenProcess
        self.onOpenModules = onOpenModules
        self.onOpenSettings = onOpenSettings
        self.onOpenExternalResources = onOpenExternalResources
        self.onEditProfileInApp = onEditProfileInApp
        self.onOpenProfiles = onOpenProfiles
        self.statusItem = NSStatusBar.system.statusItem(withLength: Self.iconOnlyStatusLength)
        self.menu = NSMenu()
        super.init()

        menu.delegate = self
        menu.autoenablesItems = false
        menu.showsStateColumn = false
        menu.minimumWidth = Self.rootMenuFixedWidth
        statusItem.menu = menu

        refreshStatusBarButton()
        startObservingStatusBar()
    }

    /// Re-registers Observation tracking so live lockdown transitions, throughput rates, outbound
    /// mode, and Appearance settings update the fixed-width menu bar canvas immediately (`V001`).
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
    /// live throughput), avoiding `NSButton.attributedTitle` baseline jitter (`V008`).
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
        let upBps = store.overview?.uploadBps ?? 0
        let downBps = store.overview?.downloadBps ?? 0
        let appearsDisabled = preferences.grayOutWhenInactive && !activeTraffic
        let renderKey = StatusBarRenderKey(
            appearanceOverride: preferences.themeMode,
            lockdownHold: store.isInLockdownHold,
            captiveBypass: isCaptiveBypass,
            outboundModeBadge: outboundBadge,
            showSpeed: shouldShowSpeed,
            upRateText: shouldShowSpeed ? VelumFormatters.compactRate(upBps) : "",
            downRateText: shouldShowSpeed ? VelumFormatters.compactRate(downBps) : "",
            appearsDisabled: appearsDisabled
        )
        guard renderKey != lastStatusBarRenderKey else { return }
        lastStatusBarRenderKey = renderKey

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
            uploadBps: upBps,
            downloadBps: downBps
        )
        button.appearsDisabled = appearsDisabled
        button.needsDisplay = true
    }

    // MARK: - NSMenuDelegate

    public func menuWillOpen(_ menu: NSMenu) {
        guard menu === self.menu else {
            for candidate in menu.items {
                candidate.view?.needsDisplay = true
            }
            return
        }
        isRootMenuOpen = true
        store.isTrayMenuOpen = true
        rebuildMenu()
        startMenuRefreshTimer()

        Task { @MainActor [weak self] in
            guard let self else { return }
            let needsRapid = self.store.needsRapidFlowRateBaseline
            await self.store.refreshTrayLiveTelemetry()
            self.applyLiveMenuUpdatesInPlace()
            if self.preferences.showConnectivityQualityInMenu,
               self.store.overview?.tier1DnsRttMs == nil,
               self.store.overview?.tier2DnsRttMs == nil
            {
                self.handleInteractiveProbeConnectivity()
            }
            if needsRapid && self.isRootMenuOpen {
                try? await Task.sleep(for: .milliseconds(250))
                guard self.isRootMenuOpen else { return }
                await self.store.pollConnectionsForTrayDelta()
                self.applyLiveMenuUpdatesInPlace()
            }
        }
    }

    public func menuDidClose(_ menu: NSMenu) {
        for candidate in menu.items {
            (candidate.view as? VelumMenuRowView)?.resetHoverState()
        }
        guard menu === self.menu else { return }
        isRootMenuOpen = false
        store.isTrayMenuOpen = false
        stopMenuRefreshTimer()
    }

    public func menu(_ menu: NSMenu, willHighlight item: NSMenuItem?) {
        // AppKit invokes `willHighlight` BEFORE flipping `item.isHighlighted`, and
        // `DispatchQueue.main.async` is deferred during active menu tracking. Update explicit
        // menu-highlight state synchronously on only the outgoing and incoming rows so hover
        // highlights track pointer motion with zero lag (`V011`).
        for candidate in menu.items {
            guard let row = candidate.view as? VelumMenuRowView else { continue }
            if candidate === item {
                row.setMenuHighlighted(true)
            } else {
                row.setMenuHighlighted(false)
                if row.hasActiveHover {
                    row.resetHoverState()
                }
            }
        }
    }

    private func startMenuRefreshTimer() {
        stopMenuRefreshTimer()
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
        outboundModeParentRow = nil
        outboundModeRowViews.removeAll()
        globalProxySeparatorItem = nil
        globalProxyMenuItem = nil
        globalProxyParentRow = nil
        globalTargetRowViews.removeAll()
        connectivityRowView = nil
        parentGroupRows.removeAll()
        groupBenchmarkRowViews.removeAll()
        groupMemberRowViews.removeAll()
        topClientsSeparatorItem = nil
        topClientsHeaderItem = nil
        topClientItems.removeAll()
        moduleRowViews.removeAll()
        profileParentRow = nil
        systemProxyRowView = nil
        enhancedModeRowView = nil
    }

    // MARK: - Root Menu Construction (Unified VelumMenuRowView, Zero NSTextTab)

    private func rebuildMenu() {
        resetLiveItemReferences()
        menu.removeAllItems()
        var rootRows: [VelumMenuRowView] = []

        func addRootItem(_ item: NSMenuItem, row: VelumMenuRowView) {
            rootRows.append(row)
            menu.addItem(item)
        }

        // 1. Emergency alert items only when active.
        var addedAlert = false
        if store.isInLockdownHold {
            let (item, row) = makeActionMenuItem(
                title: "Traffic Locked - Click to Unlock",
                titleTint: .systemRed,
                leading: .none,
                accessory: .none,
                dismissOnClick: true,
                keyEquivalent: "",
                modifiers: [],
                selector: #selector(handleEmergencyUnlock)
            ) { [weak self] in
                self?.handleEmergencyUnlock()
            }
            addRootItem(item, row: row)
            addedAlert = true
        }
        if case let .captivePortalBypass(remaining) = store.effectiveLockdownState {
            let (item, row) = makeActionMenuItem(
                title: "End Wi-Fi Bypass (\(remaining)s)",
                titleTint: .systemOrange,
                leading: .none,
                accessory: .none,
                dismissOnClick: true,
                keyEquivalent: "",
                modifiers: [],
                selector: #selector(handleEndCaptiveBypass)
            ) { [weak self] in
                self?.handleEndCaptiveBypass()
            }
            addRootItem(item, row: row)
            addedAlert = true
        }
        if let reloadErr = store.overview?.lastReloadError, !reloadErr.isEmpty {
            let truncated = reloadErr.count > 34
                ? String(reloadErr.prefix(34)) + "..."
                : reloadErr
            let (item, row) = makeHeaderMenuItem(
                title: "Reload Failed: \(truncated)",
                tint: .systemOrange
            )
            addRootItem(item, row: row)
            addedAlert = true
        }
        if let actionErr = store.lastError, !actionErr.isEmpty {
            let truncated = actionErr.count > 38
                ? String(actionErr.prefix(38)) + "..."
                : actionErr
            let (item, row) = makeActionMenuItem(
                title: truncated,
                titleTint: .systemOrange,
                leading: .none,
                accessory: .none,
                dismissOnClick: false,
                keyEquivalent: "",
                modifiers: [],
                selector: nil
            ) { [weak self] in
                self?.handleDismissLastError()
            }
            addRootItem(item, row: row)
            addedAlert = true
        }
        if addedAlert {
            menu.addItem(.separator())
        }

        // 2. Show Main Window (Cmd+M).
        let (showMainItem, showMainRow) = makeActionMenuItem(
            title: "Show Main Window",
            leading: .none,
            accessory: .shortcut(modifiers: "\u{2318}", key: "M"),
            dismissOnClick: true,
            keyEquivalent: "m",
            modifiers: [.command],
            selector: #selector(handleShowMainWindow)
        ) { [weak self] in
            self?.handleShowMainWindow()
        }
        addRootItem(showMainItem, row: showMainRow)

        menu.addItem(.separator())

        // 3. Outbound Mode parent row with inline [R]/[G]/[D] pill badge + interactive submenu.
        let (modeItem, modeRow) = makeSubmenuParentItem(
            title: "Outbound Mode",
            accessory: .modePill(store.activeOutboundMode),
            submenu: buildOutboundModeSubmenu()
        )
        outboundModeParentRow = modeRow
        addRootItem(modeItem, row: modeRow)

        // 4. Surge-parity Global Proxy row (shown exclusively in `.global` mode) + visible Policy
        // Groups separated from Outbound Mode and Connectivity Quality (`V011`).
        let visibleGroups = store.policies.groups.filter { !$0.hidden }
        let hasGlobalCandidates = !store.globalPolicyCandidates.isEmpty
        if !visibleGroups.isEmpty || hasGlobalCandidates {
            let groupSep = NSMenuItem.separator()
            groupSep.isHidden = visibleGroups.isEmpty && store.activeOutboundMode != .global
            globalProxySeparatorItem = groupSep
            menu.addItem(groupSep)
        }
        if hasGlobalCandidates {
            let (globalItem, globalRow) = makeSubmenuParentItem(
                title: "Global Proxy",
                accessory: .detailText(store.activeGlobalPolicy ?? "DIRECT"),
                submenu: buildGlobalProxySubmenu()
            )
            globalItem.isHidden = (store.activeOutboundMode != .global)
            globalProxyMenuItem = globalItem
            globalProxyParentRow = globalRow
            addRootItem(globalItem, row: globalRow)
        }
        for group in visibleGroups {
            let (groupItem, groupRow) = makeSubmenuParentItem(
                title: group.name,
                accessory: .detailText(group.selected ?? "--"),
                submenu: buildPolicyGroupSubmenu(group)
            )
            parentGroupRows[group.name] = groupRow
            addRootItem(groupItem, row: groupRow)
        }

        // 5. Connectivity Quality separated above and below with solid semantic latency pill.
        if preferences.showConnectivityQualityInMenu {
            menu.addItem(.separator())
            let (qualityItem, qualityRow) = makeActionMenuItem(
                title: "Connectivity Quality",
                leading: .none,
                accessory: currentConnectivityAccessory(),
                dismissOnClick: false,
                keyEquivalent: "",
                modifiers: [],
                selector: nil
            ) { [weak self] in
                self?.handleInteractiveProbeConnectivity()
            }
            connectivityRowView = qualityRow
            addRootItem(qualityItem, row: qualityRow)
        }

        // 6. Top Clients section: pre-allocate 5 slots so opening from headless mode or live
        // traffic bursts populate rows in place without mutating NSMenu items during tracking
        // (`V011`).
        let topSep = NSMenuItem.separator()
        topClientsSeparatorItem = topSep
        menu.addItem(topSep)

        let (headerItem, headerRow) = makeHeaderMenuItem(
            title: "Top Clients"
        )
        topClientsHeaderItem = headerItem
        addRootItem(headerItem, row: headerRow)

        for _ in 0..<Self.maxTopClients {
            let (clientItem, clientRow) = makeActionMenuItem(
                title: "",
                leading: .none,
                accessory: .rateText("0 B/s"),
                dismissOnClick: true,
                keyEquivalent: "",
                modifiers: [],
                selector: #selector(handleSelectTopClient(_:))
            ) {}
            topClientItems.append((clientItem, clientRow))
            addRootItem(clientItem, row: clientRow)
        }

        // 7. Standalone Dashboard (Cmd+D).
        menu.addItem(.separator())
        let (requestsItem, requestsRow) = makeActionMenuItem(
            title: "Dashboard",
            leading: .none,
            accessory: .shortcut(modifiers: "\u{2318}", key: "D"),
            dismissOnClick: true,
            keyEquivalent: "d",
            modifiers: [.command],
            selector: #selector(handleOpenRequests)
        ) { [weak self] in
            self?.handleOpenRequests()
        }
        addRootItem(requestsItem, row: requestsRow)

        // 8. System Proxy & Enhanced Mode checkmarks + aligned two-column shortcuts.
        menu.addItem(.separator())

        let sysProxyEnabled = store.overview?.systemProxyEnabled ?? false
        let (sysProxyItem, sysProxyRow) = makeActionMenuItem(
            title: "Set as System Proxy",
            leading: .checkmark(sysProxyEnabled),
            accessory: .none,
            dismissOnClick: false,
            keyEquivalent: "",
            modifiers: [],
            selector: #selector(handleKeyToggleSystemProxy)
        ) { [weak self] in
            self?.handleInteractiveToggleSystemProxy()
        }
        systemProxyRowView = sysProxyRow
        addRootItem(sysProxyItem, row: sysProxyRow)

        let enhancedEnabled = store.overview?.enhancedModeEnabled ?? false
        let (enhancedItem, enhancedRow) = makeActionMenuItem(
            title: "Enhanced Mode",
            leading: .checkmark(enhancedEnabled),
            accessory: .shortcut(modifiers: "\u{2318}", key: "E"),
            dismissOnClick: false,
            keyEquivalent: "e",
            modifiers: [.command],
            selector: #selector(handleKeyToggleEnhancedMode)
        ) { [weak self] in
            self?.handleInteractiveToggleEnhancedMode()
        }
        enhancedModeRowView = enhancedRow
        addRootItem(enhancedItem, row: enhancedRow)

        let inCaptiveBypass: Bool = {
            if case .captivePortalBypass = store.effectiveLockdownState { return true }
            return false
        }()
        if enhancedEnabled && !inCaptiveBypass {
            let (bypassItem, bypassRow) = makeActionMenuItem(
                title: "Wi-Fi Login Bypass (5m)",
                leading: .none,
                accessory: .none,
                dismissOnClick: true,
                keyEquivalent: "",
                modifiers: [],
                selector: #selector(handleTriggerCaptiveBypass)
            ) { [weak self] in
                self?.handleTriggerCaptiveBypass()
            }
            addRootItem(bypassItem, row: bypassRow)
        }

        let (copyShellItem, copyShellRow) = makeActionMenuItem(
            title: "Copy Shell Export Command",
            leading: .none,
            accessory: .none,
            dismissOnClick: true,
            keyEquivalent: "",
            modifiers: [],
            selector: #selector(handleCopyShellExport)
        ) { [weak self] in
            self?.handleCopyShellExport()
        }
        addRootItem(copyShellItem, row: copyShellRow)

        // 9. Modules (optional) & separated 4-section Profile submenu (menu bar display toggles
        // live exclusively in `Settings -> Appearance`).
        menu.addItem(.separator())

        if preferences.showModulesMenuInMenuBar {
            let (modulesItem, modulesRow) = makeSubmenuParentItem(
                title: "Modules",
                accessory: .none,
                submenu: buildModulesSubmenu()
            )
            addRootItem(modulesItem, row: modulesRow)
        }

        let (profileItem, profileRow) = makeSubmenuParentItem(
            title: "Profile",
            accessory: .detailText(store.activeProfileName),
            submenu: buildProfileSubmenu()
        )
        profileParentRow = profileRow
        addRootItem(profileItem, row: profileRow)

        // 10. Settings (Cmd+,) & Quit Velum (Cmd+Q).
        menu.addItem(.separator())

        let (settingsItem, settingsRow) = makeActionMenuItem(
            title: "Settings...",
            leading: .none,
            accessory: .shortcut(modifiers: "\u{2318}", key: ","),
            dismissOnClick: true,
            keyEquivalent: ",",
            modifiers: [.command],
            selector: #selector(handleOpenSettings)
        ) { [weak self] in
            self?.handleOpenSettings()
        }
        addRootItem(settingsItem, row: settingsRow)

        let (quitItem, quitRow) = makeActionMenuItem(
            title: "Quit Velum",
            leading: .none,
            accessory: .shortcut(modifiers: "\u{2318}", key: "Q"),
            dismissOnClick: true,
            keyEquivalent: "q",
            modifiers: [.command],
            selector: #selector(handleQuit)
        ) { [weak self] in
            self?.handleQuit()
        }
        addRootItem(quitItem, row: quitRow)

        syncTopClientRows()

        resizeMenuRows(
            in: menu,
            rows: rootRows,
            minWidth: Self.rootMenuFixedWidth,
            maxWidth: Self.rootMenuFixedWidth
        )
    }

    /// Computes one deterministic uniform width clamped to `[minWidth, maxWidth]` across all rows
    /// in `targetMenu`, preventing any single long node name or `NSTextTab` feedback loop from
    /// bloating the dropdown (`V010`, `V011`).
    private func resizeMenuRows(
        in targetMenu: NSMenu,
        rows: [VelumMenuRowView],
        minWidth: CGFloat,
        maxWidth: CGFloat
    ) {
        let maxIntrinsic = rows.map(\.intrinsicPreferredWidth).max() ?? minWidth
        let targetWidth = min(max(ceil(maxIntrinsic), minWidth), maxWidth)
        targetMenu.minimumWidth = targetWidth
        for row in rows {
            row.applyFixedWidth(targetWidth)
        }
    }

    /// Synchronizes the 5 pre-allocated Top Clients menu slots in place so live speeds appear
    /// without altering the menu item array during AppKit tracking (`V011`).
    private func syncTopClientRows() {
        let latestClients = aggregatedTopClients(limit: Self.maxTopClients)
        let hasClients = !latestClients.isEmpty
        topClientsSeparatorItem?.isHidden = !hasClients
        topClientsHeaderItem?.isHidden = !hasClients
        for (idx, entry) in topClientItems.enumerated() {
            if idx < latestClients.count {
                let client = latestClients[idx]
                entry.item.isHidden = false
                entry.item.representedObject = client.name
                let icon = MacAppIconCache.shared.icon(
                    processName: client.name,
                    processPath: client.path,
                    pointSize: 16
                )
                let clientName = client.name
                entry.row.updateTitle(clientName)
                entry.row.updateLeading(.appIcon(icon))
                entry.row.updateAccessory(.rateText(VelumFormatters.compactRate(client.liveBps)))
                entry.row.updateAction { [weak self] in
                    self?.onOpenProcess(clientName)
                }
            } else {
                entry.item.isHidden = true
            }
        }
    }

    // MARK: - In-Place Live Updates

    /// Mutates live telemetry items in place while the menu stays open during AppKit event tracking
    /// without removing or replacing `NSMenuItem` instances (`V008`).
    private func applyLiveMenuUpdatesInPlace() {
        guard isRootMenuOpen else { return }

        let currentMode = store.activeOutboundMode
        outboundModeParentRow?.updateAccessory(.modePill(currentMode))
        for (mode, rowView) in outboundModeRowViews {
            rowView.updateLeading(.checkmark(mode == currentMode))
        }
        let activeGlobal = store.activeGlobalPolicy ?? "DIRECT"
        let hasVisibleGroups = store.policies.groups.contains(where: { !$0.hidden })
        globalProxyMenuItem?.isHidden = (currentMode != .global)
        globalProxySeparatorItem?.isHidden = (!hasVisibleGroups && currentMode != .global)
        globalProxyParentRow?.updateAccessory(.detailText(activeGlobal))
        for (candidate, rowView) in globalTargetRowViews {
            rowView.updateLeading(.checkmark(candidate == activeGlobal))
        }

        connectivityRowView?.updateAccessory(currentConnectivityAccessory())

        for group in store.policies.groups where !group.hidden {
            parentGroupRows[group.name]?.updateAccessory(.detailText(group.selected ?? "--"))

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

        syncTopClientRows()
        profileParentRow?.updateAccessory(.detailText(store.activeProfileName))

        systemProxyRowView?.updateLeading(
            .checkmark(store.overview?.systemProxyEnabled ?? false)
        )
        enhancedModeRowView?.updateLeading(
            .checkmark(store.overview?.enhancedModeEnabled ?? false)
        )

        for mod in store.modules {
            moduleRowViews[mod.id]?.updateLeading(.checkmark(mod.enabled))
        }
    }

    // MARK: - Submenu Builders

    private func buildOutboundModeSubmenu() -> NSMenu {
        let sub = NSMenu()
        sub.delegate = self
        sub.autoenablesItems = false
        sub.showsStateColumn = false
        let current = store.activeOutboundMode
        var rows: [VelumMenuRowView] = []

        let modes: [(OutboundMode, String, String)] = [
            (
                .direct,
                "Direct Outbound",
                "All requests will be sent to the target server directly"
            ),
            (
                .global,
                "Global Proxy",
                "All requests will be forwarded to a proxy server"
            ),
            (
                .rule,
                "Rule-Based Proxy",
                "Using rule system to determine how to process requests"
            ),
        ]
        for (idx, entry) in modes.enumerated() {
            let (mode, title, subtitle) = entry
            if idx > 0 {
                sub.addItem(.separator())
            }
            let (item, row) = makeActionMenuItem(
                title: title,
                subtitle: subtitle,
                leading: .checkmark(current == mode),
                accessory: .none,
                dismissOnClick: false,
                keyEquivalent: "",
                modifiers: [],
                selector: nil
            ) { [weak self] in
                self?.handleInteractiveSelectOutboundMode(mode)
            }
            outboundModeRowViews[mode] = row
            rows.append(row)
            sub.addItem(item)
        }

        resizeMenuRows(
            in: sub,
            rows: rows,
            minWidth: 320,
            maxWidth: 360
        )
        return sub
    }

    private func buildGlobalProxySubmenu() -> NSMenu {
        let sub = NSMenu()
        sub.delegate = self
        sub.autoenablesItems = false
        sub.showsStateColumn = false
        var rows: [VelumMenuRowView] = []

        let proxyByName: [String: PolicyCard] = Dictionary(
            uniqueKeysWithValues: store.policies.proxies.map { ($0.name, $0) }
        )
        let activeTarget = store.activeGlobalPolicy ?? "DIRECT"
        for candidate in store.globalPolicyCandidates.prefix(30) {
            let accessory: VelumMenuRowView.AccessoryStyle = {
                guard let proxy = proxyByName[candidate] else { return .none }
                let state = VelumLatencyClassifier.classify(
                    rttMs: proxy.tcpRttMs,
                    failed: proxy.lastProbeFailed,
                    isProbing: false,
                    domain: .proxyBenchmark(
                        goodMs: preferences.proxyGoodRttMs,
                        warnMs: preferences.proxyWarnRttMs
                    )
                )
                return .latencyBadge(state)
            }()
            let (item, row) = makeActionMenuItem(
                title: candidate,
                leading: .checkmark(activeTarget == candidate),
                accessory: accessory,
                dismissOnClick: false,
                keyEquivalent: "",
                modifiers: [],
                selector: nil
            ) { [weak self] in
                self?.handleInteractiveSelectGlobalPolicy(candidate)
            }
            globalTargetRowViews[candidate] = row
            rows.append(row)
            sub.addItem(item)
        }

        resizeMenuRows(
            in: sub,
            rows: rows,
            minWidth: Self.submenuMinWidth,
            maxWidth: Self.submenuMaxWidth
        )
        return sub
    }

    private func buildPolicyGroupSubmenu(_ group: ProxyGroupCard) -> NSMenu {
        let sub = NSMenu()
        sub.delegate = self
        sub.autoenablesItems = false
        sub.showsStateColumn = false
        var rows: [VelumMenuRowView] = []

        let groupName = group.name
        let isGroupProbing = probingGroups.contains(groupName)
        let (benchItem, benchRow) = makeActionMenuItem(
            title: isGroupProbing ? "Benchmarking..." : "Benchmark",
            leading: .checkmark(false),
            accessory: isGroupProbing
                ? .customPill(text: "Probing", fill: VelumLatencyClassifier.probingFill)
                : .none,
            dismissOnClick: false,
            keyEquivalent: "",
            modifiers: [],
            selector: nil
        ) { [weak self] in
            self?.handleInteractiveBenchmarkGroup(groupName)
        }
        groupBenchmarkRowViews[groupName] = benchRow
        rows.append(benchRow)
        sub.addItem(benchItem)
        sub.addItem(.separator())

        var memberMap: [String: VelumMenuRowView] = [:]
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
            let (item, row) = makeActionMenuItem(
                title: rowTitle,
                leading: .checkmark(group.selected == memberName),
                accessory: .latencyBadge(badgeState),
                dismissOnClick: false,
                keyEquivalent: "",
                modifiers: [],
                selector: nil
            ) { [weak self] in
                self?.handleInteractiveGroupMemberClick(
                    group: groupName,
                    member: memberName,
                    isSelectGroup: isSelectGroup
                )
            }
            memberMap[memberName] = row
            rows.append(row)
            sub.addItem(item)
        }
        groupMemberRowViews[groupName] = memberMap
        resizeMenuRows(
            in: sub,
            rows: rows,
            minWidth: Self.submenuMinWidth,
            maxWidth: Self.submenuMaxWidth
        )
        return sub
    }

    private func buildModulesSubmenu() -> NSMenu {
        let sub = NSMenu()
        sub.delegate = self
        sub.autoenablesItems = false
        sub.showsStateColumn = false
        var rows: [VelumMenuRowView] = []

        if store.modules.isEmpty {
            let (emptyItem, emptyRow) = makeHeaderMenuItem(
                title: "No Modules Installed"
            )
            rows.append(emptyRow)
            sub.addItem(emptyItem)
        } else {
            for mod in store.modules {
                let modId = mod.id
                let (item, row) = makeActionMenuItem(
                    title: mod.name,
                    leading: .checkmark(mod.enabled),
                    accessory: .none,
                    dismissOnClick: false,
                    keyEquivalent: "",
                    modifiers: [],
                    selector: nil
                ) { [weak self] in
                    self?.handleInteractiveToggleModule(id: modId)
                }
                moduleRowViews[modId] = row
                rows.append(row)
                sub.addItem(item)
            }
        }
        sub.addItem(.separator())
        let (manageItem, manageRow) = makeActionMenuItem(
            title: "Manage Modules",
            leading: .none,
            accessory: .none,
            dismissOnClick: true,
            keyEquivalent: "",
            modifiers: [],
            selector: #selector(handleOpenModules)
        ) { [weak self] in
            self?.handleOpenModules()
        }
        rows.append(manageRow)
        sub.addItem(manageItem)

        resizeMenuRows(
            in: sub,
            rows: rows,
            minWidth: Self.submenuMinWidth,
            maxWidth: Self.submenuMaxWidth
        )
        return sub
    }

    private func buildProfileSubmenu() -> NSMenu {
        let sub = NSMenu()
        sub.delegate = self
        sub.autoenablesItems = false
        sub.showsStateColumn = false
        var rows: [VelumMenuRowView] = []

        // Group 1: Reload Profile (Cmd+R) & Restart Engine (Option+Cmd+R)
        let (reloadItem, reloadRow) = makeActionMenuItem(
            title: "Reload Profile",
            leading: .none,
            accessory: .shortcut(modifiers: "\u{2318}", key: "R"),
            dismissOnClick: true,
            keyEquivalent: "r",
            modifiers: [.command],
            selector: #selector(handleReloadProfile)
        ) { [weak self] in
            self?.handleReloadProfile()
        }
        rows.append(reloadRow)
        sub.addItem(reloadItem)

        let (restartItem, restartRow) = makeActionMenuItem(
            title: "Restart Engine",
            leading: .none,
            accessory: .shortcut(modifiers: "\u{2325}\u{2318}", key: "R"),
            dismissOnClick: true,
            keyEquivalent: "r",
            modifiers: [.command, .option],
            selector: #selector(handleRestartEngine)
        ) { [weak self] in
            self?.handleRestartEngine()
        }
        rows.append(restartRow)
        sub.addItem(restartItem)

        // Group 2: Master .conf profiles
        if !store.profiles.isEmpty {
            sub.addItem(.separator())
            for profile in store.profiles {
                let profileName = profile.name
                let (item, row) = makeActionMenuItem(
                    title: profileName,
                    leading: .checkmark(profile.active),
                    accessory: .none,
                    dismissOnClick: true,
                    keyEquivalent: "",
                    modifiers: [],
                    selector: #selector(handleSwitchProfile(_:))
                ) { [weak self] in
                    guard let self else { return }
                    Task { await self.store.switchProfile(name: profileName) }
                }
                item.representedObject = profileName
                rows.append(row)
                sub.addItem(item)
            }
        }

        // Group 3: External Resources
        sub.addItem(.separator())
        let (extResItem, extResRow) = makeActionMenuItem(
            title: "External Resources",
            leading: .none,
            accessory: .none,
            dismissOnClick: true,
            keyEquivalent: "",
            modifiers: [],
            selector: #selector(handleOpenExternalResources)
        ) { [weak self] in
            self?.handleOpenExternalResources()
        }
        rows.append(extResRow)
        sub.addItem(extResItem)

        let (updateResItem, updateResRow) = makeActionMenuItem(
            title: "Update All External Resources",
            leading: .none,
            accessory: .none,
            dismissOnClick: true,
            keyEquivalent: "",
            modifiers: [],
            selector: #selector(handleUpdateAllExternalResources)
        ) { [weak self] in
            self?.handleUpdateAllExternalResources()
        }
        rows.append(updateResRow)
        sub.addItem(updateResItem)

        // Group 4: Edit in Text Editor & Reveal in Finder
        sub.addItem(.separator())
        let (editItem, editRow) = makeActionMenuItem(
            title: "Edit in Text Editor",
            leading: .none,
            accessory: .none,
            dismissOnClick: true,
            keyEquivalent: "",
            modifiers: [],
            selector: #selector(handleEditProfileInTextEditor)
        ) { [weak self] in
            self?.handleEditProfileInTextEditor()
        }
        rows.append(editRow)
        sub.addItem(editItem)

        let (revealItem, revealRow) = makeActionMenuItem(
            title: "Reveal in Finder",
            leading: .none,
            accessory: .none,
            dismissOnClick: true,
            keyEquivalent: "",
            modifiers: [],
            selector: #selector(handleRevealProfileInFinder)
        ) { [weak self] in
            self?.handleRevealProfileInFinder()
        }
        rows.append(revealRow)
        sub.addItem(revealItem)

        resizeMenuRows(
            in: sub,
            rows: rows,
            minWidth: 224,
            maxWidth: Self.submenuMaxWidth
        )
        return sub
    }

    // MARK: - Unified Row Constructors

    private func makeHeaderMenuItem(
        title: String,
        tint: NSColor? = nil
    ) -> (NSMenuItem, VelumMenuRowView) {
        let row = VelumMenuRowView(
            frame: NSRect(x: 0, y: 0, width: Self.rootMenuFixedWidth, height: Self.rowHeight),
            title: title,
            titleTint: tint,
            isSectionHeader: true,
            leading: .none,
            accessory: .none,
            hasSubmenu: false,
            interaction: .header
        )
        let item = NSMenuItem(title: title, action: nil, keyEquivalent: "")
        item.isEnabled = false
        item.view = row
        return (item, row)
    }

    private func makeSubmenuParentItem(
        title: String,
        accessory: VelumMenuRowView.AccessoryStyle,
        submenu: NSMenu
    ) -> (NSMenuItem, VelumMenuRowView) {
        let row = VelumMenuRowView(
            frame: NSRect(x: 0, y: 0, width: Self.rootMenuFixedWidth, height: Self.rowHeight),
            title: title,
            titleTint: nil,
            isSectionHeader: false,
            leading: .none,
            accessory: accessory,
            hasSubmenu: true,
            interaction: .submenu
        )
        let item = NSMenuItem(title: title, action: nil, keyEquivalent: "")
        item.isEnabled = true
        item.submenu = submenu
        item.view = row
        return (item, row)
    }

    private func makeActionMenuItem(
        title: String,
        subtitle: String? = nil,
        titleTint: NSColor? = nil,
        leading: VelumMenuRowView.LeadingStyle,
        accessory: VelumMenuRowView.AccessoryStyle,
        dismissOnClick: Bool,
        keyEquivalent: String,
        modifiers: NSEvent.ModifierFlags,
        selector: Selector?,
        onClick: @escaping () -> Void
    ) -> (NSMenuItem, VelumMenuRowView) {
        let interaction: VelumMenuRowView.InteractionKind = dismissOnClick
            ? .dismissing(onClick)
            : .nonDismissing(onClick)
        let rowHeight: CGFloat = subtitle == nil ? Self.rowHeight : 38.0
        let row = VelumMenuRowView(
            frame: NSRect(x: 0, y: 0, width: Self.rootMenuFixedWidth, height: rowHeight),
            title: title,
            subtitle: subtitle,
            titleTint: titleTint,
            isSectionHeader: false,
            leading: leading,
            accessory: accessory,
            hasSubmenu: false,
            interaction: interaction
        )
        let effectiveSelector = selector ?? #selector(handleCustomRowMenuAction(_:))
        let item = NSMenuItem(title: title, action: effectiveSelector, keyEquivalent: keyEquivalent)
        if !keyEquivalent.isEmpty {
            item.keyEquivalentModifierMask = modifiers
        }
        item.target = self
        item.isEnabled = true
        item.view = row
        return (item, row)
    }

    @objc private func handleCustomRowMenuAction(_ sender: NSMenuItem) {
        (sender.view as? VelumMenuRowView)?.triggerKeyboardAction()
    }

    // MARK: - Interactive Handlers

    private func handleInteractiveProbeConnectivity() {
        guard !isProbingConnectivity else { return }
        isProbingConnectivity = true
        connectivityRowView?.updateAccessory(.latencyBadge(.probing))
        Task { @MainActor [weak self] in
            guard let self else { return }
            await self.store.runDnsProbe(domain: "apple.com", recordType: "A")
            await self.store.refreshOverview()
            self.isProbingConnectivity = false
            self.applyLiveMenuUpdatesInPlace()
        }
    }

    private func handleInteractiveToggleSystemProxy() {
        let next = !(store.overview?.systemProxyEnabled ?? false)
        systemProxyRowView?.updateLeading(.checkmark(next))
        Task { @MainActor [weak self] in
            guard let self else { return }
            await self.store.setSystemProxy(next)
            self.refreshStatusBarButton()
            self.applyLiveMenuUpdatesInPlace()
            if let err = self.store.lastError, !err.isEmpty {
                self.presentMenuActionErrorAlert(message: err)
            }
        }
    }

    private func handleInteractiveToggleEnhancedMode() {
        let next = !(store.overview?.enhancedModeEnabled ?? false)
        enhancedModeRowView?.updateLeading(.checkmark(next))
        Task { @MainActor [weak self] in
            guard let self else { return }
            await self.store.setEnhancedMode(next)
            self.refreshStatusBarButton()
            self.applyLiveMenuUpdatesInPlace()
            if let err = self.store.lastError, !err.isEmpty {
                self.presentMenuActionErrorAlert(message: err)
            }
        }
    }

    private func presentMenuActionErrorAlert(message: String) {
        menu.cancelTracking()
        let alert = NSAlert()
        alert.alertStyle = .warning
        alert.messageText = "Velum Mode Switch Failed"
        alert.informativeText = message
        alert.addButton(withTitle: "OK")
        alert.runModal()
    }

    private func handleInteractiveSelectOutboundMode(_ mode: OutboundMode) {
        for (candidateMode, rowView) in outboundModeRowViews {
            rowView.updateLeading(.checkmark(candidateMode == mode))
        }
        outboundModeParentRow?.updateAccessory(.modePill(mode))
        let hasVisibleGroups = store.policies.groups.contains(where: { !$0.hidden })
        globalProxyMenuItem?.isHidden = (mode != .global)
        globalProxySeparatorItem?.isHidden = (!hasVisibleGroups && mode != .global)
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
        outboundModeParentRow?.updateAccessory(.modePill(.global))
        globalProxyMenuItem?.isHidden = false
        globalProxySeparatorItem?.isHidden = false
        globalProxyParentRow?.updateAccessory(.detailText(policy))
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
            parentGroupRows[groupName]?.updateAccessory(.detailText(memberName))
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

    // MARK: - Telemetry & Aggregation Helpers

    private struct TopClientEntry {
        let name: String
        let path: String?
        let liveBps: UInt64
        let totalBytes: UInt64
    }

    private func aggregatedTopClients(limit: Int) -> [TopClientEntry] {
        if store.connections.isEmpty {
            let persisted = store.trafficStats?.byProcess ?? []
            return persisted
                .map { entry in
                    TopClientEntry(
                        name: entry.name,
                        path: entry.path,
                        liveBps: 0,
                        totalBytes: entry.txBytes &+ entry.rxBytes
                    )
                }
                .sorted { lhs, rhs in
                    if lhs.totalBytes != rhs.totalBytes { return lhs.totalBytes > rhs.totalBytes }
                    return lhs.name < rhs.name
                }
                .prefix(limit)
                .map { $0 }
        }

        var totals: [String: UInt64] = [:]
        var paths: [String: String] = [:]
        for conn in store.connections {
            let procKey = conn.clientDisplayName
            totals[procKey, default: 0] &+= (conn.txBytes &+ conn.rxBytes)
            if paths[procKey] == nil, let path = conn.processPath, !path.isEmpty {
                paths[procKey] = path
            }
        }
        return totals
            .map { procKey, totalBytes in
                TopClientEntry(
                    name: procKey,
                    path: paths[procKey],
                    liveBps: store.processRates[procKey]?.totalBps ?? 0,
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

    private func currentConnectivityAccessory() -> VelumMenuRowView.AccessoryStyle {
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
            isProbing: isProbingConnectivity,
            domain: .connectivityQuality
        )
        if case .untested = state {
            return .detailText("--")
        }
        return .latencyBadge(state)
    }

    // MARK: - Key-Equivalent & Menu Action Targets

    @objc private func handleEmergencyUnlock() {
        Task { await store.emergencyDisarmViaHelper() }
    }

    @objc private func handleDismissLastError() {
        store.dismissError()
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

    @objc private func handleKeyToggleSystemProxy() {
        handleInteractiveToggleSystemProxy()
    }

    @objc private func handleKeyToggleEnhancedMode() {
        handleInteractiveToggleEnhancedMode()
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

    @objc private func handleRestartEngine() {
        Task {
            await store.refreshExternalResources(name: nil, fetchRemote: true)
            await store.reloadProfile()
        }
    }

    @objc private func handleOpenExternalResources() {
        onOpenExternalResources()
    }

    @objc private func handleUpdateAllExternalResources() {
        Task { await store.refreshExternalResources(name: nil, fetchRemote: true) }
    }

    @objc private func handleEditProfileInTextEditor() {
        if let dir = store.daemonSettings?.profileDir, !dir.isEmpty {
            let active = store.activeProfileName
            if !active.isEmpty {
                let path = (dir as NSString).appendingPathComponent("\(active).conf")
                if FileManager.default.isReadableFile(atPath: path) {
                    NSWorkspace.shared.open(URL(fileURLWithPath: path))
                    return
                }
            }
        }
        onEditProfileInApp()
    }

    @objc private func handleRevealProfileInFinder() {
        if let dir = store.daemonSettings?.profileDir, !dir.isEmpty {
            let active = store.activeProfileName
            let filePath = (dir as NSString).appendingPathComponent("\(active).conf")
            if !active.isEmpty && FileManager.default.isReadableFile(atPath: filePath) {
                NSWorkspace.shared.activateFileViewerSelecting([URL(fileURLWithPath: filePath)])
                return
            }
            if FileManager.default.isReadableFile(atPath: dir) {
                NSWorkspace.shared.open(URL(fileURLWithPath: dir))
                return
            }
        }
        onOpenProfiles()
    }

    @objc private func handleReloadProfile() {
        Task { await store.reloadProfile() }
    }

    @objc private func handleQuit() {
        NSApp.terminate(nil)
    }
}

// MARK: - Unified Surge-Parity Menu Row View (V008, V010, V011)

/// Unified `NSMenuItem.view` implementation rendering all root and submenu rows along one shared
/// coordinate grid (`x = 10.0 pt` SF Symbol checkmark, `x = 24.0 pt` title/icon axis, `14.0 pt`
/// trailing margin, two-column `⌘` + key hints, explicit non-vibrant sRGB contrast colors, and
/// submenu `>` chevrons) without `NSTextTab` layout blowup (`V010`, `V011`).
@MainActor
internal final class VelumMenuRowView: NSView {
    struct ResolvedPalette {
        let primary: NSColor
        let secondary: NSColor
        let chevron: NSColor
    }

    /// Resolves explicit non-vibrant sRGB colors for `NSMenuItem.view` drawing (`V011`). Inside an
    /// AppKit `NSMenu`, `effectiveAppearance` is `NSAppearanceNameVibrantDark` or `VibrantLight`,
    /// where `NSColor.secondaryLabelColor` resolves to an opaque mid-grey intended strictly for
    /// `CAFilter.plusL` vibrancy and vanishes (`~1.02:1` contrast) when `allowsVibrancy == false`.
    static func isDarkMenuAppearance(_ appearance: NSAppearance) -> Bool {
        let match = appearance.bestMatch(from: [.darkAqua, .vibrantDark, .aqua, .vibrantLight])
        return match == .darkAqua || match == .vibrantDark
    }

    /// Resolves whether the enclosing macOS `NSMenu` backdrop is dark (`V011`). When `menu.appearance`
    /// is unset (`nil`), macOS renders the `NSMenu` window backdrop using the system `AppleInterfaceStyle`
    /// regardless of any app window appearance override.
    static func resolveMenuBackdropIsDark(
        explicitMenuAppearance: NSAppearance?,
        fallbackViewAppearance: NSAppearance
    ) -> Bool {
        if let explicitMenuAppearance {
            return isDarkMenuAppearance(explicitMenuAppearance)
        }
        if let globalStyle = UserDefaults.standard.string(forKey: "AppleInterfaceStyle") {
            return globalStyle.caseInsensitiveCompare("Dark") == .orderedSame
        }
        return isDarkMenuAppearance(fallbackViewAppearance)
    }

    static func resolvePalette(
        isDarkMenu: Bool,
        highlighted: Bool,
        isSectionHeader: Bool,
        titleTint: NSColor?
    ) -> ResolvedPalette {
        if highlighted {
            return ResolvedPalette(
                primary: NSColor(srgbRed: 1.0, green: 1.0, blue: 1.0, alpha: 1.0),
                secondary: NSColor(srgbRed: 1.0, green: 1.0, blue: 1.0, alpha: 0.92),
                chevron: NSColor(srgbRed: 1.0, green: 1.0, blue: 1.0, alpha: 0.95)
            )
        }
        if isDarkMenu {
            let defaultPrimary = isSectionHeader
                ? NSColor(srgbRed: 1.0, green: 1.0, blue: 1.0, alpha: 0.68)
                : NSColor(srgbRed: 1.0, green: 1.0, blue: 1.0, alpha: 0.97)
            return ResolvedPalette(
                primary: titleTint ?? defaultPrimary,
                secondary: NSColor(srgbRed: 1.0, green: 1.0, blue: 1.0, alpha: 0.80),
                chevron: NSColor(srgbRed: 1.0, green: 1.0, blue: 1.0, alpha: 0.84)
            )
        } else {
            let defaultPrimary = isSectionHeader
                ? NSColor(srgbRed: 0.0, green: 0.0, blue: 0.0, alpha: 0.52)
                : NSColor(srgbRed: 0.0, green: 0.0, blue: 0.0, alpha: 0.88)
            return ResolvedPalette(
                primary: titleTint ?? defaultPrimary,
                secondary: NSColor(srgbRed: 0.0, green: 0.0, blue: 0.0, alpha: 0.60),
                chevron: NSColor(srgbRed: 0.0, green: 0.0, blue: 0.0, alpha: 0.66)
            )
        }
    }
    enum LeadingStyle: Equatable {
        case none
        case checkmark(Bool)
        case appIcon(NSImage)

        static func == (lhs: LeadingStyle, rhs: LeadingStyle) -> Bool {
            switch (lhs, rhs) {
            case (.none, .none): return true
            case let (.checkmark(a), .checkmark(b)): return a == b
            case let (.appIcon(a), .appIcon(b)): return a === b
            default: return false
            }
        }
    }

    enum AccessoryStyle: Equatable {
        case none
        case shortcut(modifiers: String, key: String)
        case detailText(String)
        case rateText(String)
        case modePill(OutboundMode)
        case latencyBadge(VelumLatencyClassifier.BadgeState)
        case customPill(text: String, fill: VelumLatencyClassifier.SrgbColor)
    }

    enum InteractionKind {
        case header
        case submenu
        case dismissing(() -> Void)
        case nonDismissing(() -> Void)
    }

    private static let leftPadding: CGFloat = 24.0
    private static let rightPadding: CGFloat = 14.0
    private static let checkmarkX: CGFloat = 10.0
    private static let iconSize: CGFloat = 16.0
    private static let iconGap: CGFloat = 6.0
    private static let chevronSlotWidth: CGFloat = 12.5
    private static let shortcutKeyColumnWidth: CGFloat = 10.5

    private var fixedWidth: CGFloat
    private let fixedHeight: CGFloat
    private var title: String
    private let subtitle: String?
    private let titleTint: NSColor?
    private let isSectionHeader: Bool
    private var leading: LeadingStyle
    private var accessory: AccessoryStyle
    private let hasSubmenu: Bool
    private var interaction: InteractionKind

    private var isMenuHighlighted = false

    var hasActiveHover: Bool { isMenuHighlighted }

    override var intrinsicContentSize: NSSize {
        NSSize(width: fixedWidth, height: fixedHeight)
    }

    init(
        frame: NSRect,
        title: String,
        subtitle: String? = nil,
        titleTint: NSColor?,
        isSectionHeader: Bool,
        leading: LeadingStyle,
        accessory: AccessoryStyle,
        hasSubmenu: Bool,
        interaction: InteractionKind
    ) {
        self.fixedWidth = frame.width
        self.fixedHeight = frame.height
        self.title = title
        self.subtitle = subtitle
        self.titleTint = titleTint
        self.isSectionHeader = isSectionHeader
        self.leading = leading
        self.accessory = accessory
        self.hasSubmenu = hasSubmenu
        self.interaction = interaction
        super.init(frame: frame)
        self.autoresizingMask = []
    }

    func applyFixedWidth(_ width: CGFloat) {
        fixedWidth = width
        frame = NSRect(x: 0, y: 0, width: width, height: fixedHeight)
        invalidateIntrinsicContentSize()
        needsDisplay = true
    }

    @available(*, unavailable)
    required init?(coder: NSCoder) {
        fatalError("init(coder:) is not supported")
    }

    private var isInteractive: Bool {
        if case .header = interaction { return false }
        return true
    }

    private var shouldHighlight: Bool {
        guard isInteractive else { return false }
        if isMenuHighlighted {
            return true
        }
        return enclosingMenuItem?.isHighlighted == true
    }

    /// Computes natural single-line width so `resizeMenuRows` sizes the menu compactly within
    /// `[minWidth, maxWidth]` without truncating typical proxy group or node labels (`V011`).
    var intrinsicPreferredWidth: CGFloat {
        let titleFont = isSectionHeader
            ? NSFont.systemFont(ofSize: 12, weight: .medium)
            : NSFont.menuFont(ofSize: 13)
        let titleStart: CGFloat = {
            if case .appIcon = leading {
                return Self.leftPadding + Self.iconSize + Self.iconGap
            }
            return Self.leftPadding
        }()
        let titleW = ceil(
            NSAttributedString(string: title, attributes: [.font: titleFont]).size().width
        )
        let subtitleW: CGFloat = {
            guard let subtitle, !subtitle.isEmpty else { return 0 }
            let subFont = NSFont.systemFont(ofSize: 11.5, weight: .regular)
            return ceil(
                NSAttributedString(string: subtitle, attributes: [.font: subFont]).size().width
            )
        }()
        let contentW = max(titleW, subtitleW)
        let chevronExtra: CGFloat = hasSubmenu ? Self.chevronSlotWidth : 0.0
        let accessoryW: CGFloat = {
            switch accessory {
            case .none:
                return 0
            case let .shortcut(modifiers, _):
                let modW = ceil(
                    NSAttributedString(
                        string: modifiers,
                        attributes: [.font: NSFont.menuFont(ofSize: 13)]
                    ).size().width
                )
                return modW + 2.5 + Self.shortcutKeyColumnWidth + 16.0
            case let .detailText(detail):
                let detW = min(
                    ceil(
                        NSAttributedString(
                            string: detail,
                            attributes: [.font: NSFont.menuFont(ofSize: 13)]
                        ).size().width
                    ),
                    138.0
                )
                return detW + 20.0
            case let .rateText(rate):
                let rateW = ceil(
                    NSAttributedString(
                        string: rate,
                        attributes: [.font: NSFont.monospacedDigitSystemFont(ofSize: 12.5, weight: .regular)]
                    ).size().width
                )
                return rateW + 18.0
            case .modePill:
                return 18.0 + 18.0
            case .latencyBadge:
                return 58.0
            case let .customPill(text, _):
                let pillW = NSAttributedString(
                    string: text,
                    attributes: [.font: NSFont.monospacedDigitSystemFont(ofSize: 11, weight: .semibold)]
                ).size().width
                return max(28.0, ceil(pillW) + 10.0) + 14.0
            }
        }()
        return titleStart + contentW + accessoryW + chevronExtra + Self.rightPadding
    }

    func updateTitle(_ newTitle: String) {
        guard title != newTitle else { return }
        title = newTitle
        needsDisplay = true
    }

    func updateLeading(_ newLeading: LeadingStyle) {
        guard leading != newLeading else { return }
        leading = newLeading
        needsDisplay = true
    }

    func updateAccessory(_ newAccessory: AccessoryStyle) {
        guard accessory != newAccessory else { return }
        accessory = newAccessory
        needsDisplay = true
    }

    func updateAction(_ newOnClick: @escaping () -> Void) {
        switch interaction {
        case .dismissing:
            interaction = .dismissing(newOnClick)
        case .nonDismissing:
            interaction = .nonDismissing(newOnClick)
        case .header, .submenu:
            break
        }
    }

    func triggerKeyboardAction() {
        switch interaction {
        case .header, .submenu:
            break
        case let .nonDismissing(onClick):
            onClick()
        case let .dismissing(onClick):
            cancelEnclosingMenuChain()
            Task { @MainActor in
                onClick()
            }
        }
    }

    private func cancelEnclosingMenuChain() {
        var root = enclosingMenuItem?.menu
        while let parent = root?.supermenu {
            root = parent
        }
        root?.cancelTracking()
    }

    func setMenuHighlighted(_ highlighted: Bool) {
        guard isInteractive else { return }
        if isMenuHighlighted != highlighted {
            isMenuHighlighted = highlighted
            needsDisplay = true
        }
    }

    func resetHoverState() {
        if isMenuHighlighted {
            isMenuHighlighted = false
            needsDisplay = true
        }
    }

    override func viewDidMoveToWindow() {
        super.viewDidMoveToWindow()
        if window == nil && isMenuHighlighted {
            isMenuHighlighted = false
            needsDisplay = true
        }
    }

    override func mouseDown(with event: NSEvent) {
        switch interaction {
        case .header, .submenu:
            super.mouseDown(with: event)
        case .dismissing, .nonDismissing:
            // Intercept mouseDown so non-dismissing rows keep the menu open and dismissing rows
            // handle mouseUp cleanly with full highlight feedback.
            break
        }
    }

    override func mouseUp(with event: NSEvent) {
        switch interaction {
        case .header, .submenu:
            super.mouseUp(with: event)
        case let .nonDismissing(onClick):
            let local = convert(event.locationInWindow, from: nil)
            if bounds.contains(local) {
                onClick()
            }
        case let .dismissing(onClick):
            let local = convert(event.locationInWindow, from: nil)
            guard bounds.contains(local) else { return }
            cancelEnclosingMenuChain()
            Task { @MainActor in
                onClick()
            }
        }
    }

    override func draw(_ dirtyRect: NSRect) {
        super.draw(dirtyRect)

        let highlighted = shouldHighlight
        if highlighted {
            let highlightRect = bounds.insetBy(dx: 5.0, dy: 0.5)
            let highlightPath = NSBezierPath(
                roundedRect: highlightRect,
                xRadius: 5.0,
                yRadius: 5.0
            )
            NSColor.selectedContentBackgroundColor.setFill()
            highlightPath.fill()
        }

        let palette = Self.resolvePalette(
            isDarkMenu: Self.resolveMenuBackdropIsDark(
                explicitMenuAppearance: enclosingMenuItem?.menu?.appearance,
                fallbackViewAppearance: window?.effectiveAppearance ?? effectiveAppearance
            ),
            highlighted: highlighted,
            isSectionHeader: isSectionHeader,
            titleTint: titleTint
        )
        let primaryColor = palette.primary
        let secondaryColor = palette.secondary

        // 1. Leading slot: SF Symbol checkmark at x = 10.0 pt or 16x16 app icon at x = 24.0 pt.
        var titleStartX = Self.leftPadding
        switch leading {
        case .none:
            break
        case let .checkmark(checked):
            if checked {
                drawSymbol(
                    name: "checkmark",
                    pointSize: 11.0,
                    weight: .semibold,
                    tint: primaryColor,
                    leftX: Self.checkmarkX
                )
            }
        case let .appIcon(icon):
            let iconRect = NSRect(
                x: Self.leftPadding,
                y: round(bounds.midY - Self.iconSize / 2.0),
                width: Self.iconSize,
                height: Self.iconSize
            )
            icon.draw(in: iconRect)
            titleStartX = Self.leftPadding + Self.iconSize + Self.iconGap
        }

        // 2. Optional submenu `>` chevron anchored at rightEdge (`bounds.width - 14.0`).
        var contentRightEdge = bounds.width - Self.rightPadding
        if hasSubmenu {
            let chevronWidth = drawRightAlignedSymbol(
                name: "chevron.right",
                pointSize: 10.0,
                weight: .semibold,
                tint: palette.chevron,
                rightEdge: contentRightEdge
            )
            contentRightEdge -= (chevronWidth + 6.0)
        }

        // 3. Trailing accessory aligned to `contentRightEdge`.
        var titleMaxX = contentRightEdge
        switch accessory {
        case .none:
            break

        case let .shortcut(modifiers, key):
            let hintFont = NSFont.menuFont(ofSize: 13)
            let keyX = contentRightEdge - Self.shortcutKeyColumnWidth
            if !key.isEmpty {
                let keyAttr = NSAttributedString(
                    string: key,
                    attributes: [.font: hintFont, .foregroundColor: secondaryColor]
                )
                let keySize = keyAttr.size()
                keyAttr.draw(
                    at: NSPoint(x: keyX, y: round(bounds.midY - keySize.height / 2.0))
                )
            }
            if !modifiers.isEmpty {
                let modAttr = NSAttributedString(
                    string: modifiers,
                    attributes: [.font: hintFont, .foregroundColor: secondaryColor]
                )
                let modSize = modAttr.size()
                let modX = keyX - 2.0 - modSize.width
                modAttr.draw(
                    at: NSPoint(x: modX, y: round(bounds.midY - modSize.height / 2.0))
                )
                titleMaxX = modX - 10.0
            } else {
                titleMaxX = keyX - 10.0
            }

        case let .detailText(detail):
            if !detail.isEmpty {
                let detailFont = NSFont.menuFont(ofSize: 13)
                let maxDetailW = min(max(bounds.width * 0.48, 84.0), 144.0)
                let style = NSMutableParagraphStyle()
                style.alignment = .right
                style.lineBreakMode = .byTruncatingTail
                let detailAttr = NSAttributedString(
                    string: detail,
                    attributes: [
                        .font: detailFont,
                        .foregroundColor: secondaryColor,
                        .paragraphStyle: style,
                    ]
                )
                let natural = detailAttr.size()
                let drawW = min(ceil(natural.width), maxDetailW)
                let drawRect = NSRect(
                    x: contentRightEdge - drawW,
                    y: round(bounds.midY - natural.height / 2.0),
                    width: drawW,
                    height: natural.height
                )
                detailAttr.draw(
                    with: drawRect,
                    options: [.usesLineFragmentOrigin, .truncatesLastVisibleLine]
                )
                titleMaxX = drawRect.minX - 10.0
            }

        case let .rateText(rate):
            if !rate.isEmpty {
                let rateFont = NSFont.monospacedDigitSystemFont(ofSize: 12.5, weight: .regular)
                let rateAttr = NSAttributedString(
                    string: rate,
                    attributes: [.font: rateFont, .foregroundColor: secondaryColor]
                )
                let rateSize = rateAttr.size()
                let rateX = contentRightEdge - rateSize.width
                rateAttr.draw(
                    at: NSPoint(x: rateX, y: round(bounds.midY - rateSize.height / 2.0))
                )
                titleMaxX = rateX - 10.0
            }

        case let .modePill(mode):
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
            let pillRect = drawSolidPill(
                text: letter,
                fill: fill,
                minWidth: 18.0,
                bold: true,
                rightEdge: contentRightEdge
            )
            titleMaxX = pillRect.minX - 10.0

        case let .latencyBadge(badgeState):
            if let text = VelumLatencyClassifier.formattedText(for: badgeState),
               let fill = VelumLatencyClassifier.fill(for: badgeState)
            {
                let pillRect = drawSolidPill(
                    text: text,
                    fill: fill,
                    minWidth: 28.0,
                    bold: false,
                    rightEdge: contentRightEdge
                )
                titleMaxX = pillRect.minX - 8.0
            }

        case let .customPill(text, fill):
            let pillRect = drawSolidPill(
                text: text,
                fill: fill,
                minWidth: 28.0,
                bold: false,
                rightEdge: contentRightEdge
            )
            titleMaxX = pillRect.minX - 8.0
        }

        // 4. Primary title (and optional Surge-style second-line mode description) drawn at
        // `titleStartX` (`24.0 pt`, or `46.0 pt` with 16x16 app icon).
        let titleWidth = max(titleMaxX - titleStartX, 24.0)
        let titleFont = isSectionHeader
            ? NSFont.systemFont(ofSize: 12, weight: .medium)
            : (subtitle == nil ? NSFont.menuFont(ofSize: 13) : NSFont.systemFont(ofSize: 13, weight: .medium))
        let titleStyle = NSMutableParagraphStyle()
        titleStyle.lineBreakMode = .byTruncatingTail
        let titleAttr = NSAttributedString(
            string: title,
            attributes: [
                .font: titleFont,
                .foregroundColor: primaryColor,
                .paragraphStyle: titleStyle,
            ]
        )
        let titleHeight = titleAttr.size().height
        if let subtitle, !subtitle.isEmpty {
            let subFont = NSFont.systemFont(ofSize: 11, weight: .regular)
            let subAttr = NSAttributedString(
                string: subtitle,
                attributes: [
                    .font: subFont,
                    .foregroundColor: secondaryColor,
                    .paragraphStyle: titleStyle,
                ]
            )
            let subHeight = subAttr.size().height
            let blockHeight = titleHeight + 1.5 + subHeight
            // Note: NSView default coordinates are unflipped (y = 0 at bottom), so primary title
            // draws above `subRect`.
            let subY = round(bounds.midY - blockHeight / 2.0)
            let titleY = round(subY + subHeight + 1.5)
            titleAttr.draw(
                with: NSRect(x: titleStartX, y: titleY, width: titleWidth, height: titleHeight),
                options: [.usesLineFragmentOrigin, .truncatesLastVisibleLine]
            )
            subAttr.draw(
                with: NSRect(x: titleStartX, y: subY, width: titleWidth, height: subHeight),
                options: [.usesLineFragmentOrigin, .truncatesLastVisibleLine]
            )
        } else {
            let titleRect = NSRect(
                x: titleStartX,
                y: round(bounds.midY - titleHeight / 2.0),
                width: titleWidth,
                height: titleHeight
            )
            titleAttr.draw(
                with: titleRect,
                options: [.usesLineFragmentOrigin, .truncatesLastVisibleLine]
            )
        }
    }

    private func drawSymbol(
        name: String,
        pointSize: CGFloat,
        weight: NSFont.Weight,
        tint: NSColor,
        leftX: CGFloat
    ) {
        if let base = NSImage(systemSymbolName: name, accessibilityDescription: nil),
           let configured = base.withSymbolConfiguration(
               NSImage.SymbolConfiguration(pointSize: pointSize, weight: weight)
           )
        {
            let tinted = Self.tintedImage(configured, color: tint)
            let sz = tinted.size
            tinted.draw(
                in: NSRect(
                    x: leftX,
                    y: round(bounds.midY - sz.height / 2.0),
                    width: sz.width,
                    height: sz.height
                )
            )
        }
    }

    @discardableResult
    private func drawRightAlignedSymbol(
        name: String,
        pointSize: CGFloat,
        weight: NSFont.Weight,
        tint: NSColor,
        rightEdge: CGFloat
    ) -> CGFloat {
        if let base = NSImage(systemSymbolName: name, accessibilityDescription: nil),
           let configured = base.withSymbolConfiguration(
               NSImage.SymbolConfiguration(pointSize: pointSize, weight: weight)
           )
        {
            let tinted = Self.tintedImage(configured, color: tint)
            let sz = tinted.size
            tinted.draw(
                in: NSRect(
                    x: rightEdge - sz.width,
                    y: round(bounds.midY - sz.height / 2.0),
                    width: sz.width,
                    height: sz.height
                )
            )
            return sz.width
        }
        return 6.5
    }

    private static func tintedImage(_ source: NSImage, color: NSColor) -> NSImage {
        NSImage(size: source.size, flipped: false) { rect in
            source.draw(in: rect)
            color.setFill()
            rect.fill(using: .sourceAtop)
            return true
        }
    }

    @discardableResult
    private func drawSolidPill(
        text: String,
        fill: VelumLatencyClassifier.SrgbColor,
        minWidth: CGFloat,
        bold: Bool,
        rightEdge: CGFloat
    ) -> NSRect {
        let font = NSFont.monospacedDigitSystemFont(
            ofSize: 11,
            weight: bold ? .bold : .semibold
        )
        let label = NSAttributedString(
            string: text,
            attributes: [
                .font: font,
                .foregroundColor: NSColor.white,
            ]
        )
        let labelSize = label.size()
        let pillHeight: CGFloat = 16.0
        let pillWidth = max(minWidth, ceil(labelSize.width) + 10.0)
        let pillRect = NSRect(
            x: rightEdge - pillWidth,
            y: round(bounds.midY - pillHeight / 2.0),
            width: pillWidth,
            height: pillHeight
        )
        let bgColor = NSColor(srgbRed: fill.red, green: fill.green, blue: fill.blue, alpha: 1.0)
        let path = NSBezierPath(roundedRect: pillRect, xRadius: 3.2, yRadius: 3.2)
        bgColor.setFill()
        path.fill()

        label.draw(
            at: NSPoint(
                x: round(pillRect.midX - labelSize.width / 2.0),
                y: round(pillRect.midY - labelSize.height / 2.0)
            )
        )
        return pillRect
    }
}
#endif
