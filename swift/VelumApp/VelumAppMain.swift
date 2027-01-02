#if os(macOS)
import AppKit
import Observation
import SharedUI
import SwiftUI
import VelumMac

/// Native AppKit `.preference` toolbar controller giving `Velum Settings` (`Cmd+,`) authentic
/// macOS System Preferences SF Symbol icon tabs synced two-way with `VelumNavigationState`
/// (`V011`).
@MainActor
private final class SettingsPreferencesToolbarController: NSObject, NSToolbarDelegate {
    private let navigation: VelumNavigationState
    private weak var window: NSWindow?
    let toolbar: NSToolbar

    init(navigation: VelumNavigationState, window: NSWindow) {
        self.navigation = navigation
        self.window = window
        self.toolbar = NSToolbar(identifier: NSToolbar.Identifier("VelumPreferencesToolbar"))
        super.init()
        toolbar.delegate = self
        toolbar.allowsUserCustomization = false
        toolbar.autosavesConfiguration = false
        toolbar.displayMode = .iconAndLabel
        syncToolbarSelection()
        observeSettingsTab()
    }

    private static func identifier(for tab: SettingsSectionTab) -> NSToolbarItem.Identifier {
        NSToolbarItem.Identifier(tab.rawValue)
    }

    private static func tab(for identifier: NSToolbarItem.Identifier) -> SettingsSectionTab? {
        SettingsSectionTab(rawValue: identifier.rawValue)
    }

    func syncToolbarSelection() {
        let current = navigation.settingsTab
        let itemId = Self.identifier(for: current)
        if toolbar.selectedItemIdentifier != itemId {
            toolbar.selectedItemIdentifier = itemId
        }
        window?.title = current.rawValue
    }

    private func observeSettingsTab() {
        withObservationTracking {
            _ = navigation.settingsTab
        } onChange: { [weak self] in
            Task { @MainActor in
                self?.syncToolbarSelection()
                self?.observeSettingsTab()
            }
        }
    }

    private var allIdentifiers: [NSToolbarItem.Identifier] {
        SettingsSectionTab.allCases.map(Self.identifier(for:))
    }

    func toolbarAllowedItemIdentifiers(_ toolbar: NSToolbar) -> [NSToolbarItem.Identifier] {
        allIdentifiers
    }

    func toolbarDefaultItemIdentifiers(_ toolbar: NSToolbar) -> [NSToolbarItem.Identifier] {
        allIdentifiers
    }

    func toolbarSelectableItemIdentifiers(_ toolbar: NSToolbar) -> [NSToolbarItem.Identifier] {
        allIdentifiers
    }

    func toolbar(
        _ toolbar: NSToolbar,
        itemForItemIdentifier itemIdentifier: NSToolbarItem.Identifier,
        willBeInsertedIntoToolbar flag: Bool
    ) -> NSToolbarItem? {
        guard let tab = Self.tab(for: itemIdentifier) else { return nil }
        let item = NSToolbarItem(itemIdentifier: itemIdentifier)
        item.label = tab.rawValue
        item.paletteLabel = tab.rawValue
        item.image = NSImage(
            systemSymbolName: tab.symbolName,
            accessibilityDescription: tab.rawValue
        )
        item.target = self
        item.action = #selector(handleSelectToolbarTab(_:))
        return item
    }

    @objc private func handleSelectToolbarTab(_ sender: NSToolbarItem) {
        guard let tab = Self.tab(for: sender.itemIdentifier) else { return }
        navigation.settingsTab = tab
        window?.title = tab.rawValue
    }
}

/// Shared application runtime bridging `VelumAppDelegate` (`NSStatusItem` + `NSMenu`), Dock
/// activation policy, native AppKit window chrome, and the SwiftUI `Window("Velum", id: "main")`
/// scene (`V001`, `V008`).
@MainActor
final class VelumAppRuntime {
    static let shared = VelumAppRuntime()

    let store: VelumStore
    let navigation: VelumNavigationState
    let preferences: VelumPreferences
    var openMainWindowAction: (() -> Void)?
    private var fallbackWindow: NSWindow?
    private var dashboardWindow: NSWindow?
    private var settingsWindow: NSWindow?
    private var settingsToolbarController: SettingsPreferencesToolbarController?
    private var windowCloseObserver: NSObjectProtocol?
    private var windowOcclusionObserver: NSObjectProtocol?

    private init() {
        MacNativeComponentsRegistrar.registerAll()
        self.store = VelumStore()
        self.navigation = VelumNavigationState(selectedSection: .activity)
        self.preferences = VelumPreferences.shared
        self.navigation.onRequestOpenSettingsWindow = { [weak self] in
            self?.openSettingsWindow()
        }
        self.navigation.onRequestOpenDashboardWindow = { [weak self] client in
            self?.openDashboardWindow(client: client)
        }
        self.preferences.onDockPolicyChanged = { [weak self] _ in
            self?.syncDockIconPolicy()
        }
        self.windowCloseObserver = NotificationCenter.default.addObserver(
            forName: NSWindow.willCloseNotification,
            object: nil,
            queue: .main
        ) { [weak self] notification in
            let closing = notification.object as? NSWindow
            Task { @MainActor [weak self] in
                self?.handleWindowWillClose(closing)
            }
        }
        self.windowOcclusionObserver = NotificationCenter.default.addObserver(
            forName: NSWindow.didChangeOcclusionStateNotification,
            object: nil,
            queue: .main
        ) { [weak self] _ in
            Task { @MainActor [weak self] in
                self?.syncWindowVisibilityFlags()
            }
        }
    }

    private func isMainDashboardWindow(_ window: NSWindow) -> Bool {
        window.identifier?.rawValue == "main" || window.title == "Velum"
    }

    private func isStandaloneDashboardWindow(_ window: NSWindow) -> Bool {
        window.identifier?.rawValue == "dashboard"
    }

    private func isSettingsWindow(_ window: NSWindow) -> Bool {
        window.identifier?.rawValue == "settings"
    }

    func configureMainWindowChrome(_ window: NSWindow) {
        window.minSize = NSSize(width: 1040, height: 680)
        window.titlebarSeparatorStyle = .line
        preferences.applyToWindow(window)
    }

    func configureAllMainWindows() {
        for win in NSApp.windows where isMainDashboardWindow(win) {
            configureMainWindowChrome(win)
        }
    }

    func hasVisibleMainWindow(excluding closing: NSWindow? = nil) -> Bool {
        NSApp.windows.contains { win in
            win !== closing
                && isMainDashboardWindow(win)
                && (win.isVisible || win.isMiniaturized)
        }
    }

    func hasVisibleDashboardWindow(excluding closing: NSWindow? = nil) -> Bool {
        NSApp.windows.contains { win in
            win !== closing
                && isStandaloneDashboardWindow(win)
                && (win.isVisible || win.isMiniaturized)
        }
    }

    func hasVisibleSettingsWindow(excluding closing: NSWindow? = nil) -> Bool {
        NSApp.windows.contains { win in
            win !== closing
                && isSettingsWindow(win)
                && (win.isVisible || win.isMiniaturized)
        }
    }

    func syncWindowVisibilityFlags(excluding closing: NSWindow? = nil) {
        store.isMainWindowVisible = NSApp.windows.contains { win in
            win !== closing
                && isMainDashboardWindow(win)
                && win.isVisible
                && win.occlusionState.contains(.visible)
        }
        store.isDashboardWindowVisible = NSApp.windows.contains { win in
            win !== closing
                && isStandaloneDashboardWindow(win)
                && win.isVisible
                && win.occlusionState.contains(.visible)
        }
        store.isSettingsWindowVisible = NSApp.windows.contains { win in
            win !== closing
                && isSettingsWindow(win)
                && win.isVisible
                && win.occlusionState.contains(.visible)
        }
    }

    func syncDockIconPolicy(excluding closing: NSWindow? = nil) {
        guard let app = NSApp else { return }
        let desired: NSApplication.ActivationPolicy
        switch preferences.dockIconPolicy {
        case .always:
            desired = .regular
        case .never:
            desired = .accessory
        case .whenMainWindowOpen:
            let hasAny =
                hasVisibleMainWindow(excluding: closing)
                || hasVisibleDashboardWindow(excluding: closing)
                || hasVisibleSettingsWindow(excluding: closing)
            desired = hasAny ? .regular : .accessory
        }
        if app.activationPolicy() != desired {
            app.setActivationPolicy(desired)
        }
    }

    private func handleWindowWillClose(_ closing: NSWindow?) {
        syncWindowVisibilityFlags(excluding: closing)
        if preferences.dockIconPolicy == .whenMainWindowOpen {
            syncDockIconPolicy(excluding: closing)
        }
    }

    func showMainWindow() {
        if preferences.dockIconPolicy == .whenMainWindowOpen
            || preferences.dockIconPolicy == .always
        {
            if NSApp.activationPolicy() != .regular {
                NSApp.setActivationPolicy(.regular)
            }
        }
        NSApp.activate(ignoringOtherApps: true)
        store.isMainWindowVisible = true

        if let existing = NSApp.windows.first(where: {
            isMainDashboardWindow($0) && ($0.isVisible || $0.isMiniaturized)
        }) {
            configureMainWindowChrome(existing)
            if existing.isMiniaturized {
                existing.deminiaturize(nil)
            }
            existing.makeKeyAndOrderFront(nil)
            return
        }
        if let openMainWindowAction {
            openMainWindowAction()
            NSApp.activate(ignoringOtherApps: true)
            DispatchQueue.main.async { [weak self] in
                self?.configureAllMainWindows()
            }
            return
        }
        if let fallbackWindow {
            configureMainWindowChrome(fallbackWindow)
            if fallbackWindow.isMiniaturized {
                fallbackWindow.deminiaturize(nil)
            }
            fallbackWindow.makeKeyAndOrderFront(nil)
            return
        }
        let hosting = NSHostingController(
            rootView: MainWindowRootView(runtime: self, preferences: preferences)
        )
        let window = NSWindow(contentViewController: hosting)
        window.title = "Velum"
        window.identifier = NSUserInterfaceItemIdentifier("main")
        window.setContentSize(NSSize(width: 1140, height: 740))
        configureMainWindowChrome(window)
        preferences.applyToWindow(window)
        window.center()
        window.makeKeyAndOrderFront(nil)
        self.fallbackWindow = window
    }

    func hideInitialMainWindowIfNeeded() {
        guard !preferences.showMainWindowOnLaunch else {
            showMainWindow()
            return
        }
        for win in NSApp.windows where isMainDashboardWindow(win) && win.isVisible {
            win.close()
        }
        store.isMainWindowVisible = false
        syncDockIconPolicy()
    }

    func openSection(_ section: DashboardSection) {
        navigation.selectedSection = section
        showMainWindow()
    }

    func openRequestsInspector() {
        openDashboardWindow(client: nil)
    }

    func openDashboardWindow(client: String? = nil) {
        navigation.requestsClientFilter = client
        let wasVisible = dashboardWindow?.isVisible == true
        if !wasVisible {
            store.selectedFlowId = nil
        }
        store.isDashboardWindowVisible = true

        if preferences.dockIconPolicy == .whenMainWindowOpen
            || preferences.dockIconPolicy == .always
        {
            if NSApp.activationPolicy() != .regular {
                NSApp.setActivationPolicy(.regular)
            }
        }
        NSApp.activate(ignoringOtherApps: true)

        if let dashboardWindow {
            preferences.applyToWindow(dashboardWindow)
            if dashboardWindow.isMiniaturized {
                dashboardWindow.deminiaturize(nil)
            }
            dashboardWindow.makeKeyAndOrderFront(nil)
            syncDockIconPolicy()
            return
        }

        let hosting = NSHostingController(
            rootView: StandaloneDashboardRootView(
                store: store,
                navigation: navigation,
                preferences: preferences
            )
        )
        let window = NSWindow(contentViewController: hosting)
        window.title = "Velum Dashboard"
        window.identifier = NSUserInterfaceItemIdentifier("dashboard")
        window.styleMask = [.titled, .closable, .miniaturizable, .resizable]
        window.toolbarStyle = .unifiedCompact
        window.titlebarSeparatorStyle = .line
        window.minSize = NSSize(width: 880, height: 540)
        window.setContentSize(NSSize(width: 1060, height: 680))
        window.isReleasedWhenClosed = false
        preferences.applyToWindow(window)
        window.center()
        window.makeKeyAndOrderFront(nil)
        self.dashboardWindow = window
        syncDockIconPolicy()
    }

    func openProcess(_ name: String) {
        navigation.openProcess(name)
        showMainWindow()
    }

    func openModulesManager() {
        navigation.openModules()
        showMainWindow()
    }

    func openExternalResources() {
        navigation.openExternalResources()
        showMainWindow()
    }

    func openProfiles() {
        navigation.openProfiles()
        showMainWindow()
    }

    func openEditProfileInApp() {
        navigation.openRawConf()
        showMainWindow()
    }

    func openSettingsWindow() {
        if preferences.dockIconPolicy == .whenMainWindowOpen
            || preferences.dockIconPolicy == .always
        {
            if NSApp.activationPolicy() != .regular {
                NSApp.setActivationPolicy(.regular)
            }
        }
        NSApp.activate(ignoringOtherApps: true)
        store.isSettingsWindowVisible = true
        if let settingsWindow {
            preferences.applyToWindow(settingsWindow)
            settingsToolbarController?.syncToolbarSelection()
            if settingsWindow.isMiniaturized {
                settingsWindow.deminiaturize(nil)
            }
            settingsWindow.makeKeyAndOrderFront(nil)
            syncDockIconPolicy()
            return
        }
        let hosting = NSHostingController(
            rootView: SettingsRootView(
                store: store,
                navigation: navigation,
                preferences: preferences
            )
        )
        let window = NSWindow(contentViewController: hosting)
        window.title = navigation.settingsTab.rawValue
        window.identifier = NSUserInterfaceItemIdentifier("settings")
        window.styleMask = [.titled, .closable, .miniaturizable]
        window.toolbarStyle = .preference
        let toolbarController = SettingsPreferencesToolbarController(
            navigation: navigation,
            window: window
        )
        window.toolbar = toolbarController.toolbar
        toolbarController.syncToolbarSelection()
        window.setContentSize(NSSize(width: 680, height: 520))
        window.isReleasedWhenClosed = false
        preferences.applyToWindow(window)
        window.center()
        window.makeKeyAndOrderFront(nil)
        self.settingsToolbarController = toolbarController
        self.settingsWindow = window
        syncDockIconPolicy()
    }

    func openCommandPalette() {
        showMainWindow()
        navigation.toggleCommandPalette()
    }
}

/// AppKit application delegate hosting the native `NSStatusItem` + `NSMenu` `StatusBarController`,
/// registering AppKit UI bridges, restoring persisted theme and Dock policy, and starting daemon
/// polling on launch so boot-time `LockdownHold` updates the status icon immediately (`V001`, `V008`).
@MainActor
final class VelumAppDelegate: NSObject, NSApplicationDelegate {
    private var statusBarController: StatusBarController?

    func applicationDidFinishLaunching(_ notification: Notification) {
        MacNativeComponentsRegistrar.registerAll()
        if let icon = VelumBrandAssets.loadApplicationIcon() {
            NSApplication.shared.applicationIconImage = icon
        }
        let runtime = VelumAppRuntime.shared
        runtime.preferences.applyAppearance()
        runtime.store.startPolling()
        statusBarController = StatusBarController(
            store: runtime.store,
            preferences: runtime.preferences,
            onShowMainWindow: { runtime.showMainWindow() },
            onOpenRequests: { runtime.openRequestsInspector() },
            onOpenProcess: { name in runtime.openProcess(name) },
            onOpenModules: { runtime.openModulesManager() },
            onOpenSettings: { runtime.openSettingsWindow() },
            onOpenExternalResources: { runtime.openExternalResources() },
            onEditProfileInApp: { runtime.openEditProfileInApp() },
            onOpenProfiles: { runtime.openProfiles() }
        )
        DispatchQueue.main.async {
            runtime.hideInitialMainWindowIfNeeded()
        }
    }

    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool {
        false
    }

    func applicationShouldHandleReopen(_ sender: NSApplication, hasVisibleWindows flag: Bool) -> Bool {
        if !flag {
            VelumAppRuntime.shared.showMainWindow()
        }
        return true
    }
}

/// Standalone root wrapper for the `Velum Dashboard` (`Cmd+D`) window hosting live request
/// inspection, window-scoped color scheme syncing, and in-window `RuleEditorSheet` presentation
/// (`V011`).
private struct StandaloneDashboardRootView: View {
    @Bindable var store: VelumStore
    @Bindable var navigation: VelumNavigationState
    @Bindable var preferences: VelumPreferences

    var body: some View {
        VStack(spacing: 0) {
            if let err = store.lastError, !err.isEmpty {
                HStack(spacing: 10) {
                    Image(systemName: "exclamationmark.triangle.fill")
                        .foregroundStyle(.red)
                    Text(err)
                        .font(.caption.weight(.medium))
                        .foregroundStyle(.red)
                        .lineLimit(2)
                    Spacer()
                    Button("Dismiss") { store.dismissError() }
                        .buttonStyle(.bordered)
                        .controlSize(.small)
                        .fixedSize(horizontal: true, vertical: false)
                }
                .padding(.horizontal, 16)
                .padding(.vertical, 8)
                .background(Color.red.opacity(0.12))
                Divider()
            }

            ActivityDashboardView(store: store, navigation: navigation)
                .frame(maxWidth: .infinity, maxHeight: .infinity)
        }
        .preferredColorScheme(preferences.effectiveColorScheme)
        .environment(\.colorScheme, preferences.effectiveColorScheme)
        .sheet(item: $navigation.pendingRuleSeed) { seed in
            RuleEditorSheet(store: store, seed: seed) {
                navigation.pendingRuleSeed = nil
            }
            .velumPresentationAppearance()
        }
        .onAppear {
            store.isDashboardWindowVisible = true
            store.startPolling()
        }
        .onDisappear {
            store.isDashboardWindowVisible = false
        }
    }
}

/// Standalone root wrapper for `Velum Settings` (`Cmd+,`) binding `@Observable`
/// `VelumPreferences.effectiveColorScheme` directly onto the `NSHostingController` root so live
/// theme toggles (including `.light -> .auto`) update Settings immediately without touching
/// `NSApp.appearance` (`V011`).
private struct SettingsRootView: View {
    @Bindable var store: VelumStore
    @Bindable var navigation: VelumNavigationState
    @Bindable var preferences: VelumPreferences

    var body: some View {
        SettingsDashboardView(
            store: store,
            navigation: navigation,
            usesExternalToolbarTabs: true
        )
        .preferredColorScheme(preferences.effectiveColorScheme)
        .environment(\.colorScheme, preferences.effectiveColorScheme)
        .onAppear {
            store.isSettingsWindowVisible = true
            store.startPolling()
        }
        .onDisappear {
            store.isSettingsWindowVisible = false
        }
    }
}

/// SwiftUI view wrapper capturing `@Environment(\.openWindow)` so menu bar actions can reopen the
/// main `Window("Velum", id: "main")` scene reliably even after the user closes it. Applying
/// `.preferredColorScheme` + `.environment(\.colorScheme)` at the root eliminates the initial
/// Light-to-Dark flash and guarantees `.light -> .auto` resets cleanly (`V011`).
private struct MainWindowRootView: View {
    @Environment(\.openWindow) private var openWindow
    let runtime: VelumAppRuntime
    @Bindable var preferences: VelumPreferences

    var body: some View {
        VelumDashboardView(store: runtime.store, navigation: runtime.navigation)
            .preferredColorScheme(preferences.effectiveColorScheme)
            .environment(\.colorScheme, preferences.effectiveColorScheme)
            .onAppear {
                runtime.openMainWindowAction = {
                    openWindow(id: "main")
                }
                runtime.configureAllMainWindows()
                runtime.syncDockIconPolicy()
            }
    }
}

/// Entry point for `Velum.app` on macOS wiring native AppKit `StatusBarController` (`NSStatusItem`
/// + `NSMenu`), compact unified window chrome, and full keyboard command routing (`Cmd+1..7`,
/// `Cmd+K`, `Cmd+F`, `Cmd+R`, `Cmd+,`) to one shared `@MainActor VelumStore` (`V001`, `V008`).
@main
struct VelumMacApplication: App {
    @NSApplicationDelegateAdaptor(VelumAppDelegate.self) private var appDelegate

    var body: some Scene {
        Window("Velum", id: "main") {
            MainWindowRootView(
                runtime: VelumAppRuntime.shared,
                preferences: VelumAppRuntime.shared.preferences
            )
        }
        .windowToolbarStyle(.unifiedCompact(showsTitle: false))
        .defaultSize(width: 1140, height: 740)
        .commands {
            CommandGroup(replacing: .appSettings) {
                Button("Settings...") {
                    VelumAppRuntime.shared.openSettingsWindow()
                }
                .keyboardShortcut(",", modifiers: .command)
            }

            CommandMenu("Navigate") {
                Button("Activity") {
                    VelumAppRuntime.shared.openSection(.activity)
                }
                .keyboardShortcut("1", modifiers: .command)

                Button("Traffic") {
                    VelumAppRuntime.shared.openSection(.traffic)
                }
                .keyboardShortcut("2", modifiers: .command)

                Button("Policies") {
                    VelumAppRuntime.shared.openSection(.policies)
                }
                .keyboardShortcut("3", modifiers: .command)

                Button("Rules") {
                    VelumAppRuntime.shared.openSection(.rules)
                }
                .keyboardShortcut("4", modifiers: .command)

                Button("Profiles") {
                    VelumAppRuntime.shared.openSection(.profiles)
                }
                .keyboardShortcut("5", modifiers: .command)

                Button("Modules & Hosts") {
                    VelumAppRuntime.shared.openSection(.modulesAndHosts)
                }
                .keyboardShortcut("6", modifiers: .command)

                Button("Diagnostics") {
                    VelumAppRuntime.shared.openSection(.diagnostics)
                }
                .keyboardShortcut("7", modifiers: .command)

                Divider()

                Button("Quick Switcher") {
                    VelumAppRuntime.shared.openCommandPalette()
                }
                .keyboardShortcut("k", modifiers: .command)

                Button("Find / Filter") {
                    VelumAppRuntime.shared.navigation.focusActiveSearch()
                }
                .keyboardShortcut("f", modifiers: .command)

                Divider()

                Button("Enhanced Mode") {
                    let store = VelumAppRuntime.shared.store
                    let next = !(store.overview?.enhancedModeEnabled ?? false)
                    Task { await store.setEnhancedMode(next) }
                }
                .keyboardShortcut("e", modifiers: .command)

                Button("Reload Profile") {
                    Task { await VelumAppRuntime.shared.store.reloadProfile() }
                }
                .keyboardShortcut("r", modifiers: .command)

                Button("Restart Engine") {
                    let store = VelumAppRuntime.shared.store
                    Task {
                        await store.refreshExternalResources(name: nil, fetchRemote: true)
                        await store.reloadProfile()
                    }
                }
                .keyboardShortcut("r", modifiers: [.command, .option])
            }

            CommandGroup(replacing: .windowSize) {
                Button("Zoom") {
                    NSApp.keyWindow?.performZoom(nil)
                }
            }

            CommandGroup(after: .windowArrangement) {
                Divider()

                Button("Main Window") {
                    VelumAppRuntime.shared.showMainWindow()
                }
                .keyboardShortcut("m", modifiers: .command)

                Button("Dashboard") {
                    VelumAppRuntime.shared.openDashboardWindow(client: nil)
                }
                .keyboardShortcut("d", modifiers: .command)
            }
        }
    }
}
#else
import Foundation

@main
struct VelumNonMacStub {
    static func main() {
        // Reserved entry stub for non-macOS compilation; iOS and tvOS embed SharedUI and
        // VelumPacketTunnel inside dedicated Xcode app bundles in Milestone 4 (V001).
    }
}
#endif
