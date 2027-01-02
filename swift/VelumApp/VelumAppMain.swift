#if os(macOS)
import AppKit
import SharedUI
import SwiftUI
import VelumMac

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
    private var windowCloseObserver: NSObjectProtocol?

    private init() {
        MacNativeComponentsRegistrar.registerAll()
        self.store = VelumStore()
        self.navigation = VelumNavigationState(selectedSection: .console)
        self.preferences = VelumPreferences.shared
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
    }

    private func isMainDashboardWindow(_ window: NSWindow) -> Bool {
        window.identifier?.rawValue == "main" || window.title == "Velum"
    }

    func configureMainWindowChrome(_ window: NSWindow) {
        window.minSize = NSSize(width: 1040, height: 680)
        window.titlebarSeparatorStyle = .line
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

    func syncDockIconPolicy(excluding closing: NSWindow? = nil) {
        guard let app = NSApp else { return }
        let desired: NSApplication.ActivationPolicy
        switch preferences.dockIconPolicy {
        case .always:
            desired = .regular
        case .never:
            desired = .accessory
        case .whenMainWindowOpen:
            desired = hasVisibleMainWindow(excluding: closing) ? .regular : .accessory
        }
        if app.activationPolicy() != desired {
            app.setActivationPolicy(desired)
        }
    }

    private func handleWindowWillClose(_ closing: NSWindow?) {
        store.isMainWindowVisible = hasVisibleMainWindow(excluding: closing)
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
            rootView: VelumDashboardView(store: store, navigation: navigation)
        )
        let window = NSWindow(contentViewController: hosting)
        window.title = "Velum"
        window.identifier = NSUserInterfaceItemIdentifier("main")
        window.setContentSize(NSSize(width: 1140, height: 740))
        configureMainWindowChrome(window)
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
        navigation.openRequests(client: nil)
        showMainWindow()
    }

    func openProcess(_ name: String) {
        navigation.openProcess(name)
        showMainWindow()
    }

    func openModulesManager() {
        navigation.openModules()
        showMainWindow()
    }

    func openSettingsWindow() {
        navigation.openSettings()
        showMainWindow()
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
            onOpenSettings: { runtime.openSettingsWindow() }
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

/// SwiftUI view wrapper capturing `@Environment(\.openWindow)` so menu bar actions can reopen the
/// main `Window("Velum", id: "main")` scene reliably even after the user closes it.
private struct MainWindowRootView: View {
    @Environment(\.openWindow) private var openWindow
    let runtime: VelumAppRuntime

    var body: some View {
        VelumDashboardView(store: runtime.store, navigation: runtime.navigation)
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
            MainWindowRootView(runtime: VelumAppRuntime.shared)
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
                Button("Console") {
                    VelumAppRuntime.shared.openSection(.console)
                }
                .keyboardShortcut("1", modifiers: .command)

                Button("Policies") {
                    VelumAppRuntime.shared.openSection(.policies)
                }
                .keyboardShortcut("2", modifiers: .command)

                Button("Requests") {
                    VelumAppRuntime.shared.openSection(.requests)
                }
                .keyboardShortcut("3", modifiers: .command)

                Button("Processes") {
                    VelumAppRuntime.shared.openSection(.processes)
                }
                .keyboardShortcut("4", modifiers: .command)

                Button("Rules") {
                    VelumAppRuntime.shared.openSection(.rules)
                }
                .keyboardShortcut("5", modifiers: .command)

                Button("Profiles & Modules") {
                    VelumAppRuntime.shared.openSection(.profilesAndModules)
                }
                .keyboardShortcut("6", modifiers: .command)

                Button("DNS & Logs") {
                    VelumAppRuntime.shared.openSection(.dnsAndLogs)
                }
                .keyboardShortcut("7", modifiers: .command)

                Divider()

                Button("Quick Switcher...") {
                    VelumAppRuntime.shared.openCommandPalette()
                }
                .keyboardShortcut("k", modifiers: .command)

                Button("Find / Filter") {
                    VelumAppRuntime.shared.navigation.focusActiveSearch()
                }
                .keyboardShortcut("f", modifiers: .command)

                Button("Reload Profile") {
                    Task { await VelumAppRuntime.shared.store.reloadProfile() }
                }
                .keyboardShortcut("r", modifiers: .command)

                Divider()

                Button("Show Main Window") {
                    VelumAppRuntime.shared.showMainWindow()
                }
                .keyboardShortcut("m", modifiers: .command)

                Button("Requests Inspector...") {
                    VelumAppRuntime.shared.openRequestsInspector()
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
