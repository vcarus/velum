#if os(macOS)
import AppKit
import SharedUI
import SwiftUI
import VelumMac

/// Shared application runtime bridging `VelumAppDelegate` (`NSStatusItem` + `NSMenu`), Dock
/// activation policy, theme appearance, and the SwiftUI `Window("Velum", id: "main")` scene (V001).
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
        self.store = VelumStore()
        self.navigation = VelumNavigationState(selectedSection: .activity)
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
        if let existing = NSApp.windows.first(where: {
            isMainDashboardWindow($0) && ($0.isVisible || $0.isMiniaturized)
        }) {
            if existing.isMiniaturized {
                existing.deminiaturize(nil)
            }
            existing.makeKeyAndOrderFront(nil)
            return
        }
        if let openMainWindowAction {
            openMainWindowAction()
            NSApp.activate(ignoringOtherApps: true)
            return
        }
        if let fallbackWindow {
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
        window.setContentSize(NSSize(width: 1120, height: 720))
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
        syncDockIconPolicy()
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
        navigation.openMore(.module)
        showMainWindow()
    }
}

/// AppKit application delegate hosting the native `NSStatusItem` + `NSMenu` `StatusBarController`,
/// restoring persisted theme and Dock activation policy, and starting daemon polling on launch so
/// boot-time `LockdownHold` updates the status icon immediately (V001).
@MainActor
final class VelumAppDelegate: NSObject, NSApplicationDelegate {
    private var statusBarController: StatusBarController?

    func applicationDidFinishLaunching(_ notification: Notification) {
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
            onOpenModules: { runtime.openModulesManager() }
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
                runtime.syncDockIconPolicy()
            }
    }
}

/// Entry point for `Velum.app` on macOS wiring native AppKit `StatusBarController` (`NSStatusItem`
/// + `NSMenu`) and the 7-section `Velum` main window (`Cmd+M` / `Cmd+D`) to one shared
/// `@MainActor VelumStore` (V001).
@main
struct VelumMacApplication: App {
    @NSApplicationDelegateAdaptor(VelumAppDelegate.self) private var appDelegate

    var body: some Scene {
        Window("Velum", id: "main") {
            MainWindowRootView(runtime: VelumAppRuntime.shared)
        }
        .defaultSize(width: 1120, height: 720)
        .commands {
            CommandGroup(after: .windowList) {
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
