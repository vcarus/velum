#if os(macOS)
import AppKit
import SharedUI
import SwiftUI
import VelumMac

/// Shared application runtime bridging `VelumAppDelegate` (`NSStatusItem` + `NSMenu`) and the
/// SwiftUI `Window("Velum", id: "main")` scene (V001).
@MainActor
final class VelumAppRuntime {
    static let shared = VelumAppRuntime()

    let store: VelumStore
    let navigation: VelumNavigationState
    var openMainWindowAction: (() -> Void)?
    private var fallbackWindow: NSWindow?

    private init() {
        self.store = VelumStore()
        self.navigation = VelumNavigationState(selectedSection: .activity)
    }

    func showMainWindow() {
        NSApp.activate(ignoringOtherApps: true)
        if let existing = NSApp.windows.first(where: {
            ($0.identifier?.rawValue == "main" || $0.title == "Velum")
                && ($0.isVisible || $0.isMiniaturized)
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

/// AppKit application delegate hosting the native `NSStatusItem` + `NSMenu` `StatusBarController`
/// and starting daemon polling on launch so boot-time `LockdownHold` updates the status icon
/// immediately (V001).
@MainActor
final class VelumAppDelegate: NSObject, NSApplicationDelegate {
    private var statusBarController: StatusBarController?

    func applicationDidFinishLaunching(_ notification: Notification) {
        let runtime = VelumAppRuntime.shared
        runtime.store.startPolling()
        statusBarController = StatusBarController(
            store: runtime.store,
            onShowMainWindow: { runtime.showMainWindow() },
            onOpenRequests: { runtime.openRequestsInspector() },
            onOpenProcess: { name in runtime.openProcess(name) },
            onOpenModules: { runtime.openModulesManager() }
        )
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
