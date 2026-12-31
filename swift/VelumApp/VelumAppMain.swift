#if os(macOS)
import SharedUI
import SwiftUI
import VelumMac

/// Entry point for `Velum.app` on macOS wiring `MenuBarExtra` and the 6-page `Velum Dashboard`
/// window (`Cmd+D`) to a shared `@MainActor VelumStore` (V001).
@main
struct VelumMacApplication: App {
    @State private var store: VelumStore
    @Environment(\.openWindow) private var openWindow

    init() {
        // Start polling at launch so boot-time LockdownHold updates the menu bar shield before
        // the user ever opens the popover (V001).
        let initialStore = VelumStore()
        _store = State(initialValue: initialStore)
        Task { @MainActor in
            initialStore.startPolling()
        }
    }

    var body: some Scene {
        MenuBarExtra("Velum", systemImage: menuBarSymbolName) {
            MenuBarPopoverView(store: store) {
                openWindow(id: "dashboard")
                NSApp.activate(ignoringOtherApps: true)
            }
        }
        .menuBarExtraStyle(.window)

        Window("Velum Dashboard", id: "dashboard") {
            VelumDashboardView(store: store)
        }
        .defaultSize(width: 1120, height: 720)
        .commands {
            CommandGroup(after: .windowList) {
                Button("Open Velum Dashboard") {
                    openWindow(id: "dashboard")
                    NSApp.activate(ignoringOtherApps: true)
                }
                .keyboardShortcut("d", modifiers: .command)
            }
        }
    }

    private var menuBarSymbolName: String {
        switch store.effectiveLockdownState {
        case .disarmed: return "shield"
        case .armedLockdown: return "lock.shield.fill"
        case .lockdownHold: return "exclamationmark.shield.fill"
        case .armedFailOpen: return "shield.lefthalf.filled"
        case .captivePortalBypass: return "wifi.exclamationmark"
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
