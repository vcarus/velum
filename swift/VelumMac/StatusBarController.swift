#if os(macOS)
import AppKit
import Observation
import SharedUI
import SwiftUI

/// AppKit `NSStatusItem` + `NSPopover` controller for hosting `MenuBarPopoverView` cleanly in
/// headless/AppDelegate-driven macOS shells alongside SwiftUI `MenuBarExtra` (V001).
@MainActor
public final class StatusBarController: NSObject {
    public let store: VelumStore
    private let statusItem: NSStatusItem
    private let popover: NSPopover
    private let onOpenDashboard: () -> Void

    public init(
        store: VelumStore,
        onOpenDashboard: @escaping () -> Void
    ) {
        self.store = store
        self.onOpenDashboard = onOpenDashboard
        self.statusItem = NSStatusBar.system.statusItem(withLength: NSStatusItem.variableLength)
        self.popover = NSPopover()
        super.init()

        popover.behavior = .transient
        popover.animates = true
        popover.contentViewController = NSHostingController(
            rootView: MenuBarPopoverView(store: store, onOpenDashboard: { [weak self] in
                self?.closePopover()
                onOpenDashboard()
            })
        )

        if let button = statusItem.button {
            button.image = NSImage(
                systemSymbolName: symbolName(for: store.effectiveLockdownState),
                accessibilityDescription: "Velum"
            )
            button.action = #selector(togglePopover(_:))
            button.target = self
        }

        startObservingLockdownState()
    }

    /// Re-registers Observation tracking so live lockdown transitions update the status item icon
    /// immediately without waiting for the user to click the menu bar (V001).
    private func startObservingLockdownState() {
        withObservationTracking {
            _ = store.effectiveLockdownState
        } onChange: { [weak self] in
            Task { @MainActor in
                self?.refreshStatusIcon()
                self?.startObservingLockdownState()
            }
        }
    }

    /// Updates the menu bar icon to reflect live lockdown and Enhanced Mode state.
    public func refreshStatusIcon() {
        statusItem.button?.image = NSImage(
            systemSymbolName: symbolName(for: store.effectiveLockdownState),
            accessibilityDescription: "Velum"
        )
    }

    @objc
    public func togglePopover(_ sender: Any?) {
        if popover.isShown {
            closePopover()
        } else if let button = statusItem.button {
            refreshStatusIcon()
            popover.show(relativeTo: button.bounds, of: button, preferredEdge: .minY)
        }
    }

    public func closePopover() {
        popover.performClose(nil)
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
}
#endif
