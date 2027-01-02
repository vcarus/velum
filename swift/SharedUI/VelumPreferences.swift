import Foundation
import Observation
import SwiftUI
#if os(macOS)
import AppKit
#endif

/// Color theme preference persisted in `UserDefaults` under `"velum.appearance.theme"`.
public enum VelumThemeMode: String, CaseIterable, Identifiable, Sendable {
    case auto = "auto"
    case light = "light"
    case dark = "dark"

    public var id: String { rawValue }

    public var displayLabel: String {
        switch self {
        case .auto: return "System (Auto)"
        case .light: return "Light"
        case .dark: return "Dark"
        }
    }

    /// SwiftUI `ColorScheme` matching this theme (`nil` follows macOS/iOS system appearance).
    public var preferredColorScheme: ColorScheme? {
        switch self {
        case .auto: return nil
        case .light: return .light
        case .dark: return .dark
        }
    }
}

/// Menu bar display mode controlling whether live upload/download speed renders beside the icon.
public enum VelumMenuBarDisplayMode: String, CaseIterable, Identifiable, Sendable {
    case iconAndSpeed = "icon_and_speed"
    case iconOnly = "icon_only"

    public var id: String { rawValue }

    public var displayLabel: String {
        switch self {
        case .iconAndSpeed: return "Icon & Live Speed"
        case .iconOnly: return "Show icon only"
        }
    }
}

/// macOS Dock icon activation policy persisted in `UserDefaults`.
public enum VelumDockIconPolicy: String, CaseIterable, Identifiable, Sendable {
    case whenMainWindowOpen = "when_window_open"
    case always = "always"
    case never = "never"

    public var id: String { rawValue }

    public var displayLabel: String {
        switch self {
        case .whenMainWindowOpen: return "When main window is open"
        case .always: return "Always"
        case .never: return "Never"
        }
    }
}

/// Machine-local UI preferences shared across `Settings`, `StatusBarController`, `Policies`,
/// `Console`, and `VelumAppDelegate` (`V001`, `V008`).
@MainActor
@Observable
public final class VelumPreferences {
    public static let shared = VelumPreferences()

    nonisolated public static let defaultProxyGoodRttMs: UInt64 = 200
    nonisolated public static let defaultProxyWarnRttMs: UInt64 = 500
    nonisolated public static let connectivityGoodRttMs: UInt64 = 35
    nonisolated public static let connectivityWarnRttMs: UInt64 = 150

    private static let themeKey = "velum.appearance.theme"
    private static let showSpeedKey = "velum.menubar.showSpeed"
    private static let showOutboundModeKey = "velum.menubar.showOutboundModeBadge"
    private static let grayOutInactiveKey = "velum.menubar.grayOutInactive"
    private static let showConnectivityQualityKey = "velum.menubar.showConnectivityQuality"
    private static let showModulesMenuKey = "velum.menubar.showModulesMenu"
    private static let dockPolicyKey = "velum.window.dockPolicy"
    private static let showMainWindowOnLaunchKey = "velum.window.showOnLaunch"
    private static let proxyGoodRttKey = "velum.latency.proxyGoodMs"
    private static let proxyWarnRttKey = "velum.latency.proxyWarnMs"

    private let defaults: UserDefaults

    public var themeMode: VelumThemeMode {
        didSet {
            defaults.set(themeMode.rawValue, forKey: Self.themeKey)
            applyAppearance()
        }
    }

    public var showSpeedInMenuBar: Bool {
        didSet {
            defaults.set(showSpeedInMenuBar, forKey: Self.showSpeedKey)
        }
    }

    public var menuBarDisplayMode: VelumMenuBarDisplayMode {
        get { showSpeedInMenuBar ? .iconAndSpeed : .iconOnly }
        set { showSpeedInMenuBar = (newValue == .iconAndSpeed) }
    }

    public var showOutboundModeInMenuBar: Bool {
        didSet {
            defaults.set(showOutboundModeInMenuBar, forKey: Self.showOutboundModeKey)
        }
    }

    public var grayOutWhenInactive: Bool {
        didSet {
            defaults.set(grayOutWhenInactive, forKey: Self.grayOutInactiveKey)
        }
    }

    public var showConnectivityQualityInMenu: Bool {
        didSet {
            defaults.set(
                showConnectivityQualityInMenu,
                forKey: Self.showConnectivityQualityKey
            )
        }
    }

    public var showModulesMenuInMenuBar: Bool {
        didSet {
            defaults.set(showModulesMenuInMenuBar, forKey: Self.showModulesMenuKey)
        }
    }

    public var dockIconPolicy: VelumDockIconPolicy {
        didSet {
            defaults.set(dockIconPolicy.rawValue, forKey: Self.dockPolicyKey)
            onDockPolicyChanged?(dockIconPolicy)
        }
    }

    public var showMainWindowOnLaunch: Bool {
        didSet {
            defaults.set(
                showMainWindowOnLaunch,
                forKey: Self.showMainWindowOnLaunchKey
            )
        }
    }

    /// Upper exclusive bound in milliseconds for Green proxy benchmark badges (`< proxyGoodRttMs`).
    public var proxyGoodRttMs: UInt64 {
        didSet {
            let clamped = min(max(proxyGoodRttMs, 50), 1_500)
            if proxyGoodRttMs != clamped {
                proxyGoodRttMs = clamped
                return
            }
            defaults.set(Int(proxyGoodRttMs), forKey: Self.proxyGoodRttKey)
            if proxyWarnRttMs < proxyGoodRttMs + 50 {
                proxyWarnRttMs = proxyGoodRttMs + 50
            }
        }
    }

    /// Upper exclusive bound in milliseconds for Amber proxy benchmark badges (`< proxyWarnRttMs`).
    public var proxyWarnRttMs: UInt64 {
        didSet {
            let floorValue = max(proxyGoodRttMs + 50, 100)
            let clamped = min(max(proxyWarnRttMs, floorValue), 5_000)
            if proxyWarnRttMs != clamped {
                proxyWarnRttMs = clamped
                return
            }
            defaults.set(Int(proxyWarnRttMs), forKey: Self.proxyWarnRttKey)
        }
    }

    /// Optional callback registered by `VelumAppRuntime` so changing `dockIconPolicy` updates
    /// `NSApp.setActivationPolicy` immediately.
    public var onDockPolicyChanged: ((VelumDockIconPolicy) -> Void)?

    public init(defaults: UserDefaults = .standard) {
        self.defaults = defaults
        let rawTheme = defaults.string(forKey: Self.themeKey) ?? VelumThemeMode.auto.rawValue
        self.themeMode = VelumThemeMode(rawValue: rawTheme) ?? .auto

        if defaults.object(forKey: Self.showSpeedKey) == nil {
            self.showSpeedInMenuBar = true
        } else {
            self.showSpeedInMenuBar = defaults.bool(forKey: Self.showSpeedKey)
        }

        if defaults.object(forKey: Self.showOutboundModeKey) == nil {
            self.showOutboundModeInMenuBar = true
        } else {
            self.showOutboundModeInMenuBar = defaults.bool(forKey: Self.showOutboundModeKey)
        }

        if defaults.object(forKey: Self.grayOutInactiveKey) == nil {
            self.grayOutWhenInactive = true
        } else {
            self.grayOutWhenInactive = defaults.bool(forKey: Self.grayOutInactiveKey)
        }

        if defaults.object(forKey: Self.showConnectivityQualityKey) == nil {
            self.showConnectivityQualityInMenu = true
        } else {
            self.showConnectivityQualityInMenu = defaults.bool(
                forKey: Self.showConnectivityQualityKey
            )
        }

        if defaults.object(forKey: Self.showModulesMenuKey) == nil {
            self.showModulesMenuInMenuBar = true
        } else {
            self.showModulesMenuInMenuBar = defaults.bool(forKey: Self.showModulesMenuKey)
        }

        let rawDock = defaults.string(forKey: Self.dockPolicyKey)
            ?? VelumDockIconPolicy.whenMainWindowOpen.rawValue
        self.dockIconPolicy = VelumDockIconPolicy(rawValue: rawDock) ?? .whenMainWindowOpen

        self.showMainWindowOnLaunch = defaults.bool(forKey: Self.showMainWindowOnLaunchKey)

        let storedGood = defaults.integer(forKey: Self.proxyGoodRttKey)
        let goodValue: UInt64 = storedGood > 0
            ? min(max(UInt64(storedGood), 50), 1_500)
            : Self.defaultProxyGoodRttMs
        self.proxyGoodRttMs = goodValue

        let storedWarn = defaults.integer(forKey: Self.proxyWarnRttKey)
        let warnFloor = max(goodValue + 50, 100)
        let warnValue: UInt64 = storedWarn > 0
            ? min(max(UInt64(storedWarn), warnFloor), 5_000)
            : max(Self.defaultProxyWarnRttMs, warnFloor)
        self.proxyWarnRttMs = warnValue
    }

    public func resetLatencyThresholdsToDefaults() {
        proxyGoodRttMs = Self.defaultProxyGoodRttMs
        proxyWarnRttMs = Self.defaultProxyWarnRttMs
    }

    /// SwiftUI `ColorScheme` override for content windows (`main`, `dashboard`, `settings`) so
    /// `NSHostingController` windows update immediately and open without a Light-to-Dark flash
    /// (`V011`).
    public var preferredColorScheme: ColorScheme? {
        themeMode.preferredColorScheme
    }

    /// Applies the persisted light, dark, or system theme strictly to standard app content windows
    /// while leaving `NSApp.appearance = nil` so macOS status bar items and system-themed `NSMenu`
    /// popups never inherit a mismatched Light appearance over a Dark system menu backdrop (`V011`).
    public func applyAppearance() {
        #if os(macOS)
        guard let app = NSApp else { return }
        app.appearance = nil
        for window in app.windows where Self.isStandardContentWindow(window) {
            applyToWindow(window)
        }
        #endif
    }

    #if os(macOS)
    public func resolvedWindowAppearance() -> NSAppearance? {
        switch themeMode {
        case .auto:
            return nil
        case .light:
            return NSAppearance(named: .aqua)
        case .dark:
            return NSAppearance(named: .darkAqua)
        }
    }

    public func applyToWindow(_ window: NSWindow) {
        let appearance = resolvedWindowAppearance()
        window.appearance = appearance
        window.contentView?.appearance = appearance
    }

    private static func isStandardContentWindow(_ window: NSWindow) -> Bool {
        if let id = window.identifier?.rawValue,
           id == "main" || id.hasPrefix("main-") || id == "dashboard" || id == "settings"
        {
            return true
        }
        return window.title == "Velum" || window.title == "Velum Dashboard"
    }
    #endif
}
