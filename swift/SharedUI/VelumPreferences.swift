import Foundation
import Observation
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

/// Machine-local UI preferences shared by `More -> Appearance`, `More -> Module`,
/// `StatusBarController`, and `VelumAppDelegate` (V001).
@MainActor
@Observable
public final class VelumPreferences {
    public static let shared = VelumPreferences()

    private static let themeKey = "velum.appearance.theme"
    private static let showSpeedKey = "velum.menubar.showSpeed"
    private static let showOutboundModeKey = "velum.menubar.showOutboundMode"
    private static let grayOutInactiveKey = "velum.menubar.grayOutInactive"
    private static let showConnectivityQualityKey = "velum.menubar.showConnectivityQuality"
    private static let showModulesMenuKey = "velum.menubar.showModulesMenu"
    private static let dockPolicyKey = "velum.window.dockPolicy"
    private static let showMainWindowOnLaunchKey = "velum.window.showOnLaunch"

    public var themeMode: VelumThemeMode {
        didSet {
            UserDefaults.standard.set(themeMode.rawValue, forKey: Self.themeKey)
            applyAppearance()
        }
    }

    public var showSpeedInMenuBar: Bool {
        didSet {
            UserDefaults.standard.set(showSpeedInMenuBar, forKey: Self.showSpeedKey)
        }
    }

    public var menuBarDisplayMode: VelumMenuBarDisplayMode {
        get { showSpeedInMenuBar ? .iconAndSpeed : .iconOnly }
        set { showSpeedInMenuBar = (newValue == .iconAndSpeed) }
    }

    public var showOutboundModeInMenuBar: Bool {
        didSet {
            UserDefaults.standard.set(showOutboundModeInMenuBar, forKey: Self.showOutboundModeKey)
        }
    }

    public var grayOutWhenInactive: Bool {
        didSet {
            UserDefaults.standard.set(grayOutWhenInactive, forKey: Self.grayOutInactiveKey)
        }
    }

    public var showConnectivityQualityInMenu: Bool {
        didSet {
            UserDefaults.standard.set(
                showConnectivityQualityInMenu,
                forKey: Self.showConnectivityQualityKey
            )
        }
    }

    public var showModulesMenuInMenuBar: Bool {
        didSet {
            UserDefaults.standard.set(showModulesMenuInMenuBar, forKey: Self.showModulesMenuKey)
        }
    }

    public var dockIconPolicy: VelumDockIconPolicy {
        didSet {
            UserDefaults.standard.set(dockIconPolicy.rawValue, forKey: Self.dockPolicyKey)
            onDockPolicyChanged?(dockIconPolicy)
        }
    }

    public var showMainWindowOnLaunch: Bool {
        didSet {
            UserDefaults.standard.set(
                showMainWindowOnLaunch,
                forKey: Self.showMainWindowOnLaunchKey
            )
        }
    }

    /// Optional callback registered by `VelumAppRuntime` so changing `dockIconPolicy` updates
    /// `NSApp.setActivationPolicy` immediately.
    public var onDockPolicyChanged: ((VelumDockIconPolicy) -> Void)?

    public init(defaults: UserDefaults = .standard) {
        let rawTheme = defaults.string(forKey: Self.themeKey) ?? VelumThemeMode.auto.rawValue
        self.themeMode = VelumThemeMode(rawValue: rawTheme) ?? .auto

        if defaults.object(forKey: Self.showSpeedKey) == nil {
            self.showSpeedInMenuBar = true
        } else {
            self.showSpeedInMenuBar = defaults.bool(forKey: Self.showSpeedKey)
        }

        self.showOutboundModeInMenuBar = defaults.bool(forKey: Self.showOutboundModeKey)
        self.grayOutWhenInactive = defaults.bool(forKey: Self.grayOutInactiveKey)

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
    }

    /// Applies the persisted light, dark, or system theme directly to `NSApp.appearance`.
    public func applyAppearance() {
        #if os(macOS)
        guard let app = NSApp else { return }
        switch themeMode {
        case .auto:
            app.appearance = nil
        case .light:
            app.appearance = NSAppearance(named: .aqua)
        case .dark:
            app.appearance = NSAppearance(named: .darkAqua)
        }
        #endif
    }
}
