import Foundation
import Observation

/// Semantic sidebar categories grouping the 7 main-window pages (`V011`).
public enum SidebarCategory: String, CaseIterable, Identifiable, Sendable {
    case monitor = "MONITOR"
    case proxy = "PROXY"
    case system = "SYSTEM"

    public var id: String { rawValue }

    public var sections: [DashboardSection] {
        switch self {
        case .monitor: return [.activity, .traffic]
        case .proxy: return [.policies, .rules]
        case .system: return [.profiles, .modulesAndHosts, .diagnostics]
        }
    }
}

/// Primary navigation sections for the macOS `Velum` console (`Cmd+1..7`, standalone `Cmd+D`
/// Dashboard window, and separate `Cmd+,` Settings window) (`V001`, `V008`, `V011`).
public enum DashboardSection: String, CaseIterable, Identifiable, Sendable {
    case activity = "Activity"
    case requests = "Requests"
    case traffic = "Traffic"
    case policies = "Policies"
    case rules = "Rules"
    case profiles = "Profiles"
    case modulesAndHosts = "Modules & Hosts"
    case diagnostics = "Diagnostics"
    case settings = "Settings"

    /// Static compatibility aliases preserving pre-V011 call sites and XCTests.
    public static let console: Self = .activity
    public static let processes: Self = .traffic
    public static let profilesAndModules: Self = .profiles
    public static let dnsAndLogs: Self = .diagnostics

    public var id: String { rawValue }

    /// Seven single-purpose operational sections rendered across the 3 sidebar groups (`Cmd+1..7`).
    public static var primarySidebarSections: [DashboardSection] {
        [
            .activity, .traffic,
            .policies, .rules,
            .profiles, .modulesAndHosts, .diagnostics,
        ]
    }

    public var category: SidebarCategory? {
        switch self {
        case .activity, .traffic: return .monitor
        case .policies, .rules: return .proxy
        case .profiles, .modulesAndHosts, .diagnostics: return .system
        case .requests, .settings: return nil
        }
    }

    public var symbolName: String {
        switch self {
        case .activity: return "gauge.with.dots.needle.33percent"
        case .requests: return "list.bullet.rectangle"
        case .traffic: return "chart.bar.xaxis"
        case .policies: return "arrow.triangle.branch"
        case .rules: return "checklist"
        case .profiles: return "doc.text"
        case .modulesAndHosts: return "puzzlepiece.extension"
        case .diagnostics: return "stethoscope"
        case .settings: return "gearshape"
        }
    }

    public var shortcutKey: Character {
        switch self {
        case .activity: return "1"
        case .traffic: return "2"
        case .policies: return "3"
        case .rules: return "4"
        case .profiles: return "5"
        case .modulesAndHosts: return "6"
        case .diagnostics: return "7"
        case .requests: return "d"
        case .settings: return ","
        }
    }
}

/// Sub-sections inside `Rules` (`Cmd+5`, `V011`).
public enum RulesSubSection: String, CaseIterable, Identifiable, Sendable {
    case rules = "Rules"
    case resources = "External Resources"
    case tempRules = "Temporary Rules"

    public var id: String { rawValue }
}

/// Sub-tabs inside `Profiles & Modules` (`Cmd+6`).
public enum ProfilesModulesTab: String, CaseIterable, Identifiable, Sendable {
    case profiles = "Profiles"
    case rawConf = "Raw .conf"
    case modules = "Modules"

    public var id: String { rawValue }
}

/// Sub-tabs inside `DNS & Logs` (`Cmd+7`).
public enum DnsLogsTab: String, CaseIterable, Identifiable, Sendable {
    case logbook = "Logbook"
    case dnsAndFakeIp = "DNS & Fake-IP"

    public var id: String { rawValue }
}

/// Sub-tabs inside `Settings` (`Cmd+,`, `V010`, `V011`).
public enum SettingsSectionTab: String, CaseIterable, Identifiable, Sendable {
    case general = "General"
    case accessPorts = "Listeners & Bypass"
    case virtualInterface = "Virtual Interface"
    case dnsHosts = "DNS & Policy"
    case appearance = "Appearance"

    /// Compatibility aliases for callers referencing pre-V011 tab names.
    public static var policyTesting: SettingsSectionTab { .dnsHosts }
    public static var telegramCli: SettingsSectionTab { .accessPorts }
    public static var diagnostics: SettingsSectionTab { .appearance }

    public var id: String { rawValue }

    public var symbolName: String {
        switch self {
        case .general: return "gearshape"
        case .accessPorts: return "network"
        case .virtualInterface: return "shield.lefthalf.filled"
        case .dnsHosts: return "globe"
        case .appearance: return "paintbrush"
        }
    }
}

/// Pre-populated rule draft triggered from `Requests`, `Processes`, or `Rules` context menus so
/// users can create or edit permanent CST `[Rule]` lines or ephemeral temporary rules (`V008`,
/// `V010`).
public struct RuleCreationSeed: Equatable, Identifiable, Sendable {
    public let id: UUID
    public var kind: RuleKind
    public var pattern: String
    public var suggestedPolicy: String
    public var noResolve: Bool
    public var temporary: Bool
    public var editingCstIndex: Int?
    public var rawRuleLine: String?
    public var preMatching: Bool
    public var dnsFailed: Bool
    public var contextHost: String?
    public var contextProcessName: String?

    public init(
        id: UUID = UUID(),
        kind: RuleKind = .domainSuffix,
        pattern: String = "",
        suggestedPolicy: String = "DIRECT",
        noResolve: Bool = false,
        temporary: Bool = false,
        editingCstIndex: Int? = nil,
        rawRuleLine: String? = nil,
        preMatching: Bool = false,
        dnsFailed: Bool = false,
        contextHost: String? = nil,
        contextProcessName: String? = nil
    ) {
        self.id = id
        self.kind = kind
        self.pattern = pattern
        self.suggestedPolicy = suggestedPolicy
        self.noResolve = noResolve
        self.temporary = temporary
        self.editingCstIndex = editingCstIndex
        self.rawRuleLine = rawRuleLine
        self.preMatching = preMatching
        self.dnsFailed = dnsFailed
        self.contextHost = contextHost
        self.contextProcessName = contextProcessName
    }
}

/// Shared navigation coordinator linking the macOS menu bar, `Cmd+1..7` sidebar, `Cmd+K` quick
/// command palette, `Requests`, `Processes`, `Rules`, and `Settings` (`V001`, `V008`).
@MainActor
@Observable
public final class VelumNavigationState {
    public var selectedSection: DashboardSection
    public var rulesSubSection: RulesSubSection = .rules
    public var profilesModulesTab: ProfilesModulesTab = .profiles
    public var dnsLogsTab: DnsLogsTab = .logbook
    public var settingsTab: SettingsSectionTab = .general
    public var requestsClientFilter: String? = nil
    public var selectedProcessName: String? = nil
    public var rawEditorTargetLine: Int? = nil
    public var isCommandPalettePresented: Bool = false
    public var searchFocusGeneration: UInt64 = 0
    public var pendingRuleSeed: RuleCreationSeed? = nil
    /// Hook wired by `VelumAppRuntime` on macOS so `openSettings(_:)` opens the dedicated native
    /// `Velum Settings` window instead of switching the main window sidebar (`V011`).
    public var onRequestOpenSettingsWindow: (() -> Void)? = nil
    /// Hook wired by `VelumAppRuntime` on macOS so `openRequests(client:)` opens the standalone
    /// `Velum Dashboard` (`Cmd+D`) window without mutating the main window's active section
    /// (`V011`).
    public var onRequestOpenDashboardWindow: ((String?) -> Void)? = nil

    public init(selectedSection: DashboardSection = .activity) {
        self.selectedSection = selectedSection
    }

    public func openConsole() {
        selectedSection = .activity
    }

    public func openPolicies() {
        selectedSection = .policies
    }

    public func openRequests(client: String? = nil) {
        requestsClientFilter = client
        if let onRequestOpenDashboardWindow {
            onRequestOpenDashboardWindow(client)
        } else {
            selectedSection = .requests
        }
    }

    public func openProcess(_ name: String? = nil) {
        if let name {
            selectedProcessName = name
        }
        selectedSection = .traffic
    }

    public func openRules(seed: RuleCreationSeed? = nil) {
        rulesSubSection = .rules
        selectedSection = .rules
        if let seed {
            pendingRuleSeed = seed
        }
    }

    public func openExternalResources() {
        rulesSubSection = .resources
        selectedSection = .rules
    }

    public func presentRuleCreator(_ seed: RuleCreationSeed) {
        pendingRuleSeed = seed
    }

    public func openProfiles() {
        profilesModulesTab = .profiles
        selectedSection = .profiles
    }

    public func openRawConf(line: Int? = nil) {
        rawEditorTargetLine = line
        profilesModulesTab = .rawConf
        selectedSection = .profiles
    }

    public func openModules() {
        profilesModulesTab = .modules
        selectedSection = .modulesAndHosts
    }

    public func openLogs() {
        dnsLogsTab = .logbook
        selectedSection = .diagnostics
    }

    public func openDns() {
        dnsLogsTab = .dnsAndFakeIp
        selectedSection = .diagnostics
    }

    public func openSettings(_ tab: SettingsSectionTab = .general) {
        settingsTab = tab
        if let onRequestOpenSettingsWindow {
            onRequestOpenSettingsWindow()
        } else {
            selectedSection = .settings
        }
    }

    public func focusActiveSearch() {
        searchFocusGeneration &+= 1
    }

    public func toggleCommandPalette() {
        isCommandPalettePresented.toggle()
    }
}
