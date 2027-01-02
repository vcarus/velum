import Foundation
import Observation

/// Primary navigation sections for the macOS `Velum` console (`Cmd+1..7` plus `Cmd+,` Settings)
/// (`V001`, `V008`).
public enum DashboardSection: String, CaseIterable, Identifiable, Sendable {
    case console = "Console"
    case policies = "Policies"
    case requests = "Requests"
    case processes = "Processes"
    case rules = "Rules"
    case profilesAndModules = "Profiles & Modules"
    case dnsAndLogs = "DNS & Logs"
    case settings = "Settings"

    public var id: String { rawValue }

    /// Seven operational sections rendered in the top/main sidebar list (`Cmd+1..7`).
    public static var primarySidebarSections: [DashboardSection] {
        [.console, .policies, .requests, .processes, .rules, .profilesAndModules, .dnsAndLogs]
    }

    public var symbolName: String {
        switch self {
        case .console: return "gauge.with.dots.needle.33percent"
        case .policies: return "arrow.triangle.branch"
        case .requests: return "list.bullet.rectangle"
        case .processes: return "app.badge.checkmark"
        case .rules: return "checklist"
        case .profilesAndModules: return "doc.badge.gearshape"
        case .dnsAndLogs: return "waveform.and.magnifyingglass"
        case .settings: return "gearshape"
        }
    }

    public var shortcutKey: Character {
        switch self {
        case .console: return "1"
        case .policies: return "2"
        case .requests: return "3"
        case .processes: return "4"
        case .rules: return "5"
        case .profilesAndModules: return "6"
        case .dnsAndLogs: return "7"
        case .settings: return ","
        }
    }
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

/// Sub-tabs inside `Settings` (`Cmd+,`).
public enum SettingsSectionTab: String, CaseIterable, Identifiable, Sendable {
    case general = "General"
    case accessPorts = "Access & Ports"
    case appearance = "Appearance"
    case telegramCli = "Telegram & CLI"
    case diagnostics = "Diagnostics"

    public var id: String { rawValue }

    public var symbolName: String {
        switch self {
        case .general: return "network"
        case .accessPorts: return "point.3.connected.trianglepath.dotted"
        case .appearance: return "paintbrush"
        case .telegramCli: return "paperplane"
        case .diagnostics: return "stethoscope"
        }
    }
}

/// Pre-populated rule draft triggered from `Requests`, `Processes`, or `Rules` context menus so
/// users can create permanent CST `[Rule]` lines or ephemeral temporary rules in one click (`V008`).
public struct RuleCreationSeed: Equatable, Identifiable, Sendable {
    public let id: UUID
    public var kind: RuleKind
    public var pattern: String
    public var suggestedPolicy: String
    public var noResolve: Bool
    public var temporary: Bool

    public init(
        id: UUID = UUID(),
        kind: RuleKind = .domainSuffix,
        pattern: String = "",
        suggestedPolicy: String = "DIRECT",
        noResolve: Bool = false,
        temporary: Bool = false
    ) {
        self.id = id
        self.kind = kind
        self.pattern = pattern
        self.suggestedPolicy = suggestedPolicy
        self.noResolve = noResolve
        self.temporary = temporary
    }
}

/// Shared navigation coordinator linking the macOS menu bar, `Cmd+1..7` sidebar, `Cmd+K` quick
/// command palette, `Requests`, `Processes`, `Rules`, and `Settings` (`V001`, `V008`).
@MainActor
@Observable
public final class VelumNavigationState {
    public var selectedSection: DashboardSection
    public var profilesModulesTab: ProfilesModulesTab = .profiles
    public var dnsLogsTab: DnsLogsTab = .logbook
    public var settingsTab: SettingsSectionTab = .general
    public var requestsClientFilter: String? = nil
    public var selectedProcessName: String? = nil
    public var rawEditorTargetLine: Int? = nil
    public var isCommandPalettePresented: Bool = false
    public var searchFocusGeneration: UInt64 = 0
    public var pendingRuleSeed: RuleCreationSeed? = nil

    public init(selectedSection: DashboardSection = .console) {
        self.selectedSection = selectedSection
    }

    public func openConsole() {
        selectedSection = .console
    }

    public func openPolicies() {
        selectedSection = .policies
    }

    public func openRequests(client: String? = nil) {
        requestsClientFilter = client
        selectedSection = .requests
    }

    public func openProcess(_ name: String? = nil) {
        if let name {
            selectedProcessName = name
        }
        selectedSection = .processes
    }

    public func openRules(seed: RuleCreationSeed? = nil) {
        selectedSection = .rules
        if let seed {
            pendingRuleSeed = seed
        }
    }

    public func presentRuleCreator(_ seed: RuleCreationSeed) {
        pendingRuleSeed = seed
    }

    public func openProfiles() {
        profilesModulesTab = .profiles
        selectedSection = .profilesAndModules
    }

    public func openRawConf(line: Int? = nil) {
        rawEditorTargetLine = line
        profilesModulesTab = .rawConf
        selectedSection = .profilesAndModules
    }

    public func openModules() {
        profilesModulesTab = .modules
        selectedSection = .profilesAndModules
    }

    public func openLogs() {
        dnsLogsTab = .logbook
        selectedSection = .dnsAndLogs
    }

    public func openDns() {
        dnsLogsTab = .dnsAndFakeIp
        selectedSection = .dnsAndLogs
    }

    public func openSettings(_ tab: SettingsSectionTab = .general) {
        settingsTab = tab
        selectedSection = .settings
    }

    public func focusActiveSearch() {
        searchFocusGeneration &+= 1
    }

    public func toggleCommandPalette() {
        isCommandPalettePresented.toggle()
    }
}
