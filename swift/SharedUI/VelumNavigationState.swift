#if canImport(SwiftUI)
import Foundation
import Observation

/// Seven-section grouped sidebar destinations for the macOS `Velum` main window (V001).
public enum DashboardSection: String, CaseIterable, Identifiable, Sendable {
    case activity = "Activity"
    case overview = "Overview"
    case requests = "Requests"
    case process = "Process"
    case policy = "Policy"
    case rule = "Rule"
    case more = "More"

    public var id: String { rawValue }

    public var symbolName: String {
        switch self {
        case .activity: return "waveform.path.ecg"
        case .overview: return "square.grid.2x2"
        case .requests: return "list.bullet.rectangle"
        case .process: return "terminal"
        case .policy: return "arrow.triangle.branch"
        case .rule: return "checklist"
        case .more: return "slider.horizontal.3"
        }
    }
}

/// Seven focused subpages hosted inside the `More` hub (V001).
public enum MoreDestination: String, CaseIterable, Identifiable, Sendable {
    case profile = "Profile"
    case module = "Module"
    case dnsFakeIp = "DNS"
    case engineSettings = "Settings"
    case appearance = "Appearance"
    case telegramCli = "Telegram & CLI"
    case logbook = "Logbook"

    public var id: String { rawValue }

    public var symbolName: String {
        switch self {
        case .profile: return "doc.text"
        case .module: return "puzzlepiece.extension"
        case .dnsFakeIp: return "network"
        case .engineSettings: return "gearshape"
        case .appearance: return "paintbrush"
        case .telegramCli: return "paperplane"
        case .logbook: return "text.alignleft"
        }
    }

    public var subtitle: String {
        switch self {
        case .profile: return "Profile storage, switching, URL install, and raw editor"
        case .module: return "Installed .sgmodule overlays and menu bar shortcut"
        case .dnsFakeIp: return "Upstream DNS, local [Host] mappings, and Fake-IP tools"
        case .engineSettings: return "Network, GeoIP, ports, log level, and advanced options"
        case .appearance: return "Color theme, menu bar icon, window, and Dock behavior"
        case .telegramCli: return "Local MTProto deep links, QR code, shell export"
        case .logbook: return "Redacted daemon logs and diagnostics export"
        }
    }
}

/// Shared navigation coordinator linking the macOS menu bar, main sidebar, `Process`, `Requests`,
/// and `More` subpages (V001).
@MainActor
@Observable
public final class VelumNavigationState {
    public var selectedSection: DashboardSection = .activity
    public var moreDestination: MoreDestination? = nil
    public var requestsClientFilter: String? = nil
    public var selectedProcessName: String? = nil

    public init(selectedSection: DashboardSection = .activity) {
        self.selectedSection = selectedSection
    }

    public func openRequests(client: String? = nil) {
        requestsClientFilter = client
        selectedSection = .requests
    }

    public func openProcess(_ name: String? = nil) {
        if let name {
            selectedProcessName = name
        }
        selectedSection = .process
    }

    public func openMore(_ destination: MoreDestination? = nil) {
        moreDestination = destination
        selectedSection = .more
    }
}
#endif
