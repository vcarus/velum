#if canImport(SwiftUI)
import SwiftUI

/// Legacy tab enum retained for source compatibility with Milestone 3 callers (`V001`, `V008`).
public enum ConfigurationTab: String, CaseIterable, Identifiable, Sendable {
    case profiles = "Profiles"
    case generalAndDns = "General & DNS"
    case proxiesAndGroups = "Proxies & Groups"
    case rulesAndResources = "Rules & Resources"
    case rawConf = "Raw .conf"

    public var id: String { rawValue }
}

/// Compatibility wrapper forwarding legacy `ConfigurationDashboardView` callers to the unified
/// `ProfilesModulesDashboardView` (`V008`).
public struct ConfigurationDashboardView: View {
    @Bindable public var store: VelumStore
    @State private var navigation = VelumNavigationState(selectedSection: .profilesAndModules)

    public init(store: VelumStore) {
        self.store = store
    }

    public var body: some View {
        ProfilesModulesDashboardView(store: store, navigation: navigation)
    }
}
#endif
