#if canImport(SwiftUI)
import SwiftUI

/// Compatibility wrapper forwarding legacy `MoreHubView` callers to `SettingsDashboardView`
/// (`V008`).
public struct MoreHubView: View {
    @Bindable public var store: VelumStore
    @Bindable public var navigation: VelumNavigationState

    public init(store: VelumStore, navigation: VelumNavigationState) {
        self.store = store
        self.navigation = navigation
    }

    public var body: some View {
        SettingsDashboardView(store: store, navigation: navigation)
    }
}
#endif
