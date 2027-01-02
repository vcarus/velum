#if canImport(SwiftUI)
import SwiftUI

/// Compatibility wrapper forwarding legacy `ActivityTelemetryView` callers to the unified
/// `ConsoleDashboardView` (`V008`).
public struct ActivityTelemetryView: View {
    @Bindable public var store: VelumStore
    @State private var navigation = VelumNavigationState(selectedSection: .console)

    public init(store: VelumStore) {
        self.store = store
    }

    public var body: some View {
        ConsoleDashboardView(store: store, navigation: navigation)
    }
}
#endif
