#if canImport(SwiftUI)
import SwiftUI

/// Compatibility wrapper forwarding legacy `LogsDashboardView` callers to `DnsLogsDashboardView`
/// on the `Logbook` tab (`V008`).
public struct LogsDashboardView: View {
    @Bindable public var store: VelumStore
    @State private var navigation: VelumNavigationState

    public init(store: VelumStore) {
        self.store = store
        let nav = VelumNavigationState(selectedSection: .dnsAndLogs)
        nav.dnsLogsTab = .logbook
        self._navigation = State(initialValue: nav)
    }

    public var body: some View {
        DnsLogsDashboardView(store: store, navigation: navigation)
    }
}
#endif
