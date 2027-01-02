#if canImport(SwiftUI)
import SwiftUI

/// Compatibility wrapper forwarding legacy `DiagnosticsBenchView` callers to `DnsLogsDashboardView`
/// on the `DNS & Fake-IP` tab (`V008`).
public struct DiagnosticsBenchView: View {
    @Bindable public var store: VelumStore
    @State private var navigation: VelumNavigationState

    public init(store: VelumStore) {
        self.store = store
        let nav = VelumNavigationState(selectedSection: .dnsAndLogs)
        nav.dnsLogsTab = .dnsAndFakeIp
        self._navigation = State(initialValue: nav)
    }

    public var body: some View {
        DnsLogsDashboardView(store: store, navigation: navigation)
    }
}
#endif
