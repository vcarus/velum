#if os(macOS)
import SharedUI
import SwiftUI

/// Sidebar sections for the 6-page macOS Velum Dashboard (`NavigationSplitView`) (V001).
public enum DashboardSection: String, CaseIterable, Identifiable, Sendable {
    case overview = "Overview"
    case policies = "Policies & Groups"
    case activity = "Activity"
    case configuration = "Configuration"
    case diagnostics = "Diagnostics"
    case logs = "Logs"

    public var id: String { rawValue }

    public var symbolName: String {
        switch self {
        case .overview: return "gauge.with.dots.needle.33percent"
        case .policies: return "arrow.triangle.branch"
        case .activity: return "list.bullet.rectangle.portrait"
        case .configuration: return "slider.horizontal.3"
        case .diagnostics: return "stethoscope"
        case .logs: return "doc.text.magnifyingglass"
        }
    }
}

/// Six-page macOS Dashboard wired to `VelumStore` via `NavigationSplitView` (V001).
public struct VelumDashboardView: View {
    @Bindable public var store: VelumStore
    @State private var selection: DashboardSection? = .overview

    public init(store: VelumStore) {
        self.store = store
    }

    public var body: some View {
        NavigationSplitView {
            List(DashboardSection.allCases, selection: $selection) { section in
                Label(section.rawValue, systemImage: section.symbolName)
                    .tag(section)
            }
            .navigationSplitViewColumnWidth(min: 180, ideal: 210, max: 240)
            .safeAreaInset(edge: .bottom) {
                VStack(alignment: .leading, spacing: 6) {
                    Divider()
                    LockdownBadgeView(state: store.effectiveLockdownState)
                    Text(store.daemonReachable ? "velumd connected" : "velumd offline")
                        .font(.caption2)
                        .foregroundStyle(store.daemonReachable ? .green : .red)
                }
                .padding(12)
            }
        } detail: {
            VStack(spacing: 0) {
                if let error = store.lastError {
                    HStack(spacing: 10) {
                        Image(systemName: "exclamationmark.triangle.fill")
                            .foregroundStyle(.red)
                        Text(error)
                            .font(.subheadline)
                            .foregroundStyle(.red)
                            .lineLimit(3)
                        Spacer()
                        Button("Dismiss") {
                            store.dismissError()
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.small)
                    }
                    .padding(.horizontal, 16)
                    .padding(.vertical, 10)
                    .background(Color.red.opacity(0.12))
                    Divider()
                }

                Group {
                    switch selection ?? .overview {
                    case .overview:
                        OverviewDashboardView(store: store)
                    case .policies:
                        PoliciesDashboardView(store: store)
                    case .activity:
                        ActivityDashboardView(store: store)
                    case .configuration:
                        ConfigurationDashboardView(store: store)
                    case .diagnostics:
                        DiagnosticsBenchView(store: store)
                    case .logs:
                        LogsDashboardView(store: store)
                    }
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)
            }
        }
        .frame(minWidth: 960, minHeight: 620)
        .onAppear {
            store.startPolling()
        }
    }
}
#endif
