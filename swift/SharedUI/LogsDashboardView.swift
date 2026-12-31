#if canImport(SwiftUI)
import SwiftUI

/// Page 6 of the Velum Dashboard: level and subsystem filterable secret-redacted log viewer with
/// incremental `after_seq` tailing and one-click Redacted Diagnostics Bundle export (V001).
public struct LogsDashboardView: View {
    @Bindable public var store: VelumStore
    @State private var exportedBundleJSON: String?
    @State private var showExportSheet: Bool = false

    public init(store: VelumStore) {
        self.store = store
    }

    public var body: some View {
        VStack(spacing: 0) {
            toolbar
            Divider()
            logList
        }
        .task {
            await store.refreshLogs(reset: store.logs.isEmpty)
        }
        .sheet(isPresented: $showExportSheet) {
            diagnosticsBundleSheet
        }
    }

    private var toolbar: some View {
        HStack(spacing: 10) {
            Text("Logs")
                .font(.title2.bold())

            Picker(
                "Level",
                selection: Binding(
                    get: { store.logLevelFilter?.rawValue ?? "all" },
                    set: { value in
                        store.logLevelFilter = LogLevel(rawValue: value)
                        Task { await store.refreshLogs(reset: true) }
                    }
                )
            ) {
                Text("All Levels").tag("all")
                ForEach(LogLevel.allCases, id: \.self) { level in
                    Text(level.displayName).tag(level.rawValue)
                }
            }
            .frame(maxWidth: 140)

            TextField("Subsystem prefix (e.g. dns)", text: $store.logSubsystemFilter)
                .frame(maxWidth: 200)
                .onSubmit {
                    Task { await store.refreshLogs(reset: true) }
                }

            Button {
                Task { await store.refreshLogs(reset: false) }
            } label: {
                Label("Tail", systemImage: "arrow.down.circle")
            }
            .buttonStyle(.bordered)

            Spacer()

            Button {
                Task {
                    if let json = await store.exportDiagnosticsJSON() {
                        exportedBundleJSON = json
                        VelumClipboard.copy(json)
                        showExportSheet = true
                    }
                }
            } label: {
                Label("Export Redacted Diagnostics Bundle", systemImage: "square.and.arrow.up")
            }
            .buttonStyle(.borderedProminent)
        }
        .padding(14)
    }

    private var logList: some View {
        Group {
            if store.logs.isEmpty {
                ContentUnavailableView(
                    "No Log Entries",
                    systemImage: "doc.plaintext",
                    description: Text("Secret-redacted velumd log entries appear here.")
                )
            } else {
                List(store.logs.reversed()) { entry in
                    HStack(alignment: .top, spacing: 10) {
                        Text(VelumFormatters.logTimestamp(entry.timestampUnixMs))
                            .font(.caption.monospacedDigit())
                            .foregroundStyle(.secondary)
                            .frame(width: 70, alignment: .leading)

                        CapabilityChip(entry.level.displayName, tint: levelColor(entry.level))
                            .frame(width: 58)

                        Text(entry.subsystem)
                            .font(.caption.monospaced())
                            .foregroundStyle(.secondary)
                            .frame(width: 120, alignment: .leading)

                        Text(entry.message)
                            .font(.caption.monospaced())
                            .frame(maxWidth: .infinity, alignment: .leading)
                    }
                }
            }
        }
    }

    private var diagnosticsBundleSheet: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack {
                Text("Redacted Diagnostics Bundle")
                    .font(.title3.bold())
                Spacer()
                Button("Copy JSON") {
                    if let exportedBundleJSON {
                        VelumClipboard.copy(exportedBundleJSON)
                    }
                }
                .buttonStyle(.bordered)
                Button("Close") { showExportSheet = false }
                    .buttonStyle(.borderedProminent)
            }
            Text("Copied to clipboard. Credentials, keys, and subscription tokens are scrubbed by velumd.")
                .font(.caption)
                .foregroundStyle(.secondary)
            ScrollView {
                Text(exportedBundleJSON ?? "")
                    .font(.system(.caption, design: .monospaced))
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(10)
            }
            .background(.quaternary.opacity(0.45), in: RoundedRectangle(cornerRadius: 8))
        }
        .padding(20)
        #if os(macOS)
        .frame(minWidth: 640, minHeight: 460)
        #endif
    }

    private func levelColor(_ level: LogLevel) -> Color {
        switch level {
        case .error: return .red
        case .warn: return .orange
        case .info: return .blue
        case .debug: return .teal
        case .trace: return .secondary
        }
    }
}
#endif
