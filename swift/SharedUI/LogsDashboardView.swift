#if canImport(SwiftUI)
import SwiftUI

/// Redacted daemon log viewer (`Logbook`) with level and subsystem filters, incremental `after_seq`
/// tailing, and one-click Redacted Diagnostics Bundle export (V001).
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
            logTable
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
            .controlSize(.small)
            .frame(maxWidth: 140)

            TextField("Subsystem (e.g. dns)", text: $store.logSubsystemFilter)
                .textFieldStyle(.roundedBorder)
                .controlSize(.small)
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
            .controlSize(.small)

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
                Label("Export Diagnostics...", systemImage: "square.and.arrow.up")
            }
            .buttonStyle(.borderedProminent)
            .controlSize(.small)
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 10)
    }

    @ViewBuilder
    private var logTable: some View {
        let entries = Array(store.logs.reversed())
        if entries.isEmpty {
            ContentUnavailableView("No Log Entries", systemImage: "doc.plaintext")
        } else {
            #if os(macOS)
            Table(entries) {
                TableColumn("Time") { entry in
                    Text(VelumFormatters.logTimestamp(entry.timestampUnixMs))
                        .font(.caption.monospacedDigit())
                        .foregroundStyle(.secondary)
                }
                .width(min: 74, ideal: 82, max: 96)

                TableColumn("Level") { entry in
                    Text(entry.level.displayName)
                        .font(.caption2.monospaced().weight(.semibold))
                        .foregroundStyle(levelColor(entry.level))
                }
                .width(min: 48, ideal: 56, max: 66)

                TableColumn("Subsystem") { entry in
                    Text(entry.subsystem)
                        .font(.caption.monospaced())
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                }
                .width(min: 90, ideal: 120, max: 160)

                TableColumn("Message") { entry in
                    Text(entry.message)
                        .font(.caption.monospaced())
                        .lineLimit(2)
                        .textSelection(.enabled)
                }
                .width(min: 220, ideal: 460)
            }
            .tableStyle(.inset(alternatesRowBackgrounds: true))
            #else
            List(entries) { entry in
                HStack(alignment: .top, spacing: 8) {
                    Text(VelumFormatters.logTimestamp(entry.timestampUnixMs))
                        .font(.caption2.monospacedDigit())
                        .foregroundStyle(.secondary)
                    Text(entry.level.displayName)
                        .font(.caption2.monospaced().weight(.semibold))
                        .foregroundStyle(levelColor(entry.level))
                    Text(entry.message)
                        .font(.caption.monospaced())
                }
            }
            #endif
        }
    }

    private var diagnosticsBundleSheet: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack {
                Text("Redacted Diagnostics Bundle")
                    .font(.title3.weight(.semibold))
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
            Text("Copied to clipboard.")
                .font(.caption)
                .foregroundStyle(.secondary)
            ScrollView {
                Text(exportedBundleJSON ?? "")
                    .font(.system(.caption, design: .monospaced))
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(10)
            }
            .background(Color.primary.opacity(0.04), in: RoundedRectangle(cornerRadius: 8))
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
