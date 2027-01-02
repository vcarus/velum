#if canImport(SwiftUI)
import SwiftUI

/// Consolidated `DNS & Logs` section (`Cmd+7`) pairing the redacted daemon `Logbook` (AppKit
/// auto-tailing `NSTableView` on macOS) with `DNS & Fake-IP` configuration, `[Host]` mappings,
/// 3-way DNS Probe, and Fake-IP cache inspection (`V008`).
public struct DnsLogsDashboardView: View {
    @Bindable public var store: VelumStore
    @Bindable public var navigation: VelumNavigationState

    private enum DnsServerMode: String, CaseIterable, Identifiable {
        case system = "Use system DNS"
        case custom = "Custom DNS servers"
        var id: String { rawValue }
    }

    @State private var preferences = VelumPreferences.shared
    @State private var exportedBundleJSON: String? = nil
    @State private var showExportSheet: Bool = false

    // DNS settings state
    @State private var dnsMode: DnsServerMode = .system
    @State private var customDnsServer: String = ""
    @State private var encryptedDns: String = ""
    @State private var ruleDns: String = ""
    @State private var alwaysRealIp: String = ""
    @State private var hydratedDns: Bool = false

    // Local [Host] state
    @State private var selectedHostKey: String? = nil
    @State private var showAddHostSheet: Bool = false
    @State private var newHostPattern: String = ""
    @State private var newHostValue: String = ""

    // DNS Probe & Fake-IP state
    @State private var probeDomain: String = "example.com"
    @State private var probeType: String = "A"
    @State private var fakeIpSearch: String = ""
    @State private var flushNotice: String? = nil

    public init(store: VelumStore, navigation: VelumNavigationState) {
        self.store = store
        self.navigation = navigation
    }

    public var body: some View {
        VStack(spacing: 0) {
            topBar
            Divider()
            Group {
                switch navigation.dnsLogsTab {
                case .logbook:
                    logbookTabView
                case .dnsAndFakeIp:
                    dnsAndFakeIpTabView
                }
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)
        }
        .task {
            await store.refreshLogs(reset: store.logs.isEmpty)
            await store.refreshPcapStatus()
            await store.refreshCompiledProfile()
            hydrateDns()
            await store.refreshFakeIp(query: nil, limit: 200)
        }
        .sheet(isPresented: $showExportSheet) {
            diagnosticsBundleSheet
        }
        .sheet(isPresented: $showAddHostSheet) {
            addHostSheet
        }
    }

    private var topBar: some View {
        HStack(spacing: 10) {
            Picker("Tab", selection: $navigation.dnsLogsTab) {
                ForEach(DnsLogsTab.allCases) { tab in
                    Text(tab.rawValue).tag(tab)
                }
            }
            .pickerStyle(.segmented)
            .labelsHidden()
            .controlSize(.small)
            .frame(maxWidth: 260)

            Spacer()

            if navigation.dnsLogsTab == .logbook {
                Text("\(store.logs.count) entries")
                    .font(.caption.monospacedDigit())
                    .foregroundStyle(.secondary)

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
            } else {
                Button("Save DNS Settings") {
                    saveDnsSettings()
                }
                .buttonStyle(.borderedProminent)
                .controlSize(.small)
                .disabled(store.isBusy)
            }
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 10)
    }

    // MARK: - Tab 1: Logbook

    private var logbookTabView: some View {
        VStack(spacing: 0) {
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
                    .velumRoundedTextField()
                    .controlSize(.small)
                    .frame(maxWidth: 210)
                    .onSubmit {
                        Task { await store.refreshLogs(reset: true) }
                    }

                Button("Reset") {
                    Task { await store.refreshLogs(reset: true) }
                }
                .buttonStyle(.bordered)
                .controlSize(.small)

                Button {
                    Task { await store.refreshLogs(reset: false) }
                } label: {
                    Label("Tail", systemImage: "arrow.down.circle")
                }
                .buttonStyle(.bordered)
                .controlSize(.small)

                Spacer()
            }
            .padding(.horizontal, 16)
            .padding(.vertical, 8)

            Divider()

            pcapCaptureStrip

            Divider()

            if let builder = VelumPlatformBridge.logsTableBuilder {
                builder(store, store.logs)
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
            } else {
                fallbackLogTable
            }
        }
    }

    private var pcapCaptureStrip: some View {
        let status = store.pcapStatus
        let isActive = status?.active ?? false
        let statusText: String = {
            if isActive {
                if let rem = status?.remainingSecs {
                    return "Capturing (\(rem)s left)"
                }
                return "Capturing"
            }
            if let reason = status?.stopReason, !reason.isEmpty {
                return "Stopped: \(reason)"
            }
            return "Idle"
        }()

        return HStack(spacing: 10) {
            Circle()
                .fill(isActive ? Color.green : Color.secondary.opacity(0.4))
                .frame(width: 7, height: 7)

            Text("utun Packet Capture (.pcap)")
                .font(.caption.weight(.semibold))

            Text(statusText)
                .font(.caption)
                .foregroundStyle(isActive ? .green : .secondary)

            if let status,
               status.active || status.packetsWritten > 0 || status.bytesWritten > 0
            {
                Text(
                    "\(status.packetsWritten) / \(status.maxPackets) pkts · \(VelumFormatters.bytes(status.bytesWritten))"
                )
                .font(.caption.monospacedDigit())
                .foregroundStyle(.secondary)
            }

            Spacer()

            if let path = status?.filePath, !path.isEmpty {
                Button("Copy Path") {
                    VelumClipboard.copy(path)
                }
                .buttonStyle(.bordered)
                .controlSize(.small)

                #if os(macOS)
                Button("Reveal in Finder") {
                    VelumPlatformBridge.revealFileInFinder?(path)
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
                #endif
            }

            if isActive {
                Button("Stop Capture", role: .destructive) {
                    Task { await store.stopPcapCapture() }
                }
                .buttonStyle(.borderedProminent)
                .controlSize(.small)
            } else {
                Button("Start 60s .pcap") {
                    Task { await store.startPcapCapture() }
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
            }
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 7)
    }

    @ViewBuilder
    private var fallbackLogTable: some View {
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
            .velumWell(padding: 4)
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

    // MARK: - Tab 2: DNS & Fake-IP

    private var hosts: [HostEntry] {
        store.compiledProfile?.hosts ?? []
    }

    private var dnsAndFakeIpTabView: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 14) {
                HStack(alignment: .top, spacing: 14) {
                    dnsSettingsPane
                        .frame(maxWidth: .infinity)
                    localHostsPane
                        .frame(maxWidth: .infinity)
                }
                dnsProbePane
                fakeIpInspectorPane
            }
            .padding(16)
        }
    }

    private var dnsSettingsPane: some View {
        VStack(alignment: .leading, spacing: 10) {
            VelumSectionEyebrow("Upstream DNS Settings")

            Picker("DNS Server Mode", selection: $dnsMode) {
                ForEach(DnsServerMode.allCases) { mode in
                    Text(mode.rawValue).tag(mode)
                }
            }
            .pickerStyle(.segmented)
            .labelsHidden()
            .controlSize(.small)

            VStack(alignment: .leading, spacing: 8) {
                if dnsMode == .custom {
                    dnsFieldRow("Custom DNS (dns-server)", text: $customDnsServer)
                }
                dnsFieldRow("Tier-1 DoQ (encrypted-dns-server)", text: $encryptedDns)
                dnsFieldRow("Tier-2 Rule DNS (rule-dns-server)", text: $ruleDns)
                dnsFieldRow("Fake-IP Exempt (always-real-ip)", text: $alwaysRealIp)
            }
        }
        .velumPane()
    }

    private var localHostsPane: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack {
                VelumSectionEyebrow("Local [Host] Mappings (\(hosts.count))")
                Spacer()
                Button {
                    newHostPattern = ""
                    newHostValue = ""
                    showAddHostSheet = true
                } label: {
                    Image(systemName: "plus")
                }
                .buttonStyle(.bordered)
                .controlSize(.mini)
                .disabled(store.isBusy)

                Button {
                    if let key = selectedHostKey {
                        Task {
                            if await store.applyMutations([.removeHost(host: key)]) {
                                selectedHostKey = nil
                            }
                        }
                    }
                } label: {
                    Image(systemName: "minus")
                }
                .buttonStyle(.bordered)
                .controlSize(.mini)
                .disabled(store.isBusy || selectedHostKey == nil)
            }

            if hosts.isEmpty {
                Text("No [Host] entries configured.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .padding(.vertical, 6)
            } else {
                VStack(spacing: 4) {
                    ForEach(hosts) { entry in
                        let isSelected = selectedHostKey == entry.host
                        HStack(spacing: 10) {
                            Text(entry.host)
                                .font(.caption.monospaced().weight(.medium))
                                .lineLimit(1)
                            Spacer()
                            Text(entry.value.surgeText)
                                .font(.caption.monospaced())
                                .foregroundStyle(.secondary)
                                .lineLimit(1)
                                .truncationMode(.tail)
                        }
                        .padding(.horizontal, 8)
                        .padding(.vertical, 5)
                        .background(
                            RoundedRectangle(cornerRadius: 6, style: .continuous)
                                .fill(
                                    isSelected
                                        ? Color.accentColor.opacity(0.14)
                                        : Color.primary.opacity(0.025)
                                )
                        )
                        .contentShape(Rectangle())
                        .onTapGesture {
                            selectedHostKey = entry.host
                        }
                    }
                }
            }
        }
        .velumPane()
    }

    private var dnsProbePane: some View {
        let proxyDomain = VelumLatencyClassifier.Domain.proxyBenchmark(
            goodMs: preferences.proxyGoodRttMs,
            warnMs: preferences.proxyWarnRttMs
        )

        return VStack(alignment: .leading, spacing: 10) {
            VelumSectionEyebrow("3-Way DNS Probe")

            HStack(spacing: 8) {
                TextField("Domain", text: $probeDomain)
                    .velumRoundedTextField()
                    .controlSize(.small)
                    .onSubmit { runProbe() }
                Picker("Type", selection: $probeType) {
                    Text("A").tag("A")
                    Text("AAAA").tag("AAAA")
                    Text("HTTPS").tag("HTTPS")
                }
                .labelsHidden()
                .controlSize(.small)
                .frame(width: 88)
                Button("Probe") { runProbe() }
                    .buttonStyle(.borderedProminent)
                    .controlSize(.small)
            }

            if let probe = store.dnsProbeResult {
                LazyVGrid(
                    columns: [
                        GridItem(.flexible(minimum: 160), spacing: 10),
                        GridItem(.flexible(minimum: 160), spacing: 10),
                        GridItem(.flexible(minimum: 160), spacing: 10),
                    ],
                    spacing: 10
                ) {
                    probeResultColumn(
                        title: "Fake-IP Pool",
                        badgeState: nil,
                        values: probe.fakeIp.map { [$0] } ?? [],
                        error: nil
                    )
                    probeResultColumn(
                        title: "Tier-1 DoQ",
                        badgeState: VelumLatencyClassifier.classify(
                            rttMs: probe.tier1RttMs,
                            failed: probe.tier1Error != nil,
                            domain: .connectivityQuality
                        ),
                        values: probe.tier1Ips,
                        error: probe.tier1Error
                    )
                    probeResultColumn(
                        title: "Tier-2 DNS",
                        badgeState: VelumLatencyClassifier.classify(
                            rttMs: probe.tier2RttMs,
                            failed: probe.tier2Error != nil,
                            domain: proxyDomain
                        ),
                        values: probe.tier2Ips,
                        error: probe.tier2Error
                    )
                }
            }
        }
        .velumPane()
    }

    private func probeResultColumn(
        title: String,
        badgeState: VelumLatencyClassifier.BadgeState?,
        values: [String],
        error: String?
    ) -> some View {
        VStack(alignment: .leading, spacing: 5) {
            HStack {
                Text(title)
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(.secondary)
                Spacer()
                if let badgeState {
                    VelumLatencyPillView(state: badgeState, untestedPlaceholder: "--")
                }
            }
            if let error, !error.isEmpty {
                Text(error)
                    .font(.caption.monospaced())
                    .foregroundStyle(.red)
            } else if values.isEmpty {
                Text("None")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            } else {
                Text(values.joined(separator: ", "))
                    .font(.caption.monospaced())
                    #if !os(tvOS)
                    .textSelection(.enabled)
                    #endif
            }
        }
        .frame(maxWidth: .infinity, alignment: .topLeading)
        .velumWell(padding: 8)
    }

    private var fakeIpInspectorPane: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack(spacing: 8) {
                VelumSectionEyebrow("Fake-IP Cache Inspector (\(store.fakeIpEntries.count))")
                Spacer()
                if let flushNotice {
                    Text(flushNotice)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
                TextField("Filter domain or IP...", text: $fakeIpSearch)
                    .velumRoundedTextField()
                    .controlSize(.small)
                    .frame(maxWidth: 200)
                    .onSubmit {
                        Task { await store.refreshFakeIp(query: fakeIpSearch, limit: 200) }
                    }
                Button("Search") {
                    Task { await store.refreshFakeIp(query: fakeIpSearch, limit: 200) }
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
                Button("Flush DNS Cache", role: .destructive) {
                    Task {
                        if let cleared = await store.flushDns() {
                            flushNotice = "Cleared \(cleared) entries"
                        }
                    }
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
            }

            if store.fakeIpEntries.isEmpty {
                Text("No Fake-IP mappings matching current filter.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .padding(.vertical, 6)
            } else {
                VStack(spacing: 3) {
                    ForEach(store.fakeIpEntries.prefix(120)) { entry in
                        HStack {
                            Text(entry.ip)
                                .font(.caption.monospaced())
                                .foregroundStyle(.secondary)
                                .frame(width: 140, alignment: .leading)
                            Text(entry.domain)
                                .font(.caption.monospaced())
                                .lineLimit(1)
                                #if !os(tvOS)
                                .textSelection(.enabled)
                                #endif
                            Spacer()
                        }
                        .padding(.vertical, 2)
                    }
                }
            }
        }
        .velumPane()
    }

    private var addHostSheet: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("Add Local DNS Mapping")
                .font(.headline)
            TextField("Host or wildcard (e.g. api.local or *.corp.local)", text: $newHostPattern)
                .velumRoundedTextField()
                .font(.caption.monospaced())
            TextField("IP, alias, or server:192.168.1.1", text: $newHostValue)
                .velumRoundedTextField()
                .font(.caption.monospaced())
            HStack {
                Spacer()
                Button("Cancel") { showAddHostSheet = false }
                    .buttonStyle(.bordered)
                Button("Add") {
                    let host = newHostPattern.trimmingCharacters(in: .whitespacesAndNewlines)
                    let val = newHostValue.trimmingCharacters(in: .whitespacesAndNewlines)
                    Task {
                        if await store.applyMutations([.upsertHost(host: host, value: val)]) {
                            showAddHostSheet = false
                        }
                    }
                }
                .buttonStyle(.borderedProminent)
                .disabled(
                    store.isBusy
                        || newHostPattern.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
                        || newHostValue.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
                )
            }
        }
        .padding(18)
        #if os(macOS)
        .frame(minWidth: 400)
        #endif
    }

    private func dnsFieldRow(_ label: String, text: Binding<String>) -> some View {
        VStack(alignment: .leading, spacing: 3) {
            Text(label)
                .font(.caption2)
                .foregroundStyle(.secondary)
            TextField(label, text: text)
                .velumRoundedTextField()
                .controlSize(.small)
                .font(.caption.monospaced())
        }
    }

    private func hydrateDns() {
        guard let g = store.compiledProfile?.general, !hydratedDns else { return }
        let trimmed = g.dnsServer.map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
        if trimmed.isEmpty || (trimmed.count == 1 && trimmed[0].lowercased() == "system") {
            dnsMode = .system
            customDnsServer = ""
        } else {
            dnsMode = .custom
            customDnsServer = trimmed.joined(separator: ", ")
        }
        encryptedDns = g.encryptedDnsServer.joined(separator: ", ")
        ruleDns = g.ruleDnsServer.joined(separator: ", ")
        alwaysRealIp = g.alwaysRealIp.joined(separator: ", ")
        hydratedDns = true
    }

    private func saveDnsSettings() {
        func optionalMutation(key: String, raw: String) -> ConfigMutation {
            let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
            return trimmed.isEmpty
                ? .removeGeneralKey(key: key)
                : .setGeneralKey(key: key, value: trimmed)
        }
        let dnsMutation: ConfigMutation = {
            switch dnsMode {
            case .system:
                return .setGeneralKey(key: "dns-server", value: "system")
            case .custom:
                return optionalMutation(key: "dns-server", raw: customDnsServer)
            }
        }()
        let mutations: [ConfigMutation] = [
            dnsMutation,
            optionalMutation(key: "encrypted-dns-server", raw: encryptedDns),
            optionalMutation(key: "rule-dns-server", raw: ruleDns),
            optionalMutation(key: "always-real-ip", raw: alwaysRealIp),
        ]
        Task { _ = await store.applyMutations(mutations) }
    }

    private func runProbe() {
        Task { await store.runDnsProbe(domain: probeDomain, recordType: probeType) }
    }
}
#endif
