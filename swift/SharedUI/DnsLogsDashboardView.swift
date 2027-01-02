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
    @State private var hijackDns: String = ""
    @State private var readEtcHosts: Bool = false
    @State private var useLocalHostItemForProxy: Bool = false
    @State private var hydratedDns: Bool = false

    // Local [Host] state
    @State private var selectedHostKey: String? = nil
    @State private var showAddHostSheet: Bool = false
    @State private var editingOriginalHost: String? = nil
    @State private var newHostPattern: String = ""
    @State private var newHostValue: String = ""

    // DNS Probe & Fake-IP state
    @State private var probeDomain: String = "example.com"
    @State private var probeType: String = "A"
    @State private var fakeIpSearch: String = ""
    @State private var flushNotice: String? = nil
    @State private var showDnsProbePopover: Bool = false
    @State private var showFakeIpPopover: Bool = false
    @State private var selectedDoctorCheckId: String? = nil
    @State private var isRunningDoctorRemediation: Bool = false
    @FocusState private var isSubsystemSearchFocused: Bool

    public init(store: VelumStore, navigation: VelumNavigationState) {
        self.store = store
        self.navigation = navigation
    }

    public var body: some View {
        VStack(spacing: 0) {
            #if os(macOS)
            doctorCardStrip
            Divider()
            if let builder = VelumPlatformBridge.logsTableBuilder {
                builder(store, store.logs)
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
            } else {
                fallbackLogTable
            }
            #else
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
            #endif
        }
        #if os(macOS)
        .toolbar {
            ToolbarItem(placement: .principal) {
                Color.clear
                    .frame(width: 1, height: 1)
                    .accessibilityHidden(true)
            }

            ToolbarItemGroup(placement: .primaryAction) {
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
                .frame(width: 112)

                VelumSearchField(
                    prompt: "Subsystem",
                    text: $store.logSubsystemFilter,
                    width: 136,
                    isFocused: $isSubsystemSearchFocused,
                    onSubmit: { Task { await store.refreshLogs(reset: true) } },
                    onClear: { Task { await store.refreshLogs(reset: true) } }
                )

                VelumToolbarSecondaryButton(title: "DNS Probe", systemImage: "magnifyingglass.circle") {
                    showDnsProbePopover.toggle()
                }
                .popover(isPresented: $showDnsProbePopover, arrowEdge: .bottom) {
                    dnsProbePopoverContent
                        .velumPresentationAppearance()
                }

                VelumToolbarSecondaryButton(
                    title: "Fake-IP Pool",
                    systemImage: "network.badge.shield.half.filled"
                ) {
                    showFakeIpPopover.toggle()
                    if showFakeIpPopover {
                        Task { await store.refreshFakeIp(query: nil, limit: 200) }
                    }
                }
                .popover(isPresented: $showFakeIpPopover, arrowEdge: .bottom) {
                    fakeIpPopoverContent
                        .velumPresentationAppearance()
                }

                pcapToolbarControl

                VelumToolbarPrimaryButton(
                    title: "Export Bundle...",
                    systemImage: "square.and.arrow.up"
                ) {
                    Task {
                        if let json = await store.exportDiagnosticsJSON() {
                            exportedBundleJSON = json
                            VelumClipboard.copy(json)
                            showExportSheet = true
                        }
                    }
                }
            }
        }
        #endif
        .task {
            if store.doctorReport == nil {
                await store.refreshDoctor()
            }
            if store.enginePerformance == nil {
                await store.refreshEnginePerformance(silent: true)
            }
            if store.logs.isEmpty {
                await store.refreshLogs(reset: true)
            }
            if store.pcapStatus == nil {
                await store.refreshPcapStatus(silent: true)
            }
            if store.compiledProfile == nil {
                await store.refreshCompiledProfile()
            }
            hydrateDns()
            if store.fakeIpEntries.isEmpty {
                await store.refreshFakeIp(query: nil, limit: 200)
            }
        }
        .onChange(of: navigation.searchFocusGeneration) { _, _ in
            isSubsystemSearchFocused = true
        }
        .sheet(isPresented: $showExportSheet) {
            diagnosticsBundleSheet
                .velumPresentationAppearance()
        }
        .sheet(isPresented: $showAddHostSheet) {
            addHostSheet
                .velumPresentationAppearance()
        }
    }

    // MARK: - V011 System Doctor Strip & Toolbar Popovers

    private var doctorCardStrip: some View {
        let report = store.doctorReport
        let checks = report?.checks ?? []
        let footprint = store.enginePerformance?.physFootprintBytes

        return VStack(alignment: .leading, spacing: 8) {
            HStack(spacing: 10) {
                VelumSectionEyebrow("System Doctor")

                if let overall = report?.overallStatus {
                    let color: Color = {
                        switch overall {
                        case .healthy: return .green
                        case .degraded: return .orange
                        case .unhealthy: return .red
                        }
                    }()
                    CapabilityChip(overall.rawValue.capitalized, tint: color)
                }

                if let footprint {
                    CapabilityChip("Memory \(VelumFormatters.bytes(footprint))", tint: .secondary)
                }

                if let status = store.pcapStatus,
                   status.active || status.packetsWritten > 0
                {
                    HStack(spacing: 6) {
                        Circle()
                            .fill(status.active ? Color.green : Color.secondary)
                            .frame(width: 6, height: 6)
                        Text(
                            status.active
                                ? "Capturing \(status.packetsWritten) pkts (\(status.remainingSecs ?? 0)s)"
                                : "Captured \(status.packetsWritten) pkts"
                        )
                        .font(.caption.monospacedDigit())
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                        #if os(macOS)
                        if let path = status.filePath, !path.isEmpty {
                            Button("Reveal .pcap") {
                                VelumPlatformBridge.revealFileInFinder?(path)
                            }
                            .buttonStyle(.bordered)
                            .controlSize(.mini)
                            .fixedSize(horizontal: true, vertical: false)
                            .help(path)
                        }
                        #endif
                    }
                }

                Spacer()

                Text("\(store.logs.count) log entries")
                    .font(.caption.monospacedDigit())
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
                    .fixedSize(horizontal: true, vertical: false)

                Button {
                    Task {
                        await store.refreshDoctor()
                        await store.refreshEnginePerformance()
                        await store.refreshLogs(reset: false)
                    }
                } label: {
                    Image(systemName: "arrow.clockwise")
                }
                .buttonStyle(.bordered)
                .controlSize(.mini)
                .help("Refresh Doctor and Logs")
            }

            if !checks.isEmpty {
                ScrollView(.horizontal, showsIndicators: false) {
                    HStack(spacing: 8) {
                        ForEach(checks) { check in
                            doctorCheckPill(check)
                        }
                    }
                }

                let surfacedChecks = checks.filter {
                    $0.status != .pass || $0.id == selectedDoctorCheckId
                }
                if !surfacedChecks.isEmpty {
                    VStack(alignment: .leading, spacing: 6) {
                        ForEach(surfacedChecks) { check in
                            doctorDiagnosisRow(check)
                        }
                    }
                    .padding(.top, 2)
                }
            }
        }
        .velumPane(padding: 12)
        .padding(.horizontal, 16)
        .padding(.vertical, 10)
        .velumCanvasBackground()
    }

    private func doctorCheckTitle(_ id: String) -> String {
        switch id {
        case "daemon": return "Daemon"
        case "listeners": return "Listeners"
        case "profile_reload": return "Profile"
        case "primary_interface": return "Network"
        case "lockdown": return "Lockdown"
        case "dns": return "DNS"
        case "policy_groups": return "Policy Groups"
        case "external_resources": return "Resources"
        default:
            return id
                .split(separator: "_")
                .map { $0.prefix(1).uppercased() + $0.dropFirst() }
                .joined(separator: " ")
        }
    }

    private func doctorCheckColor(_ status: DoctorCheckStatus) -> Color {
        switch status {
        case .pass: return .green
        case .warn: return .orange
        case .fail: return .red
        }
    }

    private func doctorCheckSymbol(_ status: DoctorCheckStatus) -> String {
        switch status {
        case .pass: return "checkmark.circle.fill"
        case .warn: return "exclamationmark.triangle.fill"
        case .fail: return "xmark.octagon.fill"
        }
    }

    private func doctorCheckPill(_ check: DoctorCheck) -> some View {
        let color = doctorCheckColor(check.status)
        let symbol = doctorCheckSymbol(check.status)
        let isSelected = selectedDoctorCheckId == check.id
        let title = doctorCheckTitle(check.id)

        return Button {
            selectedDoctorCheckId = isSelected ? nil : check.id
        } label: {
            HStack(spacing: 5) {
                Image(systemName: symbol)
                    .font(.system(size: 10.5))
                    .foregroundStyle(color)
                Text(title)
                    .font(.system(size: 11, weight: isSelected ? .semibold : .medium))
                    .foregroundStyle(.primary)
                    .lineLimit(1)
            }
            .fixedSize(horizontal: true, vertical: false)
            .padding(.horizontal, 8)
            .padding(.vertical, 4)
            .background(color.opacity(isSelected ? 0.18 : 0.10), in: Capsule())
            .overlay(
                Capsule()
                    .strokeBorder(
                        isSelected ? color.opacity(0.85) : Color.clear,
                        lineWidth: 1.25
                    )
            )
        }
        .buttonStyle(.plain)
        #if !os(tvOS)
        .help("\(title): \(check.summary)")
        #endif
    }

    private func doctorDiagnosisRow(_ check: DoctorCheck) -> some View {
        let color = doctorCheckColor(check.status)
        let symbol = doctorCheckSymbol(check.status)
        let title = doctorCheckTitle(check.id)

        return HStack(alignment: .center, spacing: 8) {
            Image(systemName: symbol)
                .font(.caption)
                .foregroundStyle(color)
            Text(title)
                .font(.caption.weight(.semibold))
                .foregroundStyle(.primary)
                .lineLimit(1)
                .fixedSize(horizontal: true, vertical: false)
            VelumTruncatingText(
                check.summary,
                tooltip: check.summary,
                truncationMode: .tail,
                monospaced: false,
                fontSize: 11.5,
                isSecondary: true,
                maxLines: 2
            )
            .frame(maxWidth: .infinity, alignment: .leading)

            doctorRemediationButtons(for: check)
        }
        .padding(.horizontal, 10)
        .padding(.vertical, 7)
        .background(
            color.opacity(0.07),
            in: RoundedRectangle(cornerRadius: 7, style: .continuous)
        )
        .overlay(
            RoundedRectangle(cornerRadius: 7, style: .continuous)
                .strokeBorder(color.opacity(0.22), lineWidth: 0.7)
        )
    }

    @ViewBuilder
    private func doctorRemediationButtons(for check: DoctorCheck) -> some View {
        switch check.id {
        case "policy_groups":
            Button("Open Policies") {
                navigation.selectedSection = .policies
            }
            .buttonStyle(.bordered)
            .controlSize(.mini)
            .fixedSize(horizontal: true, vertical: false)

            Button(isRunningDoctorRemediation ? "Testing..." : "Benchmark All") {
                Task {
                    isRunningDoctorRemediation = true
                    defer { isRunningDoctorRemediation = false }
                    for grp in store.policies.groups where !grp.hidden {
                        _ = await store.testGroupLatency(group: grp.name, udp: false)
                    }
                    await store.refreshDoctor()
                }
            }
            .buttonStyle(.bordered)
            .controlSize(.mini)
            .fixedSize(horizontal: true, vertical: false)
            .disabled(isRunningDoctorRemediation)

        case "listeners", "profile_reload":
            Button("Reload Profile") {
                Task {
                    await store.reloadProfile()
                    await store.refreshDoctor()
                }
            }
            .buttonStyle(.bordered)
            .controlSize(.mini)
            .fixedSize(horizontal: true, vertical: false)
            .disabled(store.isBusy)

            Button("Open Profiles") {
                navigation.selectedSection = .profiles
            }
            .buttonStyle(.bordered)
            .controlSize(.mini)
            .fixedSize(horizontal: true, vertical: false)

        case "external_resources":
            Button("Update All") {
                Task {
                    await store.refreshExternalResources(name: nil, fetchRemote: true)
                    await store.refreshDoctor()
                }
            }
            .buttonStyle(.bordered)
            .controlSize(.mini)
            .fixedSize(horizontal: true, vertical: false)
            .disabled(store.isBusy)

        case "dns":
            Button("DNS Probe") {
                showDnsProbePopover = true
            }
            .buttonStyle(.bordered)
            .controlSize(.mini)
            .fixedSize(horizontal: true, vertical: false)

            Button("DNS Settings...") {
                navigation.openSettings(.dnsHosts)
            }
            .buttonStyle(.bordered)
            .controlSize(.mini)
            .fixedSize(horizontal: true, vertical: false)

        case "lockdown", "primary_interface":
            Button("Interface Settings...") {
                navigation.openSettings(.virtualInterface)
            }
            .buttonStyle(.bordered)
            .controlSize(.mini)
            .fixedSize(horizontal: true, vertical: false)

        default:
            EmptyView()
        }
    }

    @ViewBuilder
    private var pcapToolbarControl: some View {
        let isActive = store.pcapStatus?.active ?? false
        if isActive {
            VelumToolbarSecondaryButton(
                title: "Stop Capture (\(store.pcapStatus?.packetsWritten ?? 0))",
                systemImage: "stop.circle.fill",
                helpText: "Stop active utun packet capture",
                isDestructive: true
            ) {
                Task { await store.stopPcapCapture() }
            }
        } else {
            VelumToolbarSecondaryButton(
                title: "60s Capture",
                systemImage: "record.circle",
                helpText: "Start a 60-second utun packet capture"
            ) {
                Task { await store.startPcapCapture() }
            }
        }
    }

    private var dnsProbePopoverContent: some View {
        VStack(alignment: .leading, spacing: 10) {
            VelumSectionEyebrow("3-Way DNS Probe")

            HStack(spacing: 8) {
                TextField("Domain (e.g. example.com)", text: $probeDomain)
                    .velumRoundedTextField()
                    .onSubmit { runDnsProbe() }
                Picker("Type", selection: $probeType) {
                    Text("A").tag("A")
                    Text("AAAA").tag("AAAA")
                    Text("HTTPS").tag("HTTPS")
                }
                .frame(width: 82)
                Button("Probe") { runDnsProbe() }
                    .buttonStyle(.borderedProminent)
            }

            if let res = store.dnsProbeResult {
                Divider()
                VStack(alignment: .leading, spacing: 6) {
                    HStack {
                        Text("Fake-IP")
                            .font(.caption.weight(.medium))
                            .foregroundStyle(.secondary)
                        Spacer()
                        Text(res.fakeIp ?? "None")
                            .font(.caption.monospaced())
                    }
                    HStack {
                        Text("Encrypted DNS (Direct)")
                            .font(.caption.weight(.medium))
                            .foregroundStyle(.secondary)
                        Spacer()
                        Text(
                            res.tier1Error
                                ?? (res.tier1Ips.isEmpty ? "--" : res.tier1Ips.joined(separator: ", "))
                        )
                        .font(.caption.monospaced())
                        .lineLimit(2)
                        if let rtt = res.tier1RttMs {
                            CapabilityChip("\(rtt) ms", tint: .green)
                        }
                    }
                    HStack {
                        Text("Remote Rule DNS")
                            .font(.caption.weight(.medium))
                            .foregroundStyle(.secondary)
                        Spacer()
                        Text(
                            res.tier2Error
                                ?? (res.tier2Ips.isEmpty ? "--" : res.tier2Ips.joined(separator: ", "))
                        )
                        .font(.caption.monospaced())
                        .lineLimit(2)
                        if let rtt = res.tier2RttMs {
                            CapabilityChip("\(rtt) ms", tint: .blue)
                        }
                    }
                }
                .velumWell(padding: 8)
            }
        }
        .padding(14)
        .frame(width: 420)
    }

    private func runDnsProbe() {
        let domain = probeDomain.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !domain.isEmpty else { return }
        Task {
            await store.runDnsProbe(domain: domain, recordType: probeType)
        }
    }

    private var fakeIpOnlyEntries: [FakeIpEntry] {
        store.fakeIpEntries.filter { $0.kind.isEmpty || $0.kind == "Fake-IP" }
    }

    private var fakeIpPopoverContent: some View {
        let poolEntries = fakeIpOnlyEntries
        return VStack(alignment: .leading, spacing: 10) {
            HStack {
                VelumSectionEyebrow("Fake-IP Pool (\(poolEntries.count))")
                Spacer()
                Button("Flush DNS", role: .destructive) {
                    Task {
                        let cleared = await store.flushDns()
                        flushNotice = cleared.map { "Cleared \($0) entries" } ?? "DNS cache flushed"
                        await store.refreshFakeIp(query: fakeIpSearch.isEmpty ? nil : fakeIpSearch, limit: 200)
                    }
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
            }

            HStack(spacing: 8) {
                TextField("Filter domain or IP...", text: $fakeIpSearch)
                    .velumRoundedTextField()
                    .onSubmit {
                        Task {
                            await store.refreshFakeIp(
                                query: fakeIpSearch.isEmpty ? nil : fakeIpSearch,
                                limit: 200
                            )
                        }
                    }
                Button("Search") {
                    Task {
                        await store.refreshFakeIp(
                            query: fakeIpSearch.isEmpty ? nil : fakeIpSearch,
                            limit: 200
                        )
                    }
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
            }

            if let flushNotice {
                Text(flushNotice)
                    .font(.caption2)
                    .foregroundStyle(.secondary)
            }

            if poolEntries.isEmpty {
                Text("No Fake-IP entries allocated.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .frame(maxWidth: .infinity, minHeight: 80)
            } else {
                ScrollView {
                    LazyVStack(alignment: .leading, spacing: 4) {
                        ForEach(poolEntries.prefix(120)) { entry in
                            HStack {
                                Text(entry.ip)
                                    .font(.caption.monospaced())
                                    .foregroundStyle(.secondary)
                                    .lineLimit(1)
                                    .frame(width: 112, alignment: .leading)
                                Text(entry.domain)
                                    .font(.caption.monospaced())
                                    .lineLimit(1)
                                    .truncationMode(.middle)
                                Spacer()
                            }
                        }
                    }
                }
                .frame(height: 220)
                .velumWell(padding: 8)
            }
        }
        .padding(14)
        .frame(width: 420)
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

                VelumSearchField(
                    prompt: "Subsystem",
                    text: $store.logSubsystemFilter,
                    width: 180,
                    onSubmit: { Task { await store.refreshLogs(reset: true) } },
                    onClear: { Task { await store.refreshLogs(reset: true) } }
                )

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
                .frame(maxWidth: .infinity, maxHeight: .infinity)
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
                    .keyboardShortcut(.cancelAction)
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
                dnsFieldRow("Encrypted DNS (Direct) (encrypted-dns-server)", text: $encryptedDns)
                dnsFieldRow("Remote Rule DNS (rule-dns-server)", text: $ruleDns)
                dnsFieldRow("Fake-IP Exempt (always-real-ip)", text: $alwaysRealIp)
                dnsFieldRow("Hijack DNS (hijack-dns)", text: $hijackDns)
                Toggle("Read /etc/hosts (read-etc-hosts)", isOn: $readEtcHosts)
                    .font(.caption)
                Toggle(
                    "Use Local [Host] for Proxy (use-local-host-item-for-proxy)",
                    isOn: $useLocalHostItemForProxy
                )
                .font(.caption)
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
                    editingOriginalHost = nil
                    newHostPattern = ""
                    newHostValue = ""
                    showAddHostSheet = true
                } label: {
                    Image(systemName: "plus")
                }
                .buttonStyle(.bordered)
                .controlSize(.mini)
                .disabled(store.isBusy)

                Button("Edit") {
                    if let entry = hosts.first(where: { $0.host == selectedHostKey }) {
                        editingOriginalHost = entry.host
                        newHostPattern = entry.host
                        newHostValue = entry.value.surgeText
                        showAddHostSheet = true
                    }
                }
                .buttonStyle(.bordered)
                .controlSize(.mini)
                .disabled(store.isBusy || selectedHostKey == nil)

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
                        title: "Encrypted DNS (Direct)",
                        badgeState: VelumLatencyClassifier.classify(
                            rttMs: probe.tier1RttMs,
                            failed: probe.tier1Error != nil,
                            domain: .connectivityQuality
                        ),
                        values: probe.tier1Ips,
                        error: probe.tier1Error
                    )
                    probeResultColumn(
                        title: "Remote Rule DNS",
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
        let poolEntries = fakeIpOnlyEntries
        return VStack(alignment: .leading, spacing: 10) {
            HStack(spacing: 8) {
                VelumSectionEyebrow("Fake-IP Cache Inspector (\(poolEntries.count))")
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

            if poolEntries.isEmpty {
                Text("No Fake-IP mappings matching current filter.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .padding(.vertical, 6)
            } else {
                VStack(spacing: 3) {
                    ForEach(poolEntries.prefix(120)) { entry in
                        HStack {
                            Text(entry.ip)
                                .font(.caption.monospaced())
                                .foregroundStyle(.secondary)
                                .lineLimit(1)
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
            Text(editingOriginalHost == nil ? "Add Local DNS Mapping" : "Edit Local DNS Mapping")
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
                    .keyboardShortcut(.cancelAction)
                Button(editingOriginalHost == nil ? "Add" : "Save") {
                    let host = newHostPattern.trimmingCharacters(in: .whitespacesAndNewlines)
                    let val = newHostValue.trimmingCharacters(in: .whitespacesAndNewlines)
                    var mutations: [ConfigMutation] = []
                    if let original = editingOriginalHost, original != host {
                        mutations.append(.removeHost(host: original))
                    }
                    mutations.append(.upsertHost(host: host, value: val))
                    Task {
                        if await store.applyMutations(mutations) {
                            selectedHostKey = host
                            showAddHostSheet = false
                        }
                    }
                }
                .buttonStyle(.borderedProminent)
                .disabled(
                    store.isBusy
                        || !isValidSurgeIdentifier(newHostPattern)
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
        hijackDns = g.hijackDns.joined(separator: ", ")
        readEtcHosts = g.readEtcHosts
        useLocalHostItemForProxy = g.useLocalHostItemForProxy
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
            optionalMutation(key: "hijack-dns", raw: hijackDns),
            .setGeneralKey(key: "read-etc-hosts", value: readEtcHosts ? "true" : "false"),
            .setGeneralKey(
                key: "use-local-host-item-for-proxy",
                value: useLocalHostItemForProxy ? "true" : "false"
            ),
        ]
        Task { _ = await store.applyMutations(mutations) }
    }

    private func runProbe() {
        Task { await store.runDnsProbe(domain: probeDomain, recordType: probeType) }
    }
}
#endif
