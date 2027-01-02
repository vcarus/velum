#if canImport(SwiftUI)
import SwiftUI
#if os(macOS)
import AppKit
#endif

/// Unified `Settings` section (`Cmd+,`) with 5 clean sub-tabs (`General`, `Access & Ports`,
/// `Appearance`, `Telegram & CLI`, and `Diagnostics`), including user-configurable two-domain
/// latency color thresholds (`V008`).
public struct SettingsDashboardView: View {
    @Bindable public var store: VelumStore
    @Bindable public var navigation: VelumNavigationState

    private enum LogLevelChoice: String, CaseIterable, Identifiable {
        case followProfile = "follow_profile"
        case error = "error"
        case warn = "warn"
        case info = "info"
        case debug = "debug"
        case trace = "trace"

        var id: String { rawValue }

        var displayLabel: String {
            switch self {
            case .followProfile: return "Follow Profile"
            case .error: return "Error"
            case .warn: return "Warning"
            case .info: return "Info"
            case .debug: return "Debug"
            case .trace: return "Trace"
            }
        }

        var asLogLevel: LogLevel? {
            switch self {
            case .followProfile: return nil
            case .error: return .error
            case .warn: return .warn
            case .info: return .info
            case .debug: return .debug
            case .trace: return .trace
            }
        }

        static func fromOverride(_ level: LogLevel?) -> Self {
            switch level {
            case nil: return .followProfile
            case .error: return .error
            case .warn: return .warn
            case .info: return .info
            case .debug: return .debug
            case .trace: return .trace
            }
        }
    }

    @State private var preferences = VelumPreferences.shared

    // General
    @State private var launchAtLoginStatus: VelumLaunchAtLoginStatus = .notRegistered
    @State private var launchAtLoginError: String? = nil
    @State private var ipv6: Bool = false
    @State private var ipv6Vif: Bool = false
    @State private var vifLockdown: Bool = true
    @State private var utunMtuText: String = ""
    @State private var geoipCustomUrl: String = ""
    @State private var autoUpdateGeoipWeekly: Bool = true

    // Access & Ports
    @State private var allowWifiAccess: Bool = false
    @State private var httpListen: String = ""
    @State private var socks5Listen: String = ""
    @State private var mtprotoListen: String = ""

    // Telegram & CLI
    @State private var coverDomain: String = ""
    @State private var copiedShell: Bool = false
    @State private var copiedLink: String? = nil

    // Diagnostics & Advanced
    @State private var logLevelChoice: LogLevelChoice = .followProfile
    @State private var internetTestUrl: String = ""
    @State private var proxyTestUrl: String = ""
    @State private var testTimeoutText: String = "5"
    @State private var blockQuic: BlockQuicMode = .adaptive
    @State private var excludeSimpleHostnames: Bool = false

    @State private var hydrated: Bool = false

    public init(store: VelumStore, navigation: VelumNavigationState) {
        self.store = store
        self.navigation = navigation
    }

    public var body: some View {
        VStack(spacing: 0) {
            tabBar
            Divider()
            ScrollView {
                VStack(alignment: .leading, spacing: 14) {
                    switch navigation.settingsTab {
                    case .general:
                        generalTab
                    case .accessPorts:
                        accessPortsTab
                    case .appearance:
                        appearanceTab
                    case .telegramCli:
                        telegramCliTab
                    case .diagnostics:
                        diagnosticsTab
                    }
                }
                .padding(.bottom, 20)
            }
        }
        .task {
            syncLaunchAtLoginStatus()
            await store.refreshCompiledProfile()
            await store.refreshDaemonSettings()
            await store.refreshEnginePerformance()
            await store.refreshTelegramLinks(regenerateSecret: false, coverDomain: nil)
            hydrate()
        }
    }

    private var tabBar: some View {
        HStack {
            Picker("Settings Tab", selection: $navigation.settingsTab) {
                ForEach(SettingsSectionTab.allCases) { item in
                    Text(item.rawValue).tag(item)
                }
            }
            .pickerStyle(.segmented)
            .labelsHidden()
            .controlSize(.small)
            .frame(maxWidth: 620)
            Spacer()
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 10)
    }

    // MARK: - Tab 1: General

    private var generalTab: some View {
        VStack(alignment: .leading, spacing: 14) {
            Form {
                if VelumPlatformBridge.launchAtLoginStatus != nil {
                    Section("Startup") {
                        Toggle(
                            "Launch Velum at Login",
                            isOn: Binding(
                                get: {
                                    launchAtLoginStatus == .enabled
                                        || launchAtLoginStatus == .requiresApproval
                                },
                                set: { next in
                                    updateLaunchAtLogin(enabled: next)
                                }
                            )
                        )

                        if launchAtLoginStatus == .requiresApproval {
                            HStack(spacing: 8) {
                                Image(systemName: "exclamationmark.triangle.fill")
                                    .foregroundStyle(.orange)
                                Text("Approval required in System Settings -> General -> Login Items")
                                    .font(.caption)
                                    .foregroundStyle(.orange)
                                Spacer()
                                Button("Open Login Items...") {
                                    VelumPlatformBridge.openLoginItemsSettings?()
                                }
                                .buttonStyle(.bordered)
                                .controlSize(.small)
                            }
                        }

                        if let err = launchAtLoginError, !err.isEmpty {
                            Text(err)
                                .font(.caption)
                                .foregroundStyle(.red)
                        }
                    }
                }

                Section("Network & VIF") {
                    Toggle("IPv6 Underlay", isOn: $ipv6)
                    Toggle("Velum VIF IPv6 (ipv6-vif)", isOn: $ipv6Vif)
                    Toggle("VIF Lockdown (vif-lockdown)", isOn: $vifLockdown)
                    HStack {
                        Text("utun MTU")
                        Spacer()
                        Text(utunMtuText.isEmpty ? "--" : "\(utunMtuText) bytes")
                            .font(.body.monospacedDigit())
                            .foregroundStyle(.secondary)
                    }
                }

                Section("GeoIP Database") {
                    TextField(
                        "URL",
                        text: $geoipCustomUrl,
                        prompt: Text("Default (Country.mmdb)")
                    )
                    .font(.body.monospaced())

                    Toggle(
                        "Automatic updates GeoIP database weekly",
                        isOn: Binding(
                            get: { autoUpdateGeoipWeekly },
                            set: { next in
                                autoUpdateGeoipWeekly = next
                                Task {
                                    _ = await store.updateDaemonSettings(
                                        DaemonSettingsPatch(autoUpdateGeoipWeekly: next)
                                    )
                                }
                            }
                        )
                    )

                    HStack {
                        Text(geoipStatusLabel)
                            .font(.caption)
                            .foregroundStyle(.secondary)
                        Spacer()
                        Button("Update Now") {
                            Task {
                                _ = await store.updateDaemonSettings(
                                    DaemonSettingsPatch(geoipCustomUrl: geoipCustomUrl)
                                )
                                _ = await store.updateGeoIpDatabase()
                            }
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.small)
                        .disabled(store.isBusy)
                    }
                }
            }
            .formStyle(.grouped)

            HStack {
                Spacer()
                Button("Save General Settings") {
                    Task {
                        _ = await store.applyMutations([
                            .setGeneralKey(key: "ipv6", value: ipv6 ? "true" : "false"),
                            .setGeneralKey(key: "ipv6-vif", value: ipv6Vif ? "true" : "false"),
                            .setGeneralKey(key: "vif-lockdown", value: vifLockdown ? "true" : "false"),
                        ])
                        _ = await store.updateDaemonSettings(
                            DaemonSettingsPatch(
                                geoipCustomUrl: geoipCustomUrl,
                                autoUpdateGeoipWeekly: autoUpdateGeoipWeekly
                            )
                        )
                    }
                }
                .buttonStyle(.borderedProminent)
                .disabled(store.isBusy)
            }
            .padding(.horizontal, 20)
        }
        .onAppear {
            syncLaunchAtLoginStatus()
        }
    }

    private func syncLaunchAtLoginStatus() {
        guard let reader = VelumPlatformBridge.launchAtLoginStatus else { return }
        launchAtLoginStatus = reader()
    }

    private func updateLaunchAtLogin(enabled: Bool) {
        guard let setter = VelumPlatformBridge.setLaunchAtLogin else { return }
        do {
            launchAtLoginStatus = try setter(enabled)
            launchAtLoginError = nil
        } catch {
            launchAtLoginError = error.localizedDescription
            syncLaunchAtLoginStatus()
        }
    }

    private var geoipStatusLabel: String {
        guard let settings = store.daemonSettings else { return "Status unavailable" }
        let installedText = settings.geoipInstalled ? "Installed" : "Not installed"
        if let updatedMs = settings.geoipLastUpdatedUnixMs, updatedMs > 0 {
            let date = Date(timeIntervalSince1970: TimeInterval(updatedMs) / 1000.0)
            let formatted = DateFormatter.localizedString(
                from: date,
                dateStyle: .medium,
                timeStyle: .short
            )
            return "\(installedText) · Updated \(formatted)"
        }
        return installedText
    }

    // MARK: - Tab 2: Access & Ports

    private var accessPortsTab: some View {
        VStack(alignment: .leading, spacing: 14) {
            Form {
                Section("Local Inbound Listeners") {
                    Toggle("Allow LAN Proxy Access", isOn: $allowWifiAccess)
                    TextField("HTTP Listen (http-listen)", text: $httpListen)
                        .font(.body.monospaced())
                    TextField("SOCKS5 Listen (socks5-listen)", text: $socks5Listen)
                        .font(.body.monospaced())
                    TextField("MTProto Listen (mtproto-listen)", text: $mtprotoListen)
                        .font(.body.monospaced())
                }
            }
            .formStyle(.grouped)

            HStack {
                Spacer()
                Button("Save Access & Ports") {
                    func optionalKey(_ key: String, _ raw: String) -> ConfigMutation {
                        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
                        return trimmed.isEmpty
                            ? .removeGeneralKey(key: key)
                            : .setGeneralKey(key: key, value: trimmed)
                    }
                    Task {
                        _ = await store.applyMutations([
                            .setGeneralKey(
                                key: "allow-wifi-access",
                                value: allowWifiAccess ? "true" : "false"
                            ),
                            optionalKey("http-listen", httpListen),
                            optionalKey("socks5-listen", socks5Listen),
                            optionalKey("mtproto-listen", mtprotoListen),
                        ])
                    }
                }
                .buttonStyle(.borderedProminent)
                .disabled(store.isBusy)
            }
            .padding(.horizontal, 20)
        }
    }

    // MARK: - Tab 3: Appearance & Latency Thresholds

    private var appearanceTab: some View {
        let goodMs = preferences.proxyGoodRttMs
        let warnMs = preferences.proxyWarnRttMs

        return Form {
            Section("Color Theme") {
                Picker("Theme", selection: $preferences.themeMode) {
                    ForEach(VelumThemeMode.allCases) { mode in
                        Text(mode.displayLabel).tag(mode)
                    }
                }
                .pickerStyle(.segmented)
            }

            Section("Menu Bar Icon") {
                Picker("Display Mode", selection: $preferences.menuBarDisplayMode) {
                    ForEach(VelumMenuBarDisplayMode.allCases) { mode in
                        Text(mode.displayLabel).tag(mode)
                    }
                }
                Toggle(
                    "Display current outbound mode",
                    isOn: $preferences.showOutboundModeInMenuBar
                )
                Toggle(
                    "Gray out when inactive",
                    isOn: $preferences.grayOutWhenInactive
                )
                Toggle(
                    "Show connectivity quality in menu",
                    isOn: $preferences.showConnectivityQualityInMenu
                )
                Toggle(
                    "Show modules menu in menu bar",
                    isOn: $preferences.showModulesMenuInMenuBar
                )
            }

            Section("Window & Dock") {
                Picker("Show Dock Icon", selection: $preferences.dockIconPolicy) {
                    ForEach(VelumDockIconPolicy.allCases) { policy in
                        Text(policy.displayLabel).tag(policy)
                    }
                }
                Toggle(
                    "Show main window on launch",
                    isOn: $preferences.showMainWindowOnLaunch
                )
            }

            Section("Latency Color Thresholds") {
                HStack(spacing: 10) {
                    VelumLatencyPillView(
                        state: .measured(ms: max(goodMs - 10, 10), tier: .good)
                    )
                    Text("Good (< \(goodMs) ms)")
                        .font(.subheadline)
                    Spacer()
                    #if !os(tvOS)
                    Stepper(
                        "\(goodMs) ms",
                        value: Binding(
                            get: { Int(preferences.proxyGoodRttMs) },
                            set: { preferences.proxyGoodRttMs = UInt64(max($0, 50)) }
                        ),
                        in: 50...1500,
                        step: 25
                    )
                    .font(.caption.monospacedDigit())
                    #else
                    HStack(spacing: 6) {
                        Button("-") { preferences.proxyGoodRttMs = max(preferences.proxyGoodRttMs - 25, 50) }
                        Text("\(goodMs) ms").font(.caption.monospacedDigit())
                        Button("+") { preferences.proxyGoodRttMs = min(preferences.proxyGoodRttMs + 25, 1500) }
                    }
                    #endif
                }

                HStack(spacing: 10) {
                    VelumLatencyPillView(
                        state: .measured(ms: goodMs + 25, tier: .warn)
                    )
                    Text("Warn (< \(warnMs) ms)")
                        .font(.subheadline)
                    Spacer()
                    #if !os(tvOS)
                    Stepper(
                        "\(warnMs) ms",
                        value: Binding(
                            get: { Int(preferences.proxyWarnRttMs) },
                            set: { preferences.proxyWarnRttMs = UInt64(max($0, 100)) }
                        ),
                        in: Int(max(goodMs + 50, 100))...5000,
                        step: 50
                    )
                    .font(.caption.monospacedDigit())
                    #else
                    HStack(spacing: 6) {
                        Button("-") { preferences.proxyWarnRttMs = max(preferences.proxyWarnRttMs - 50, goodMs + 50) }
                        Text("\(warnMs) ms").font(.caption.monospacedDigit())
                        Button("+") { preferences.proxyWarnRttMs = min(preferences.proxyWarnRttMs + 50, 5000) }
                    }
                    #endif
                }

                HStack(spacing: 10) {
                    VelumLatencyPillView(
                        state: .measured(ms: warnMs + 100, tier: .critical)
                    )
                    Text("Critical (>= \(warnMs) ms or Failed)")
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                    Spacer()
                    Button("Reset to Defaults (200 / 500 ms)") {
                        preferences.resetLatencyThresholdsToDefaults()
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                }
            }
        }
        .formStyle(.grouped)
    }

    // MARK: - Tab 4: Telegram & CLI

    private var telegramCliTab: some View {
        VStack(alignment: .leading, spacing: 14) {
            VStack(alignment: .leading, spacing: 12) {
                HStack {
                    VelumSectionEyebrow("Telegram MTProto")
                    Spacer()
                    if let listen = store.telegramLinks?.listen {
                        Text(listen)
                            .font(.caption.monospaced())
                            .foregroundStyle(.secondary)
                    }
                }

                HStack(spacing: 8) {
                    TextField("Fake-TLS cover domain (optional)", text: $coverDomain)
                        .velumRoundedTextField()
                        .controlSize(.small)
                        .frame(maxWidth: 280)
                    Button("Regenerate Secret") {
                        Task { await store.regenerateTelegramSecret(coverDomain: coverDomain) }
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                }

                if let links = store.telegramLinks?.links, !links.isEmpty {
                    HStack(alignment: .top, spacing: 16) {
                        VStack(alignment: .leading, spacing: 8) {
                            ForEach(links, id: \.self) { link in
                                HStack(spacing: 8) {
                                    Text(link)
                                        .font(.caption.monospaced())
                                        .lineLimit(1)
                                        .truncationMode(.middle)
                                        #if !os(tvOS)
                                        .textSelection(.enabled)
                                        #endif
                                    Spacer()
                                    Button(copiedLink == link ? "Copied" : "Copy") {
                                        VelumClipboard.copy(link)
                                        copiedLink = link
                                    }
                                    .buttonStyle(.bordered)
                                    .controlSize(.mini)
                                }
                            }
                        }
                        .frame(maxWidth: .infinity, alignment: .leading)

                        #if canImport(CoreImage)
                        if let first = links.first,
                           let qr = QRCodeGenerator.generateSwiftUIImage(from: first, scale: 6)
                        {
                            qr
                                .frame(width: 132, height: 132)
                                .padding(6)
                                .background(Color.white, in: RoundedRectangle(cornerRadius: 8))
                        }
                        #endif
                    }
                } else {
                    Text("Configure mtproto-listen and regenerate a secret to enable Telegram deep links.")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
            }
            .velumPane()

            VStack(alignment: .leading, spacing: 10) {
                HStack {
                    VelumSectionEyebrow("Shell Export Command")
                    Spacer()
                    Button(copiedShell ? "Copied" : "Copy Shell Export") {
                        VelumClipboard.copy(store.shellExportCommand)
                        copiedShell = true
                    }
                    .buttonStyle(.borderedProminent)
                    .controlSize(.small)
                }

                Text(store.shellExportCommand)
                    .font(.caption.monospaced())
                    #if !os(tvOS)
                    .textSelection(.enabled)
                    #endif
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .velumWell(padding: 8)
            }
            .velumPane()
        }
        .padding(16)
    }

    // MARK: - Tab 5: Diagnostics

    private var diagnosticsTab: some View {
        let stateDir = store.daemonSettings?.stateDir ?? ""

        return VStack(alignment: .leading, spacing: 14) {
            Form {
                Section("Engine Memory & Table Footprint") {
                    if let perf = store.enginePerformance {
                        footprintRow(
                            "Physical Footprint",
                            perf.physFootprintBytes.map(VelumFormatters.bytes) ?? "--"
                        )
                        footprintRow(
                            "Resident RSS",
                            perf.residentSizeBytes.map(VelumFormatters.bytes) ?? "--"
                        )
                        footprintRow(
                            "Active / Closed Flows",
                            "\(perf.activeTcpFlows) TCP · \(perf.activeUdpFlows) UDP · \(perf.retainedClosedFlows) closed"
                        )
                        footprintRow(
                            "Fake-IP Pool",
                            "\(perf.fakeIpAllocated) / \(perf.fakeIpCapacity)"
                        )
                        footprintRow("DNS Cache", "\(perf.dnsCacheEntries)")
                        footprintRow(
                            "Compiled Rules (+Temp)",
                            "\(perf.compiledRules) (+\(perf.tempRules) temp)"
                        )
                        footprintRow("Avoided Policies", "\(perf.avoidedPolicies)")
                        footprintRow("Smart Decisions", "\(perf.smartDecisionEntries)")
                    } else {
                        Text("Engine footprint metrics unavailable.")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }

                    HStack {
                        Spacer()
                        Button("Refresh") {
                            Task { await store.refreshEnginePerformance() }
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.small)
                    }
                }

                Section("Daemon Logging (Machine-Local)") {
                    Picker(
                        "Log Level",
                        selection: Binding(
                            get: { logLevelChoice },
                            set: { next in
                                logLevelChoice = next
                                Task {
                                    let patch = next == .followProfile
                                        ? DaemonSettingsPatch(clearLogLevelOverride: true)
                                        : DaemonSettingsPatch(logLevelOverride: next.asLogLevel)
                                    _ = await store.updateDaemonSettings(patch)
                                }
                            }
                        )
                    ) {
                        ForEach(LogLevelChoice.allCases) { item in
                            Text(item.displayLabel).tag(item)
                        }
                    }

                    HStack(spacing: 10) {
                        Button("Open Logbook") {
                            navigation.openLogs()
                        }
                        .buttonStyle(.bordered)

                        #if os(macOS)
                        Button("Reveal State Folder in Finder") {
                            if !stateDir.isEmpty {
                                NSWorkspace.shared.open(URL(fileURLWithPath: stateDir))
                            }
                        }
                        .buttonStyle(.bordered)
                        .disabled(stateDir.isEmpty)
                        #endif
                    }
                }

                Section("Connectivity & Policy") {
                    TextField("Internet Testing URL", text: $internetTestUrl)
                        .font(.body.monospaced())
                    TextField("Proxy Testing URL", text: $proxyTestUrl)
                        .font(.body.monospaced())
                    TextField("Testing Timeout (s)", text: $testTimeoutText)
                        .font(.body.monospacedDigit())
                    Picker("QUIC Blocking Policy", selection: $blockQuic) {
                        ForEach(BlockQuicMode.allCases, id: \.self) { mode in
                            Text(mode.surgeValue).tag(mode)
                        }
                    }
                    Toggle("Exclude Simple Hostnames", isOn: $excludeSimpleHostnames)
                }
            }
            .formStyle(.grouped)

            HStack {
                Spacer()
                Button("Save Diagnostics & Policy") {
                    func optionalKey(_ key: String, _ raw: String) -> ConfigMutation {
                        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
                        return trimmed.isEmpty
                            ? .removeGeneralKey(key: key)
                            : .setGeneralKey(key: key, value: trimmed)
                    }
                    var mutations: [ConfigMutation] = [
                        optionalKey("internet-test-url", internetTestUrl),
                        optionalKey("proxy-test-url", proxyTestUrl),
                        .setGeneralKey(key: "block-quic", value: blockQuic.surgeValue),
                        .setGeneralKey(
                            key: "exclude-simple-hostnames",
                            value: excludeSimpleHostnames ? "true" : "false"
                        ),
                    ]
                    let timeoutTrim = testTimeoutText.trimmingCharacters(in: .whitespacesAndNewlines)
                    if let secs = UInt64(timeoutTrim), secs > 0 {
                        mutations.append(.setGeneralKey(key: "test-timeout", value: String(secs)))
                    }
                    Task { _ = await store.applyMutations(mutations) }
                }
                .buttonStyle(.borderedProminent)
                .disabled(store.isBusy)
            }
            .padding(.horizontal, 20)
        }
        .task {
            await store.refreshEnginePerformance()
        }
    }

    private func footprintRow(_ label: String, _ value: String) -> some View {
        HStack {
            Text(label)
            Spacer()
            Text(value)
                .font(.body.monospacedDigit())
                .foregroundStyle(.secondary)
        }
    }

    private func hydrate() {
        if let g = store.compiledProfile?.general, !hydrated {
            ipv6 = g.ipv6
            ipv6Vif = g.ipv6Vif
            vifLockdown = g.vifLockdown
            allowWifiAccess = g.allowWifiAccess
            blockQuic = g.blockQuic
            excludeSimpleHostnames = g.excludeSimpleHostnames
            httpListen = g.httpListen ?? ""
            socks5Listen = g.socks5Listen ?? ""
            mtprotoListen = g.mtprotoListen ?? ""
            internetTestUrl = g.internetTestUrl ?? ""
            proxyTestUrl = g.proxyTestUrl ?? ""
            testTimeoutText = String(g.testTimeoutSecs)
            utunMtuText = store.overview?.utunMtu.map(String.init) ?? ""
            hydrated = true
        }
        if let settings = store.daemonSettings {
            geoipCustomUrl = settings.geoipCustomUrl ?? ""
            autoUpdateGeoipWeekly = settings.autoUpdateGeoipWeekly
            logLevelChoice = LogLevelChoice.fromOverride(settings.logLevelOverride)
        }
        if coverDomain.isEmpty, let existing = store.telegramLinks?.coverDomain {
            coverDomain = existing
        }
    }
}
#endif
