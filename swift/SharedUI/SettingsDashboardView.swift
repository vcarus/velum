#if canImport(SwiftUI)
import SwiftUI
#if os(macOS)
import AppKit
#endif

/// Dedicated native macOS Preferences window (`Cmd+,`, `680 x 520 pt`) organized into 5 toolbar
/// icon tabs (`General`, `Listeners & Bypass`, `Virtual Interface`, `DNS & Policy`, `Appearance`)
/// with instant auto-apply CST persistence and zero manual Save buttons (`V008`, `V010`, `V011`).
public struct SettingsDashboardView: View {
    @Bindable public var store: VelumStore
    @Bindable public var navigation: VelumNavigationState
    public let usesExternalToolbarTabs: Bool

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

    private enum MtProtoIpv6Choice: String, CaseIterable, Identifiable {
        case followProfile = "follow"
        case enabled = "true"
        case disabled = "false"

        var id: String { rawValue }

        var displayLabel: String {
            switch self {
            case .followProfile: return "Follow Profile IPv6"
            case .enabled: return "Enabled"
            case .disabled: return "Disabled"
            }
        }

        static func fromOptional(_ value: Bool?) -> Self {
            switch value {
            case nil: return .followProfile
            case true?: return .enabled
            case false?: return .disabled
            }
        }
    }

    private enum DnsServerMode: String, CaseIterable, Identifiable {
        case system = "Use system DNS"
        case custom = "Custom DNS"

        var id: String { rawValue }
    }

    private enum ProfileLogLevelChoice: String, CaseIterable, Identifiable {
        case defaultLevel = ""
        case warning = "warning"
        case notify = "notify"
        case info = "info"
        case verbose = "verbose"

        var id: String { rawValue }

        var displayLabel: String {
            switch self {
            case .defaultLevel: return "Default"
            case .warning: return "warning"
            case .notify: return "notify"
            case .info: return "info"
            case .verbose: return "verbose"
            }
        }

        static func fromRaw(_ raw: String?) -> Self {
            guard let normalized = raw?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased(),
                  !normalized.isEmpty
            else {
                return .defaultLevel
            }
            return Self(rawValue: normalized) ?? .defaultLevel
        }
    }

    private enum FocusedTextField: Hashable {
        case profileGeoipUrl
        case geoipCustomUrl
        case httpListen
        case socks5Listen
        case mtprotoListen
        case skipProxy
        case tunExcludedRoutes
        case customDnsServer
        case encryptedDns
        case ruleDns
        case alwaysRealIp
        case hijackDns
        case internetTestUrl
        case proxyTestUrl
        case proxyTestUdp
        case testTimeout
    }

    @State private var preferences = VelumPreferences.shared
    @FocusState private var focusedField: FocusedTextField?
    @State private var lastCommittedValues: [String: String] = [:]
    @State private var saveIndicatorMessage: String? = nil
    @State private var isHydrating: Bool = false
    @State private var hydrated: Bool = false

    // Tab 1: General
    @State private var launchAtLoginStatus: VelumLaunchAtLoginStatus = .notRegistered
    @State private var launchAtLoginError: String? = nil
    @State private var autoReloadProfile: Bool = true
    @State private var profileGeoipUrl: String = ""
    @State private var geoipCustomUrl: String = ""
    @State private var autoUpdateGeoipWeekly: Bool = true

    // Tab 2: Listeners & Bypass
    @State private var allowWifiAccess: Bool = false
    @State private var httpListen: String = ""
    @State private var socks5Listen: String = ""
    @State private var mtprotoListen: String = ""
    @State private var mtprotoIpv6: MtProtoIpv6Choice = .followProfile
    @State private var skipProxy: String = ""
    @State private var excludeSimpleHostnames: Bool = false
    @State private var coverDomain: String = ""
    @State private var copiedLink: String? = nil
    @State private var cachedQrLink: String? = nil
    @State private var cachedQrImage: Image? = nil

    // Tab 3: Virtual Interface
    @State private var ipv6: Bool = false
    @State private var ipv6Vif: Bool = false
    @State private var vifLockdown: Bool = true
    @State private var includeAllNetworks: Bool = false
    @State private var includeLocalNetworks: Bool = false
    @State private var tunExcludedRoutes: String = ""

    // Tab 4: DNS & Policy
    @State private var dnsMode: DnsServerMode = .system
    @State private var customDnsServer: String = ""
    @State private var encryptedDns: String = ""
    @State private var ruleDns: String = ""
    @State private var alwaysRealIp: String = ""
    @State private var hijackDns: String = ""
    @State private var readEtcHosts: Bool = false
    @State private var useLocalHostItemForProxy: Bool = false
    @State private var blockQuic: BlockQuicMode = .adaptive
    @State private var udpUnsupported: UdpUnsupportedBehaviour = .reject
    @State private var internetTestUrl: String = ""
    @State private var proxyTestUrl: String = ""
    @State private var proxyTestUdp: String = ""
    @State private var testTimeoutSecs: String = "5"
    @State private var profileLogLevel: ProfileLogLevelChoice = .defaultLevel
    @State private var logLevelChoice: LogLevelChoice = .followProfile

    public init(
        store: VelumStore,
        navigation: VelumNavigationState,
        usesExternalToolbarTabs: Bool = false
    ) {
        self.store = store
        self.navigation = navigation
        self.usesExternalToolbarTabs = usesExternalToolbarTabs
    }

    /// Keeps all 5 grouped `Form` panes pre-mounted inside a `ZStack` so switching macOS Settings
    /// toolbar tabs avoids tearing down and rebuilding AppKit's `NSScrollView`/`NSCollectionView`
    /// hierarchy (`V011`).
    private var preMountedTabsStack: some View {
        ZStack {
            settingsTabPane(.general) { generalTab }
            settingsTabPane(.accessPorts) { listenersAndBypassTab }
            settingsTabPane(.virtualInterface) { virtualInterfaceTab }
            settingsTabPane(.dnsHosts) { dnsAndPolicyTab }
            settingsTabPane(.appearance) { appearanceTab }
        }
    }

    @ViewBuilder
    private func settingsTabPane<Content: View>(
        _ tab: SettingsSectionTab,
        @ViewBuilder content: () -> Content
    ) -> some View {
        let isActive = navigation.settingsTab == tab
        content()
            .frame(maxWidth: .infinity, maxHeight: .infinity)
            .opacity(isActive ? 1 : 0)
            .allowsHitTesting(isActive)
            .accessibilityHidden(!isActive)
    }

    public var body: some View {
        VStack(spacing: 0) {
            if let err = store.lastError, !err.isEmpty {
                HStack(spacing: 8) {
                    Image(systemName: "exclamationmark.triangle.fill")
                        .font(.caption)
                        .foregroundStyle(.red)
                    Text(err)
                        .font(.caption)
                        .foregroundStyle(.red)
                        .lineLimit(2)
                    Spacer()
                    Button("Dismiss") { store.dismissError() }
                        .buttonStyle(.borderless)
                        .controlSize(.small)
                }
                .padding(.horizontal, 16)
                .padding(.vertical, 8)
                .background(Color.red.opacity(0.10))
                Divider()
            }

            if usesExternalToolbarTabs {
                preMountedTabsStack
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
            } else {
                TabView(selection: $navigation.settingsTab) {
                    generalTab
                        .tabItem {
                            Label(
                                SettingsSectionTab.general.rawValue,
                                systemImage: SettingsSectionTab.general.symbolName
                            )
                        }
                        .tag(SettingsSectionTab.general)

                    listenersAndBypassTab
                        .tabItem {
                            Label(
                                SettingsSectionTab.accessPorts.rawValue,
                                systemImage: SettingsSectionTab.accessPorts.symbolName
                            )
                        }
                        .tag(SettingsSectionTab.accessPorts)

                    virtualInterfaceTab
                        .tabItem {
                            Label(
                                SettingsSectionTab.virtualInterface.rawValue,
                                systemImage: SettingsSectionTab.virtualInterface.symbolName
                            )
                        }
                        .tag(SettingsSectionTab.virtualInterface)

                    dnsAndPolicyTab
                        .tabItem {
                            Label(
                                SettingsSectionTab.dnsHosts.rawValue,
                                systemImage: SettingsSectionTab.dnsHosts.symbolName
                            )
                        }
                        .tag(SettingsSectionTab.dnsHosts)

                    appearanceTab
                        .tabItem {
                            Label(
                                SettingsSectionTab.appearance.rawValue,
                                systemImage: SettingsSectionTab.appearance.symbolName
                            )
                        }
                        .tag(SettingsSectionTab.appearance)
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)
            }
        }
        #if os(macOS)
        .frame(minWidth: 660, idealWidth: 680, minHeight: 500, idealHeight: 520)
        .onReceive(NotificationCenter.default.publisher(for: NSWindow.willCloseNotification)) { note in
            if let win = note.object as? NSWindow,
               win.identifier?.rawValue == "settings",
               let activeField = focusedField
            {
                focusedField = nil
                commitField(activeField)
            }
        }
        #endif
        .task {
            syncLaunchAtLoginStatus()
            if store.compiledProfile != nil || store.daemonSettings != nil {
                hydrate()
            }
            updateCachedQrCode(for: store.telegramLinks?.links.first)

            var fetchedProfileOrSettings = false
            if store.compiledProfile == nil {
                await store.refreshCompiledProfile()
                fetchedProfileOrSettings = true
            }
            if store.daemonSettings == nil {
                await store.refreshDaemonSettings()
                fetchedProfileOrSettings = true
            }
            if store.telegramLinks == nil {
                await store.refreshTelegramLinks(regenerateSecret: false, coverDomain: nil)
                updateCachedQrCode(for: store.telegramLinks?.links.first)
            }
            if store.enginePerformance == nil {
                await store.refreshEnginePerformance(silent: true)
            }
            if fetchedProfileOrSettings || !hydrated {
                hydrate()
            }
        }
        .onChange(of: store.telegramLinks?.links.first) { _, next in
            updateCachedQrCode(for: next)
        }
        .onChange(of: navigation.settingsTab) { _, _ in
            if let activeField = focusedField {
                focusedField = nil
                commitField(activeField)
            }
        }
        .onChange(of: store.activeProfileName) { _, _ in
            focusedField = nil
            hydrate()
        }
        .onChange(of: store.compiledProfile) { _, _ in
            if focusedField == nil {
                hydrate()
            }
        }
        .onChange(of: store.daemonSettings) { _, _ in
            if focusedField == nil {
                hydrate()
            }
        }
        .onChange(of: focusedField) { previous, _ in
            if let previous {
                commitField(previous)
            }
        }
    }

    // MARK: - Tab 1: General

    private var generalTab: some View {
        Form {
            Section("Startup & Profile Sync") {
                #if os(macOS)
                Toggle(
                    "Launch Velum at Login",
                    isOn: Binding(
                        get: { launchAtLoginStatus == .enabled },
                        set: { enabled in updateLaunchAtLogin(enabled: enabled) }
                    )
                )
                if launchAtLoginStatus == .requiresApproval {
                    HStack {
                        Text("Requires approval in macOS System Settings -> Login Items.")
                            .font(.caption)
                            .foregroundStyle(.orange)
                        Spacer()
                        Button("Open Login Items...") {
                            VelumPlatformBridge.openLoginItemsSettings?()
                        }
                        .controlSize(.small)
                    }
                }
                if let launchAtLoginError {
                    Text(launchAtLoginError)
                        .font(.caption)
                        .foregroundStyle(.red)
                }
                #endif

                Toggle(
                    "Auto-reload external profile edits",
                    isOn: Binding(
                        get: { autoReloadProfile },
                        set: { next in
                            autoReloadProfile = next
                            applyDaemonPatch(DaemonSettingsPatch(autoReloadProfile: next))
                        }
                    )
                )
            }

            Section("GeoIP Database (Country.mmdb)") {
                HStack(spacing: 10) {
                    Text("Status")
                        .font(.body)
                    Spacer()
                    Text(geoipStatusLabel)
                        .font(.callout)
                        .foregroundStyle(.secondary)
                    Button("Update Now") {
                        Task {
                            if await store.updateGeoIpDatabase() {
                                flashSaved("GeoIP updated")
                            }
                        }
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                    .fixedSize(horizontal: true, vertical: false)
                    .disabled(store.isBusy)
                }

                stackedInputRow(
                    "Profile GeoIP MMDB URL",
                    subtitle: "Profile key: geoip-maxmind-url",
                    prompt: "https://raw.githubusercontent.com/Loyalsoldier/geoip/release/Country.mmdb",
                    text: $profileGeoipUrl,
                    field: .profileGeoipUrl,
                    helpText: "Profile key: [General] geoip-maxmind-url"
                )

                stackedInputRow(
                    "Local GeoIP URL Override",
                    subtitle: "Machine-local override",
                    prompt: "Optional machine-local MMDB URL (leaves .conf untouched)",
                    text: $geoipCustomUrl,
                    field: .geoipCustomUrl,
                    helpText: "Stored in daemon-settings.json without modifying the profile"
                )

                Toggle(
                    "Automatically update GeoIP weekly",
                    isOn: Binding(
                        get: { autoUpdateGeoipWeekly },
                        set: { next in
                            autoUpdateGeoipWeekly = next
                            applyDaemonPatch(DaemonSettingsPatch(autoUpdateGeoipWeekly: next))
                        }
                    )
                )
            }

            Section("Engine Memory Footprint") {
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
                        "Active Flows",
                        "\(perf.activeTcpFlows) TCP \u{00B7} \(perf.activeUdpFlows) UDP"
                    )
                    footprintRow(
                        "Fake-IP Pool / DNS Cache",
                        "\(perf.fakeIpAllocated)/\(perf.fakeIpCapacity) \u{00B7} \(perf.dnsCacheEntries) cached"
                    )
                } else {
                    Text("Engine footprint metrics unavailable.")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
            }
        }
        .formStyle(.grouped)
    }

    // MARK: - Tab 2: Listeners & Bypass

    private var listenersAndBypassTab: some View {
        Form {
            Section("Local Listeners") {
                Toggle(
                    "Allow Wi-Fi & LAN Access",
                    isOn: Binding(
                        get: { allowWifiAccess },
                        set: { next in
                            allowWifiAccess = next
                            commitGeneralKey("allow-wifi-access", value: next ? "true" : "false")
                        }
                    )
                )
                .velumHelp("Profile key: [General] allow-wifi-access")

                inlineInputRow(
                    "HTTP Proxy Listener",
                    prompt: "127.0.0.1:23333",
                    text: $httpListen,
                    field: .httpListen,
                    width: 204,
                    helpText: "Profile key: [General] http-listen"
                )

                inlineInputRow(
                    "SOCKS5 Proxy Listener",
                    prompt: "127.0.0.1:1080",
                    text: $socks5Listen,
                    field: .socks5Listen,
                    width: 204,
                    helpText: "Profile key: [General] socks5-listen"
                )

                inlineInputRow(
                    "Telegram MTProto Listener",
                    prompt: "127.0.0.1:5753 (optional)",
                    text: $mtprotoListen,
                    field: .mtprotoListen,
                    width: 204,
                    helpText: "Profile key: [General] mtproto-listen"
                )

                Picker(
                    "MTProto IPv6 Mode",
                    selection: Binding(
                        get: { mtprotoIpv6 },
                        set: { next in
                            mtprotoIpv6 = next
                            switch next {
                            case .followProfile:
                                commitRemoveGeneralKey("mtproto-ipv6")
                            case .enabled:
                                commitGeneralKey("mtproto-ipv6", value: "true")
                            case .disabled:
                                commitGeneralKey("mtproto-ipv6", value: "false")
                            }
                        }
                    )
                ) {
                    ForEach(MtProtoIpv6Choice.allCases) { item in
                        Text(item.displayLabel).tag(item)
                    }
                }
                .velumHelp("Profile key: [General] mtproto-ipv6")
            }

            Section("System Proxy Bypass") {
                stackedInputRow(
                    "Bypass Hosts & Subnets",
                    subtitle: "Comma-separated hosts, wildcards, and CIDRs",
                    prompt: "127.0.0.1, 192.168.0.0/16, 10.0.0.0/8, localhost, *.local",
                    text: $skipProxy,
                    field: .skipProxy,
                    helpText: "Profile key: [General] skip-proxy"
                )

                Toggle(
                    "Exclude Simple Hostnames",
                    isOn: Binding(
                        get: { excludeSimpleHostnames },
                        set: { next in
                            excludeSimpleHostnames = next
                            commitGeneralKey(
                                "exclude-simple-hostnames",
                                value: next ? "true" : "false"
                            )
                        }
                    )
                )
                .velumHelp("Profile key: [General] exclude-simple-hostnames")
            }

            Section("Telegram MTProto Deep Links") {
                VStack(alignment: .leading, spacing: 6) {
                    Text("Fake-TLS Cover Domain")
                        .font(.body)
                        .foregroundStyle(.primary)
                    HStack(spacing: 8) {
                        TextField(
                            "",
                            text: $coverDomain,
                            prompt: Text("Optional cover domain (e.g. www.apple.com)")
                        )
                        .labelsHidden()
                        .velumRoundedTextField()
                        .font(.system(size: 12.5, design: .monospaced))
                        Button("Regenerate Secret") {
                            Task { await store.regenerateTelegramSecret(coverDomain: coverDomain) }
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.small)
                        .fixedSize(horizontal: true, vertical: false)
                        .disabled(store.isBusy)
                    }
                }
                .padding(.vertical, 2)

                if let tg = store.telegramLinks, !tg.links.isEmpty {
                    ForEach(tg.links, id: \.self) { link in
                        HStack(spacing: 8) {
                            VelumTruncatingText(
                                link,
                                tooltip: link,
                                truncationMode: .middle,
                                monospaced: true,
                                fontSize: 11
                            )
                            Spacer()
                            Button(copiedLink == link ? "Copied" : "Copy") {
                                VelumClipboard.copy(link)
                                copiedLink = link
                            }
                            .buttonStyle(.bordered)
                            .controlSize(.mini)
                        }
                    }

                    if let qrImage = cachedQrImage {
                        HStack {
                            qrImage
                                .frame(width: 92, height: 92)
                                .clipShape(RoundedRectangle(cornerRadius: 6))
                            Text("Scan in Telegram on iOS or macOS to add this local MTProto proxy.")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                    }
                } else {
                    Text("Configure mtproto-listen and regenerate a secret to generate tg://proxy links.")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
            }
        }
        .formStyle(.grouped)
    }

    // MARK: - Tab 3: Virtual Interface

    private var virtualInterfaceTab: some View {
        Form {
            Section("IPv6 & Lockdown") {
                Toggle(
                    "Enable IPv6 Outbound",
                    isOn: Binding(
                        get: { ipv6 },
                        set: { next in
                            ipv6 = next
                            commitGeneralKey("ipv6", value: next ? "true" : "false")
                        }
                    )
                )
                .velumHelp("Profile key: [General] ipv6")

                Toggle(
                    "Enable IPv6 Virtual Interface",
                    isOn: Binding(
                        get: { ipv6Vif },
                        set: { next in
                            ipv6Vif = next
                            commitGeneralKey("ipv6-vif", value: next ? "true" : "false")
                        }
                    )
                )
                .velumHelp("Profile key: [General] ipv6-vif")

                Toggle(
                    "Fail-Closed pf Lockdown",
                    isOn: Binding(
                        get: { vifLockdown },
                        set: { next in
                            vifLockdown = next
                            commitGeneralKey("vif-lockdown", value: next ? "true" : "false")
                        }
                    )
                )
                .velumHelp("Profile key: [General] vif-lockdown")
            }

            Section("Routing Scope") {
                Toggle(
                    "Include All Networks",
                    isOn: Binding(
                        get: { includeAllNetworks },
                        set: { next in
                            includeAllNetworks = next
                            commitGeneralKey(
                                "include-all-networks",
                                value: next ? "true" : "false"
                            )
                        }
                    )
                )
                .velumHelp("Profile key: [General] include-all-networks")

                Toggle(
                    "Include Local LAN Subnets",
                    isOn: Binding(
                        get: { includeLocalNetworks },
                        set: { next in
                            includeLocalNetworks = next
                            commitGeneralKey(
                                "include-local-networks",
                                value: next ? "true" : "false"
                            )
                        }
                    )
                )
                .velumHelp("Profile key: [General] include-local-networks")

                stackedInputRow(
                    "Excluded TUN Routes",
                    subtitle: "Comma-separated IPv4/IPv6 CIDRs bypassing utun",
                    prompt: "e.g. 10.8.0.0/16, 172.20.0.0/14",
                    text: $tunExcludedRoutes,
                    field: .tunExcludedRoutes,
                    helpText: "Profile key: [General] tun-excluded-routes"
                )
            }
        }
        .formStyle(.grouped)
    }

    // MARK: - Tab 4: DNS & Policy

    private var dnsAndPolicyTab: some View {
        Form {
            Section("DNS Resolvers & Fake-IP") {
                Picker(
                    "Bootstrap DNS",
                    selection: Binding(
                        get: { dnsMode },
                        set: { next in
                            dnsMode = next
                            if next == .system {
                                commitGeneralKey("dns-server", value: "system")
                            } else if !customDnsServer.trimmingCharacters(in: .whitespaces).isEmpty {
                                commitGeneralKey("dns-server", value: customDnsServer)
                            }
                        }
                    )
                ) {
                    ForEach(DnsServerMode.allCases) { mode in
                        Text(mode.rawValue).tag(mode)
                    }
                }
                .pickerStyle(.segmented)

                if dnsMode == .custom {
                    stackedInputRow(
                        "Custom System DNS",
                        subtitle: "Comma-separated plaintext bootstrap DNS IPs",
                        prompt: "223.5.5.5, 119.29.29.29",
                        text: $customDnsServer,
                        field: .customDnsServer,
                        helpText: "Profile key: [General] dns-server"
                    )
                }

                stackedInputRow(
                    "Encrypted DNS (Direct)",
                    subtitle: "DoQ resolvers for DIRECT traffic, proxy servers, and Always Real-IP",
                    prompt: "quic://223.5.5.5",
                    text: $encryptedDns,
                    field: .encryptedDns,
                    helpText: "Profile key: [General] encrypted-dns-server"
                )

                stackedInputRow(
                    "Remote DNS for IP Rules (Optional)",
                    subtitle: "Queried via proxy for non-no-resolve IP/GEOIP rules; leave empty for zero-RTT Fake-IP",
                    prompt: "quic://dns.adguard-dns.com",
                    text: $ruleDns,
                    field: .ruleDns,
                    helpText: "Profile key: [General] rule-dns-server"
                )

                stackedInputRow(
                    "Always Real-IP Domains",
                    subtitle: "Comma-separated domains exempt from Fake-IP",
                    prompt: "*.srv.nintendo.net, *.stun.playstation.net",
                    text: $alwaysRealIp,
                    field: .alwaysRealIp,
                    helpText: "Profile key: [General] always-real-ip"
                )

                inlineInputRow(
                    "Hijack Plaintext DNS",
                    prompt: "*:53",
                    text: $hijackDns,
                    field: .hijackDns,
                    width: 176,
                    helpText: "Profile key: [General] hijack-dns"
                )

                Toggle(
                    "Read /etc/hosts",
                    isOn: Binding(
                        get: { readEtcHosts },
                        set: { next in
                            readEtcHosts = next
                            commitGeneralKey("read-etc-hosts", value: next ? "true" : "false")
                        }
                    )
                )
                .velumHelp("Profile key: [General] read-etc-hosts")

                Toggle(
                    "Use Local [Host] Items for Proxies",
                    isOn: Binding(
                        get: { useLocalHostItemForProxy },
                        set: { next in
                            useLocalHostItemForProxy = next
                            commitGeneralKey(
                                "use-local-host-item-for-proxy",
                                value: next ? "true" : "false"
                            )
                        }
                    )
                )
                .velumHelp("Profile key: [General] use-local-host-item-for-proxy")
            }

            Section("QUIC, UDP & Latency Probing") {
                Picker(
                    "QUIC Blocking Policy",
                    selection: Binding(
                        get: { blockQuic },
                        set: { next in
                            blockQuic = next
                            commitGeneralKey("block-quic", value: next.surgeValue)
                        }
                    )
                ) {
                    ForEach(BlockQuicMode.allCases, id: \.self) { mode in
                        Text(mode.surgeValue).tag(mode)
                    }
                }
                .velumHelp("Profile key: [General] block-quic")

                Picker(
                    "Unsupported UDP Behaviour",
                    selection: Binding(
                        get: { udpUnsupported },
                        set: { next in
                            udpUnsupported = next
                            commitGeneralKey(
                                "udp-policy-not-supported-behaviour",
                                value: next.surgeValue
                            )
                        }
                    )
                ) {
                    ForEach(UdpUnsupportedBehaviour.allCases, id: \.self) { beh in
                        Text(beh.surgeValue).tag(beh)
                    }
                }
                .velumHelp("Profile key: [General] udp-policy-not-supported-behaviour")

                stackedInputRow(
                    "Direct Connectivity Test URL",
                    subtitle: "HTTP 204 endpoint for direct underlay checks",
                    prompt: "http://wifi.vivo.com.cn/generate_204",
                    text: $internetTestUrl,
                    field: .internetTestUrl,
                    helpText: "Profile key: [General] internet-test-url"
                )

                stackedInputRow(
                    "Proxy Benchmark Test URL",
                    subtitle: "HTTP 204 endpoint for proxy latency probes",
                    prompt: "http://cp.cloudflare.com/generate_204",
                    text: $proxyTestUrl,
                    field: .proxyTestUrl,
                    helpText: "Profile key: [General] proxy-test-url"
                )

                stackedInputRow(
                    "UDP Relay Test Target",
                    subtitle: "domain@dns_ip:port probed over UDP relay",
                    prompt: "google.com@1.1.1.1:53",
                    text: $proxyTestUdp,
                    field: .proxyTestUdp,
                    helpText: "Profile key: [General] proxy-test-udp"
                )

                inlineInputRow(
                    "Test Timeout (Seconds)",
                    prompt: "5",
                    text: $testTimeoutSecs,
                    field: .testTimeout,
                    width: 88,
                    digitsOnly: true,
                    helpText: "Profile key: [General] test-timeout"
                )
            }

            Section("Logging") {
                Picker(
                    "Profile Log Level",
                    selection: Binding(
                        get: { profileLogLevel },
                        set: { next in
                            profileLogLevel = next
                            if next == .defaultLevel {
                                commitRemoveGeneralKey("loglevel")
                            } else {
                                commitGeneralKey("loglevel", value: next.rawValue)
                            }
                        }
                    )
                ) {
                    ForEach(ProfileLogLevelChoice.allCases) { item in
                        Text(item.displayLabel).tag(item)
                    }
                }
                .velumHelp("Profile key: [General] loglevel")

                Picker(
                    "Machine-local Log Override",
                    selection: Binding(
                        get: { logLevelChoice },
                        set: { next in
                            logLevelChoice = next
                            let patch = next == .followProfile
                                ? DaemonSettingsPatch(clearLogLevelOverride: true)
                                : DaemonSettingsPatch(logLevelOverride: next.asLogLevel)
                            applyDaemonPatch(patch)
                        }
                    )
                ) {
                    ForEach(LogLevelChoice.allCases) { item in
                        Text(item.displayLabel).tag(item)
                    }
                }
            }
        }
        .formStyle(.grouped)
    }

    // MARK: - Tab 5: Appearance

    private var appearanceTab: some View {
        let goodMs = preferences.proxyGoodRttMs
        let warnMs = preferences.proxyWarnRttMs

        return Form {
            Section("Theme & Menu Bar") {
                Picker("Appearance", selection: $preferences.themeMode) {
                    ForEach(VelumThemeMode.allCases) { theme in
                        Text(theme.displayLabel).tag(theme)
                    }
                }
                .pickerStyle(.segmented)

                Toggle(
                    "Show live transfer rate in menu bar",
                    isOn: $preferences.showSpeedInMenuBar
                )
                Toggle(
                    "Show outbound mode badge (R / G / D) in menu bar",
                    isOn: $preferences.showOutboundModeInMenuBar
                )
                Toggle(
                    "Show connectivity quality in menu bar menu",
                    isOn: $preferences.showConnectivityQualityInMenu
                )
                Toggle(
                    "Show modules menu in menu bar",
                    isOn: $preferences.showModulesMenuInMenuBar
                )
                Toggle(
                    "Dim menu bar icon when proxy is inactive",
                    isOn: $preferences.grayOutWhenInactive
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
                    .font(.callout.monospacedDigit())
                    #else
                    Text("\(goodMs) ms").font(.callout.monospacedDigit())
                    #endif
                }

                HStack(spacing: 10) {
                    VelumLatencyPillView(
                        state: .measured(ms: goodMs + 25, tier: .warn)
                    )
                    Text("Warn (< \(warnMs) ms)")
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
                    .font(.callout.monospacedDigit())
                    #else
                    Text("\(warnMs) ms").font(.callout.monospacedDigit())
                    #endif
                }

                HStack(spacing: 10) {
                    VelumLatencyPillView(
                        state: .measured(ms: warnMs + 100, tier: .critical)
                    )
                    Text("Critical (>= \(warnMs) ms or Failed)")
                        .foregroundStyle(.secondary)
                    Spacer()
                    Button("Reset (200 / 500 ms)") {
                        preferences.resetLatencyThresholdsToDefaults()
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                }
            }
        }
        .formStyle(.grouped)
    }

    // MARK: - Instant Auto-Apply Helpers

    private func commitGeneralKey(_ key: String, value: String) {
        guard !isHydrating && hydrated else { return }
        let trimmed = value.trimmingCharacters(in: .whitespacesAndNewlines)
        if lastCommittedValues[key] == trimmed { return }
        let mutation: ConfigMutation = trimmed.isEmpty
            ? .removeGeneralKey(key: key)
            : .setGeneralKey(key: key, value: trimmed)
        Task {
            if await store.applyMutations([mutation]) {
                lastCommittedValues[key] = trimmed
                flashSaved("Saved")
            }
        }
    }

    private func commitRemoveGeneralKey(_ key: String) {
        guard !isHydrating && hydrated else { return }
        Task {
            if await store.applyMutations([.removeGeneralKey(key: key)]) {
                lastCommittedValues[key] = ""
                flashSaved("Saved")
            }
        }
    }

    private func applyDaemonPatch(_ patch: DaemonSettingsPatch, committedKey: (String, String)? = nil) {
        guard !isHydrating && hydrated else { return }
        Task {
            if await store.updateDaemonSettings(patch) {
                if let (k, v) = committedKey {
                    lastCommittedValues[k] = v
                }
                flashSaved("Saved")
            }
        }
    }

    private func commitField(_ field: FocusedTextField) {
        guard !isHydrating && hydrated else { return }
        switch field {
        case .profileGeoipUrl:
            commitGeneralKey("geoip-maxmind-url", value: profileGeoipUrl)
        case .geoipCustomUrl:
            let trimmed = geoipCustomUrl.trimmingCharacters(in: .whitespacesAndNewlines)
            if lastCommittedValues["__geoip_custom"] == trimmed { return }
            applyDaemonPatch(
                DaemonSettingsPatch(geoipCustomUrl: trimmed),
                committedKey: ("__geoip_custom", trimmed)
            )
        case .httpListen:
            commitGeneralKey("http-listen", value: httpListen)
        case .socks5Listen:
            commitGeneralKey("socks5-listen", value: socks5Listen)
        case .mtprotoListen:
            commitGeneralKey("mtproto-listen", value: mtprotoListen)
        case .skipProxy:
            commitGeneralKey("skip-proxy", value: skipProxy)
        case .tunExcludedRoutes:
            commitGeneralKey("tun-excluded-routes", value: tunExcludedRoutes)
        case .customDnsServer:
            if dnsMode == .custom {
                commitGeneralKey("dns-server", value: customDnsServer)
            }
        case .encryptedDns:
            commitGeneralKey("encrypted-dns-server", value: encryptedDns)
        case .ruleDns:
            commitGeneralKey("rule-dns-server", value: ruleDns)
        case .alwaysRealIp:
            commitGeneralKey("always-real-ip", value: alwaysRealIp)
        case .hijackDns:
            commitGeneralKey("hijack-dns", value: hijackDns)
        case .internetTestUrl:
            commitGeneralKey("internet-test-url", value: internetTestUrl)
        case .proxyTestUrl:
            commitGeneralKey("proxy-test-url", value: proxyTestUrl)
        case .proxyTestUdp:
            commitGeneralKey("proxy-test-udp", value: proxyTestUdp)
        case .testTimeout:
            let trimmed = testTimeoutSecs.trimmingCharacters(in: .whitespacesAndNewlines)
            if let secs = UInt64(trimmed), secs > 0 {
                commitGeneralKey("test-timeout", value: String(secs))
            }
        }
    }

    private func flashSaved(_ message: String) {
        saveIndicatorMessage = message
        Task {
            try? await Task.sleep(for: .seconds(1.8))
            if saveIndicatorMessage == message {
                saveIndicatorMessage = nil
            }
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
            return "\(installedText) \u{00B7} Updated \(formatted)"
        }
        return installedText
    }

    /// Two-line grouped-form row pairing a standard `Font.body` San Francisco title (matching
    /// adjacent `Toggle` and `Picker` rows) with a full-width rounded monospaced input box below
    /// for URLs, comma-separated CIDRs, domain lists, and DoQ endpoints (`V011`).
    private func stackedInputRow(
        _ title: String,
        subtitle: String? = nil,
        prompt: String,
        text: Binding<String>,
        field: FocusedTextField,
        helpText: String? = nil
    ) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            VStack(alignment: .leading, spacing: 2) {
                Text(title)
                    .font(.body)
                    .foregroundStyle(.primary)
                if let subtitle, !subtitle.isEmpty {
                    Text(subtitle)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }
            TextField("", text: text, prompt: Text(prompt))
                .labelsHidden()
                .velumRoundedTextField()
                .font(.system(size: 12.5, design: .monospaced))
                .focused($focusedField, equals: field)
                .onSubmit { commitField(field) }
                .frame(maxWidth: .infinity)
        }
        .padding(.vertical, 3)
        .velumOptionalHelp(helpText)
    }

    /// Single-line grouped-form row pairing a standard `Font.body` San Francisco title with a
    /// fixed-width trailing rounded monospaced input box so applying `.monospaced()` never alters
    /// the row title font (`V011`).
    private func inlineInputRow(
        _ title: String,
        prompt: String,
        text: Binding<String>,
        field: FocusedTextField,
        width: CGFloat = 196,
        digitsOnly: Bool = false,
        helpText: String? = nil
    ) -> some View {
        HStack(alignment: .center, spacing: 12) {
            Text(title)
                .font(.body)
                .foregroundStyle(.primary)
            Spacer(minLength: 8)
            TextField("", text: text, prompt: Text(prompt))
                .labelsHidden()
                .velumRoundedTextField()
                .font(
                    digitsOnly
                        ? .system(size: 12.5).monospacedDigit()
                        : .system(size: 12.5, design: .monospaced)
                )
                .focused($focusedField, equals: field)
                .onSubmit { commitField(field) }
                .frame(width: width)
        }
        .velumOptionalHelp(helpText)
    }

    private func footprintRow(_ label: String, _ value: String) -> some View {
        HStack {
            Text(label)
                .font(.body)
            Spacer()
            Text(value)
                .font(.callout.monospacedDigit())
                .foregroundStyle(.secondary)
        }
    }

    private func updateCachedQrCode(for link: String?) {
        guard link != cachedQrLink else { return }
        cachedQrLink = link
        if let link, !link.isEmpty {
            cachedQrImage = QRCodeGenerator.generateSwiftUIImage(from: link, scale: 4)
        } else {
            cachedQrImage = nil
        }
    }

    private func hydrate() {
        isHydrating = true
        defer {
            isHydrating = false
            hydrated = true
        }
        if let g = store.compiledProfile?.general {
            ipv6 = g.ipv6
            ipv6Vif = g.ipv6Vif
            vifLockdown = g.vifLockdown
            includeAllNetworks = g.includeAllNetworks
            includeLocalNetworks = g.includeLocalNetworks
            tunExcludedRoutes = g.tunExcludedRoutes.joined(separator: ", ")
            profileGeoipUrl = g.geoipMaxmindUrl ?? ""

            allowWifiAccess = g.allowWifiAccess
            httpListen = g.httpListen ?? ""
            socks5Listen = g.socks5Listen ?? ""
            mtprotoListen = g.mtprotoListen ?? ""
            mtprotoIpv6 = MtProtoIpv6Choice.fromOptional(g.mtprotoIpv6)
            skipProxy = g.skipProxy.joined(separator: ", ")
            excludeSimpleHostnames = g.excludeSimpleHostnames

            let trimmedDns = g.dnsServer.map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            if trimmedDns.isEmpty
                || (trimmedDns.count == 1 && trimmedDns[0].lowercased() == "system")
            {
                dnsMode = .system
                customDnsServer = ""
            } else {
                dnsMode = .custom
                customDnsServer = trimmedDns.joined(separator: ", ")
            }
            encryptedDns = g.encryptedDnsServer.joined(separator: ", ")
            ruleDns = g.ruleDnsServer.joined(separator: ", ")
            alwaysRealIp = g.alwaysRealIp.joined(separator: ", ")
            hijackDns = g.hijackDns.joined(separator: ", ")
            readEtcHosts = g.readEtcHosts
            useLocalHostItemForProxy = g.useLocalHostItemForProxy

            blockQuic = g.blockQuic
            udpUnsupported = g.udpPolicyNotSupportedBehaviour
            internetTestUrl = g.internetTestUrl ?? ""
            proxyTestUrl = g.proxyTestUrl ?? ""
            proxyTestUdp = g.proxyTestUdp ?? ""
            testTimeoutSecs = String(g.testTimeoutSecs)
            profileLogLevel = ProfileLogLevelChoice.fromRaw(g.loglevel)

            lastCommittedValues = [
                "geoip-maxmind-url": profileGeoipUrl,
                "http-listen": httpListen,
                "socks5-listen": socks5Listen,
                "mtproto-listen": mtprotoListen,
                "skip-proxy": skipProxy,
                "tun-excluded-routes": tunExcludedRoutes,
                "dns-server": dnsMode == .system ? "system" : customDnsServer,
                "encrypted-dns-server": encryptedDns,
                "rule-dns-server": ruleDns,
                "always-real-ip": alwaysRealIp,
                "hijack-dns": hijackDns,
                "internet-test-url": internetTestUrl,
                "proxy-test-url": proxyTestUrl,
                "proxy-test-udp": proxyTestUdp,
                "test-timeout": testTimeoutSecs,
            ]
        }
        if let settings = store.daemonSettings {
            autoReloadProfile = settings.autoReloadProfile
            geoipCustomUrl = settings.geoipCustomUrl ?? ""
            autoUpdateGeoipWeekly = settings.autoUpdateGeoipWeekly
            logLevelChoice = LogLevelChoice.fromOverride(settings.logLevelOverride)
            lastCommittedValues["__geoip_custom"] = geoipCustomUrl
        }
    }
}

private extension View {
    @ViewBuilder
    func velumHelp(_ text: String) -> some View {
        #if !os(tvOS)
        self.help(text)
        #else
        self
        #endif
    }

    @ViewBuilder
    func velumOptionalHelp(_ text: String?) -> some View {
        #if !os(tvOS)
        if let text, !text.isEmpty {
            self.help(text)
        } else {
            self
        }
        #else
        self
        #endif
    }
}
#endif
