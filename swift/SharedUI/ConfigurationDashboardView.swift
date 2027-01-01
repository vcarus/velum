#if canImport(SwiftUI)
import Darwin
import SwiftUI

/// Sub-tabs inside Page 4 (Two-Way CST Configuration Suite) (V001).
public enum ConfigurationTab: String, CaseIterable, Identifiable, Sendable {
    case profiles = "Profiles"
    case generalAndDns = "General & DNS"
    case proxiesAndGroups = "Proxies & Groups"
    case rulesAndResources = "Rules & Resources"
    case rawConf = "Raw .conf"

    public var id: String { rawValue }
}

/// Page 4 of the Velum Dashboard: lossless Two-Way CST Configuration Suite backed by
/// `ApplyConfigMutations`, `GetRawProfile`, `SaveRawProfile`, `GetTelegramLinks`, and the
/// `Surge.conf` Import Wizard (V001).
public struct ConfigurationDashboardView: View {
    @Bindable public var store: VelumStore
    @State private var selectedTab: ConfigurationTab = .profiles
    @State private var showImportWizard: Bool = false

    public init(store: VelumStore) {
        self.store = store
    }

    public var body: some View {
        VStack(spacing: 0) {
            HStack(spacing: 12) {
                Picker("Section", selection: $selectedTab) {
                    ForEach(ConfigurationTab.allCases) { tab in
                        Text(tab.rawValue).tag(tab)
                    }
                }
                .pickerStyle(.segmented)
                .labelsHidden()
                .frame(maxWidth: 640)
                Spacer()
            }
            .padding(.horizontal, 20)
            .padding(.vertical, 12)

            if let warnings = store.compiledProfile?.warnings, !warnings.isEmpty {
                warningSummaryStrip(warnings)
            }

            Divider()

            Group {
                switch selectedTab {
                case .profiles:
                    ProfilesManagerTab(store: store, showImportWizard: $showImportWizard)
                case .generalAndDns:
                    GeneralInboundDnsTab(store: store)
                case .proxiesAndGroups:
                    ProxiesAndGroupsTab(store: store)
                case .rulesAndResources:
                    RulesAndResourcesTab(store: store)
                case .rawConf:
                    RawConfEditorTab(store: store)
                }
            }
        }
        .task {
            await store.loadConfiguration()
        }
        .sheet(isPresented: $showImportWizard) {
            SurgeImportWizardSheet(store: store, isPresented: $showImportWizard)
        }
    }

    private func warningSummaryStrip(_ warnings: [ProfileWarning]) -> some View {
        ScrollView(.horizontal, showsIndicators: false) {
            HStack(spacing: 8) {
                Label("\(warnings.count) profile warnings", systemImage: "exclamationmark.triangle.fill")
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(.orange)
                ForEach(warnings.prefix(4)) { warning in
                    Text(warning.message)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .padding(.horizontal, 8)
                        .padding(.vertical, 3)
                        .background(Color.orange.opacity(0.12), in: Capsule())
                }
            }
            .padding(.horizontal, 20)
            .padding(.bottom, 8)
        }
    }
}

// MARK: - Subtab 1: Profiles Manager & Surge Import Wizard

private struct ProfilesManagerTab: View {
    @Bindable var store: VelumStore
    @Binding var showImportWizard: Bool

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 16) {
                HStack {
                    Text("Installed Profiles")
                        .font(.headline)
                    Spacer()
                    Button {
                        showImportWizard = true
                    } label: {
                        Label("Import Surge.conf...", systemImage: "square.and.arrow.down")
                    }
                    .buttonStyle(.borderedProminent)

                    Button {
                        Task { await store.reloadProfile() }
                    } label: {
                        Label("Reload Active", systemImage: "arrow.clockwise")
                    }
                    .buttonStyle(.bordered)
                }

                if store.profiles.isEmpty {
                    Text("No profiles returned by velumd.")
                        .foregroundStyle(.secondary)
                } else {
                    VStack(spacing: 10) {
                        ForEach(store.profiles) { profile in
                            HStack {
                                Image(
                                    systemName: profile.active ? "checkmark.circle.fill" : "doc.text"
                                )
                                .foregroundStyle(profile.active ? Color.green : Color.secondary)

                                VStack(alignment: .leading, spacing: 2) {
                                    Text(profile.name)
                                        .font(.headline)
                                    Text(
                                        "\(profile.proxyCount) proxies, \(profile.ruleCount) rules"
                                    )
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                                }

                                Spacer()

                                if profile.active {
                                    CapabilityChip("ACTIVE", tint: .green)
                                } else {
                                    Button("Activate") {
                                        Task { await store.switchProfile(name: profile.name) }
                                    }
                                    .buttonStyle(.bordered)
                                }
                            }
                            .padding(12)
                            .background(
                                .quaternary.opacity(0.45),
                                in: RoundedRectangle(cornerRadius: 10)
                            )
                        }
                    }
                }
            }
            .padding(20)
        }
    }
}

/// Interactive `Surge.conf` + optional `bauta.toml` migration sheet invoking
/// `PreviewSurgeImport` and `ApplySurgeImport` (V001).
public struct SurgeImportWizardSheet: View {
    @Bindable public var store: VelumStore
    @Binding public var isPresented: Bool

    @State private var targetProfileName: String = "imported-surge"
    @State private var surgeConfText: String = ""
    @State private var bautaPathInput: String = "/etc/bauta/edge.toml"
    @State private var bautaTomlInput: String = ""
    @State private var bautaTomlEntries: [String: String] = [:]
    @State private var appliedSummary: String?

    public init(store: VelumStore, isPresented: Binding<Bool>) {
        self.store = store
        self._isPresented = isPresented
    }

    public var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack {
                Text("Surge.conf Import Wizard")
                    .font(.title2.bold())
                Spacer()
                Button("Close") { isPresented = false }
                    .buttonStyle(.bordered)
            }

            SheetErrorBanner(store: store)

            HStack(spacing: 12) {
                Text("Target Profile Name:")
                    .font(.subheadline)
                TextField("imported-surge", text: $targetProfileName)
                    .frame(maxWidth: 260)
            }

            HStack(alignment: .top, spacing: 14) {
                VStack(alignment: .leading, spacing: 8) {
                    Text("Source Surge.conf")
                        .font(.headline)
                    #if !os(tvOS)
                    TextEditor(text: $surgeConfText)
                        .font(.system(.caption, design: .monospaced))
                        .frame(minHeight: 160)
                        .overlay(
                            RoundedRectangle(cornerRadius: 8)
                                .stroke(Color.secondary.opacity(0.3))
                        )
                    #else
                    TextField("Surge.conf content", text: $surgeConfText)
                    #endif

                    Text("Companion bauta.toml Entries (Optional)")
                        .font(.subheadline.weight(.semibold))
                    HStack {
                        TextField("--config path", text: $bautaPathInput)
                        Button("Add Entry") {
                            let key = bautaPathInput.trimmingCharacters(in: .whitespacesAndNewlines)
                            if !key.isEmpty && !bautaTomlInput.isEmpty {
                                bautaTomlEntries[key] = bautaTomlInput
                                bautaTomlInput = ""
                            }
                        }
                        .buttonStyle(.bordered)
                    }
                    #if !os(tvOS)
                    TextEditor(text: $bautaTomlInput)
                        .font(.system(.caption, design: .monospaced))
                        .frame(height: 80)
                        .overlay(
                            RoundedRectangle(cornerRadius: 8)
                                .stroke(Color.secondary.opacity(0.3))
                        )
                    #endif

                    if !bautaTomlEntries.isEmpty {
                        ForEach(bautaTomlEntries.keys.sorted(), id: \.self) { path in
                            HStack {
                                Text(path).font(.caption.monospaced())
                                Spacer()
                                Button("Remove") { bautaTomlEntries.removeValue(forKey: path) }
                                    .buttonStyle(.borderless)
                            }
                        }
                    }
                }

                VStack(alignment: .leading, spacing: 8) {
                    Text("Converted Preview & Report")
                        .font(.headline)
                    if let preview = store.surgeImportPreview {
                        VStack(alignment: .leading, spacing: 4) {
                            Text(
                                "Converted \(preview.report.convertedProxies.count) external bauta proxies; \(preview.report.warnings.count) warnings."
                            )
                            .font(.caption)
                            .foregroundStyle(.secondary)
                            if preview.report.addedUdpRejectDefault {
                                CapabilityChip(
                                    "Added udp-policy-not-supported-behaviour = REJECT",
                                    tint: .green
                                )
                            }
                            if !preview.report.skippedSections.isEmpty {
                                Text(
                                    "Inert Surge sections: \(preview.report.skippedSections.joined(separator: ", "))"
                                )
                                .font(.caption)
                                .foregroundStyle(.orange)
                            }
                        }

                        ScrollView {
                            Text(preview.convertedConf)
                                .font(.system(.caption, design: .monospaced))
                                .frame(maxWidth: .infinity, alignment: .leading)
                                .padding(8)
                        }
                        .frame(minHeight: 220)
                        .background(.quaternary.opacity(0.45), in: RoundedRectangle(cornerRadius: 8))
                    } else {
                        ContentUnavailableView(
                            "No Preview Yet",
                            systemImage: "doc.text.magnifyingglass",
                            description: Text("Paste Surge.conf and click Preview Conversion.")
                        )
                    }
                }
            }

            if let appliedSummary {
                Text(appliedSummary)
                    .font(.caption)
                    .foregroundStyle(.green)
            }

            HStack {
                Button("Preview Conversion") {
                    Task {
                        await store.previewSurgeImport(
                            surgeConf: surgeConfText,
                            bautaTomls: bautaTomlEntries
                        )
                    }
                }
                .buttonStyle(.bordered)
                .disabled(surgeConfText.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)

                Spacer()

                Button("Save Imported Profile") {
                    Task {
                        let name = targetProfileName.trimmingCharacters(in: .whitespacesAndNewlines)
                        guard !name.isEmpty else { return }
                        if let report = await store.applySurgeImport(
                            profileName: name,
                            surgeConf: surgeConfText,
                            bautaTomls: bautaTomlEntries
                        ) {
                            appliedSummary =
                                "Saved '\(name)' (\(report.convertedProxies.count) converted proxies)."
                        }
                    }
                }
                .buttonStyle(.borderedProminent)
                .disabled(surgeConfText.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
            }
        }
        .padding(20)
        #if os(macOS)
        .frame(minWidth: 760, minHeight: 520)
        #endif
    }
}

// MARK: - Subtab 2: General, Inbound, Telegram MTProto & DNS + [Host]

private struct GeneralInboundDnsTab: View {
    @Bindable var store: VelumStore

    @State private var httpListen: String = ""
    @State private var socks5Listen: String = ""
    @State private var mtprotoListen: String = ""
    @State private var coverDomain: String = "example.com"
    @State private var dnsServerCsv: String = ""
    @State private var encryptedDnsCsv: String = ""
    @State private var ruleDnsCsv: String = ""
    @State private var alwaysRealIpCsv: String = ""
    @State private var newHostPattern: String = ""
    @State private var newHostValue: String = ""

    var body: some View {
        let general = store.compiledProfile?.general ?? GeneralView()
        ScrollView {
            VStack(alignment: .leading, spacing: 18) {
                inboundListenersSection(general)
                telegramMtprotoSection(general)
                networkingAndSecuritySection(general)
                twoTierDnsSection(general)
                hostsSection
            }
            .padding(20)
        }
        .onAppear { syncFields(from: general) }
        .onChange(of: store.compiledProfile) { _, updated in
            if let g = updated?.general {
                syncFields(from: g)
            }
        }
    }

    private func syncFields(from g: GeneralView) {
        httpListen = g.httpListen ?? ""
        socks5Listen = g.socks5Listen ?? ""
        mtprotoListen = g.mtprotoListen ?? ""
        if let cover = g.mtprotoCoverDomain, !cover.isEmpty {
            coverDomain = cover
        }
        dnsServerCsv = g.dnsServer.joined(separator: ", ")
        encryptedDnsCsv = g.encryptedDnsServer.joined(separator: ", ")
        ruleDnsCsv = g.ruleDnsServer.joined(separator: ", ")
        alwaysRealIpCsv = g.alwaysRealIp.joined(separator: ", ")
    }

    private func inboundListenersSection(_ general: GeneralView) -> some View {
        GroupBox("Local Inbound Listeners") {
            VStack(alignment: .leading, spacing: 10) {
                keyEditorRow(label: "http-listen", placeholder: "127.0.0.1:6152", text: $httpListen) {
                    applyOptionalGeneralKey("http-listen", value: httpListen)
                }
                keyEditorRow(
                    label: "socks5-listen",
                    placeholder: "127.0.0.1:6153",
                    text: $socks5Listen
                ) {
                    applyOptionalGeneralKey("socks5-listen", value: socks5Listen)
                }
                keyEditorRow(
                    label: "mtproto-listen",
                    placeholder: "127.0.0.1:1090",
                    text: $mtprotoListen
                ) {
                    applyOptionalGeneralKey("mtproto-listen", value: mtprotoListen)
                }
                Toggle(
                    "Allow LAN Connections",
                    isOn: boolGeneralBinding(key: "allow-wifi-access", value: general.allowWifiAccess)
                )
            }
            .padding(8)
        }
    }

    private func telegramMtprotoSection(_ general: GeneralView) -> some View {
        GroupBox("Telegram MTProto Inbound & QR Deep Links") {
            VStack(alignment: .leading, spacing: 10) {
                HStack(spacing: 10) {
                    Text(
                        general.mtprotoSecretConfigured
                            ? "Secret: \(general.mtprotoMode?.displayLabel ?? "Configured")"
                            : "No mtproto-secret configured"
                    )
                    .font(.subheadline.weight(.medium))
                    Spacer()
                    TextField("Fake-TLS cover domain", text: $coverDomain)
                        .frame(maxWidth: 220)
                    Button("Generate ee Secret") {
                        Task { await store.regenerateTelegramSecret(coverDomain: coverDomain) }
                    }
                    .buttonStyle(.borderedProminent)
                }

                if let links = store.telegramLinks?.links, !links.isEmpty {
                    ForEach(links, id: \.self) { link in
                        HStack(alignment: .center, spacing: 12) {
                            #if canImport(CoreImage)
                            if let qr = QRCodeGenerator.generateSwiftUIImage(from: link, scale: 6) {
                                qr
                                    .frame(width: 96, height: 96)
                                    .background(Color.white)
                                    .clipShape(RoundedRectangle(cornerRadius: 6))
                            }
                            #endif
                            VStack(alignment: .leading, spacing: 6) {
                                Text(link)
                                    .font(.caption.monospaced())
                                    .lineLimit(2)
                                Button {
                                    VelumClipboard.copy(link)
                                } label: {
                                    Label("Copy tg://proxy Link", systemImage: "doc.on.doc")
                                }
                                .buttonStyle(.bordered)
                            }
                        }
                    }
                }
            }
            .padding(8)
        }
    }

    private func networkingAndSecuritySection(_ general: GeneralView) -> some View {
        GroupBox("Enhanced Mode, IPv6 & Guards") {
            VStack(alignment: .leading, spacing: 10) {
                Toggle(
                    "Fail-Closed Lockdown",
                    isOn: boolGeneralBinding(key: "vif-lockdown", value: general.vifLockdown)
                )
                Toggle(
                    "IPv6 Outbound",
                    isOn: boolGeneralBinding(key: "ipv6", value: general.ipv6)
                )
                Toggle(
                    "IPv6 Virtual Interface",
                    isOn: boolGeneralBinding(key: "ipv6-vif", value: general.ipv6Vif)
                )
                Toggle(
                    "Include Local Networks",
                    isOn: boolGeneralBinding(
                        key: "include-local-networks",
                        value: general.includeLocalNetworks
                    )
                )

                HStack(spacing: 20) {
                    Picker(
                        "Block QUIC",
                        selection: Binding(
                            get: { general.blockQuic },
                            set: { mode in
                                Task {
                                    await store.applyMutations([
                                        .setGeneralKey(key: "block-quic", value: mode.surgeValue)
                                    ])
                                }
                            }
                        )
                    ) {
                        ForEach(BlockQuicMode.allCases, id: \.self) { mode in
                            Text(mode.surgeValue).tag(mode)
                        }
                    }
                    .frame(maxWidth: 240)

                    Picker(
                        "Unsupported UDP",
                        selection: Binding(
                            get: { general.udpPolicyNotSupportedBehaviour },
                            set: { behaviour in
                                Task {
                                    await store.applyMutations([
                                        .setGeneralKey(
                                            key: "udp-policy-not-supported-behaviour",
                                            value: behaviour.surgeValue
                                        )
                                    ])
                                }
                            }
                        )
                    ) {
                        ForEach(UdpUnsupportedBehaviour.allCases, id: \.self) { item in
                            Text(item.surgeValue).tag(item)
                        }
                    }
                    .frame(maxWidth: 280)
                }
            }
            .padding(8)
        }
    }

    private func twoTierDnsSection(_ general: GeneralView) -> some View {
        GroupBox("Two-Tier DoQ DNS & Fake-IP") {
            VStack(alignment: .leading, spacing: 10) {
                keyEditorRow(
                    label: "dns-server",
                    placeholder: "192.0.2.53, 198.51.100.53",
                    text: $dnsServerCsv
                ) {
                    applyOptionalGeneralKey("dns-server", value: dnsServerCsv)
                }
                keyEditorRow(
                    label: "encrypted-dns-server",
                    placeholder: "quic://dns.example.com",
                    text: $encryptedDnsCsv
                ) {
                    applyOptionalGeneralKey("encrypted-dns-server", value: encryptedDnsCsv)
                }
                keyEditorRow(
                    label: "rule-dns-server",
                    placeholder: "https://dns.example.org/dns-query",
                    text: $ruleDnsCsv
                ) {
                    applyOptionalGeneralKey("rule-dns-server", value: ruleDnsCsv)
                }
                keyEditorRow(
                    label: "always-real-ip",
                    placeholder: "*.local, time.apple.com",
                    text: $alwaysRealIpCsv
                ) {
                    applyOptionalGeneralKey("always-real-ip", value: alwaysRealIpCsv)
                }
            }
            .padding(8)
        }
    }

    private var hostsSection: some View {
        let hosts = store.compiledProfile?.hosts ?? []
        return GroupBox("[Host] Overrides (\(hosts.count))") {
            VStack(alignment: .leading, spacing: 10) {
                HStack(spacing: 8) {
                    TextField("Host pattern (e.g. *.example.com)", text: $newHostPattern)
                    TextField("IP / alias / server:<addr>", text: $newHostValue)
                    Button("Upsert Host") {
                        let h = newHostPattern.trimmingCharacters(in: .whitespacesAndNewlines)
                        let v = newHostValue.trimmingCharacters(in: .whitespacesAndNewlines)
                        guard isValidSurgeIdentifier(h) else {
                            store.lastError =
                                "Invalid host key: cannot be empty or contain '=', CR, or LF."
                            return
                        }
                        guard !v.isEmpty else {
                            store.lastError = "Host value must not be empty."
                            return
                        }
                        Task {
                            if await store.applyMutations([.upsertHost(host: h, value: v)]) {
                                newHostPattern = ""
                                newHostValue = ""
                            }
                        }
                    }
                    .buttonStyle(.borderedProminent)
                }

                ForEach(hosts) { entry in
                    HStack {
                        Text(entry.host)
                            .font(.subheadline.monospaced())
                        Text("=")
                            .foregroundStyle(.secondary)
                        Text(entry.value.surgeText)
                            .font(.subheadline.monospaced())
                            .foregroundStyle(.secondary)
                        Spacer()
                        Button("Delete", role: .destructive) {
                            Task {
                                await store.applyMutations([.removeHost(host: entry.host)])
                            }
                        }
                        .buttonStyle(.borderless)
                    }
                    .padding(.vertical, 2)
                }
            }
            .padding(8)
        }
    }

    private func keyEditorRow(
        label: String,
        placeholder: String,
        text: Binding<String>,
        onApply: @escaping () -> Void
    ) -> some View {
        HStack(spacing: 10) {
            Text(label)
                .font(.caption.monospaced())
                .frame(width: 170, alignment: .leading)
            TextField(placeholder, text: text)
            Button("Apply", action: onApply)
                .buttonStyle(.bordered)
        }
    }

    private func applyOptionalGeneralKey(_ key: String, value: String) {
        let trimmed = value.trimmingCharacters(in: .whitespacesAndNewlines)
        Task {
            if trimmed.isEmpty {
                await store.applyMutations([.removeGeneralKey(key: key)])
            } else {
                await store.applyMutations([.setGeneralKey(key: key, value: trimmed)])
            }
        }
    }

    private func boolGeneralBinding(key: String, value: Bool) -> Binding<Bool> {
        Binding(
            get: { value },
            set: { newValue in
                Task {
                    await store.applyMutations([
                        .setGeneralKey(key: key, value: newValue ? "true" : "false")
                    ])
                }
            }
        )
    }
}

// MARK: - Subtab 3: Proxies & Groups Editor

private struct ProxiesAndGroupsTab: View {
    @Bindable var store: VelumStore
    @State private var showProxyBuilder: Bool = false
    @State private var showGroupBuilder: Bool = false

    var body: some View {
        let proxies = store.compiledProfile?.proxies ?? []
        let groups = store.compiledProfile?.proxyGroups ?? []

        ScrollView {
            VStack(alignment: .leading, spacing: 18) {
                HStack {
                    Text("[Proxy] Outbounds (\(proxies.count))")
                        .font(.headline)
                    Spacer()
                    Button {
                        showProxyBuilder = true
                    } label: {
                        Label("Add Proxy...", systemImage: "plus")
                    }
                    .buttonStyle(.borderedProminent)
                }

                VStack(spacing: 8) {
                    ForEach(proxies) { proxy in
                        HStack {
                            VStack(alignment: .leading, spacing: 2) {
                                HStack(spacing: 6) {
                                    Text(proxy.name).font(.headline)
                                    CapabilityChip(proxy.kind.uppercased(), tint: .blue)
                                    if proxy.fec { CapabilityChip("FEC", tint: .teal) }
                                    if proxy.hasEch { CapabilityChip("ECH", tint: .purple) }
                                    if let alg = proxy.mlDsaAlgorithm {
                                        CapabilityChip(alg.surgeValue.uppercased(), tint: .pink)
                                    }
                                    if let cipher = proxy.cipher {
                                        CapabilityChip(cipher.surgeMethodName, tint: .orange)
                                    }
                                    if let via = proxy.underlyingProxy {
                                        CapabilityChip("via \(via)", tint: .indigo)
                                    }
                                }
                                if let host = proxy.host, let port = proxy.port {
                                    Text("\(host):\(port)\(proxy.sni.map { " | SNI \($0)" } ?? "")")
                                        .font(.caption.monospaced())
                                        .foregroundStyle(.secondary)
                                }
                            }
                            Spacer()
                            Button("Remove", role: .destructive) {
                                Task { await store.applyMutations([.removeProxy(name: proxy.name)]) }
                            }
                            .buttonStyle(.bordered)
                        }
                        .padding(10)
                        .background(.quaternary.opacity(0.45), in: RoundedRectangle(cornerRadius: 10))
                    }
                }

                Divider()

                HStack {
                    Text("[Proxy Group] Definitions (\(groups.count))")
                        .font(.headline)
                    Spacer()
                    Button {
                        showGroupBuilder = true
                    } label: {
                        Label("Add Group...", systemImage: "plus")
                    }
                    .buttonStyle(.borderedProminent)
                }

                VStack(spacing: 10) {
                    ForEach(groups) { group in
                        VStack(alignment: .leading, spacing: 8) {
                            HStack {
                                Text(group.name).font(.headline)
                                CapabilityChip(
                                    group.kind.surgeValue.uppercased(),
                                    tint: group.kind == .smart ? .purple : .blue
                                )
                                if group.hidden { CapabilityChip("HIDDEN", tint: .secondary) }
                                Spacer()
                                Button("Remove", role: .destructive) {
                                    Task {
                                        await store.applyMutations([
                                            .removeProxyGroup(name: group.name)
                                        ])
                                    }
                                }
                                .buttonStyle(.bordered)
                            }

                            if !group.policyPathsRedacted.isEmpty {
                                Text(
                                    "policy-path: \(group.policyPathsRedacted.joined(separator: ", "))"
                                )
                                .font(.caption.monospaced())
                                .foregroundStyle(.secondary)
                            }
                            if let regex = group.policyRegexFilter {
                                Text("policy-regex-filter: \(regex)")
                                    .font(.caption.monospaced())
                                    .foregroundStyle(.secondary)
                            }

                            VStack(spacing: 4) {
                                ForEach(Array(group.members.enumerated()), id: \.offset) { idx, member in
                                    HStack {
                                        Text("\(idx + 1). \(member)")
                                            .font(.subheadline.monospaced())
                                        Spacer()
                                        Button {
                                            moveMember(group: group, from: idx, delta: -1)
                                        } label: {
                                            Image(systemName: "arrow.up")
                                        }
                                        .buttonStyle(.borderless)
                                        .disabled(idx == 0)

                                        Button {
                                            moveMember(group: group, from: idx, delta: 1)
                                        } label: {
                                            Image(systemName: "arrow.down")
                                        }
                                        .buttonStyle(.borderless)
                                        .disabled(idx >= group.members.count - 1)
                                    }
                                }
                            }
                        }
                        .padding(12)
                        .background(.quaternary.opacity(0.45), in: RoundedRectangle(cornerRadius: 10))
                    }
                }
            }
            .padding(20)
        }
        .sheet(isPresented: $showProxyBuilder) {
            ProxyBuilderSheet(store: store, isPresented: $showProxyBuilder)
        }
        .sheet(isPresented: $showGroupBuilder) {
            ProxyGroupBuilderSheet(store: store, isPresented: $showGroupBuilder)
        }
    }

    private func moveMember(group: ProxyGroupView, from index: Int, delta: Int) {
        let target = index + delta
        guard group.members.indices.contains(index), group.members.indices.contains(target) else {
            return
        }
        var updated = group.members
        updated.swapAt(index, target)
        Task {
            await store.applyMutations([
                .setProxyGroupMembers(group: group.name, members: updated)
            ])
        }
    }
}

private struct ProxyBuilderSheet: View {
    @Bindable var store: VelumStore
    @Binding var isPresented: Bool

    @State private var protocolKind: String = "bauta"
    @State private var name: String = ""
    @State private var host: String = "192.0.2.10"
    @State private var port: String = "443"
    @State private var username: String = ""
    @State private var password: String = ""
    @State private var sni: String = ""
    @State private var certPin: String = ""
    @State private var mlDsaPin: String = ""
    @State private var mlDsaAlgorithm: String = ""
    @State private var echConfig: String = ""
    @State private var obfuscationKey: String = ""
    @State private var fec: Bool = false
    @State private var fecBurstMb: String = ""
    @State private var fecRateMbps: String = ""
    @State private var ssCipher: ShadowsocksCipher = .blake3_2022Aes256Gcm
    @State private var udpRelay: Bool = true
    @State private var underlyingProxy: String = ""

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("Add or Update [Proxy]")
                .font(.title3.bold())

            SheetErrorBanner(store: store)

            Picker("Protocol", selection: $protocolKind) {
                Text("bauta (In-Process)").tag("bauta")
                Text("masque (HTTP/3)").tag("masque")
                Text("ss (AEAD / SS-2022)").tag("ss")
            }
            .pickerStyle(.segmented)

            Form {
                TextField("Policy Name", text: $name)
                TextField("Server Host / IP", text: $host)
                TextField("Port (1..65535)", text: $port)

                if protocolKind == "bauta" || protocolKind == "masque" {
                    TextField("Username (Pair with Password)", text: $username)
                    SecureField("Password (Pair with Username)", text: $password)
                    TextField(
                        isIpLiteral(host) ? "TLS SNI (Required for IP Host)" : "TLS SNI (Optional)",
                        text: $sni
                    )
                    TextField(
                        protocolKind == "bauta"
                            ? "SHA-256 Leaf Pin (Required unless ML-DSA Pin set)"
                            : "SHA-256 Leaf Pin (Optional, exclusive with ML-DSA)",
                        text: $certPin
                    )
                    TextField(
                        protocolKind == "bauta"
                            ? "ML-DSA Leaf Pin (Exclusive with SHA-256 Pin)"
                            : "ML-DSA Leaf Pin (Optional, exclusive with SHA-256)",
                        text: $mlDsaPin
                    )
                    Picker("ML-DSA Algorithm", selection: $mlDsaAlgorithm) {
                        Text("None").tag("")
                        ForEach(MlDsaAlgorithm.allCases, id: \.self) { alg in
                            Text(alg.surgeValue).tag(alg.surgeValue)
                        }
                    }
                }

                if protocolKind == "bauta" {
                    TextField("ECH Config Base64 (Optional)", text: $echConfig)
                    SecureField(
                        fec
                            ? "Obfuscation Key Base64 (Required for FEC)"
                            : "Obfuscation Key Base64 (Optional)",
                        text: $obfuscationKey
                    )
                    Toggle("Enable FEC", isOn: $fec)
                    if fec {
                        TextField("FEC Burst MB (1..16)", text: $fecBurstMb)
                        TextField("FEC Rate Mbps (1..32)", text: $fecRateMbps)
                    }
                }

                if protocolKind == "ss" {
                    Picker("Cipher", selection: $ssCipher) {
                        ForEach(ShadowsocksCipher.allCases, id: \.self) { cipher in
                            Text(cipher.surgeMethodName).tag(cipher)
                        }
                    }
                    SecureField("Password / Base64 PSK (Required)", text: $password)
                    Toggle("UDP Relay (udp-relay)", isOn: $udpRelay)
                }

                TextField("underlying-proxy (Optional)", text: $underlyingProxy)
            }

            HStack {
                Button("Cancel") { isPresented = false }
                    .buttonStyle(.bordered)
                Spacer()
                Button("Save Proxy") {
                    saveProxy()
                }
                .buttonStyle(.borderedProminent)
                .disabled(name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
            }
        }
        .padding(20)
        #if os(macOS)
        .frame(minWidth: 520)
        #endif
    }

    private func saveProxy() {
        let trimmedName = name.trimmingCharacters(in: .whitespacesAndNewlines)
        guard isValidSurgeIdentifier(trimmedName) else {
            store.lastError = "Invalid proxy name: cannot be empty or contain '=', CR, or LF."
            return
        }
        let trimmedHost = host.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmedHost.isEmpty, !trimmedHost.contains("\r"), !trimmedHost.contains("\n") else {
            store.lastError = "Server host must be a non-empty single-line hostname or IP."
            return
        }
        let trimmedPort = port.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let parsedPort = UInt16(trimmedPort), parsedPort > 0 else {
            store.lastError = "Port must be an integer between 1 and 65535."
            return
        }

        var parts = [
            protocolKind,
            formatSurgeValue(trimmedHost),
            String(parsedPort),
        ]

        if protocolKind == "ss" {
            guard !password.isEmpty else {
                store.lastError = "Shadowsocks password / PSK must not be empty."
                return
            }
            parts.append("encrypt-method=\(ssCipher.surgeMethodName)")
            parts.append("password=\(formatSurgeValue(password))")
            parts.append("udp-relay=\(udpRelay ? "true" : "false")")
        } else {
            let trimmedUser = username.trimmingCharacters(in: .whitespacesAndNewlines)
            let hasUser = !trimmedUser.isEmpty
            let hasPass = !password.isEmpty
            if hasUser != hasPass {
                store.lastError = "Username and password must both be set or both left empty."
                return
            }
            if hasUser && trimmedUser.contains(":") {
                store.lastError = "Username must not contain ':' (RFC 7617 Basic Auth)."
                return
            }

            let trimmedSni = sni.trimmingCharacters(in: .whitespacesAndNewlines)
            if isIpLiteral(trimmedHost) && trimmedSni.isEmpty {
                store.lastError = "TLS SNI is required when server host is an IP literal."
                return
            }

            let trimmedCertPin = certPin.trimmingCharacters(in: .whitespacesAndNewlines)
            let trimmedMlDsaPin = mlDsaPin.trimmingCharacters(in: .whitespacesAndNewlines)
            let hasCertPin = !trimmedCertPin.isEmpty
            let hasMlDsaPin = !trimmedMlDsaPin.isEmpty
            if hasCertPin && hasMlDsaPin {
                store.lastError = "SHA-256 Leaf Pin and ML-DSA Leaf Pin are mutually exclusive."
                return
            }
            if protocolKind == "bauta" && !hasCertPin && !hasMlDsaPin {
                store.lastError = "bauta requires either a SHA-256 Leaf Pin or an ML-DSA Leaf Pin."
                return
            }
            if !mlDsaAlgorithm.isEmpty && !hasMlDsaPin {
                store.lastError = "ML-DSA Algorithm requires an ML-DSA Leaf Pin."
                return
            }

            if hasUser { parts.append("username=\(formatSurgeValue(trimmedUser))") }
            if hasPass { parts.append("password=\(formatSurgeValue(password))") }
            if !trimmedSni.isEmpty { parts.append("sni=\(formatSurgeValue(trimmedSni))") }
            if hasCertPin {
                parts.append("server-cert-fingerprint-sha256=\(formatSurgeValue(trimmedCertPin))")
            }
            if hasMlDsaPin {
                parts.append(
                    "ml-dsa-cert-fingerprint-sha256=\(formatSurgeValue(trimmedMlDsaPin))"
                )
            }
            if !mlDsaAlgorithm.isEmpty { parts.append("ml-dsa-algorithm=\(mlDsaAlgorithm)") }

            if protocolKind == "bauta" {
                let trimmedEch = echConfig.trimmingCharacters(in: .whitespacesAndNewlines)
                let trimmedObf = obfuscationKey.trimmingCharacters(in: .whitespacesAndNewlines)
                if fec && trimmedObf.isEmpty {
                    store.lastError = "bauta requires an Obfuscation Key when FEC is enabled."
                    return
                }
                if !trimmedEch.isEmpty {
                    parts.append("ech-config=\(formatSurgeValue(trimmedEch))")
                }
                if !trimmedObf.isEmpty {
                    parts.append("obfuscation-key=\(formatSurgeValue(trimmedObf))")
                }
                if fec {
                    parts.append("fec=true")
                    let burst = fecBurstMb.trimmingCharacters(in: .whitespacesAndNewlines)
                    if !burst.isEmpty {
                        guard let mb = UInt32(burst), (1...16).contains(mb) else {
                            store.lastError = "FEC Burst MB must be between 1 and 16."
                            return
                        }
                        parts.append("fec-burst-mb=\(mb)")
                    }
                    let rate = fecRateMbps.trimmingCharacters(in: .whitespacesAndNewlines)
                    if !rate.isEmpty {
                        guard let mbps = UInt32(rate), (1...32).contains(mbps) else {
                            store.lastError = "FEC Rate Mbps must be between 1 and 32."
                            return
                        }
                        parts.append("fec-rate-mbps=\(mbps)")
                    }
                }
            }
        }

        let via = underlyingProxy.trimmingCharacters(in: .whitespacesAndNewlines)
        if !via.isEmpty {
            parts.append("underlying-proxy=\(formatSurgeValue(via))")
        }

        store.dismissError()
        Task {
            if await store.applyMutations([
                .upsertProxy(name: trimmedName, specRhs: parts.joined(separator: ", "))
            ]) {
                isPresented = false
            }
        }
    }
}

private struct ProxyGroupBuilderSheet: View {
    @Bindable var store: VelumStore
    @Binding var isPresented: Bool

    @State private var name: String = ""
    @State private var kind: ProxyGroupKind = .select
    @State private var membersCsv: String = "DIRECT"
    @State private var hidden: Bool = false

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("Add or Update [Proxy Group]")
                .font(.title3.bold())

            SheetErrorBanner(store: store)

            Form {
                TextField("Group Name", text: $name)
                Picker("Strategy", selection: $kind) {
                    Text("select").tag(ProxyGroupKind.select)
                    Text("smart").tag(ProxyGroupKind.smart)
                }
                TextField("Members (comma-separated)", text: $membersCsv)
                Toggle("Hidden from Menu Bar", isOn: $hidden)
            }

            HStack {
                Button("Cancel") { isPresented = false }
                    .buttonStyle(.bordered)
                Spacer()
                Button("Save Group") {
                    saveGroup()
                }
                .buttonStyle(.borderedProminent)
                .disabled(name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
            }
        }
        .padding(20)
        #if os(macOS)
        .frame(minWidth: 420)
        #endif
    }

    private func saveGroup() {
        let trimmedName = name.trimmingCharacters(in: .whitespacesAndNewlines)
        guard isValidSurgeIdentifier(trimmedName) else {
            store.lastError = "Invalid group name: cannot be empty or contain '=', CR, or LF."
            return
        }
        let members = membersCsv
            .split(separator: ",")
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty }
        guard !members.isEmpty else {
            store.lastError = "Provide at least one group member."
            return
        }
        var parts = [kind.surgeValue] + members.map(formatSurgeValue)
        if hidden { parts.append("hidden=true") }
        store.dismissError()
        Task {
            if await store.applyMutations([
                .upsertProxyGroup(
                    name: trimmedName,
                    specRhs: parts.joined(separator: ", ")
                )
            ]) {
                isPresented = false
            }
        }
    }
}

/// Prominent inline error strip shared across configuration modal sheets (V001).
private struct SheetErrorBanner: View {
    @Bindable var store: VelumStore

    var body: some View {
        if let error = store.lastError {
            HStack(spacing: 8) {
                Image(systemName: "exclamationmark.triangle.fill")
                    .foregroundStyle(.red)
                Text(error)
                    .font(.caption)
                    .foregroundStyle(.red)
                    .frame(maxWidth: .infinity, alignment: .leading)
                Button("Dismiss") {
                    store.dismissError()
                }
                .buttonStyle(.borderless)
                .controlSize(.small)
            }
            .padding(8)
            .background(Color.red.opacity(0.1), in: RoundedRectangle(cornerRadius: 8))
        }
    }
}

/// Returns `true` when `rawHost` parses as an IPv4 or IPv6 address literal (with optional `[...]`).
private func isIpLiteral(_ rawHost: String) -> Bool {
    var trimmed = rawHost.trimmingCharacters(in: .whitespacesAndNewlines)
    if trimmed.hasPrefix("[") && trimmed.hasSuffix("]") && trimmed.count >= 2 {
        trimmed = String(trimmed.dropFirst().dropLast())
    }
    var ipv4 = in_addr()
    if inet_pton(AF_INET, trimmed, &ipv4) == 1 {
        return true
    }
    var ipv6 = in6_addr()
    return inet_pton(AF_INET6, trimmed, &ipv6) == 1
}

// MARK: - Subtab 4: Rules & External Resources

private struct RulesAndResourcesTab: View {
    @Bindable var store: VelumStore

    @State private var newRuleKind: RuleKind = .domainSuffix
    @State private var newRulePattern: String = ""
    @State private var newRulePolicy: String = "SMART"
    @State private var newNoResolve: Bool = false
    @State private var newPreMatching: Bool = false

    var body: some View {
        let rules = store.compiledProfile?.rules ?? []
        ScrollView {
            VStack(alignment: .leading, spacing: 18) {
                GroupBox("Insert Rule at Top of [Rule]") {
                    HStack(spacing: 8) {
                        Picker("Kind", selection: $newRuleKind) {
                            ForEach(RuleKind.allCases, id: \.self) { kind in
                                Text(kind.surgeKeyword).tag(kind)
                            }
                        }
                        .frame(maxWidth: 180)

                        if newRuleKind != .finalRule {
                            TextField("Pattern (e.g. example.com)", text: $newRulePattern)
                        }
                        TextField("Policy", text: $newRulePolicy)
                            .frame(maxWidth: 140)
                        Toggle("no-resolve", isOn: $newNoResolve)
                        Toggle("pre-matching", isOn: $newPreMatching)

                        Button("Insert") {
                            insertRule()
                        }
                        .buttonStyle(.borderedProminent)
                    }
                    .padding(6)
                }

                VStack(alignment: .leading, spacing: 6) {
                    let editableIndices = rules.indices.filter { !rules[$0].isModuleRule }
                    Text("[Rule] Entries (\(rules.count))")
                        .font(.headline)

                    ForEach(Array(rules.enumerated()), id: \.element.id) { idx, rule in
                        HStack(spacing: 8) {
                            if let modName = rule.sourceModule {
                                CapabilityChip("Module: \(modName)", tint: .indigo)

                                Text(rule.renderedRuleLine)
                                    .font(.caption.monospaced())
                                    .foregroundStyle(.secondary)
                                    .lineLimit(1)

                                Spacer()
                            } else {
                                let editablePos = editableIndices.firstIndex(of: idx)
                                Toggle(
                                    "",
                                    isOn: Binding(
                                        get: { rule.enabled },
                                        set: { enabled in
                                            Task {
                                                await store.setRuleEnabled(rule, enabled: enabled)
                                            }
                                        }
                                    )
                                )
                                .labelsHidden()

                                Text("#\(rule.cstIndex)")
                                    .font(.caption.monospacedDigit())
                                    .foregroundStyle(.secondary)
                                    .frame(width: 32, alignment: .trailing)

                                Text(rule.renderedRuleLine)
                                    .font(.caption.monospaced())
                                    .foregroundStyle(rule.enabled ? .primary : .secondary)
                                    .strikethrough(!rule.enabled)
                                    .lineLimit(1)

                                Spacer()

                                Button {
                                    reorderRule(index: idx, delta: -1)
                                } label: {
                                    Image(systemName: "arrow.up")
                                }
                                .buttonStyle(.borderless)
                                .disabled((editablePos ?? 0) == 0)

                                Button {
                                    reorderRule(index: idx, delta: 1)
                                } label: {
                                    Image(systemName: "arrow.down")
                                }
                                .buttonStyle(.borderless)
                                .disabled((editablePos ?? editableIndices.count) >= editableIndices.count - 1)

                                Button(role: .destructive) {
                                    Task { await store.removeRule(rule) }
                                } label: {
                                    Image(systemName: "trash")
                                }
                                .buttonStyle(.borderless)
                            }
                        }
                        .padding(.horizontal, 10)
                        .padding(.vertical, 6)
                        .background(.quaternary.opacity(0.35), in: RoundedRectangle(cornerRadius: 8))
                    }
                }

                Divider()

                modulesSection

                Divider()

                HStack {
                    Text("Cached External Resources (\(store.externalResources.count))")
                        .font(.headline)
                    Spacer()
                    Button {
                        Task { await store.refreshExternalResources(name: nil, fetchRemote: true) }
                    } label: {
                        Label("Refresh All", systemImage: "arrow.clockwise")
                    }
                    .buttonStyle(.bordered)
                }

                VStack(spacing: 8) {
                    ForEach(store.externalResources) { item in
                        HStack {
                            VStack(alignment: .leading, spacing: 2) {
                                HStack(spacing: 6) {
                                    Text(item.name).font(.subheadline.weight(.semibold))
                                    CapabilityChip(item.kind.displayLabel, tint: .teal)
                                    Text("\(item.entryCount) entries")
                                        .font(.caption.monospacedDigit())
                                        .foregroundStyle(.secondary)
                                }
                                Text(item.urlRedacted)
                                    .font(.caption.monospaced())
                                    .foregroundStyle(.secondary)
                                HStack(spacing: 12) {
                                    Text("Fetched: \(VelumFormatters.unixSeconds(item.fetchedUnixSecs))")
                                    if let etag = item.etag {
                                        Text("ETag: \(etag)")
                                    }
                                }
                                .font(.caption2)
                                .foregroundStyle(.secondary)
                            }
                            Spacer()
                            Button("Refresh") {
                                Task {
                                    await store.refreshExternalResources(
                                        name: item.name,
                                        fetchRemote: true
                                    )
                                }
                            }
                            .buttonStyle(.bordered)
                        }
                        .padding(10)
                        .background(.quaternary.opacity(0.4), in: RoundedRectangle(cornerRadius: 10))
                    }
                }
            }
            .padding(20)
        }
    }

    private var modulesSection: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack {
                Text("Modules (\(store.modules.count))")
                    .font(.headline)
                Spacer()
                Button {
                    Task { await store.refreshModules() }
                } label: {
                    Label("Refresh", systemImage: "arrow.clockwise")
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
            }

            if store.modules.isEmpty {
                Text("No .sgmodule overlays installed.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            } else {
                VStack(spacing: 6) {
                    ForEach(store.modules) { mod in
                        HStack(spacing: 10) {
                            Toggle(
                                "",
                                isOn: Binding(
                                    get: { mod.enabled },
                                    set: { enabled in
                                        Task {
                                            await store.setModuleEnabled(
                                                id: mod.id,
                                                enabled: enabled
                                            )
                                        }
                                    }
                                )
                            )
                            .labelsHidden()
                            .toggleStyle(.switch)
                            .controlSize(.small)

                            VStack(alignment: .leading, spacing: 2) {
                                HStack(spacing: 6) {
                                    Text(mod.name)
                                        .font(.subheadline.weight(.medium))
                                    if let reason = mod.skippedReason, !reason.isEmpty {
                                        Text(reason)
                                            .font(.caption2)
                                            .foregroundStyle(.secondary)
                                    }
                                }
                                let summary = moduleSummary(mod)
                                if !summary.isEmpty {
                                    Text(summary)
                                        .font(.caption)
                                        .foregroundStyle(.secondary)
                                }
                            }
                            Spacer()
                        }
                        .padding(.horizontal, 10)
                        .padding(.vertical, 6)
                        .background(.quaternary.opacity(0.35), in: RoundedRectangle(cornerRadius: 8))
                    }
                }
            }
        }
    }

    private func moduleSummary(_ mod: ModuleView) -> String {
        var parts: [String] = []
        if mod.generalKeysApplied > 0 {
            parts.append("General \(mod.generalKeysApplied)")
        }
        if mod.hostsAdded > 0 {
            parts.append("Hosts \(mod.hostsAdded)")
        }
        if mod.rulesAdded > 0 {
            parts.append("Rules \(mod.rulesAdded)")
        }
        return parts.joined(separator: " · ")
    }

    private func insertRule() {
        var parts: [String] = [newRuleKind.surgeKeyword]
        let pat = newRulePattern.trimmingCharacters(in: .whitespacesAndNewlines)
        if newRuleKind != .finalRule {
            guard !pat.isEmpty else {
                store.lastError = "Rule pattern must not be empty."
                return
            }
            guard !pat.contains("\r") && !pat.contains("\n") else {
                store.lastError = "Rule pattern must not contain newline characters."
                return
            }
            parts.append(formatSurgeValue(pat))
        }
        let pol = newRulePolicy.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !pol.isEmpty else {
            store.lastError = "Rule policy must not be empty."
            return
        }
        guard !pol.contains("\r") && !pol.contains("\n") else {
            store.lastError = "Rule policy must not contain newline characters."
            return
        }
        parts.append(formatSurgeValue(pol))
        if newNoResolve { parts.append("no-resolve") }
        if newPreMatching { parts.append("pre-matching") }
        Task {
            if await store.applyMutations([
                .insertRule(index: 0, ruleLine: parts.joined(separator: ","))
            ]) {
                newRulePattern = ""
            }
        }
    }

    private func reorderRule(index: Int, delta: Int) {
        Task {
            await store.reorderCompiledRule(at: index, delta: delta)
        }
    }
}

// MARK: - Subtab 5: Bidirectional Raw .conf Editor

private struct RawConfEditorTab: View {
    @Bindable var store: VelumStore

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack {
                Text(store.rawProfileName.isEmpty ? "Active Profile" : "\(store.rawProfileName).conf")
                    .font(.headline.monospaced())
                if store.rawProfileDirty {
                    CapabilityChip("UNSAVED", tint: .orange)
                }
                Spacer()
                Button("Revert") {
                    Task { await store.refreshRawProfile(force: true) }
                }
                .buttonStyle(.bordered)
                .disabled(!store.rawProfileDirty)

                Button("Validate & Save") {
                    Task { await store.saveRawProfile() }
                }
                .buttonStyle(.borderedProminent)
                .disabled(!store.rawProfileDirty || store.isBusy)
            }

            if let error = store.lastError {
                Text(error)
                    .font(.caption)
                    .foregroundStyle(.red)
            }

            #if !os(tvOS)
            TextEditor(
                text: Binding(
                    get: { store.rawProfileText },
                    set: { store.updateRawProfileDraft($0) }
                )
            )
            .font(.system(.body, design: .monospaced))
            .overlay(
                RoundedRectangle(cornerRadius: 8)
                    .stroke(Color.secondary.opacity(0.3))
            )
            #else
            ScrollView {
                Text(store.rawProfileText)
                    .font(.system(.caption, design: .monospaced))
                    .frame(maxWidth: .infinity, alignment: .leading)
            }
            #endif
        }
        .padding(20)
    }
}
#endif
