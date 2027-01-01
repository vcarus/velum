#if canImport(SwiftUI)
import SwiftUI
#if os(macOS)
import UniformTypeIdentifiers
#endif

/// Panel 7 (`More`): clean 2x3 hub grid linking to six focused system subpages (`Profile`,
/// `Module`, `DNS & Fake-IP`, `Engine Settings`, `Telegram & CLI`, and `Logbook`) (V001).
public struct MoreHubView: View {
    @Bindable public var store: VelumStore
    @Bindable public var navigation: VelumNavigationState

    public init(store: VelumStore, navigation: VelumNavigationState) {
        self.store = store
        self.navigation = navigation
    }

    public var body: some View {
        if let destination = navigation.moreDestination {
            VStack(spacing: 0) {
                subpageHeader(destination)
                Divider()
                subpageContent(destination)
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
            }
        } else {
            hubGrid
        }
    }

    private var hubGrid: some View {
        ScrollView {
            LazyVGrid(
                columns: [
                    GridItem(.flexible(minimum: 220), spacing: 12),
                    GridItem(.flexible(minimum: 220), spacing: 12),
                    GridItem(.flexible(minimum: 220), spacing: 12),
                ],
                spacing: 12
            ) {
                ForEach(MoreDestination.allCases) { item in
                    Button {
                        navigation.moreDestination = item
                    } label: {
                        VStack(alignment: .leading, spacing: 10) {
                            Image(systemName: item.symbolName)
                                .font(.title2)
                                .foregroundStyle(Color.accentColor)
                            VStack(alignment: .leading, spacing: 4) {
                                Text(item.rawValue)
                                    .font(.headline)
                                    .foregroundStyle(.primary)
                                Text(item.subtitle)
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                                    .lineLimit(2)
                                    .multilineTextAlignment(.leading)
                            }
                            Spacer(minLength: 0)
                        }
                        .frame(maxWidth: .infinity, minHeight: 112, alignment: .topLeading)
                        .velumCard(cornerRadius: 10, padding: 14)
                    }
                    .buttonStyle(.plain)
                }
            }
            .padding(20)
        }
        .task {
            await store.loadConfiguration()
        }
    }

    private func subpageHeader(_ destination: MoreDestination) -> some View {
        HStack(spacing: 8) {
            Button {
                navigation.moreDestination = nil
            } label: {
                HStack(spacing: 4) {
                    Image(systemName: "chevron.left")
                        .font(.caption.weight(.semibold))
                    Text("More")
                        .font(.subheadline)
                }
            }
            .buttonStyle(.borderless)

            Text("/")
                .foregroundStyle(.secondary)
            Text(destination.rawValue)
                .font(.subheadline.weight(.semibold))
            Spacer()
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 10)
    }

    @ViewBuilder
    private func subpageContent(_ destination: MoreDestination) -> some View {
        switch destination {
        case .profile:
            MoreProfileSubpage(store: store)
        case .module:
            MoreModuleSubpage(store: store)
        case .dnsFakeIp:
            MoreDnsFakeIpSubpage(store: store)
        case .engineSettings:
            MoreEngineSettingsSubpage(store: store)
        case .telegramCli:
            MoreTelegramCliSubpage(store: store)
        case .logbook:
            LogsDashboardView(store: store)
        }
    }
}

// MARK: - Subpage 1: Profile

private struct MoreProfileSubpage: View {
    @Bindable var store: VelumStore

    private enum ProfileTab: String, CaseIterable, Identifiable {
        case installed = "Profiles"
        case rawEditor = "Raw .conf"
        var id: String { rawValue }
    }

    @State private var tab: ProfileTab = .installed
    @State private var showImportWizard: Bool = false

    var body: some View {
        VStack(spacing: 0) {
            HStack(spacing: 10) {
                Picker("View", selection: $tab) {
                    ForEach(ProfileTab.allCases) { item in
                        Text(item.rawValue).tag(item)
                    }
                }
                .pickerStyle(.segmented)
                .labelsHidden()
                .controlSize(.small)
                .frame(maxWidth: 220)

                Spacer()

                Button {
                    showImportWizard = true
                } label: {
                    Label("Import Surge.conf...", systemImage: "square.and.arrow.down")
                }
                .buttonStyle(.bordered)
                .controlSize(.small)

                Button {
                    Task { await store.reloadProfile() }
                } label: {
                    Label("Reload", systemImage: "arrow.clockwise")
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
                .disabled(store.isBusy)
            }
            .padding(.horizontal, 16)
            .padding(.vertical, 10)

            Divider()

            switch tab {
            case .installed:
                installedList
            case .rawEditor:
                rawEditorView
            }
        }
        .task {
            await store.refreshProfiles()
            await store.refreshRawProfile(force: !store.rawProfileDirty)
        }
        .sheet(isPresented: $showImportWizard) {
            SurgeImportWizardSheet(store: store, isPresented: $showImportWizard)
        }
    }

    private var installedList: some View {
        ScrollView {
            VStack(spacing: 8) {
                if store.profiles.isEmpty {
                    ContentUnavailableView("No Profiles Found", systemImage: "doc.text")
                        .padding(.top, 32)
                } else {
                    ForEach(store.profiles) { profile in
                        HStack(spacing: 12) {
                            Circle()
                                .fill(profile.active ? Color.green : Color.secondary.opacity(0.35))
                                .frame(width: 8, height: 8)
                            VStack(alignment: .leading, spacing: 2) {
                                Text(profile.name)
                                    .font(.subheadline.weight(.semibold))
                                Text("\(profile.proxyCount) proxies · \(profile.ruleCount) rules")
                                    .font(.caption.monospacedDigit())
                                    .foregroundStyle(.secondary)
                            }
                            Spacer()
                            if profile.active {
                                Text("Active")
                                    .font(.caption.weight(.medium))
                                    .foregroundStyle(.green)
                            } else {
                                Button("Activate") {
                                    Task { await store.switchProfile(name: profile.name) }
                                }
                                .buttonStyle(.bordered)
                                .controlSize(.small)
                                .disabled(store.isBusy)
                            }
                        }
                        .velumCard(cornerRadius: 8, padding: 12)
                    }
                }
            }
            .padding(20)
        }
    }

    private var rawEditorView: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack {
                Text("\(store.rawProfileName).conf")
                    .font(.subheadline.monospaced().weight(.semibold))
                if store.rawProfileDirty {
                    Text("Unsaved")
                        .font(.caption)
                        .foregroundStyle(.orange)
                }
                Spacer()
                Button("Revert") {
                    Task { await store.refreshRawProfile(force: true) }
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
                .disabled(!store.rawProfileDirty)

                Button("Validate & Save") {
                    Task { _ = await store.saveRawProfile() }
                }
                .buttonStyle(.borderedProminent)
                .controlSize(.small)
                .disabled(store.isBusy)
            }

            #if !os(tvOS)
            TextEditor(
                text: Binding(
                    get: { store.rawProfileText },
                    set: { store.updateRawProfileDraft($0) }
                )
            )
            .font(.system(.caption, design: .monospaced))
            .overlay(
                RoundedRectangle(cornerRadius: 8)
                    .stroke(Color.primary.opacity(0.12))
            )
            #else
            TextField(
                "Raw .conf",
                text: Binding(
                    get: { store.rawProfileText },
                    set: { store.updateRawProfileDraft($0) }
                )
            )
            #endif
        }
        .padding(16)
    }
}

// MARK: - Subpage 2: Module

private struct MoreModuleSubpage: View {
    @Bindable var store: VelumStore
    @State private var showInstallSheet: Bool = false

    var body: some View {
        VStack(spacing: 0) {
            HStack {
                Text("\(store.modules.count) installed modules")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                Spacer()
                Button {
                    showInstallSheet = true
                } label: {
                    Label("Install Module...", systemImage: "plus")
                }
                .buttonStyle(.borderedProminent)
                .controlSize(.small)

                Button {
                    Task { await store.refreshModules() }
                } label: {
                    Image(systemName: "arrow.clockwise")
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
            }
            .padding(.horizontal, 16)
            .padding(.vertical, 10)

            Divider()

            if store.modules.isEmpty {
                ContentUnavailableView(
                    "No Installed Modules",
                    systemImage: "puzzlepiece.extension"
                )
            } else {
                ScrollView {
                    VStack(spacing: 8) {
                        ForEach(store.modules) { mod in
                            moduleRow(mod)
                        }
                    }
                    .padding(16)
                }
            }
        }
        .task {
            await store.refreshModules()
        }
        .sheet(isPresented: $showInstallSheet) {
            InstallModuleSheet(store: store, isPresented: $showInstallSheet)
        }
    }

    private func moduleRow(_ mod: ModuleView) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack(alignment: .center, spacing: 10) {
                Toggle(
                    mod.name,
                    isOn: Binding(
                        get: { mod.enabled },
                        set: { next in
                            Task { await store.setModuleEnabled(id: mod.id, enabled: next) }
                        }
                    )
                )
                .labelsHidden()
                .toggleStyle(.switch)
                .controlSize(.small)
                .disabled(store.isBusy)

                VStack(alignment: .leading, spacing: 2) {
                    HStack(spacing: 6) {
                        Text(mod.name)
                            .font(.subheadline.weight(.semibold))
                        Text(mod.id)
                            .font(.caption2.monospaced())
                            .foregroundStyle(.secondary)
                    }
                    if let desc = mod.description, !desc.isEmpty {
                        Text(desc)
                            .font(.caption)
                            .foregroundStyle(.secondary)
                            .lineLimit(2)
                    }
                }

                Spacer()

                Button("Remove", role: .destructive) {
                    Task { await store.removeModule(id: mod.id) }
                }
                .buttonStyle(.bordered)
                .controlSize(.mini)
                .disabled(store.isBusy)
            }

            HStack(spacing: 12) {
                let statusText: String = {
                    if let reason = mod.skippedReason, !reason.isEmpty {
                        return "Skipped: \(reason)"
                    }
                    return mod.applied ? "Applied" : "Inactive"
                }()
                Text(statusText)
                    .font(.caption2.weight(.medium))
                    .foregroundStyle(mod.applied ? .green : .secondary)

                Text(
                    "\(mod.rulesAdded) rules · \(mod.generalKeysApplied) general · \(mod.hostsAdded) hosts"
                )
                .font(.caption2.monospacedDigit())
                .foregroundStyle(.secondary)

                if !mod.ignoredSections.isEmpty {
                    Text("Ignored: \(mod.ignoredSections.joined(separator: ", "))")
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                }

                Spacer()

                if let url = mod.urlRedacted {
                    Text(url)
                        .font(.caption2.monospaced())
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                        .truncationMode(.middle)
                }
            }
        }
        .velumCard(cornerRadius: 8, padding: 12)
    }
}

private struct InstallModuleSheet: View {
    @Bindable var store: VelumStore
    @Binding var isPresented: Bool

    private enum SourceKind: String, CaseIterable, Identifiable {
        case url = "HTTPS URL"
        case text = "Paste / File"
        var id: String { rawValue }
    }

    @State private var sourceKind: SourceKind = .url
    @State private var moduleId: String = ""
    @State private var remoteUrl: String = ""
    @State private var rawContent: String = ""
    @State private var enabledOnInstall: Bool = true
    #if os(macOS)
    @State private var showFileImporter: Bool = false
    #endif

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack {
                Text("Install .sgmodule")
                    .font(.title3.weight(.semibold))
                Spacer()
                Picker("Source", selection: $sourceKind) {
                    ForEach(SourceKind.allCases) { kind in
                        Text(kind.rawValue).tag(kind)
                    }
                }
                .pickerStyle(.segmented)
                .labelsHidden()
                .frame(width: 210)
            }

            if let error = store.lastError {
                Text(error)
                    .font(.caption)
                    .foregroundStyle(.red)
            }

            TextField("Module ID (optional)", text: $moduleId)
                .textFieldStyle(.roundedBorder)

            if sourceKind == .url {
                TextField("https://example.com/module.sgmodule", text: $remoteUrl)
                    .textFieldStyle(.roundedBorder)
            } else {
                #if os(macOS)
                HStack {
                    Button("Choose .sgmodule File...") {
                        showFileImporter = true
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                    Spacer()
                }
                #endif
                #if !os(tvOS)
                TextEditor(text: $rawContent)
                    .font(.system(.caption, design: .monospaced))
                    .frame(minHeight: 160)
                    .overlay(
                        RoundedRectangle(cornerRadius: 8)
                            .stroke(Color.primary.opacity(0.12))
                    )
                #else
                TextField("Module text", text: $rawContent)
                #endif
            }

            Toggle("Enable immediately", isOn: $enabledOnInstall)

            HStack {
                Button("Cancel") { isPresented = false }
                    .buttonStyle(.bordered)
                Spacer()
                Button("Install") { install() }
                    .buttonStyle(.borderedProminent)
                    .disabled(store.isBusy || !canSubmit)
            }
        }
        .padding(20)
        #if os(macOS)
        .frame(minWidth: 500)
        .fileImporter(
            isPresented: $showFileImporter,
            allowedContentTypes: [.plainText, .data],
            allowsMultipleSelection: false
        ) { result in
            if case let .success(urls) = result, let url = urls.first {
                let accessed = url.startAccessingSecurityScopedResource()
                defer { if accessed { url.stopAccessingSecurityScopedResource() } }
                if let text = try? String(contentsOf: url, encoding: .utf8) {
                    rawContent = text
                    if moduleId.isEmpty {
                        moduleId = url.deletingPathExtension().lastPathComponent
                    }
                }
            }
        }
        #endif
    }

    private var canSubmit: Bool {
        switch sourceKind {
        case .url:
            return !remoteUrl.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
        case .text:
            return !rawContent.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
        }
    }

    private func install() {
        let trimmedId = moduleId.trimmingCharacters(in: .whitespacesAndNewlines)
        let idArg = trimmedId.isEmpty ? nil : trimmedId
        let contentArg = sourceKind == .text ? rawContent : nil
        let urlArg = sourceKind == .url ? remoteUrl.trimmingCharacters(in: .whitespacesAndNewlines) : nil
        Task {
            if await store.installModule(
                id: idArg,
                content: contentArg,
                url: urlArg,
                enabled: enabledOnInstall
            ) {
                isPresented = false
            }
        }
    }
}

// MARK: - Subpage 3: DNS & Fake-IP

private struct MoreDnsFakeIpSubpage: View {
    @Bindable var store: VelumStore

    @State private var dnsServer: String = ""
    @State private var encryptedDns: String = ""
    @State private var ruleDns: String = ""
    @State private var alwaysRealIp: String = ""
    @State private var hydrated: Bool = false

    @State private var probeDomain: String = "example.com"
    @State private var probeType: String = "A"

    @State private var fakeIpSearch: String = ""
    @State private var flushNotice: String? = nil

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 16) {
                dnsSettingsCard
                dnsProbeCard
                fakeIpPoolCard
            }
            .padding(20)
        }
        .task {
            await store.refreshCompiledProfile()
            hydrate()
            await store.refreshFakeIp(query: nil, limit: 200)
        }
    }

    private var dnsSettingsCard: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack {
                Text("DNS Servers")
                    .font(.headline)
                Spacer()
                Button("Save DNS Settings") { saveDnsSettings() }
                    .buttonStyle(.borderedProminent)
                    .controlSize(.small)
                    .disabled(store.isBusy)
            }

            VStack(alignment: .leading, spacing: 8) {
                fieldRow("Bootstrap (dns-server)", text: $dnsServer)
                fieldRow("Tier-1 DoQ (encrypted-dns-server)", text: $encryptedDns)
                fieldRow("Tier-2 Proxied (rule-dns-server)", text: $ruleDns)
                fieldRow("Fake-IP Exempt (always-real-ip)", text: $alwaysRealIp)
            }
        }
        .velumCard()
    }

    private var dnsProbeCard: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text("3-Way DNS Probe")
                .font(.headline)

            HStack(spacing: 8) {
                TextField("Domain", text: $probeDomain)
                    .textFieldStyle(.roundedBorder)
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
                        GridItem(.flexible(minimum: 180), spacing: 10),
                        GridItem(.flexible(minimum: 180), spacing: 10),
                        GridItem(.flexible(minimum: 180), spacing: 10),
                    ],
                    spacing: 10
                ) {
                    probeResultColumn(
                        title: "Fake-IP Pool",
                        rttMs: nil,
                        values: probe.fakeIp.map { [$0] } ?? [],
                        error: nil
                    )
                    probeResultColumn(
                        title: "Tier-1 DoQ",
                        rttMs: probe.tier1RttMs,
                        values: probe.tier1Ips,
                        error: probe.tier1Error
                    )
                    probeResultColumn(
                        title: "Tier-2 DNS",
                        rttMs: probe.tier2RttMs,
                        values: probe.tier2Ips,
                        error: probe.tier2Error
                    )
                }
            }
        }
        .velumCard()
    }

    private func probeResultColumn(
        title: String,
        rttMs: UInt64?,
        values: [String],
        error: String?
    ) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            HStack {
                Text(title)
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(.secondary)
                Spacer()
                if let rttMs {
                    Text("\(rttMs) ms")
                        .font(.caption2.monospacedDigit())
                        .foregroundStyle(VelumLatencyStyle.color(for: rttMs))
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
                    .textSelection(.enabled)
            }
        }
        .frame(maxWidth: .infinity, alignment: .topLeading)
        .padding(10)
        .background(Color.primary.opacity(0.03), in: RoundedRectangle(cornerRadius: 6))
    }

    private var fakeIpPoolCard: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack(spacing: 8) {
                Text("Fake-IP Pool (\(store.fakeIpEntries.count))")
                    .font(.headline)
                Spacer()
                if let flushNotice {
                    Text(flushNotice)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
                TextField("Filter domain or IP...", text: $fakeIpSearch)
                    .textFieldStyle(.roundedBorder)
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
                    .padding(.vertical, 8)
            } else {
                VStack(spacing: 4) {
                    ForEach(store.fakeIpEntries.prefix(100)) { entry in
                        HStack {
                            Text(entry.ip)
                                .font(.caption.monospaced())
                                .foregroundStyle(.secondary)
                                .frame(width: 140, alignment: .leading)
                            Text(entry.domain)
                                .font(.caption.monospaced())
                                .lineLimit(1)
                                .textSelection(.enabled)
                            Spacer()
                        }
                        .padding(.vertical, 2)
                    }
                }
            }
        }
        .velumCard()
    }

    private func fieldRow(_ label: String, text: Binding<String>) -> some View {
        HStack(spacing: 12) {
            Text(label)
                .font(.caption)
                .foregroundStyle(.secondary)
                .frame(width: 210, alignment: .leading)
            TextField(label, text: text)
                .textFieldStyle(.roundedBorder)
                .controlSize(.small)
                .font(.caption.monospaced())
        }
    }

    private func hydrate() {
        guard let g = store.compiledProfile?.general else { return }
        if !hydrated {
            dnsServer = g.dnsServer.joined(separator: ", ")
            encryptedDns = g.encryptedDnsServer.joined(separator: ", ")
            ruleDns = g.ruleDnsServer.joined(separator: ", ")
            alwaysRealIp = g.alwaysRealIp.joined(separator: ", ")
            hydrated = true
        }
    }

    private func saveDnsSettings() {
        func optionalMutation(key: String, raw: String) -> ConfigMutation {
            let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
            return trimmed.isEmpty
                ? .removeGeneralKey(key: key)
                : .setGeneralKey(key: key, value: trimmed)
        }
        let mutations: [ConfigMutation] = [
            optionalMutation(key: "dns-server", raw: dnsServer),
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

// MARK: - Subpage 4: Engine Settings

private struct MoreEngineSettingsSubpage: View {
    @Bindable var store: VelumStore

    @State private var ipv6: Bool = false
    @State private var ipv6Vif: Bool = false
    @State private var vifLockdown: Bool = true
    @State private var allowWifiAccess: Bool = false
    @State private var blockQuic: BlockQuicMode = .adaptive
    @State private var udpUnsupported: UdpUnsupportedBehaviour = .reject
    @State private var httpListen: String = ""
    @State private var socks5Listen: String = ""
    @State private var mtprotoListen: String = ""
    @State private var utunMtuText: String = ""
    @State private var hydrated: Bool = false

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 16) {
                Form {
                    Section("Network & Security") {
                        Toggle("IPv6 Outbound (ipv6)", isOn: $ipv6)
                        Toggle("utun IPv6 VIF (ipv6-vif)", isOn: $ipv6Vif)
                        Toggle("Fail-Closed VIF Lockdown (vif-lockdown)", isOn: $vifLockdown)
                        Toggle("Allow LAN Access (allow-wifi-access)", isOn: $allowWifiAccess)
                        Picker("QUIC Handling (block-quic)", selection: $blockQuic) {
                            ForEach(BlockQuicMode.allCases, id: \.self) { mode in
                                Text(mode.surgeValue).tag(mode)
                            }
                        }
                        Picker("UDP Unsupported Behaviour", selection: $udpUnsupported) {
                            ForEach(UdpUnsupportedBehaviour.allCases, id: \.self) { mode in
                                Text(mode.surgeValue).tag(mode)
                            }
                        }
                    }

                    Section("Local Inbound Listeners & TUN") {
                        TextField("HTTP Listen (http-listen)", text: $httpListen)
                            .font(.body.monospaced())
                        TextField("SOCKS5 Listen (socks5-listen)", text: $socks5Listen)
                            .font(.body.monospaced())
                        TextField("MTProto Listen (mtproto-listen)", text: $mtprotoListen)
                            .font(.body.monospaced())
                        HStack {
                            Text("Active utun MTU")
                            Spacer()
                            Text(utunMtuText.isEmpty ? "--" : "\(utunMtuText) bytes")
                                .font(.body.monospacedDigit())
                                .foregroundStyle(.secondary)
                        }
                    }
                }
                .formStyle(.grouped)

                HStack {
                    Spacer()
                    Button("Save Engine Settings") { saveSettings() }
                        .buttonStyle(.borderedProminent)
                        .disabled(store.isBusy)
                }
                .padding(.horizontal, 20)
            }
            .padding(.bottom, 20)
        }
        .task {
            await store.refreshCompiledProfile()
            hydrate()
        }
    }

    private func hydrate() {
        guard let g = store.compiledProfile?.general else { return }
        if !hydrated {
            ipv6 = g.ipv6
            ipv6Vif = g.ipv6Vif
            vifLockdown = g.vifLockdown
            allowWifiAccess = g.allowWifiAccess
            blockQuic = g.blockQuic
            udpUnsupported = g.udpPolicyNotSupportedBehaviour
            httpListen = g.httpListen ?? ""
            socks5Listen = g.socks5Listen ?? ""
            mtprotoListen = g.mtprotoListen ?? ""
            utunMtuText = store.overview?.utunMtu.map(String.init) ?? ""
            hydrated = true
        }
    }

    private func saveSettings() {
        func optionalKey(_ key: String, _ raw: String) -> ConfigMutation {
            let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
            return trimmed.isEmpty
                ? .removeGeneralKey(key: key)
                : .setGeneralKey(key: key, value: trimmed)
        }
        let mutations: [ConfigMutation] = [
            .setGeneralKey(key: "ipv6", value: ipv6 ? "true" : "false"),
            .setGeneralKey(key: "ipv6-vif", value: ipv6Vif ? "true" : "false"),
            .setGeneralKey(key: "vif-lockdown", value: vifLockdown ? "true" : "false"),
            .setGeneralKey(key: "allow-wifi-access", value: allowWifiAccess ? "true" : "false"),
            .setGeneralKey(key: "block-quic", value: blockQuic.surgeValue),
            .setGeneralKey(
                key: "udp-policy-not-supported-behaviour",
                value: udpUnsupported.surgeValue
            ),
            optionalKey("http-listen", httpListen),
            optionalKey("socks5-listen", socks5Listen),
            optionalKey("mtproto-listen", mtprotoListen),
        ]
        Task { _ = await store.applyMutations(mutations) }
    }
}

// MARK: - Subpage 5: Telegram & CLI

private struct MoreTelegramCliSubpage: View {
    @Bindable var store: VelumStore
    @State private var coverDomain: String = ""
    @State private var copiedShell: Bool = false
    @State private var copiedLink: String? = nil

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 16) {
                telegramCard
                shellExportCard
            }
            .padding(20)
        }
        .task {
            await store.refreshTelegramLinks(regenerateSecret: false, coverDomain: nil)
            if coverDomain.isEmpty, let existing = store.telegramLinks?.coverDomain {
                coverDomain = existing
            }
        }
    }

    private var telegramCard: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack {
                Text("Telegram MTProto")
                    .font(.headline)
                Spacer()
                if let listen = store.telegramLinks?.listen {
                    Text(listen)
                        .font(.caption.monospaced())
                        .foregroundStyle(.secondary)
                }
            }

            HStack(spacing: 8) {
                TextField("Fake-TLS cover domain (optional)", text: $coverDomain)
                    .textFieldStyle(.roundedBorder)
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
                                    .textSelection(.enabled)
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
                Text("Configure mtproto-listen and mtproto-secret in Engine Settings or regenerate a secret to enable Telegram deep links.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
        }
        .velumCard()
    }

    private var shellExportCard: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack {
                Text("Shell Export Command")
                    .font(.headline)
                Spacer()
                Button(copiedShell ? "Copied" : "Copy Shell Export Command") {
                    VelumClipboard.copy(store.shellExportCommand)
                    copiedShell = true
                }
                .buttonStyle(.borderedProminent)
                .controlSize(.small)
            }

            Text(store.shellExportCommand)
                .font(.caption.monospaced())
                .textSelection(.enabled)
                .padding(10)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(Color.primary.opacity(0.04), in: RoundedRectangle(cornerRadius: 6))
        }
        .velumCard()
    }
}
#endif
