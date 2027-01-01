#if canImport(SwiftUI)
import Darwin
import SwiftUI

/// Panel 5 (`Policy`): Outbound Mode segmented bar (`Direct` / `Global` / `Rule`) paired with
/// Surge-style high-density uniform tile grids per `[Proxy Group]`, right-click context actions,
/// and a collapsible Standalone Proxies section with 2-column `EditProxySheet` (V001).
public struct PoliciesDashboardView: View {
    @Bindable public var store: VelumStore
    @State private var probingTargets: Set<String> = []
    @State private var showStandaloneProxies: Bool = false
    @State private var editingProxy: ProxyView? = nil
    @State private var showAddProxySheet: Bool = false

    public init(store: VelumStore) {
        self.store = store
    }

    private var visibleGroups: [ProxyGroupCard] {
        store.policies.groups.filter { store.showHiddenGroups || !$0.hidden }
    }

    private var standaloneProxyByName: [String: ProxyView] {
        Dictionary(
            uniqueKeysWithValues: (store.compiledProfile?.proxies ?? []).map { ($0.name, $0) }
        )
    }

    private var groupKindByName: [String: ProxyGroupKind] {
        Dictionary(
            uniqueKeysWithValues: store.policies.groups.map { ($0.name, $0.kind) }
        )
    }

    public var body: some View {
        VStack(spacing: 0) {
            modeToolbar
            Divider()
            ScrollView {
                VStack(alignment: .leading, spacing: 20) {
                    if visibleGroups.isEmpty {
                        ContentUnavailableView(
                            "No Visible Policy Groups",
                            systemImage: "arrow.triangle.branch"
                        )
                        .padding(.vertical, 32)
                    } else {
                        ForEach(visibleGroups) { group in
                            groupSection(group)
                        }
                    }

                    standaloneProxiesDisclosure
                }
                .padding(20)
            }
        }
        .task {
            await store.refreshPolicies()
            if store.compiledProfile == nil {
                await store.refreshCompiledProfile()
            }
        }
        .sheet(item: $editingProxy) { proxy in
            EditProxySheet(
                store: store,
                existing: proxy,
                isPresented: Binding(
                    get: { editingProxy != nil },
                    set: { shown in if !shown { editingProxy = nil } }
                )
            )
        }
        .sheet(isPresented: $showAddProxySheet) {
            EditProxySheet(
                store: store,
                existing: nil,
                isPresented: $showAddProxySheet
            )
        }
    }

    // MARK: - Top Outbound Mode Bar

    private var modeToolbar: some View {
        HStack(spacing: 12) {
            Picker(
                "Outbound Mode",
                selection: Binding(
                    get: { store.activeOutboundMode },
                    set: { mode in
                        Task { await store.setOutboundMode(mode) }
                    }
                )
            ) {
                Text("Direct Outbound").tag(OutboundMode.direct)
                Text("Global Proxy").tag(OutboundMode.global)
                Text("Rule-Based Proxy").tag(OutboundMode.rule)
            }
            .pickerStyle(.segmented)
            .labelsHidden()
            .controlSize(.small)
            .frame(maxWidth: 390)

            if store.activeOutboundMode == .global {
                let candidates = store.globalPolicyCandidates
                HStack(spacing: 6) {
                    Text("Global Target:")
                        .font(.caption.weight(.medium))
                        .foregroundStyle(.secondary)
                    Picker(
                        "Global Target",
                        selection: Binding(
                            get: { store.activeGlobalPolicy ?? candidates.first ?? "DIRECT" },
                            set: { target in
                                Task {
                                    await store.setOutboundMode(.global, globalPolicy: target)
                                }
                            }
                        )
                    ) {
                        ForEach(candidates, id: \.self) { name in
                            Text(name).tag(name)
                        }
                    }
                    .labelsHidden()
                    .controlSize(.small)
                    .frame(maxWidth: 160)
                }
            }

            Spacer()

            Toggle("Show Hidden", isOn: $store.showHiddenGroups)
                .toggleStyle(.checkbox)
                .controlSize(.small)

            Button {
                Task {
                    await store.refreshPolicies()
                    await store.refreshCompiledProfile()
                }
            } label: {
                Image(systemName: "arrow.clockwise")
            }
            .buttonStyle(.bordered)
            .controlSize(.small)
            .help("Refresh policies")
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 10)
    }

    // MARK: - Surge-Style Group Sections & Uniform Tile Grid

    private func groupSection(_ group: ProxyGroupCard) -> some View {
        let strategySubtitle: String = {
            switch group.kind {
            case .select:
                return "Select"
            case .smart:
                if let active = group.selected {
                    return "Smart · \(active)"
                }
                return "Smart"
            }
        }()

        return VStack(alignment: .leading, spacing: 10) {
            HStack(alignment: .firstTextBaseline, spacing: 8) {
                Text(group.name)
                    .font(.headline)
                Text(strategySubtitle)
                    .font(.caption)
                    .foregroundStyle(.secondary)
                if group.hidden {
                    Text("Hidden")
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                }
                Spacer()
                Button(probingTargets.contains("group:\(group.name)") ? "Testing..." : "Test All") {
                    Task {
                        let key = "group:\(group.name)"
                        probingTargets.insert(key)
                        _ = await store.testGroupLatency(group: group.name, udp: false)
                        probingTargets.remove(key)
                    }
                }
                .buttonStyle(.bordered)
                .controlSize(.mini)
                .disabled(probingTargets.contains("group:\(group.name)"))
            }

            LazyVGrid(
                columns: [GridItem(.adaptive(minimum: 165, maximum: 215), spacing: 10)],
                alignment: .leading,
                spacing: 10
            ) {
                ForEach(group.members) { member in
                    memberTile(group: group, member: member)
                }
            }
        }
    }

    private func memberTile(group: ProxyGroupCard, member: GroupMemberStatus) -> some View {
        let isSelected = group.selected == member.name
        let isSelectHighlight = isSelected && group.kind == .select
        let isSmartActive = isSelected && group.kind == .smart
        let isProbing =
            probingTargets.contains("policy:\(member.name)")
            || probingTargets.contains("group:\(group.name)")
        let subtitle = protocolSummary(for: member)

        return Button {
            if group.kind == .select {
                Task { await store.selectGroupMember(group: group.name, member: member.name) }
            } else {
                Task { await probeSinglePolicy(member.name, udp: false) }
            }
        } label: {
            VStack(alignment: .leading, spacing: 4) {
                HStack(spacing: 4) {
                    Text(subtitle)
                        .font(.system(size: 10))
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                    Spacer(minLength: 2)
                    if isSmartActive {
                        Circle()
                            .fill(Color.accentColor)
                            .frame(width: 6, height: 6)
                    }
                }

                Text(member.name)
                    .font(.system(size: 13, weight: isSelected ? .semibold : .medium))
                    .foregroundStyle(.primary)
                    .lineLimit(1)
                    .truncationMode(.tail)

                Spacer(minLength: 0)

                latencyLabel(member: member, isProbing: isProbing)
            }
            .padding(.horizontal, 10)
            .padding(.vertical, 8)
            .frame(maxWidth: .infinity, minHeight: 68, maxHeight: 68, alignment: .topLeading)
            .background(
                RoundedRectangle(cornerRadius: 8, style: .continuous)
                    .fill(
                        isSelectHighlight
                            ? Color.accentColor.opacity(0.14)
                            : Color.primary.opacity(0.035)
                    )
            )
            .overlay(
                RoundedRectangle(cornerRadius: 8, style: .continuous)
                    .strokeBorder(
                        (isSelectHighlight || isSmartActive)
                            ? Color.accentColor.opacity(0.75)
                            : Color.primary.opacity(0.09),
                        lineWidth: (isSelectHighlight || isSmartActive) ? 1.25 : 0.75
                    )
            )
        }
        .buttonStyle(.plain)
        .contextMenu {
            Button("Test TCP Latency") {
                Task { await probeSinglePolicy(member.name, udp: false) }
            }
            Button("Test UDP Latency") {
                Task { await probeSinglePolicy(member.name, udp: true) }
            }
            Button("Drain Active Flows") {
                Task { await store.drainPolicy(member.name) }
            }
            Divider()
            Button("Copy Policy Name") {
                VelumClipboard.copy(member.name)
            }
            if let proxyView = standaloneProxyByName[member.name] {
                Button("Edit Proxy...") {
                    editingProxy = proxyView
                }
            }
        }
    }

    @ViewBuilder
    private func latencyLabel(member: GroupMemberStatus, isProbing: Bool) -> some View {
        if isProbing {
            Text("Testing...")
                .font(.system(size: 11).monospacedDigit())
                .foregroundStyle(.secondary)
        } else if member.inCooldown {
            Text("Cooldown")
                .font(.system(size: 11, weight: .medium).monospacedDigit())
                .foregroundStyle(.red)
        } else if let rtt = member.tcpRttMs {
            HStack(spacing: 6) {
                Text("\(rtt) ms")
                    .font(.system(size: 11, weight: .medium).monospacedDigit())
                    .foregroundStyle(VelumLatencyStyle.color(for: rtt))
                if let udp = member.udpRttMs {
                    Text("UDP \(udp) ms")
                        .font(.system(size: 10).monospacedDigit())
                        .foregroundStyle(.secondary)
                }
            }
        } else {
            Text("Tap to Test")
                .font(.system(size: 11))
                .foregroundStyle(.secondary)
        }
    }

    private func protocolSummary(for member: GroupMemberStatus) -> String {
        let base: String = {
            if member.name.caseInsensitiveCompare("DIRECT") == .orderedSame { return "DIRECT" }
            if member.name.caseInsensitiveCompare("REJECT") == .orderedSame { return "REJECT" }
            if let nestedKind = groupKindByName[member.name] {
                return nestedKind == .smart ? "Smart" : "Select"
            }
            if let proxy = standaloneProxyByName[member.name] {
                return formattedProtocolName(proxy.kind)
            }
            if let firstChip = member.protocolChips.first {
                return formattedProtocolName(firstChip)
            }
            return "Policy"
        }()

        if let via = member.underlyingProxy, !via.isEmpty {
            return "\(base) · via \(via)"
        }
        return base
    }

    private func formattedProtocolName(_ raw: String) -> String {
        switch raw.lowercased() {
        case "bauta": return "Bauta"
        case "masque": return "MASQUE"
        case "ss": return "Shadowsocks"
        case "direct": return "DIRECT"
        case "reject", "reject-tinygif", "reject-drop": return "REJECT"
        default: return raw
        }
    }

    private func probeSinglePolicy(_ policy: String, udp: Bool) async {
        let key = "policy:\(policy)"
        probingTargets.insert(key)
        _ = await store.testPolicyLatency(policy: policy, udp: udp)
        probingTargets.remove(key)
    }

    // MARK: - Collapsible Standalone Proxies

    private var standaloneProxiesDisclosure: some View {
        DisclosureGroup(isExpanded: $showStandaloneProxies) {
            VStack(alignment: .leading, spacing: 8) {
                HStack {
                    Text("\(store.policies.proxies.count) standalone definitions")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                    Spacer()
                    Button {
                        showAddProxySheet = true
                    } label: {
                        Label("Add Proxy...", systemImage: "plus")
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                }
                .padding(.top, 6)

                LazyVGrid(
                    columns: [GridItem(.adaptive(minimum: 185, maximum: 235), spacing: 10)],
                    alignment: .leading,
                    spacing: 10
                ) {
                    ForEach(store.policies.proxies) { proxy in
                        standaloneProxyTile(proxy)
                    }
                }
            }
        } label: {
            Text("Standalone Proxies (\(store.policies.proxies.count))")
                .font(.subheadline.weight(.semibold))
                .foregroundStyle(.secondary)
        }
    }

    private func standaloneProxyTile(_ proxy: PolicyCard) -> some View {
        let isProbing = probingTargets.contains("policy:\(proxy.name)")
        let protoText: String = {
            let base = formattedProtocolName(proxy.kind)
            if let via = proxy.underlyingProxy, !via.isEmpty {
                return "\(base) · via \(via)"
            }
            return base
        }()

        return Button {
            Task { await probeSinglePolicy(proxy.name, udp: false) }
        } label: {
            VStack(alignment: .leading, spacing: 4) {
                Text(protoText)
                    .font(.system(size: 10))
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
                Text(proxy.name)
                    .font(.system(size: 13, weight: .medium))
                    .foregroundStyle(.primary)
                    .lineLimit(1)
                Spacer(minLength: 0)
                if isProbing {
                    Text("Testing...")
                        .font(.system(size: 11))
                        .foregroundStyle(.secondary)
                } else if let rtt = proxy.tcpRttMs {
                    Text("\(rtt) ms")
                        .font(.system(size: 11, weight: .medium).monospacedDigit())
                        .foregroundStyle(VelumLatencyStyle.color(for: rtt))
                } else {
                    Text("Tap to Test")
                        .font(.system(size: 11))
                        .foregroundStyle(.secondary)
                }
            }
            .padding(.horizontal, 10)
            .padding(.vertical, 8)
            .frame(maxWidth: .infinity, minHeight: 68, maxHeight: 68, alignment: .topLeading)
            .background(
                RoundedRectangle(cornerRadius: 8, style: .continuous)
                    .fill(Color.primary.opacity(0.035))
            )
            .overlay(
                RoundedRectangle(cornerRadius: 8, style: .continuous)
                    .strokeBorder(Color.primary.opacity(0.09), lineWidth: 0.75)
            )
        }
        .buttonStyle(.plain)
        .contextMenu {
            Button("Test TCP Latency") {
                Task { await probeSinglePolicy(proxy.name, udp: false) }
            }
            if proxy.supportsUdp {
                Button("Test UDP Latency") {
                    Task { await probeSinglePolicy(proxy.name, udp: true) }
                }
            }
            Button("Drain Active Flows") {
                Task { await store.drainPolicy(proxy.name) }
            }
            Divider()
            if let view = standaloneProxyByName[proxy.name] {
                Button("Edit Proxy...") {
                    editingProxy = view
                }
                Button("Delete Proxy", role: .destructive) {
                    Task { await store.applyMutations([.removeProxy(name: proxy.name)]) }
                }
            }
        }
    }
}

/// Clean 2-column proxy creation and editing sheet backed by lossless CST `UpsertProxy` (V001).
public struct EditProxySheet: View {
    @Bindable public var store: VelumStore
    public let existing: ProxyView?
    @Binding public var isPresented: Bool

    @State private var protocolKind: String
    @State private var name: String
    @State private var host: String
    @State private var port: String
    @State private var username: String = ""
    @State private var password: String = ""
    @State private var sni: String
    @State private var certPin: String = ""
    @State private var mlDsaPin: String = ""
    @State private var mlDsaAlgorithm: String
    @State private var echConfig: String = ""
    @State private var obfuscationKey: String = ""
    @State private var fec: Bool
    @State private var fecBurstMb: String
    @State private var fecRateMbps: String
    @State private var ssCipher: ShadowsocksCipher
    @State private var udpRelay: Bool
    @State private var networkInterface: String
    @State private var underlyingProxy: String
    @State private var showShareLinkSheet: Bool = false
    @State private var shareLinkInput: String = ""
    @State private var shareLinkError: String? = nil
    @State private var testingLatency: Bool = false
    @State private var latencyStatusText: String? = nil
    @State private var latencyIsError: Bool = false

    public init(store: VelumStore, existing: ProxyView?, isPresented: Binding<Bool>) {
        self.store = store
        self.existing = existing
        self._isPresented = isPresented
        let kind = existing?.kind ?? "bauta"
        let normalizedKind = ["bauta", "masque", "ss"].contains(kind) ? kind : "bauta"
        self._protocolKind = State(initialValue: normalizedKind)
        self._name = State(initialValue: existing?.name ?? "")
        self._host = State(initialValue: existing?.host ?? "192.0.2.10")
        self._port = State(initialValue: existing?.port.map(String.init) ?? "443")
        self._sni = State(initialValue: existing?.sni ?? "")
        self._mlDsaAlgorithm = State(initialValue: existing?.mlDsaAlgorithm?.surgeValue ?? "")
        self._fec = State(initialValue: existing?.fec ?? false)
        self._fecBurstMb = State(initialValue: existing?.fecBurstMb.map(String.init) ?? "")
        self._fecRateMbps = State(initialValue: existing?.fecRateMbps.map(String.init) ?? "")
        self._ssCipher = State(initialValue: existing?.cipher ?? .blake3_2022Aes256Gcm)
        self._udpRelay = State(initialValue: existing?.udpRelay ?? true)
        self._networkInterface = State(initialValue: existing?.interface ?? "")
        self._underlyingProxy = State(initialValue: existing?.underlyingProxy ?? "")
    }

    public var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack {
                Text(existing == nil ? "Add Proxy" : "Edit Proxy: \(existing?.name ?? "")")
                    .font(.title3.weight(.semibold))
                Spacer()
                Menu("Share Link") {
                    Button("Import...") {
                        shareLinkInput = ""
                        shareLinkError = nil
                        showShareLinkSheet = true
                    }
                }
                .controlSize(.small)
                Picker("Protocol", selection: $protocolKind) {
                    Text("Bauta").tag("bauta")
                    Text("MASQUE").tag("masque")
                    Text("Shadowsocks").tag("ss")
                }
                .pickerStyle(.segmented)
                .labelsHidden()
                .frame(maxWidth: 260)
            }

            if let error = store.lastError {
                HStack(spacing: 8) {
                    Image(systemName: "exclamationmark.triangle.fill")
                        .foregroundStyle(.red)
                    Text(error)
                        .font(.caption)
                        .foregroundStyle(.red)
                    Spacer()
                }
                .padding(8)
                .background(Color.red.opacity(0.1), in: RoundedRectangle(cornerRadius: 6))
            }

            if existing != nil {
                Text("Secrets and pins are redacted in compiled views; re-enter credentials or pins when updating this proxy.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }

            HStack(alignment: .top, spacing: 16) {
                VStack(alignment: .leading, spacing: 10) {
                    labeledField("Name", text: $name)
                    labeledField("Server Host", text: $host)
                    labeledField("Port", text: $port)

                    Text("Egress Control")
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(.secondary)
                        .padding(.top, 2)
                    labeledField("Underlying Proxy", text: $underlyingProxy)
                    labeledField("Network Interface", placeholder: "e.g. en0", text: $networkInterface)

                    if protocolKind == "ss" {
                        VStack(alignment: .leading, spacing: 4) {
                            Text("Cipher")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                            Picker("Cipher", selection: $ssCipher) {
                                ForEach(ShadowsocksCipher.allCases, id: \.self) { cipher in
                                    Text(cipher.surgeMethodName).tag(cipher)
                                }
                            }
                            .labelsHidden()
                        }
                        Toggle("UDP Relay", isOn: $udpRelay)
                    } else {
                        labeledField("TLS SNI", text: $sni)
                        labeledField("Username", text: $username)
                    }
                }
                .frame(maxWidth: .infinity)

                VStack(alignment: .leading, spacing: 10) {
                    labeledSecureField(
                        protocolKind == "ss" ? "Password / PSK" : "Password",
                        text: $password
                    )

                    if protocolKind != "ss" {
                        labeledField("SHA-256 Leaf Pin", text: $certPin)
                        labeledField("ML-DSA Leaf Pin", text: $mlDsaPin)
                        VStack(alignment: .leading, spacing: 4) {
                            Text("ML-DSA Algorithm")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                            Picker("ML-DSA Algorithm", selection: $mlDsaAlgorithm) {
                                Text("None").tag("")
                                ForEach(MlDsaAlgorithm.allCases, id: \.self) { alg in
                                    Text(alg.surgeValue).tag(alg.surgeValue)
                                }
                            }
                            .labelsHidden()
                        }
                    }

                    if protocolKind == "bauta" {
                        labeledField("ECH Config (Base64)", text: $echConfig)
                        labeledSecureField("Obfuscation Key (Base64)", text: $obfuscationKey)
                        Toggle("Enable FEC", isOn: $fec)
                        if fec {
                            HStack(spacing: 8) {
                                labeledField("Burst MB (1..16)", text: $fecBurstMb)
                                labeledField("Rate Mbps (1..32)", text: $fecRateMbps)
                            }
                        }
                    }
                }
                .frame(maxWidth: .infinity)
            }

            Divider()

            HStack(spacing: 10) {
                Button("Test Current Settings...") {
                    testCurrentSettings()
                }
                .buttonStyle(.bordered)
                .disabled(
                    testingLatency
                        || name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
                )

                if testingLatency {
                    ProgressView()
                        .controlSize(.small)
                } else if let latencyStatusText {
                    Text(latencyStatusText)
                        .font(.caption.monospacedDigit())
                        .foregroundStyle(latencyIsError ? .red : .green)
                        .lineLimit(1)
                        .truncationMode(.tail)
                }

                Spacer()
                Button("Cancel") { isPresented = false }
                    .buttonStyle(.bordered)
                Button("Done") { saveProxy() }
                    .buttonStyle(.borderedProminent)
                    .disabled(name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
            }
        }
        .padding(20)
        #if os(macOS)
        .frame(minWidth: 620)
        #endif
        .sheet(isPresented: $showShareLinkSheet) {
            shareLinkImportSheet
        }
    }

    private var shareLinkImportSheet: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("Import Share Link")
                .font(.headline)
            Text("Supports ss:// (SIP002 or legacy), https://, masque://, and bauta:// links.")
                .font(.caption)
                .foregroundStyle(.secondary)
            TextField("ss://... or https://...", text: $shareLinkInput)
                .textFieldStyle(.roundedBorder)
                .font(.caption.monospaced())
            if let shareLinkError {
                Text(shareLinkError)
                    .font(.caption)
                    .foregroundStyle(.red)
            }
            HStack {
                Spacer()
                Button("Cancel") { showShareLinkSheet = false }
                    .buttonStyle(.bordered)
                Button("Apply") { applyShareLink() }
                    .buttonStyle(.borderedProminent)
                    .disabled(shareLinkInput.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
            }
        }
        .padding(18)
        #if os(macOS)
        .frame(minWidth: 440)
        #endif
    }

    private func applyShareLink() {
        do {
            let parsed = try ProxyShareLinkParser.parse(shareLinkInput)
            if let parsedName = parsed.name, !parsedName.isEmpty {
                name = parsedName
            }
            host = parsed.host
            port = String(parsed.port)
            protocolKind = parsed.scheme
            if parsed.scheme == "ss" {
                if let parsedCipher = parsed.cipher {
                    ssCipher = parsedCipher
                }
                if let parsedPass = parsed.password {
                    password = parsedPass
                }
                udpRelay = true
            } else {
                if let parsedUser = parsed.username {
                    username = parsedUser
                }
                if let parsedPass = parsed.password {
                    password = parsedPass
                }
                if !isIpLiteral(parsed.host) {
                    sni = parsed.host
                }
            }
            shareLinkError = nil
            showShareLinkSheet = false
        } catch {
            shareLinkError = error.localizedDescription
        }
    }

    private func labeledField(
        _ label: String,
        placeholder: String? = nil,
        text: Binding<String>
    ) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(label)
                .font(.caption)
                .foregroundStyle(.secondary)
            TextField(placeholder ?? label, text: text)
                .textFieldStyle(.roundedBorder)
        }
    }

    private func labeledSecureField(_ label: String, text: Binding<String>) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(label)
                .font(.caption)
                .foregroundStyle(.secondary)
            SecureField(label, text: text)
                .textFieldStyle(.roundedBorder)
        }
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

        var parts = [protocolKind, formatSurgeValue(trimmedHost), String(parsedPort)]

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
            if !trimmedUser.isEmpty != !password.isEmpty {
                store.lastError = "Username and password must both be set or both left empty."
                return
            }
            if !trimmedUser.isEmpty && trimmedUser.contains(":") {
                store.lastError = "Username must not contain ':'."
                return
            }
            let trimmedSni = sni.trimmingCharacters(in: .whitespacesAndNewlines)
            if isIpLiteral(trimmedHost) && trimmedSni.isEmpty {
                store.lastError = "TLS SNI is required when server host is an IP literal."
                return
            }
            let trimmedCertPin = certPin.trimmingCharacters(in: .whitespacesAndNewlines)
            let trimmedMlDsaPin = mlDsaPin.trimmingCharacters(in: .whitespacesAndNewlines)
            if !trimmedCertPin.isEmpty && !trimmedMlDsaPin.isEmpty {
                store.lastError = "SHA-256 Leaf Pin and ML-DSA Leaf Pin are mutually exclusive."
                return
            }
            if protocolKind == "bauta" && trimmedCertPin.isEmpty && trimmedMlDsaPin.isEmpty {
                store.lastError = "bauta requires either a SHA-256 Leaf Pin or an ML-DSA Leaf Pin."
                return
            }
            if !mlDsaAlgorithm.isEmpty && trimmedMlDsaPin.isEmpty {
                store.lastError = "ML-DSA Algorithm requires an ML-DSA Leaf Pin."
                return
            }
            if !trimmedUser.isEmpty {
                parts.append("username=\(formatSurgeValue(trimmedUser))")
                parts.append("password=\(formatSurgeValue(password))")
            }
            if !trimmedSni.isEmpty { parts.append("sni=\(formatSurgeValue(trimmedSni))") }
            if !trimmedCertPin.isEmpty {
                parts.append("server-cert-fingerprint-sha256=\(formatSurgeValue(trimmedCertPin))")
            }
            if !trimmedMlDsaPin.isEmpty {
                parts.append("ml-dsa-cert-fingerprint-sha256=\(formatSurgeValue(trimmedMlDsaPin))")
            }
            if !mlDsaAlgorithm.isEmpty {
                parts.append("ml-dsa-algorithm=\(mlDsaAlgorithm)")
            }
            if protocolKind == "bauta" {
                let trimmedEch = echConfig.trimmingCharacters(in: .whitespacesAndNewlines)
                let trimmedObf = obfuscationKey.trimmingCharacters(in: .whitespacesAndNewlines)
                if fec && trimmedObf.isEmpty {
                    store.lastError = "bauta requires an Obfuscation Key when FEC is enabled."
                    return
                }
                if !trimmedEch.isEmpty { parts.append("ech-config=\(formatSurgeValue(trimmedEch))") }
                if !trimmedObf.isEmpty { parts.append("obfuscation-key=\(formatSurgeValue(trimmedObf))") }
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

        let trimmedInterface = networkInterface.trimmingCharacters(in: .whitespacesAndNewlines)
        if !trimmedInterface.isEmpty {
            parts.append("interface=\(formatSurgeValue(trimmedInterface))")
        }

        let trimmedUnderlying = underlyingProxy.trimmingCharacters(in: .whitespacesAndNewlines)
        if !trimmedUnderlying.isEmpty {
            parts.append("underlying-proxy=\(formatSurgeValue(trimmedUnderlying))")
        }

        let spec = parts.joined(separator: ", ")
        Task {
            if await store.applyMutations([.upsertProxy(name: trimmedName, specRhs: spec)]) {
                isPresented = false
            }
        }
    }

    private func buildSpecForTest() -> (String, String)? {
        let trimmedName = name.trimmingCharacters(in: .whitespacesAndNewlines)
        let trimmedHost = host.trimmingCharacters(in: .whitespacesAndNewlines)
        let trimmedPort = port.trimmingCharacters(in: .whitespacesAndNewlines)
        guard isValidSurgeIdentifier(trimmedName),
              !trimmedHost.isEmpty,
              let parsedPort = UInt16(trimmedPort),
              parsedPort > 0
        else { return nil }

        var parts = [protocolKind, formatSurgeValue(trimmedHost), String(parsedPort)]
        if protocolKind == "ss" {
            guard !password.isEmpty else { return nil }
            parts.append("encrypt-method=\(ssCipher.surgeMethodName)")
            parts.append("password=\(formatSurgeValue(password))")
            parts.append("udp-relay=\(udpRelay ? "true" : "false")")
        } else {
            let trimmedUser = username.trimmingCharacters(in: .whitespacesAndNewlines)
            if !trimmedUser.isEmpty != !password.isEmpty { return nil }
            if !trimmedUser.isEmpty {
                parts.append("username=\(formatSurgeValue(trimmedUser))")
                parts.append("password=\(formatSurgeValue(password))")
            }
            let trimmedSni = sni.trimmingCharacters(in: .whitespacesAndNewlines)
            if !trimmedSni.isEmpty { parts.append("sni=\(formatSurgeValue(trimmedSni))") }
            let trimmedCertPin = certPin.trimmingCharacters(in: .whitespacesAndNewlines)
            if !trimmedCertPin.isEmpty {
                parts.append("server-cert-fingerprint-sha256=\(formatSurgeValue(trimmedCertPin))")
            }
            let trimmedMlDsaPin = mlDsaPin.trimmingCharacters(in: .whitespacesAndNewlines)
            if !trimmedMlDsaPin.isEmpty {
                parts.append("ml-dsa-cert-fingerprint-sha256=\(formatSurgeValue(trimmedMlDsaPin))")
            }
            if !mlDsaAlgorithm.isEmpty {
                parts.append("ml-dsa-algorithm=\(mlDsaAlgorithm)")
            }
            if protocolKind == "bauta" {
                let trimmedEch = echConfig.trimmingCharacters(in: .whitespacesAndNewlines)
                let trimmedObf = obfuscationKey.trimmingCharacters(in: .whitespacesAndNewlines)
                if !trimmedEch.isEmpty { parts.append("ech-config=\(formatSurgeValue(trimmedEch))") }
                if !trimmedObf.isEmpty { parts.append("obfuscation-key=\(formatSurgeValue(trimmedObf))") }
                if fec { parts.append("fec=true") }
            }
        }
        let trimmedInterface = networkInterface.trimmingCharacters(in: .whitespacesAndNewlines)
        if !trimmedInterface.isEmpty {
            parts.append("interface=\(formatSurgeValue(trimmedInterface))")
        }
        let trimmedUnderlying = underlyingProxy.trimmingCharacters(in: .whitespacesAndNewlines)
        if !trimmedUnderlying.isEmpty {
            parts.append("underlying-proxy=\(formatSurgeValue(trimmedUnderlying))")
        }
        return (trimmedName, parts.joined(separator: ", "))
    }

    private func testCurrentSettings() {
        let trimmedName = name.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmedName.isEmpty else { return }
        testingLatency = true
        latencyStatusText = nil
        latencyIsError = false
        Task {
            defer { testingLatency = false }
            let isExisting = existing?.name == trimmedName
            if !isExisting {
                guard let (policyName, spec) = buildSpecForTest() else {
                    latencyStatusText = "Complete required fields before testing"
                    latencyIsError = true
                    return
                }
                let saved = await store.applyMutations([
                    .upsertProxy(name: policyName, specRhs: spec)
                ])
                guard saved else {
                    latencyStatusText = store.lastError ?? "Failed to apply settings"
                    latencyIsError = true
                    return
                }
            }
            let results = await store.testPolicyLatency(policy: trimmedName, udp: false)
            if let first = results.first {
                if let rtt = first.tcpRttMs {
                    latencyStatusText = "\(rtt) ms"
                    latencyIsError = false
                } else if let err = first.error {
                    latencyStatusText = err
                    latencyIsError = true
                } else {
                    latencyStatusText = "No response"
                    latencyIsError = true
                }
            } else {
                latencyStatusText = store.lastError ?? "Probe failed"
                latencyIsError = true
            }
        }
    }

    private func isIpLiteral(_ host: String) -> Bool {
        var v4 = in_addr()
        if host.withCString({ inet_pton(AF_INET, $0, &v4) }) == 1 { return true }
        var v6 = in6_addr()
        let bare = host.trimmingCharacters(in: CharacterSet(charactersIn: "[]"))
        return bare.withCString { inet_pton(AF_INET6, $0, &v6) } == 1
    }
}
#endif
