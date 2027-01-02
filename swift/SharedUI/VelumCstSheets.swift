#if canImport(SwiftUI)
import Darwin
import SwiftUI

/// Consolidated lossless CST modal sheets (`ProxyEditorSheet`, `ProxyGroupEditorSheet`,
/// `RuleEditorSheet`, and `SurgeImportWizardSheet`) shared across `Policies`, `Requests`,
/// `Processes`, `Rules`, and `Profiles & Modules` (`V001`, `V008`).
public typealias EditProxySheet = ProxyEditorSheet

// MARK: - 1. Proxy Editor Sheet

/// Two-column `[Proxy]` creation and editing sheet backed by lossless CST `.upsertProxy`, with
/// `ss://` / `bauta://` / `masque://` / `https://` share-link import and protocol validation.
public struct ProxyEditorSheet: View {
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
                Button("Import Share Link...") {
                    shareLinkInput = ""
                    shareLinkError = nil
                    showShareLinkSheet = true
                }
                .buttonStyle(.bordered)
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

            SheetErrorBanner(store: store)

            if existing != nil {
                Text(
                    "Secrets and pins are redacted in compiled views; re-enter credentials or pins when updating this proxy."
                )
                .font(.caption)
                .foregroundStyle(.secondary)
            }

            HStack(alignment: .top, spacing: 16) {
                VStack(alignment: .leading, spacing: 10) {
                    labeledField("Name", text: $name)
                    labeledField("Server Host", text: $host)
                    labeledField("Port", text: $port)

                    VelumSectionEyebrow("Egress Control")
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
        .frame(minWidth: 640)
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
                .velumRoundedTextField()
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
                if !velumIsIpLiteral(parsed.host) {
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
                .velumRoundedTextField()
        }
    }

    private func labeledSecureField(_ label: String, text: Binding<String>) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(label)
                .font(.caption)
                .foregroundStyle(.secondary)
            SecureField(label, text: text)
                .velumRoundedTextField()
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
            if velumIsIpLiteral(trimmedHost) && trimmedSni.isEmpty {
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

        let trimmedInterface = networkInterface.trimmingCharacters(in: .whitespacesAndNewlines)
        if !trimmedInterface.isEmpty {
            parts.append("interface=\(formatSurgeValue(trimmedInterface))")
        }

        let trimmedUnderlying = underlyingProxy.trimmingCharacters(in: .whitespacesAndNewlines)
        if !trimmedUnderlying.isEmpty {
            parts.append("underlying-proxy=\(formatSurgeValue(trimmedUnderlying))")
        }

        let spec = parts.joined(separator: ", ")
        store.dismissError()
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
                if !trimmedObf.isEmpty {
                    parts.append("obfuscation-key=\(formatSurgeValue(trimmedObf))")
                }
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
}

// MARK: - 2. Proxy Group Editor Sheet

/// Lossless CST `[Proxy Group]` creation and editing sheet supporting `select` and `smart`
/// strategies, ordered member management, `policy-path`, `policy-regex-filter`, `policy-priority`,
/// and `hidden` (`V008`).
public struct ProxyGroupEditorSheet: View {
    @Bindable public var store: VelumStore
    public let existing: ProxyGroupView?
    @Binding public var isPresented: Bool

    @State private var name: String
    @State private var kind: ProxyGroupKind
    @State private var members: [String]
    @State private var candidateToAdd: String = ""
    @State private var policyPath: String
    @State private var policyRegexFilter: String
    @State private var policyPriority: String = ""
    @State private var hidden: Bool

    public init(store: VelumStore, existing: ProxyGroupView?, isPresented: Binding<Bool>) {
        self.store = store
        self.existing = existing
        self._isPresented = isPresented
        self._name = State(initialValue: existing?.name ?? "")
        self._kind = State(initialValue: existing?.kind ?? .select)
        self._members = State(initialValue: existing?.members ?? [])
        self._policyPath = State(initialValue: existing?.policyPathsRedacted.first ?? "")
        self._policyRegexFilter = State(initialValue: existing?.policyRegexFilter ?? "")
        self._hidden = State(initialValue: existing?.hidden ?? false)
    }

    private var availableCandidates: [String] {
        var result: [String] = []
        var seen = Set(members)
        seen.insert(name.trimmingCharacters(in: .whitespacesAndNewlines))
        for builtin in ["DIRECT", "REJECT"] where seen.insert(builtin).inserted {
            result.append(builtin)
        }
        for grp in store.policies.groups where seen.insert(grp.name).inserted {
            result.append(grp.name)
        }
        for proxy in store.policies.proxies where seen.insert(proxy.name).inserted {
            result.append(proxy.name)
        }
        return result
    }

    public var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack {
                Text(existing == nil ? "New Policy Group" : "Edit Group: \(existing?.name ?? "")")
                    .font(.title3.weight(.semibold))
                Spacer()
                Picker("Strategy", selection: $kind) {
                    Text("Select").tag(ProxyGroupKind.select)
                    Text("Smart").tag(ProxyGroupKind.smart)
                }
                .pickerStyle(.segmented)
                .labelsHidden()
                .frame(width: 170)
            }

            SheetErrorBanner(store: store)

            VStack(alignment: .leading, spacing: 8) {
                Text("Group Name")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                TextField("e.g. Proxy", text: $name)
                    .velumRoundedTextField()
            }

            VStack(alignment: .leading, spacing: 6) {
                HStack {
                    VelumSectionEyebrow("Members (\(members.count))")
                    Spacer()
                    if !availableCandidates.isEmpty {
                        Menu("Add Member...") {
                            ForEach(availableCandidates, id: \.self) { candidate in
                                Button(candidate) {
                                    members.append(candidate)
                                }
                            }
                        }
                        .controlSize(.small)
                    }
                }

                HStack(spacing: 6) {
                    TextField("Add proxy or group name", text: $candidateToAdd)
                        .velumRoundedTextField()
                        .controlSize(.small)
                        .onSubmit { appendManualMember() }
                    Button("Add") { appendManualMember() }
                        .buttonStyle(.bordered)
                        .controlSize(.small)
                        .disabled(candidateToAdd.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                }

                if members.isEmpty {
                    Text("No static members. Add members above or specify a policy-path below.")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .padding(.vertical, 8)
                } else {
                    ScrollView {
                        VStack(spacing: 4) {
                            ForEach(Array(members.enumerated()), id: \.offset) { idx, member in
                                HStack(spacing: 8) {
                                    Text("\(idx + 1)")
                                        .font(.caption2.monospacedDigit())
                                        .foregroundStyle(.secondary)
                                        .frame(width: 22, alignment: .trailing)
                                    Text(member)
                                        .font(.caption.monospaced())
                                        .lineLimit(1)
                                    Spacer()
                                    Button {
                                        if idx > 0 { members.swapAt(idx, idx - 1) }
                                    } label: {
                                        Image(systemName: "arrow.up")
                                    }
                                    .buttonStyle(.borderless)
                                    .disabled(idx == 0)

                                    Button {
                                        if idx + 1 < members.count { members.swapAt(idx, idx + 1) }
                                    } label: {
                                        Image(systemName: "arrow.down")
                                    }
                                    .buttonStyle(.borderless)
                                    .disabled(idx + 1 >= members.count)

                                    Button(role: .destructive) {
                                        members.remove(at: idx)
                                    } label: {
                                        Image(systemName: "xmark")
                                    }
                                    .buttonStyle(.borderless)
                                }
                                .padding(.horizontal, 8)
                                .padding(.vertical, 4)
                                .background(
                                    Color.primary.opacity(0.035),
                                    in: RoundedRectangle(cornerRadius: 5, style: .continuous)
                                )
                            }
                        }
                    }
                    .frame(maxHeight: 150)
                }
            }
            .velumWell(padding: 10)

            VStack(alignment: .leading, spacing: 8) {
                VelumSectionEyebrow("Optional Directives")
                TextField("policy-path (HTTPS URL, optional)", text: $policyPath)
                    .velumRoundedTextField()
                    .controlSize(.small)
                    .font(.caption.monospaced())
                HStack(spacing: 8) {
                    TextField("policy-regex-filter (optional)", text: $policyRegexFilter)
                        .velumRoundedTextField()
                        .controlSize(.small)
                        .font(.caption.monospaced())
                    if kind == .smart {
                        TextField("policy-priority (e.g. HK:0.8;JP:1.0)", text: $policyPriority)
                            .velumRoundedTextField()
                            .controlSize(.small)
                            .font(.caption.monospaced())
                    }
                }
                Toggle("Hidden from Menu Bar & Default View", isOn: $hidden)
                    .controlSize(.small)
            }

            Divider()

            HStack {
                if let existing {
                    Button("Delete Group", role: .destructive) {
                        Task {
                            if await store.applyMutations([.removeProxyGroup(name: existing.name)]) {
                                isPresented = false
                            }
                        }
                    }
                    .buttonStyle(.bordered)
                }
                Spacer()
                Button("Cancel") { isPresented = false }
                    .buttonStyle(.bordered)
                Button("Save Group") { saveGroup() }
                    .buttonStyle(.borderedProminent)
                    .disabled(name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
            }
        }
        .padding(20)
        #if os(macOS)
        .frame(minWidth: 520)
        #endif
    }

    private func appendManualMember() {
        let trimmed = candidateToAdd.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty, !members.contains(trimmed) else { return }
        members.append(trimmed)
        candidateToAdd = ""
    }

    private func saveGroup() {
        let trimmedName = name.trimmingCharacters(in: .whitespacesAndNewlines)
        guard isValidSurgeIdentifier(trimmedName) else {
            store.lastError = "Invalid group name: cannot be empty or contain '=', CR, or LF."
            return
        }
        let trimmedPath = policyPath.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !members.isEmpty || !trimmedPath.isEmpty else {
            store.lastError = "Provide at least one group member or a policy-path URL."
            return
        }

        var parts = [kind.surgeValue] + members.map(formatSurgeValue)
        if !trimmedPath.isEmpty {
            parts.append("policy-path=\(formatSurgeValue(trimmedPath))")
        }
        let trimmedRegex = policyRegexFilter.trimmingCharacters(in: .whitespacesAndNewlines)
        if !trimmedRegex.isEmpty {
            parts.append("policy-regex-filter=\(formatSurgeValue(trimmedRegex))")
        }
        let trimmedPriority = policyPriority.trimmingCharacters(in: .whitespacesAndNewlines)
        if kind == .smart && !trimmedPriority.isEmpty {
            parts.append("policy-priority=\(formatSurgeValue(trimmedPriority))")
        }
        if hidden {
            parts.append("hidden=true")
        }

        store.dismissError()
        Task {
            if await store.applyMutations([
                .upsertProxyGroup(name: trimmedName, specRhs: parts.joined(separator: ", "))
            ]) {
                isPresented = false
            }
        }
    }
}

// MARK: - 3. Rule Editor Sheet

/// Unified rule creator hosted at the root window level via `navigation.pendingRuleSeed` so
/// `Requests`, `Processes`, and `Rules` can insert permanent CST `[Rule]` entries or ephemeral
/// temporary rules in one click (`V008`).
public struct RuleEditorSheet: View {
    @Bindable public var store: VelumStore
    public let seed: RuleCreationSeed
    public let onDismiss: () -> Void

    private enum RuleDestination: String, CaseIterable, Identifiable {
        case permanent = "Profile [Rule] (Permanent CST)"
        case temporary = "Temporary Rule (Ephemeral)"
        var id: String { rawValue }
    }

    private enum InsertPosition: String, CaseIterable, Identifiable {
        case top = "Top of [Rule]"
        case beforeFinal = "Before FINAL"
        var id: String { rawValue }
    }

    @State private var destination: RuleDestination
    @State private var kind: RuleKind
    @State private var pattern: String
    @State private var policy: String
    @State private var noResolve: Bool
    @State private var preMatching: Bool = false
    @State private var position: InsertPosition = .top

    public init(store: VelumStore, seed: RuleCreationSeed, onDismiss: @escaping () -> Void) {
        self.store = store
        self.seed = seed
        self.onDismiss = onDismiss
        self._destination = State(initialValue: seed.temporary ? .temporary : .permanent)
        self._kind = State(initialValue: seed.kind)
        self._pattern = State(initialValue: seed.pattern)
        self._policy = State(initialValue: seed.suggestedPolicy.isEmpty ? "DIRECT" : seed.suggestedPolicy)
        self._noResolve = State(initialValue: seed.noResolve)
    }

    private var policyChoices: [String] {
        var result: [String] = []
        var seen: Set<String> = []
        for builtin in ["DIRECT", "REJECT"] where seen.insert(builtin).inserted {
            result.append(builtin)
        }
        for grp in store.policies.groups where !grp.hidden && seen.insert(grp.name).inserted {
            result.append(grp.name)
        }
        for proxy in store.policies.proxies where seen.insert(proxy.name).inserted {
            result.append(proxy.name)
        }
        if !policy.isEmpty && seen.insert(policy).inserted {
            result.insert(policy, at: 0)
        }
        return result
    }

    private var previewRuleLine: String {
        var parts = [kind.surgeKeyword]
        let pat = pattern.trimmingCharacters(in: .whitespacesAndNewlines)
        if kind != .finalRule {
            parts.append(pat.isEmpty ? "<pattern>" : formatSurgeValue(pat))
        }
        let pol = policy.trimmingCharacters(in: .whitespacesAndNewlines)
        parts.append(pol.isEmpty ? "DIRECT" : formatSurgeValue(pol))
        if noResolve { parts.append("no-resolve") }
        if preMatching { parts.append("pre-matching") }
        return parts.joined(separator: ",")
    }

    public var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text("New Routing Rule")
                .font(.title3.weight(.semibold))

            Picker("Destination", selection: $destination) {
                ForEach(RuleDestination.allCases) { item in
                    Text(item.rawValue).tag(item)
                }
            }
            .pickerStyle(.segmented)
            .labelsHidden()

            SheetErrorBanner(store: store)

            VStack(alignment: .leading, spacing: 10) {
                HStack(spacing: 10) {
                    VStack(alignment: .leading, spacing: 4) {
                        Text("Rule Type")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                        Picker("Rule Type", selection: $kind) {
                            ForEach(RuleKind.allCases, id: \.self) { item in
                                Text(item.surgeKeyword).tag(item)
                            }
                        }
                        .labelsHidden()
                    }
                    .frame(width: 190)

                    VStack(alignment: .leading, spacing: 4) {
                        Text("Policy")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                        Picker("Policy", selection: $policy) {
                            ForEach(policyChoices, id: \.self) { choice in
                                Text(choice).tag(choice)
                            }
                        }
                        .labelsHidden()
                    }
                    .frame(maxWidth: .infinity)
                }

                if kind != .finalRule {
                    VStack(alignment: .leading, spacing: 4) {
                        Text("Pattern")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                        TextField("e.g. example.com, 10.0.0.0/8, curl", text: $pattern)
                            .velumRoundedTextField()
                            .font(.body.monospaced())
                    }
                }

                HStack(spacing: 16) {
                    Toggle("no-resolve", isOn: $noResolve)
                        #if os(macOS)
                        .toggleStyle(.checkbox)
                        #endif
                        .controlSize(.small)
                    Toggle("pre-matching", isOn: $preMatching)
                        #if os(macOS)
                        .toggleStyle(.checkbox)
                        #endif
                        .controlSize(.small)
                    Spacer()
                }

                if destination == .permanent {
                    HStack(spacing: 10) {
                        Text("Position")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                        Picker("Position", selection: $position) {
                            ForEach(InsertPosition.allCases) { pos in
                                Text(pos.rawValue).tag(pos)
                            }
                        }
                        .pickerStyle(.segmented)
                        .labelsHidden()
                        .frame(maxWidth: 260)
                        Spacer()
                    }
                }
            }

            VStack(alignment: .leading, spacing: 4) {
                VelumSectionEyebrow("Preview")
                Text(previewRuleLine)
                    .font(.caption.monospaced())
                    .frame(maxWidth: .infinity, alignment: .leading)
            }
            .velumWell(padding: 8)

            Divider()

            HStack {
                Spacer()
                Button("Cancel") { onDismiss() }
                    .buttonStyle(.bordered)
                Button(destination == .temporary ? "Prepend Temporary Rule" : "Insert Rule") {
                    submitRule()
                }
                .buttonStyle(.borderedProminent)
                .disabled(store.isBusy || !canSubmit)
            }
        }
        .padding(20)
        #if os(macOS)
        .frame(minWidth: 480)
        #endif
    }

    private var canSubmit: Bool {
        let pol = policy.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !pol.isEmpty else { return false }
        if kind != .finalRule {
            return !pattern.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
        }
        return true
    }

    private func submitRule() {
        var parts = [kind.surgeKeyword]
        let pat = pattern.trimmingCharacters(in: .whitespacesAndNewlines)
        if kind != .finalRule {
            guard !pat.isEmpty, !pat.contains("\r"), !pat.contains("\n") else {
                store.lastError = "Rule pattern must be a non-empty single line."
                return
            }
            parts.append(formatSurgeValue(pat))
        }
        let pol = policy.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !pol.isEmpty, !pol.contains("\r"), !pol.contains("\n") else {
            store.lastError = "Rule policy must be a non-empty single line."
            return
        }
        parts.append(formatSurgeValue(pol))
        if noResolve { parts.append("no-resolve") }
        if preMatching { parts.append("pre-matching") }
        let ruleLine = parts.joined(separator: ",")

        store.dismissError()
        Task {
            if destination == .temporary {
                if await store.addTempRule(ruleLine) {
                    onDismiss()
                }
            } else {
                let insertIdx = resolvedInsertIndex()
                if await store.applyMutations([.insertRule(index: insertIdx, ruleLine: ruleLine)]) {
                    onDismiss()
                }
            }
        }
    }

    private func resolvedInsertIndex() -> Int {
        guard position == .beforeFinal else { return 0 }
        let rules = store.compiledProfile?.rules ?? []
        if let finalRule = rules.last(where: { rule in
            !rule.isModuleRule && {
                if case .leaf(.finalRule, _, _) = rule.expr { return true }
                return false
            }()
        }) {
            return max(finalRule.cstIndex, 0)
        }
        return max(store.compiledProfile?.totalCstRules ?? 0, 0)
    }
}

// MARK: - 4. Surge Import Wizard Sheet

/// Interactive `Surge.conf` + optional `bauta.toml` migration sheet invoking
/// `PreviewSurgeImport` and `ApplySurgeImport` (`V001`, `V008`).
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
                    .velumRoundedTextField()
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
                            .velumRoundedTextField()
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
                        .velumWell(padding: 4)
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

// MARK: - Shared Helpers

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

private func velumIsIpLiteral(_ rawHost: String) -> Bool {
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
#endif
