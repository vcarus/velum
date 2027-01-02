#if canImport(SwiftUI)
#if os(macOS)
import AppKit
import UniformTypeIdentifiers
#endif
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
    @State private var builtinTarget: String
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
    @State private var initialRttMs: String
    @State private var ssCipher: ShadowsocksCipher
    @State private var ssEihKeys: String = ""
    @State private var udpRelay: Bool
    @State private var ipVersion: String
    @State private var blockQuic: String
    @State private var datapath: String
    @State private var networkInterface: String
    @State private var underlyingProxy: String
    @State private var showAdvanced: Bool
    @State private var showShareLinkSheet: Bool = false
    @State private var shareLinkInput: String = ""
    @State private var shareLinkError: String? = nil
    @State private var testingLatency: Bool = false
    @State private var latencyStatusText: String? = nil
    @State private var latencyIsError: Bool = false

    private static let builtinTargets = ["direct", "reject", "reject-tinygif", "reject-drop"]

    public init(store: VelumStore, existing: ProxyView?, isPresented: Binding<Bool>) {
        self.store = store
        self.existing = existing
        self._isPresented = isPresented
        let kind = existing?.kind ?? "bauta"
        let isBuiltin = Self.builtinTargets.contains(kind)
        let normalizedKind: String = {
            if isBuiltin { return "builtin" }
            return ["bauta", "masque", "ss"].contains(kind) ? kind : "bauta"
        }()
        self._protocolKind = State(initialValue: normalizedKind)
        self._builtinTarget = State(initialValue: isBuiltin ? kind : "direct")
        self._name = State(initialValue: existing?.name ?? "")
        self._host = State(initialValue: existing?.host ?? "192.0.2.10")
        self._port = State(initialValue: existing?.port.map(String.init) ?? "443")
        self._sni = State(initialValue: existing?.sni ?? "")
        self._mlDsaAlgorithm = State(initialValue: existing?.mlDsaAlgorithm?.surgeValue ?? "")
        self._fec = State(initialValue: existing?.fec ?? false)
        self._fecBurstMb = State(initialValue: existing?.fecBurstMb.map(String.init) ?? "")
        self._fecRateMbps = State(initialValue: existing?.fecRateMbps.map(String.init) ?? "")
        self._initialRttMs = State(initialValue: existing?.initialRttMs.map(String.init) ?? "")
        self._ssCipher = State(initialValue: existing?.cipher ?? .blake3_2022Aes256Gcm)
        self._udpRelay = State(initialValue: existing?.udpRelay ?? true)
        self._ipVersion = State(initialValue: existing?.ipVersion?.surgeValue ?? "")
        self._blockQuic = State(
            initialValue: existing?.blockQuic.flatMap { $0 == .adaptive ? "" : $0.surgeValue } ?? ""
        )
        self._datapath = State(initialValue: existing?.datapath?.surgeValue ?? "auto")
        self._networkInterface = State(initialValue: existing?.interface ?? "")
        self._underlyingProxy = State(initialValue: existing?.underlyingProxy ?? "")
        let hasAdvanced = existing.map { p in
            p.underlyingProxy != nil
                || p.interface != nil
                || p.hasCertPin
                || p.hasEch
                || p.hasObfuscationKey
                || p.fec
                || p.initialRttMs != nil
                || p.hasEih
                || p.mlDsaAlgorithm != nil
                || (p.datapath != nil && p.datapath != .auto)
                || (p.ipVersion != nil && p.ipVersion != .dual)
                || (p.blockQuic != nil && p.blockQuic != .adaptive)
        } ?? false
        self._showAdvanced = State(initialValue: hasAdvanced)
    }

    public var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack {
                Text(existing == nil ? "Add Proxy" : "Edit Proxy: \(existing?.name ?? "")")
                    .font(.title3.weight(.semibold))
                Spacer()
                if protocolKind != "builtin" {
                    Button("Import Share Link...") {
                        shareLinkInput = ""
                        shareLinkError = nil
                        showShareLinkSheet = true
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                }

                Picker("Protocol", selection: $protocolKind) {
                    Text("Bauta").tag("bauta")
                    Text("MASQUE").tag("masque")
                    Text("Shadowsocks").tag("ss")
                    Text("Built-in Alias").tag("builtin")
                }
                .pickerStyle(.segmented)
                .labelsHidden()
                .frame(maxWidth: 340)
            }

            SheetErrorBanner(store: store)

            if existing != nil && protocolKind != "builtin" {
                Text(
                    "Secrets and pins are redacted in compiled views; re-enter credentials or pins when updating this proxy."
                )
                .font(.caption)
                .foregroundStyle(.secondary)
            }

            if protocolKind == "builtin" {
                VStack(alignment: .leading, spacing: 10) {
                    labeledField("Alias Name", text: $name)
                    VStack(alignment: .leading, spacing: 4) {
                        Text("Built-in Target")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                        Picker("Built-in Target", selection: $builtinTarget) {
                            ForEach(Self.builtinTargets, id: \.self) { target in
                                Text(target).tag(target)
                            }
                        }
                        .pickerStyle(.segmented)
                        .labelsHidden()
                    }
                }
            } else {
                ScrollView {
                    VStack(alignment: .leading, spacing: 12) {
                        HStack(alignment: .top, spacing: 14) {
                            VStack(alignment: .leading, spacing: 10) {
                                labeledField("Name", text: $name)
                                labeledField("Server Host", text: $host)
                                labeledField("Port", text: $port)
                            }
                            .frame(maxWidth: .infinity)

                            VStack(alignment: .leading, spacing: 10) {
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
                                    labeledSecureField("Password / PSK", text: $password)
                                    Toggle("UDP Relay", isOn: $udpRelay)
                                } else {
                                    labeledField("TLS SNI", text: $sni)
                                    labeledField("Username", text: $username)
                                    labeledSecureField("Password", text: $password)
                                }
                            }
                            .frame(maxWidth: .infinity)
                        }

                        #if !os(tvOS)
                        DisclosureGroup("Advanced Options", isExpanded: $showAdvanced) {
                            proxyAdvancedFields
                                .padding(.top, 8)
                        }
                        .font(.subheadline.weight(.medium))
                        #else
                        proxyAdvancedFields
                        #endif
                    }
                }
                .frame(maxHeight: 420)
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

    private var proxyAdvancedFields: some View {
        HStack(alignment: .top, spacing: 14) {
            VStack(alignment: .leading, spacing: 10) {
                labeledField("Underlying Proxy", text: $underlyingProxy)
                labeledField("Network Interface", placeholder: "e.g. en0", text: $networkInterface)

                HStack(spacing: 8) {
                    VStack(alignment: .leading, spacing: 4) {
                        Text("IP Version")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                        Picker("IP Version", selection: $ipVersion) {
                            Text("Default").tag("")
                            ForEach(IpVersionPref.allCases, id: \.self) { pref in
                                Text(pref.surgeValue).tag(pref.surgeValue)
                            }
                        }
                        .labelsHidden()
                    }
                    .frame(maxWidth: .infinity)

                    VStack(alignment: .leading, spacing: 4) {
                        Text("QUIC Policy")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                        Picker("QUIC Policy", selection: $blockQuic) {
                            Text("Default (auto)").tag("")
                            Text("on").tag("on")
                            Text("off").tag("off")
                        }
                        .labelsHidden()
                    }
                    .frame(maxWidth: .infinity)
                }

                if protocolKind != "ss" {
                    VStack(alignment: .leading, spacing: 4) {
                        Text("Datapath")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                        Picker("Datapath", selection: $datapath) {
                            ForEach(BautaDatapath.allCases, id: \.self) { dp in
                                Text(dp.surgeValue).tag(dp.surgeValue)
                            }
                        }
                        .labelsHidden()
                    }
                }

                if protocolKind == "ss" && ssCipher.surgeMethodName.hasPrefix("2022-") {
                    labeledField(
                        "SS-2022 EIH Keys",
                        placeholder: existing?.hasEih == true
                            ? "Configured (re-enter to change)"
                            : "Optional comma or colon separated PSKs",
                        text: $ssEihKeys
                    )
                }
            }
            .frame(maxWidth: .infinity)

            VStack(alignment: .leading, spacing: 10) {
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
                    labeledField("ECH Config (Base64)", text: $echConfig)
                }

                if protocolKind == "bauta" {
                    labeledSecureField("Obfuscation Key (Base64)", text: $obfuscationKey)
                    labeledField(
                        "Initial RTT (ms, 10..10000)",
                        placeholder: "Optional e.g. 60",
                        text: $initialRttMs
                    )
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
        if protocolKind == "builtin" {
            store.dismissError()
            Task {
                if await store.applyMutations([
                    .upsertProxy(name: trimmedName, specRhs: builtinTarget)
                ]) {
                    isPresented = false
                }
            }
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
            if ssCipher.surgeMethodName.hasPrefix("2022-") {
                let trimmedEih = ssEihKeys.trimmingCharacters(in: .whitespacesAndNewlines)
                if !trimmedEih.isEmpty {
                    parts.append("eih=\(formatSurgeValue(trimmedEih))")
                }
            }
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
            let trimmedEch = echConfig.trimmingCharacters(in: .whitespacesAndNewlines)
            if !trimmedEch.isEmpty {
                parts.append("ech-config=\(formatSurgeValue(trimmedEch))")
            }
            if datapath != "auto" && !datapath.isEmpty {
                parts.append("datapath=\(datapath)")
            }
            if protocolKind == "bauta" {
                let trimmedObf = obfuscationKey.trimmingCharacters(in: .whitespacesAndNewlines)
                if fec && trimmedObf.isEmpty {
                    store.lastError = "bauta requires an Obfuscation Key when FEC is enabled."
                    return
                }
                if !trimmedObf.isEmpty {
                    parts.append("obfuscation-key=\(formatSurgeValue(trimmedObf))")
                }
                let rttTrim = initialRttMs.trimmingCharacters(in: .whitespacesAndNewlines)
                if !rttTrim.isEmpty {
                    guard let ms = UInt64(rttTrim), (10...10_000).contains(ms) else {
                        store.lastError = "Initial RTT must be between 10 and 10000 ms."
                        return
                    }
                    parts.append("initial-rtt-ms=\(ms)")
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

        if !ipVersion.isEmpty {
            parts.append("ip-version=\(ipVersion)")
        }
        if !blockQuic.isEmpty {
            parts.append("block-quic=\(blockQuic)")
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
        guard isValidSurgeIdentifier(trimmedName) else { return nil }
        if protocolKind == "builtin" {
            return (trimmedName, builtinTarget)
        }
        let trimmedHost = host.trimmingCharacters(in: .whitespacesAndNewlines)
        let trimmedPort = port.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmedHost.isEmpty,
              let parsedPort = UInt16(trimmedPort),
              parsedPort > 0
        else { return nil }

        var parts = [protocolKind, formatSurgeValue(trimmedHost), String(parsedPort)]
        if protocolKind == "ss" {
            guard !password.isEmpty else { return nil }
            parts.append("encrypt-method=\(ssCipher.surgeMethodName)")
            parts.append("password=\(formatSurgeValue(password))")
            parts.append("udp-relay=\(udpRelay ? "true" : "false")")
            if ssCipher.surgeMethodName.hasPrefix("2022-") {
                let trimmedEih = ssEihKeys.trimmingCharacters(in: .whitespacesAndNewlines)
                if !trimmedEih.isEmpty { parts.append("eih=\(formatSurgeValue(trimmedEih))") }
            }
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
            let trimmedEch = echConfig.trimmingCharacters(in: .whitespacesAndNewlines)
            if !trimmedEch.isEmpty { parts.append("ech-config=\(formatSurgeValue(trimmedEch))") }
            if datapath != "auto" && !datapath.isEmpty {
                parts.append("datapath=\(datapath)")
            }
            if protocolKind == "bauta" {
                let trimmedObf = obfuscationKey.trimmingCharacters(in: .whitespacesAndNewlines)
                if !trimmedObf.isEmpty {
                    parts.append("obfuscation-key=\(formatSurgeValue(trimmedObf))")
                }
                let rttTrim = initialRttMs.trimmingCharacters(in: .whitespacesAndNewlines)
                if let ms = UInt64(rttTrim), (10...10_000).contains(ms) {
                    parts.append("initial-rtt-ms=\(ms)")
                }
                if fec { parts.append("fec=true") }
            }
        }
        if !ipVersion.isEmpty { parts.append("ip-version=\(ipVersion)") }
        if !blockQuic.isEmpty { parts.append("block-quic=\(blockQuic)") }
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
/// strategies, ordered member management, redacted `policy-path` preservation (`V010`),
/// `include-all-proxies`, `include-other-group`, `policy-regex-filter`, `policy-priority`, `url`,
/// `interval`, `update-interval`, `tolerance`, and `hidden` (`V008`, `V010`).
public struct ProxyGroupEditorSheet: View {
    @Bindable public var store: VelumStore
    public let existing: ProxyGroupView?
    @Binding public var isPresented: Bool

    @State private var name: String
    @State private var kind: ProxyGroupKind
    @State private var members: [String]
    @State private var candidateToAdd: String = ""
    @State private var keepExistingPolicyPaths: Bool
    @State private var policyPath: String
    @State private var policyRegexFilter: String
    @State private var policyPriority: String
    @State private var includeAllProxies: Bool
    @State private var includeOtherGroups: String
    @State private var testUrl: String
    @State private var intervalSecs: String
    @State private var updateIntervalSecs: String
    @State private var toleranceMs: String
    @State private var hidden: Bool
    @State private var showAdvanced: Bool

    public init(store: VelumStore, existing: ProxyGroupView?, isPresented: Binding<Bool>) {
        self.store = store
        self.existing = existing
        self._isPresented = isPresented
        self._name = State(initialValue: existing?.name ?? "")
        self._kind = State(initialValue: existing?.kind ?? .select)
        self._members = State(initialValue: existing?.members ?? [])
        let hasExistingPaths = !(existing?.policyPathsRedacted.isEmpty ?? true)
        self._keepExistingPolicyPaths = State(initialValue: hasExistingPaths)
        self._policyPath = State(initialValue: "")
        self._policyRegexFilter = State(initialValue: existing?.policyRegexFilter ?? "")
        self._policyPriority = State(initialValue: existing?.policyPriority ?? "")
        self._includeAllProxies = State(initialValue: existing?.includeAllProxies ?? false)
        self._includeOtherGroups = State(
            initialValue: existing?.includeOtherGroups.joined(separator: ", ") ?? ""
        )
        self._testUrl = State(initialValue: existing?.testUrl ?? "")
        self._intervalSecs = State(initialValue: existing?.intervalSecs.map(String.init) ?? "")
        self._updateIntervalSecs = State(
            initialValue: existing?.updateIntervalSecs.map(String.init) ?? ""
        )
        self._toleranceMs = State(initialValue: existing?.toleranceMs.map(String.init) ?? "")
        self._hidden = State(initialValue: existing?.hidden ?? false)
        let hasAdvanced = existing.map { g in
            g.policyRegexFilter != nil
                || g.policyPriority != nil
                || !g.includeOtherGroups.isEmpty
                || g.testUrl != nil
                || g.intervalSecs != nil
                || g.updateIntervalSecs != nil
                || g.toleranceMs != nil
                || g.hidden
        } ?? false
        self._showAdvanced = State(initialValue: hasAdvanced)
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

    private var otherGroupChoices: [String] {
        let selfName = name.trimmingCharacters(in: .whitespacesAndNewlines)
        return store.policies.groups.map(\.name).filter { $0 != selfName }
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

            ScrollView {
                VStack(alignment: .leading, spacing: 12) {
                    VStack(alignment: .leading, spacing: 6) {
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
                            Text("No static members. Add members above or enable include-all-proxies, include-other-group, or policy-path.")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                                .padding(.vertical, 6)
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
                            .frame(maxHeight: 140)
                        }
                    }
                    .velumWell(padding: 10)

                    VStack(alignment: .leading, spacing: 8) {
                        VelumSectionEyebrow("Subscriptions & Inclusion")

                        if let existing, !existing.policyPathsRedacted.isEmpty {
                            VStack(alignment: .leading, spacing: 6) {
                                Text(
                                    "Existing policy-path: \(existing.policyPathsRedacted.joined(separator: ", "))"
                                )
                                .font(.caption2.monospaced())
                                .foregroundStyle(.secondary)
                                .lineLimit(2)

                                Toggle(
                                    "Replace subscription URL(s)",
                                    isOn: Binding(
                                        get: { !keepExistingPolicyPaths },
                                        set: { replace in keepExistingPolicyPaths = !replace }
                                    )
                                )
                                .controlSize(.small)
                            }
                        }

                        if !keepExistingPolicyPaths {
                            TextField("policy-path (HTTPS URL, optional)", text: $policyPath)
                                .velumRoundedTextField()
                                .controlSize(.small)
                                .font(.caption.monospaced())
                        }

                        Toggle("Include All Proxies (include-all-proxies)", isOn: $includeAllProxies)
                            .controlSize(.small)
                    }

                    #if !os(tvOS)
                    DisclosureGroup("Advanced Options", isExpanded: $showAdvanced) {
                        groupAdvancedFields
                            .padding(.top, 8)
                    }
                    .font(.subheadline.weight(.medium))
                    #else
                    groupAdvancedFields
                    #endif
                }
            }
            .frame(maxHeight: 460)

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
        .frame(minWidth: 560)
        #endif
    }

    private var groupAdvancedFields: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack(spacing: 6) {
                TextField(
                    "include-other-group (comma-separated)",
                    text: $includeOtherGroups
                )
                .velumRoundedTextField()
                .controlSize(.small)
                .font(.caption.monospaced())

                if !otherGroupChoices.isEmpty {
                    Menu("+ Group") {
                        ForEach(otherGroupChoices, id: \.self) { grpName in
                            Button(grpName) {
                                appendIncludedGroup(grpName)
                            }
                        }
                    }
                    .controlSize(.small)
                }
            }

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

            TextField("url (probe URL, optional)", text: $testUrl)
                .velumRoundedTextField()
                .controlSize(.small)
                .font(.caption.monospaced())

            HStack(spacing: 8) {
                TextField("interval (s)", text: $intervalSecs)
                    .velumRoundedTextField()
                    .controlSize(.small)
                    .font(.caption.monospacedDigit())
                TextField("update-interval (s)", text: $updateIntervalSecs)
                    .velumRoundedTextField()
                    .controlSize(.small)
                    .font(.caption.monospacedDigit())
                if kind == .smart {
                    TextField("tolerance (ms)", text: $toleranceMs)
                        .velumRoundedTextField()
                        .controlSize(.small)
                        .font(.caption.monospacedDigit())
                }
            }

            Toggle("Hidden from Menu Bar & Default View", isOn: $hidden)
                .controlSize(.small)
        }
    }

    private func appendManualMember() {
        let trimmed = candidateToAdd.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty, !members.contains(trimmed) else { return }
        members.append(trimmed)
        candidateToAdd = ""
    }

    private func appendIncludedGroup(_ groupName: String) {
        let existingTokens = includeOtherGroups
            .split(separator: ",")
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty }
        guard !existingTokens.contains(groupName) else { return }
        includeOtherGroups = (existingTokens + [groupName]).joined(separator: ", ")
    }

    private func saveGroup() {
        let trimmedName = name.trimmingCharacters(in: .whitespacesAndNewlines)
        guard isValidSurgeIdentifier(trimmedName) else {
            store.lastError = "Invalid group name: cannot be empty or contain '=', CR, or LF."
            return
        }
        let trimmedPath = policyPath.trimmingCharacters(in: .whitespacesAndNewlines)
        let trimmedIncludeOther = includeOtherGroups.trimmingCharacters(in: .whitespacesAndNewlines)
        let hasMembersOrSource =
            !members.isEmpty
            || includeAllProxies
            || !trimmedIncludeOther.isEmpty
            || keepExistingPolicyPaths
            || !trimmedPath.isEmpty
        guard hasMembersOrSource else {
            store.lastError =
                "Provide at least one member, include-all-proxies, include-other-group, or policy-path."
            return
        }

        var parts = [kind.surgeValue] + members.map(formatSurgeValue)
        if !keepExistingPolicyPaths && !trimmedPath.isEmpty {
            parts.append("policy-path=\(formatSurgeValue(trimmedPath))")
        }
        if includeAllProxies {
            parts.append("include-all-proxies=true")
        }
        if !trimmedIncludeOther.isEmpty {
            parts.append("include-other-group=\(formatSurgeValue(trimmedIncludeOther))")
        }
        let trimmedRegex = policyRegexFilter.trimmingCharacters(in: .whitespacesAndNewlines)
        if !trimmedRegex.isEmpty {
            parts.append("policy-regex-filter=\(formatSurgeValue(trimmedRegex))")
        }
        let trimmedPriority = policyPriority.trimmingCharacters(in: .whitespacesAndNewlines)
        if kind == .smart && !trimmedPriority.isEmpty {
            parts.append("policy-priority=\(formatSurgeValue(trimmedPriority))")
        }
        let trimmedUrl = testUrl.trimmingCharacters(in: .whitespacesAndNewlines)
        if !trimmedUrl.isEmpty {
            parts.append("url=\(formatSurgeValue(trimmedUrl))")
        }
        let trimmedInterval = intervalSecs.trimmingCharacters(in: .whitespacesAndNewlines)
        if !trimmedInterval.isEmpty {
            guard let secs = UInt64(trimmedInterval), secs > 0 else {
                store.lastError = "interval must be a positive integer in seconds."
                return
            }
            parts.append("interval=\(secs)")
        }
        let trimmedUpdateInterval = updateIntervalSecs.trimmingCharacters(in: .whitespacesAndNewlines)
        if !trimmedUpdateInterval.isEmpty {
            guard let secs = UInt64(trimmedUpdateInterval), secs > 0 else {
                store.lastError = "update-interval must be a positive integer in seconds."
                return
            }
            parts.append("update-interval=\(secs)")
        }
        if kind == .smart {
            let trimmedTolerance = toleranceMs.trimmingCharacters(in: .whitespacesAndNewlines)
            if !trimmedTolerance.isEmpty {
                guard let ms = UInt64(trimmedTolerance) else {
                    store.lastError = "tolerance must be a non-negative integer in milliseconds."
                    return
                }
                parts.append("tolerance=\(ms)")
            }
        }
        if hidden {
            parts.append("hidden=true")
        }

        store.dismissError()
        Task {
            if await store.applyMutations([
                .upsertProxyGroup(
                    name: trimmedName,
                    specRhs: parts.joined(separator: ", "),
                    preservePolicyPaths: keepExistingPolicyPaths
                )
            ]) {
                isPresented = false
            }
        }
    }
}

// MARK: - 3. Rule Draft Codec & Rule Editor Sheet (V011)

/// Platform tag appended to a Surge `[Rule]` line matching `compile.rs::strip_rule_platform_tag`
/// (`V011`).
public enum VelumRulePlatformScope: String, CaseIterable, Identifiable, Sendable, Equatable, Hashable {
    case all = ""
    case macosOnly = "#!macos-only"
    case iosOnly = "#!ios-only"
    case tvosOnly = "#!tvos-only"

    public var id: String { rawValue }

    public var tag: String { rawValue }

    public var displayName: String {
        switch self {
        case .all: return "All Platforms"
        case .macosOnly: return "macOS Only (#!macos-only)"
        case .iosOnly: return "iOS Only (#!ios-only)"
        case .tvosOnly: return "tvOS Only (#!tvos-only)"
        }
    }
}

/// All 19 Velum-supported top-level Surge rule heads matching `crates/config-surge/src/compile.rs`
/// (`V011`).
public enum VelumTopLevelRuleType: String, CaseIterable, Identifiable, Sendable, Equatable, Hashable {
    case domain = "DOMAIN"
    case domainSuffix = "DOMAIN-SUFFIX"
    case domainKeyword = "DOMAIN-KEYWORD"
    case domainWildcard = "DOMAIN-WILDCARD"
    case domainSet = "DOMAIN-SET"
    case ipCidr = "IP-CIDR"
    case ipCidr6 = "IP-CIDR6"
    case geoIp = "GEOIP"
    case ipAsn = "IP-ASN"
    case processName = "PROCESS-NAME"
    case inPort = "IN-PORT"
    case destPort = "DEST-PORT"
    case srcIp = "SRC-IP"
    case protocolKind = "PROTOCOL"
    case ruleSet = "RULE-SET"
    case and = "AND"
    case or = "OR"
    case not = "NOT"
    case finalRule = "FINAL"

    public var id: String { rawValue }

    public var surgeKeyword: String { rawValue }

    public var isCompound: Bool {
        switch self {
        case .and, .or, .not: return true
        default: return false
        }
    }

    /// True when `no-resolve` changes evaluation semantics for this rule head (`V011`).
    public var supportsNoResolve: Bool {
        switch self {
        case .ipCidr, .ipCidr6, .geoIp, .ipAsn, .ruleSet, .and, .or, .not:
            return true
        default:
            return false
        }
    }

    /// Maps non-compound rule types to their corresponding `RuleKind`.
    public var leafKind: RuleKind? {
        switch self {
        case .domain: return .domain
        case .domainSuffix: return .domainSuffix
        case .domainKeyword: return .domainKeyword
        case .domainWildcard: return .domainWildcard
        case .domainSet: return .domainSet
        case .ipCidr: return .ipCidr
        case .ipCidr6: return .ipCidr6
        case .geoIp: return .geoIp
        case .ipAsn: return .ipAsn
        case .processName: return .processName
        case .inPort: return .inPort
        case .destPort: return .destPort
        case .srcIp: return .srcIp
        case .protocolKind: return .protocolKind
        case .ruleSet: return .ruleSet
        case .finalRule: return .finalRule
        case .and, .or, .not: return nil
        }
    }

    public init(leafKind: RuleKind) {
        switch leafKind {
        case .domain: self = .domain
        case .domainSuffix: self = .domainSuffix
        case .domainKeyword: self = .domainKeyword
        case .domainWildcard: self = .domainWildcard
        case .domainSet: self = .domainSet
        case .ipCidr: self = .ipCidr
        case .ipCidr6: self = .ipCidr6
        case .geoIp: self = .geoIp
        case .ipAsn: self = .ipAsn
        case .processName: self = .processName
        case .inPort: self = .inPort
        case .destPort: self = .destPort
        case .srcIp: self = .srcIp
        case .protocolKind: self = .protocolKind
        case .ruleSet: self = .ruleSet
        case .finalRule: self = .finalRule
        }
    }

    public static func fromKeyword(_ raw: String) -> VelumTopLevelRuleType? {
        VelumTopLevelRuleType(rawValue: raw.trimmingCharacters(in: .whitespacesAndNewlines).uppercased())
    }

    /// Seven semantic groups used to render Surge-style divider-separated menus (`V011`).
    public static let semanticGroups: [[VelumTopLevelRuleType]] = [
        [.domain, .domainSuffix, .domainKeyword, .domainWildcard, .domainSet],
        [.ipCidr, .ipCidr6, .geoIp, .ipAsn],
        [.processName],
        [.inPort, .destPort, .srcIp],
        [.protocolKind, .ruleSet],
        [.and, .or, .not],
        [.finalRule],
    ]

    /// Leaf kinds valid inside a compound `AND` / `OR` / `NOT` sub-clause, grouped semantically.
    public static let compoundLeafGroups: [[RuleKind]] = [
        [.domain, .domainSuffix, .domainKeyword, .domainWildcard, .domainSet],
        [.ipCidr, .ipCidr6, .geoIp, .ipAsn],
        [.processName],
        [.inPort, .destPort, .srcIp],
        [.protocolKind, .ruleSet],
    ]

    /// Concise Velum-accurate behavior summary displayed directly under `Rule Type` (`V011`).
    public var explanation: String {
        switch self {
        case .domain:
            return "Matches the exact destination domain name (case-insensitive)."
        case .domainSuffix:
            return "Matches the destination domain and any of its subdomains."
        case .domainKeyword:
            return "Matches any destination domain containing the specified substring."
        case .domainWildcard:
            return "Matches destination domains using '*' and '?' wildcard characters."
        case .domainSet:
            return "Matches domains loaded from an external domain-list URL or local file."
        case .ipCidr:
            return "Matches the destination IPv4 CIDR prefix (triggers Tier-2 DNS unless no-resolve is enabled)."
        case .ipCidr6:
            return "Matches the destination IPv6 CIDR prefix (triggers Tier-2 DNS unless no-resolve is enabled)."
        case .geoIp:
            return "Matches the destination IP's MaxMind GeoIP ISO country code (triggers Tier-2 DNS unless no-resolve is enabled)."
        case .ipAsn:
            return "Matches the destination IP's Autonomous System Number (triggers Tier-2 DNS unless no-resolve is enabled)."
        case .processName:
            return "Matches the client process short executable name or full executable path. Choose an app bundle or active client below."
        case .inPort:
            return "Matches the local Velum listener port that accepted the connection."
        case .destPort:
            return "Matches the destination TCP or UDP port, port range, or semicolon-separated list."
        case .srcIp:
            return "Matches the client source IP address or CIDR prefix."
        case .protocolKind:
            return "Matches the transport, sniffed application protocol, or inbound listener type."
        case .ruleSet:
            return "Evaluates rules from a remote URL, local file, or built-in set (SYSTEM, LAN)."
        case .and:
            return "Matches only when every sub-condition below evaluates to true."
        case .or:
            return "Matches when at least one sub-condition below evaluates to true."
        case .not:
            return "Matches when the single inner condition below does NOT match."
        case .finalRule:
            return "Fallback rule with no match pattern; catches all remaining unmatched traffic."
        }
    }
}

/// Velum's exact 7 supported `PROTOCOL` operands matching `velum_rule_engine::ProtocolPredicate`
/// (`V011`).
public enum VelumRuleProtocolValue: String, CaseIterable, Identifiable, Sendable, Equatable, Hashable {
    case tcp = "TCP"
    case udp = "UDP"
    case http = "HTTP"
    case https = "HTTPS"
    case quic = "QUIC"
    case socks5 = "SOCKS5"
    case mtproto = "MTPROTO"

    public var id: String { rawValue }

    public static func normalized(_ raw: String) -> VelumRuleProtocolValue? {
        let upper = raw.trimmingCharacters(in: .whitespacesAndNewlines).uppercased()
        if upper == "SOCKS" { return .socks5 }
        return VelumRuleProtocolValue(rawValue: upper)
    }
}

/// Single leaf predicate inside a top-level `AND`, `OR`, or `NOT` rule (`V011`).
public struct CompoundClause: Identifiable, Equatable, Sendable {
    public let id: UUID
    public var kind: RuleKind
    public var pattern: String
    public var noResolve: Bool

    public init(
        id: UUID = UUID(),
        kind: RuleKind = .domainSuffix,
        pattern: String = "",
        noResolve: Bool = false
    ) {
        self.id = id
        self.kind = kind == .finalRule ? .domainSuffix : kind
        self.pattern = pattern
        self.noResolve = noResolve
    }
}

/// Structured rule draft edited in `Fields` mode and round-tripped to/from raw Surge `[Rule]`
/// lines via `VelumRuleDraftCodec` (`V011`).
public struct VelumRuleDraft: Equatable, Sendable {
    public var ruleType: VelumTopLevelRuleType
    public var pattern: String
    public var clauses: [CompoundClause]
    public var policy: String
    public var noResolve: Bool
    public var preMatching: Bool
    public var dnsFailed: Bool
    public var platformScope: VelumRulePlatformScope
    public var comment: String

    public init(
        ruleType: VelumTopLevelRuleType = .domainSuffix,
        pattern: String = "",
        clauses: [CompoundClause] = [],
        policy: String = "DIRECT",
        noResolve: Bool = false,
        preMatching: Bool = false,
        dnsFailed: Bool = false,
        platformScope: VelumRulePlatformScope = .all,
        comment: String = ""
    ) {
        self.ruleType = ruleType
        self.pattern = pattern
        self.clauses = clauses
        self.policy = policy
        self.noResolve = noResolve
        self.preMatching = preMatching
        self.dnsFailed = dnsFailed
        self.platformScope = platformScope
        self.comment = comment
    }
}

/// Pure, deterministic parser, serializer, and validator for Velum Surge `[Rule]` lines matching
/// `crates/config-surge/src/compile.rs` and `crates/rule-engine/src/types.rs` (`V011`).
public enum VelumRuleDraftCodec {
    /// Serializes `draft` into a single-line Surge `[Rule]` entry. Set `includeComment` to `false`
    /// when submitting ephemeral temporary rules where inline comments are omitted (`V011`).
    public static func serialize(_ draft: VelumRuleDraft, includeComment: Bool = true) -> String {
        let pol = draft.policy.trimmingCharacters(in: .whitespacesAndNewlines)
        let formattedPolicy = formatRuleToken(pol.isEmpty ? "DIRECT" : pol)
        var parts: [String] = []

        switch draft.ruleType {
        case .finalRule:
            parts = ["FINAL", formattedPolicy]
        case .and, .or, .not:
            let activeClauses: [CompoundClause] = {
                if draft.ruleType == .not {
                    return Array(draft.clauses.prefix(1))
                }
                return draft.clauses
            }()
            let renderedClauses = activeClauses.map { clause -> String in
                let normalizedPat = normalizedLeafPattern(kind: clause.kind, raw: clause.pattern)
                var sub = [
                    clause.kind.surgeKeyword,
                    normalizedPat.isEmpty ? "<pattern>" : formatRuleToken(normalizedPat),
                ]
                if clause.noResolve && leafSupportsNoResolve(clause.kind) {
                    sub.append("no-resolve")
                }
                return "(\(sub.joined(separator: ",")))"
            }
            let groupArg = "(\(renderedClauses.joined(separator: ",")))"
            parts = [draft.ruleType.surgeKeyword, groupArg, formattedPolicy]
        default:
            let leafKind = draft.ruleType.leafKind ?? .domainSuffix
            let normalizedPat = normalizedLeafPattern(kind: leafKind, raw: draft.pattern)
            parts = [
                draft.ruleType.surgeKeyword,
                normalizedPat.isEmpty ? "<pattern>" : formatRuleToken(normalizedPat),
                formattedPolicy,
            ]
        }

        if draft.noResolve { parts.append("no-resolve") }
        if draft.preMatching { parts.append("pre-matching") }
        if draft.dnsFailed { parts.append("dns-failed") }

        var line = parts.joined(separator: ",")
        if draft.platformScope != .all {
            line += " \(draft.platformScope.tag)"
        }
        if includeComment {
            let cleanComment = sanitizeSingleLineComment(draft.comment)
            if !cleanComment.isEmpty {
                line += " // \(cleanComment)"
            }
        }
        return line
    }

    /// Parses a raw Surge `[Rule]` line into a `VelumRuleDraft`. Returns `nil` when the line is
    /// malformed, uses an unsupported rule head/option, or contains multi-level nested `AND`/`OR`/
    /// `NOT` predicates that cannot flatten into 1-level `CompoundClause` rows (`V011`).
    public static func parse(_ rawLine: String) -> VelumRuleDraft? {
        guard !rawLine.contains("\r"), !rawLine.contains("\n") else { return nil }
        let trimmed = rawLine.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }

        let (withoutTag, platformScope) = stripPlatformTag(trimmed)
        let (body, rawComment) = splitInlineComment(withoutTag)
        let cleanBody = body.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !cleanBody.isEmpty else { return nil }

        let comment = extractCommentBody(rawComment)

        guard let tokens = splitRuleFieldsRespectingQuotesAndParens(cleanBody), !tokens.isEmpty else {
            return nil
        }
        guard let ruleType = VelumTopLevelRuleType.fromKeyword(tokens[0]) else {
            return nil
        }

        switch ruleType {
        case .finalRule:
            guard tokens.count >= 2 else { return nil }
            let policy = unquoteRuleToken(tokens[1])
            guard !policy.isEmpty else { return nil }
            guard let opts = parseTopLevelOptions(Array(tokens.dropFirst(2))) else { return nil }
            return VelumRuleDraft(
                ruleType: .finalRule,
                pattern: "",
                clauses: [],
                policy: policy,
                noResolve: opts.noResolve,
                preMatching: opts.preMatching,
                dnsFailed: opts.dnsFailed,
                platformScope: platformScope,
                comment: comment
            )

        case .and, .or, .not:
            guard tokens.count >= 3 else { return nil }
            guard let inner = stripOuterParens(tokens[1]) else { return nil }
            let innerTrimmed = inner.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !innerTrimmed.isEmpty else { return nil }
            guard let rawChildren = splitRuleFieldsRespectingQuotesAndParens(innerTrimmed) else {
                return nil
            }
            if ruleType == .not && rawChildren.count != 1 {
                return nil
            }
            guard !rawChildren.isEmpty else { return nil }

            var clauses: [CompoundClause] = []
            clauses.reserveCapacity(rawChildren.count)
            for rawChild in rawChildren {
                guard let childInner = stripOuterParens(rawChild) else { return nil }
                guard let childTokens = splitRuleFieldsRespectingQuotesAndParens(childInner),
                      childTokens.count >= 2
                else {
                    return nil
                }
                let childHead = childTokens[0]
                    .trimmingCharacters(in: .whitespacesAndNewlines)
                    .uppercased()
                // Reject nested logical expressions so Text mode preserves multi-level trees.
                if childHead == "AND" || childHead == "OR" || childHead == "NOT" {
                    return nil
                }
                guard let childType = VelumTopLevelRuleType.fromKeyword(childHead),
                      let childKind = childType.leafKind,
                      childKind != .finalRule
                else {
                    return nil
                }
                let childPattern = unquoteRuleToken(childTokens[1])
                guard !childPattern.isEmpty else { return nil }
                guard let childOpts = parseTopLevelOptions(Array(childTokens.dropFirst(2))) else {
                    return nil
                }
                if childOpts.preMatching || childOpts.dnsFailed {
                    return nil
                }
                clauses.append(
                    CompoundClause(
                        kind: childKind,
                        pattern: childPattern,
                        noResolve: childOpts.noResolve
                    )
                )
            }

            let policy = unquoteRuleToken(tokens[2])
            guard !policy.isEmpty else { return nil }
            guard let opts = parseTopLevelOptions(Array(tokens.dropFirst(3))) else { return nil }
            return VelumRuleDraft(
                ruleType: ruleType,
                pattern: "",
                clauses: clauses,
                policy: policy,
                noResolve: opts.noResolve,
                preMatching: opts.preMatching,
                dnsFailed: opts.dnsFailed,
                platformScope: platformScope,
                comment: comment
            )

        default:
            guard tokens.count >= 3 else { return nil }
            let pattern = unquoteRuleToken(tokens[1])
            let policy = unquoteRuleToken(tokens[2])
            guard !pattern.isEmpty, !policy.isEmpty else { return nil }
            guard let opts = parseTopLevelOptions(Array(tokens.dropFirst(3))) else { return nil }
            return VelumRuleDraft(
                ruleType: ruleType,
                pattern: pattern,
                clauses: [],
                policy: policy,
                noResolve: opts.noResolve,
                preMatching: opts.preMatching,
                dnsFailed: opts.dnsFailed,
                platformScope: platformScope,
                comment: comment
            )
        }
    }

    /// Returns a human-readable validation error when `draft` cannot be submitted cleanly, or
    /// `nil` when all fields satisfy Velum's rule compiler invariants (`V011`).
    public static func validationError(for draft: VelumRuleDraft) -> String? {
        let pol = draft.policy.trimmingCharacters(in: .whitespacesAndNewlines)
        if pol.isEmpty {
            return "Select or enter a target policy."
        }
        if pol.contains("\r") || pol.contains("\n") {
            return "Target policy must be a single line."
        }
        if draft.comment.contains("\r") || draft.comment.contains("\n") {
            return "Comment must be a single line."
        }

        switch draft.ruleType {
        case .finalRule:
            return nil
        case .not:
            guard draft.clauses.count == 1, let only = draft.clauses.first else {
                return "NOT rules require exactly 1 sub-condition."
            }
            return validateLeaf(kind: only.kind, pattern: only.pattern)
        case .and, .or:
            guard !draft.clauses.isEmpty else {
                return "\(draft.ruleType.surgeKeyword) rules require at least 1 sub-condition."
            }
            for (idx, clause) in draft.clauses.enumerated() {
                if let err = validateLeaf(kind: clause.kind, pattern: clause.pattern) {
                    return "Condition \(idx + 1): \(err)"
                }
            }
            return nil
        default:
            guard let leafKind = draft.ruleType.leafKind else { return nil }
            return validateLeaf(kind: leafKind, pattern: draft.pattern)
        }
    }

    /// Validates a single leaf rule operand (`IP-CIDR`, `IP-CIDR6`, `SRC-IP`, `DEST-PORT`,
    /// `IN-PORT`, `IP-ASN`, `PROTOCOL`, `GEOIP`, and general non-empty patterns).
    public static func validateLeaf(kind: RuleKind, pattern: String) -> String? {
        let trimmed = pattern.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else {
            return "Enter a value for \(kind.surgeKeyword)."
        }
        if trimmed.contains("\r") || trimmed.contains("\n") {
            return "\(kind.surgeKeyword) value must be a single line."
        }

        switch kind {
        case .ipCidr:
            return validateCidr(trimmed, family: .v4)
        case .ipCidr6:
            return validateCidr(trimmed, family: .v6)
        case .srcIp:
            return validateCidr(trimmed, family: .any)
        case .destPort, .inPort:
            return validatePortSpec(trimmed)
        case .ipAsn:
            let stripped = stripAsnPrefix(trimmed)
            guard let asn = UInt32(stripped), asn > 0 else {
                return "Enter a valid positive ASN number (for example 13335)."
            }
            return nil
        case .protocolKind:
            guard VelumRuleProtocolValue.normalized(trimmed) != nil else {
                return "Unsupported protocol '\(trimmed)' (expected TCP, UDP, HTTP, HTTPS, QUIC, SOCKS5, or MTPROTO)."
            }
            return nil
        case .geoIp:
            let validChars = trimmed.allSatisfy { ch in
                ch.isASCII && (ch.isLetter || ch.isNumber || ch == "-" || ch == "_")
            }
            guard validChars else {
                return "GeoIP code must contain ASCII letters or digits (for example CN, US, or LAN)."
            }
            return nil
        default:
            return nil
        }
    }

    /// Strips a leading `"AS"` / `"as"` prefix from an ASN string so inputs like `"AS13335"`
    /// normalize cleanly to `"13335"`.
    public static func stripAsnPrefix(_ raw: String) -> String {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        if trimmed.count >= 2 && trimmed.prefix(2).uppercased() == "AS" {
            return String(trimmed.dropFirst(2)).trimmingCharacters(in: .whitespacesAndNewlines)
        }
        return trimmed
    }

    fileprivate static func leafSupportsNoResolve(_ kind: RuleKind) -> Bool {
        switch kind {
        case .ipCidr, .ipCidr6, .geoIp, .ipAsn, .ruleSet:
            return true
        default:
            return false
        }
    }

    private enum CidrFamily {
        case v4
        case v6
        case any
    }

    private static func validateCidr(_ raw: String, family: CidrFamily) -> String? {
        let pieces = raw.split(separator: "/", omittingEmptySubsequences: false)
        guard pieces.count <= 2 else {
            return "Invalid CIDR '\(raw)': expected address or address/prefix."
        }
        let addrPart = String(pieces[0]).trimmingCharacters(in: .whitespacesAndNewlines)
        let prefixPart: String? =
            pieces.count == 2
            ? String(pieces[1]).trimmingCharacters(in: .whitespacesAndNewlines)
            : nil

        let isV4 = velumIsIpv4Literal(addrPart)
        let isV6 = velumIsIpv6Literal(addrPart)

        switch family {
        case .v4:
            guard isV4 else {
                return "Invalid IPv4 address '\(addrPart)' (example: 192.168.0.0/16)."
            }
            if let prefixPart {
                guard let bits = Int(prefixPart), (0...32).contains(bits) else {
                    return "IPv4 prefix length must be between 0 and 32."
                }
            }
            return nil
        case .v6:
            guard isV6 else {
                return "Invalid IPv6 address '\(addrPart)' (example: 2001:db8::/32)."
            }
            if let prefixPart {
                guard let bits = Int(prefixPart), (0...128).contains(bits) else {
                    return "IPv6 prefix length must be between 0 and 128."
                }
            }
            return nil
        case .any:
            guard velumIsIpLiteral(addrPart) else {
                return "Invalid IP address '\(addrPart)' (example: 192.168.1.0/24 or 2001:db8::/32)."
            }
            if let prefixPart {
                let maxBits = isV4 ? 32 : 128
                guard let bits = Int(prefixPart), (0...maxBits).contains(bits) else {
                    return "Prefix length must be between 0 and \(maxBits)."
                }
            }
            return nil
        }
    }

    private static func validatePortSpec(_ raw: String) -> String? {
        let segments = raw.split(whereSeparator: { $0 == ";" || $0 == "," })
        guard !segments.isEmpty else {
            return "Enter a port (443), range (8000-8080), or list (80;443)."
        }
        for seg in segments {
            let token = seg.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !token.isEmpty else {
                return "Port list contains an empty item."
            }
            if let rangeRange = token.range(of: "..=") {
                let startStr = String(token[..<rangeRange.lowerBound])
                    .trimmingCharacters(in: .whitespacesAndNewlines)
                let endStr = String(token[rangeRange.upperBound...])
                    .trimmingCharacters(in: .whitespacesAndNewlines)
                if let err = validatePortBounds(startStr, endStr) { return err }
            } else if let dash = token.firstIndex(of: "-") {
                let startStr = String(token[..<dash])
                    .trimmingCharacters(in: .whitespacesAndNewlines)
                let endStr = String(token[token.index(after: dash)...])
                    .trimmingCharacters(in: .whitespacesAndNewlines)
                if let err = validatePortBounds(startStr, endStr) { return err }
            } else {
                guard let port = Int(token), (1...65535).contains(port) else {
                    return "Invalid port '\(token)': expected integer between 1 and 65535."
                }
            }
        }
        return nil
    }

    private static func validatePortBounds(_ startStr: String, _ endStr: String) -> String? {
        guard let start = Int(startStr), (1...65535).contains(start) else {
            return "Invalid start port '\(startStr)': expected 1..65535."
        }
        guard let end = Int(endStr), (1...65535).contains(end) else {
            return "Invalid end port '\(endStr)': expected 1..65535."
        }
        guard start <= end else {
            return "Port range start \(start) exceeds end \(end)."
        }
        return nil
    }

    private static func normalizedLeafPattern(kind: RuleKind, raw: String) -> String {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        switch kind {
        case .ipAsn:
            return stripAsnPrefix(trimmed)
        case .geoIp:
            return trimmed.uppercased()
        case .protocolKind:
            return VelumRuleProtocolValue.normalized(trimmed)?.rawValue ?? trimmed.uppercased()
        default:
            return trimmed
        }
    }

    /// Quotes rule tokens containing Surge delimiters while leaving unquoted `https://...` URLs
    /// intact (matching `crates/config-surge/src/cst.rs::format_surge_value`).
    private static func formatRuleToken(_ raw: String) -> String {
        let needsQuotes =
            raw.isEmpty
            || raw.hasPrefix("//")
            || raw.contains(where: { ",\" \t#;()=".contains($0) })
        guard needsQuotes else { return raw }
        let escaped = raw
            .replacingOccurrences(of: "\\", with: "\\\\")
            .replacingOccurrences(of: "\"", with: "\\\"")
        return "\"\(escaped)\""
    }

    private static func unquoteRuleToken(_ raw: String) -> String {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard trimmed.count >= 2, trimmed.first == "\"", trimmed.last == "\"" else {
            return trimmed
        }
        let inner = trimmed.dropFirst().dropLast()
        var out = ""
        out.reserveCapacity(inner.count)
        var escaped = false
        for ch in inner {
            if escaped {
                out.append(ch)
                escaped = false
            } else if ch == "\\" {
                escaped = true
            } else {
                out.append(ch)
            }
        }
        if escaped {
            out.append("\\")
        }
        return out
    }

    private static func sanitizeSingleLineComment(_ raw: String) -> String {
        raw
            .replacingOccurrences(of: "\r\n", with: " ")
            .replacingOccurrences(of: "\r", with: " ")
            .replacingOccurrences(of: "\n", with: " ")
            .trimmingCharacters(in: .whitespacesAndNewlines)
    }

    private static func parseTopLevelOptions(_ tokens: [String]) -> RuleOptions? {
        var opts = RuleOptions()
        for token in tokens {
            let trimmed = token.trimmingCharacters(in: .whitespacesAndNewlines)
            if trimmed.isEmpty { continue }
            switch trimmed.lowercased() {
            case "no-resolve":
                opts.noResolve = true
            case "pre-matching":
                opts.preMatching = true
            case "dns-failed":
                opts.dnsFailed = true
            case "extended-matching":
                break
            default:
                return nil
            }
        }
        return opts
    }

    /// Mirrors `crates/config-surge/src/compile.rs::strip_rule_platform_tag`, extracting
    /// `#!macos-only`, `#!ios-only`, or `#!tvos-only` before any unquoted inline comment.
    private static func stripPlatformTag(_ ruleText: String) -> (String, VelumRulePlatformScope) {
        let chars = Array(ruleText)
        var inQuotes = false
        var escaped = false
        var prevWs = false
        var seenNonWs = false
        var i = 0

        while i < chars.count {
            let ch = chars[i]
            if inQuotes {
                if escaped {
                    escaped = false
                } else if ch == "\\" {
                    escaped = true
                } else if ch == "\"" {
                    inQuotes = false
                }
                prevWs = false
                seenNonWs = true
                i += 1
                continue
            }
            if ch == "\"" {
                inQuotes = true
                prevWs = false
                seenNonWs = true
                i += 1
                continue
            }
            if ch == "#", i + 1 < chars.count, chars[i + 1] == "!" {
                var tokenEnd = i
                while tokenEnd < chars.count
                    && !chars[tokenEnd].isWhitespace
                    && chars[tokenEnd] != ","
                {
                    tokenEnd += 1
                }
                let token = String(chars[i..<tokenEnd]).lowercased()
                let scope: VelumRulePlatformScope? = {
                    switch token {
                    case "#!macos-only": return .macosOnly
                    case "#!ios-only": return .iosOnly
                    case "#!tvos-only": return .tvosOnly
                    default: return nil
                    }
                }()
                if let scope {
                    let before = String(chars[..<i])
                        .trimmingCharacters(in: .whitespaces)
                    let after = String(chars[tokenEnd...])
                    return (before + after, scope)
                }
            }
            if seenNonWs && prevWs
                && (ch == "#" || ch == ";"
                    || (ch == "/" && i + 1 < chars.count && chars[i + 1] == "/"))
            {
                break
            }
            if ch.isWhitespace {
                prevWs = true
            } else {
                prevWs = false
                seenNonWs = true
            }
            i += 1
        }
        return (ruleText, .all)
    }

    /// Mirrors `crates/config-surge/src/cst.rs::split_inline_comment`, splitting unquoted ` // `,
    /// ` # `, or ` ; ` markers preceded by whitespace.
    private static func splitInlineComment(_ text: String) -> (String, String) {
        let chars = Array(text)
        var inQuotes = false
        var escaped = false
        var seenNonWs = false
        var prevWs = false
        var i = 0

        while i < chars.count {
            let ch = chars[i]
            if inQuotes {
                if escaped {
                    escaped = false
                } else if ch == "\\" {
                    escaped = true
                } else if ch == "\"" {
                    inQuotes = false
                }
                seenNonWs = true
                prevWs = false
                i += 1
                continue
            }
            if ch == "\"" {
                inQuotes = true
                seenNonWs = true
                prevWs = false
                i += 1
                continue
            }
            if seenNonWs && prevWs
                && (ch == "#" || ch == ";"
                    || (ch == "/" && i + 1 < chars.count && chars[i + 1] == "/"))
            {
                var wsStart = i
                while wsStart > 0 && chars[wsStart - 1].isWhitespace {
                    wsStart -= 1
                }
                return (String(chars[..<wsStart]), String(chars[wsStart...]))
            }
            if ch.isWhitespace {
                prevWs = true
            } else {
                seenNonWs = true
                prevWs = false
            }
            i += 1
        }
        return (text, "")
    }

    private static func extractCommentBody(_ rawComment: String) -> String {
        let trimmed = rawComment.trimmingCharacters(in: .whitespacesAndNewlines)
        if trimmed.hasPrefix("//") {
            return String(trimmed.dropFirst(2)).trimmingCharacters(in: .whitespacesAndNewlines)
        }
        if trimmed.hasPrefix("#") || trimmed.hasPrefix(";") {
            return String(trimmed.dropFirst(1)).trimmingCharacters(in: .whitespacesAndNewlines)
        }
        return trimmed
    }

    private static func splitRuleFieldsRespectingQuotesAndParens(_ input: String) -> [String]? {
        var items: [String] = []
        var current = ""
        var inQuotes = false
        var escaped = false
        var parenDepth = 0

        for ch in input {
            if inQuotes {
                current.append(ch)
                if escaped {
                    escaped = false
                } else if ch == "\\" {
                    escaped = true
                } else if ch == "\"" {
                    inQuotes = false
                }
                continue
            }
            switch ch {
            case "\"":
                inQuotes = true
                current.append(ch)
            case "(":
                parenDepth += 1
                current.append(ch)
            case ")":
                guard parenDepth > 0 else { return nil }
                parenDepth -= 1
                current.append(ch)
            case "," where parenDepth == 0:
                items.append(current)
                current = ""
            default:
                current.append(ch)
            }
        }
        guard !inQuotes, parenDepth == 0 else { return nil }
        items.append(current)
        return items
    }

    private static func stripOuterParens(_ input: String) -> String? {
        let trimmed = input.trimmingCharacters(in: .whitespacesAndNewlines)
        guard trimmed.count >= 2, trimmed.first == "(", trimmed.last == ")" else {
            return nil
        }
        let inner = String(trimmed.dropFirst().dropLast())
        var inQuotes = false
        var escaped = false
        var depth = 0
        for ch in inner {
            if inQuotes {
                if escaped {
                    escaped = false
                } else if ch == "\\" {
                    escaped = true
                } else if ch == "\"" {
                    inQuotes = false
                }
                continue
            }
            switch ch {
            case "\"":
                inQuotes = true
            case "(":
                depth += 1
            case ")":
                guard depth > 0 else { return nil }
                depth -= 1
            default:
                break
            }
        }
        return (!inQuotes && depth == 0) ? inner : nil
    }
}

/// Surge Mac-grade two-column rule creator and editor hosted at the root window level via
/// `navigation.pendingRuleSeed`, supporting all 19 Velum rule types, visual `AND`/`OR`/`NOT`
/// sub-clauses, `Fields <-> Text` two-way switching, platform tags, inline comments, and in-place
/// CST `.updateRule` editing (`V008`, `V010`, `V011`).
public struct RuleEditorSheet: View {
    @Bindable public var store: VelumStore
    public let seed: RuleCreationSeed
    public let onDismiss: () -> Void

    private enum EditorViewMode: String, CaseIterable, Identifiable {
        case fields = "Fields"
        case text = "Text"
        var id: String { rawValue }
    }

    private enum RulePlacement: String, CaseIterable, Identifiable {
        case beforeFinal = "Before FINAL (Standard)"
        case top = "Top of [Rule] (Highest Priority)"
        case temporary = "Temporary Rule (Session Memory Only)"
        var id: String { rawValue }
    }

    private enum ProcessMatchFormat: String, CaseIterable, Identifiable {
        case executableName = "Executable Name"
        case fullPath = "Full Path"
        var id: String { rawValue }
    }

    private static let builtinPolicies = ["DIRECT", "REJECT", "REJECT-TINYGIF", "REJECT-DROP"]
    private static let geoIpQuickPills = ["CN", "HK", "TW", "JP", "SG", "US", "LAN"]
    private static let ruleSetQuickPills = ["SYSTEM", "LAN"]

    @State private var editorMode: EditorViewMode
    @State private var draft: VelumRuleDraft
    @State private var rawRuleText: String
    @State private var rawModeNotice: String? = nil
    @State private var placement: RulePlacement
    @State private var processMatchFormat: ProcessMatchFormat
    @State private var lastPickedExecutableUrl: URL? = nil

    public init(store: VelumStore, seed: RuleCreationSeed, onDismiss: @escaping () -> Void) {
        self.store = store
        self.seed = seed
        self.onDismiss = onDismiss

        let initialPlacement: RulePlacement = seed.temporary ? .temporary : .beforeFinal
        self._placement = State(initialValue: initialPlacement)

        let fallbackDraft = VelumRuleDraft(
            ruleType: VelumTopLevelRuleType(leafKind: seed.kind),
            pattern: seed.pattern,
            clauses: [],
            policy: seed.suggestedPolicy.isEmpty ? "DIRECT" : seed.suggestedPolicy,
            noResolve: seed.noResolve,
            preMatching: seed.preMatching,
            dnsFailed: seed.dnsFailed,
            platformScope: .all,
            comment: ""
        )

        let trimmedRaw = seed.rawRuleLine?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        if !trimmedRaw.isEmpty {
            if let parsed = VelumRuleDraftCodec.parse(trimmedRaw) {
                self._draft = State(initialValue: parsed)
                self._editorMode = State(initialValue: .fields)
                self._rawRuleText = State(initialValue: trimmedRaw)
                self._processMatchFormat = State(
                    initialValue: parsed.pattern.contains("/") ? .fullPath : .executableName
                )
            } else {
                self._draft = State(initialValue: fallbackDraft)
                self._editorMode = State(initialValue: .text)
                self._rawRuleText = State(initialValue: trimmedRaw)
                self._processMatchFormat = State(
                    initialValue: fallbackDraft.pattern.contains("/") ? .fullPath : .executableName
                )
            }
        } else {
            var hydrated = fallbackDraft
            if hydrated.ruleType == .protocolKind,
               VelumRuleProtocolValue.normalized(hydrated.pattern) == nil
            {
                hydrated.pattern = VelumRuleProtocolValue.tcp.rawValue
            }
            self._draft = State(initialValue: hydrated)
            self._editorMode = State(initialValue: .fields)
            self._rawRuleText = State(
                initialValue: VelumRuleDraftCodec.serialize(
                    hydrated,
                    includeComment: initialPlacement != .temporary
                )
            )
            self._processMatchFormat = State(
                initialValue: hydrated.pattern.contains("/") ? .fullPath : .executableName
            )
        }
    }

    private var isEditingExisting: Bool {
        seed.editingCstIndex != nil
    }

    private var dialogTitle: String {
        if isEditingExisting {
            return "Edit Standard Rule"
        }
        return placement == .temporary ? "New Temporary Rule" : "New Standard Rule"
    }

    private var includeCommentOnSerialize: Bool {
        isEditingExisting || placement != .temporary
    }

    private var activeClientNames: [String] {
        var seen: Set<String> = []
        var names: [String] = []
        for conn in store.connections {
            guard let raw = conn.processName?.trimmingCharacters(in: .whitespacesAndNewlines),
                  !raw.isEmpty
            else { continue }
            if seen.insert(raw).inserted {
                names.append(raw)
            }
        }
        return names.sorted { $0.localizedCaseInsensitiveCompare($1) == .orderedAscending }
    }

    private var visiblePolicyGroups: [String] {
        store.policies.groups
            .filter { !$0.hidden || $0.name == draft.policy }
            .map(\.name)
    }

    private var standaloneProxies: [String] {
        store.policies.proxies.map(\.name)
    }

    private var isCustomPolicySelected: Bool {
        let pol = draft.policy.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !pol.isEmpty else { return false }
        return !Self.builtinPolicies.contains(pol)
            && !visiblePolicyGroups.contains(pol)
            && !standaloneProxies.contains(pol)
    }

    private var previewRuleLine: String {
        if editorMode == .text {
            let trimmed = rawRuleText.trimmingCharacters(in: .whitespacesAndNewlines)
            return trimmed.isEmpty
                ? "AND,((DOMAIN-SUFFIX,example.com),(DEST-PORT,443)),Proxy"
                : trimmed
        }
        return VelumRuleDraftCodec.serialize(draft, includeComment: includeCommentOnSerialize)
    }

    private var currentValidationError: String? {
        if editorMode == .text {
            let trimmed = rawRuleText.trimmingCharacters(in: .whitespacesAndNewlines)
            if trimmed.isEmpty {
                return "Enter a Surge rule line."
            }
            if trimmed.contains("\r") || trimmed.contains("\n") {
                return "Rule line must be a single line."
            }
            return nil
        }
        return VelumRuleDraftCodec.validationError(for: draft)
    }

    private var canSubmit: Bool {
        currentValidationError == nil
    }

    private var editorModeBinding: Binding<EditorViewMode> {
        Binding(
            get: { editorMode },
            set: { nextMode in
                guard nextMode != editorMode else { return }
                switch nextMode {
                case .text:
                    rawRuleText = VelumRuleDraftCodec.serialize(
                        draft,
                        includeComment: includeCommentOnSerialize
                    )
                    rawModeNotice = nil
                    editorMode = .text
                case .fields:
                    let trimmed = rawRuleText.trimmingCharacters(in: .whitespacesAndNewlines)
                    if trimmed.isEmpty {
                        rawModeNotice = nil
                        editorMode = .fields
                    } else if let parsed = VelumRuleDraftCodec.parse(trimmed) {
                        draft = parsed
                        processMatchFormat =
                            parsed.pattern.contains("/") ? .fullPath : .executableName
                        rawModeNotice = nil
                        editorMode = .fields
                    } else {
                        rawModeNotice =
                            "This expression uses multi-level nesting or custom syntax that cannot be flattened into visual fields. Edit it directly in Text mode."
                        editorMode = .text
                    }
                }
            }
        )
    }

    public var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack {
                Text(dialogTitle)
                    .font(.title3.weight(.semibold))
                Spacer()
                if isEditingExisting, let idx = seed.editingCstIndex {
                    Text("CST #\(idx + 1)")
                        .font(.caption.monospacedDigit())
                        .foregroundStyle(.secondary)
                }
            }

            SheetErrorBanner(store: store)

            if let rawModeNotice {
                HStack(spacing: 8) {
                    Image(systemName: "info.circle.fill")
                        .foregroundStyle(Color.accentColor)
                    Text(rawModeNotice)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .frame(maxWidth: .infinity, alignment: .leading)
                }
                .padding(8)
                .background(
                    Color.accentColor.opacity(0.08),
                    in: RoundedRectangle(cornerRadius: 8, style: .continuous)
                )
            }

            if editorMode == .text {
                rawTextEditorBody
            } else {
                #if os(macOS)
                ScrollView {
                    HStack(alignment: .top, spacing: 14) {
                        leftColumnPanes
                            .frame(maxWidth: .infinity)
                        rightColumnPanes
                            .frame(width: 268)
                    }
                    .padding(.vertical, 2)
                }
                .frame(maxHeight: 520)
                #else
                ScrollView {
                    VStack(alignment: .leading, spacing: 12) {
                        leftColumnPanes
                        rightColumnPanes
                    }
                }
                #endif
            }

            Divider()

            HStack(spacing: 10) {
                Picker("Editor Mode", selection: editorModeBinding) {
                    ForEach(EditorViewMode.allCases) { mode in
                        Text(mode.rawValue).tag(mode)
                    }
                }
                .pickerStyle(.segmented)
                .labelsHidden()
                .frame(width: 140)

                Spacer()

                Button("Cancel") { onDismiss() }
                    .buttonStyle(.bordered)
                    #if !os(tvOS)
                    .keyboardShortcut(.cancelAction)
                    #endif

                Button("Done") { submitRule() }
                    .buttonStyle(.borderedProminent)
                    #if !os(tvOS)
                    .keyboardShortcut(.defaultAction)
                    #endif
                    .disabled(store.isBusy || !canSubmit)
            }
        }
        .padding(20)
        #if os(macOS)
        .frame(minWidth: 690)
        #endif
    }

    // MARK: - Left Column Panes

    private var leftColumnPanes: some View {
        VStack(alignment: .leading, spacing: 12) {
            rulePane
            actionPane
            miscPane
        }
    }

    private var rulePane: some View {
        VStack(alignment: .leading, spacing: 10) {
            VelumSectionEyebrow("Rule")

            HStack(spacing: 10) {
                Text("Rule Type:")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .frame(width: 74, alignment: .trailing)

                Menu {
                    ForEach(
                        Array(VelumTopLevelRuleType.semanticGroups.enumerated()),
                        id: \.offset
                    ) { groupIdx, group in
                        if groupIdx > 0 {
                            Divider()
                        }
                        ForEach(group) { candidate in
                            Button {
                                selectRuleType(candidate)
                            } label: {
                                if draft.ruleType == candidate {
                                    Label(candidate.surgeKeyword, systemImage: "checkmark")
                                } else {
                                    Text(candidate.surgeKeyword)
                                }
                            }
                        }
                    }
                } label: {
                    HStack {
                        Text(draft.ruleType.surgeKeyword)
                            .font(.body.monospaced())
                        Spacer()
                        Image(systemName: "chevron.up.chevron.down")
                            .font(.caption2)
                            .foregroundStyle(.secondary)
                    }
                    .padding(.horizontal, 10)
                    .padding(.vertical, 5)
                    .background(
                        Color.primary.opacity(0.05),
                        in: RoundedRectangle(cornerRadius: 6, style: .continuous)
                    )
                }
                #if os(macOS)
                .menuStyle(.borderlessButton)
                #endif
                .frame(maxWidth: .infinity)
            }

            Text(draft.ruleType.explanation)
                .font(.caption)
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)

            dynamicParameterEditor
        }
        .velumWell(padding: 12)
    }

    @ViewBuilder
    private var dynamicParameterEditor: some View {
        switch draft.ruleType {
        case .domain, .domainSuffix, .domainKeyword, .domainWildcard:
            VStack(alignment: .leading, spacing: 4) {
                Text(domainFieldLabel(for: draft.ruleType))
                    .font(.caption)
                    .foregroundStyle(.secondary)
                TextField(domainPlaceholder(for: draft.ruleType), text: $draft.pattern)
                    .velumRoundedTextField()
                    .font(.body.monospaced())
            }

        case .processName:
            processNameEditor

        case .protocolKind:
            VStack(alignment: .leading, spacing: 4) {
                Text("Protocol")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                Picker("Protocol", selection: protocolSelectionBinding) {
                    ForEach(VelumRuleProtocolValue.allCases) { proto in
                        Text(proto.rawValue).tag(proto.rawValue)
                    }
                }
                .labelsHidden()
            }

        case .geoIp:
            VStack(alignment: .leading, spacing: 8) {
                VStack(alignment: .leading, spacing: 4) {
                    Text("ISO Country / Region Code")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                    TextField("e.g. CN, US, LAN", text: $draft.pattern)
                        .velumRoundedTextField()
                        .font(.body.monospaced())
                }
                quickPillsRow(Self.geoIpQuickPills, selection: $draft.pattern)
            }

        case .ipAsn:
            VStack(alignment: .leading, spacing: 4) {
                Text("Autonomous System Number (ASN)")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                TextField("e.g. 13335", text: asnBinding)
                    .velumRoundedTextField()
                    .font(.body.monospacedDigit())
            }

        case .ipCidr, .ipCidr6, .srcIp:
            VStack(alignment: .leading, spacing: 4) {
                Text(cidrFieldLabel(for: draft.ruleType))
                    .font(.caption)
                    .foregroundStyle(.secondary)
                TextField(cidrPlaceholder(for: draft.ruleType), text: $draft.pattern)
                    .velumRoundedTextField()
                    .font(.body.monospaced())
            }

        case .destPort, .inPort:
            VStack(alignment: .leading, spacing: 4) {
                Text(draft.ruleType == .destPort ? "Destination Port / Range" : "Inbound Port / Range")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                TextField("e.g. 443, 8000-8080, 80;443", text: $draft.pattern)
                    .velumRoundedTextField()
                    .font(.body.monospacedDigit())
            }

        case .ruleSet:
            VStack(alignment: .leading, spacing: 8) {
                VStack(alignment: .leading, spacing: 4) {
                    Text("Rule-Set URL, Path, or Built-In Name")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                    HStack(spacing: 6) {
                        TextField("https://example.com/rules.list or SYSTEM", text: $draft.pattern)
                            .velumRoundedTextField()
                            .font(.caption.monospaced())
                        #if os(macOS)
                        Button("Choose File...") {
                            chooseRuleListFile()
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.small)
                        #endif
                    }
                }
                quickPillsRow(Self.ruleSetQuickPills, selection: $draft.pattern)
            }

        case .domainSet:
            VStack(alignment: .leading, spacing: 4) {
                Text("Domain-Set URL or Local File Path")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                HStack(spacing: 6) {
                    TextField("https://example.com/domains.txt", text: $draft.pattern)
                        .velumRoundedTextField()
                        .font(.caption.monospaced())
                    #if os(macOS)
                    Button("Choose File...") {
                        chooseRuleListFile()
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                    #endif
                }
            }

        case .and, .or, .not:
            compoundClausesEditor

        case .finalRule:
            Text("No match pattern is required for FINAL.")
                .font(.caption)
                .foregroundStyle(.secondary)
                .padding(.vertical, 4)
        }
    }

    private var processNameEditor: some View {
        VStack(alignment: .leading, spacing: 8) {
            VStack(alignment: .leading, spacing: 4) {
                Text("Executable Name or Full Path")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                TextField(
                    "e.g. Safari or /Applications/Safari.app/Contents/MacOS/Safari",
                    text: $draft.pattern
                )
                .velumRoundedTextField()
                .font(.body.monospaced())
            }

            HStack(spacing: 8) {
                #if os(macOS)
                Button("Choose App...") {
                    chooseApplicationForProcessRule()
                }
                .buttonStyle(.bordered)
                .controlSize(.small)

                Picker("Match Format", selection: processFormatBinding) {
                    ForEach(ProcessMatchFormat.allCases) { fmt in
                        Text(fmt.rawValue).tag(fmt)
                    }
                }
                .pickerStyle(.segmented)
                .labelsHidden()
                .frame(width: 196)
                .controlSize(.small)
                #endif

                Menu("Active Clients") {
                    if activeClientNames.isEmpty {
                        Text("No active clients observed")
                    } else {
                        ForEach(activeClientNames, id: \.self) { clientName in
                            Button(clientName) {
                                draft.pattern = clientName
                                processMatchFormat =
                                    clientName.contains("/") ? .fullPath : .executableName
                            }
                        }
                    }
                }
                .controlSize(.small)

                Spacer()
            }
        }
    }

    private var compoundClausesEditor: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack {
                Text(draft.ruleType == .not ? "Inner Condition" : "Sub-Conditions (\(draft.clauses.count))")
                    .font(.caption.weight(.medium))
                    .foregroundStyle(.secondary)
                Spacer()
                if draft.ruleType != .not {
                    Button {
                        draft.clauses.append(CompoundClause(kind: .domainSuffix, pattern: ""))
                    } label: {
                        Label("Add Condition", systemImage: "plus")
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                }
            }

            ForEach($draft.clauses) { $clause in
                compoundClauseRow(clause: $clause)
            }
        }
    }

    private func compoundClauseRow(clause: Binding<CompoundClause>) -> some View {
        let currentKind = clause.wrappedValue.kind
        return VStack(alignment: .leading, spacing: 6) {
            HStack(spacing: 6) {
                Menu {
                    ForEach(
                        Array(VelumTopLevelRuleType.compoundLeafGroups.enumerated()),
                        id: \.offset
                    ) { groupIdx, group in
                        if groupIdx > 0 {
                            Divider()
                        }
                        ForEach(group, id: \.self) { leaf in
                            Button {
                                clause.wrappedValue.kind = leaf
                                if leaf == .protocolKind,
                                   VelumRuleProtocolValue.normalized(clause.wrappedValue.pattern) == nil
                                {
                                    clause.wrappedValue.pattern = VelumRuleProtocolValue.tcp.rawValue
                                }
                                if !VelumRuleDraftCodec.leafSupportsNoResolve(leaf) {
                                    clause.wrappedValue.noResolve = false
                                }
                            } label: {
                                if currentKind == leaf {
                                    Label(leaf.surgeKeyword, systemImage: "checkmark")
                                } else {
                                    Text(leaf.surgeKeyword)
                                }
                            }
                        }
                    }
                } label: {
                    HStack(spacing: 4) {
                        Text(currentKind.surgeKeyword)
                            .font(.caption.monospaced())
                            .lineLimit(1)
                        Image(systemName: "chevron.up.chevron.down")
                            .font(.caption2)
                            .foregroundStyle(.secondary)
                    }
                    .padding(.horizontal, 8)
                    .padding(.vertical, 4)
                    .background(
                        Color.primary.opacity(0.05),
                        in: RoundedRectangle(cornerRadius: 5, style: .continuous)
                    )
                }
                #if os(macOS)
                .menuStyle(.borderlessButton)
                #endif
                .frame(width: 144, alignment: .leading)

                if currentKind == .protocolKind {
                    Picker(
                        "Protocol",
                        selection: Binding(
                            get: {
                                VelumRuleProtocolValue.normalized(clause.wrappedValue.pattern)?.rawValue
                                    ?? VelumRuleProtocolValue.tcp.rawValue
                            },
                            set: { clause.wrappedValue.pattern = $0 }
                        )
                    ) {
                        ForEach(VelumRuleProtocolValue.allCases) { proto in
                            Text(proto.rawValue).tag(proto.rawValue)
                        }
                    }
                    .labelsHidden()
                    .controlSize(.small)
                    .frame(maxWidth: .infinity)
                } else {
                    TextField(
                        leafPlaceholder(for: currentKind),
                        text: Binding(
                            get: { clause.wrappedValue.pattern },
                            set: { newVal in
                                if currentKind == .ipAsn {
                                    clause.wrappedValue.pattern =
                                        VelumRuleDraftCodec.stripAsnPrefix(newVal)
                                } else {
                                    clause.wrappedValue.pattern = newVal
                                }
                            }
                        )
                    )
                    .velumRoundedTextField()
                    .font(.caption.monospaced())
                    .controlSize(.small)
                }

                if draft.ruleType != .not && draft.clauses.count > 1 {
                    Button(role: .destructive) {
                        let targetId = clause.wrappedValue.id
                        draft.clauses.removeAll { $0.id == targetId }
                    } label: {
                        Image(systemName: "minus.circle")
                    }
                    .buttonStyle(.borderless)
                }
            }

            if VelumRuleDraftCodec.leafSupportsNoResolve(currentKind) || clause.wrappedValue.noResolve {
                Toggle("no-resolve", isOn: clause.noResolve)
                    #if os(macOS)
                    .toggleStyle(.checkbox)
                    #endif
                    .controlSize(.small)
                    .font(.caption)
            }
        }
        .padding(8)
        .background(
            Color.primary.opacity(0.03),
            in: RoundedRectangle(cornerRadius: 6, style: .continuous)
        )
    }

    private var actionPane: some View {
        VStack(alignment: .leading, spacing: 8) {
            VelumSectionEyebrow("Action")

            HStack(spacing: 10) {
                Text("Use Policy:")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .frame(width: 74, alignment: .trailing)

                Menu {
                    if isCustomPolicySelected {
                        Button {
                            // Keep currently selected custom policy.
                        } label: {
                            Label(draft.policy, systemImage: "checkmark")
                        }
                        Divider()
                    }

                    ForEach(Self.builtinPolicies, id: \.self) { builtin in
                        policyMenuItem(builtin)
                    }

                    if !visiblePolicyGroups.isEmpty {
                        Divider()
                        ForEach(visiblePolicyGroups, id: \.self) { groupName in
                            policyMenuItem(groupName)
                        }
                    }

                    if !standaloneProxies.isEmpty {
                        Divider()
                        ForEach(standaloneProxies, id: \.self) { proxyName in
                            policyMenuItem(proxyName)
                        }
                    }
                } label: {
                    HStack {
                        Text(draft.policy.isEmpty ? "DIRECT" : draft.policy)
                            .font(.body)
                            .lineLimit(1)
                        Spacer()
                        Image(systemName: "chevron.up.chevron.down")
                            .font(.caption2)
                            .foregroundStyle(.secondary)
                    }
                    .padding(.horizontal, 10)
                    .padding(.vertical, 5)
                    .background(
                        Color.primary.opacity(0.05),
                        in: RoundedRectangle(cornerRadius: 6, style: .continuous)
                    )
                }
                #if os(macOS)
                .menuStyle(.borderlessButton)
                #endif
                .frame(maxWidth: .infinity)
            }
        }
        .velumWell(padding: 12)
    }

    private func policyMenuItem(_ name: String) -> some View {
        Button {
            draft.policy = name
        } label: {
            if draft.policy == name {
                Label(name, systemImage: "checkmark")
            } else {
                Text(name)
            }
        }
    }

    private var miscPane: some View {
        VStack(alignment: .leading, spacing: 8) {
            VelumSectionEyebrow("Misc")

            HStack(spacing: 10) {
                Text("Comment:")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .frame(width: 74, alignment: .trailing)

                TextField("Optional inline note (preserved in profile)", text: $draft.comment)
                    .velumRoundedTextField()
                    .disabled(!includeCommentOnSerialize)
            }

            if !includeCommentOnSerialize {
                Text("Inline comments apply to permanent profile rules and are omitted for temporary session rules.")
                    .font(.caption2)
                    .foregroundStyle(.secondary)
            }
        }
        .velumWell(padding: 12)
    }

    // MARK: - Right Column Panes

    private var rightColumnPanes: some View {
        VStack(alignment: .leading, spacing: 12) {
            optionsPane
            previewPane
        }
    }

    private var optionsPane: some View {
        VStack(alignment: .leading, spacing: 10) {
            VelumSectionEyebrow("Options")

            let canToggleNoResolve = draft.ruleType.supportsNoResolve || draft.noResolve
            VStack(alignment: .leading, spacing: 3) {
                Toggle("No DNS Resolution (no-resolve)", isOn: $draft.noResolve)
                    #if os(macOS)
                    .toggleStyle(.checkbox)
                    #endif
                    .controlSize(.small)
                    .disabled(!canToggleNoResolve)
                Text("Evaluate against literal destination IPs without triggering DNS resolution.")
                    .font(.caption2)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }

            VStack(alignment: .leading, spacing: 3) {
                Toggle("Pre-Matching (pre-matching)", isOn: $draft.preMatching)
                    #if os(macOS)
                    .toggleStyle(.checkbox)
                    #endif
                    .controlSize(.small)
                Text("Evaluate before SNI sniffing or DNS resolution completes (recommended for PROCESS-NAME, IN-PORT, DEST-PORT, SRC-IP).")
                    .font(.caption2)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }

            if draft.ruleType == .finalRule || draft.dnsFailed {
                VStack(alignment: .leading, spacing: 3) {
                    Toggle("DNS Failed Fallback (dns-failed)", isOn: $draft.dnsFailed)
                        #if os(macOS)
                        .toggleStyle(.checkbox)
                        #endif
                        .controlSize(.small)
                    Text("Match when local DNS resolution fails for the destination host.")
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }

            Divider()

            VStack(alignment: .leading, spacing: 4) {
                Text("Platform Scope")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                Picker("Platform Scope", selection: $draft.platformScope) {
                    ForEach(VelumRulePlatformScope.allCases) { scope in
                        Text(scope.displayName).tag(scope)
                    }
                }
                .labelsHidden()
                .controlSize(.small)
            }

            if !isEditingExisting {
                VStack(alignment: .leading, spacing: 4) {
                    Text("Placement")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                    Picker("Placement", selection: $placement) {
                        ForEach(RulePlacement.allCases) { item in
                            Text(item.rawValue).tag(item)
                        }
                    }
                    .labelsHidden()
                    .controlSize(.small)
                }
            }
        }
        .velumWell(padding: 12)
    }

    private var previewPane: some View {
        VStack(alignment: .leading, spacing: 6) {
            VelumSectionEyebrow("Rule Preview")

            Group {
                #if !os(tvOS)
                Text(previewRuleLine)
                    .textSelection(.enabled)
                #else
                Text(previewRuleLine)
                #endif
            }
            .font(.caption.monospaced())
            .frame(maxWidth: .infinity, alignment: .leading)
            .fixedSize(horizontal: false, vertical: true)

            if let validationError = currentValidationError {
                HStack(alignment: .top, spacing: 6) {
                    Image(systemName: "exclamationmark.circle.fill")
                        .foregroundStyle(.orange)
                        .font(.caption)
                    Text(validationError)
                        .font(.caption2)
                        .foregroundStyle(.orange)
                        .fixedSize(horizontal: false, vertical: true)
                }
                .padding(.top, 2)
            }
        }
        .velumWell(padding: 12)
    }

    // MARK: - Text Mode Body

    private var rawTextEditorBody: some View {
        VStack(alignment: .leading, spacing: 10) {
            VStack(alignment: .leading, spacing: 6) {
                Text("Raw Surge Rule Line")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                #if !os(tvOS)
                TextEditor(text: $rawRuleText)
                    .font(.system(.body, design: .monospaced))
                    .frame(minHeight: 110, maxHeight: 180)
                    .overlay(
                        RoundedRectangle(cornerRadius: 8, style: .continuous)
                            .stroke(Color.secondary.opacity(0.3))
                    )
                #else
                TextField(
                    "AND,((DOMAIN-SUFFIX,example.com),(DEST-PORT,443)),Proxy",
                    text: $rawRuleText
                )
                .font(.body.monospaced())
                #endif
                Text(
                    "Supports full Surge rule grammar including nested AND/OR/NOT, #!macos-only tags, and trailing // comments."
                )
                .font(.caption2)
                .foregroundStyle(.secondary)
            }

            if !isEditingExisting {
                HStack(spacing: 10) {
                    Text("Placement:")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                    Picker("Placement", selection: $placement) {
                        ForEach(RulePlacement.allCases) { item in
                            Text(item.rawValue).tag(item)
                        }
                    }
                    .labelsHidden()
                    .frame(maxWidth: 300)
                    Spacer()
                }
            }

            previewPane
        }
    }

    // MARK: - Bindings & Helpers

    private var protocolSelectionBinding: Binding<String> {
        Binding(
            get: {
                VelumRuleProtocolValue.normalized(draft.pattern)?.rawValue
                    ?? VelumRuleProtocolValue.tcp.rawValue
            },
            set: { draft.pattern = $0 }
        )
    }

    private var asnBinding: Binding<String> {
        Binding(
            get: { draft.pattern },
            set: { draft.pattern = VelumRuleDraftCodec.stripAsnPrefix($0) }
        )
    }

    private var processFormatBinding: Binding<ProcessMatchFormat> {
        Binding(
            get: { processMatchFormat },
            set: { nextFormat in
                processMatchFormat = nextFormat
                if let url = lastPickedExecutableUrl {
                    draft.pattern =
                        nextFormat == .executableName ? url.lastPathComponent : url.path
                } else if nextFormat == .executableName && draft.pattern.contains("/") {
                    draft.pattern = (draft.pattern as NSString).lastPathComponent
                }
            }
        )
    }

    private func quickPillsRow(_ values: [String], selection: Binding<String>) -> some View {
        ScrollView(.horizontal, showsIndicators: false) {
            HStack(spacing: 6) {
                ForEach(values, id: \.self) { value in
                    let isSelected =
                        selection.wrappedValue
                            .trimmingCharacters(in: .whitespacesAndNewlines)
                            .uppercased() == value
                    Button(value) {
                        selection.wrappedValue = value
                    }
                    .buttonStyle(.bordered)
                    .tint(isSelected ? Color.accentColor : nil)
                    .controlSize(.mini)
                }
            }
        }
    }

    private func selectRuleType(_ nextType: VelumTopLevelRuleType) {
        let previousType = draft.ruleType
        draft.ruleType = nextType

        // Auto-populate contextual process or host/IP seed when switching between PROCESS-NAME and
        // host/IP rule types inside a flow-seeded `New Rule...` dialog (`V011`).
        let trimmedPattern = draft.pattern.trimmingCharacters(in: .whitespacesAndNewlines)
        if nextType == .processName,
           let ctxProc = seed.contextProcessName?.trimmingCharacters(in: .whitespacesAndNewlines),
           !ctxProc.isEmpty,
           (trimmedPattern.isEmpty || trimmedPattern == seed.pattern || trimmedPattern == seed.contextHost)
        {
            draft.pattern = ctxProc
        } else if (nextType == .domain || nextType == .domainSuffix || nextType == .domainKeyword),
                  let ctxHost = seed.contextHost?.trimmingCharacters(in: .whitespacesAndNewlines),
                  !ctxHost.isEmpty,
                  (trimmedPattern.isEmpty || trimmedPattern == seed.contextProcessName)
        {
            draft.pattern = ctxHost
        }

        if nextType == .protocolKind,
           VelumRuleProtocolValue.normalized(draft.pattern) == nil
        {
            draft.pattern = VelumRuleProtocolValue.tcp.rawValue
        } else if nextType == .ipAsn {
            draft.pattern = VelumRuleDraftCodec.stripAsnPrefix(draft.pattern)
        }

        if nextType.isCompound {
            if draft.clauses.isEmpty {
                let seedKind: RuleKind = {
                    if let prevLeaf = previousType.leafKind, prevLeaf != .finalRule {
                        return prevLeaf
                    }
                    return .domainSuffix
                }()
                draft.clauses = [
                    CompoundClause(
                        kind: seedKind,
                        pattern: draft.pattern,
                        noResolve: draft.noResolve && VelumRuleDraftCodec.leafSupportsNoResolve(seedKind)
                    )
                ]
            } else if nextType == .not && draft.clauses.count > 1 {
                draft.clauses = Array(draft.clauses.prefix(1))
            }
        }

        if !nextType.supportsNoResolve {
            draft.noResolve = false
        }
        if nextType != .finalRule {
            draft.dnsFailed = false
        }
    }

    private func domainFieldLabel(for type: VelumTopLevelRuleType) -> String {
        switch type {
        case .domain: return "Exact Domain"
        case .domainSuffix: return "Domain Suffix"
        case .domainKeyword: return "Domain Keyword"
        case .domainWildcard: return "Wildcard Pattern"
        default: return "Pattern"
        }
    }

    private func domainPlaceholder(for type: VelumTopLevelRuleType) -> String {
        switch type {
        case .domain: return "example.com"
        case .domainSuffix: return "example.com"
        case .domainKeyword: return "google"
        case .domainWildcard: return "*.example.com"
        default: return "example.com"
        }
    }

    private func cidrFieldLabel(for type: VelumTopLevelRuleType) -> String {
        switch type {
        case .ipCidr: return "IPv4 CIDR"
        case .ipCidr6: return "IPv6 CIDR"
        case .srcIp: return "Source IP / CIDR"
        default: return "CIDR"
        }
    }

    private func cidrPlaceholder(for type: VelumTopLevelRuleType) -> String {
        switch type {
        case .ipCidr: return "192.168.0.0/16"
        case .ipCidr6: return "2001:db8::/32"
        case .srcIp: return "192.168.1.0/24 or 2001:db8::/32"
        default: return "192.168.0.0/16"
        }
    }

    private func leafPlaceholder(for kind: RuleKind) -> String {
        switch kind {
        case .domain, .domainSuffix: return "example.com"
        case .domainKeyword: return "keyword"
        case .domainWildcard: return "*.example.com"
        case .domainSet, .ruleSet: return "URL or path"
        case .ipCidr: return "10.0.0.0/8"
        case .ipCidr6: return "2001:db8::/32"
        case .geoIp: return "CN"
        case .ipAsn: return "13335"
        case .destPort, .inPort: return "443 or 8000-8080"
        case .srcIp: return "192.168.1.0/24"
        case .protocolKind: return "TCP"
        case .processName: return "curl"
        case .finalRule: return ""
        }
    }

    #if os(macOS)
    private func chooseApplicationForProcessRule() {
        let panel = NSOpenPanel()
        panel.directoryURL = URL(fileURLWithPath: "/Applications", isDirectory: true)
        panel.canChooseFiles = true
        panel.canChooseDirectories = false
        panel.allowsMultipleSelection = false
        panel.treatsFilePackagesAsDirectories = false
        panel.allowedContentTypes = [.applicationBundle, .unixExecutable, .executable]
        panel.prompt = "Choose App"
        guard panel.runModal() == .OK, let selectedUrl = panel.url else { return }

        let resolvedExecutable: URL = {
            if selectedUrl.pathExtension.lowercased() == "app",
               let bundleExe = Bundle(url: selectedUrl)?.executableURL
            {
                return bundleExe
            }
            return selectedUrl
        }()
        lastPickedExecutableUrl = resolvedExecutable
        draft.pattern =
            processMatchFormat == .executableName
            ? resolvedExecutable.lastPathComponent
            : resolvedExecutable.path
    }

    private func chooseRuleListFile() {
        let panel = NSOpenPanel()
        panel.canChooseFiles = true
        panel.canChooseDirectories = false
        panel.allowsMultipleSelection = false
        panel.prompt = "Choose File"
        guard panel.runModal() == .OK, let fileUrl = panel.url else { return }
        draft.pattern = fileUrl.path
    }
    #endif

    // MARK: - Submission

    private func submitRule() {
        let ruleLine: String
        if editorMode == .text {
            let trimmed = rawRuleText.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !trimmed.isEmpty, !trimmed.contains("\r"), !trimmed.contains("\n") else {
                store.lastError = "Raw rule line must be a non-empty single line."
                return
            }
            ruleLine = trimmed
        } else {
            if let error = VelumRuleDraftCodec.validationError(for: draft) {
                store.lastError = error
                return
            }
            ruleLine = VelumRuleDraftCodec.serialize(
                draft,
                includeComment: includeCommentOnSerialize
            )
        }

        store.dismissError()
        Task {
            if let cstIdx = seed.editingCstIndex {
                if await store.applyMutations([.updateRule(index: cstIdx, ruleLine: ruleLine)]) {
                    onDismiss()
                }
            } else if placement == .temporary {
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
        guard placement == .beforeFinal else { return 0 }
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

/// Interactive `Surge.conf` + optional detached `.dconf` + `bauta.toml` migration sheet invoking
/// `PreviewSurgeImport` and `ApplySurgeImport` (`V001`, `V008`, `V011`).
public struct SurgeImportWizardSheet: View {
    @Bindable public var store: VelumStore
    @Binding public var isPresented: Bool

    @State private var targetProfileName: String = "imported-surge"
    @State private var surgeConfText: String = ""
    @State private var bautaPathInput: String = "/etc/bauta/edge.toml"
    @State private var bautaTomlInput: String = ""
    @State private var bautaTomlEntries: [String: String] = [:]
    @State private var detachedFiles: [String: String] = [:]
    @State private var keepDetachedSeparate: Bool = true
    @State private var activateAfterSave: Bool = true
    @State private var appliedSummary: String?

    public init(store: VelumStore, isPresented: Binding<Bool>) {
        self.store = store
        self._isPresented = isPresented
    }

    private var detectedBautaConfigPaths: [String] {
        var paths: [String] = []
        var seen: Set<String> = []
        let allTexts = [surgeConfText] + Array(detachedFiles.values)
        for text in allTexts {
            for line in text.split(separator: "\n") {
                let parts = line.split(whereSeparator: { $0 == "," || $0 == " " })
                for idx in parts.indices {
                    if parts[idx] == "--config" && idx + 1 < parts.count {
                        let candidate = String(parts[idx + 1]).trimmingCharacters(
                            in: CharacterSet(charactersIn: "\"' \t\r")
                        )
                        if !candidate.isEmpty && seen.insert(candidate).inserted {
                            paths.append(candidate)
                        }
                    }
                }
            }
        }
        return paths
    }

    private var effectiveDetachedFiles: [String: String] {
        keepDetachedSeparate ? detachedFiles : [:]
    }

    public var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack {
                Text("Surge.conf Import Wizard")
                    .font(.title2.bold())
                Spacer()
                #if os(macOS)
                Button("Choose Surge .conf File...") {
                    chooseSurgeConfFile()
                }
                .buttonStyle(.borderedProminent)
                #endif
                Button("Close") { isPresented = false }
                    .buttonStyle(.bordered)
            }

            SheetErrorBanner(store: store)

            HStack(spacing: 12) {
                Text("Target Profile Name:")
                    .font(.subheadline)
                TextField("imported-surge", text: $targetProfileName)
                    .velumRoundedTextField()
                    .frame(maxWidth: 240)
                Spacer()
                Toggle("Activate after save", isOn: $activateAfterSave)
                    .controlSize(.small)
            }

            if !detachedFiles.isEmpty {
                HStack(spacing: 8) {
                    Image(systemName: "doc.on.doc")
                        .foregroundStyle(Color.accentColor)
                    Text(
                        "Loaded \(detachedFiles.count) detached #!include file(s): \(detachedFiles.keys.sorted().joined(separator: ", "))"
                    )
                    .font(.caption.monospaced())
                    .lineLimit(1)
                    .truncationMode(.middle)
                    Spacer()
                    Toggle("Keep detached #!include (.dconf) files separate", isOn: $keepDetachedSeparate)
                        #if os(macOS)
                        .toggleStyle(.checkbox)
                        #endif
                        .controlSize(.small)
                }
                .padding(.horizontal, 10)
                .padding(.vertical, 6)
                .velumWell(padding: 4)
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

                    HStack {
                        Text("Companion bauta.toml Entries (Optional)")
                            .font(.subheadline.weight(.semibold))
                        Spacer()
                        #if os(macOS)
                        Button("Choose bauta.toml...") {
                            chooseBautaTomlFile(forPath: detectedBautaConfigPaths.first)
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.mini)
                        #endif
                    }

                    if !detectedBautaConfigPaths.isEmpty {
                        ScrollView(.horizontal, showsIndicators: false) {
                            HStack(spacing: 6) {
                                ForEach(detectedBautaConfigPaths, id: \.self) { path in
                                    let loaded = bautaTomlEntries[path] != nil
                                    Button {
                                        #if os(macOS)
                                        chooseBautaTomlFile(forPath: path)
                                        #else
                                        bautaPathInput = path
                                        #endif
                                    } label: {
                                        Label(
                                            (path as NSString).lastPathComponent,
                                            systemImage: loaded ? "checkmark.circle.fill" : "plus.circle"
                                        )
                                        .font(.caption2.monospaced())
                                    }
                                    .buttonStyle(.bordered)
                                    .tint(loaded ? .green : nil)
                                    .controlSize(.mini)
                                }
                            }
                        }
                    }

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
                        .frame(height: 68)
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
                        VStack(alignment: .leading, spacing: 6) {
                            Text(
                                "Converted \(preview.report.convertedProxies.count) external bauta proxies; \(preview.report.warnings.count) warnings."
                            )
                            .font(.caption)
                            .foregroundStyle(.secondary)

                            let sanitize = preview.report.sanitize
                            if sanitize.totalChanges > 0 {
                                CapabilityChip(
                                    "Stripped \(sanitize.removedSections.count) sections, \(sanitize.removedProxies.count) proxies, \(sanitize.removedRules) rules",
                                    tint: .orange
                                )
                            }
                            if preview.report.addedUdpRejectDefault {
                                CapabilityChip(
                                    "Added udp-policy-not-supported-behaviour = REJECT",
                                    tint: .green
                                )
                            }
                            if !preview.convertedDetachedFiles.isEmpty {
                                CapabilityChip(
                                    "\(preview.convertedDetachedFiles.count) detached .dconf files preserved",
                                    tint: .accentColor
                                )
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
                            description: Text("Choose or paste Surge.conf and click Preview Conversion.")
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
                            bautaTomls: bautaTomlEntries,
                            detachedFiles: effectiveDetachedFiles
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
                            bautaTomls: bautaTomlEntries,
                            detachedFiles: effectiveDetachedFiles
                        ) {
                            if activateAfterSave {
                                await store.switchProfile(name: name)
                                await store.refreshDetachedConfigs()
                            }
                            appliedSummary =
                                "Saved '\(name)' (\(report.convertedProxies.count) converted proxies, \(report.sanitize.totalChanges) cleaned items)."
                        }
                    }
                }
                .buttonStyle(.borderedProminent)
                .disabled(surgeConfText.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
            }
        }
        .padding(20)
        #if os(macOS)
        .frame(minWidth: 800, minHeight: 560)
        #endif
    }

    #if os(macOS)
    private func chooseSurgeConfFile() {
        let panel = NSOpenPanel()
        panel.canChooseFiles = true
        panel.canChooseDirectories = false
        panel.allowsMultipleSelection = false
        panel.prompt = "Choose Surge .conf"
        guard panel.runModal() == .OK, let fileUrl = panel.url else { return }
        guard let text = try? String(contentsOf: fileUrl, encoding: .utf8) else { return }
        surgeConfText = text
        let stem = fileUrl.deletingPathExtension().lastPathComponent
        if !stem.isEmpty {
            targetProfileName = stem
        }

        // Scan `#!include <filename>` directives and load matching sibling `.dconf` files.
        let parentDir = fileUrl.deletingLastPathComponent()
        var loadedDetached: [String: String] = [:]
        for rawLine in text.split(separator: "\n") {
            let trimmed = rawLine.trimmingCharacters(in: .whitespacesAndNewlines)
            if trimmed.lowercased().hasPrefix("#!include ") {
                let target = String(trimmed.dropFirst("#!include ".count))
                    .trimmingCharacters(in: CharacterSet(charactersIn: "\"' \t"))
                if !target.isEmpty && !target.contains("..") && !target.hasPrefix("/") {
                    let siblingUrl = parentDir.appendingPathComponent(target)
                    if let siblingText = try? String(contentsOf: siblingUrl, encoding: .utf8) {
                        loadedDetached[target] = siblingText
                    }
                }
            }
        }
        detachedFiles = loadedDetached
        keepDetachedSeparate = !loadedDetached.isEmpty
    }

    private func chooseBautaTomlFile(forPath suggestedKey: String?) {
        let panel = NSOpenPanel()
        panel.canChooseFiles = true
        panel.canChooseDirectories = false
        panel.allowsMultipleSelection = false
        panel.prompt = "Attach bauta.toml"
        guard panel.runModal() == .OK, let fileUrl = panel.url else { return }
        guard let text = try? String(contentsOf: fileUrl, encoding: .utf8) else { return }
        let key = suggestedKey ?? fileUrl.path
        bautaTomlEntries[key] = text
        bautaPathInput = key
    }
    #endif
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

private func velumIsIpv4Literal(_ rawHost: String) -> Bool {
    let trimmed = rawHost.trimmingCharacters(in: .whitespacesAndNewlines)
    var ipv4 = in_addr()
    return inet_pton(AF_INET, trimmed, &ipv4) == 1
}

private func velumIsIpv6Literal(_ rawHost: String) -> Bool {
    var trimmed = rawHost.trimmingCharacters(in: .whitespacesAndNewlines)
    if trimmed.hasPrefix("[") && trimmed.hasSuffix("]") && trimmed.count >= 2 {
        trimmed = String(trimmed.dropFirst().dropLast())
    }
    var ipv6 = in6_addr()
    return inet_pton(AF_INET6, trimmed, &ipv6) == 1
}

private func velumIsIpLiteral(_ rawHost: String) -> Bool {
    velumIsIpv4Literal(rawHost) || velumIsIpv6Literal(rawHost)
}
#endif
