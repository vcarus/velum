#if canImport(SwiftUI)
import SwiftUI

/// Page 5 of the Velum Dashboard: two-column Diagnostics Bench pairing the Dry-Run Rule Simulator
/// with the 3-way Side-by-Side DNS Probe (Fake-IP vs Tier-1 DoQ vs Tier-2 proxied DNS) (V001).
public struct DiagnosticsBenchView: View {
    @Bindable public var store: VelumStore

    @State private var dryHost: String = "example.com"
    @State private var dryPortText: String = "443"
    @State private var dryProtocol: TransportProtocol = .tcp
    @State private var dryProcess: String = ""
    @State private var dryInboundPortText: String = ""

    @State private var probeDomain: String = "example.com"
    @State private var probeRecordType: String = "A"

    public init(store: VelumStore) {
        self.store = store
    }

    public var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 16) {
                Text("Diagnostics Bench")
                    .font(.largeTitle.bold())

                HStack(alignment: .top, spacing: 16) {
                    dryRunColumn
                    dnsProbeColumn
                }
            }
            .padding(20)
        }
    }

    private var dryRunColumn: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("Dry-Run Rule Simulator")
                .font(.headline)

            VStack(alignment: .leading, spacing: 8) {
                TextField("Host (domain or IP)", text: $dryHost)
                HStack(spacing: 8) {
                    TextField("Port", text: $dryPortText)
                        .frame(maxWidth: 100)
                    Picker("Protocol", selection: $dryProtocol) {
                        Text("TCP").tag(TransportProtocol.tcp)
                        Text("UDP").tag(TransportProtocol.udp)
                    }
                    .pickerStyle(.segmented)
                    .frame(maxWidth: 150)
                }
                HStack(spacing: 8) {
                    TextField("Process Name (Optional)", text: $dryProcess)
                    TextField("Inbound Port (Optional)", text: $dryInboundPortText)
                        .frame(maxWidth: 160)
                }
                Button {
                    let port = UInt16(dryPortText) ?? 443
                    let inPort = UInt16(dryInboundPortText)
                    Task {
                        await store.runDryRunRule(
                            host: dryHost,
                            port: port,
                            protocolKind: dryProtocol,
                            processName: dryProcess,
                            inboundPort: inPort
                        )
                    }
                } label: {
                    Label("Simulate Rule Match", systemImage: "play.fill")
                }
                .buttonStyle(.borderedProminent)
            }

            Divider()

            if let res = store.dryRunResult {
                VStack(alignment: .leading, spacing: 8) {
                    HStack {
                        Text("Action: \(res.action)")
                            .font(.headline)
                            .foregroundStyle(.indigo)
                        Spacer()
                        CapabilityChip("\(res.evalMicros) us", tint: .teal)
                    }

                    traceRow("Matched Rule", res.ruleSummary)
                    traceRow("Position", "index #\(res.ruleIndex), line \(res.ruleLine)")
                    if let setName = res.ruleSetName {
                        let lineSuffix = res.ruleSetLine.map { ":\($0)" } ?? ""
                        traceRow("RULE-SET", "\(setName)\(lineSuffix)")
                    }
                    if let ip = res.resolvedIp {
                        traceRow("Resolved IP", ip)
                    }
                    traceRow("Outbound Chain", res.outboundChain.joined(separator: " -> "))
                }
            } else {
                Text("Run a dry-run query to inspect two-phase rule evaluation without network traffic.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
        }
        .padding(16)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(.quaternary.opacity(0.45), in: RoundedRectangle(cornerRadius: 12))
    }

    private var dnsProbeColumn: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("3-Way DNS Probe")
                .font(.headline)

            HStack(spacing: 8) {
                TextField("Domain (e.g. example.com)", text: $probeDomain)
                Picker("Type", selection: $probeRecordType) {
                    Text("A").tag("A")
                    Text("AAAA").tag("AAAA")
                    Text("HTTPS").tag("HTTPS")
                }
                .frame(maxWidth: 100)
                Button {
                    Task {
                        await store.runDnsProbe(domain: probeDomain, recordType: probeRecordType)
                    }
                } label: {
                    Label("Probe", systemImage: "magnifyingglass")
                }
                .buttonStyle(.borderedProminent)
            }

            Divider()

            if let probe = store.dnsProbeResult {
                VStack(alignment: .leading, spacing: 10) {
                    Text("\(probe.domain) (\(probe.recordType))")
                        .font(.subheadline.weight(.semibold))

                    dnsTierCard(
                        title: "Fake-IP Pool",
                        rttMs: nil,
                        ips: probe.fakeIp.map { [$0] } ?? [],
                        error: nil,
                        emptyText: "Exempt or unmapped"
                    )
                    dnsTierCard(
                        title: "Tier-1 Domestic DoQ",
                        rttMs: probe.tier1RttMs,
                        ips: probe.tier1Ips,
                        error: probe.tier1Error,
                        emptyText: "No addresses"
                    )
                    dnsTierCard(
                        title: "Tier-2 Proxied rule-dns-server",
                        rttMs: probe.tier2RttMs,
                        ips: probe.tier2Ips,
                        error: probe.tier2Error,
                        emptyText: "No addresses"
                    )
                }
            } else {
                Text("Compare synthesized Fake-IP against Tier-1 domestic DoQ and Tier-2 proxied DNS.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
        }
        .padding(16)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(.quaternary.opacity(0.45), in: RoundedRectangle(cornerRadius: 12))
    }

    private func dnsTierCard(
        title: String,
        rttMs: UInt64?,
        ips: [String],
        error: String?,
        emptyText: String
    ) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            HStack {
                Text(title)
                    .font(.caption.weight(.semibold))
                Spacer()
                if let rttMs {
                    RttPillView(rttMs: rttMs)
                }
            }
            if let error, !error.isEmpty {
                Text(error)
                    .font(.caption.monospaced())
                    .foregroundStyle(.red)
            } else if ips.isEmpty {
                Text(emptyText)
                    .font(.caption)
                    .foregroundStyle(.secondary)
            } else {
                Text(ips.joined(separator: ", "))
                    .font(.caption.monospaced())
            }
        }
        .padding(10)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(.quaternary.opacity(0.5), in: RoundedRectangle(cornerRadius: 8))
    }

    private func traceRow(_ label: String, _ value: String) -> some View {
        HStack(alignment: .top) {
            Text(label)
                .font(.caption)
                .foregroundStyle(.secondary)
                .frame(width: 110, alignment: .leading)
            Text(value)
                .font(.caption.monospaced())
                .frame(maxWidth: .infinity, alignment: .leading)
        }
    }
}
#endif
