#if canImport(SwiftUI)
import SwiftUI

/// Panel 6 (`Rule`): high-density rules table with live hit counters and inline Rule Simulator,
/// cached External Resources manager, and ephemeral Temporary Rules console (V001).
public struct RulesDashboardView: View {
    @Bindable public var store: VelumStore

    private enum RuleSubTab: String, CaseIterable, Identifiable {
        case rules = "Rules"
        case resources = "External Resources"
        case tempRules = "Temporary Rules"
        var id: String { rawValue }
    }

    private struct CompiledRuleRow: Identifiable {
        let id: String
        let orderNumber: Int
        let typeLabel: String
        let matchLabel: String
        let policy: String
        let optionsLabel: String
        let hits: UInt64
        let enabled: Bool
        let sourceLabel: String
        let parsed: ParsedRuleLine
    }

    @State private var selectedTab: RuleSubTab = .rules
    @State private var searchText: String = ""

    // Inline 1-row Rule Simulator state.
    @State private var simHost: String = "example.com"
    @State private var simPort: String = "443"
    @State private var simProto: TransportProtocol = .tcp
    @State private var showSimulatorResult: Bool = false

    // Temporary Rules state.
    @State private var newTempRuleText: String = ""

    public init(store: VelumStore) {
        self.store = store
    }

    private var compiledRows: [CompiledRuleRow] {
        let rules = store.compiledProfile?.rules ?? []
        let statsBySummary: [String: UInt64] = {
            var map: [String: UInt64] = [:]
            for stat in store.ruleStats {
                map["\(stat.line):\(stat.action):\(stat.summary)"] = stat.hits
                map[stat.summary] = (map[stat.summary] ?? 0) &+ stat.hits
            }
            return map
        }()
        let query = searchText.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()

        return rules.enumerated().compactMap { idx, rule in
            let (typeLabel, matchLabel) = splitRuleExpr(rule.expr)
            var opts: [String] = []
            if rule.options.noResolve { opts.append("no-resolve") }
            if rule.options.preMatching { opts.append("pre-matching") }
            if rule.options.dnsFailed { opts.append("dns-failed") }
            if !rule.enabled { opts.append("disabled") }
            if let mod = rule.sourceModule { opts.append("module:\(mod)") }
            let optionsLabel = opts.joined(separator: ", ")

            if !query.isEmpty {
                let hay = "\(typeLabel) \(matchLabel) \(rule.policy) \(optionsLabel)".lowercased()
                if !hay.contains(query) { return nil }
            }

            let summary = rule.renderedRuleLine
            let hits =
                statsBySummary["\(rule.line):\(rule.policy):\(summary)"]
                ?? statsBySummary[summary]
                ?? 0

            return CompiledRuleRow(
                id: rule.id,
                orderNumber: idx + 1,
                typeLabel: typeLabel,
                matchLabel: matchLabel,
                policy: rule.policy,
                optionsLabel: optionsLabel,
                hits: hits,
                enabled: rule.enabled,
                sourceLabel: rule.sourceModule.map { "module:\($0)" } ?? "profile",
                parsed: rule
            )
        }
    }

    private var filteredResources: [ExternalResourceStatus] {
        let query = searchText.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !query.isEmpty else { return store.externalResources }
        return store.externalResources.filter { res in
            res.name.lowercased().contains(query)
                || res.kind.displayLabel.lowercased().contains(query)
                || res.urlRedacted.lowercased().contains(query)
        }
    }

    private var filteredTempRules: [(Int, String)] {
        let query = searchText.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        return Array(store.tempRules.enumerated()).filter { _, line in
            query.isEmpty || line.lowercased().contains(query)
        }
    }

    public var body: some View {
        VStack(spacing: 0) {
            topBar
            Divider()
            Group {
                switch selectedTab {
                case .rules:
                    rulesTab
                case .resources:
                    externalResourcesTab
                case .tempRules:
                    tempRulesTab
                }
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)
        }
        .task {
            await store.refreshCompiledProfile()
            await store.refreshRuleStats(reset: false)
            await store.refreshExternalResources(name: nil, fetchRemote: false)
            await store.refreshTempRules()
        }
    }

    private var topBar: some View {
        HStack(spacing: 12) {
            Picker("Section", selection: $selectedTab) {
                ForEach(RuleSubTab.allCases) { tab in
                    Text(tab.rawValue).tag(tab)
                }
            }
            .pickerStyle(.segmented)
            .labelsHidden()
            .controlSize(.small)
            .frame(maxWidth: 380)

            TextField("Filter...", text: $searchText)
                .textFieldStyle(.roundedBorder)
                .controlSize(.small)
                .frame(maxWidth: 260)

            Spacer()

            switch selectedTab {
            case .rules:
                Button("Reset Hit Counts") {
                    Task { await store.refreshRuleStats(reset: true) }
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
            case .resources:
                Button("Update All") {
                    Task { await store.refreshExternalResources(name: nil, fetchRemote: true) }
                }
                .buttonStyle(.borderedProminent)
                .controlSize(.small)
            case .tempRules:
                Button("Clear All", role: .destructive) {
                    Task { await store.clearTempRules() }
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
                .disabled(store.tempRules.isEmpty)
            }
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 10)
    }

    // MARK: - Subtab 1: Compiled Rules + Live Hit Counts + 1-Row Simulator

    private var rulesTab: some View {
        VStack(spacing: 0) {
            simulatorBar
            Divider()
            rulesTable
        }
    }

    private var simulatorBar: some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack(spacing: 8) {
                Text("Simulate")
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(.secondary)
                TextField("Host or IP", text: $simHost)
                    .textFieldStyle(.roundedBorder)
                    .controlSize(.small)
                    .frame(maxWidth: 260)
                    .onSubmit { runSimulation() }
                TextField("Port", text: $simPort)
                    .textFieldStyle(.roundedBorder)
                    .controlSize(.small)
                    .frame(width: 68)
                    .onSubmit { runSimulation() }
                Picker("Protocol", selection: $simProto) {
                    Text("TCP").tag(TransportProtocol.tcp)
                    Text("UDP").tag(TransportProtocol.udp)
                }
                .pickerStyle(.segmented)
                .labelsHidden()
                .controlSize(.small)
                .frame(width: 100)

                Button("Simulate") {
                    runSimulation()
                }
                .buttonStyle(.borderedProminent)
                .controlSize(.small)

                Spacer()

                Text("\(compiledRows.count) rules")
                    .font(.caption.monospacedDigit())
                    .foregroundStyle(.secondary)
            }

            if showSimulatorResult, let res = store.dryRunResult {
                HStack(spacing: 8) {
                    Text(res.action)
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(Color.accentColor)
                    Text("->")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                    Text("\(res.ruleSummary) (\(res.evalMicros) us)")
                        .font(.caption.monospaced())
                        .lineLimit(1)
                    if !res.outboundChain.isEmpty {
                        Text("-> \(res.outboundChain.joined(separator: " -> "))")
                            .font(.caption.monospaced())
                            .foregroundStyle(.secondary)
                            .lineLimit(1)
                    }
                    Spacer()
                    Button {
                        showSimulatorResult = false
                    } label: {
                        Image(systemName: "xmark")
                            .font(.caption2)
                    }
                    .buttonStyle(.borderless)
                }
                .padding(.horizontal, 8)
                .padding(.vertical, 5)
                .background(Color.accentColor.opacity(0.08), in: RoundedRectangle(cornerRadius: 6))
            }
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 8)
    }

    private func runSimulation() {
        let port = UInt16(simPort.trimmingCharacters(in: .whitespaces)) ?? 443
        Task {
            await store.runDryRunRule(
                host: simHost,
                port: port,
                protocolKind: simProto,
                processName: nil,
                inboundPort: nil
            )
            showSimulatorResult = store.dryRunResult != nil
        }
    }

    @ViewBuilder
    private var rulesTable: some View {
        let rows = compiledRows
        if rows.isEmpty {
            ContentUnavailableView("No Matching Rules", systemImage: "checklist")
        } else {
            #if os(macOS)
            Table(rows) {
                TableColumn("#") { row in
                    Text("\(row.orderNumber)")
                        .font(.caption.monospacedDigit())
                        .foregroundStyle(.secondary)
                }
                .width(min: 36, ideal: 44, max: 56)

                TableColumn("Type") { row in
                    Text(row.typeLabel)
                        .font(.caption.monospaced().weight(.medium))
                        .foregroundStyle(row.enabled ? .primary : .secondary)
                        .lineLimit(1)
                }
                .width(min: 100, ideal: 125, max: 160)

                TableColumn("Match") { row in
                    Text(row.matchLabel)
                        .font(.caption.monospaced())
                        .foregroundStyle(row.enabled ? .primary : .secondary)
                        .lineLimit(1)
                        .truncationMode(.middle)
                }
                .width(min: 160, ideal: 260)

                TableColumn("Policy") { row in
                    Text(row.policy)
                        .font(.caption.weight(.medium))
                        .foregroundStyle(policyTint(row.policy, enabled: row.enabled))
                        .lineLimit(1)
                }
                .width(min: 80, ideal: 115, max: 160)

                TableColumn("Options") { row in
                    Text(row.optionsLabel.isEmpty ? "-" : row.optionsLabel)
                        .font(.caption2.monospaced())
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                }
                .width(min: 72, ideal: 115, max: 180)

                TableColumn("Hits") { row in
                    Text(row.hits > 0 ? "\(row.hits)" : "0")
                        .font(.caption.monospacedDigit())
                        .foregroundStyle(row.hits > 0 ? .primary : .secondary)
                }
                .width(min: 52, ideal: 68, max: 84)
            }
            .tableStyle(.inset(alternatesRowBackgrounds: true))
            #else
            List(rows) { row in
                HStack(spacing: 8) {
                    Text("\(row.orderNumber)")
                        .font(.caption2.monospacedDigit())
                        .foregroundStyle(.secondary)
                        .frame(width: 28, alignment: .trailing)
                    VStack(alignment: .leading, spacing: 2) {
                        Text("\(row.typeLabel)\(row.matchLabel.isEmpty ? "" : ",\(row.matchLabel)")")
                            .font(.caption.monospaced())
                            .lineLimit(1)
                        Text("\(row.policy) · \(row.hits) hits")
                            .font(.caption2)
                            .foregroundStyle(.secondary)
                    }
                    Spacer()
                }
            }
            #endif
        }
    }

    // MARK: - Subtab 2: External Resources

    @ViewBuilder
    private var externalResourcesTab: some View {
        let rows = filteredResources
        if rows.isEmpty {
            ContentUnavailableView("No Cached External Resources", systemImage: "arrow.down.doc")
        } else {
            #if os(macOS)
            Table(rows) {
                TableColumn("Name") { res in
                    Text(res.name)
                        .font(.caption.weight(.medium))
                        .lineLimit(1)
                        .truncationMode(.middle)
                }
                .width(min: 140, ideal: 210)

                TableColumn("Kind") { res in
                    Text(res.kind.displayLabel)
                        .font(.caption2.monospaced())
                        .foregroundStyle(.secondary)
                }
                .width(min: 88, ideal: 105, max: 120)

                TableColumn("Entries") { res in
                    Text("\(res.entryCount)")
                        .font(.caption.monospacedDigit())
                }
                .width(min: 60, ideal: 76, max: 96)

                TableColumn("Updated") { res in
                    Text(VelumFormatters.unixSeconds(res.fetchedUnixSecs))
                        .font(.caption.monospacedDigit())
                        .foregroundStyle(.secondary)
                }
                .width(min: 110, ideal: 140, max: 180)

                TableColumn("Status") { res in
                    Text(res.fetchedUnixSecs != nil ? "Cached" : "Pending")
                        .font(.caption)
                        .foregroundStyle(res.fetchedUnixSecs != nil ? .green : .orange)
                }
                .width(min: 66, ideal: 80, max: 100)

                TableColumn("Action") { res in
                    Button("Update") {
                        Task {
                            await store.refreshExternalResources(name: res.name, fetchRemote: true)
                        }
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.mini)
                }
                .width(min: 72, ideal: 80, max: 92)
            }
            .tableStyle(.inset(alternatesRowBackgrounds: true))
            #else
            List(rows) { res in
                HStack {
                    VStack(alignment: .leading, spacing: 2) {
                        Text(res.name).font(.subheadline.weight(.medium))
                        Text("\(res.kind.displayLabel) · \(res.entryCount) entries · \(VelumFormatters.unixSeconds(res.fetchedUnixSecs))")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                    Spacer()
                    Button("Update") {
                        Task {
                            await store.refreshExternalResources(name: res.name, fetchRemote: true)
                        }
                    }
                    .buttonStyle(.bordered)
                }
            }
            #endif
        }
    }

    // MARK: - Subtab 3: Temporary Rules

    private var tempRulesTab: some View {
        VStack(spacing: 0) {
            HStack(spacing: 8) {
                TextField("DOMAIN,example.com,DIRECT", text: $newTempRuleText)
                    .textFieldStyle(.roundedBorder)
                    .controlSize(.small)
                    .onSubmit { prependTempRule() }
                Button("Prepend") {
                    prependTempRule()
                }
                .buttonStyle(.borderedProminent)
                .controlSize(.small)
                .disabled(newTempRuleText.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
            }
            .padding(.horizontal, 16)
            .padding(.vertical, 10)

            Divider()

            let items = filteredTempRules
            if items.isEmpty {
                ContentUnavailableView(
                    "No Temporary Rules",
                    systemImage: "clock.arrow.circlepath"
                )
            } else {
                List {
                    ForEach(items, id: \.0) { idx, line in
                        HStack(spacing: 10) {
                            Text("#\(idx)")
                                .font(.caption.monospacedDigit())
                                .foregroundStyle(.secondary)
                                .frame(width: 32, alignment: .leading)
                            Text(line)
                                .font(.caption.monospaced())
                                .lineLimit(1)
                                .textSelection(.enabled)
                            Spacer()
                            Button("Remove", role: .destructive) {
                                Task { await store.removeTempRule(String(idx)) }
                            }
                            .buttonStyle(.bordered)
                            .controlSize(.mini)
                        }
                    }
                }
                .listStyle(.inset)
            }
        }
    }

    private func prependTempRule() {
        let candidate = newTempRuleText.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !candidate.isEmpty else { return }
        Task {
            if await store.addTempRule(candidate) {
                newTempRuleText = ""
            }
        }
    }

    private func splitRuleExpr(_ expr: RuleExpr) -> (String, String) {
        switch expr {
        case let .leaf(kind, pattern, _):
            return (kind.surgeKeyword, pattern ?? "")
        case .and:
            return ("AND", expr.surgeText.replacingOccurrences(of: "AND,", with: ""))
        case .or:
            return ("OR", expr.surgeText.replacingOccurrences(of: "OR,", with: ""))
        case .not:
            return ("NOT", expr.surgeText.replacingOccurrences(of: "NOT,", with: ""))
        }
    }

    private func policyTint(_ policy: String, enabled: Bool) -> Color {
        guard enabled else { return .secondary }
        if policy.caseInsensitiveCompare("REJECT") == .orderedSame { return .red }
        if policy.caseInsensitiveCompare("DIRECT") == .orderedSame { return .teal }
        return .primary
    }
}
#endif
