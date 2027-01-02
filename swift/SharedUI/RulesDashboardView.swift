#if canImport(SwiftUI)
import SwiftUI

/// High-density `Rules` section (`Cmd+5`) unifying compiled `[Rule]` editing with live hit
/// counters, an upgraded 1-bar Rule Simulator (with optional process and inbound port), cached
/// External Resources, and ephemeral Temporary Rules (`V001`, `V008`).
public struct RulesDashboardView: View {
    @Bindable public var store: VelumStore
    public var navigation: VelumNavigationState?

    private enum RuleSubTab: String, CaseIterable, Identifiable {
        case rules = "Rules"
        case resources = "External Resources"
        case tempRules = "Temporary Rules"
        var id: String { rawValue }
    }

    @State private var selectedTab: RuleSubTab = .rules
    @State private var searchText: String = ""
    @State private var localRuleSeed: RuleCreationSeed? = nil
    @FocusState private var isSearchFocused: Bool

    // Upgraded 1-row Rule Simulator state.
    @State private var simHost: String = "example.com"
    @State private var simPort: String = "443"
    @State private var simProto: TransportProtocol = .tcp
    @State private var simProcess: String = ""
    @State private var simInPort: String = ""
    @State private var showSimulatorResult: Bool = false

    // Temporary Rules state.
    @State private var newTempRuleText: String = ""

    public init(store: VelumStore, navigation: VelumNavigationState? = nil) {
        self.store = store
        self.navigation = navigation
    }

    private func triggerRuleCreator(_ seed: RuleCreationSeed) {
        if let navigation {
            navigation.presentRuleCreator(seed)
        } else {
            localRuleSeed = seed
        }
    }

    private var compiledRows: [CompiledRuleTableRow] {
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

            return CompiledRuleTableRow(
                id: rule.id,
                compiledIndex: idx,
                orderNumber: idx + 1,
                typeLabel: typeLabel,
                matchLabel: matchLabel,
                policy: rule.policy,
                optionsLabel: optionsLabel,
                hits: hits,
                enabled: rule.enabled,
                isModuleRule: rule.isModuleRule,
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
        .onChange(of: navigation?.searchFocusGeneration ?? 0) { _, _ in
            isSearchFocused = true
        }
        .sheet(item: $localRuleSeed) { seed in
            RuleEditorSheet(store: store, seed: seed) {
                localRuleSeed = nil
            }
        }
    }

    private var topBar: some View {
        HStack(spacing: 10) {
            Picker("Section", selection: $selectedTab) {
                ForEach(RuleSubTab.allCases) { tab in
                    Text(tab.rawValue).tag(tab)
                }
            }
            .pickerStyle(.segmented)
            .labelsHidden()
            .controlSize(.small)
            .frame(maxWidth: 360)

            TextField("Filter...", text: $searchText)
                .velumRoundedTextField()
                .controlSize(.small)
                .focused($isSearchFocused)
                .frame(maxWidth: 220)

            Spacer()

            Button("+ Add Rule...") {
                triggerRuleCreator(
                    RuleCreationSeed(
                        kind: .domainSuffix,
                        pattern: "",
                        suggestedPolicy: "DIRECT",
                        temporary: selectedTab == .tempRules
                    )
                )
            }
            .buttonStyle(.borderedProminent)
            .controlSize(.small)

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
                .buttonStyle(.bordered)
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

    // MARK: - Subtab 1: Compiled Rules + Live Hit Counts + Upgraded 1-Bar Simulator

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
                    .velumRoundedTextField()
                    .controlSize(.small)
                    .frame(maxWidth: 220)
                    .onSubmit { runSimulation() }
                TextField("Port", text: $simPort)
                    .velumRoundedTextField()
                    .controlSize(.small)
                    .frame(width: 60)
                    .onSubmit { runSimulation() }
                Picker("Protocol", selection: $simProto) {
                    Text("TCP").tag(TransportProtocol.tcp)
                    Text("UDP").tag(TransportProtocol.udp)
                }
                .pickerStyle(.segmented)
                .labelsHidden()
                .controlSize(.small)
                .frame(width: 96)

                TextField("Process", text: $simProcess)
                    .velumRoundedTextField()
                    .controlSize(.small)
                    .frame(width: 120)
                    .onSubmit { runSimulation() }

                TextField("In-Port", text: $simInPort)
                    .velumRoundedTextField()
                    .controlSize(.small)
                    .frame(width: 72)
                    .onSubmit { runSimulation() }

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
                    CapabilityChip(res.action, tint: .accentColor)
                    Text("\(res.ruleSummary) (#\(res.ruleIndex), line \(res.ruleLine))")
                        .font(.caption.monospaced())
                        .lineLimit(1)
                    if let setName = res.ruleSetName {
                        let suffix = res.ruleSetLine.map { ":\($0)" } ?? ""
                        CapabilityChip("\(setName)\(suffix)", tint: .indigo)
                    }
                    if let resolvedIp = res.resolvedIp, !resolvedIp.isEmpty {
                        CapabilityChip("IP \(resolvedIp)", tint: .teal)
                    }
                    if !res.outboundChain.isEmpty {
                        Text("-> \(res.outboundChain.joined(separator: " -> "))")
                            .font(.caption.monospaced())
                            .foregroundStyle(.secondary)
                            .lineLimit(1)
                    }
                    Spacer()
                    Text("\(res.evalMicros) us")
                        .font(.caption2.monospacedDigit())
                        .foregroundStyle(.secondary)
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
        let inPort = UInt16(simInPort.trimmingCharacters(in: .whitespaces))
        Task {
            await store.runDryRunRule(
                host: simHost,
                port: port,
                protocolKind: simProto,
                processName: simProcess,
                inboundPort: inPort
            )
            showSimulatorResult = store.dryRunResult != nil
        }
    }

    @ViewBuilder
    private var rulesTable: some View {
        let rows = compiledRows
        if let builder = VelumPlatformBridge.rulesTableBuilder, let navigation {
            builder(store, navigation, rows)
        } else if rows.isEmpty {
            ContentUnavailableView("No Matching Rules", systemImage: "checklist")
        } else {
            #if os(macOS)
            Table(rows) {
                TableColumn("#") { row in
                    Text("\(row.orderNumber)")
                        .font(.caption.monospacedDigit())
                        .foregroundStyle(.secondary)
                }
                .width(min: 34, ideal: 42, max: 52)

                TableColumn("On") { row in
                    if row.isModuleRule {
                        Image(systemName: "puzzlepiece.extension")
                            .font(.caption2)
                            .foregroundStyle(.secondary)
                    } else {
                        Toggle(
                            "",
                            isOn: Binding(
                                get: { row.enabled },
                                set: { next in
                                    Task { await store.setRuleEnabled(row.parsed, enabled: next) }
                                }
                            )
                        )
                        .labelsHidden()
                        .toggleStyle(.checkbox)
                        .controlSize(.mini)
                    }
                }
                .width(min: 28, ideal: 32, max: 36)

                TableColumn("Type") { row in
                    Text(row.typeLabel)
                        .font(.caption.monospaced().weight(.medium))
                        .foregroundStyle(row.enabled ? .primary : .secondary)
                        .lineLimit(1)
                }
                .width(min: 96, ideal: 120, max: 150)

                TableColumn("Match") { row in
                    Text(row.matchLabel)
                        .font(.caption.monospaced())
                        .foregroundStyle(row.enabled ? .primary : .secondary)
                        .lineLimit(1)
                        .truncationMode(.middle)
                }
                .width(min: 150, ideal: 240)

                TableColumn("Policy") { row in
                    Text(row.policy)
                        .font(.caption.weight(.medium))
                        .foregroundStyle(policyTint(row.policy, enabled: row.enabled))
                        .lineLimit(1)
                }
                .width(min: 76, ideal: 110, max: 150)

                TableColumn("Hits") { row in
                    Text("\(row.hits)")
                        .font(.caption.monospacedDigit())
                        .foregroundStyle(row.hits > 0 ? .primary : .secondary)
                }
                .width(min: 46, ideal: 60, max: 76)

                TableColumn("Actions") { row in
                    if !row.isModuleRule {
                        HStack(spacing: 4) {
                            Button {
                                Task { await store.reorderCompiledRule(at: row.compiledIndex, delta: -1) }
                            } label: {
                                Image(systemName: "arrow.up")
                            }
                            .buttonStyle(.borderless)

                            Button {
                                Task { await store.reorderCompiledRule(at: row.compiledIndex, delta: 1) }
                            } label: {
                                Image(systemName: "arrow.down")
                            }
                            .buttonStyle(.borderless)

                            Button(role: .destructive) {
                                Task { await store.removeRule(row.parsed) }
                            } label: {
                                Image(systemName: "trash")
                            }
                            .buttonStyle(.borderless)
                        }
                    } else {
                        Text(row.sourceLabel)
                            .font(.caption2)
                            .foregroundStyle(.secondary)
                    }
                }
                .width(min: 74, ideal: 86, max: 110)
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

                TableColumn("Quota & Expiry") { res in
                    subscriptionUsageCell(res.subscriptionUsage)
                }
                .width(min: 145, ideal: 185, max: 230)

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
                    VStack(alignment: .leading, spacing: 3) {
                        Text(res.name).font(.subheadline.weight(.medium))
                        Text(
                            "\(res.kind.displayLabel) · \(res.entryCount) entries · \(VelumFormatters.unixSeconds(res.fetchedUnixSecs))"
                        )
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        if res.subscriptionUsage != nil {
                            subscriptionUsageCell(res.subscriptionUsage)
                        }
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
                    .velumRoundedTextField()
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
                                #if !os(tvOS)
                                .textSelection(.enabled)
                                #endif
                            Spacer()
                            Button("Remove", role: .destructive) {
                                Task { await store.removeTempRule(String(idx)) }
                            }
                            .buttonStyle(.bordered)
                            .controlSize(.mini)
                        }
                    }
                }
                #if os(macOS)
                .listStyle(.inset)
                #endif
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

    @ViewBuilder
    private func subscriptionUsageCell(_ usage: SubscriptionUsage?) -> some View {
        if let usage {
            let quotaText = VelumSubscriptionFormatter.quotaSummary(for: usage)
            let expiry = VelumSubscriptionFormatter.expirySummary(
                expireUnixSecs: usage.expireUnixSecs
            )
            VStack(alignment: .leading, spacing: 3) {
                if let frac = usage.usedFraction {
                    ProgressView(value: frac)
                        .progressViewStyle(.linear)
                        .controlSize(.mini)
                }
                HStack(spacing: 6) {
                    Text(quotaText)
                        .font(.caption2.monospacedDigit())
                        .foregroundStyle(.primary)
                        .lineLimit(1)
                    if let expiry {
                        Text(expiry.text)
                            .font(.caption2.monospacedDigit())
                            .foregroundStyle(expiryTint(expiry.urgency))
                            .lineLimit(1)
                    }
                }
            }
        } else {
            Text("--")
                .font(.caption)
                .foregroundStyle(.secondary)
        }
    }

    private func expiryTint(_ urgency: VelumSubscriptionFormatter.ExpiryUrgency) -> Color {
        switch urgency {
        case .normal: return .secondary
        case .expiringSoon: return .orange
        case .expired: return .red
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
