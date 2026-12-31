#if canImport(SwiftUI)
import SwiftUI

/// Page 2 of the Velum Dashboard: visual card grid for `[Proxy Group]`s (`select` and `smart`) and
/// standalone `[Proxy]` outbounds with capability chips, RTT pills, EWMA scores, and probes (V001).
public struct PoliciesDashboardView: View {
    @Bindable public var store: VelumStore
    @State private var probingPolicy: String?

    public init(store: VelumStore) {
        self.store = store
    }

    private var visibleGroups: [ProxyGroupCard] {
        store.policies.groups.filter { store.showHiddenGroups || !$0.hidden }
    }

    public var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 18) {
                headerBar
                groupsSection
                proxiesSection
            }
            .padding(20)
        }
        .task {
            await store.refreshPolicies()
        }
    }

    private var headerBar: some View {
        HStack {
            VStack(alignment: .leading, spacing: 2) {
                Text("Policies & Groups")
                    .font(.largeTitle.bold())
                Text(
                    "\(store.policies.groups.count) groups, \(store.policies.proxies.count) standalone proxies"
                )
                .font(.subheadline)
                .foregroundStyle(.secondary)
            }
            Spacer()
            Toggle("Show Hidden Groups", isOn: $store.showHiddenGroups)
                .toggleStyle(.switch)
            Button {
                Task { await store.refreshPolicies() }
            } label: {
                Label("Refresh", systemImage: "arrow.clockwise")
            }
            .buttonStyle(.bordered)
        }
    }

    private var groupsSection: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("Proxy Groups")
                .font(.headline)

            if visibleGroups.isEmpty {
                Text("No visible proxy groups in the active profile.")
                    .foregroundStyle(.secondary)
                    .padding(16)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background(.quaternary.opacity(0.35), in: RoundedRectangle(cornerRadius: 10))
            } else {
                LazyVGrid(
                    columns: [GridItem(.adaptive(minimum: 340), spacing: 14)],
                    alignment: .leading,
                    spacing: 14
                ) {
                    ForEach(visibleGroups) { group in
                        groupCard(group)
                    }
                }
            }
        }
    }

    private func groupCard(_ group: ProxyGroupCard) -> some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack {
                VStack(alignment: .leading, spacing: 2) {
                    HStack(spacing: 6) {
                        Text(group.name)
                            .font(.headline)
                        CapabilityChip(
                            group.kind.surgeValue.uppercased(),
                            tint: group.kind == .smart ? .purple : .blue
                        )
                        if group.hidden {
                            CapabilityChip("HIDDEN", tint: .secondary)
                        }
                    }
                    if let selected = group.selected {
                        Text("Active: \(selected)")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                }
                Spacer()
                HStack(spacing: 6) {
                    Button("TCP") {
                        Task {
                            probingPolicy = group.name
                            _ = await store.testGroupLatency(group: group.name, udp: false)
                            probingPolicy = nil
                        }
                    }
                    .buttonStyle(.bordered)
                    .disabled(probingPolicy == group.name)

                    Button("UDP") {
                        Task {
                            probingPolicy = group.name
                            _ = await store.testGroupLatency(group: group.name, udp: true)
                            probingPolicy = nil
                        }
                    }
                    .buttonStyle(.bordered)
                    .disabled(probingPolicy == group.name)
                }
            }

            Divider()

            VStack(spacing: 6) {
                ForEach(group.members) { member in
                    memberRow(group: group, member: member)
                }
            }
        }
        .padding(14)
        .background(.quaternary.opacity(0.45), in: RoundedRectangle(cornerRadius: 12))
    }

    private func memberRow(group: ProxyGroupCard, member: GroupMemberStatus) -> some View {
        let isSelected = group.selected == member.name
        return Button {
            if group.kind == .select {
                Task { await store.selectGroupMember(group: group.name, member: member.name) }
            }
        } label: {
            HStack(alignment: .center, spacing: 8) {
                Image(systemName: isSelected ? "checkmark.circle.fill" : "circle")
                    .foregroundStyle(isSelected ? Color.accentColor : Color.secondary)

                VStack(alignment: .leading, spacing: 3) {
                    HStack(spacing: 5) {
                        Text(member.name)
                            .font(.subheadline.weight(isSelected ? .semibold : .regular))
                            .foregroundStyle(.primary)
                        if let via = member.underlyingProxy {
                            CapabilityChip("via \(via)", tint: .indigo)
                        }
                        if member.inCooldown {
                            CapabilityChip("COOLDOWN", tint: .red)
                        }
                    }
                    if !member.protocolChips.isEmpty {
                        HStack(spacing: 4) {
                            ForEach(member.protocolChips, id: \.self) { chip in
                                CapabilityChip(chip, tint: chipColor(chip))
                            }
                        }
                    }
                }

                Spacer()

                VStack(alignment: .trailing, spacing: 3) {
                    HStack(spacing: 4) {
                        RttPillView(rttMs: member.tcpRttMs, labelPrefix: "TCP")
                        if let udp = member.udpRttMs {
                            RttPillView(rttMs: udp, labelPrefix: "UDP")
                        }
                    }
                    if let ewma = member.ewmaScoreMs {
                        Text("EWMA \(ewma) ms")
                            .font(.caption2.monospacedDigit())
                            .foregroundStyle(.purple)
                    }
                }
            }
            .padding(.horizontal, 8)
            .padding(.vertical, 6)
            .background(
                isSelected ? Color.accentColor.opacity(0.12) : Color.clear,
                in: RoundedRectangle(cornerRadius: 8)
            )
        }
        .buttonStyle(.plain)
    }

    private var proxiesSection: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("Standalone Proxies")
                .font(.headline)

            LazyVGrid(
                columns: [GridItem(.adaptive(minimum: 260), spacing: 12)],
                alignment: .leading,
                spacing: 12
            ) {
                ForEach(store.policies.proxies) { proxy in
                    VStack(alignment: .leading, spacing: 8) {
                        HStack {
                            Text(proxy.name)
                                .font(.headline)
                            Spacer()
                            CapabilityChip(proxy.kind.uppercased(), tint: chipColor(proxy.kind))
                        }

                        HStack(spacing: 4) {
                            ForEach(proxy.protocolChips, id: \.self) { chip in
                                CapabilityChip(chip, tint: chipColor(chip))
                            }
                            if let via = proxy.underlyingProxy {
                                CapabilityChip("via \(via)", tint: .indigo)
                            }
                            if !proxy.supportsUdp {
                                CapabilityChip("NO UDP", tint: .orange)
                            }
                        }

                        HStack {
                            RttPillView(rttMs: proxy.tcpRttMs, labelPrefix: "TCP")
                            if proxy.supportsUdp {
                                RttPillView(rttMs: proxy.udpRttMs, labelPrefix: "UDP")
                            }
                            Spacer()
                            HStack(spacing: 6) {
                                Button("TCP") {
                                    Task {
                                        probingPolicy = proxy.name
                                        _ = await store.testPolicyLatency(
                                            policy: proxy.name,
                                            udp: false
                                        )
                                        probingPolicy = nil
                                    }
                                }
                                .buttonStyle(.bordered)
                                .disabled(probingPolicy == proxy.name)

                                if proxy.supportsUdp {
                                    Button("UDP") {
                                        Task {
                                            probingPolicy = proxy.name
                                            _ = await store.testPolicyLatency(
                                                policy: proxy.name,
                                                udp: true
                                            )
                                            probingPolicy = nil
                                        }
                                    }
                                    .buttonStyle(.bordered)
                                    .disabled(probingPolicy == proxy.name)
                                }
                            }
                        }
                    }
                    .padding(14)
                    .background(.quaternary.opacity(0.45), in: RoundedRectangle(cornerRadius: 12))
                }
            }
        }
    }

    private func chipColor(_ chip: String) -> Color {
        switch chip.lowercased() {
        case "bauta": return .blue
        case "fec": return .teal
        case "ech": return .purple
        case "ss", "ss-2022": return .orange
        case "masque": return .indigo
        case "direct": return .green
        case "reject": return .red
        default: return chip.uppercased().hasPrefix("ML-DSA") ? .pink : .secondary
        }
    }
}
#endif
