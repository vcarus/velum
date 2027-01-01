#if os(macOS)
import SharedUI
import SwiftUI

/// Menu bar popover shell offering mode switches, emergency `LockdownHold` unlock, 5-min captive
/// portal bypass, 60-second throughput sparkline, quick policy group switcher, and utility footer
/// (V001).
public struct MenuBarPopoverView: View {
    @Bindable public var store: VelumStore
    public let onOpenDashboard: () -> Void
    @State private var expandedGroups: Set<String> = []
    @State private var copiedTelegramNotice: Bool = false

    public init(store: VelumStore, onOpenDashboard: @escaping () -> Void) {
        self.store = store
        self.onOpenDashboard = onOpenDashboard
    }

    private var visibleGroups: [ProxyGroupCard] {
        store.policies.groups.filter { !$0.hidden }
    }

    public var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            modeAndLockdownHeader
            Divider()
            liveTelemetryStrip
            Divider()
            policyGroupSelectionMenu
            Divider()
            profileAndUtilityFooter
        }
        .padding(14)
        .frame(width: 356)
        .task {
            await store.refreshOverview()
            await store.refreshPolicies()
            await store.refreshProfiles()
        }
    }

    private var modeAndLockdownHeader: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack {
                Text("Velum")
                    .font(.headline)
                Spacer()
                LockdownBadgeView(state: store.effectiveLockdownState)
            }

            if store.isInLockdownHold {
                HStack(spacing: 8) {
                    Image(systemName: "exclamationmark.triangle.fill")
                        .foregroundStyle(.white)
                    Text("Traffic Locked")
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(.white)
                    Spacer()
                    Button("Unlock") {
                        Task { await store.emergencyDisarmViaHelper() }
                    }
                    .buttonStyle(.borderedProminent)
                    .tint(.white)
                    .foregroundStyle(.red)
                    .controlSize(.small)
                }
                .padding(8)
                .background(Color.red, in: RoundedRectangle(cornerRadius: 8))
            }

            if let reloadErr = store.overview?.lastReloadError, !reloadErr.isEmpty {
                HStack(spacing: 6) {
                    Image(systemName: "exclamationmark.triangle.fill")
                        .foregroundStyle(.orange)
                    Text("Reload Failed:")
                        .font(.caption.weight(.semibold))
                    Text(reloadErr)
                        .font(.caption2.monospaced())
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                    Spacer()
                }
                .padding(6)
                .background(Color.orange.opacity(0.14), in: RoundedRectangle(cornerRadius: 8))
            }

            if case let .captivePortalBypass(remaining) = store.effectiveLockdownState {
                HStack {
                    Label("Wi-Fi Bypass (\(remaining)s)", systemImage: "wifi.exclamationmark")
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(.orange)
                    Spacer()
                    Button("End") {
                        Task { await store.setLockdown(true) }
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                }
                .padding(6)
                .background(Color.orange.opacity(0.14), in: RoundedRectangle(cornerRadius: 8))
            }

            HStack(spacing: 12) {
                Toggle(
                    "System Proxy",
                    isOn: Binding(
                        get: { store.overview?.systemProxyEnabled ?? false },
                        set: { enabled in Task { await store.setSystemProxy(enabled) } }
                    )
                )
                .toggleStyle(.switch)
                .controlSize(.small)

                Spacer()

                Toggle(
                    "Enhanced Mode",
                    isOn: Binding(
                        get: { store.overview?.enhancedModeEnabled ?? false },
                        set: { enabled in Task { await store.setEnhancedMode(enabled) } }
                    )
                )
                .toggleStyle(.switch)
                .controlSize(.small)
            }

            if store.overview?.enhancedModeEnabled == true && !isCaptiveBypassActive {
                Button {
                    Task { await store.triggerCaptiveBypass(durationSecs: 300) }
                } label: {
                    Label("Wi-Fi Login Bypass", systemImage: "wifi")
                        .frame(maxWidth: .infinity)
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
            }
        }
    }

    private var isCaptiveBypassActive: Bool {
        if case .captivePortalBypass = store.effectiveLockdownState {
            return true
        }
        return false
    }

    private var liveTelemetryStrip: some View {
        let ov = store.overview
        return VStack(alignment: .leading, spacing: 6) {
            HStack {
                Label(VelumFormatters.rate(ov?.uploadBps ?? 0), systemImage: "arrow.up")
                    .foregroundStyle(.teal)
                Spacer()
                Label(VelumFormatters.rate(ov?.downloadBps ?? 0), systemImage: "arrow.down")
                    .foregroundStyle(.blue)
            }
            .font(.caption.monospacedDigit().weight(.semibold))

            ThroughputSparklineCanvas(
                uploadSamples: ov?.sparklineUpBps ?? [],
                downloadSamples: ov?.sparklineDownBps ?? []
            )
            .frame(height: 44)

            HStack(spacing: 10) {
                Text("TCP \(ov?.activeTcpFlows ?? 0) · UDP \(ov?.activeUdpFlows ?? 0)")
                    .font(.caption2.monospacedDigit())
                    .foregroundStyle(.secondary)
                Spacer()
                if let iface = ov?.primaryInterface {
                    Text(iface)
                        .font(.caption2.monospaced())
                        .foregroundStyle(.secondary)
                }
            }
        }
    }

    private var policyGroupSelectionMenu: some View {
        VStack(alignment: .leading, spacing: 6) {
            Text("Policy Groups")
                .font(.caption.weight(.semibold))
                .foregroundStyle(.secondary)

            if visibleGroups.isEmpty {
                Text("No visible proxy groups loaded.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            } else {
                ScrollView {
                    VStack(spacing: 6) {
                        ForEach(visibleGroups) { group in
                            groupRow(group)
                        }
                    }
                }
                .frame(maxHeight: 220)
            }
        }
    }

    private func groupRow(_ group: ProxyGroupCard) -> some View {
        let isExpanded = expandedGroups.contains(group.name)
        return VStack(alignment: .leading, spacing: 4) {
            Button {
                if isExpanded {
                    expandedGroups.remove(group.name)
                } else {
                    expandedGroups.insert(group.name)
                }
            } label: {
                HStack(spacing: 6) {
                    Image(systemName: isExpanded ? "chevron.down" : "chevron.right")
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                    Text(group.name)
                        .font(.subheadline.weight(.semibold))
                    Spacer()
                    Text(group.selected ?? "--")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                    RttPillView(rttMs: group.selectedMemberRttMs)
                }
            }
            .buttonStyle(.plain)

            if isExpanded {
                VStack(alignment: .leading, spacing: 4) {
                    HStack {
                        Text(group.kind.surgeValue.uppercased())
                            .font(.caption2.monospaced())
                            .foregroundStyle(.secondary)
                        Spacer()
                        Button("Test") {
                            Task { _ = await store.testGroupLatency(group: group.name, udp: false) }
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.mini)
                    }

                    ForEach(group.members) { member in
                        let selected = group.selected == member.name
                        Button {
                            if group.kind == .select {
                                Task {
                                    await store.selectGroupMember(
                                        group: group.name,
                                        member: member.name
                                    )
                                }
                            }
                        } label: {
                            HStack(spacing: 6) {
                                Image(systemName: selected ? "checkmark.circle.fill" : "circle")
                                    .font(.caption)
                                    .foregroundStyle(selected ? Color.accentColor : Color.secondary)
                                Text(member.name)
                                    .font(.caption)
                                    .lineLimit(1)
                                if let via = member.underlyingProxy {
                                    Text("via \(via)")
                                        .font(.caption2.monospaced())
                                        .foregroundStyle(.secondary)
                                        .lineLimit(1)
                                }
                                Spacer()
                                RttPillView(rttMs: member.tcpRttMs)
                            }
                            .padding(.vertical, 2)
                        }
                        .buttonStyle(.plain)
                    }
                }
                .padding(.leading, 14)
                .padding(.top, 2)
            }
        }
        .padding(8)
        .background(.quaternary.opacity(0.4), in: RoundedRectangle(cornerRadius: 8))
    }

    private var profileAndUtilityFooter: some View {
        VStack(alignment: .leading, spacing: 8) {
            if !store.profiles.isEmpty {
                Picker(
                    "Profile",
                    selection: Binding(
                        get: { store.activeProfileName },
                        set: { name in
                            if name != store.activeProfileName {
                                Task { await store.switchProfile(name: name) }
                            }
                        }
                    )
                ) {
                    ForEach(store.profiles) { profile in
                        Text(profile.name).tag(profile.name)
                    }
                }
                .controlSize(.small)
            }

            HStack(spacing: 8) {
                Button("Reload Profile") {
                    Task { await store.reloadProfile() }
                }
                .buttonStyle(.bordered)
                .controlSize(.small)

                Button("Update Resources") {
                    Task { await store.refreshExternalResources(name: nil, fetchRemote: true) }
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
            }

            HStack(spacing: 8) {
                Button {
                    Task {
                        if store.telegramLinks == nil {
                            await store.refreshTelegramLinks(
                                regenerateSecret: false,
                                coverDomain: nil
                            )
                        }
                        if let first = store.telegramLinks?.links.first {
                            VelumClipboard.copy(first)
                            copiedTelegramNotice = true
                        }
                    }
                } label: {
                    Label(
                        copiedTelegramNotice ? "Copied tg://proxy" : "Copy Telegram Link",
                        systemImage: "paperplane"
                    )
                    .frame(maxWidth: .infinity)
                }
                .buttonStyle(.bordered)
                .controlSize(.small)

                Button {
                    onOpenDashboard()
                } label: {
                    Label("Dashboard...", systemImage: "macwindow")
                }
                .buttonStyle(.borderedProminent)
                .controlSize(.small)
                .keyboardShortcut("d", modifiers: .command)
            }
        }
    }
}
#endif
