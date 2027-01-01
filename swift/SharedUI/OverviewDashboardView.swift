#if canImport(SwiftUI)
import SwiftUI

/// Panel 2 (`Overview`): focused takeover switches (`System Proxy`, `Enhanced Mode`), fail-closed
/// `VIF Lockdown` control, and local inbound listener endpoints with one-click copy helpers (V001).
public struct OverviewDashboardView: View {
    @Bindable public var store: VelumStore
    @State private var copiedShellNotice: Bool = false
    @State private var copiedTelegramNotice: Bool = false

    public init(store: VelumStore) {
        self.store = store
    }

    private var isCaptiveBypassActive: Bool {
        if case .captivePortalBypass = store.effectiveLockdownState {
            return true
        }
        return false
    }

    public var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 22) {
                takeoverSection
                securityAndInboundsSection
            }
            .padding(20)
        }
        .task {
            await store.refreshOverview()
            if store.compiledProfile == nil {
                await store.refreshCompiledProfile()
            }
            if store.telegramLinks == nil {
                await store.refreshTelegramLinks(regenerateSecret: false, coverDomain: nil)
            }
        }
    }

    // MARK: - Section 1: Network Takeover

    private var takeoverSection: some View {
        VStack(alignment: .leading, spacing: 10) {
            sectionHeader("NETWORK TAKEOVER")
            LazyVGrid(
                columns: [
                    GridItem(.flexible(minimum: 260), spacing: 12),
                    GridItem(.flexible(minimum: 260), spacing: 12),
                ],
                spacing: 12
            ) {
                systemProxyCard
                enhancedModeCard
            }
        }
    }

    private var systemProxyCard: some View {
        let enabled = store.overview?.systemProxyEnabled ?? false
        return VStack(alignment: .leading, spacing: 14) {
            HStack {
                Label("System Proxy", systemImage: "network")
                    .font(.headline)
                Spacer()
                Toggle(
                    "System Proxy",
                    isOn: Binding(
                        get: { enabled },
                        set: { value in Task { await store.setSystemProxy(value) } }
                    )
                )
                .labelsHidden()
                .toggleStyle(.switch)
            }

            Spacer(minLength: 8)

            statusFooter(
                active: enabled,
                color: enabled ? .green : .secondary,
                text: enabled ? "Active (\(store.primaryHttpListen))" : "Disabled"
            )
        }
        .frame(maxWidth: .infinity, minHeight: 112, alignment: .topLeading)
        .velumCard()
    }

    private var enhancedModeCard: some View {
        let enabled = store.overview?.enhancedModeEnabled ?? false
        let utunSummary: String = {
            guard enabled else { return "Disabled" }
            let iface = store.overview?.utunInterface ?? "utun"
            if let mtu = store.overview?.utunMtu {
                return "Active (\(iface), MTU \(mtu))"
            }
            return "Active (\(iface))"
        }()

        return VStack(alignment: .leading, spacing: 14) {
            HStack {
                Label("Enhanced Mode", systemImage: "point.3.connected.trianglepath.dotted")
                    .font(.headline)
                Spacer()
                Toggle(
                    "Enhanced Mode",
                    isOn: Binding(
                        get: { enabled },
                        set: { value in Task { await store.setEnhancedMode(value) } }
                    )
                )
                .labelsHidden()
                .toggleStyle(.switch)
            }

            Spacer(minLength: 8)

            HStack(spacing: 8) {
                statusFooter(
                    active: enabled,
                    color: isCaptiveBypassActive ? .orange : (enabled ? .green : .secondary),
                    text: utunSummary
                )
                Spacer()
                if case let .captivePortalBypass(remaining) = store.effectiveLockdownState {
                    Button("End Bypass (\(remaining)s)") {
                        Task { await store.setLockdown(true) }
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                } else if enabled {
                    Button("Wi-Fi Bypass") {
                        Task { await store.triggerCaptiveBypass(durationSecs: 300) }
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                }
            }
        }
        .frame(maxWidth: .infinity, minHeight: 112, alignment: .topLeading)
        .velumCard()
    }

    // MARK: - Section 2: Security & Local Inbounds

    private var securityAndInboundsSection: some View {
        VStack(alignment: .leading, spacing: 10) {
            sectionHeader("SECURITY & LOCAL INBOUNDS")
            LazyVGrid(
                columns: [
                    GridItem(.flexible(minimum: 260), spacing: 12),
                    GridItem(.flexible(minimum: 260), spacing: 12),
                ],
                spacing: 12
            ) {
                vifLockdownCard
                localListenersCard
            }
        }
    }

    private var vifLockdownCard: some View {
        let state = store.effectiveLockdownState
        let isArmed: Bool = {
            switch state {
            case .armedLockdown, .lockdownHold: return true
            case .disarmed, .armedFailOpen, .captivePortalBypass: return false
            }
        }()
        let footerColor: Color = {
            switch state {
            case .armedLockdown: return .green
            case .lockdownHold: return .red
            case .armedFailOpen, .captivePortalBypass: return .orange
            case .disarmed: return .secondary
            }
        }()
        let footerText: String = {
            switch state {
            case .armedLockdown: return "Fail-closed pf com.velum armed"
            case .lockdownHold: return "Traffic locked (daemon offline)"
            case .armedFailOpen: return "DNS leak guard active (fail-open)"
            case let .captivePortalBypass(rem): return "Wi-Fi login bypass (\(rem)s remaining)"
            case .disarmed: return "Disarmed"
            }
        }()

        return VStack(alignment: .leading, spacing: 14) {
            HStack {
                Label("VIF Lockdown", systemImage: "lock.shield")
                    .font(.headline)
                Spacer()
                Toggle(
                    "VIF Lockdown",
                    isOn: Binding(
                        get: { isArmed },
                        set: { value in Task { await store.setLockdown(value) } }
                    )
                )
                .labelsHidden()
                .toggleStyle(.switch)
            }

            Spacer(minLength: 8)

            HStack(spacing: 8) {
                statusFooter(active: isArmed, color: footerColor, text: footerText)
                Spacer()
                if store.isInLockdownHold {
                    Button("Unlock") {
                        Task { await store.emergencyDisarmViaHelper() }
                    }
                    .buttonStyle(.borderedProminent)
                    .tint(.red)
                    .controlSize(.small)
                }
            }
        }
        .frame(maxWidth: .infinity, minHeight: 140, alignment: .topLeading)
        .velumCard()
    }

    private var localListenersCard: some View {
        let httpAddr = store.overview?.httpListen ?? store.compiledProfile?.general.httpListen ?? "Disabled"
        let socksAddr = store.overview?.socks5Listen ?? store.compiledProfile?.general.socks5Listen ?? "Disabled"
        let mtprotoAddr = store.telegramLinks?.listen ?? store.compiledProfile?.general.mtprotoListen ?? "Disabled"

        return VStack(alignment: .leading, spacing: 10) {
            Label("Local Listeners", systemImage: "terminal")
                .font(.headline)

            VStack(spacing: 6) {
                listenerRow(label: "HTTP", value: httpAddr)
                listenerRow(label: "SOCKS5", value: socksAddr)
                listenerRow(label: "MTProto", value: mtprotoAddr)
            }

            Spacer(minLength: 4)

            HStack(spacing: 8) {
                Button(copiedShellNotice ? "Copied Export" : "Copy Shell Export") {
                    VelumClipboard.copy(store.shellExportCommand)
                    copiedShellNotice = true
                    Task {
                        try? await Task.sleep(for: .seconds(2))
                        copiedShellNotice = false
                    }
                }
                .buttonStyle(.bordered)
                .controlSize(.small)

                if let firstLink = store.telegramLinks?.links.first {
                    Button(copiedTelegramNotice ? "Copied tg:// Link" : "Copy Telegram Link") {
                        VelumClipboard.copy(firstLink)
                        copiedTelegramNotice = true
                        Task {
                            try? await Task.sleep(for: .seconds(2))
                            copiedTelegramNotice = false
                        }
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                }
            }
        }
        .frame(maxWidth: .infinity, minHeight: 140, alignment: .topLeading)
        .velumCard()
    }

    private func listenerRow(label: String, value: String) -> some View {
        HStack {
            Text(label)
                .font(.caption.weight(.medium))
                .foregroundStyle(.secondary)
                .frame(width: 64, alignment: .leading)
            Text(value)
                .font(.caption.monospaced())
                .lineLimit(1)
                .textSelection(.enabled)
            Spacer()
        }
    }

    private func statusFooter(active: Bool, color: Color, text: String) -> some View {
        HStack(spacing: 6) {
            Circle()
                .fill(color)
                .frame(width: 7, height: 7)
            Text(text)
                .font(.caption)
                .foregroundStyle(active ? .primary : .secondary)
                .lineLimit(1)
        }
    }

    private func sectionHeader(_ title: String) -> some View {
        Text(title)
            .font(.system(size: 11, weight: .semibold))
            .foregroundStyle(.secondary)
    }
}
#endif
