import Foundation
#if canImport(SwiftUI)
import SwiftUI
#endif
#if os(macOS)
import AppKit
#elseif os(iOS)
import UIKit
#endif

/// Human-readable formatting utilities for throughput, byte counts, durations, and RTT pills.
public enum VelumFormatters {
    /// Formats bytes per second into compact `B/s`, `KB/s`, `MB/s`, or `GB/s` strings.
    public static func rate(_ bytesPerSecond: UInt64) -> String {
        "\(bytes(bytesPerSecond))/s"
    }

    /// Compact integer-preferred throughput string for tight menu bar status indicators.
    public static func compactRate(_ bytesPerSecond: UInt64) -> String {
        let value = Double(bytesPerSecond)
        switch bytesPerSecond {
        case ..<1_024:
            return "\(bytesPerSecond) B/s"
        case ..<1_048_576:
            return String(format: "%.0f KB/s", value / 1_024.0)
        case ..<1_073_741_824:
            return String(format: "%.1f MB/s", value / 1_048_576.0)
        default:
            return String(format: "%.1f GB/s", value / 1_073_741_824.0)
        }
    }

    /// Formats cumulative byte counts with binary 1024 units.
    public static func bytes(_ count: UInt64) -> String {
        let value = Double(count)
        switch count {
        case ..<1_024:
            return "\(count) B"
        case ..<1_048_576:
            return String(format: "%.1f KB", value / 1_024.0)
        case ..<1_073_741_824:
            return String(format: "%.2f MB", value / 1_048_576.0)
        default:
            return String(format: "%.2f GB", value / 1_073_741_824.0)
        }
    }

    /// Formats uptime seconds into `Xd Yh`, `Xh Ym`, or `Xm Ys`.
    public static func duration(_ seconds: UInt64) -> String {
        let days = seconds / 86_400
        let hours = (seconds % 86_400) / 3_600
        let minutes = (seconds % 3_600) / 60
        let secs = seconds % 60
        if days > 0 {
            return "\(days)d \(hours)h"
        }
        if hours > 0 {
            return "\(hours)h \(minutes)m"
        }
        if minutes > 0 {
            return "\(minutes)m \(secs)s"
        }
        return "\(secs)s"
    }

    /// Formats Unix epoch seconds into a short local timestamp.
    public static func unixSeconds(_ secs: UInt64?) -> String {
        guard let secs else { return "Never" }
        let date = Date(timeIntervalSince1970: TimeInterval(secs))
        return date.formatted(date: .abbreviated, time: .shortened)
    }

    /// Formats Unix epoch seconds into local 24-hour wall-clock `HH:mm:ss` for waveform readouts.
    public static func wallClockSeconds(
        _ secs: UInt64,
        timeZone: TimeZone = .current
    ) -> String {
        var calendar = Calendar(identifier: .gregorian)
        calendar.timeZone = timeZone
        let date = Date(timeIntervalSince1970: TimeInterval(secs))
        let comps = calendar.dateComponents([.hour, .minute, .second], from: date)
        return String(
            format: "%02d:%02d:%02d",
            comps.hour ?? 0,
            comps.minute ?? 0,
            comps.second ?? 0
        )
    }

    /// Formats Unix epoch milliseconds into `HH:mm:ss.SSS` for log rows.
    public static func logTimestamp(_ millis: UInt64) -> String {
        let date = Date(timeIntervalSince1970: TimeInterval(millis) / 1000.0)
        return date.formatted(
            .dateTime
                .hour(.twoDigits(amPM: .omitted))
                .minute(.twoDigits)
                .second(.twoDigits)
                .secondFraction(.fractional(3))
        )
    }
}

/// Deterministic `Subscription-Userinfo` quota and UTC expiration formatter shared by
/// `RulesDashboardView` and unit tests (`V009`).
public enum VelumSubscriptionFormatter {
    public enum ExpiryUrgency: Equatable, Sendable {
        case normal
        case expiringSoon
        case expired
    }

    public struct ExpiryDisplay: Equatable, Sendable {
        public let text: String
        public let urgency: ExpiryUrgency

        public init(text: String, urgency: ExpiryUrgency) {
            self.text = text
            self.urgency = urgency
        }
    }

    /// Formats consumed and total bytes, falling back to separate upload/download counts when
    /// `totalBytes` is omitted by the provider (`V009`).
    public static func quotaSummary(for usage: SubscriptionUsage) -> String {
        if let total = usage.totalBytes, let used = usage.usedBytes {
            return "\(VelumFormatters.bytes(used)) / \(VelumFormatters.bytes(total))"
        }
        if usage.uploadBytes != nil || usage.downloadBytes != nil {
            let up = VelumFormatters.bytes(usage.uploadBytes ?? 0)
            let down = VelumFormatters.bytes(usage.downloadBytes ?? 0)
            return "Up \(up) · Down \(down)"
        }
        if let total = usage.totalBytes {
            return "0 B / \(VelumFormatters.bytes(total))"
        }
        return "--"
    }

    /// Formats `expireUnixSecs` as UTC `"Exp YYYY-MM-DD"` with 7-day warning and expiration states.
    public static func expirySummary(
        expireUnixSecs: UInt64?,
        nowUnixSecs: UInt64 = UInt64(max(Date().timeIntervalSince1970, 0))
    ) -> ExpiryDisplay? {
        guard let expireUnixSecs, expireUnixSecs > 0 else { return nil }
        var calendar = Calendar(identifier: .gregorian)
        calendar.timeZone = TimeZone(secondsFromGMT: 0) ?? .gmt
        let date = Date(timeIntervalSince1970: TimeInterval(expireUnixSecs))
        let comps = calendar.dateComponents([.year, .month, .day], from: date)
        let year = comps.year ?? 1970
        let month = comps.month ?? 1
        let day = comps.day ?? 1
        let text = String(format: "Exp %04d-%02d-%02d", year, month, day)

        let urgency: ExpiryUrgency
        if expireUnixSecs <= nowUnixSecs {
            urgency = .expired
        } else if expireUnixSecs - nowUnixSecs <= 7 * 86_400 {
            urgency = .expiringSoon
        } else {
            urgency = .normal
        }
        return ExpiryDisplay(text: text, urgency: urgency)
    }
}

/// Pure Swift IP literal classifier avoiding `inet_pton` pointer casts while covering IPv4, IPv6,
/// and domain targets for rule creation context menus and inspector shortcuts (`V008`, `V011`).
public enum HostLiteralClassifier: Equatable, Sendable {
    case domain
    case ipv4
    case ipv6

    public static func classify(_ rawHost: String) -> HostLiteralClassifier {
        let host = rawHost.trimmingCharacters(in: .whitespacesAndNewlines)
        if host.contains(":") {
            return .ipv6
        }
        let parts = host.split(separator: ".", omittingEmptySubsequences: false)
        if parts.count == 4, parts.allSatisfy({ UInt8($0) != nil }) {
            return .ipv4
        }
        return .domain
    }

    public static func suggestedSuffix(for rawHost: String) -> String {
        let trimmed = rawHost
            .trimmingCharacters(in: .whitespacesAndNewlines)
            .trimmingCharacters(in: CharacterSet(charactersIn: "."))
        let labels = trimmed.split(separator: ".")
        guard labels.count >= 2 else { return trimmed }
        let last = labels[labels.count - 1].lowercased()
        let secondLast = labels[labels.count - 2].lowercased()
        let multiPartSlds: Set<String> = ["co", "com", "net", "org", "gov", "edu", "ac"]
        if labels.count >= 3, last.count == 2, multiPartSlds.contains(secondLast) {
            return labels.suffix(3).joined(separator: ".")
        }
        return labels.suffix(2).joined(separator: ".")
    }

    /// Builds a smart `RuleCreationSeed` for `host`, suggesting `IP-CIDR`/`IP-CIDR6` for IP
    /// literals and a clean registrable `DOMAIN-SUFFIX` (e.g. `dropboxapi.com` for
    /// `api.dropboxapi.com`) for hostnames (`V011`).
    public static func suggestedDomainRuleSeed(
        host rawHost: String,
        suggestedPolicy: String = "DIRECT",
        processName: String? = nil,
        temporary: Bool = false
    ) -> RuleCreationSeed {
        let host = rawHost.trimmingCharacters(in: .whitespacesAndNewlines)
        switch classify(host) {
        case .ipv4:
            return RuleCreationSeed(
                kind: .ipCidr,
                pattern: "\(host)/32",
                suggestedPolicy: suggestedPolicy,
                noResolve: true,
                temporary: temporary,
                contextHost: nil,
                contextProcessName: processName
            )
        case .ipv6:
            return RuleCreationSeed(
                kind: .ipCidr6,
                pattern: "\(host)/128",
                suggestedPolicy: suggestedPolicy,
                noResolve: true,
                temporary: temporary,
                contextHost: nil,
                contextProcessName: processName
            )
        case .domain:
            return RuleCreationSeed(
                kind: .domainSuffix,
                pattern: suggestedSuffix(for: host),
                suggestedPolicy: suggestedPolicy,
                noResolve: false,
                temporary: temporary,
                contextHost: host,
                contextProcessName: processName
            )
        }
    }
}

/// Cross-platform clipboard helper for copying `tg://proxy` links and diagnostics JSON.
public enum VelumClipboard {
    public static func copy(_ text: String) {
        #if os(macOS)
        let pasteboard = NSPasteboard.general
        pasteboard.clearContents()
        pasteboard.setString(text, forType: .string)
        #elseif os(iOS)
        UIPasteboard.general.string = text
        #else
        _ = text
        #endif
    }
}

#if canImport(SwiftUI)
/// Color-coded latency badge shared across Menu Bar Popover, Policies Grid, and Overview cards.
public struct RttPillView: View {
    public let rttMs: UInt64?
    public let labelPrefix: String?

    public init(rttMs: UInt64?, labelPrefix: String? = nil) {
        self.rttMs = rttMs
        self.labelPrefix = labelPrefix
    }

    private var tintColor: Color {
        guard let rttMs else { return .secondary }
        if rttMs < 80 { return .green }
        if rttMs < 200 { return .orange }
        return .red
    }

    private var text: String {
        let value = rttMs.map { "\($0) ms" } ?? "--"
        if let labelPrefix, !labelPrefix.isEmpty {
            return "\(labelPrefix) \(value)"
        }
        return value
    }

    public var body: some View {
        Text(text)
            .font(.caption.monospacedDigit())
            .lineLimit(1)
            .fixedSize(horizontal: true, vertical: false)
            .padding(.horizontal, 7)
            .padding(.vertical, 2)
            .background(tintColor.opacity(0.15), in: Capsule())
            .foregroundStyle(tintColor)
    }
}

/// Dual-series 60-second upload/download throughput `Canvas` sparkline shared by the Menu Bar
/// Popover and Overview Dashboard (V001).
public struct ThroughputSparklineCanvas: View {
    public let uploadSamples: [UInt64]
    public let downloadSamples: [UInt64]

    public init(uploadSamples: [UInt64], downloadSamples: [UInt64]) {
        self.uploadSamples = uploadSamples
        self.downloadSamples = downloadSamples
    }

    public var body: some View {
        Canvas { context, size in
            guard size.width > 4, size.height > 4 else { return }

            let maxSample = max(
                uploadSamples.max() ?? 0,
                downloadSamples.max() ?? 0,
                1
            )

            // Draw subtle horizontal reference gridlines at 25%, 50%, and 75%.
            for fraction in [0.25, 0.5, 0.75] {
                let y = size.height * fraction
                var gridPath = Path()
                gridPath.move(to: CGPoint(x: 0, y: y))
                gridPath.addLine(to: CGPoint(x: size.width, y: y))
                context.stroke(
                    gridPath,
                    with: .color(.secondary.opacity(0.16)),
                    lineWidth: 0.75
                )
            }

            drawSeries(
                samples: downloadSamples,
                maxSample: maxSample,
                size: size,
                color: .blue,
                fillOpacity: 0.18,
                in: &context
            )
            drawSeries(
                samples: uploadSamples,
                maxSample: maxSample,
                size: size,
                color: .teal,
                fillOpacity: 0.12,
                in: &context
            )
        }
    }

    private func drawSeries(
        samples: [UInt64],
        maxSample: UInt64,
        size: CGSize,
        color: Color,
        fillOpacity: Double,
        in context: inout GraphicsContext
    ) {
        guard !samples.isEmpty else { return }
        let count = samples.count
        let stepX = count > 1 ? size.width / CGFloat(count - 1) : size.width
        let topPad: CGFloat = 3
        let usableHeight = max(size.height - topPad - 2, 1)

        var linePath = Path()
        var fillPath = Path()

        for (idx, value) in samples.enumerated() {
            let x = count > 1 ? CGFloat(idx) * stepX : size.width
            let ratio = CGFloat(Double(value) / Double(maxSample))
            let y = size.height - 2 - (ratio * usableHeight)
            let point = CGPoint(x: x, y: y)
            if idx == 0 {
                linePath.move(to: point)
                fillPath.move(to: CGPoint(x: x, y: size.height))
                fillPath.addLine(to: point)
            } else {
                linePath.addLine(to: point)
                fillPath.addLine(to: point)
            }
        }

        if count == 1 {
            let only = samples[0]
            let ratio = CGFloat(Double(only) / Double(maxSample))
            let y = size.height - 2 - (ratio * usableHeight)
            linePath.move(to: CGPoint(x: 0, y: y))
            linePath.addLine(to: CGPoint(x: size.width, y: y))
            fillPath = Path()
            fillPath.move(to: CGPoint(x: 0, y: size.height))
            fillPath.addLine(to: CGPoint(x: 0, y: y))
            fillPath.addLine(to: CGPoint(x: size.width, y: y))
            fillPath.addLine(to: CGPoint(x: size.width, y: size.height))
            fillPath.closeSubpath()
        } else {
            fillPath.addLine(to: CGPoint(x: size.width, y: size.height))
            fillPath.closeSubpath()
        }

        context.fill(fillPath, with: .color(color.opacity(fillOpacity)))
        context.stroke(linePath, with: .color(color), lineWidth: 1.75)
    }
}

/// Clean single-series smooth area+stroke `Canvas` sparkline for dedicated Upload / Download cards.
public struct SingleSeriesSparklineCanvas: View {
    public let samples: [UInt64]
    public let color: Color

    public init(samples: [UInt64], color: Color) {
        self.samples = samples
        self.color = color
    }

    public var body: some View {
        Canvas { context, size in
            guard size.width > 4, size.height > 4 else { return }
            let maxSample = max(samples.max() ?? 0, 1)

            // Subtle baseline and mid-line guide.
            for fraction in [0.5, 1.0] {
                let y = size.height * fraction - (fraction == 1.0 ? 0.5 : 0)
                var grid = Path()
                grid.move(to: CGPoint(x: 0, y: y))
                grid.addLine(to: CGPoint(x: size.width, y: y))
                context.stroke(grid, with: .color(.secondary.opacity(0.12)), lineWidth: 0.5)
            }

            guard !samples.isEmpty else { return }
            let count = samples.count
            let topPad: CGFloat = 4
            let usableHeight = max(size.height - topPad - 1, 1)
            let points: [CGPoint] = samples.enumerated().map { idx, val in
                let x = count > 1 ? CGFloat(idx) * (size.width / CGFloat(count - 1)) : size.width
                let ratio = CGFloat(Double(val) / Double(maxSample))
                let y = size.height - 1 - (ratio * usableHeight)
                return CGPoint(x: x, y: y)
            }

            var linePath = Path()
            var fillPath = Path()
            if points.count == 1 {
                let y = points[0].y
                linePath.move(to: CGPoint(x: 0, y: y))
                linePath.addLine(to: CGPoint(x: size.width, y: y))
                fillPath.move(to: CGPoint(x: 0, y: size.height))
                fillPath.addLine(to: CGPoint(x: 0, y: y))
                fillPath.addLine(to: CGPoint(x: size.width, y: y))
                fillPath.addLine(to: CGPoint(x: size.width, y: size.height))
                fillPath.closeSubpath()
            } else {
                linePath.move(to: points[0])
                fillPath.move(to: CGPoint(x: points[0].x, y: size.height))
                fillPath.addLine(to: points[0])
                for i in 1..<points.count {
                    let prev = points[i - 1]
                    let curr = points[i]
                    let midX = (prev.x + curr.x) * 0.5
                    let ctrl1 = CGPoint(x: midX, y: prev.y)
                    let ctrl2 = CGPoint(x: midX, y: curr.y)
                    linePath.addCurve(to: curr, control1: ctrl1, control2: ctrl2)
                    fillPath.addCurve(to: curr, control1: ctrl1, control2: ctrl2)
                }
                fillPath.addLine(to: CGPoint(x: size.width, y: size.height))
                fillPath.closeSubpath()
            }

            let gradient = Gradient(colors: [color.opacity(0.24), color.opacity(0.02)])
            context.fill(
                fillPath,
                with: .linearGradient(
                    gradient,
                    startPoint: CGPoint(x: 0, y: 0),
                    endPoint: CGPoint(x: 0, y: size.height)
                )
            )
            context.stroke(linePath, with: .color(color), lineWidth: 1.5)
        }
    }
}

/// Shared clean card surface modifier delegating to `VelumPaneModifier` (`V008`).
public struct VelumCardModifier: ViewModifier {
    public let cornerRadius: CGFloat
    public let padding: CGFloat

    public init(cornerRadius: CGFloat = 10, padding: CGFloat = 14) {
        self.cornerRadius = cornerRadius
        self.padding = padding
    }

    public func body(content: Content) -> some View {
        content.velumPane(cornerRadius: cornerRadius, padding: padding)
    }
}

extension View {
    public func velumCard(cornerRadius: CGFloat = 10, padding: CGFloat = 14) -> some View {
        modifier(VelumCardModifier(cornerRadius: cornerRadius, padding: padding))
    }
}

/// Compact RTT color helper aligned with `VelumLatencyClassifier` two-domain thresholds (`V008`).
public enum VelumLatencyStyle {
    public static func color(
        for rttMs: UInt64?,
        failed: Bool = false,
        inCooldown: Bool = false,
        domain: VelumLatencyClassifier.Domain = .defaultProxy
    ) -> Color {
        let state = VelumLatencyClassifier.classify(
            rttMs: rttMs,
            failed: failed,
            inCooldown: inCooldown,
            domain: domain
        )
        guard let fill = VelumLatencyClassifier.fill(for: state) else {
            return .secondary
        }
        return fill.swiftUIColor
    }
}

/// Compact pill chip for protocol capabilities (`bauta`, `FEC`, `ECH`, `ML-DSA`, `SS-2022`).
public struct CapabilityChip: View {
    public let text: String
    public let tint: Color

    public init(_ text: String, tint: Color = .accentColor) {
        self.text = text
        self.tint = tint
    }

    public var body: some View {
        Text(text)
            .font(.caption2.weight(.medium))
            .lineLimit(1)
            .fixedSize(horizontal: true, vertical: false)
            .padding(.horizontal, 6)
            .padding(.vertical, 2)
            .background(tint.opacity(0.14), in: Capsule())
            .foregroundStyle(tint)
    }
}

/// Prominent single-line lockdown status pill shared by Menu Bar Popover and Dashboard headers
/// (`V008`, `V011`).
public struct LockdownBadgeView: View {
    public let state: LockdownState

    public init(state: LockdownState) {
        self.state = state
    }

    public static func compactLabel(for state: LockdownState) -> String {
        switch state {
        case .disarmed:
            return "Disarmed"
        case .armedLockdown:
            return "Lockdown"
        case .lockdownHold:
            return "Traffic Locked"
        case .armedFailOpen:
            return "Fail-Open"
        case let .captivePortalBypass(remainingSecs):
            return "Bypass \(remainingSecs)s"
        }
    }

    private var tint: Color {
        switch state {
        case .disarmed: return .secondary
        case .armedLockdown: return .green
        case .lockdownHold: return .red
        case .armedFailOpen: return .orange
        case .captivePortalBypass: return .yellow
        }
    }

    private var symbolName: String {
        switch state {
        case .disarmed: return "shield.slash"
        case .armedLockdown: return "lock.shield.fill"
        case .lockdownHold: return "exclamationmark.shield.fill"
        case .armedFailOpen: return "shield.lefthalf.filled"
        case .captivePortalBypass: return "wifi.exclamationmark"
        }
    }

    public var body: some View {
        Label(Self.compactLabel(for: state), systemImage: symbolName)
            .font(.system(size: 11, weight: .semibold))
            .lineLimit(1)
            .fixedSize(horizontal: true, vertical: false)
            .padding(.horizontal, 7)
            .padding(.vertical, 2.5)
            .background(tint.opacity(0.16), in: Capsule())
            .foregroundStyle(tint)
            #if !os(tvOS)
            .help(state.displayLabel)
            #endif
    }
}
#endif
