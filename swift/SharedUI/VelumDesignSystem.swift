import Foundation
#if canImport(SwiftUI)
import SwiftUI
#endif
#if os(macOS)
import AppKit
#endif

// MARK: - 0. Apple HIG Spatial Grid & Menu Geometry Tokens (V011)

/// Canonical macOS Apple HIG 4-pt spatial grid, continuous corner radii, and status bar menu
/// geometry tokens shared across `SharedUI` and `VelumMac` (`V011`).
public enum VelumHIG {
    public static let spacingXS: CGFloat = 4
    public static let spacingSM: CGFloat = 8
    public static let spacingMD: CGFloat = 12
    public static let spacingLG: CGFloat = 16
    public static let spacingXL: CGFloat = 20
    public static let controlRadius: CGFloat = 6
    public static let wellRadius: CGFloat = 8
    public static let cardRadius: CGFloat = 10
    public static let menuWidth: CGFloat = 284
    public static let menuRowHeight: CGFloat = 22
    public static let menuLeftAxis: CGFloat = 24
}

// MARK: - 1. Two-Domain Latency Classifier & Solid Pill Palette (V008)

/// Pure latency classifier distinguishing overlay proxy HTTP benchmarks (`< 200 / 500 ms` default)
/// from first-hop underlay `Connectivity Quality` (`< 30 / 100 ms`), with explicit `Untested`,
/// `Probing`, `Measured`, and `Failed` states (`V008`).
public enum VelumLatencyClassifier {
    public enum Domain: Equatable, Sendable {
        case proxyBenchmark(goodMs: UInt64, warnMs: UInt64)
        case connectivityQuality

        public static var defaultProxy: Domain {
            .proxyBenchmark(
                goodMs: VelumPreferences.defaultProxyGoodRttMs,
                warnMs: VelumPreferences.defaultProxyWarnRttMs
            )
        }
    }

    public enum Tier: Equatable, Sendable {
        case good
        case warn
        case critical
    }

    public enum BadgeState: Equatable, Sendable {
        case untested
        case probing
        case measured(ms: UInt64, tier: Tier)
        case failed
    }

    public struct SrgbColor: Equatable, Sendable {
        public let red: Double
        public let green: Double
        public let blue: Double

        public init(red: Double, green: Double, blue: Double) {
            self.red = red
            self.green = green
            self.blue = blue
        }
    }

    /// High-contrast white-text pill palette verified for legibility under Light and Dark Aqua.
    public static let goodFill = SrgbColor(red: 0.35, green: 0.74, blue: 0.14)
    public static let warnFill = SrgbColor(red: 0.94, green: 0.60, blue: 0.08)
    public static let criticalFill = SrgbColor(red: 0.84, green: 0.07, blue: 0.12)
    public static let probingFill = SrgbColor(red: 0.50, green: 0.52, blue: 0.56)

    public static func classify(
        rttMs: UInt64?,
        failed: Bool = false,
        inCooldown: Bool = false,
        isProbing: Bool = false,
        domain: Domain = .defaultProxy
    ) -> BadgeState {
        if isProbing {
            return .probing
        }
        if failed || inCooldown {
            return .failed
        }
        guard let rttMs else {
            return .untested
        }
        let (goodBound, warnBound): (UInt64, UInt64) = {
            switch domain {
            case let .proxyBenchmark(goodMs, warnMs):
                let g = max(goodMs, 1)
                let w = max(warnMs, g + 1)
                return (g, w)
            case .connectivityQuality:
                return (
                    VelumPreferences.connectivityGoodRttMs,
                    VelumPreferences.connectivityWarnRttMs
                )
            }
        }()
        let tier: Tier
        if rttMs < goodBound {
            tier = .good
        } else if rttMs < warnBound {
            tier = .warn
        } else {
            tier = .critical
        }
        return .measured(ms: rttMs, tier: tier)
    }

    /// Formats the pill text, returning `nil` for `.untested` so tray submenus remain blank.
    public static func formattedText(for state: BadgeState) -> String? {
        switch state {
        case .untested:
            return nil
        case .probing:
            return "..."
        case .failed:
            return "Failed"
        case let .measured(ms, _):
            if ms >= 10_000 {
                return "\(ms / 1_000) s"
            }
            return "\(ms) ms"
        }
    }

    public static func fill(for state: BadgeState) -> SrgbColor? {
        switch state {
        case .untested:
            return nil
        case .probing:
            return probingFill
        case .failed:
            return criticalFill
        case let .measured(_, tier):
            switch tier {
            case .good: return goodFill
            case .warn: return warnFill
            case .critical: return criticalFill
            }
        }
    }
}

// MARK: - 2. Fritsch-Carlson Monotone Cubic Hermite Spline Math (V008)

/// Shape-preserving monotone cubic Hermite spline interpolator (`Fritsch-Carlson`, SIAM J. Numer.
/// Anal. 17(2), 1980) converting discrete throughput samples into cubic Bezier segments that never
/// overshoot below zero or above local extrema (`V008`).
public enum MonotoneWaveformMath {
    public struct CubicBezierSegment: Equatable, Sendable {
        public let p0: CGPoint
        public let c1: CGPoint
        public let c2: CGPoint
        public let p1: CGPoint

        public init(p0: CGPoint, c1: CGPoint, c2: CGPoint, p1: CGPoint) {
            self.p0 = p0
            self.c1 = c1
            self.c2 = c2
            self.p1 = p1
        }
    }

    public static func segments(for points: [CGPoint]) -> [CubicBezierSegment] {
        let n = points.count
        guard n >= 2 else { return [] }
        if n == 2 {
            let p0 = points[0]
            let p1 = points[1]
            let dx = (p1.x - p0.x) / 3.0
            let dy = (p1.y - p0.y) / 3.0
            return [
                CubicBezierSegment(
                    p0: p0,
                    c1: CGPoint(x: p0.x + dx, y: p0.y + dy),
                    c2: CGPoint(x: p1.x - dx, y: p1.y - dy),
                    p1: p1
                )
            ]
        }

        var dx = [CGFloat](repeating: 0, count: n - 1)
        var secants = [CGFloat](repeating: 0, count: n - 1)
        for k in 0..<(n - 1) {
            let h = points[k + 1].x - points[k].x
            dx[k] = h
            secants[k] = abs(h) > 1e-6 ? (points[k + 1].y - points[k].y) / h : 0
        }

        var tangents = [CGFloat](repeating: 0, count: n)
        tangents[0] = secants[0]
        tangents[n - 1] = secants[n - 2]
        for k in 1..<(n - 1) {
            let d0 = secants[k - 1]
            let d1 = secants[k]
            if d0 * d1 <= 0 {
                tangents[k] = 0
            } else {
                let h0 = dx[k - 1]
                let h1 = dx[k]
                let w1 = 2.0 * h1 + h0
                let w2 = h1 + 2.0 * h0
                tangents[k] = (w1 + w2) / ((w1 / d0) + (w2 / d1))
            }
        }

        // Enforce Fritsch-Carlson alpha^2 + beta^2 <= 9 monotonicity circle on each sub-interval.
        for k in 0..<(n - 1) {
            let d = secants[k]
            if abs(d) <= 1e-9 {
                tangents[k] = 0
                tangents[k + 1] = 0
            } else {
                let alpha = tangents[k] / d
                let beta = tangents[k + 1] / d
                let normSq = alpha * alpha + beta * beta
                if normSq > 9.0 {
                    let tau = 3.0 / sqrt(normSq)
                    tangents[k] = tau * alpha * d
                    tangents[k + 1] = tau * beta * d
                }
            }
        }

        var result: [CubicBezierSegment] = []
        result.reserveCapacity(n - 1)
        for k in 0..<(n - 1) {
            let p0 = points[k]
            let p1 = points[k + 1]
            let h = dx[k] / 3.0
            let c1 = CGPoint(x: p0.x + h, y: p0.y + tangents[k] * h)
            let c2 = CGPoint(x: p1.x - h, y: p1.y - tangents[k + 1] * h)
            result.append(CubicBezierSegment(p0: p0, c1: c1, c2: c2, p1: p1))
        }
        return result
    }

    /// Rounds raw max throughput up to a clean binary-friendly Y-axis ceiling (`>= 4 KiB/s`).
    public static func niceAxisPeak(for maxBps: UInt64) -> UInt64 {
        let floorPeak: UInt64 = 4_096
        guard maxBps > floorPeak else { return floorPeak }
        let units: [UInt64] = [
            1_024,
            1_048_576,
            1_073_741_824,
        ]
        var baseUnit: UInt64 = 1_024
        for u in units where maxBps >= u {
            baseUnit = u
        }
        let scaled = Double(maxBps) / Double(baseUnit)
        let steps: [Double] = [1, 2, 4, 5, 8, 10, 16, 20, 25, 32, 50, 64, 100, 128, 200, 250, 500, 1024]
        for s in steps where s >= scaled {
            return UInt64(s * Double(baseUnit))
        }
        return maxBps
    }

    /// Computes the exact Unix timestamp in seconds for sample `index` out of `count` samples
    /// ending at `latestUnixSecs`.
    public static func sampleUnixSecs(
        index: Int,
        count: Int,
        latestUnixSecs: UInt64
    ) -> UInt64 {
        let secsAgo = UInt64(max(count - 1 - index, 0))
        return latestUnixSecs >= secsAgo ? (latestUnixSecs - secsAgo) : 0
    }

    /// Computes the monotonic sequence number for sample `index` out of `count` samples ending at
    /// `latestSampleSeq`.
    public static func sampleSeq(
        index: Int,
        count: Int,
        latestSampleSeq: UInt64
    ) -> UInt64 {
        let offset = UInt64(max(count - 1 - index, 0))
        return latestSampleSeq >= offset ? (latestSampleSeq - offset) : 0
    }

    /// Resolves the current array index of `pinnedSeq` inside a sliding window of `count` samples
    /// ending at `latestSampleSeq`, returning `nil` once the pinned sample scrolls past the left
    /// edge (`index < 0`) or is out of bounds.
    public static func pinnedIndex(
        pinnedSeq: UInt64,
        latestSampleSeq: UInt64,
        count: Int
    ) -> Int? {
        guard count > 0, latestSampleSeq >= pinnedSeq else { return nil }
        let delta = latestSampleSeq - pinnedSeq
        guard delta < UInt64(count) else { return nil }
        let idx = (count - 1) - Int(delta)
        return (0..<count).contains(idx) ? idx : nil
    }
}

// MARK: - 3. Shared Compiled Rule Row Model for Cross-Platform & AppKit Tables

/// Flattened rule row shared between `RulesDashboardView` and `MacRulesTableView` (`V008`).
public struct CompiledRuleTableRow: Identifiable, Equatable, Sendable {
    public let id: String
    public let compiledIndex: Int
    public let orderNumber: Int
    public let typeLabel: String
    public let matchLabel: String
    public let policy: String
    public let optionsLabel: String
    public let hits: UInt64
    public let enabled: Bool
    public let isModuleRule: Bool
    public let sourceLabel: String
    public let parsed: ParsedRuleLine

    public init(
        id: String,
        compiledIndex: Int,
        orderNumber: Int,
        typeLabel: String,
        matchLabel: String,
        policy: String,
        optionsLabel: String,
        hits: UInt64,
        enabled: Bool,
        isModuleRule: Bool,
        sourceLabel: String,
        parsed: ParsedRuleLine
    ) {
        self.id = id
        self.compiledIndex = compiledIndex
        self.orderNumber = orderNumber
        self.typeLabel = typeLabel
        self.matchLabel = matchLabel
        self.policy = policy
        self.optionsLabel = optionsLabel
        self.hits = hits
        self.enabled = enabled
        self.isModuleRule = isModuleRule
        self.sourceLabel = sourceLabel
        self.parsed = parsed
    }
}

/// Pure 4-stage per-flow timing waterfall (`DNS`, `Rule`, `Dial`, `TTFB`) normalizing microsecond
/// phase durations into proportional horizontal bar segments with a minimum visible floor (`V009`).
public struct VelumTimingWaterfall: Equatable, Sendable {
    public enum StageKind: String, CaseIterable, Equatable, Sendable {
        case dns
        case rule
        case dial
        case ttfb

        public var displayLabel: String {
            switch self {
            case .dns: return "DNS"
            case .rule: return "Rule"
            case .dial: return "Dial"
            case .ttfb: return "TTFB"
            }
        }
    }

    public struct Segment: Equatable, Sendable, Identifiable {
        public let kind: StageKind
        public let micros: UInt64
        public let fraction: Double
        public let formattedDuration: String

        public var id: String { kind.rawValue }

        public init(
            kind: StageKind,
            micros: UInt64,
            fraction: Double,
            formattedDuration: String
        ) {
            self.kind = kind
            self.micros = micros
            self.fraction = fraction
            self.formattedDuration = formattedDuration
        }
    }

    public let segments: [Segment]
    public let totalMicros: UInt64

    /// Builds normalized segments when at least one timing stage is present; returns `nil` when
    /// all four stages are `nil`.
    public init?(
        dnsResolveMs: UInt64?,
        evalMicros: UInt64?,
        handshakeMs: UInt64?,
        firstByteMs: UInt64?
    ) {
        var rawStages: [(StageKind, UInt64)] = []
        if let dnsResolveMs {
            rawStages.append((.dns, dnsResolveMs &* 1_000))
        }
        if let evalMicros {
            rawStages.append((.rule, evalMicros))
        }
        if let handshakeMs {
            rawStages.append((.dial, handshakeMs &* 1_000))
        }
        if let firstByteMs {
            rawStages.append((.ttfb, firstByteMs &* 1_000))
        }
        guard !rawStages.isEmpty else { return nil }

        let total = rawStages.reduce(UInt64(0)) { $0 &+ $1.1 }
        self.totalMicros = total

        let rawFractions: [Double]
        if total == 0 {
            let equal = 1.0 / Double(rawStages.count)
            rawFractions = Array(repeating: equal, count: rawStages.count)
        } else {
            // Apply a small visible floor so sub-millisecond Rule evaluation stays legible next to
            // multi-millisecond Dial or TTFB phases, then re-normalize to sum to 1.0.
            let minFloor = 0.04
            let floored = rawStages.map { max(Double($0.1) / Double(total), minFloor) }
            let sum = floored.reduce(0.0, +)
            rawFractions = sum > 0 ? floored.map { $0 / sum } : floored
        }

        self.segments = zip(rawStages, rawFractions).map { stage, frac in
            Segment(
                kind: stage.0,
                micros: stage.1,
                fraction: frac,
                formattedDuration: Self.formatDuration(micros: stage.1, kind: stage.0)
            )
        }
    }

    public static func formatDuration(micros: UInt64, kind: StageKind) -> String {
        if kind == .rule {
            if micros < 1_000 {
                return "\(micros) us"
            }
            return String(format: "%.1f ms", Double(micros) / 1_000.0)
        }
        if micros > 0 && micros < 1_000 {
            return "\(micros) us"
        }
        return "\(micros / 1_000) ms"
    }
}

#if canImport(SwiftUI)

// MARK: - 4. Platform Bridge Hooks (AppKit Icons, NSTableView, NSTextView, SMAppService)

/// Portable Launch-at-Login registration status mirroring `ServiceManagement.SMAppService.Status`
/// without linking `ServiceManagement` into iOS or tvOS `SharedUI` (`V009`).
public enum VelumLaunchAtLoginStatus: String, Sendable, Equatable {
    case notRegistered
    case enabled
    case requiresApproval
    case notFound
    case unsupported
}

/// Runtime injection registry allowing `VelumMac` to supply native AppKit `NSWorkspace` icons,
/// `NSTableView` high-density tables, `NSTextView` `.conf` editing, and `SMAppService.mainApp`
/// Launch-at-Login controls without linking AppKit into portable `SharedUI` (`V008`, `V009`).
@MainActor
public enum VelumPlatformBridge {
    public static var processIconViewBuilder: ((String?, String?, CGFloat) -> AnyView)?
    public static var revealProcessInFinder: ((String) -> Void)?
    public static var revealFileInFinder: ((String) -> Void)?
    public static var requestsTableBuilder:
        ((VelumStore, VelumNavigationState, [ConnectionSnapshot]) -> AnyView)?
    public static var rulesTableBuilder:
        ((VelumStore, VelumNavigationState, [CompiledRuleTableRow]) -> AnyView)?
    public static var logsTableBuilder: ((VelumStore, [LogEntry]) -> AnyView)?
    public static var dnsTableBuilder:
        (([FakeIpEntry], @escaping @MainActor (RuleCreationSeed) -> Void) -> AnyView)?
    public static var rawConfEditorBuilder: ((VelumStore, VelumNavigationState) -> AnyView)?
    public static var detachedConfEditorBuilder:
        ((Binding<String>, @escaping @MainActor () -> Void) -> AnyView)?
    public static var launchAtLoginStatus: (() -> VelumLaunchAtLoginStatus)?
    public static var setLaunchAtLogin: ((Bool) throws -> VelumLaunchAtLoginStatus)?
    public static var openLoginItemsSettings: (() -> Void)?
}

/// Renders the native macOS `.app` or `>_` Unix executable icon when `VelumMac` has registered
/// `MacAppIconCache`, falling back cleanly to SF Symbols on iOS, tvOS, and headless tests (`V008`).
public struct VelumProcessIconView: View {
    public let processName: String?
    public let processPath: String?
    public let size: CGFloat

    public init(processName: String?, processPath: String?, size: CGFloat = 16) {
        self.processName = processName
        self.processPath = processPath
        self.size = size
    }

    public var body: some View {
        if let builder = VelumPlatformBridge.processIconViewBuilder {
            builder(processName, processPath, size)
        } else {
            let isAppBundle = (processPath ?? "").contains(".app/")
            Image(systemName: isAppBundle ? "app.fill" : "terminal.fill")
                .resizable()
                .scaledToFit()
                .frame(width: size, height: size)
                .foregroundStyle(.secondary)
        }
    }
}

// MARK: - 5. Tonal Surface System & Solid Latency Pill View

extension VelumLatencyClassifier.SrgbColor {
    public var swiftUIColor: Color {
        Color(.sRGB, red: red, green: green, blue: blue, opacity: 1.0)
    }
}

/// Solid white-on-color semantic pill badge (`62 ms`, `208 ms`, `Failed`) matching `StatusBarController`
/// across `Console` and `Policies` (`V008`).
public struct VelumLatencyPillView: View {
    public let state: VelumLatencyClassifier.BadgeState
    public let untestedPlaceholder: String?

    public init(
        state: VelumLatencyClassifier.BadgeState,
        untestedPlaceholder: String? = nil
    ) {
        self.state = state
        self.untestedPlaceholder = untestedPlaceholder
    }

    public var body: some View {
        if let text = VelumLatencyClassifier.formattedText(for: state),
           let fill = VelumLatencyClassifier.fill(for: state)
        {
            Text(text)
                .font(.system(size: 10.5, weight: .semibold).monospacedDigit())
                .lineLimit(1)
                .fixedSize(horizontal: true, vertical: false)
                .foregroundStyle(Color.white)
                .padding(.horizontal, 6)
                .frame(height: 16)
                .background(
                    fill.swiftUIColor,
                    in: RoundedRectangle(cornerRadius: 3.5, style: .continuous)
                )
        } else if let untestedPlaceholder {
            Text(untestedPlaceholder)
                .font(.system(size: 11).monospacedDigit())
                .lineLimit(1)
                .fixedSize(horizontal: true, vertical: false)
                .foregroundStyle(.tertiary)
        }
    }
}

/// Window canvas background providing crisp surface contrast beneath elevated `.velumPane`
/// cards in both Light (`#F4F5F8`) and Dark (`#17181C`) appearances (`V011`).
public struct VelumCanvasBackgroundModifier: ViewModifier {
    @Environment(\.colorScheme) private var colorScheme

    public init() {}

    public func body(content: Content) -> some View {
        let canvas = colorScheme == .dark
            ? Color(.sRGB, red: 0.090, green: 0.094, blue: 0.110, opacity: 1.0)
            : Color(.sRGB, red: 0.957, green: 0.961, blue: 0.973, opacity: 1.0)
        return content.background(canvas)
    }
}

/// Elevated card surface using pure `#FFFFFF` with subtle elevation shadow in Light Mode and
/// `#212329` with crisp hairline border in Dark Mode (`V011`).
public struct VelumPaneModifier: ViewModifier {
    @Environment(\.colorScheme) private var colorScheme
    public let cornerRadius: CGFloat
    public let padding: CGFloat

    public init(cornerRadius: CGFloat = 10, padding: CGFloat = 14) {
        self.cornerRadius = cornerRadius
        self.padding = padding
    }

    public func body(content: Content) -> some View {
        let fillColor = colorScheme == .dark
            ? Color(.sRGB, red: 0.129, green: 0.137, blue: 0.161, opacity: 1.0)
            : Color.white
        let borderColor = colorScheme == .dark
            ? Color.white.opacity(0.085)
            : Color.black.opacity(0.07)
        let shadowColor = colorScheme == .dark
            ? Color.clear
            : Color.black.opacity(0.035)
        return content
            .padding(padding)
            .background(
                RoundedRectangle(cornerRadius: cornerRadius, style: .continuous)
                    .fill(fillColor)
                    .shadow(color: shadowColor, radius: 2.5, x: 0, y: 1)
            )
            .overlay(
                RoundedRectangle(cornerRadius: cornerRadius, style: .continuous)
                    .strokeBorder(borderColor, lineWidth: 0.6)
            )
    }
}

/// Recessed inset surface reserved strictly for code blocks and previews inside sheets (`V011`).
public struct VelumWellModifier: ViewModifier {
    @Environment(\.colorScheme) private var colorScheme
    public let cornerRadius: CGFloat
    public let padding: CGFloat

    public init(cornerRadius: CGFloat = 7, padding: CGFloat = 10) {
        self.cornerRadius = cornerRadius
        self.padding = padding
    }

    public func body(content: Content) -> some View {
        let fillColor = colorScheme == .dark
            ? Color.black.opacity(0.24)
            : Color(.sRGB, red: 0.965, green: 0.969, blue: 0.980, opacity: 1.0)
        let borderColor = colorScheme == .dark
            ? Color.white.opacity(0.07)
            : Color.black.opacity(0.06)
        return content
            .padding(padding)
            .background(
                RoundedRectangle(cornerRadius: cornerRadius, style: .continuous)
                    .fill(fillColor)
            )
            .overlay(
                RoundedRectangle(cornerRadius: cornerRadius, style: .continuous)
                    .strokeBorder(borderColor, lineWidth: 0.6)
            )
    }
}

/// Propagates the user's window-scoped Light/Dark/System theme override onto presented SwiftUI
/// `.sheet` and `.popover` content without touching `NSApp.appearance` (`V011`).
public struct VelumPresentationAppearanceModifier: ViewModifier {
    @State private var preferences = VelumPreferences.shared

    public init() {}

    public func body(content: Content) -> some View {
        content
            .preferredColorScheme(preferences.effectiveColorScheme)
            .environment(\.colorScheme, preferences.effectiveColorScheme)
    }
}

extension View {
    public func velumPresentationAppearance() -> some View {
        modifier(VelumPresentationAppearanceModifier())
    }

    public func velumCanvasBackground() -> some View {
        modifier(VelumCanvasBackgroundModifier())
    }

    public func velumPane(cornerRadius: CGFloat = 10, padding: CGFloat = 14) -> some View {
        modifier(VelumPaneModifier(cornerRadius: cornerRadius, padding: padding))
    }

    public func velumWell(cornerRadius: CGFloat = 7, padding: CGFloat = 10) -> some View {
        modifier(VelumWellModifier(cornerRadius: cornerRadius, padding: padding))
    }

    /// Applies `.textFieldStyle(.roundedBorder)` on macOS and iOS while compiling cleanly on tvOS.
    @ViewBuilder
    public func velumRoundedTextField() -> some View {
        #if os(tvOS)
        self
        #else
        self.textFieldStyle(.roundedBorder)
        #endif
    }
}

/// Cross-platform truncating label backed by an AppKit `NSTextField` on macOS so `NSToolTip`
/// rects are always registered for long paths, URLs, and single-line identifiers (`V011`).
public struct VelumTruncatingText: View {
    public let text: String
    public let tooltip: String
    public let truncationMode: Text.TruncationMode
    public let monospaced: Bool
    public let fontSize: CGFloat
    public let fontWeight: Font.Weight
    public let isSecondary: Bool
    public let maxLines: Int

    public init(
        _ text: String,
        tooltip: String? = nil,
        truncationMode: Text.TruncationMode = .middle,
        monospaced: Bool = true,
        fontSize: CGFloat = 11.5,
        fontWeight: Font.Weight = .regular,
        isSecondary: Bool = false,
        maxLines: Int = 1
    ) {
        self.text = text
        self.tooltip = tooltip ?? text
        self.truncationMode = truncationMode
        self.monospaced = monospaced
        self.fontSize = fontSize
        self.fontWeight = fontWeight
        self.isSecondary = isSecondary
        self.maxLines = max(maxLines, 1)
    }

    public var body: some View {
        #if os(macOS)
        MacTruncatingTextField(
            text: text,
            tooltip: tooltip,
            truncationMode: truncationMode,
            monospaced: monospaced,
            fontSize: fontSize,
            fontWeight: fontWeight,
            isSecondary: isSecondary,
            maxLines: maxLines
        )
        #else
        Text(text)
            .font(
                monospaced
                    ? .system(size: fontSize, weight: fontWeight, design: .monospaced)
                    : .system(size: fontSize, weight: fontWeight)
            )
            .foregroundStyle(isSecondary ? .secondary : .primary)
            .lineLimit(maxLines)
            .truncationMode(truncationMode)
        #endif
    }
}

#if os(macOS)
private struct MacTruncatingTextField: NSViewRepresentable {
    let text: String
    let tooltip: String
    let truncationMode: Text.TruncationMode
    let monospaced: Bool
    let fontSize: CGFloat
    let fontWeight: Font.Weight
    let isSecondary: Bool
    let maxLines: Int

    func makeNSView(context: Context) -> NSTextField {
        let field = NSTextField(labelWithString: text)
        field.isEditable = false
        field.isSelectable = false
        field.isBezeled = false
        field.drawsBackground = false
        field.allowsExpansionToolTips = true
        field.setContentCompressionResistancePriority(.defaultLow, for: .horizontal)
        field.setContentHuggingPriority(.defaultLow, for: .horizontal)
        field.setContentCompressionResistancePriority(.required, for: .vertical)
        field.setContentHuggingPriority(.required, for: .vertical)
        applyProperties(to: field)
        return field
    }

    func updateNSView(_ nsView: NSTextField, context: Context) {
        applyProperties(to: nsView)
    }

    func sizeThatFits(
        _ proposal: ProposedViewSize,
        nsView: NSTextField,
        context: Context
    ) -> CGSize? {
        let intrinsic = nsView.intrinsicContentSize
        let finiteWidth = proposal.width.flatMap { $0.isFinite ? $0 : nil }
        if maxLines <= 1 {
            let width = finiteWidth.map { min($0, intrinsic.width) } ?? intrinsic.width
            return CGSize(width: max(width, 0), height: max(intrinsic.height, 0))
        }
        let targetWidth = finiteWidth ?? max(intrinsic.width, 1)
        let fitted = nsView.sizeThatFits(
            NSSize(width: max(targetWidth, 1), height: .greatestFiniteMagnitude)
        )
        return CGSize(
            width: max(min(targetWidth, fitted.width), 0),
            height: max(fitted.height, 0)
        )
    }

    private func applyProperties(to field: NSTextField) {
        if field.stringValue != text {
            field.stringValue = text
        }
        if field.toolTip != tooltip {
            field.toolTip = tooltip
        }
        let nsWeight = Self.nsFontWeight(for: fontWeight)
        field.font = monospaced
            ? NSFont.monospacedSystemFont(ofSize: fontSize, weight: nsWeight)
            : NSFont.systemFont(ofSize: fontSize, weight: nsWeight)
        field.textColor = isSecondary ? .secondaryLabelColor : .labelColor
        field.maximumNumberOfLines = maxLines
        if maxLines > 1 {
            field.cell?.wraps = true
            field.lineBreakMode = .byWordWrapping
        } else {
            field.cell?.wraps = false
            field.lineBreakMode = Self.nsLineBreakMode(for: truncationMode)
        }
        field.cell?.truncatesLastVisibleLine = true
    }

    private static func nsLineBreakMode(for mode: Text.TruncationMode) -> NSLineBreakMode {
        switch mode {
        case .head: return .byTruncatingHead
        case .middle: return .byTruncatingMiddle
        case .tail: return .byTruncatingTail
        @unknown default: return .byTruncatingTail
        }
    }

    private static func nsFontWeight(for weight: Font.Weight) -> NSFont.Weight {
        switch weight {
        case .ultraLight: return .ultraLight
        case .thin: return .thin
        case .light: return .light
        case .regular: return .regular
        case .medium: return .medium
        case .semibold: return .semibold
        case .bold: return .bold
        case .heavy: return .heavy
        case .black: return .black
        default: return .regular
        }
    }
}
#endif

/// Clean sentence-case `13 pt` semibold card header replacing all-caps eyebrows (`V011`).
public struct VelumSectionEyebrow: View {
    public let title: String

    public init(_ title: String) {
        self.title = title
    }

    public var body: some View {
        Text(title)
            .font(.system(size: 13, weight: .semibold))
            .lineLimit(1)
            .fixedSize(horizontal: true, vertical: false)
            .foregroundStyle(.primary)
    }
}

/// Prominent accent pill button wrapped in `.buttonStyle(.plain)` so macOS `.unifiedCompact`
/// `NSToolbar` preserves both icon, title, and solid accent fill instead of collapsing to a faint
/// icon-only glyph (`V011`).
public struct VelumToolbarPrimaryButton: View {
    public let title: String
    public let systemImage: String?
    public let helpText: String?
    public let isDisabled: Bool
    public let action: () -> Void

    public init(
        title: String,
        systemImage: String? = nil,
        helpText: String? = nil,
        isDisabled: Bool = false,
        action: @escaping () -> Void
    ) {
        self.title = title
        self.systemImage = systemImage
        self.helpText = helpText
        self.isDisabled = isDisabled
        self.action = action
    }

    public var body: some View {
        Button(action: action) {
            HStack(spacing: 5) {
                if let systemImage {
                    Image(systemName: systemImage)
                        .font(.system(size: 11, weight: .semibold))
                }
                Text(title)
                    .font(.system(size: 12, weight: .semibold))
                    .lineLimit(1)
            }
            .foregroundStyle(Color.white)
            .padding(.horizontal, 10)
            .padding(.vertical, 5)
            .background(
                RoundedRectangle(cornerRadius: VelumHIG.controlRadius, style: .continuous)
                    .fill(Color.accentColor)
            )
            .contentShape(
                RoundedRectangle(cornerRadius: VelumHIG.controlRadius, style: .continuous)
            )
        }
        .buttonStyle(.plain)
        .fixedSize(horizontal: true, vertical: false)
        .disabled(isDisabled)
        .opacity(isDisabled ? 0.45 : 1.0)
        .accessibilityLabel(title)
        #if !os(tvOS)
        .help(helpText ?? title)
        #endif
    }
}

/// Subtle bordered pill button wrapped in `.buttonStyle(.plain)` so macOS `.unifiedCompact`
/// `NSToolbar` preserves icon, title, and crisp contrast beside `VelumToolbarPrimaryButton`
/// (`V011`).
public struct VelumToolbarSecondaryButton: View {
    public let title: String
    public let systemImage: String?
    public let helpText: String?
    public let isDestructive: Bool
    public let isDisabled: Bool
    public let action: () -> Void

    public init(
        title: String,
        systemImage: String? = nil,
        helpText: String? = nil,
        isDestructive: Bool = false,
        isDisabled: Bool = false,
        action: @escaping () -> Void
    ) {
        self.title = title
        self.systemImage = systemImage
        self.helpText = helpText
        self.isDestructive = isDestructive
        self.isDisabled = isDisabled
        self.action = action
    }

    public var body: some View {
        Button(action: action) {
            HStack(spacing: 5) {
                if let systemImage {
                    Image(systemName: systemImage)
                        .font(.system(size: 11, weight: .medium))
                }
                Text(title)
                    .font(.system(size: 12, weight: .medium).monospacedDigit())
                    .lineLimit(1)
            }
            .foregroundStyle(isDestructive ? Color.red : Color.primary)
            .padding(.horizontal, 9)
            .padding(.vertical, 5)
            .background(
                RoundedRectangle(cornerRadius: VelumHIG.controlRadius, style: .continuous)
                    .fill(Color.primary.opacity(0.07))
            )
            .overlay(
                RoundedRectangle(cornerRadius: VelumHIG.controlRadius, style: .continuous)
                    .strokeBorder(Color.primary.opacity(0.14), lineWidth: 1)
            )
            .contentShape(
                RoundedRectangle(cornerRadius: VelumHIG.controlRadius, style: .continuous)
            )
        }
        .buttonStyle(.plain)
        .fixedSize(horizontal: true, vertical: false)
        .disabled(isDisabled)
        .opacity(isDisabled ? 0.45 : 1.0)
        .accessibilityLabel(title)
        #if !os(tvOS)
        .help(helpText ?? title)
        #endif
    }
}

/// Canonical Apple HIG search and filter field pairing a leading `magnifyingglass` glyph, single-
/// line input with optional `Cmd+F` `@FocusState` binding, and a trailing one-click clear button
/// when non-empty (`V011`).
public struct VelumSearchField: View {
    public let prompt: String
    @Binding public var text: String
    public let width: CGFloat?
    public let isFocused: FocusState<Bool>.Binding?
    public let onSubmit: (() -> Void)?
    public let onClear: (() -> Void)?

    public init(
        prompt: String,
        text: Binding<String>,
        width: CGFloat? = 168,
        isFocused: FocusState<Bool>.Binding? = nil,
        onSubmit: (() -> Void)? = nil,
        onClear: (() -> Void)? = nil
    ) {
        self.prompt = prompt
        self._text = text
        self.width = width
        self.isFocused = isFocused
        self.onSubmit = onSubmit
        self.onClear = onClear
    }

    public var body: some View {
        HStack(spacing: 5) {
            Image(systemName: "magnifyingglass")
                .font(.system(size: 11.5))
                .foregroundStyle(.secondary)

            inputField

            if !text.isEmpty {
                Button {
                    text = ""
                    onClear?()
                } label: {
                    Image(systemName: "xmark.circle.fill")
                        .font(.system(size: 12))
                        .foregroundStyle(.secondary)
                }
                .buttonStyle(.plain)
                .accessibilityLabel("Clear filter")
            }
        }
        .padding(.horizontal, 8)
        .padding(.vertical, 4.5)
        .background(
            RoundedRectangle(cornerRadius: VelumHIG.controlRadius, style: .continuous)
                .fill(Color.primary.opacity(0.055))
        )
        .overlay(
            RoundedRectangle(cornerRadius: VelumHIG.controlRadius, style: .continuous)
                .strokeBorder(Color.primary.opacity(0.14), lineWidth: 0.8)
        )
        .frame(width: width)
    }

    @ViewBuilder
    private var inputField: some View {
        let base = TextField(prompt, text: $text)
            .font(.system(size: 12))
            .lineLimit(1)
            .onSubmit {
                onSubmit?()
            }
        #if !os(tvOS)
        let styled = base.textFieldStyle(.plain)
        #else
        let styled = base
        #endif

        if let isFocused {
            #if os(macOS)
            styled
                .focused(isFocused)
                .onExitCommand {
                    if !text.isEmpty {
                        text = ""
                        onClear?()
                    }
                    isFocused.wrappedValue = false
                }
            #else
            styled.focused(isFocused)
            #endif
        } else {
            #if os(macOS)
            styled
                .onExitCommand {
                    if !text.isEmpty {
                        text = ""
                        onClear?()
                    }
                }
            #else
            styled
            #endif
        }
    }
}

// MARK: - 6. Dual-Series Interactive Monotone Hermite Waveform Canvas

/// Dual-series 60-second throughput waveform using Fritsch-Carlson monotone cubic Hermite splines,
/// adaptive Y-axis rate ticks, vertical gradient fills, exact `HH:mm:ss` wall-clock readouts, and
/// click-to-pin scrolling focus across the full chart window (`V008`, `V011`).
public struct MonotoneWaveformCanvas: View {
    public let uploadSamples: [UInt64]
    public let downloadSamples: [UInt64]
    public let latestSampleSeq: UInt64
    public let latestSampleUnixSecs: UInt64
    public let uploadColor: Color
    public let downloadColor: Color

    @State private var hoverLocationX: CGFloat? = nil
    @State private var pinnedSampleSeq: UInt64? = nil
    @State private var pinnedFallbackUnixSecs: UInt64? = nil
    @State private var suppressNextCanvasClick: Bool = false
    #if os(macOS)
    @State private var outsideClickMonitor: Any? = nil
    #endif

    public init(
        uploadSamples: [UInt64],
        downloadSamples: [UInt64],
        latestSampleSeq: UInt64 = 0,
        latestSampleUnixSecs: UInt64 = 0,
        uploadColor: Color = Color(.sRGB, red: 0.96, green: 0.36, blue: 0.24, opacity: 1.0),
        downloadColor: Color = .blue
    ) {
        self.uploadSamples = uploadSamples
        self.downloadSamples = downloadSamples
        self.latestSampleSeq = latestSampleSeq
        self.latestSampleUnixSecs = latestSampleUnixSecs
        self.uploadColor = uploadColor
        self.downloadColor = downloadColor
    }

    private var sampleCount: Int {
        max(uploadSamples.count, downloadSamples.count)
    }

    private var effectiveLatestUnixSecs: UInt64 {
        if latestSampleUnixSecs > 0 {
            return latestSampleUnixSecs
        }
        return UInt64(max(Date().timeIntervalSince1970, 0))
    }

    private var axisPeak: UInt64 {
        let rawMax = max(uploadSamples.max() ?? 0, downloadSamples.max() ?? 0)
        return MonotoneWaveformMath.niceAxisPeak(for: rawMax)
    }

    private var isPinned: Bool {
        pinnedSampleSeq != nil || pinnedFallbackUnixSecs != nil
    }

    private var activePinnedIndex: Int? {
        let count = sampleCount
        guard count > 0 else { return nil }
        if let pinnedSeq = pinnedSampleSeq, latestSampleSeq > 0 {
            return MonotoneWaveformMath.pinnedIndex(
                pinnedSeq: pinnedSeq,
                latestSampleSeq: latestSampleSeq,
                count: count
            )
        }
        if let pinnedUnix = pinnedFallbackUnixSecs {
            let latest = effectiveLatestUnixSecs
            return MonotoneWaveformMath.pinnedIndex(
                pinnedSeq: pinnedUnix,
                latestSampleSeq: latest,
                count: count
            )
        }
        return nil
    }

    public var body: some View {
        GeometryReader { geo in
            let labelColumnWidth: CGFloat = 56
            let plotWidth = max(geo.size.width - labelColumnWidth - 6, 12)
            let plotHeight = max(geo.size.height, 12)
            let peak = axisPeak
            let pinnedIdx = activePinnedIndex

            ZStack(alignment: .topLeading) {
                HStack(spacing: 6) {
                    Canvas { context, size in
                        drawGrid(in: &context, size: size)
                        drawSeries(
                            samples: downloadSamples,
                            peak: peak,
                            color: downloadColor,
                            topFillOpacity: 0.24,
                            in: &context,
                            size: size
                        )
                        drawSeries(
                            samples: uploadSamples,
                            peak: peak,
                            color: uploadColor,
                            topFillOpacity: 0.16,
                            in: &context,
                            size: size
                        )
                        if let pinnedIdx, sampleCount > 0 {
                            drawCursorAtIndex(
                                pinnedIdx,
                                peak: peak,
                                isPinned: true,
                                in: &context,
                                size: size
                            )
                        } else if let hx = hoverLocationX, sampleCount > 0,
                                  let hoverIdx = sampleIndex(at: hx, plotWidth: size.width)
                        {
                            drawCursorAtIndex(
                                hoverIdx,
                                peak: peak,
                                isPinned: false,
                                in: &context,
                                size: size
                            )
                        }
                    }
                    .frame(width: plotWidth, height: plotHeight)
                    .contentShape(Rectangle())
                    #if !os(tvOS)
                    .onContinuousHover { phase in
                        switch phase {
                        case let .active(pt):
                            hoverLocationX = pt.x
                        case .ended:
                            hoverLocationX = nil
                        }
                    }
                    .simultaneousGesture(
                        SpatialTapGesture()
                            .onEnded { value in
                                handleCanvasTap(at: value.location.x, plotWidth: plotWidth)
                            }
                    )
                    #endif

                    VStack(alignment: .trailing, spacing: 0) {
                        Text(VelumFormatters.compactRate(peak))
                        Spacer()
                        Text(VelumFormatters.compactRate(peak / 2))
                        Spacer()
                        Text("0 B/s")
                    }
                    .font(.system(size: 9.5, weight: .medium).monospacedDigit())
                    .foregroundStyle(.secondary)
                    .frame(width: labelColumnWidth, height: plotHeight, alignment: .trailing)
                }

                if let pinnedIdx,
                   let readout = sampleReadout(at: pinnedIdx)
                {
                    let xPos = xPosition(forIndex: pinnedIdx, plotWidth: plotWidth)
                    readoutTooltip(readout, isPinned: true)
                        .padding(.top, 4)
                        .padding(.leading, min(max(xPos - 76, 4), max(plotWidth - 178, 4)))
                        .allowsHitTesting(false)
                } else if let hx = hoverLocationX,
                          let hoverIdx = sampleIndex(at: hx, plotWidth: plotWidth),
                          let readout = sampleReadout(at: hoverIdx)
                {
                    let xPos = xPosition(forIndex: hoverIdx, plotWidth: plotWidth)
                    readoutTooltip(readout, isPinned: false)
                        .padding(.top, 4)
                        .padding(.leading, min(max(xPos - 70, 4), max(plotWidth - 166, 4)))
                        .allowsHitTesting(false)
                }
            }
        }
        .onChange(of: latestSampleSeq) { _, _ in
            if pinnedSampleSeq != nil && activePinnedIndex == nil {
                clearPin()
            }
        }
        .onChange(of: latestSampleUnixSecs) { _, _ in
            if pinnedFallbackUnixSecs != nil && activePinnedIndex == nil {
                clearPin()
            }
        }
        .onDisappear {
            removeOutsideClickMonitor()
        }
    }

    private struct SampleReadout {
        let wallClock: String
        let upBps: UInt64
        let downBps: UInt64
    }

    private func handleCanvasTap(at x: CGFloat, plotWidth: CGFloat) {
        if suppressNextCanvasClick {
            suppressNextCanvasClick = false
            return
        }
        if isPinned {
            clearPin()
            return
        }
        let count = sampleCount
        guard count > 0, let idx = sampleIndex(at: x, plotWidth: plotWidth) else { return }
        if latestSampleSeq > 0 {
            pinnedSampleSeq = MonotoneWaveformMath.sampleSeq(
                index: idx,
                count: count,
                latestSampleSeq: latestSampleSeq
            )
            pinnedFallbackUnixSecs = nil
        } else {
            pinnedFallbackUnixSecs = MonotoneWaveformMath.sampleUnixSecs(
                index: idx,
                count: count,
                latestUnixSecs: effectiveLatestUnixSecs
            )
            pinnedSampleSeq = nil
        }
        installOutsideClickMonitor()
    }

    private func clearPin() {
        pinnedSampleSeq = nil
        pinnedFallbackUnixSecs = nil
        removeOutsideClickMonitor()
    }

    private func installOutsideClickMonitor() {
        #if os(macOS)
        removeOutsideClickMonitor()
        outsideClickMonitor = NSEvent.addLocalMonitorForEvents(matching: .leftMouseDown) { event in
            if isPinned {
                clearPin()
                suppressNextCanvasClick = true
                Task { @MainActor in
                    suppressNextCanvasClick = false
                }
            }
            return event
        }
        #endif
    }

    private func removeOutsideClickMonitor() {
        #if os(macOS)
        if let monitor = outsideClickMonitor {
            NSEvent.removeMonitor(monitor)
            outsideClickMonitor = nil
        }
        #endif
    }

    private func sampleIndex(at x: CGFloat, plotWidth: CGFloat) -> Int? {
        let count = sampleCount
        guard count > 0, plotWidth > 1 else { return nil }
        let clampedRatio = min(max(x / plotWidth, 0), 1)
        return count > 1 ? Int(round(clampedRatio * CGFloat(count - 1))) : 0
    }

    private func xPosition(forIndex idx: Int, plotWidth: CGFloat) -> CGFloat {
        let count = sampleCount
        return count > 1 ? CGFloat(idx) * (plotWidth / CGFloat(count - 1)) : plotWidth
    }

    private func sampleReadout(at idx: Int) -> SampleReadout? {
        let count = sampleCount
        guard (0..<count).contains(idx) else { return nil }
        let upIdx = idx - (count - uploadSamples.count)
        let downIdx = idx - (count - downloadSamples.count)
        let upVal = uploadSamples.indices.contains(upIdx) ? uploadSamples[upIdx] : 0
        let downVal = downloadSamples.indices.contains(downIdx) ? downloadSamples[downIdx] : 0
        let unixSecs = MonotoneWaveformMath.sampleUnixSecs(
            index: idx,
            count: count,
            latestUnixSecs: effectiveLatestUnixSecs
        )
        return SampleReadout(
            wallClock: VelumFormatters.wallClockSeconds(unixSecs),
            upBps: upVal,
            downBps: downVal
        )
    }

    private func readoutTooltip(_ readout: SampleReadout, isPinned: Bool) -> some View {
        HStack(spacing: 7) {
            if isPinned {
                Image(systemName: "pin.fill")
                    .font(.system(size: 8.5, weight: .semibold))
                    .foregroundStyle(Color.accentColor)
            }
            Text(readout.wallClock)
                .foregroundStyle(.secondary)
            HStack(spacing: 3) {
                Text("\u{2193}")
                    .foregroundStyle(downloadColor)
                Text(VelumFormatters.compactRate(readout.downBps))
            }
            HStack(spacing: 3) {
                Text("\u{2191}")
                    .foregroundStyle(uploadColor)
                Text(VelumFormatters.compactRate(readout.upBps))
            }
        }
        .font(.system(size: 10, weight: .medium).monospacedDigit())
        .lineLimit(1)
        .fixedSize(horizontal: true, vertical: false)
        .padding(.horizontal, 7)
        .padding(.vertical, 3)
        .background(.regularMaterial, in: RoundedRectangle(cornerRadius: 5, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: 5, style: .continuous)
                .strokeBorder(
                    isPinned ? Color.accentColor.opacity(0.65) : Color.primary.opacity(0.12),
                    lineWidth: isPinned ? 1.0 : 0.5
                )
        )
    }

    private func drawGrid(in context: inout GraphicsContext, size: CGSize) {
        for fraction in [0.0, 0.5, 1.0] {
            let y = min(max(size.height * fraction, 0.5), size.height - 0.5)
            var path = Path()
            path.move(to: CGPoint(x: 0, y: y))
            path.addLine(to: CGPoint(x: size.width, y: y))
            context.stroke(
                path,
                with: .color(.primary.opacity(0.08)),
                style: StrokeStyle(lineWidth: 0.6, dash: fraction == 0.5 ? [3, 3] : [])
            )
        }
    }

    private func drawSeries(
        samples: [UInt64],
        peak: UInt64,
        color: Color,
        topFillOpacity: Double,
        in context: inout GraphicsContext,
        size: CGSize
    ) {
        guard !samples.isEmpty, size.width > 4, size.height > 4 else { return }
        let topPad: CGFloat = 3
        let bottomY = size.height - 1
        let usableHeight = max(bottomY - topPad, 1)
        let denom = Double(max(peak, 1))

        let points: [CGPoint] = samples.enumerated().map { idx, val in
            let x = samples.count > 1
                ? CGFloat(idx) * (size.width / CGFloat(samples.count - 1))
                : size.width
            let ratio = min(max(CGFloat(Double(val) / denom), 0), 1)
            let y = bottomY - ratio * usableHeight
            return CGPoint(x: x, y: y)
        }

        var strokePath = Path()
        var fillPath = Path()
        if points.count == 1 {
            let y = points[0].y
            strokePath.move(to: CGPoint(x: 0, y: y))
            strokePath.addLine(to: CGPoint(x: size.width, y: y))
            fillPath.move(to: CGPoint(x: 0, y: bottomY))
            fillPath.addLine(to: CGPoint(x: 0, y: y))
            fillPath.addLine(to: CGPoint(x: size.width, y: y))
            fillPath.addLine(to: CGPoint(x: size.width, y: bottomY))
            fillPath.closeSubpath()
        } else {
            let segs = MonotoneWaveformMath.segments(for: points)
            strokePath.move(to: points[0])
            fillPath.move(to: CGPoint(x: points[0].x, y: bottomY))
            fillPath.addLine(to: points[0])
            for seg in segs {
                strokePath.addCurve(to: seg.p1, control1: seg.c1, control2: seg.c2)
                fillPath.addCurve(to: seg.p1, control1: seg.c1, control2: seg.c2)
            }
            if let last = points.last {
                fillPath.addLine(to: CGPoint(x: last.x, y: bottomY))
            }
            fillPath.closeSubpath()
        }

        context.fill(
            fillPath,
            with: .linearGradient(
                Gradient(colors: [color.opacity(topFillOpacity), color.opacity(0.01)]),
                startPoint: CGPoint(x: 0, y: 0),
                endPoint: CGPoint(x: 0, y: size.height)
            )
        )
        context.stroke(strokePath, with: .color(color), lineWidth: 1.5)
    }

    private func drawCursorAtIndex(
        _ idx: Int,
        peak: UInt64,
        isPinned: Bool,
        in context: inout GraphicsContext,
        size: CGSize
    ) {
        guard let readout = sampleReadout(at: idx) else { return }
        let snapX = xPosition(forIndex: idx, plotWidth: size.width)

        var cursor = Path()
        cursor.move(to: CGPoint(x: snapX, y: 0))
        cursor.addLine(to: CGPoint(x: snapX, y: size.height))
        context.stroke(
            cursor,
            with: .color(isPinned ? Color.accentColor.opacity(0.65) : .primary.opacity(0.28)),
            lineWidth: isPinned ? 1.2 : 0.8
        )

        let topPad: CGFloat = 3
        let bottomY = size.height - 1
        let usableHeight = max(bottomY - topPad, 1)
        let denom = Double(max(peak, 1))
        let radius: CGFloat = isPinned ? 3.5 : 3.0

        for (val, col) in [(readout.downBps, downloadColor), (readout.upBps, uploadColor)] {
            let ratio = min(max(CGFloat(Double(val) / denom), 0), 1)
            let y = bottomY - ratio * usableHeight
            let dotRect = CGRect(
                x: snapX - radius,
                y: y - radius,
                width: radius * 2,
                height: radius * 2
            )
            context.fill(Path(ellipseIn: dotRect), with: .color(col))
            context.stroke(Path(ellipseIn: dotRect), with: .color(.white), lineWidth: 1.0)
        }
    }
}
#endif
