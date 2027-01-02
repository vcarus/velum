#if os(macOS)
import AppKit
import SharedUI
import SwiftUI
import UniformTypeIdentifiers

/// Cached macOS process icon resolver mapping `ConnectionSnapshot.processPath` and `processName`
/// to `.app` bundle artwork or `UTType.unixExecutable` (`>_`) CLI icons (`V008`).
@MainActor
public final class MacAppIconCache {
    public static let shared = MacAppIconCache()

    private let cache = NSCache<NSString, NSImage>()
    private var didRegisterBridge = false

    public init() {
        cache.countLimit = 256
    }

    /// Wires `MacAppIconCache` and Finder reveal callbacks into `SharedUI.VelumPlatformBridge`.
    public func registerWithSharedUI() {
        guard !didRegisterBridge else { return }
        didRegisterBridge = true

        VelumPlatformBridge.processIconViewBuilder = { [weak self] name, path, size in
            let image = (self ?? MacAppIconCache.shared).icon(
                processName: name,
                processPath: path,
                pointSize: size
            )
            return AnyView(
                Image(nsImage: image)
                    .resizable()
                    .interpolation(.high)
                    .frame(width: size, height: size)
            )
        }

        VelumPlatformBridge.revealProcessInFinder = { path in
            let trimmed = path.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !trimmed.isEmpty else { return }
            let url = URL(fileURLWithPath: trimmed)
            NSWorkspace.shared.activateFileViewerSelecting([url])
        }

        VelumPlatformBridge.revealFileInFinder = { path in
            let trimmed = path.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !trimmed.isEmpty else { return }
            let url = URL(fileURLWithPath: trimmed)
            NSWorkspace.shared.activateFileViewerSelecting([url])
        }

        VelumPlatformBridge.launchAtLoginStatus = {
            MacLaunchAtLogin.currentStatus()
        }

        VelumPlatformBridge.setLaunchAtLogin = { enabled in
            try MacLaunchAtLogin.setEnabled(enabled)
        }

        VelumPlatformBridge.openLoginItemsSettings = {
            MacLaunchAtLogin.openLoginItemsSettings()
        }
    }

    /// Resolves and caches a sized `NSImage` for `processName` and `processPath`.
    public func icon(
        processName: String?,
        processPath: String?,
        pointSize: CGFloat = 16
    ) -> NSImage {
        let roundedSize = Int(pointSize.rounded())
        let normPath = (processPath ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        let normName = (processName ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        let cacheKey = "\(roundedSize)|\(normPath)|\(normName)" as NSString
        if let hit = cache.object(forKey: cacheKey) {
            return hit
        }

        let base = resolveRawIcon(processName: normName, processPath: normPath)
        let sized = (base.copy() as? NSImage) ?? base
        sized.size = NSSize(width: pointSize, height: pointSize)
        cache.setObject(sized, forKey: cacheKey)
        return sized
    }

    /// Extracts the outermost enclosing `.app` bundle path when `processPath` resides inside an
    /// application bundle, allowing `NSWorkspace.shared.icon(forFile:)` to return the app icon
    /// rather than a generic Mach-O binary icon.
    public nonisolated static func enclosingAppBundlePath(for processPath: String) -> String? {
        guard !processPath.isEmpty else { return nil }
        let components = (processPath as NSString).pathComponents
        var prefix: [String] = []
        var outermostApp: String? = nil
        for comp in components {
            prefix.append(comp)
            if comp.lowercased().hasSuffix(".app") {
                outermostApp = NSString.path(withComponents: prefix)
                break
            }
        }
        return outermostApp
    }

    private func resolveRawIcon(processName: String, processPath: String) -> NSImage {
        let fm = FileManager.default
        if let appPath = Self.enclosingAppBundlePath(for: processPath),
           fm.fileExists(atPath: appPath)
        {
            return NSWorkspace.shared.icon(forFile: appPath)
        }

        if !processPath.isEmpty, fm.fileExists(atPath: processPath) {
            return NSWorkspace.shared.icon(forFile: processPath)
        }

        if !processName.isEmpty {
            let lowered = processName.lowercased()
            if let running = NSWorkspace.shared.runningApplications.first(where: { app in
                if let loc = app.localizedName?.lowercased(), loc == lowered {
                    return true
                }
                if let exe = app.executableURL?.lastPathComponent.lowercased(), exe == lowered {
                    return true
                }
                if let bundleName = app.bundleURL?
                    .deletingPathExtension()
                    .lastPathComponent
                    .lowercased(),
                   bundleName == lowered
                {
                    return true
                }
                return false
            }), let runningIcon = running.icon {
                return runningIcon
            }
        }

        return NSWorkspace.shared.icon(for: .unixExecutable)
    }
}
#endif
