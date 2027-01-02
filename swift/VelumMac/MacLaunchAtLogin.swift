#if os(macOS)
import Foundation
import ServiceManagement
import SharedUI

/// Native macOS `SMAppService.mainApp` wrapper bridged into `SharedUI.VelumPlatformBridge` so
/// `SettingsDashboardView` manages Launch at Login without linking `ServiceManagement` into
/// portable iOS/tvOS targets (`V009`).
@MainActor
public enum MacLaunchAtLogin {
    public static func currentStatus() -> VelumLaunchAtLoginStatus {
        mapStatus(SMAppService.mainApp.status)
    }

    public static func setEnabled(_ enabled: Bool) throws -> VelumLaunchAtLoginStatus {
        if enabled {
            try SMAppService.mainApp.register()
        } else {
            try SMAppService.mainApp.unregister()
        }
        return currentStatus()
    }

    public static func openLoginItemsSettings() {
        SMAppService.openSystemSettingsLoginItems()
    }

    private static func mapStatus(_ status: SMAppService.Status) -> VelumLaunchAtLoginStatus {
        switch status {
        case .notRegistered:
            return .notRegistered
        case .enabled:
            return .enabled
        case .requiresApproval:
            return .requiresApproval
        case .notFound:
            return .notFound
        @unknown default:
            return .unsupported
        }
    }
}
#endif
