import Foundation
import SharedUI

/// Placeholder macOS menu bar (`NSStatusItem`) and 6-page dashboard shell expanded in Milestone 3.
public enum VelumMacShell {
    /// Reports the shared control schema version bound to `velumd`.
    public static var schemaVersion: Int {
        VelumSharedUI.schemaVersion
    }
}
