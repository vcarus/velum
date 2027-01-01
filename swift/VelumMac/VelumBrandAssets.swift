#if os(macOS)
import AppKit
import Foundation
import SharedUI

/// Embedded macOS brand artwork for the menu bar tray icon and Dock application icon. Tray PNGs are
/// stored inline as Base64 constants so stripped or relocated executables never trap when a SwiftPM
/// `Bundle.module` resource bundle is absent (V001).
public enum VelumBrandAssets {
    private static let trayPointSize = NSSize(width: 18, height: 18)

    private static let trayDark1xBase64 = """
        iVBORw0KGgoAAAANSUhEUgAAABIAAAASCAYAAABWzo5XAAAAAXNSR0IArs4c6QAAAERlWElmTU0AKgAAAAgAAYdp
        AAQAAAABAAAAGgAAAAAAA6ABAAMAAAABAAEAAKACAAQAAAABAAAAEqADAAQAAAABAAAAEgAAAACaqbJVAAAB1ElE
        QVQ4EbXSS4jNURwH8Hu9Y4GEMDbYICGPhaYsJBvsFEkWasrCgpSwnaEmrIRsTCmlGRtZoMjbJHvD5NGw0swo8kjq
        +nz/7p2u+t+N8qvP/3f+55z/+Z9XpfK/olarzecqI7xngGEG2dPqv+OaG3Tc6n2Iz1yol7/K97hIpz63mKRcHhrX
        8IvDNEfqGtGr8JBr5aOo1fiULhrRp9BPN7cblXIPWeqG5sGKpamcq3Ixy+uNd+QHfOIdE3jJTfZyiYOMRWOPNqt5
        zrZ6ywt5TsrVavWcNMo3HpGosaIo1R/VZDPqkPLBeDKTARbwgS+8ZR/z6jLoqJ8slItozCgvl/9UVZ7Ja+nlECfZ
        TTdX+MET8oOxaB6oUZnjnsgwXf6aZR0je3KDdbxitpWclYvIJpZF7lA2dbrO6w12X97lvYc3LOII7eqva99eNiPt
        lfMsI+2ndZ4iH/DBRnkyj9lBO5soOib/FT7IqWRJ3+lnJ20GXC1n8KPkZPv0nSYX9yO5LHKigyxlFae4ywwS+2kr
        Sh6tlpb2TDv3ahYrycaeIZETfG02I8WbR9lAHZaQi5d9+Ehmlln8ZAul0biQ+WAmOcUh8lGrWKIhF3Iqx83qRKuO
        /1T/G12Y7au3h90jAAAAAElFTkSuQmCC
        """

    private static let trayDark2xBase64 = """
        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
        TAW3B0rpAAAAAElFTkSuQmCC
        """

    private static let trayLight1xBase64 = """
        iVBORw0KGgoAAAANSUhEUgAAABIAAAASCAYAAABWzo5XAAAAAXNSR0IArs4c6QAAAERlWElmTU0AKgAAAAgAAYdp
        AAQAAAABAAAAGgAAAAAAA6ABAAMAAAABAAEAAKACAAQAAAABAAAAEqADAAQAAAABAAAAEgAAAACaqbJVAAABs0lE
        QVQ4EbXTSSjEUQDH8bEXKcpSlkRyoHBASinhhpRcZLsoLpKTpBS54CJykBwcOXAxB3tDiKPlYF9yIFtZo8H3N/3/
        09D8b/zqM+/93/vPm7eNzfaPiWXsSdzgFLu4wiHq4DW+v1rLeD7BHUZwiVesGM+dlHMIgmVy6PlAK748vHvUJ6gv
        YQqW2aCnC+YgWt46ejELJ9Q3Di01H+6YS4uhJRGZRs8ipZbzgHP4YR921GAMLXDHHKiYlk2UGj07lNHwwRBu8QzN
        UNHAaa6a8aEXlSYMIAAO7CEOms0jLlALnai84B5650caeRqF9qAfW6hCMCKwikpovzTIAvRj7phLczdQeYKOV7/Y
        Dd2nDug0Z5AFDRKJYbjib5SaiWf0Qj1CkY1lVEOzPkYS2pCLaZR7mxHtrsuYSqlN1VIDoX0sMOprlBXIQyFsVgN9
        0qfb/QadpvYrHhnQAbVjG3Zo1jZzaar/jr5wgBTofvVhHtp8pRkJrhofVjNSv6ZdgiikQ9djEIqWe4RrPSjeBmqg
        3QHtg17UQYTBiSJ4jXkh9d8Jhy7kGT5glWQ6nhECXYse/F2+AcUqZY05DmSuAAAAAElFTkSuQmCC
        """

    private static let trayLight2xBase64 = """
        iVBORw0KGgoAAAANSUhEUgAAACQAAAAkCAYAAADhAJiYAAAAAXNSR0IArs4c6QAAAERlWElmTU0AKgAAAAgAAYdp
        AAQAAAABAAAAGgAAAAAAA6ABAAMAAAABAAEAAKACAAQAAAABAAAAJKADAAQAAAABAAAAJAAAAAAqDuP8AAAEg0lE
        QVRYCe2WaaiVVRSGr2kWIQnNI96KjAYqKTCzssgiG9SipD8VQZZJEQqmSRD5o0AqkmaLbCBLc0hLEpssArVowH4U
        lKTk1KBZRGTz89hasP34Oufccy9C0AvPXXvtYZ21x+92dPyvnl2BUYSbB9/CXzVYPx9GQ1vq1eKoEfR7DA6P/pux
        b8IH4WsGwXA4SAetg7Hwmk5PainBcjVM4hTYA86FMQX6fcF2++WYlyn3iPYlyvtg4PUwFA6AZ2E75A+W1vrZcCCc
        AZvA9pVgvG7pPUYb7NWIMjP8MoFG5Ydi3NsxbkX4bZn7iyD9Kb8SfpmAZ0R/ctitNX1epM6VyclNp9xlHccIf+hn
        GACLw89k3gl/athhWLd2IeQPZ1/tC9AJv4L+sfCv6l3TMo26U8Eb4uCJUKoTZyB4TnaH78HV8YbNgbPhLjgT1Amw
        Gtz6kbAbLIGW9Rs9v4ne5TY8Qp0z9C3yCfgC3NpVcCjYdnHYm7G3R9n6jLeFsvFbllfXADPAFbKcTKHsAb0XToz6
        C7D3QR/wJj4Aa8BkXb2NkOOvoWy7/jlQK5ev1PnhvIW9omyI8jbsYPBA/wRunVv6O9wD4+BBOAoug+mQupLC8nCc
        SEvyADoDVc7uB3zPgA/h1+CKzIZPIOVjaWJed98ft6kfGE82gLLsWWtJmVDeCAd/BcvgYzgZrOsEPxWWh8DTcDpc
        DdbdFPYZbDmxjNtyQs9HoJfCGvwj8NxYVl+CZ0y9AQvgbvgU1CL4Dh4Hx5Rk3C4nRJwdS2wwE7oULF8EV4HfKnUI
        HA/7gO1TQS2HzZA307a2tixXiPE7JaRv0JmwFxwMVeU2eWD7woToMAnrVXe851Db7RUiRodf/T+hP4yHWVCVnwp/
        sHpDnYD9bRNv6HnQVN4cB6g8jG6ZugRsuwEGRfk0bCnfnhlgv6fA75gaCya5P9wJtstz0FCNEvKqr4VNEcHD/HmU
        qyZvm4d7BHi2TGAlHAGeObffOs9jP6hVo4QccCMYZDgMjrIvdZ0GUrkK7H8ruKqu9jY4EpSPqu0mV6tmCbklv8Ai
        MNBtYfND6oGfBq5m6mEK9nWV1LvwGfiS+3jaJrVyT7NxY5TzDOUAt8p/TRbDfPDmrAVlQt4oz0mpR3GM6yPqdnk5
        9NfDE7AdalWX0IeVnpPxDXYHOMPDwvfcqHFg+546Ic+RdSvCnxW+37yGKhPaQE+DVBPaO+qdre3KVVu9o/TPH6/1
        dXAS+L2zX+J/FH/AEmiquoSqW2YQg5vQjzpoGFjXWwc9CQvBrc1E0m6JuqHYpqpLqLpCE4licD8Zc6KcP3Y9vjoL
        /PJbvy5s9tHOhVpV/x+q7VSpHB3+69gxUC69h9WVc2Kuln1zFb0kvSATo9hcdStU3bIM6DnxY6s8E9avCWv5QlB5
        hrxRyqRd2Vr1qdQ6g6q8ys46lW+Ogf1h2y6HCeCK+0b5FJiwbY5vW3UrlCvSXdvlFbqFaRwTU3G2+WH0WXf/29UA
        Bl4L+4Fx3YWjYTz4iu+kcotcgV2t8vd39W//R3/vb81su70jb+upAAAAAElFTkSuQmCC
        """

    /// Multi-representation 18x18 pt white-ink archway tray icon for dark menu bars and Dark mode.
    public static var trayDarkImage: NSImage {
        makeTrayImage(
            oneXBase64: trayDark1xBase64,
            twoXBase64: trayDark2xBase64
        )
    }

    /// Multi-representation 18x18 pt black-ink shaded archway tray icon for light menu bars.
    public static var trayLightImage: NSImage {
        makeTrayImage(
            oneXBase64: trayLight1xBase64,
            twoXBase64: trayLight2xBase64
        )
    }

    /// Resolves whether the tray icon should render the white-ink dark artwork. When AppKit passes
    /// a live `NSAppearance` inside a drawing handler, matching it keeps the icon legible against
    /// the real menu bar background and aligned with `NSStatusBarButton` title text color; when
    /// `drawingAppearance` is `nil` (headless tests), falls back to the stored theme preference.
    public static func resolveUseDarkTrayIcon(
        drawingAppearance: NSAppearance?,
        preference: VelumThemeMode
    ) -> Bool {
        if let match = drawingAppearance?.bestMatch(from: [.darkAqua, .aqua]) {
            return match == .darkAqua
        }
        return preference == .dark
    }

    /// Builds a dynamic non-template 18x18 pt status bar image that preserves distinct dark-vs-
    /// light archway shading at render time and overlays a crisp high-contrast dot during
    /// `LockdownHold` (red) or captive-portal bypass (orange).
    public static func statusBarImage(
        appearanceOverride: VelumThemeMode,
        lockdownHold: Bool,
        captiveBypass: Bool
    ) -> NSImage {
        let image = NSImage(size: trayPointSize, flipped: false) { rect in
            let useDark = resolveUseDarkTrayIcon(
                drawingAppearance: NSAppearance.currentDrawing(),
                preference: appearanceOverride
            )
            let baseIcon = useDark ? trayDarkImage : trayLightImage
            baseIcon.draw(in: rect, from: .zero, operation: .sourceOver, fraction: 1.0)

            if lockdownHold || captiveBypass {
                let badgeColor: NSColor = lockdownHold ? .systemRed : .systemOrange
                let strokeColor: NSColor = useDark
                    ? NSColor(white: 0.08, alpha: 0.9)
                    : NSColor(white: 1.0, alpha: 0.95)
                let scaleX = rect.width / trayPointSize.width
                let scaleY = rect.height / trayPointSize.height
                let dotRect = CGRect(
                    x: rect.minX + 12.0 * scaleX,
                    y: rect.minY + 0.5 * scaleY,
                    width: 5.5 * scaleX,
                    height: 5.5 * scaleY
                )
                let dotPath = NSBezierPath(ovalIn: dotRect)
                badgeColor.setFill()
                dotPath.fill()
                strokeColor.setStroke()
                dotPath.lineWidth = 1.0 * min(scaleX, scaleY)
                dotPath.stroke()
            }
            return true
        }
        image.isTemplate = false
        image.accessibilityDescription = "Velum"
        return image
    }

    /// Loads the full-color `Velum` Dock icon from the packaged `.app` bundle first, then falls
    /// back to `swift/Resources/AppIcon.{icns,png}` relative to the executable or source tree so
    /// unbundled `swift run` development launches show the same icon.
    public static func loadApplicationIcon() -> NSImage? {
        for ext in ["icns", "png"] {
            if let url = Bundle.main.url(forResource: "AppIcon", withExtension: ext),
               let icon = NSImage(contentsOf: url)
            {
                return icon
            }
        }

        let fm = FileManager.default
        var roots: [URL] = []
        roots.append(Bundle.main.bundleURL)
        if let execDir = Bundle.main.executableURL?.deletingLastPathComponent() {
            roots.append(execDir)
        }
        roots.append(URL(fileURLWithPath: fm.currentDirectoryPath, isDirectory: true))

        var candidateDirs: [URL] = []
        for root in roots {
            var current = root.standardizedFileURL
            for _ in 0..<6 {
                candidateDirs.append(current.appendingPathComponent("Resources", isDirectory: true))
                candidateDirs.append(
                    current
                        .appendingPathComponent("swift", isDirectory: true)
                        .appendingPathComponent("Resources", isDirectory: true)
                )
                let parent = current.deletingLastPathComponent()
                if parent.path == current.path { break }
                current = parent
            }
        }

        // Source-tree fallback for `swift run` / `swift test` launches regardless of scratch path.
        let sourceResources = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent()
            .deletingLastPathComponent()
            .appendingPathComponent("Resources", isDirectory: true)
        candidateDirs.append(sourceResources)

        for dir in candidateDirs {
            for filename in ["AppIcon.icns", "AppIcon.png"] {
                let candidate = dir.appendingPathComponent(filename)
                if fm.fileExists(atPath: candidate.path),
                   let icon = NSImage(contentsOf: candidate)
                {
                    return icon
                }
            }
        }
        return nil
    }

    private static func makeTrayImage(oneXBase64: String, twoXBase64: String) -> NSImage {
        let image = NSImage(size: trayPointSize)
        image.isTemplate = false
        for encoded in [oneXBase64, twoXBase64] {
            if let data = Data(base64Encoded: encoded, options: .ignoreUnknownCharacters),
               let rep = NSBitmapImageRep(data: data)
            {
                rep.size = trayPointSize
                image.addRepresentation(rep)
            }
        }
        return image
    }
}
#endif
