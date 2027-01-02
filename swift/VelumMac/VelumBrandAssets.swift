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
        iVBORw0KGgoAAAANSUhEUgAAABIAAAASCAYAAABWzo5XAAAABGdBTUEAALGPC/xhBQAAACBjSFJNAAB6JgAAgIQA
        APoAAACA6AAAdTAAAOpgAAA6mAAAF3CculE8AAAARGVYSWZNTQAqAAAACAABh2kABAAAAAEAAAAaAAAAAAADoAEA
        AwAAAAEAAQAAoAIABAAAAAEAAAASoAMABAAAAAEAAAASAAAAAJqpslUAAAHJaVRYdFhNTDpjb20uYWRvYmUueG1w
        AAAAAAA8eDp4bXBtZXRhIHhtbG5zOng9ImFkb2JlOm5zOm1ldGEvIiB4OnhtcHRrPSJYTVAgQ29yZSA2LjAuMCI+
        CiAgIDxyZGY6UkRGIHhtbG5zOnJkZj0iaHR0cDovL3d3dy53My5vcmcvMTk5OS8wMi8yMi1yZGYtc3ludGF4LW5z
        IyI+CiAgICAgIDxyZGY6RGVzY3JpcHRpb24gcmRmOmFib3V0PSIiCiAgICAgICAgICAgIHhtbG5zOmV4aWY9Imh0
        dHA6Ly9ucy5hZG9iZS5jb20vZXhpZi8xLjAvIj4KICAgICAgICAgPGV4aWY6Q29sb3JTcGFjZT4xPC9leGlmOkNv
        bG9yU3BhY2U+CiAgICAgICAgIDxleGlmOlBpeGVsWERpbWVuc2lvbj4xODwvZXhpZjpQaXhlbFhEaW1lbnNpb24+
        CiAgICAgICAgIDxleGlmOlBpeGVsWURpbWVuc2lvbj4xODwvZXhpZjpQaXhlbFlEaW1lbnNpb24+CiAgICAgIDwv
        cmRmOkRlc2NyaXB0aW9uPgogICA8L3JkZjpSREY+CjwveDp4bXBtZXRhPgr2zstcAAAB0klEQVQ4EbXUSyhEURzH
        8TvyipQIhRQ2IklCSSwkK2UjLGSvKFFib6NYCSlRSsnYYCFF8sgUe+MVeaRkWMgzGt/fdA/mGln518f/3HPO/M89
        59xY1n+H3+9vxiFu4MU5fJhBqnP9cGcHkyLpW0AOhlCKTPiwhmScMa/O5XIt0g4dTJjDBmZh4s007NxFVl9RyCoM
        lEFbmYSJZRr98MBtOsl92DaFwkzDzh3kCbRgCfvQ9k9xh3WsQJGHbIql6MFZKJ8+vwaITTzilrMYVgeh89kLtCyr
        lryLaj279McE1c9pJyAGV7Zxsg47Dum4hC6iAu9oZaEx563dM+BFOaaxg3Zo9WfU28+rZBWaQiA+t8bb6KqTcIBi
        6Gp1Zr2seEvuww0i8ICgCLwRRebp1aRu6KA7kYUmipwwXkI7F2kYhc4qKMwbVdGr7ejVtxBFgUpyG0WiyQPQXBUb
        wY8IFOJHsYy4oRvpQRgFCsk63EZ48ATdoLlVHr/i+2Fr1Qt7qIFcAxXpwgv0TWmLIcNszWIlHzOO0W/PHCTrAgqQ
        CN2cth8yvr+Rc4Le6BXx0Pd2LWx5k5yFoPj8IJnQy4iu+BExOMJvof8QGXjDHbv5cYu//fDP/g918uZ+dUp/IgAA
        AABJRU5ErkJggg==
        """

    private static let trayDark2xBase64 = """
        iVBORw0KGgoAAAANSUhEUgAAACQAAAAkCAYAAADhAJiYAAAABGdBTUEAALGPC/xhBQAAACBjSFJNAAB6JgAAgIQA
        APoAAACA6AAAdTAAAOpgAAA6mAAAF3CculE8AAAARGVYSWZNTQAqAAAACAABh2kABAAAAAEAAAAaAAAAAAADoAEA
        AwAAAAEAAQAAoAIABAAAAAEAAAAkoAMABAAAAAEAAAAkAAAAACoO4/wAAAHJaVRYdFhNTDpjb20uYWRvYmUueG1w
        AAAAAAA8eDp4bXBtZXRhIHhtbG5zOng9ImFkb2JlOm5zOm1ldGEvIiB4OnhtcHRrPSJYTVAgQ29yZSA2LjAuMCI+
        CiAgIDxyZGY6UkRGIHhtbG5zOnJkZj0iaHR0cDovL3d3dy53My5vcmcvMTk5OS8wMi8yMi1yZGYtc3ludGF4LW5z
        IyI+CiAgICAgIDxyZGY6RGVzY3JpcHRpb24gcmRmOmFib3V0PSIiCiAgICAgICAgICAgIHhtbG5zOmV4aWY9Imh0
        dHA6Ly9ucy5hZG9iZS5jb20vZXhpZi8xLjAvIj4KICAgICAgICAgPGV4aWY6Q29sb3JTcGFjZT4xPC9leGlmOkNv
        bG9yU3BhY2U+CiAgICAgICAgIDxleGlmOlBpeGVsWERpbWVuc2lvbj4zNjwvZXhpZjpQaXhlbFhEaW1lbnNpb24+
        CiAgICAgICAgIDxleGlmOlBpeGVsWURpbWVuc2lvbj4zNjwvZXhpZjpQaXhlbFlEaW1lbnNpb24+CiAgICAgIDwv
        cmRmOkRlc2NyaXB0aW9uPgogICA8L3JkZjpSREY+CjwveDp4bXBtZXRhPgp5RB5TAAAE0UlEQVRYCe2Xa4hVVRTH
        7x018ZEpY0ZoooGV+EFKzDIx0B6C5Astg0SdKEixArM08vEhERTzFQyRlaOQ4CvfGX1IRy2NksgPpmAzhpqa1mg+
        KNTr77/vWrc9lzMz947OB6EFv7Mee++11zn77H3PTaX+lyZ6AplMZhishT8gSRRX+/BiSkgX01l9mWAQagXcB5Jz
        8DUckGPSB61+d5t/HF2WTqfV79YJxWwDlz0Y/aEVDILRxhjzW6L7wm5w+eqWVEO29qACJOdgIKiQVfAvJIniam8H
        6n8KJPuh/U0VRoJdyoTsUyL0h8Er/PKRjfOntafRBTHnXJv3Z3QprDM/VhfMec/06bjR7M1oPemfzJ9fdFEMvN8G
        S3WH1ZHv5g8YKvIADLDgTNPfmna1AUN5rlvgwfyiSvIDef4U86UHwNiofaHZO9B9YS88AYfhIVjNruqPjmUkzmCY
        ZME34sYGbe7iMlxSR/RJuyup2TBJBjIyqzL3ovVElsERWA46qyTlWRWuZy1fDd6VBovwDnTWlpZ8AuOClb3owGsO
        h+AELIHfQbH5MAQkvWEhVMJ0iGUijhepp5qT+pZsiPX6Bv18bkQqNQ97FGhZlsBr8AHLcxXexu4GuvNj8ChcgHwZ
        TaDSgs/mNyb63MFK3ZIaUVWyTdqi9UT+BC2PpI0nwdZu/BxKQP3Gwg7QErlUW175K31svZqOOtQk8cGnCUKh6LfU
        iEyAx0FF+DI/jN0VJI+AilRR8XvoeYsuaCuJ8uVTAjqxtcP0BPU+LQBt690WW4yt3zC1S/R++Rkkf4suSMEF1bVk
        2j1n4DubzF/Yu4j1gs4W144rA99pw7G9oGrrQ6jwgnzJ/Af1GoPfsURTsVuC7yg/r9QchLbO0AY+Bn8XG1cQ45+G
        GiUy0dPq4pNJ479gbWviuLXpZt6EdqBT+UuLe0FV5tPUwBOiQ4V6mcxCdwRNPtmSyNcLLFmkWCzE+oWWTKYP+lWz
        h6kPduEF0bk17LQEK9AdQDtF74JExQ0FbXfJi3EhbhM/ChutAP3I/gYtzC+qoHIGSqbb4G7Yf8EvoG08AyTfwwNe
        QKyJL1UHRMeAll3yuvfBLqqgMJrLRXgJDoLvpJnYkvIoeQv8uXCnYugnQfJuVmU2of+BkmhMUQVpsHZENbiUYjxm
        zmfoOPn7+Drc2lpBx7G3gwqRvgJh6RpVUDSoC4kkYfeg/StvRNRH75vkFStmfPAy4RdfZ9Q882f4GOuX9IRWxX0S
        bZKtt4SDTbs6gqEPd+2e8FliE2l515utba53SNIqngC/0QVpy0ouZVWtqw5ILUuFFdDMWsPHGPZ58ILuKLag3DsR
        D+Qz4kd8PcrWcRz7V9AYnSvLQVKWVam9Kgx7F5y32FTTBavEgmx0WpripI9Z7G+0/xP9gvn1WRt+Fqx9O/o5qDTf
        +5qbUyF3zouM+gqKuv1nUt9mvKFQCvplnwOS67Qprg87f7L91JAg8U3Uam5ey2vY0e7Su1IDz4Am16RHYZG16Sk+
        BUEs5m7uQ84D+brQgvyOepBA/y6SZGBSsI5YnUuWWBB3NYVEPZUMW9/J98hGKqAqWNmLCs1P7sV73H2N6AovQyfL
        q1hP7Gks9wI5Pkh2TugQJ8nFm9KgoMRamnLO2zP3DcxITY8f/HdKAAAAAElFTkSuQmCC
        """

    private static let trayLight1xBase64 = """
        iVBORw0KGgoAAAANSUhEUgAAABIAAAASCAYAAABWzo5XAAAABGdBTUEAALGPC/xhBQAAACBjSFJNAAB6JgAAgIQA
        APoAAACA6AAAdTAAAOpgAAA6mAAAF3CculE8AAAARGVYSWZNTQAqAAAACAABh2kABAAAAAEAAAAaAAAAAAADoAEA
        AwAAAAEAAQAAoAIABAAAAAEAAAASoAMABAAAAAEAAAASAAAAAJqpslUAAAHJaVRYdFhNTDpjb20uYWRvYmUueG1w
        AAAAAAA8eDp4bXBtZXRhIHhtbG5zOng9ImFkb2JlOm5zOm1ldGEvIiB4OnhtcHRrPSJYTVAgQ29yZSA2LjAuMCI+
        CiAgIDxyZGY6UkRGIHhtbG5zOnJkZj0iaHR0cDovL3d3dy53My5vcmcvMTk5OS8wMi8yMi1yZGYtc3ludGF4LW5z
        IyI+CiAgICAgIDxyZGY6RGVzY3JpcHRpb24gcmRmOmFib3V0PSIiCiAgICAgICAgICAgIHhtbG5zOmV4aWY9Imh0
        dHA6Ly9ucy5hZG9iZS5jb20vZXhpZi8xLjAvIj4KICAgICAgICAgPGV4aWY6Q29sb3JTcGFjZT4xPC9leGlmOkNv
        bG9yU3BhY2U+CiAgICAgICAgIDxleGlmOlBpeGVsWERpbWVuc2lvbj4xODwvZXhpZjpQaXhlbFhEaW1lbnNpb24+
        CiAgICAgICAgIDxleGlmOlBpeGVsWURpbWVuc2lvbj4xODwvZXhpZjpQaXhlbFlEaW1lbnNpb24+CiAgICAgIDwv
        cmRmOkRlc2NyaXB0aW9uPgogICA8L3JkZjpSREY+CjwveDp4bXBtZXRhPgr2zstcAAABtklEQVQ4Eb3US4hPURwH
        8PEuj0KJPEMSFiyYklJCVorsPLK28i5hhdVkIyIW0iwsKGwMWRAKsZJHeYZYeEtmkmnw+XJv3Tvzn5386jO/c849
        c+49v3P6NzX9h1jvHU95ywNe8IHTjKMW/Wq9v51B0kVWcpQuhvKZM/ThBHd5RK9x1pMrnOJX4UelnbEtdNJMw1ho
        NFtpJf+Qr7lECzfJtsrF92jf4k/0LRtF3iQfZx1tPCbbf8UXrnOZxBwmMzad7gvNMlbWLV/QzkcOkdqM5j6J5dxm
        aTp5WI3XOiMYzJtCqzyBYUwkc2aSMqROGznS359qfNXJScznJHfIxBV0FHmzfJUslJekZrWtHdYfxUPmcp6czm5y
        f/aSK5Dr8Y1alF90zuh7drCWrUwp2s/kecxgPHnhGMqofdFiowtYxQ0GsogNRXu/nENIbY7RI8pTSyHbuMdOcgiz
        SZFXk9P5zid+0iPKreVBCy+LGWvkZSRvp4MnNNMwqgu9MyP1uMA2DnKAkTxnOtNoGNWFuk9YYqCL4aSgeVEO5BpT
        qUVqUcYujX20M4T8hPQWAzyYRCe5Ernx/yZ+AzYuZxCb0vdSAAAAAElFTkSuQmCC
        """

    private static let trayLight2xBase64 = """
        iVBORw0KGgoAAAANSUhEUgAAACQAAAAkCAYAAADhAJiYAAAABGdBTUEAALGPC/xhBQAAACBjSFJNAAB6JgAAgIQA
        APoAAACA6AAAdTAAAOpgAAA6mAAAF3CculE8AAAARGVYSWZNTQAqAAAACAABh2kABAAAAAEAAAAaAAAAAAADoAEA
        AwAAAAEAAQAAoAIABAAAAAEAAAAkoAMABAAAAAEAAAAkAAAAACoO4/wAAAHJaVRYdFhNTDpjb20uYWRvYmUueG1w
        AAAAAAA8eDp4bXBtZXRhIHhtbG5zOng9ImFkb2JlOm5zOm1ldGEvIiB4OnhtcHRrPSJYTVAgQ29yZSA2LjAuMCI+
        CiAgIDxyZGY6UkRGIHhtbG5zOnJkZj0iaHR0cDovL3d3dy53My5vcmcvMTk5OS8wMi8yMi1yZGYtc3ludGF4LW5z
        IyI+CiAgICAgIDxyZGY6RGVzY3JpcHRpb24gcmRmOmFib3V0PSIiCiAgICAgICAgICAgIHhtbG5zOmV4aWY9Imh0
        dHA6Ly9ucy5hZG9iZS5jb20vZXhpZi8xLjAvIj4KICAgICAgICAgPGV4aWY6Q29sb3JTcGFjZT4xPC9leGlmOkNv
        bG9yU3BhY2U+CiAgICAgICAgIDxleGlmOlBpeGVsWERpbWVuc2lvbj4zNjwvZXhpZjpQaXhlbFhEaW1lbnNpb24+
        CiAgICAgICAgIDxleGlmOlBpeGVsWURpbWVuc2lvbj4zNjwvZXhpZjpQaXhlbFlEaW1lbnNpb24+CiAgICAgIDwv
        cmRmOkRlc2NyaXB0aW9uPgogICA8L3JkZjpSREY+CjwveDp4bXBtZXRhPgp5RB5TAAAEi0lEQVRYCe2WaYiVZRTH
        tVIjIqE9C7Qio4VKiswspUXRSjIh60v1JbehCIWyJIj6UCBt0q7RtOCUlmuJEVYalVpQUR8SSnJwbdEsIrL99xvP
        mZ473pm5d5r5EPSH3z3POc/znve8z/K+t1ev/9VzMzCe1IvgW/irCsZfgSuhZvWueeQ/A0fRnAcDI7QDuwo+Dl9z
        NlwMR+ugzTAFVup0p14lWc7GW7S9cV+4BCYW6PcD+x2X17xOu1t0GFnWgYm3wwVwFDTBHsgbltb4C3AkDIctYP+H
        YL5/pbVcbbI1keWx8MsCOmrPjetcMsd9EH6XzOwiiU/2cvhlAbsiNjNsc5UxrxHrD/lwD9OuW6dwhTf+FQbBS1AW
        kk+7hLhLMTL6Z4V9J2xesxx/IPwc8VOxFdqvwtvXuTlCDdiL4JpiyL3RXoE9B94D98oGOB3cXyOg1DicsTAtgpm/
        HNNh+zd6d8aIb7D5pHfSNpn+FWGPxa4Hl+JLeAp8BznmibC2XV5lPvPXLGfEBI/ADdHW3wZ9wJtuBPs9QQfAgzAG
        HHcGPABr4HYwlkyiPSd8XxGt6mjJTKxWw7U2QrOxE+BEeBSmwv3wO8yAwfATNMNQ2A1tdTWBtyM4um1ne/4COnwi
        tRXy6Q6m7XT7PvL4W0g/SH1Gowmcsa/BF+ZK+AEyxzbaSt+DUpOyIE9Ymej58G8Kez32fHgOhkVsCHZQtM/CfgJv
        wOaImS/z1l3Q0iJJFjaP2HewDNTncB8shjdBuUe+amntfSD3k9+7zJF5X4wxnZqcIQeWS+aJ2QGrQc0Cb3IonAYD
        QPkNuw4uB/uvgizIfMp43QW5/l7oEb0V1HToC2PAPpevrY4hcBDMBceoLhc0ios9KSaSRvAGpTwp9vkpaSvHN0B/
        +BPyK9+lguaTwBvJ3XAEePNJoPyePQv2u0/6QKnzcOwbAlOiPQ6rsqDylDXt7dr31+PsupvMaXZPHA/rwJh7ZSy4
        mfU9XdX0BUE3t9oOm8BXgKqroFxrX27qBNgNJvFpbwMLWQ+DoZp8UztmKFwa7WnYVF0FmUh86U2ADfAuKGfHvsd1
        Qj71PeDGVReCY+4Iuwz7C5RLWldBe7j4adgCJnYzumzDwn8SW8r95cnLgjbR9kQuguXgX4xcOpotqlbQ/Oxsz/qN
        sqDGGLA2fPdP6kAajpkaAfeT/nHgDN8V/kxsqY9wHFdu6k4LMsEK+AP8Epsg8Tt1JtwIvhZSn9LI2XBszuohOSBs
        FrQ1fMfWVNBwBjp4Z9gsSOtSLIFnQO0PxkfqoB8hC2oJFD+5ZHUXZI6FUBZiuzlifuFHgJoM5bgF+H5CjM2AUp3O
        UEf/h/ImvcmYa+7Tjwdnxal2Jtz8KZd6IqyKgGO7TT5p3ixPnntIXQZZ8MZou+eUH9Pys9MSjJ9Ol8x3ST3yiDsr
        38No8OSdC+6Jh8C+XWBfzr6xlNe3lSvQqnoL8u39fuvVlQ1fjF2RM92q9gpqYMRJYPXT4XBQjeDG7qoGcOFk8ANt
        XnUy3AJzdCqmy0CoouoM9rBtr5Yevu1/Lf3fq5qjciyGbDAAAAAASUVORK5CYII=
        """

    private final class ImmutableImageBox: @unchecked Sendable {
        let image: NSImage
        init(_ image: NSImage) { self.image = image }
    }

    private static let trayDarkBox = ImmutableImageBox(
        makeTrayImage(oneXBase64: trayDark1xBase64, twoXBase64: trayDark2xBase64)
    )

    private static let trayLightBox = ImmutableImageBox(
        makeTrayImage(oneXBase64: trayLight1xBase64, twoXBase64: trayLight2xBase64)
    )

    /// Multi-representation 18x18 pt white-ink archway tray icon for dark menu bars and Dark mode.
    public static var trayDarkImage: NSImage { trayDarkBox.image }

    /// Multi-representation 18x18 pt black-ink shaded archway tray icon for light menu bars.
    public static var trayLightImage: NSImage { trayLightBox.image }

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

    private static let trayCanvasHeight: CGFloat = 22
    private static let iconOnlyCanvasWidth: CGFloat = 20
    private static let speedCanvasWidth: CGFloat = 68

    /// Builds a dynamic non-template 18x18 pt status bar image that preserves distinct dark-vs-
    /// light archway shading at render time, overlays a crisp high-contrast dot during
    /// `LockdownHold` (red) or captive-portal bypass (orange), and optionally renders a bottom-
    /// right Surge-style `R`/`G`/`D` micro-badge when no emergency state is active (V008).
    public static func statusBarImage(
        appearanceOverride: VelumThemeMode,
        lockdownHold: Bool,
        captiveBypass: Bool,
        outboundModeBadge: OutboundMode? = nil
    ) -> NSImage {
        let image = NSImage(size: trayPointSize, flipped: false) { rect in
            drawTrayIcon(
                in: rect,
                appearanceOverride: appearanceOverride,
                lockdownHold: lockdownHold,
                captiveBypass: captiveBypass,
                outboundModeBadge: outboundModeBadge
            )
            return true
        }
        image.isTemplate = false
        image.accessibilityDescription = "Velum"
        return image
    }

    /// Builds a fixed-width, optically centered menu bar canvas (`20x22` icon-only or `68x22` with
    /// stacked upload/download rates) so live traffic updates never cause horizontal status-item
    /// jitter or AppKit baseline drift (`V008`).
    public static func statusBarCanvasImage(
        appearanceOverride: VelumThemeMode,
        lockdownHold: Bool,
        captiveBypass: Bool,
        outboundModeBadge: OutboundMode?,
        showSpeed: Bool,
        uploadBps: UInt64,
        downloadBps: UInt64
    ) -> NSImage {
        if !showSpeed {
            let canvasSize = NSSize(width: iconOnlyCanvasWidth, height: trayCanvasHeight)
            let image = NSImage(size: canvasSize, flipped: false) { _ in
                drawTrayIcon(
                    in: CGRect(x: 1.0, y: 2.0, width: 18.0, height: 18.0),
                    appearanceOverride: appearanceOverride,
                    lockdownHold: lockdownHold,
                    captiveBypass: captiveBypass,
                    outboundModeBadge: outboundModeBadge
                )
                return true
            }
            image.isTemplate = false
            image.accessibilityDescription = "Velum"
            return image
        }

        let upRateText = VelumFormatters.compactRate(uploadBps)
        let downRateText = VelumFormatters.compactRate(downloadBps)
        let canvasSize = NSSize(width: speedCanvasWidth, height: trayCanvasHeight)
        let image = NSImage(size: canvasSize, flipped: false) { _ in
            let useDark = resolveUseDarkTrayIcon(
                drawingAppearance: NSAppearance.currentDrawing(),
                preference: appearanceOverride
            )
            // Keep icon centered at midY = 11.0 so the two-line speed block shares its optical axis.
            drawTrayIcon(
                in: CGRect(x: 0.0, y: 2.0, width: 18.0, height: 18.0),
                appearanceOverride: appearanceOverride,
                lockdownHold: lockdownHold,
                captiveBypass: captiveBypass,
                outboundModeBadge: outboundModeBadge
            )

            let font = NSFont.monospacedDigitSystemFont(ofSize: 8.5, weight: .medium)
            let lineHeight = NSAttributedString(
                string: "0 B/s",
                attributes: [.font: font]
            ).size().height
            let halfGap: CGFloat = 0.5
            let midY: CGFloat = trayCanvasHeight / 2.0
            let topRowY = midY + halfGap
            let bottomRowY = midY - halfGap - lineHeight

            let upArrowColor = NSColor(srgbRed: 0.96, green: 0.26, blue: 0.21, alpha: 1.0)
            let downArrowColor = NSColor(srgbRed: 0.04, green: 0.52, blue: 1.0, alpha: 1.0)
            let inkColor: NSColor = useDark
                ? NSColor(white: 0.98, alpha: 0.96)
                : NSColor(white: 0.06, alpha: 0.94)

            let upArrow = NSAttributedString(
                string: "\u{2191}",
                attributes: [.font: font, .foregroundColor: upArrowColor]
            )
            let downArrow = NSAttributedString(
                string: "\u{2193}",
                attributes: [.font: font, .foregroundColor: downArrowColor]
            )
            upArrow.draw(at: NSPoint(x: 21.0, y: topRowY))
            downArrow.draw(at: NSPoint(x: 21.0, y: bottomRowY))

            let upRate = NSAttributedString(
                string: upRateText,
                attributes: [.font: font, .foregroundColor: inkColor]
            )
            let downRate = NSAttributedString(
                string: downRateText,
                attributes: [.font: font, .foregroundColor: inkColor]
            )
            let rateMinX: CGFloat = 27.0
            let rateMaxX: CGFloat = 67.5
            upRate.draw(at: NSPoint(x: max(rateMinX, rateMaxX - upRate.size().width), y: topRowY))
            downRate.draw(
                at: NSPoint(x: max(rateMinX, rateMaxX - downRate.size().width), y: bottomRowY)
            )
            return true
        }
        image.isTemplate = false
        image.accessibilityDescription = "Velum"
        return image
    }

    /// 7x7 Retina pixel-art glyphs (`R`, `G`, `D`) matching the 2-px stroke weight and stepped
    /// pixel aesthetic of `TrayIconDark` / `TrayIconLight` (`V011`).
    private static let pixelBadgeGlyphR: [StaticString] = [
        "######.",
        "##...##",
        "##...##",
        "######.",
        "##..##.",
        "##...##",
        "##...##",
    ]

    private static let pixelBadgeGlyphG: [StaticString] = [
        ".#####.",
        "##...##",
        "##.....",
        "##..###",
        "##...##",
        "##...##",
        ".#####.",
    ]

    private static let pixelBadgeGlyphD: [StaticString] = [
        "#####..",
        "##..##.",
        "##...##",
        "##...##",
        "##...##",
        "##..##.",
        "#####..",
    ]

    /// Draws the 18x18 pt archway glyph plus either the emergency status dot or a pixel-art hollow
    /// keycap `R`/`G`/`D` outbound mode micro-badge knocked out cleanly via `.destinationOut`
    /// transparency so colored menu bars never show an opaque black halo (`V008`, `V011`).
    private static func drawTrayIcon(
        in rect: CGRect,
        appearanceOverride: VelumThemeMode,
        lockdownHold: Bool,
        captiveBypass: Bool,
        outboundModeBadge: OutboundMode?
    ) {
        let useDark = resolveUseDarkTrayIcon(
            drawingAppearance: NSAppearance.currentDrawing(),
            preference: appearanceOverride
        )
        let baseIcon = useDark ? trayDarkImage : trayLightImage
        baseIcon.draw(in: rect, from: .zero, operation: .sourceOver, fraction: 1.0)

        let scaleX = rect.width / trayPointSize.width
        let scaleY = rect.height / trayPointSize.height

        if lockdownHold || captiveBypass {
            let badgeColor: NSColor = lockdownHold ? .systemRed : .systemOrange
            let dotRect = CGRect(
                x: rect.minX + 12.0 * scaleX,
                y: rect.minY + 1.0 * scaleY,
                width: 5.5 * scaleX,
                height: 5.5 * scaleY
            )
            let moatPath = NSBezierPath(
                ovalIn: dotRect.insetBy(dx: -1.0 * scaleX, dy: -1.0 * scaleY)
            )
            let savedOp = NSGraphicsContext.current?.compositingOperation
            NSGraphicsContext.current?.compositingOperation = .destinationOut
            NSColor.black.setFill()
            moatPath.fill()
            if let savedOp {
                NSGraphicsContext.current?.compositingOperation = savedOp
            }
            let dotPath = NSBezierPath(ovalIn: dotRect)
            badgeColor.setFill()
            dotPath.fill()
            return
        }

        guard let mode = outboundModeBadge else { return }

        // Operate on the 36x36 (@2x Retina, 0.5 pt cell) integer pixel grid aligned flush with the
        // archway stone plinth baseline (`pyTop = 33`), disabling interpolation for crisp edges.
        let savedInterpolation = NSGraphicsContext.current?.imageInterpolation
        NSGraphicsContext.current?.imageInterpolation = .none
        defer {
            if let savedInterpolation {
                NSGraphicsContext.current?.imageInterpolation = savedInterpolation
            }
        }

        let cellW = 0.5 * scaleX
        let cellH = 0.5 * scaleY
        let inkColor: NSColor = useDark
            ? NSColor(calibratedWhite: 1.0, alpha: 0.98)
            : NSColor(calibratedWhite: 0.06, alpha: 0.94)

        func pixelRect(_ px: Int, _ pyTop: Int) -> NSRect {
            NSRect(
                x: rect.minX + CGFloat(px) * cellW,
                y: rect.maxY - CGFloat(pyTop + 1) * cellH,
                width: cellW,
                height: cellH
            )
        }

        // 1. Punch out a 2-px transparent moat (`px: 18..35`, `pyTop: 17..35`) via `.destinationOut`
        // so the menu bar wallpaper shows cleanly between the archway and the pixel keycap.
        NSColor.black.setFill()
        for py in 17...35 {
            for px in 18...35 {
                let dx = min(px - 18, 35 - px)
                let dy = min(py - 17, 35 - py)
                if dx + dy >= 2 {
                    pixelRect(px, py).fill(using: .destinationOut)
                }
            }
        }

        // 2. Draw the 15x15 hollow stepped-corner pixel keycap frame (`px: 20..34`, `pyTop: 19..33`)
        // matching the archway's 2-px monochrome line weight.
        inkColor.setFill()
        for py in 19...33 {
            for px in 20...34 {
                let dx = min(px - 20, 34 - px)
                let dy = min(py - 19, 33 - py)
                if dx + dy < 2 { continue }
                let isInterior =
                    px >= 22 && px <= 32
                    && py >= 21 && py <= 31
                    && (min(px - 22, 32 - px) + min(py - 21, 31 - py) >= 1)
                if !isInterior {
                    pixelRect(px, py).fill(using: .sourceOver)
                }
            }
        }

        // 3. Draw the 7x7 pixel-art mode letter centered inside the hollow keycap (`24..30`, `23..29`).
        let glyphRows: [StaticString]
        switch mode {
        case .rule: glyphRows = pixelBadgeGlyphR
        case .global: glyphRows = pixelBadgeGlyphG
        case .direct: glyphRows = pixelBadgeGlyphD
        }
        for (gy, rowStr) in glyphRows.enumerated() {
            rowStr.withUTF8Buffer { buf in
                for (gx, byte) in buf.enumerated() where byte == UInt8(ascii: "#") {
                    pixelRect(24 + gx, 23 + gy).fill(using: .sourceOver)
                }
            }
        }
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
