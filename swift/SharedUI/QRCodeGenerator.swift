import Foundation
#if canImport(CoreImage)
import CoreImage
#endif
#if canImport(SwiftUI)
import SwiftUI
#endif

/// Generates crisp non-interpolated QR codes via `CoreImage` (`CIQRCodeGenerator`) for local
/// Telegram `tg://proxy?...` deep links without external dependencies (V001).
public enum QRCodeGenerator {
    #if canImport(CoreImage)
    /// Renders `payload` as a crisp scaled `CGImage`, returning `nil` if the input is empty or
    /// exceeds QR capacity.
    public static func generateCGImage(from payload: String, scale: CGFloat = 8) -> CGImage? {
        guard !payload.isEmpty, let data = payload.data(using: .utf8) else {
            return nil
        }
        guard let filter = CIFilter(name: "CIQRCodeGenerator") else {
            return nil
        }
        filter.setValue(data, forKey: "inputMessage")
        filter.setValue("M", forKey: "inputCorrectionLevel")
        guard let outputImage = filter.outputImage else {
            return nil
        }

        let clampedScale = max(1, scale)
        let scaled = outputImage.transformed(
            by: CGAffineTransform(scaleX: clampedScale, y: clampedScale)
        )
        let context = CIContext(options: [.useSoftwareRenderer: false])
        return context.createCGImage(scaled, from: scaled.extent)
    }
    #endif

    #if canImport(CoreImage) && canImport(SwiftUI)
    /// Renders `payload` as a SwiftUI `Image` with `.interpolation(.none)` for crisp QR modules.
    public static func generateSwiftUIImage(from payload: String, scale: CGFloat = 8) -> Image? {
        guard let cgImage = generateCGImage(from: payload, scale: scale) else {
            return nil
        }
        return Image(decorative: cgImage, scale: 1.0)
            .interpolation(.none)
            .resizable()
    }
    #endif
}
