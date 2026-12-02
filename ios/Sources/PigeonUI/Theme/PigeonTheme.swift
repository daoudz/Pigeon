import CoreGraphics
import Foundation
import ImageIO
import Photos
import SwiftUI
import UniformTypeIdentifiers
#if canImport(PigeonCore)
import PigeonCore
#endif
#if canImport(UIKit)
import UIKit
#elseif canImport(AppKit)
import AppKit
#endif

/// `Transferable` JPEG wrapper so iOS `ShareLink` exports decrypted photos as real `public.jpeg` images
/// (enabling native "Save Image", AirDrop, Messages, and Photos integration).
public struct ShareableEncryptedPhoto: Transferable, Sendable {
    public let jpegData: Data

    public init(jpegData: Data) {
        self.jpegData = jpegData
    }

    public static var transferRepresentation: some TransferRepresentation {
        DataRepresentation(exportedContentType: .jpeg) { item in
            item.jpegData
        }
    }
}

/// Apple Human Interface Guidelines (HIG) Design System & Platform Helpers for Pigeon iOS.
public enum PigeonTheme {
    // Core Surfaces
    public static let background = Color(red: 0.043, green: 0.063, blue: 0.094)       // #0B1017
    public static let surface = Color(red: 0.086, green: 0.118, blue: 0.169)          // #161E2B
    public static let surfaceElevated = Color(red: 0.125, green: 0.169, blue: 0.239)  // #202B3D
    public static let borderSubtle = Color.white.opacity(0.09)

    // Brand & Semantic Accents (WCAG High Contrast on Dark Surfaces)
    public static let emerald = Color(red: 0.000, green: 0.902, blue: 0.463)          // #00E676
    public static let emeraldDark = Color(red: 0.000, green: 0.698, blue: 0.282)      // #00B248
    public static let cyanAccent = Color(red: 0.161, green: 0.714, blue: 0.965)       // #29B6F6
    public static let danger = Color(red: 1.000, green: 0.322, blue: 0.322)           // #FF5252
    public static let warning = Color(red: 1.000, green: 0.800, blue: 0.200)          // #FFCC33

    // Typography Colors
    public static let textPrimary = Color(red: 0.961, green: 0.969, blue: 0.980)      // #F5F7FA
    public static let textSecondary = Color(red: 0.604, green: 0.655, blue: 0.737)    // #9AA7BC
    public static let textMuted = Color(red: 0.435, green: 0.490, blue: 0.576)

    // Chat Bubbles
    public static let outgoingBubble = Color(red: 0.047, green: 0.263, blue: 0.196)
    public static let incomingBubble = Color(red: 0.122, green: 0.165, blue: 0.235)

    private final class CachedCGImageBox: NSObject {
        let image: CGImage
        init(_ image: CGImage) { self.image = image }
    }

    nonisolated(unsafe) private static let decodedImageCache: NSCache<NSString, CachedCGImageBox> = {
        let cache = NSCache<NSString, CachedCGImageBox>()
        cache.countLimit = 48
        return cache
    }()

    private static let rfc3986Unreserved = CharacterSet.alphanumerics
        .union(CharacterSet(charactersIn: "-._~"))

    // MARK: - Cross-Platform Clipboard, Haptics, SMS & Image Helpers

    @MainActor
    public static func copyToClipboard(_ text: String) {
        #if canImport(UIKit)
        UIPasteboard.general.string = text
        #elseif canImport(AppKit)
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(text, forType: .string)
        #endif
    }

    @MainActor
    @discardableResult
    public static func copyImageToClipboard(_ imageData: Data) -> Bool {
        guard !imageData.isEmpty else { return false }
        #if canImport(UIKit)
        guard let image = UIImage(data: imageData) else { return false }
        UIPasteboard.general.image = image
        return true
        #elseif canImport(AppKit)
        guard let image = NSImage(data: imageData) else { return false }
        NSPasteboard.general.clearContents()
        return NSPasteboard.general.writeObjects([image])
        #else
        return false
        #endif
    }

    public static func saveImageToPhotoLibrary(_ jpegData: Data) async -> Bool {
        guard !jpegData.isEmpty else { return false }
        #if os(iOS)
        let status = PHPhotoLibrary.authorizationStatus(for: .addOnly)
        let isAuthorized: Bool
        switch status {
        case .authorized, .limited:
            isAuthorized = true
        case .notDetermined:
            let requested = await PHPhotoLibrary.requestAuthorization(for: .addOnly)
            isAuthorized = (requested == .authorized || requested == .limited)
        default:
            isAuthorized = false
        }
        guard isAuthorized else { return false }
        return await withCheckedContinuation { continuation in
            PHPhotoLibrary.shared().performChanges {
                let req = PHAssetCreationRequest.forAsset()
                req.addResource(with: .photo, data: jpegData, options: nil)
            } completionHandler: { success, _ in
                continuation.resume(returning: success)
            }
        }
        #else
        return false
        #endif
    }

    @MainActor
    public static func readFromClipboard() -> String? {
        #if canImport(UIKit)
        return UIPasteboard.general.string
        #elseif canImport(AppKit)
        return NSPasteboard.general.string(forType: .string)
        #else
        return nil
        #endif
    }

    @MainActor
    public static func impactHaptic(light: Bool = false) {
        #if canImport(UIKit) && os(iOS)
        let generator = UIImpactFeedbackGenerator(style: light ? .light : .medium)
        generator.impactOccurred()
        #endif
    }

    @MainActor
    public static func notificationHaptic(isSuccess: Bool) {
        #if canImport(UIKit) && os(iOS)
        let generator = UINotificationFeedbackGenerator()
        generator.notificationOccurred(isSuccess ? .success : .warning)
        #endif
    }

    /// Constructs a properly percent-encoded iOS `sms:` URL where `&`, `=`, `+`, `?`, and newlines
    /// inside `body` (including `pigeon://call/join?token=PGN1...`) are RFC 3986 encoded and never truncated.
    public static func makeSmsComposerURL(phone: String, body: String) -> URL? {
        let trimmedPhone = phone.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmedPhone.isEmpty else { return nil }
        let phoneAllowed = CharacterSet.alphanumerics.union(CharacterSet(charactersIn: "+-()."))
        guard let cleanPhone = trimmedPhone.addingPercentEncoding(withAllowedCharacters: phoneAllowed),
              let encodedBody = body.addingPercentEncoding(withAllowedCharacters: rfc3986Unreserved) else {
            return nil
        }
        return URL(string: "sms:\(cleanPhone)?body=\(encodedBody)")
    }

    @MainActor
    public static func openSmsComposer(phone: String, body: String) -> Bool {
        #if canImport(UIKit) && os(iOS)
        if let url = makeSmsComposerURL(phone: phone, body: body) {
            UIApplication.shared.open(url)
            return true
        }
        #endif
        return false
    }

    @MainActor
    public static func openAppSettings() {
        #if canImport(UIKit) && os(iOS)
        if let url = URL(string: UIApplication.openSettingsURLString) {
            UIApplication.shared.open(url)
        }
        #endif
    }

    /// Decodes compressed JPEG/PNG `Data` into a SwiftUI `Image` via `ImageIO` with EXIF orientation support
    /// and an `NSCache` fast-path so chat bubbles never re-decode JPEGs during 12.5 Hz audio meter updates.
    public static func decodeSwiftUIImage(from data: Data, cacheKey: String? = nil) -> Image? {
        guard !data.isEmpty else { return nil }
        let resolvedKey = cacheKey.map { "\($0)-\(data.count)" as NSString }
        if let resolvedKey, let cached = decodedImageCache.object(forKey: resolvedKey) {
            return Image(decorative: cached.image, scale: 1.0, orientation: .up)
        }

        guard let src = CGImageSourceCreateWithData(data as CFData, nil),
              CGImageSourceGetCount(src) > 0 else {
            return nil
        }
        let thumbOpts: [CFString: Any] = [
            kCGImageSourceCreateThumbnailFromImageAlways: true,
            kCGImageSourceCreateThumbnailWithTransform: true,
            kCGImageSourceShouldCacheImmediately: true,
            kCGImageSourceThumbnailMaxPixelSize: ImageCompressor.maxDimensionPx
        ]
        guard let cgImg = CGImageSourceCreateThumbnailAtIndex(src, 0, thumbOpts as CFDictionary)
                ?? CGImageSourceCreateImageAtIndex(src, 0, nil) else {
            return nil
        }
        if let resolvedKey {
            decodedImageCache.setObject(CachedCGImageBox(cgImg), forKey: resolvedKey)
        }
        return Image(decorative: cgImg, scale: 1.0, orientation: .up)
    }
}

public struct PigeonCardModifier: ViewModifier {
    var borderColor: Color = PigeonTheme.borderSubtle
    var background: Color = PigeonTheme.surface

    public func body(content: Content) -> some View {
        content
            .padding(16)
            .background(
                RoundedRectangle(cornerRadius: 18, style: .continuous)
                    .fill(background)
            )
            .overlay(
                RoundedRectangle(cornerRadius: 18, style: .continuous)
                    .strokeBorder(borderColor, lineWidth: 1)
            )
    }
}

public struct PigeonActionSurfaceModifier: ViewModifier {
    var tint: Color
    var height: CGFloat
    var cornerRadius: CGFloat
    var expandHorizontally: Bool
    var fillOpacity: Double

    public func body(content: Content) -> some View {
        content
            .foregroundStyle(tint)
            .frame(maxWidth: expandHorizontally ? .infinity : nil)
            .frame(height: height)
            .background(
                RoundedRectangle(cornerRadius: cornerRadius, style: .continuous)
                    .fill(tint.opacity(fillOpacity))
            )
            .overlay(
                RoundedRectangle(cornerRadius: cornerRadius, style: .continuous)
                    .strokeBorder(tint.opacity(0.42), lineWidth: 1)
            )
            .contentShape(RoundedRectangle(cornerRadius: cornerRadius, style: .continuous))
    }
}

extension View {
    public func pigeonCard(
        borderColor: Color = PigeonTheme.borderSubtle,
        background: Color = PigeonTheme.surface
    ) -> some View {
        modifier(PigeonCardModifier(borderColor: borderColor, background: background))
    }

    public func pigeonActionSurface(
        tint: Color,
        height: CGFloat = 44,
        cornerRadius: CGFloat = 12,
        expandHorizontally: Bool = true,
        fillOpacity: Double = 0.14
    ) -> some View {
        modifier(
            PigeonActionSurfaceModifier(
                tint: tint,
                height: height,
                cornerRadius: cornerRadius,
                expandHorizontally: expandHorizontally,
                fillOpacity: fillOpacity
            )
        )
    }
}
