import CoreGraphics
import Foundation
import ImageIO
import UniformTypeIdentifiers

public enum ImageCompressorError: Error, LocalizedError, Equatable {
    case emptyImageData
    case invalidImageSource
    case downsampleFailed
    case jpegEncodingFailed
    case exceedsSizeLimit(Int)

    public var errorDescription: String? {
        switch self {
        case .emptyImageData:
            return "Selected image data is empty"
        case .invalidImageSource:
            return "Selected file is not a valid image"
        case .downsampleFailed:
            return "Failed to downsample image for encrypted sharing"
        case .jpegEncodingFailed:
            return "Failed to encode JPEG image"
        case .exceedsSizeLimit(let bytes):
            return "Compressed image (\(bytes / 1024) KB) exceeds the 2 MB encrypted transfer limit"
        }
    }
}

/// Memory-safe Apple `ImageIO` downsampler and JPEG compressor for P2P encrypted image sharing.
/// Uses `CGImageSourceCreateThumbnailAtIndex` to subsample directly from compressed image streams
/// without allocating full-resolution camera bitmaps in memory.
public enum ImageCompressor {
    public static let maxDimensionPx = 1024
    public static let jpegQuality: Double = 0.78
    public static let maxImageBytes = 2 * 1024 * 1024 // 2 MB hard cap

    public static func compressDataToJpeg(
        _ rawImageData: Data,
        maxDimension: Int = maxDimensionPx,
        quality: Double = jpegQuality
    ) throws -> Data {
        guard !rawImageData.isEmpty else {
            throw ImageCompressorError.emptyImageData
        }

        let sourceOptions: [CFString: Any] = [
            kCGImageSourceShouldCache: false
        ]
        guard let source = CGImageSourceCreateWithData(rawImageData as CFData, sourceOptions as CFDictionary),
              CGImageSourceGetCount(source) > 0 else {
            throw ImageCompressorError.invalidImageSource
        }

        let thumbOptions: [CFString: Any] = [
            kCGImageSourceCreateThumbnailFromImageAlways: true,
            kCGImageSourceShouldCacheImmediately: true,
            kCGImageSourceCreateThumbnailWithTransform: true,
            kCGImageSourceThumbnailMaxPixelSize: max(64, maxDimension)
        ]

        guard let cgImage = CGImageSourceCreateThumbnailAtIndex(source, 0, thumbOptions as CFDictionary) else {
            throw ImageCompressorError.downsampleFailed
        }

        let mutableData = NSMutableData()
        guard let destination = CGImageDestinationCreateWithData(
            mutableData as CFMutableData,
            UTType.jpeg.identifier as CFString,
            1,
            nil
        ) else {
            throw ImageCompressorError.jpegEncodingFailed
        }

        let destProps: [CFString: Any] = [
            kCGImageDestinationLossyCompressionQuality: max(0.1, min(1.0, quality))
        ]
        CGImageDestinationAddImage(destination, cgImage, destProps as CFDictionary)
        guard CGImageDestinationFinalize(destination) else {
            throw ImageCompressorError.jpegEncodingFailed
        }

        let result = mutableData as Data
        guard result.count <= maxImageBytes else {
            throw ImageCompressorError.exceedsSizeLimit(result.count)
        }
        return result
    }

    /// Computes power-of-two `inSampleSize` matching Android `ImageCompressor.calculateInSampleSize`.
    public static func calculateInSampleSize(
        rawWidth: Int,
        rawHeight: Int,
        reqWidth: Int,
        reqHeight: Int
    ) -> Int {
        guard rawWidth > 0, rawHeight > 0, reqWidth > 0, reqHeight > 0 else {
            return 1
        }
        var inSampleSize = 1
        if rawHeight > reqHeight || rawWidth > reqWidth {
            let halfHeight = rawHeight / 2
            let halfWidth = rawWidth / 2
            while (halfHeight / inSampleSize) >= reqHeight || (halfWidth / inSampleSize) >= reqWidth {
                inSampleSize *= 2
            }
        }
        return max(1, inSampleSize)
    }
}
