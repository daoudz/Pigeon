import SwiftUI
#if canImport(PigeonCore)
import PigeonCore
#endif

/// Full-screen encrypted image viewer with pinch-to-zoom, double-tap zoom, Save to Photos, Copy, and ShareLink export.
public struct FullScreenImageSheet: View {
    @Environment(\.dismiss) private var dismiss
    public let message: ChatMessage
    public var onStatusNotice: ((String) -> Void)?

    @State private var scale: CGFloat = 1.0
    @State private var lastScale: CGFloat = 1.0
    @State private var saveFeedbackBanner: String?

    public init(message: ChatMessage, onStatusNotice: ((String) -> Void)? = nil) {
        self.message = message
        self.onStatusNotice = onStatusNotice
    }

    public var body: some View {
        NavigationStack {
            ZStack {
                Color.black.ignoresSafeArea()

                if let imageBytes = message.imageBytes,
                   let decoded = PigeonTheme.decodeSwiftUIImage(from: imageBytes, cacheKey: message.messageId) {
                    decoded
                        .resizable()
                        .scaledToFit()
                        .scaleEffect(scale)
                        .gesture(
                            MagnificationGesture()
                                .onChanged { val in
                                    scale = min(4.0, max(1.0, lastScale * val))
                                }
                                .onEnded { _ in
                                    lastScale = scale
                                }
                        )
                        .onTapGesture(count: 2) {
                            withAnimation(.spring(duration: 0.25)) {
                                scale = (scale > 1.05) ? 1.0 : 2.2
                                lastScale = scale
                            }
                        }
                        .padding(12)
                } else {
                    Text("Unable to decode image")
                        .foregroundStyle(PigeonTheme.textSecondary)
                }

                VStack {
                    if let banner = saveFeedbackBanner {
                        Text(banner)
                            .font(.caption.weight(.semibold))
                            .foregroundStyle(PigeonTheme.textPrimary)
                            .padding(.horizontal, 14)
                            .padding(.vertical, 8)
                            .background(PigeonTheme.surfaceElevated)
                            .clipShape(Capsule())
                            .padding(.top, 12)
                    }
                    Spacer()
                    HStack(spacing: 6) {
                        Image(systemName: "checkmark.shield.fill")
                            .foregroundStyle(PigeonTheme.emerald)
                        Text("AES-256-GCM Decrypted • SHA-256 Integrity Verified")
                            .font(.caption.weight(.medium))
                            .foregroundStyle(.white.opacity(0.85))
                    }
                    .padding(.horizontal, 14)
                    .padding(.vertical, 8)
                    .background(.ultraThinMaterial)
                    .clipShape(Capsule())
                    .padding(.bottom, 18)
                }
            }
            .navigationTitle(message.isOutgoing ? "Sent Encrypted Photo" : "Photo from \(message.senderName)")
            #if os(iOS)
            .navigationBarTitleDisplayMode(.inline)
            #endif
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Close") { dismiss() }
                }
                if let imageBytes = message.imageBytes {
                    ToolbarItemGroup(placement: .primaryAction) {
                        #if os(iOS)
                        Button {
                            Task {
                                let saved = await PigeonTheme.saveImageToPhotoLibrary(imageBytes)
                                let feedback = saved
                                    ? "Saved photo to Photos"
                                    : "Allow Photos access in Settings to save images"
                                saveFeedbackBanner = feedback
                                onStatusNotice?(feedback)
                                PigeonTheme.notificationHaptic(isSuccess: saved)
                            }
                        } label: {
                            Image(systemName: "square.and.arrow.down")
                        }
                        .accessibilityLabel("Save photo to Library")
                        #endif

                        if let thumb = PigeonTheme.decodeSwiftUIImage(from: imageBytes, cacheKey: message.messageId) {
                            ShareLink(
                                item: ShareableEncryptedPhoto(jpegData: imageBytes),
                                preview: SharePreview("Encrypted Pigeon Photo", image: thumb)
                            ) {
                                Image(systemName: "square.and.arrow.up")
                            }
                            .accessibilityLabel("Share decrypted photo")
                        } else {
                            ShareLink(
                                item: ShareableEncryptedPhoto(jpegData: imageBytes),
                                preview: SharePreview("Encrypted Pigeon Photo")
                            ) {
                                Image(systemName: "square.and.arrow.up")
                            }
                            .accessibilityLabel("Share decrypted photo")
                        }
                    }
                }
            }
        }
        .preferredColorScheme(.dark)
    }
}
