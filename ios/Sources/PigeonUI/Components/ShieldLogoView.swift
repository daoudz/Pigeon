import SwiftUI
#if canImport(PigeonCore)
import PigeonCore
#endif

/// Custom vector Pigeon Security Shield emblem matching Android's `ic_lock_shield` artwork,
/// enhanced with smooth concentric pulse rings during active encryption or voice activity.
public struct ShieldLogoView: View {
    public var size: CGFloat = 38
    public var isPulsing: Bool = false
    public var accentColor: Color = PigeonTheme.emerald

    @State private var animateRing = false

    public init(size: CGFloat = 38, isPulsing: Bool = false, accentColor: Color = PigeonTheme.emerald) {
        self.size = size
        self.isPulsing = isPulsing
        self.accentColor = accentColor
    }

    public var body: some View {
        ZStack {
            if isPulsing {
                Circle()
                    .stroke(accentColor.opacity(0.35), lineWidth: 2)
                    .frame(width: size * 1.45, height: size * 1.45)
                    .scaleEffect(animateRing ? 1.25 : 0.88)
                    .opacity(animateRing ? 0.0 : 0.85)
                    .animation(
                        .easeOut(duration: 1.6).repeatForever(autoreverses: false),
                        value: animateRing
                    )
            }

            Circle()
                .fill(accentColor.opacity(0.14))
                .frame(width: size * 1.15, height: size * 1.15)

            Image(systemName: "checkmark.shield.fill")
                .symbolRenderingMode(.hierarchical)
                .font(.system(size: size * 0.62, weight: .semibold))
                .foregroundStyle(accentColor)
        }
        .onAppear {
            if isPulsing {
                animateRing = true
            }
        }
        .onChange(of: isPulsing) { _, newValue in
            animateRing = newValue
        }
        .accessibilityHidden(true)
    }
}
