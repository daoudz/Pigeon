import SwiftUI
#if canImport(PigeonCore)
import PigeonCore
#endif

/// Live normalized dB audio level bar for Microphone ("You") and Speaker ("Peer").
public struct AudioLevelMeterView: View {
    public let label: String
    public let iconName: String
    public let level: Int // 0...100
    public let tintColor: Color
    public var isMuted: Bool = false

    public init(
        label: String,
        iconName: String,
        level: Int,
        tintColor: Color,
        isMuted: Bool = false
    ) {
        self.label = label
        self.iconName = iconName
        self.level = max(0, min(100, level))
        self.tintColor = tintColor
        self.isMuted = isMuted
    }

    public var body: some View {
        HStack(spacing: 8) {
            Image(systemName: iconName)
                .font(.caption.weight(.semibold))
                .foregroundStyle(isMuted ? PigeonTheme.danger : tintColor)
                .frame(width: 14)

            Text(label)
                .font(.caption.weight(.medium))
                .foregroundStyle(PigeonTheme.textSecondary)
                .lineLimit(1)

            GeometryReader { geo in
                ZStack(alignment: .leading) {
                    Capsule()
                        .fill(PigeonTheme.surfaceElevated)
                        .frame(height: 6)

                    Capsule()
                        .fill(isMuted ? PigeonTheme.danger.opacity(0.45) : tintColor)
                        .frame(
                            width: max(4, geo.size.width * CGFloat(isMuted ? 0 : level) / 100.0),
                            height: 6
                        )
                        .animation(.linear(duration: 0.08), value: level)
                }
                .frame(maxHeight: .infinity, alignment: .center)
            }
            .frame(height: 12)
        }
        .accessibilityElement(children: .combine)
        .accessibilityLabel("\(label) audio level")
        .accessibilityValue(isMuted ? "Muted" : "\(level) percent")
    }
}
