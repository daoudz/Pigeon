import SwiftUI
#if canImport(PigeonCore)
import PigeonCore
#endif

/// Real-time validation preview card shown immediately when a user pastes or scans a `PGN1` invite token.
public struct InvitePreviewCard: View {
    public let preview: Result<InviteToken, InviteTokenError>
    public let localContactHash: String
    public let onConfigureIdentityTapped: () -> Void

    public init(
        preview: Result<InviteToken, InviteTokenError>,
        localContactHash: String,
        onConfigureIdentityTapped: @escaping () -> Void
    ) {
        self.preview = preview
        self.localContactHash = localContactHash
        self.onConfigureIdentityTapped = onConfigureIdentityTapped
    }

    public var body: some View {
        switch preview {
        case .success(let token):
            let expired = token.isExpired()
            let permitted = token.isContactPermitted(localContactHash)
            let statusColor: Color = (expired || !permitted)
                ? PigeonTheme.danger
                : PigeonTheme.emerald

            VStack(alignment: .leading, spacing: 8) {
                HStack(spacing: 8) {
                    Image(systemName: expired ? "clock.badge.exclamationmark" : "checkmark.seal.fill")
                        .foregroundStyle(statusColor)

                    Text("Invite from \(token.hostDisplayName)")
                        .font(.subheadline.weight(.semibold))
                        .foregroundStyle(PigeonTheme.textPrimary)
                        .lineLimit(1)

                    Spacer()

                    Text(token.isContactRestricted ? "Contact-Locked" : "Open 1-on-1")
                        .font(.caption2.weight(.bold))
                        .padding(.horizontal, 8)
                        .padding(.vertical, 4)
                        .background(
                            Capsule().fill(
                                (token.isContactRestricted ? PigeonTheme.warning : PigeonTheme.cyanAccent).opacity(0.16)
                            )
                        )
                        .foregroundStyle(token.isContactRestricted ? PigeonTheme.warning : PigeonTheme.cyanAccent)
                }

                HStack(spacing: 12) {
                    Label(
                        expired
                            ? "Expired"
                            : "Valid (\(token.remainingSeconds() / 60)m \(token.remainingSeconds() % 60)s left)",
                        systemImage: "timer"
                    )
                    .font(.caption)
                    .foregroundStyle(expired ? PigeonTheme.danger : PigeonTheme.textSecondary)

                    Label("\(token.hostAddresses.count) endpoint(s)", systemImage: "network")
                        .font(.caption)
                        .foregroundStyle(PigeonTheme.textSecondary)
                }

                if token.isContactRestricted && !permitted {
                    Button(action: onConfigureIdentityTapped) {
                        HStack(spacing: 6) {
                            Image(systemName: "exclamationmark.triangle.fill")
                            Text("Your Phone/Handle doesn't match this locked invite. Tap to set yours.")
                                .font(.caption.weight(.medium))
                                .multilineTextAlignment(.leading)
                        }
                        .foregroundStyle(PigeonTheme.warning)
                        .padding(8)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .background(PigeonTheme.warning.opacity(0.12))
                        .clipShape(RoundedRectangle(cornerRadius: 10, style: .continuous))
                    }
                    .buttonStyle(.plain)
                }
            }
            .padding(12)
            .background(PigeonTheme.surfaceElevated.opacity(0.75))
            .clipShape(RoundedRectangle(cornerRadius: 12, style: .continuous))
            .overlay(
                RoundedRectangle(cornerRadius: 12, style: .continuous)
                    .strokeBorder(statusColor.opacity(0.35), lineWidth: 1)
            )

        case .failure(let error):
            HStack(spacing: 8) {
                Image(systemName: "xmark.octagon.fill")
                    .foregroundStyle(PigeonTheme.danger)
                Text(error.localizedDescription)
                    .font(.caption)
                    .foregroundStyle(PigeonTheme.danger)
                    .lineLimit(2)
                Spacer()
            }
            .padding(10)
            .background(PigeonTheme.danger.opacity(0.12))
            .clipShape(RoundedRectangle(cornerRadius: 10, style: .continuous))
        }
    }
}
