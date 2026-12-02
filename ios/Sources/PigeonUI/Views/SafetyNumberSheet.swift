import SwiftUI
#if canImport(PigeonCore)
import PigeonCore
#endif

/// Native iOS Dark Sheet replacing Android's raw white AlertDialog for Cryptographic Call Security & SAS Verification.
public struct SafetyNumberSheet: View {
    @Environment(\.dismiss) private var dismiss
    @Bindable public var viewModel: PigeonAppViewModel

    public init(viewModel: PigeonAppViewModel) {
        self.viewModel = viewModel
    }

    public var body: some View {
        NavigationStack {
            ScrollView {
                VStack(spacing: 18) {
                    // Safety Number Hero Card
                    let hasDerivedSAS = (viewModel.safetyNumber != "---" && !viewModel.safetyNumber.isEmpty)
                    VStack(spacing: 12) {
                        ShieldLogoView(
                            size: 52,
                            isPulsing: viewModel.callState == .connectedSecure,
                            accentColor: viewModel.isSafetyNumberVerifiedByUser ? PigeonTheme.emerald : PigeonTheme.cyanAccent
                        )
                        .padding(.top, 4)

                        Text("Safety Number (SAS)")
                            .font(.subheadline.weight(.semibold))
                            .foregroundStyle(PigeonTheme.textSecondary)

                        if hasDerivedSAS {
                            Text(viewModel.safetyNumber)
                                .font(.system(size: 38, weight: .bold, design: .monospaced))
                                .tracking(3)
                                .foregroundStyle(PigeonTheme.emerald)
                                .padding(.horizontal, 22)
                                .padding(.vertical, 10)
                                .background(PigeonTheme.surfaceElevated)
                                .clipShape(RoundedRectangle(cornerRadius: 14, style: .continuous))
                                .accessibilityLabel("Safety Number \(viewModel.safetyNumber)")

                            Text("Compare this 6-digit code aloud with your peer. If both phones display the exact same digits, no man-in-the-middle exists.")
                                .font(.footnote)
                                .foregroundStyle(PigeonTheme.textSecondary)
                                .multilineTextAlignment(.center)
                        } else {
                            Text("Pending Handshake")
                                .font(.system(size: 22, weight: .bold, design: .rounded))
                                .foregroundStyle(PigeonTheme.cyanAccent)
                                .padding(.horizontal, 20)
                                .padding(.vertical, 10)
                                .background(PigeonTheme.surfaceElevated)
                                .clipShape(RoundedRectangle(cornerRadius: 14, style: .continuous))
                                .accessibilityLabel("Safety Number pending peer handshake")

                            Text("Your unique 6-digit Safety Number will be derived automatically once your peer completes the ephemeral ECDH P-256 + PSK handshake.")
                                .font(.footnote)
                                .foregroundStyle(PigeonTheme.textSecondary)
                                .multilineTextAlignment(.center)
                        }

                        if viewModel.callState == .connectedSecure {
                            Toggle(isOn: $viewModel.isSafetyNumberVerifiedByUser) {
                                Label("Mark Safety Number as Verified", systemImage: "checkmark.seal.fill")
                                    .font(.subheadline.weight(.semibold))
                                    .foregroundStyle(PigeonTheme.textPrimary)
                            }
                            .tint(PigeonTheme.emerald)
                            .padding(.top, 6)
                            .onChange(of: viewModel.isSafetyNumberVerifiedByUser) { _, verified in
                                if verified {
                                    PigeonTheme.notificationHaptic(isSuccess: true)
                                }
                            }
                        }
                    }
                    .pigeonCard(
                        borderColor: viewModel.isSafetyNumberVerifiedByUser
                            ? PigeonTheme.emerald.opacity(0.45)
                            : PigeonTheme.borderSubtle
                    )

                    // Single-Peer Lockout & Intruder Protection Card
                    VStack(alignment: .leading, spacing: 12) {
                        Label("Exclusive 1-on-1 Session Lockout", systemImage: "lock.shield.fill")
                            .font(.headline)
                            .foregroundStyle(PigeonTheme.textPrimary)

                        securityDetailRow(
                            title: "Lockout Status",
                            value: viewModel.isSessionLocked ? "ACTIVE (1/1 Peer)" : "Waiting for Peer",
                            valueColor: viewModel.isSessionLocked ? PigeonTheme.emerald : PigeonTheme.warning
                        )

                        securityDetailRow(
                            title: "Blocked 3rd-Party Attempts",
                            value: "\(viewModel.blockedIntruderCount)",
                            valueColor: viewModel.blockedIntruderCount > 0 ? PigeonTheme.danger : PigeonTheme.textPrimary
                        )

                        securityDetailRow(
                            title: "Invite Access Policy",
                            value: viewModel.activeInviteToken?.isContactRestricted == true
                                ? "SHA-256 Contact-Bound"
                                : "One-Time Token Holder",
                            valueColor: PigeonTheme.cyanAccent
                        )

                        if !viewModel.securityEvents.isEmpty {
                            Divider().overlay(PigeonTheme.borderSubtle)
                            Text("Blocked Intruder Log")
                                .font(.caption.weight(.bold))
                                .foregroundStyle(PigeonTheme.danger)
                            ForEach(Array(viewModel.securityEvents.prefix(5).enumerated()), id: \.offset) { _, event in
                                HStack(alignment: .top, spacing: 6) {
                                    Image(systemName: "exclamationmark.shield.fill")
                                        .foregroundStyle(PigeonTheme.danger)
                                        .font(.caption)
                                    Text(event)
                                        .font(.caption)
                                        .foregroundStyle(PigeonTheme.textSecondary)
                                }
                            }
                        }
                    }
                    .pigeonCard()

                    // Cryptographic Primitives Breakdown
                    VStack(alignment: .leading, spacing: 10) {
                        Label("End-to-End Cryptographic Suite", systemImage: "key.radiowaves.forward.fill")
                            .font(.headline)
                            .foregroundStyle(PigeonTheme.textPrimary)

                        securityDetailRow(title: "Key Agreement", value: "Ephemeral ECDH P-256 + 128-bit PSK")
                        securityDetailRow(title: "Key Derivation", value: "RFC 5869 HKDF-SHA256 (Transcript-Bound)")
                        securityDetailRow(title: "Voice, Text & Images", value: "Directional AES-256-GCM (128-bit Tag)")
                        securityDetailRow(title: "UDP Anti-Replay", value: "64-Packet Sliding Bitmap + Pre-Check")
                        securityDetailRow(title: "Photo Integrity", value: "16 KB AEAD Chunks + Full SHA-256")
                        securityDetailRow(title: "Active Transport", value: viewModel.transportSummaryText, valueColor: PigeonTheme.emerald)
                    }
                    .pigeonCard()
                }
                .padding()
            }
            .background(PigeonTheme.background.ignoresSafeArea())
            .navigationTitle("Call Security")
            #if os(iOS)
            .navigationBarTitleDisplayMode(.inline)
            #endif
            .toolbar {
                ToolbarItem(placement: .confirmationAction) {
                    Button("Done") { dismiss() }
                        .fontWeight(.semibold)
                }
            }
        }
        .preferredColorScheme(.dark)
    }

    private func securityDetailRow(
        title: String,
        value: String,
        valueColor: Color = PigeonTheme.textPrimary
    ) -> some View {
        HStack(alignment: .firstTextBaseline) {
            Text(title)
                .font(.footnote)
                .foregroundStyle(PigeonTheme.textSecondary)
            Spacer(minLength: 12)
            Text(value)
                .font(.footnote.weight(.semibold))
                .foregroundStyle(valueColor)
                .multilineTextAlignment(.trailing)
        }
    }
}
