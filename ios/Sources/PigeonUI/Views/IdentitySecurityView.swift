import SwiftUI
#if canImport(PigeonCore)
import PigeonCore
#endif

/// Device Identity & Cryptographic Security Tab:
/// - Cleanly separates "Your Display Name" and "Your Phone or Handle" out of the crowded main call screen
/// - Displays live canonical phone/handle normalization and 16-hex SHA-256 contact binding hash
/// - Explains Pigeon's Zero-Server E2EE architecture clearly per Apple HIG
public struct IdentitySecurityView: View {
    @Bindable public var viewModel: PigeonAppViewModel

    public init(viewModel: PigeonAppViewModel) {
        self.viewModel = viewModel
    }

    public var body: some View {
        NavigationStack {
            ScrollView {
                VStack(spacing: 18) {
                    profileCard
                    contactHashCard
                    encryptionGuaranteesCard
                }
                .padding(.horizontal, 16)
                .padding(.top, 12)
                .padding(.bottom, 28)
            }
            .scrollDismissesKeyboard(.interactively)
            .background(PigeonTheme.background.ignoresSafeArea())
            .navigationTitle("Identity & Security")
            .onDisappear {
                viewModel.saveUserProfile()
            }
        }
    }

    private var profileCard: some View {
        VStack(alignment: .leading, spacing: 14) {
            Label("Your Device Identity", systemImage: "person.text.rectangle.fill")
                .font(.headline.weight(.bold))
                .foregroundStyle(PigeonTheme.cyanAccent)

            Text("Stored locally on your iPhone only — Pigeon has zero user accounts and zero central servers.")
                .font(.footnote)
                .foregroundStyle(PigeonTheme.textSecondary)

            VStack(alignment: .leading, spacing: 6) {
                Text("Display Name")
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(PigeonTheme.textSecondary)

                TextField("Your Name (shown to call peer)", text: $viewModel.localDisplayName)
                    .textFieldStyle(.plain)
                    .foregroundStyle(PigeonTheme.textPrimary)
                    #if os(iOS)
                    .submitLabel(.done)
                    #endif
                    .padding(12)
                    .background(PigeonTheme.surfaceElevated)
                    .clipShape(RoundedRectangle(cornerRadius: 12, style: .continuous))
                    .onSubmit {
                        viewModel.saveUserProfile()
                        viewModel.showToast("Saved display name")
                    }
            }

            VStack(alignment: .leading, spacing: 6) {
                Text("Your Phone Number or Handle (for Contact-Locked Calls)")
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(PigeonTheme.textSecondary)

                TextField("e.g. +1 (555) 867-5309 or @handle", text: $viewModel.localPhoneOrHandle)
                    .textFieldStyle(.plain)
                    .foregroundStyle(PigeonTheme.textPrimary)
                    .autocorrectionDisabled()
                    #if os(iOS)
                    .textInputAutocapitalization(.never)
                    .submitLabel(.done)
                    #endif
                    .padding(12)
                    .background(PigeonTheme.surfaceElevated)
                    .clipShape(RoundedRectangle(cornerRadius: 12, style: .continuous))
                    .onSubmit {
                        viewModel.saveUserProfile()
                        viewModel.showToast("Saved phone / handle")
                    }
            }

            Button {
                PigeonTheme.notificationHaptic(isSuccess: true)
                viewModel.saveUserProfile()
                viewModel.showToast("Identity saved locally")
            } label: {
                Label("Save Identity", systemImage: "checkmark.circle.fill")
                    .font(.subheadline.weight(.bold))
                    .foregroundStyle(.black)
                    .frame(maxWidth: .infinity, minHeight: 46)
                    .background(PigeonTheme.emerald)
                    .clipShape(RoundedRectangle(cornerRadius: 12, style: .continuous))
            }
            .buttonStyle(.plain)
        }
        .pigeonCard()
    }

    private var contactHashCard: some View {
        VStack(alignment: .leading, spacing: 10) {
            Label("Contact-Bound Verification Preview", systemImage: "person.badge.shield.checkmark.fill")
                .font(.subheadline.weight(.bold))
                .foregroundStyle(PigeonTheme.emerald)

            if viewModel.localContactHash.isEmpty {
                if !viewModel.localPhoneOrHandle.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                    Label(
                        "Enter a valid phone number or handle containing at least one letter or digit.",
                        systemImage: "exclamationmark.triangle.fill"
                    )
                    .font(.caption)
                    .foregroundStyle(PigeonTheme.warning)
                } else {
                    Text("Enter your phone number or handle above so friends can send you Contact-Locked call invites that nobody else can join.")
                        .font(.caption)
                        .foregroundStyle(PigeonTheme.textSecondary)
                }
            } else {
                HStack {
                    Text("Normalized Tail / Handle")
                        .font(.caption)
                        .foregroundStyle(PigeonTheme.textSecondary)
                    Spacer()
                    Text(viewModel.normalizedLocalIdentifier)
                        .font(.system(.caption, design: .monospaced).weight(.semibold))
                        .foregroundStyle(PigeonTheme.textPrimary)
                }

                HStack {
                    Text("SHA-256 Binding Hash")
                        .font(.caption)
                        .foregroundStyle(PigeonTheme.textSecondary)
                    Spacer()
                    Text(viewModel.localContactHash)
                        .font(.system(.caption, design: .monospaced).weight(.bold))
                        .foregroundStyle(PigeonTheme.emerald)
                }

                Text("Formatting differences (such as '+1 (555) 867-5309' vs '555-867-5309') automatically normalize to the same hash across iOS and Android.")
                    .font(.caption2)
                    .foregroundStyle(PigeonTheme.textMuted)
            }
        }
        .pigeonCard()
    }

    private var encryptionGuaranteesCard: some View {
        VStack(alignment: .leading, spacing: 12) {
            Label("Security Architecture & Cross-Platform Compatibility", systemImage: "lock.laptopcomputer")
                .font(.subheadline.weight(.bold))
                .foregroundStyle(PigeonTheme.textPrimary)

            featureBullet(
                icon: "iphone.and.arrow.forward",
                title: "100% iOS & Android Interoperable",
                detail: "Uses the exact PGN1 signed token, ECDH P-256, IMA ADPCM 16 kHz codec, STUN, and blinded rendezvous wire protocol."
            )
            featureBullet(
                icon: "lock.rotation",
                title: "Forward-Secret Ephemeral Keys",
                detail: "Fresh NIST P-256 key pair + 128-bit one-time token PSK derived via RFC 5869 HKDF-SHA256 on every call."
            )
            featureBullet(
                icon: "person.crop.circle.badge.xmark",
                title: "Atomic 1-on-1 Peer Lockout",
                detail: "Once your invited peer authenticates, the room locks immediately and blocks any third-party token reuse."
            )
        }
        .pigeonCard()
    }

    private func featureBullet(icon: String, title: String, detail: String) -> some View {
        HStack(alignment: .top, spacing: 10) {
            Image(systemName: icon)
                .font(.subheadline.weight(.semibold))
                .foregroundStyle(PigeonTheme.emerald)
                .frame(width: 22)

            VStack(alignment: .leading, spacing: 2) {
                Text(title)
                    .font(.footnote.weight(.semibold))
                    .foregroundStyle(PigeonTheme.textPrimary)
                Text(detail)
                    .font(.caption)
                    .foregroundStyle(PigeonTheme.textSecondary)
            }
        }
    }
}
