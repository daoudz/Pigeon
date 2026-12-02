import PhotosUI
import SwiftUI
#if canImport(PigeonCore)
import PigeonCore
#endif
#if canImport(UIKit) && os(iOS)
import UIKit
#endif

private struct ChatContentMaxYPreferenceKey: PreferenceKey {
    static let defaultValue: CGFloat = 0
    static func reduce(value: inout CGFloat, nextValue: () -> CGFloat) {
        value = nextValue()
    }
}

/// Active Encrypted Voice Call, Real-Time Text Chat & Chunked Image Sharing Room designed per Apple HIG.
public struct ActiveCallView: View {
    private static let bottomAnchorId = "pigeon-chat-bottom-anchor"
    private static let scrollCoordinateSpace = "pigeon-chat-scroll-space"

    @Bindable public var viewModel: PigeonAppViewModel
    @Environment(\.verticalSizeClass) private var verticalSizeClass

    @State private var showingSecuritySheet = false
    @State private var showingQRFullSheet = false
    @State private var inspectedImageMessage: ChatMessage?
    @State private var selectedPhotoItem: PhotosPickerItem?
    @State private var showInviteCardWhileConnected = false
    @State private var isKeyboardVisible = false
    @State private var chatViewportHeight: CGFloat = 0
    @State private var isProgrammaticScrollInFlight = false
    @FocusState private var isChatFieldFocused: Bool

    private static let timeFormatter: DateFormatter = {
        let df = DateFormatter()
        df.locale = Locale(identifier: "en_US_POSIX")
        df.dateFormat = "HH:mm:ss"
        return df
    }()

    public init(viewModel: PigeonAppViewModel) {
        self.viewModel = viewModel
    }

    private var isTypingInChat: Bool {
        (isChatFieldFocused || isKeyboardVisible) && !viewModel.isCallEndedOrFailed
    }

    private var isOverlaySheetPresented: Bool {
        showingSecuritySheet || showingQRFullSheet || inspectedImageMessage != nil
    }

    public var body: some View {
        GeometryReader { rootGeo in
            let isCompactHeight = (verticalSizeClass == .compact)
                || (rootGeo.size.height > 0 && rootGeo.size.height < 520 && rootGeo.size.width > rootGeo.size.height)

            ZStack {
                PigeonTheme.background.ignoresSafeArea()

                if isCompactHeight && !isTypingInChat {
                    landscapeCallBody
                        .padding(.horizontal, 14)
                        .padding(.vertical, 8)
                } else {
                    portraitCallBody
                }
            }
            .animation(.easeOut(duration: 0.2), value: isTypingInChat)
            .animation(.easeOut(duration: 0.2), value: viewModel.callState)
        }
        .preferredColorScheme(.dark)
        .onAppear {
            viewModel.handleCallScreenVisibilityChanged(isVisible: true)
            viewModel.setChatExpandedInCall(!isOverlaySheetPresented)
        }
        .onDisappear {
            isChatFieldFocused = false
            isKeyboardVisible = false
            viewModel.handleCallScreenVisibilityChanged(isVisible: false)
        }
        .onChange(of: viewModel.callState) { _, newState in
            if newState == .disconnected || newState == .error {
                dismissActiveKeyboard()
                showInviteCardWhileConnected = false
                showingQRFullSheet = false
            }
        }
        .onChange(of: isOverlaySheetPresented) { _, sheetOpen in
            if sheetOpen {
                dismissActiveKeyboard()
            }
            viewModel.setChatExpandedInCall(!sheetOpen)
        }
        #if canImport(UIKit) && os(iOS)
        .onReceive(NotificationCenter.default.publisher(for: UIResponder.keyboardWillShowNotification)) { _ in
            if !viewModel.isCallEndedOrFailed && !isOverlaySheetPresented {
                isKeyboardVisible = true
            }
        }
        .onReceive(NotificationCenter.default.publisher(for: UIResponder.keyboardWillHideNotification)) { _ in
            isKeyboardVisible = false
        }
        #endif
        .sheet(isPresented: $showingSecuritySheet) {
            SafetyNumberSheet(viewModel: viewModel)
                .presentationDetents([.medium, .large])
        }
        .sheet(item: $inspectedImageMessage) { imgMsg in
            FullScreenImageSheet(message: imgMsg) { notice in
                viewModel.showToast(notice)
            }
        }
        .sheet(isPresented: $showingQRFullSheet) {
            enlargedQRInviteSheet
                .presentationDetents([.medium])
        }
        .onChange(of: selectedPhotoItem) { _, newItem in
            guard let newItem else { return }
            Task {
                if let rawData = try? await newItem.loadTransferable(type: Data.self) {
                    await viewModel.sendCompressedImage(from: rawData)
                }
                selectedPhotoItem = nil
            }
        }
    }

    private var portraitCallBody: some View {
        VStack(spacing: isTypingInChat ? 8 : 12) {
            if isTypingInChat {
                compactTypingHeaderBar
                    .padding(.horizontal, 14)
                    .padding(.top, 6)
                    .transition(.move(edge: .top).combined(with: .opacity))
            } else {
                callHeaderCard
                    .padding(.horizontal, 14)
                    .padding(.top, 8)
            }

            if viewModel.isCallEndedOrFailed {
                callEndedSummaryCard
                    .padding(.horizontal, 14)
                    .transition(.opacity.combined(with: .scale(scale: 0.98)))

                if !nonSystemOrMeaningfulMessages.isEmpty {
                    encryptedChatTimeline
                        .padding(.horizontal, 14)
                } else {
                    Spacer(minLength: 12)
                }

                endedCallDismissDock
                    .padding(.horizontal, 14)
                    .padding(.bottom, 12)
            } else {
                if shouldShowInviteShareCard && !isTypingInChat {
                    inviteShareCard
                        .padding(.horizontal, 14)
                        .transition(.move(edge: .top).combined(with: .opacity))
                }

                if !isTypingInChat {
                    voiceMetersStrip
                        .padding(.horizontal, 14)
                }

                encryptedChatTimeline
                    .padding(.horizontal, 14)

                chatComposerBar
                    .padding(.horizontal, 14)
                    .padding(.bottom, isTypingInChat ? 8 : 0)

                if !isTypingInChat {
                    callControlsDock
                        .padding(.horizontal, 14)
                        .padding(.bottom, 10)
                        .transition(.move(edge: .bottom).combined(with: .opacity))
                }
            }
        }
    }

    private var landscapeCallBody: some View {
        HStack(alignment: .top, spacing: 12) {
            VStack(spacing: 10) {
                ScrollView(showsIndicators: false) {
                    VStack(spacing: 10) {
                        callHeaderCard
                        if viewModel.isCallEndedOrFailed {
                            callEndedSummaryCard
                        } else {
                            if shouldShowInviteShareCard {
                                inviteShareCard
                            }
                            voiceMetersStrip
                        }
                    }
                }
                if viewModel.isCallEndedOrFailed {
                    endedCallDismissDock
                } else {
                    callControlsDock
                }
            }
            .frame(maxWidth: 360)

            VStack(spacing: 8) {
                encryptedChatTimeline
                if !viewModel.isCallEndedOrFailed {
                    chatComposerBar
                }
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)
        }
    }

    private var shouldShowInviteShareCard: Bool {
        (viewModel.callState == .hostingWaiting || showInviteCardWhileConnected)
            && viewModel.activeInviteToken != nil
            && !viewModel.isCallEndedOrFailed
    }

    private var nonSystemOrMeaningfulMessages: [ChatMessage] {
        viewModel.chatMessages.filter { $0.type != .system }
    }

    private var headerAccentColor: Color {
        switch viewModel.callState {
        case .error:
            return PigeonTheme.danger
        case .disconnected:
            return PigeonTheme.textSecondary
        default:
            return PigeonTheme.emerald
        }
    }

    private var statusForegroundColor: Color {
        switch viewModel.callState {
        case .error:
            return PigeonTheme.danger
        case .disconnected:
            return PigeonTheme.textSecondary
        default:
            return viewModel.isPeerMuted ? PigeonTheme.warning : PigeonTheme.emerald
        }
    }

    private var headerSubtitleText: String {
        switch viewModel.callState {
        case .error:
            return "Session closed • See details below"
        case .disconnected:
            return "Session ended"
        default:
            return viewModel.callStatusText.isEmpty ? defaultHeaderStatusText : viewModel.callStatusText
        }
    }

    private var defaultHeaderStatusText: String {
        switch viewModel.callState {
        case .disconnected:
            return "Encrypted call ended."
        case .error:
            return "Connection failed."
        case .hostingWaiting:
            return "Waiting for invited peer to join..."
        case .connectedSecure:
            return "E2EE Voice & Chat Active"
        case .connecting, .handshaking, .idle:
            return "Initializing encrypted P2P socket..."
        }
    }

    private func dismissActiveKeyboard() {
        isChatFieldFocused = false
        isKeyboardVisible = false
        #if canImport(UIKit) && os(iOS)
        UIApplication.shared.sendAction(#selector(UIResponder.resignFirstResponder), to: nil, from: nil, for: nil)
        #endif
    }

    // MARK: - 1. Peer & Security Header (Standard + Compact Keyboard Mode)

    private var compactTypingHeaderBar: some View {
        HStack(spacing: 8) {
            Image(systemName: "lock.shield.fill")
                .font(.subheadline.weight(.bold))
                .foregroundStyle(PigeonTheme.emerald)

            Text(viewModel.peerDisplayName)
                .font(.subheadline.weight(.bold))
                .foregroundStyle(PigeonTheme.textPrimary)
                .lineLimit(1)

            Text(viewModel.formattedCallDuration)
                .font(.system(.caption, design: .monospaced).weight(.bold))
                .monospacedDigit()
                .foregroundStyle(PigeonTheme.textSecondary)

            Spacer(minLength: 4)

            Button {
                PigeonTheme.impactHaptic(light: true)
                dismissActiveKeyboard()
            } label: {
                Image(systemName: "keyboard.chevron.compact.down")
                    .font(.caption.weight(.bold))
                    .foregroundStyle(PigeonTheme.cyanAccent)
                    .frame(width: 36, height: 36)
                    .background(PigeonTheme.surfaceElevated)
                    .clipShape(Circle())
                    .frame(minWidth: 40, minHeight: 40)
                    .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .accessibilityLabel("Dismiss keyboard")

            Button {
                PigeonTheme.impactHaptic(light: true)
                viewModel.toggleSpeaker()
            } label: {
                Image(systemName: viewModel.isSpeakerOn ? "speaker.wave.3.fill" : "speaker.wave.1.fill")
                    .font(.caption.weight(.bold))
                    .foregroundStyle(viewModel.isSpeakerOn ? .black : PigeonTheme.textPrimary)
                    .frame(width: 36, height: 36)
                    .background(viewModel.isSpeakerOn ? PigeonTheme.emerald : PigeonTheme.surfaceElevated)
                    .clipShape(Circle())
                    .frame(minWidth: 40, minHeight: 40)
                    .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .accessibilityLabel(viewModel.isSpeakerOn ? "Disable speakerphone" : "Enable speakerphone")

            Button {
                PigeonTheme.impactHaptic(light: true)
                viewModel.toggleMute()
            } label: {
                Image(systemName: viewModel.isMuted ? "mic.slash.fill" : "mic.fill")
                    .font(.caption.weight(.bold))
                    .foregroundStyle(viewModel.isMuted ? .white : PigeonTheme.textPrimary)
                    .frame(width: 36, height: 36)
                    .background(viewModel.isMuted ? PigeonTheme.danger : PigeonTheme.surfaceElevated)
                    .clipShape(Circle())
                    .frame(minWidth: 40, minHeight: 40)
                    .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .accessibilityLabel(viewModel.isMuted ? "Unmute microphone" : "Mute microphone")

            Button {
                PigeonTheme.notificationHaptic(isSuccess: false)
                dismissActiveKeyboard()
                viewModel.endCall()
            } label: {
                Image(systemName: "phone.down.fill")
                    .font(.caption.weight(.bold))
                    .foregroundStyle(.white)
                    .frame(width: 36, height: 36)
                    .background(PigeonTheme.danger)
                    .clipShape(Circle())
                    .frame(minWidth: 40, minHeight: 40)
                    .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .padding(.leading, 4)
            .accessibilityLabel("End encrypted call")
        }
        .padding(.horizontal, 12)
        .padding(.vertical, 6)
        .background(PigeonTheme.surface)
        .clipShape(RoundedRectangle(cornerRadius: 14, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: 14, style: .continuous)
                .strokeBorder(PigeonTheme.borderSubtle, lineWidth: 1)
        )
    }

    private var callHeaderCard: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack(spacing: 12) {
                ShieldLogoView(
                    size: 40,
                    isPulsing: viewModel.callState == .hostingWaiting
                        || viewModel.callState == .handshaking
                        || viewModel.speakerLevel > 15,
                    accentColor: headerAccentColor
                )

                VStack(alignment: .leading, spacing: 3) {
                    Text(viewModel.peerDisplayName)
                        .font(.headline.weight(.bold))
                        .foregroundStyle(PigeonTheme.textPrimary)
                        .lineLimit(1)
                        .minimumScaleFactor(0.80)

                    Text(headerSubtitleText)
                        .font(.caption)
                        .foregroundStyle(statusForegroundColor)
                        .lineLimit(1)
                        .minimumScaleFactor(0.85)
                }

                Spacer(minLength: 6)

                Text(viewModel.formattedCallDuration)
                    .font(.system(.title3, design: .monospaced).weight(.bold))
                    .monospacedDigit()
                    .fixedSize(horizontal: true, vertical: false)
                    .foregroundStyle(PigeonTheme.textPrimary)
                    .accessibilityLabel("Call duration \(viewModel.formattedCallDuration)")
            }

            HStack(spacing: 8) {
                // Interactive Safety Number Pill
                let hasDerivedSAS = (viewModel.safetyNumber != "---" && !viewModel.safetyNumber.isEmpty)
                let sasTint = hasDerivedSAS ? PigeonTheme.emerald : PigeonTheme.textSecondary
                Button {
                    PigeonTheme.impactHaptic(light: true)
                    showingSecuritySheet = true
                } label: {
                    HStack(spacing: 5) {
                        Image(
                            systemName: hasDerivedSAS
                                ? (viewModel.isSafetyNumberVerifiedByUser ? "checkmark.seal.fill" : "lock.fill")
                                : "hourglass"
                        )
                        .font(.caption2.weight(.bold))
                        Text(hasDerivedSAS ? "SAS: \(viewModel.safetyNumber)" : "SAS: Pending")
                            .font(.system(.caption, design: .monospaced).weight(.bold))
                            .lineLimit(1)
                            .fixedSize(horizontal: true, vertical: false)
                    }
                    .padding(.horizontal, 10)
                    .padding(.vertical, 5)
                    .background(sasTint.opacity(0.14))
                    .foregroundStyle(sasTint)
                    .clipShape(Capsule())
                    .overlay(Capsule().strokeBorder(sasTint.opacity(0.42), lineWidth: 1))
                }
                .buttonStyle(.plain)
                .accessibilityLabel(
                    hasDerivedSAS
                        ? "Safety Number \(viewModel.safetyNumber). Tap to verify call security."
                        : "Safety Number pending peer handshake. Tap for call security details."
                )

                // Single-Peer Lockout Badge
                Button {
                    showingSecuritySheet = true
                } label: {
                    Text(viewModel.lockStatusBadgeText)
                        .font(.caption2.weight(.bold))
                        .lineLimit(1)
                        .minimumScaleFactor(0.85)
                        .padding(.horizontal, 9)
                        .padding(.vertical, 5)
                        .background(lockBadgeColor.opacity(0.14))
                        .foregroundStyle(lockBadgeColor)
                        .clipShape(Capsule())
                        .overlay(Capsule().strokeBorder(lockBadgeColor.opacity(0.4), lineWidth: 1))
                }
                .buttonStyle(.plain)

                Spacer(minLength: 4)

                if viewModel.activeInviteToken != nil
                    && viewModel.callState != .hostingWaiting
                    && !viewModel.isCallEndedOrFailed {
                    Button {
                        withAnimation(.spring(duration: 0.25)) {
                            showInviteCardWhileConnected.toggle()
                        }
                    } label: {
                        Image(systemName: showInviteCardWhileConnected ? "qrcode.viewfinder" : "qrcode")
                            .font(.caption.weight(.bold))
                            .foregroundStyle(PigeonTheme.cyanAccent)
                            .padding(6)
                            .background(PigeonTheme.surfaceElevated)
                            .clipShape(Circle())
                    }
                    .buttonStyle(.plain)
                    .accessibilityLabel("Toggle call invite details")
                }
            }

            HStack(spacing: 6) {
                Image(systemName: "network")
                    .font(.caption2)
                    .foregroundStyle(PigeonTheme.textMuted)
                Text(viewModel.transportSummaryText)
                    .font(.caption2.monospacedDigit())
                    .foregroundStyle(PigeonTheme.textSecondary)
                    .lineLimit(1)
                    .minimumScaleFactor(0.85)
                Spacer(minLength: 0)
            }
        }
        .pigeonCard(
            borderColor: viewModel.callState == .error
                ? PigeonTheme.danger.opacity(0.45)
                : PigeonTheme.borderSubtle
        )
    }

    private var lockBadgeColor: Color {
        if viewModel.callState == .error {
            return PigeonTheme.danger
        }
        if viewModel.callState == .disconnected {
            return PigeonTheme.textSecondary
        }
        if viewModel.blockedIntruderCount > 0 {
            return PigeonTheme.danger
        }
        if viewModel.isSessionLocked {
            return PigeonTheme.emerald
        }
        return PigeonTheme.warning
    }

    // MARK: - 2. Ended / Error Summary & Primary "Done" Action

    private var callEndedSummaryCard: some View {
        let isError = (viewModel.callState == .error)
        let accent = isError ? PigeonTheme.danger : PigeonTheme.cyanAccent
        let title = isError ? "Connection Failed" : "Encrypted Call Ended"
        let detail = viewModel.callStatusText.isEmpty
            ? (isError ? "The peer-to-peer connection could not be completed." : "This one-time encrypted session has closed.")
            : viewModel.callStatusText

        return VStack(spacing: 10) {
            HStack(spacing: 12) {
                Image(systemName: isError ? "exclamationmark.triangle.fill" : "phone.down.circle.fill")
                    .font(.system(size: 28, weight: .semibold))
                    .foregroundStyle(accent)

                VStack(alignment: .leading, spacing: 3) {
                    Text(title)
                        .font(.headline.weight(.bold))
                        .foregroundStyle(PigeonTheme.textPrimary)

                    Text(detail)
                        .font(.footnote)
                        .foregroundStyle(PigeonTheme.textSecondary)
                        .fixedSize(horizontal: false, vertical: true)
                }

                Spacer(minLength: 0)
            }

            if viewModel.safetyNumber != "---" || viewModel.callElapsedSeconds > 0 {
                Divider().overlay(PigeonTheme.borderSubtle)
                HStack {
                    Label("Duration \(viewModel.formattedCallDuration)", systemImage: "clock")
                        .font(.caption.monospacedDigit())
                        .foregroundStyle(PigeonTheme.textSecondary)
                    Spacer()
                    if viewModel.safetyNumber != "---" {
                        Text("SAS \(viewModel.safetyNumber)")
                            .font(.system(.caption, design: .monospaced).weight(.semibold))
                            .foregroundStyle(PigeonTheme.emerald)
                    }
                }
            }
        }
        .pigeonCard(
            borderColor: accent.opacity(0.45),
            background: PigeonTheme.surfaceElevated.opacity(0.75)
        )
    }

    private var endedCallDismissDock: some View {
        Button {
            PigeonTheme.impactHaptic(light: true)
            viewModel.endCall()
        } label: {
            HStack(spacing: 8) {
                Image(systemName: "checkmark.circle.fill")
                Text("Done")
                    .lineLimit(1)
            }
            .font(.headline.weight(.bold))
            .foregroundStyle(.black)
            .frame(maxWidth: .infinity)
            .frame(height: 52)
            .background(PigeonTheme.emerald)
            .clipShape(RoundedRectangle(cornerRadius: 16, style: .continuous))
        }
        .buttonStyle(.plain)
        .accessibilityLabel("Done")
        .accessibilityIdentifier("btnDismissEndedCall")
    }

    // MARK: - 3. One-Time Invite Share & QR Card

    private var inviteShareCard: some View {
        let link = viewModel.shareLinkForActiveInvite() ?? ""
        let fullMessage = viewModel.shareMessageForActiveInvite() ?? link

        return VStack(alignment: .leading, spacing: 10) {
            HStack {
                Label("Share One-Time Invite", systemImage: "link.badge.plus")
                    .font(.subheadline.weight(.semibold))
                    .foregroundStyle(PigeonTheme.emerald)
                    .lineLimit(1)
                    .minimumScaleFactor(0.85)

                Spacer()

                Label(viewModel.formattedTokenCountdown, systemImage: "hourglass")
                    .font(.caption.monospacedDigit().weight(.semibold))
                    .foregroundStyle(PigeonTheme.textSecondary)
            }

            HStack(spacing: 12) {
                Button {
                    showingQRFullSheet = true
                } label: {
                    InviteQRCodeView(payload: link, size: 76)
                }
                .buttonStyle(.plain)

                VStack(alignment: .leading, spacing: 6) {
                    Text(link)
                        .font(.system(.caption2, design: .monospaced))
                        .foregroundStyle(PigeonTheme.textSecondary)
                        .lineLimit(2)
                        .truncationMode(.middle)

                    Text("Tap QR to enlarge, or share via Messages, Signal, or WhatsApp.")
                        .font(.caption2)
                        .foregroundStyle(PigeonTheme.textMuted)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }

            HStack(spacing: 8) {
                Button {
                    PigeonTheme.copyToClipboard(fullMessage)
                    PigeonTheme.notificationHaptic(isSuccess: true)
                    viewModel.showToast("Copied one-time join link & token")
                } label: {
                    HStack(spacing: 5) {
                        Image(systemName: "doc.on.doc.fill")
                        Text("Copy Link")
                            .lineLimit(1)
                            .minimumScaleFactor(0.84)
                    }
                    .font(.subheadline.weight(.semibold))
                    .padding(.horizontal, 10)
                    .pigeonActionSurface(tint: PigeonTheme.emerald, height: 44, cornerRadius: 12, fillOpacity: 0.16)
                }
                .buttonStyle(.plain)

                if let phone = viewModel.invitedContactPhone, !phone.isEmpty {
                    Button {
                        if !PigeonTheme.openSmsComposer(phone: phone, body: fullMessage) {
                            PigeonTheme.copyToClipboard(fullMessage)
                            viewModel.showToast("Copied invite message")
                        }
                    } label: {
                        HStack(spacing: 5) {
                            Image(systemName: "message.fill")
                            Text("SMS")
                                .lineLimit(1)
                        }
                        .font(.subheadline.weight(.semibold))
                        .padding(.horizontal, 12)
                        .pigeonActionSurface(
                            tint: PigeonTheme.cyanAccent,
                            height: 44,
                            cornerRadius: 12,
                            expandHorizontally: false,
                            fillOpacity: 0.16
                        )
                    }
                    .buttonStyle(.plain)
                }

                ShareLink(
                    item: fullMessage,
                    subject: Text("Pigeon Encrypted Voice Call Invite")
                ) {
                    HStack(spacing: 5) {
                        Image(systemName: "square.and.arrow.up")
                        Text("Share")
                            .lineLimit(1)
                            .minimumScaleFactor(0.84)
                    }
                    .font(.subheadline.weight(.bold))
                    .foregroundStyle(.black)
                    .padding(.horizontal, 10)
                    .frame(maxWidth: .infinity)
                    .frame(height: 44)
                    .background(PigeonTheme.emerald)
                    .clipShape(RoundedRectangle(cornerRadius: 12, style: .continuous))
                }
                .buttonStyle(.plain)
            }
        }
        .pigeonCard(
            borderColor: PigeonTheme.emerald.opacity(0.45),
            background: Color(red: 0.055, green: 0.165, blue: 0.118)
        )
    }

    // MARK: - 4. Live Voice Level Strip

    private var voiceMetersStrip: some View {
        HStack(spacing: 16) {
            AudioLevelMeterView(
                label: "Mic",
                iconName: viewModel.isMuted ? "mic.slash.fill" : "mic.fill",
                level: viewModel.micLevel,
                tintColor: PigeonTheme.emerald,
                isMuted: viewModel.isMuted
            )

            AudioLevelMeterView(
                label: "Peer",
                iconName: viewModel.isPeerMuted ? "speaker.slash.fill" : "waveform",
                level: viewModel.speakerLevel,
                tintColor: PigeonTheme.cyanAccent,
                isMuted: viewModel.isPeerMuted
            )
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 10)
        .background(PigeonTheme.surface)
        .clipShape(RoundedRectangle(cornerRadius: 14, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: 14, style: .continuous)
                .strokeBorder(PigeonTheme.borderSubtle, lineWidth: 1)
        )
    }

    // MARK: - 5. Encrypted Chat & Chunked Photo Timeline

    private var encryptedChatTimeline: some View {
        ScrollViewReader { proxy in
            ZStack(alignment: .bottom) {
                ScrollView {
                    LazyVStack(spacing: 10) {
                        ForEach(viewModel.chatMessages) { msg in
                            chatMessageRow(msg)
                                .id(msg.id)
                        }

                        Color.clear
                            .frame(height: 1)
                            .id(Self.bottomAnchorId)
                    }
                    .padding(12)
                    .background(
                        GeometryReader { contentGeo in
                            Color.clear.preference(
                                key: ChatContentMaxYPreferenceKey.self,
                                value: contentGeo.frame(in: .named(Self.scrollCoordinateSpace)).maxY
                            )
                        }
                    )
                }
                .coordinateSpace(name: Self.scrollCoordinateSpace)
                .background(
                    GeometryReader { viewportGeo in
                        Color.clear
                            .onAppear {
                                chatViewportHeight = viewportGeo.size.height
                            }
                            .onChange(of: viewportGeo.size.height) { _, newHeight in
                                chatViewportHeight = newHeight
                            }
                    }
                )
                .onPreferenceChange(ChatContentMaxYPreferenceKey.self) { contentMaxY in
                    guard !isProgrammaticScrollInFlight,
                          chatViewportHeight > 0,
                          viewModel.chatMessages.count > 2 else {
                        return
                    }
                    let distanceFromBottom = contentMaxY - chatViewportHeight
                    if distanceFromBottom > 96 {
                        if !viewModel.isUserScrolledUpInChat {
                            viewModel.setChatViewportAtBottom(false)
                        }
                    } else if distanceFromBottom <= 48 {
                        if viewModel.isUserScrolledUpInChat {
                            viewModel.setChatViewportAtBottom(true)
                        }
                    }
                }
                .scrollDismissesKeyboard(.interactively)
                .onAppear {
                    scrollChatToBottom(using: proxy, animated: false)
                }
                .onChange(of: viewModel.chatTimelineRevision) { _, _ in
                    let latestIsOutgoing = viewModel.chatMessages.last?.isOutgoing ?? false
                    if !viewModel.isUserScrolledUpInChat || latestIsOutgoing {
                        scrollChatToBottom(using: proxy, animated: true)
                    }
                }
                .onChange(of: isTypingInChat) { _, typing in
                    if typing {
                        DispatchQueue.main.asyncAfter(deadline: .now() + 0.08) {
                            scrollChatToBottom(using: proxy, animated: true)
                        }
                    }
                }

                if viewModel.unreadChatCount > 0 {
                    Button {
                        PigeonTheme.impactHaptic(light: true)
                        viewModel.markChatMessagesRead()
                        scrollChatToBottom(using: proxy, animated: true)
                    } label: {
                        HStack(spacing: 6) {
                            Image(systemName: "arrow.down.circle.fill")
                            Text(
                                viewModel.unreadChatCount == 1
                                    ? "1 new message"
                                    : "\(viewModel.unreadChatCount) new messages"
                            )
                        }
                        .font(.caption.weight(.bold))
                        .foregroundStyle(.black)
                        .padding(.horizontal, 14)
                        .padding(.vertical, 8)
                        .background(PigeonTheme.emerald)
                        .clipShape(Capsule())
                        .shadow(color: .black.opacity(0.35), radius: 8, y: 3)
                    }
                    .buttonStyle(.plain)
                    .padding(.bottom, 10)
                    .transition(.move(edge: .bottom).combined(with: .opacity))
                    .accessibilityLabel("Jump to \(viewModel.unreadChatCount) unread messages")
                }
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)
            .background(PigeonTheme.surface.opacity(0.85))
            .clipShape(RoundedRectangle(cornerRadius: 18, style: .continuous))
            .overlay(
                RoundedRectangle(cornerRadius: 18, style: .continuous)
                    .strokeBorder(PigeonTheme.borderSubtle, lineWidth: 1)
            )
        }
    }

    private func scrollChatToBottom(using proxy: ScrollViewProxy, animated: Bool) {
        isProgrammaticScrollInFlight = true
        if animated {
            withAnimation(.easeOut(duration: 0.2)) {
                proxy.scrollTo(Self.bottomAnchorId, anchor: .bottom)
            }
        } else {
            proxy.scrollTo(Self.bottomAnchorId, anchor: .bottom)
        }
        DispatchQueue.main.asyncAfter(deadline: .now() + 0.28) {
            isProgrammaticScrollInFlight = false
        }
    }

    @ViewBuilder
    private func chatMessageRow(_ msg: ChatMessage) -> some View {
        if msg.type == .system {
            Text(msg.text)
                .font(.caption2.weight(.medium))
                .foregroundStyle(
                    msg.text.hasPrefix("SECURITY:") ? PigeonTheme.danger : PigeonTheme.emerald
                )
                .multilineTextAlignment(.center)
                .padding(.horizontal, 12)
                .padding(.vertical, 7)
                .frame(maxWidth: .infinity)
                .background(
                    (msg.text.hasPrefix("SECURITY:") ? PigeonTheme.danger : PigeonTheme.emerald).opacity(0.10)
                )
                .clipShape(RoundedRectangle(cornerRadius: 10, style: .continuous))
        } else {
            HStack {
                if msg.isOutgoing { Spacer(minLength: 44) }

                VStack(alignment: .leading, spacing: 5) {
                    Text(msg.isOutgoing ? "You" : msg.senderName)
                        .font(.caption2.weight(.bold))
                        .foregroundStyle(msg.isOutgoing ? PigeonTheme.emerald : PigeonTheme.cyanAccent)

                    if msg.type == .image, let imageBytes = msg.imageBytes,
                       let swiftImage = PigeonTheme.decodeSwiftUIImage(from: imageBytes, cacheKey: msg.messageId) {
                        Button {
                            inspectedImageMessage = msg
                        } label: {
                            swiftImage
                                .resizable()
                                .scaledToFill()
                                .frame(maxWidth: 220, maxHeight: 190)
                                .clipped()
                                .clipShape(RoundedRectangle(cornerRadius: 12, style: .continuous))
                        }
                        .buttonStyle(.plain)
                        .accessibilityLabel("Encrypted photo from \(msg.isOutgoing ? "you" : msg.senderName). Tap to view full screen.")
                    }

                    Text(msg.text)
                        .font(.subheadline)
                        .foregroundStyle(PigeonTheme.textPrimary)

                    if msg.isOutgoing && msg.transferProgress < 100 {
                        ProgressView(value: Double(msg.transferProgress), total: 100)
                            .tint(PigeonTheme.emerald)
                    }

                    Text(messageMetadataString(msg))
                        .font(.caption2)
                        .foregroundStyle(PigeonTheme.textSecondary)
                }
                .padding(.horizontal, 12)
                .padding(.vertical, 9)
                .background(msg.isOutgoing ? PigeonTheme.outgoingBubble : PigeonTheme.incomingBubble)
                .clipShape(RoundedRectangle(cornerRadius: 16, style: .continuous))
                .overlay(
                    RoundedRectangle(cornerRadius: 16, style: .continuous)
                        .strokeBorder(PigeonTheme.borderSubtle, lineWidth: 1)
                )
                .contextMenu {
                    chatBubbleContextMenuItems(for: msg)
                }

                if !msg.isOutgoing { Spacer(minLength: 44) }
            }
        }
    }

    @ViewBuilder
    private func chatBubbleContextMenuItems(for msg: ChatMessage) -> some View {
        if !msg.text.isEmpty {
            Button {
                PigeonTheme.copyToClipboard(msg.text)
                PigeonTheme.notificationHaptic(isSuccess: true)
                viewModel.showToast("Copied message")
            } label: {
                Label("Copy Text", systemImage: "doc.on.doc")
            }

            if msg.type == .text {
                ShareLink(item: msg.text) {
                    Label("Share Text", systemImage: "square.and.arrow.up")
                }
            }
        }

        if msg.type == .image, let imageBytes = msg.imageBytes {
            Button {
                inspectedImageMessage = msg
            } label: {
                Label("View Full Screen", systemImage: "arrow.up.left.and.arrow.down.right")
            }

            Button {
                if PigeonTheme.copyImageToClipboard(imageBytes) {
                    PigeonTheme.notificationHaptic(isSuccess: true)
                    viewModel.showToast("Copied photo")
                }
            } label: {
                Label("Copy Photo", systemImage: "photo.on.rectangle")
            }

            #if os(iOS)
            Button {
                Task {
                    let saved = await PigeonTheme.saveImageToPhotoLibrary(imageBytes)
                    PigeonTheme.notificationHaptic(isSuccess: saved)
                    viewModel.showToast(
                        saved
                            ? "Saved photo to Photos"
                            : "Allow Photos access in iOS Settings to save images"
                    )
                }
            } label: {
                Label("Save to Photos", systemImage: "square.and.arrow.down")
            }
            #endif

            if let thumb = PigeonTheme.decodeSwiftUIImage(from: imageBytes, cacheKey: msg.messageId) {
                ShareLink(
                    item: ShareableEncryptedPhoto(jpegData: imageBytes),
                    preview: SharePreview("Encrypted Pigeon Photo", image: thumb)
                ) {
                    Label("Share Photo", systemImage: "square.and.arrow.up")
                }
            } else {
                ShareLink(
                    item: ShareableEncryptedPhoto(jpegData: imageBytes),
                    preview: SharePreview("Encrypted Pigeon Photo")
                ) {
                    Label("Share Photo", systemImage: "square.and.arrow.up")
                }
            }
        }
    }

    private func messageMetadataString(_ msg: ChatMessage) -> String {
        let date = Date(timeIntervalSince1970: Double(msg.timestampEpochMs) / 1000.0)
        let timeStr = Self.timeFormatter.string(from: date)
        if msg.isOutgoing {
            if msg.isDelivered {
                return "\(timeStr) • ✓ E2EE Delivered"
            } else if msg.transferProgress < 100 {
                return "\(timeStr) • Encrypting \(msg.transferProgress)%"
            } else {
                return "\(timeStr) • Sent"
            }
        } else {
            return "\(timeStr) • Verified E2EE"
        }
    }

    // MARK: - 6. Chat & Encrypted Photo Composer

    private var chatComposerBar: some View {
        let isConnected = (viewModel.callState == .connectedSecure)
        let isCompressing = viewModel.isCompressingImage

        return HStack(spacing: 10) {
            PhotosPicker(
                selection: $selectedPhotoItem,
                matching: .images,
                photoLibrary: .shared()
            ) {
                Group {
                    if isCompressing {
                        ProgressView()
                            .frame(width: 40, height: 40)
                    } else {
                        Image(systemName: "photo.badge.plus")
                            .font(.system(size: 19, weight: .semibold))
                            .foregroundStyle(isConnected ? PigeonTheme.emerald : PigeonTheme.textMuted)
                            .frame(width: 40, height: 40)
                            .background(PigeonTheme.surfaceElevated)
                            .clipShape(Circle())
                    }
                }
            }
            .disabled(!isConnected || viewModel.isCompressingImage)
            .accessibilityLabel("Share encrypted photo")

            TextField(
                isConnected ? "Encrypted message..." : "Unlocks when peer joins...",
                text: $viewModel.draftMessageText
            )
            .focused($isChatFieldFocused)
            .textFieldStyle(.plain)
            .font(.subheadline)
            .foregroundStyle(PigeonTheme.textPrimary)
            .padding(.horizontal, 14)
            .padding(.vertical, 10)
            .background(PigeonTheme.surfaceElevated)
            .clipShape(Capsule())
            .disabled(!isConnected)
            #if os(iOS)
            .submitLabel(.send)
            #endif
            .onSubmit {
                viewModel.sendDraftChatMessage()
            }

            Button {
                PigeonTheme.impactHaptic(light: true)
                viewModel.sendDraftChatMessage()
            } label: {
                Image(systemName: "arrow.up.circle.fill")
                    .font(.system(size: 34))
                    .foregroundStyle(
                        isConnected && !viewModel.draftMessageText.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
                            ? PigeonTheme.emerald
                            : PigeonTheme.textMuted
                    )
            }
            .buttonStyle(.plain)
            .disabled(!isConnected)
            .accessibilityLabel("Send encrypted message")
        }
        .padding(.horizontal, 10)
        .padding(.vertical, 8)
        .background(PigeonTheme.surface)
        .clipShape(RoundedRectangle(cornerRadius: 24, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: 24, style: .continuous)
                .strokeBorder(PigeonTheme.borderSubtle, lineWidth: 1)
        )
    }

    // MARK: - 7. Apple HIG Aligned Bottom Call Controls Dock

    private var callControlsDock: some View {
        HStack(spacing: 12) {
            // 1. Icon-Only Mute Button (matches Android icon-only design + VoiceOver labels)
            Button {
                PigeonTheme.impactHaptic()
                viewModel.toggleMute()
            } label: {
                Image(systemName: viewModel.isMuted ? "mic.slash.fill" : "mic.fill")
                    .font(.system(size: 20, weight: .semibold))
                    .foregroundStyle(viewModel.isMuted ? .white : PigeonTheme.textPrimary)
                    .frame(maxWidth: .infinity)
                    .frame(height: 50)
                    .background(viewModel.isMuted ? PigeonTheme.danger : PigeonTheme.surfaceElevated)
                    .clipShape(RoundedRectangle(cornerRadius: 15, style: .continuous))
                    .overlay(
                        RoundedRectangle(cornerRadius: 15, style: .continuous)
                            .strokeBorder(
                                viewModel.isMuted ? PigeonTheme.danger : PigeonTheme.borderSubtle,
                                lineWidth: 1
                            )
                    )
            }
            .buttonStyle(.plain)
            .accessibilityLabel(viewModel.isMuted ? "Unmute microphone" : "Mute microphone")
            .accessibilityIdentifier("btnToggleMute")

            // 2. Speakerphone Toggle
            Button {
                PigeonTheme.impactHaptic()
                viewModel.toggleSpeaker()
            } label: {
                HStack(spacing: 6) {
                    Image(systemName: viewModel.isSpeakerOn ? "speaker.wave.3.fill" : "speaker.wave.1.fill")
                    Text(viewModel.isSpeakerOn ? "Speaker" : "Earpiece")
                        .lineLimit(1)
                }
                .font(.subheadline.weight(.semibold))
                .foregroundStyle(viewModel.isSpeakerOn ? .black : PigeonTheme.textPrimary)
                .frame(maxWidth: .infinity)
                .frame(height: 50)
                .background(viewModel.isSpeakerOn ? PigeonTheme.emerald : PigeonTheme.surfaceElevated)
                .clipShape(RoundedRectangle(cornerRadius: 15, style: .continuous))
            }
            .buttonStyle(.plain)
            .accessibilityLabel(viewModel.isSpeakerOn ? "Disable speakerphone" : "Enable speakerphone")
            .accessibilityIdentifier("btnToggleSpeaker")

            // 3. End Call Button
            Button {
                PigeonTheme.notificationHaptic(isSuccess: false)
                viewModel.endCall()
            } label: {
                HStack(spacing: 6) {
                    Image(systemName: "phone.down.fill")
                    Text("End Call")
                        .lineLimit(1)
                }
                .font(.subheadline.weight(.bold))
                .foregroundStyle(.white)
                .frame(maxWidth: .infinity)
                .frame(height: 50)
                .background(PigeonTheme.danger)
                .clipShape(RoundedRectangle(cornerRadius: 15, style: .continuous))
            }
            .buttonStyle(.plain)
            .accessibilityLabel("End encrypted call")
            .accessibilityIdentifier("btnEndCall")
        }
    }

    private var enlargedQRInviteSheet: some View {
        NavigationStack {
            VStack(spacing: 18) {
                if let link = viewModel.shareLinkForActiveInvite() {
                    InviteQRCodeView(payload: link, size: 230)
                }
                Text("Scan with iPhone Camera or Pigeon QR Scanner")
                    .font(.headline)
                    .foregroundStyle(PigeonTheme.textPrimary)
                Text("Expires in \(viewModel.formattedTokenCountdown) • Single-use 1-on-1 encrypted session")
                    .font(.caption)
                    .foregroundStyle(PigeonTheme.textSecondary)
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)
            .background(PigeonTheme.background.ignoresSafeArea())
            .toolbar {
                ToolbarItem(placement: .confirmationAction) {
                    Button("Done") { showingQRFullSheet = false }
                }
            }
        }
        .preferredColorScheme(.dark)
    }
}
