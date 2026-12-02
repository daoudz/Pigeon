import Contacts
import Foundation
import Observation

/// Primary `@MainActor` Observable ViewModel coordinating Pigeon's Dashboard, Contacts,
/// Device Identity, Deep Links, AudioEngine, and Active Encrypted Call Room.
@Observable
@MainActor
public final class PigeonAppViewModel {
    public enum SelectedTab: Hashable, Sendable {
        case call
        case contacts
        case identity
    }

    // Navigation & Alerts
    public var selectedTab: SelectedTab = .call
    public var isPresentingCallScreen = false
    public var bannerAlertMessage: String?
    public var toastConfirmationMessage: String?

    // Local User Identity
    public var localDisplayName: String
    public var localPhoneOrHandle: String

    // Network Diagnostics
    public var networkSummaryText: String = "Serverless P2P & 5G Ready"
    public var activeInterfaces: [NetworkUtils.InterfaceAddressInfo] = []
    public var candidateAddresses: [String] = []

    // Contacts & Host Settings
    public var contacts: [ContactItem] = []
    public var contactsSearchQuery: String = ""
    public var selectedContact: ContactItem?
    public var lockInviteToContact: Bool = false
    public var recentCalls: [RecentCallRecord] = []
    public var contactsAuthStatus: CNAuthorizationStatus = .notDetermined

    // Join Input & Live Token Validation
    public var joinTokenInput: String = ""

    // Active Call Room State
    public var callState: P2PSessionManager.State = .idle
    public var callStatusText: String = ""
    public var peerDisplayName: String = "Waiting for Peer..."
    public var invitedContactName: String?
    public var invitedContactPhone: String?
    public var activeInviteToken: InviteToken?
    public var safetyNumber: String = "---"
    public var isSafetyNumberVerifiedByUser: Bool = false
    public var isSessionLocked: Bool = false
    public var blockedIntruderCount: Int = 0
    public var securityEvents: [String] = []

    public var callElapsedSeconds: Int = 0
    public var tokenRemainingSeconds: Int = 0
    public var lastRttMs: Int64 = 0
    public var packetLossPercent: Double = 0.0
    public var isDirectUdpActive: Bool = false
    public var isUsingRendezvousControl: Bool = false

    public var isMuted: Bool = false
    public var isPeerMuted: Bool = false
    public var isSpeakerOn: Bool = false
    public var micLevel: Int = 0
    public var speakerLevel: Int = 0

    public var chatMessages: [ChatMessage] = []
    public var draftMessageText: String = ""
    public var unreadChatCount: Int = 0
    public var isChatExpandedInCall: Bool = true
    public var isUserScrolledUpInChat: Bool = false
    public private(set) var chatTimelineRevision: Int = 0
    public private(set) var joinInviteFocusRevision: Int = 0
    public private(set) var isPreparingCall: Bool = false
    public var isCompressingImage: Bool = false
    public var isAppInBackground: Bool = false

    public let contactsRepository: ContactsRepository
    public let systemIntegration: CallSystemIntegration
    private let allowHardwareAudio: Bool
    private let requireMicPermissionCheck: Bool
    private let registerInGlobalSessionRegistry: Bool

    private var activeSession: P2PSessionManager?
    private var audioEngine: AudioEngine?
    private var sessionBridge: SessionListenerBridge?
    private var audioBridge: AudioDelegateBridge?
    private var statsTimerTask: Task<Void, Never>?
    private var contactsRefreshTask: Task<Void, Never>?
    @ObservationIgnored nonisolated(unsafe) private var contactStoreChangeObserver: NSObjectProtocol?
    private var hasRecordedCurrentCall = false
    private var hasActivatedConnectedCallRoom = false

    public init(
        contactsRepository: ContactsRepository = ContactsRepository(),
        systemIntegration: CallSystemIntegration = CallSystemIntegration(),
        allowHardwareAudio: Bool = true,
        requireMicPermissionCheck: Bool = true,
        registerInGlobalSessionRegistry: Bool = true
    ) {
        self.contactsRepository = contactsRepository
        self.systemIntegration = systemIntegration
        self.allowHardwareAudio = allowHardwareAudio
        self.requireMicPermissionCheck = requireMicPermissionCheck
        self.registerInGlobalSessionRegistry = registerInGlobalSessionRegistry

        self.localDisplayName = contactsRepository.localUserName
        self.localPhoneOrHandle = contactsRepository.localUserPhoneOrHandle
        let initialContactsAuth = contactsRepository.contactsAuthorizationStatus
        self.contactsAuthStatus = initialContactsAuth
        self.contacts = contactsRepository.loadAllContacts()
        self.recentCalls = contactsRepository.loadRecentCalls()

        refreshNetworkDiagnostics()

        if contactsRepository.isSystemContactsEnabled {
            if ContactsRepository.hasContactsReadAccess(initialContactsAuth) {
                scheduleBackgroundSystemContactsRefresh()
            }
            contactStoreChangeObserver = NotificationCenter.default.addObserver(
                forName: .CNContactStoreDidChange,
                object: nil,
                queue: nil
            ) { [weak self] _ in
                Task { @MainActor [weak self] in
                    self?.scheduleBackgroundSystemContactsRefresh()
                }
            }
        }

        systemIntegration.onPathStatusChanged = { [weak self] summary in
            Task { @MainActor [weak self] in
                if self?.networkSummaryText != summary {
                    self?.networkSummaryText = summary
                }
                self?.refreshNetworkDiagnostics()
            }
        }
        systemIntegration.onSystemMuteRequested = { [weak self] muted in
            Task { @MainActor [weak self] in
                self?.applyMuteState(muted, notifyCallKit: false)
            }
        }
        systemIntegration.onSystemEndCallRequested = { [weak self] in
            Task { @MainActor [weak self] in
                self?.endCall()
            }
        }
        systemIntegration.onAudioSessionActivated = { [weak self] in
            Task { @MainActor [weak self] in
                self?.audioEngine?.handleCallKitAudioSessionActivated()
            }
        }
        systemIntegration.onAudioSessionDeactivated = { [weak self] in
            Task { @MainActor [weak self] in
                self?.audioEngine?.handleCallKitAudioSessionDeactivated()
            }
        }
        systemIntegration.onCallKitStartFailed = { [weak self] in
            Task { @MainActor [weak self] in
                self?.audioEngine?.handleCallKitStartFailed()
            }
        }
        systemIntegration.startMonitoringNetwork()
    }

    deinit {
        if let obs = contactStoreChangeObserver {
            NotificationCenter.default.removeObserver(obs)
        }
    }

    // MARK: - Computed Identity & Token Validation Helpers

    public var normalizedLocalIdentifier: String {
        ContactItem.normalizeIdentifier(localPhoneOrHandle)
    }

    public var localContactHash: String {
        ContactItem.computeContactHash(localPhoneOrHandle)
    }

    /// Live validation preview of whatever link, token, or SMS message is currently in `joinTokenInput`.
    public var parsedJoinPreview: Result<InviteToken, InviteTokenError>? {
        let trimmed = joinTokenInput.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }
        do {
            return .success(try InviteToken.fromTokenOrLink(trimmed))
        } catch let err as InviteTokenError {
            return .failure(err)
        } catch {
            return .failure(.malformedPayload(error.localizedDescription))
        }
    }

    public func isLocalIdentityPermitted(for token: InviteToken) -> Bool {
        token.isContactPermitted(localContactHash)
    }

    public var formattedCallDuration: String {
        let mins = callElapsedSeconds / 60
        let secs = callElapsedSeconds % 60
        return String(format: "%02d:%02d", mins, secs)
    }

    public var formattedTokenCountdown: String {
        let mins = tokenRemainingSeconds / 60
        let secs = tokenRemainingSeconds % 60
        return String(format: "%02d:%02d", mins, secs)
    }

    public var isCallEndedOrFailed: Bool {
        callState == .disconnected || callState == .error
    }

    public var requiresBackgroundSocketGrace: Bool {
        guard activeSession != nil else { return false }
        switch callState {
        case .hostingWaiting, .connecting, .handshaking:
            return true
        case .idle, .connectedSecure, .disconnected, .error:
            return false
        }
    }

    public var shouldDisableIdleTimer: Bool {
        guard isPresentingCallScreen && !isAppInBackground else { return false }
        switch callState {
        case .hostingWaiting, .connecting, .handshaking, .connectedSecure:
            return true
        case .idle, .disconnected, .error:
            return false
        }
    }

    public var lockStatusBadgeText: String {
        switch callState {
        case .hostingWaiting:
            if activeInviteToken?.isContactRestricted == true {
                return "CONTACT-LOCKED (0/1)"
            }
            return "OPEN TOKEN (0/1)"
        case .connectedSecure:
            if blockedIntruderCount > 0 {
                return "LOCKED (\(blockedIntruderCount) BLOCKED)"
            }
            return "LOCKED (1/1 PEER)"
        case .connecting, .handshaking:
            return "VERIFYING E2EE"
        case .disconnected:
            return "ENDED"
        case .error:
            return "FAILED"
        case .idle:
            return "READY"
        }
    }

    public var transportSummaryText: String {
        guard callState == .connectedSecure else {
            return "ECDH P-256 • AES-256-GCM"
        }
        let rttStr = lastRttMs > 0 ? "\(lastRttMs) ms" : "<5 ms"
        let pathStr: String
        if isDirectUdpActive {
            pathStr = "Direct P2P UDP"
        } else if isUsingRendezvousControl {
            pathStr = "5G Rendezvous"
        } else {
            pathStr = "Direct TCP"
        }
        return String(format: "%@ • %@ • Loss %.1f%%", pathStr, rttStr, packetLossPercent)
    }

    // MARK: - Profile & Contacts Actions

    public func saveUserProfile() {
        let trimmedName = localDisplayName.trimmingCharacters(in: .whitespacesAndNewlines)
        let finalName = trimmedName.isEmpty ? "Pigeon Peer" : trimmedName
        localDisplayName = finalName
        localPhoneOrHandle = localPhoneOrHandle.trimmingCharacters(in: .whitespacesAndNewlines)
        contactsRepository.saveLocalUserProfile(displayName: finalName, phoneOrHandle: localPhoneOrHandle)
    }

    public func refreshNetworkDiagnostics() {
        let updatedInterfaces = NetworkUtils.enumerateActiveAddresses()
        if activeInterfaces != updatedInterfaces {
            activeInterfaces = updatedInterfaces
        }
        let updatedCandidates = NetworkUtils.getCandidateHostAddresses(stunPublicIp: nil)
        if candidateAddresses != updatedCandidates {
            candidateAddresses = updatedCandidates
        }
    }

    public func reloadContacts(refreshSystemStore: Bool = false) {
        let latestStatus = contactsRepository.contactsAuthorizationStatus
        if contactsAuthStatus != latestStatus {
            contactsAuthStatus = latestStatus
        }
        let merged = contactsRepository.loadAllContacts(searchQuery: contactsSearchQuery)
        if contacts != merged {
            contacts = merged
        }
        if refreshSystemStore
            && contactsRepository.isSystemContactsEnabled
            && ContactsRepository.hasContactsReadAccess(latestStatus) {
            scheduleBackgroundSystemContactsRefresh()
        }
    }

    private func scheduleBackgroundSystemContactsRefresh() {
        guard contactsRepository.isSystemContactsEnabled else { return }
        contactsRefreshTask?.cancel()
        contactsRefreshTask = Task { @MainActor [weak self] in
            guard let self else { return }
            await self.contactsRepository.refreshSystemContacts()
            guard !Task.isCancelled else { return }
            let latestStatus = self.contactsRepository.contactsAuthorizationStatus
            if self.contactsAuthStatus != latestStatus {
                self.contactsAuthStatus = latestStatus
            }
            let updated = self.contactsRepository.loadAllContacts(searchQuery: self.contactsSearchQuery)
            if self.contacts != updated {
                self.contacts = updated
            }
        }
    }

    public func requestSystemContactsPermission() async {
        _ = await contactsRepository.requestSystemContactsAccess()
        reloadContacts(refreshSystemStore: false)
    }

    public func selectContactForHosting(_ contact: ContactItem?) {
        selectedContact = contact
        lockInviteToContact = (contact != nil)
    }

    @discardableResult
    public func addNewContact(name: String, phoneOrHandle: String, selectForCall: Bool = true) -> Bool {
        do {
            let created = try contactsRepository.addCustomContact(name: name, phoneOrHandle: phoneOrHandle)
            reloadContacts()
            if selectForCall {
                selectContactForHosting(created)
            }
            showToast("Saved \(created.name)")
            return true
        } catch {
            bannerAlertMessage = error.localizedDescription
            return false
        }
    }

    public func deleteContact(_ contact: ContactItem) {
        guard !contact.isSystemContact else { return }
        contactsRepository.deleteCustomContact(id: contact.id)
        if selectedContact?.id == contact.id {
            selectContactForHosting(nil)
        }
        reloadContacts()
    }

    public func deleteRecentCall(_ record: RecentCallRecord) {
        contactsRepository.deleteRecentCall(id: record.id)
        recentCalls = contactsRepository.loadRecentCalls()
    }

    public func clearAllRecentCalls() {
        contactsRepository.clearRecentCalls()
        recentCalls = []
    }

    // MARK: - Deep Link & QR Input Handling

    public func handleIncomingURL(_ url: URL) {
        let raw = url.absoluteString
        handleIncomingSharedText(raw)
    }

    public func handleIncomingSharedText(_ rawText: String) {
        let trimmed = rawText.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return }

        // Dismiss any finished/failed call cover so the newly opened invite is immediately visible on CallDashboardView.
        if isPresentingCallScreen && (isCallEndedOrFailed || callState == .idle || activeSession == nil) {
            endCall()
        }

        joinTokenInput = trimmed
        selectedTab = .call
        if !isPresentingCallScreen {
            joinInviteFocusRevision &+= 1
        }

        do {
            let token = try InviteToken.fromTokenOrLink(trimmed)
            if isPresentingCallScreen {
                showToast("Invite from \(token.hostDisplayName) loaded — end current call to join")
            } else {
                showToast("Loaded call invite from \(token.hostDisplayName)")
            }
        } catch {
            bannerAlertMessage = "Invalid Pigeon invite link: \(error.localizedDescription)"
        }
    }

    // MARK: - Hosting & Joining Calls

    public func startHostingCall(
        customSessionFactory: (() -> P2PSessionManager)? = nil,
        overrideAddresses: [String]? = nil
    ) async {
        guard !isPreparingCall else { return }
        isPreparingCall = true
        defer { isPreparingCall = false }

        if requireMicPermissionCheck && !AudioEngine.hasMicrophonePermission() {
            let granted = await AudioEngine.requestMicrophonePermission()
            if !granted {
                bannerAlertMessage = "Microphone permission is required for encrypted voice calls. Enable it in iOS Settings."
                return
            }
        }

        saveUserProfile()
        var allowedHash = ""
        if lockInviteToContact {
            guard let selectedContact else {
                bannerAlertMessage = "Select a contact first or turn off 'Lock Invite to Contact'."
                return
            }
            allowedHash = selectedContact.contactHash
            if allowedHash.isEmpty {
                bannerAlertMessage = "Selected contact does not have a valid phone number or handle."
                return
            }
        }

        let session = customSessionFactory?() ?? P2PSessionManager()
        let hostName = localDisplayName
        let contactName = selectedContact?.name
        let contactPhone = selectedContact?.phoneOrHandle

        do {
            // Run STUN + socket setup off the main actor so UI stays 60fps responsive
            let token = try await Task.detached(priority: .userInitiated) {
                try session.startHosting(
                    hostDisplayName: hostName,
                    allowedContactHash: allowedHash,
                    overrideAddresses: overrideAddresses
                )
            }.value

            prepareCallRoomSession(
                session: session,
                invitedName: contactName,
                invitedPhone: contactPhone,
                initialToken: token
            )
            systemIntegration.reportCallStarted(
                peerName: contactName ?? "Invited Peer",
                speakerOn: isSpeakerOn,
                muted: isMuted
            )
            syncLifecycleProtection()
        } catch {
            session.close()
            bannerAlertMessage = "Failed to start encrypted call server: \(error.localizedDescription)"
        }
    }

    public func joinCallFromInput(
        customSessionFactory: (() -> P2PSessionManager)? = nil
    ) async {
        guard !isPreparingCall else { return }
        isPreparingCall = true
        defer { isPreparingCall = false }

        let rawInput = joinTokenInput.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !rawInput.isEmpty else {
            bannerAlertMessage = "Paste a Pigeon invite link/token or scan a QR code first."
            return
        }

        let token: InviteToken
        do {
            token = try InviteToken.fromTokenOrLink(rawInput)
        } catch {
            bannerAlertMessage = error.localizedDescription
            return
        }

        if token.isExpired() {
            bannerAlertMessage = "This one-time invite token has expired. Ask the host to generate a fresh link."
            return
        }

        saveUserProfile()
        if token.isContactRestricted && !token.isContactPermitted(localContactHash) {
            selectedTab = .identity
            bannerAlertMessage = "This call is locked to a specific contact. Enter your matching Phone or Handle under Identity & Security, then join again."
            return
        }

        if requireMicPermissionCheck && !AudioEngine.hasMicrophonePermission() {
            let granted = await AudioEngine.requestMicrophonePermission()
            if !granted {
                bannerAlertMessage = "Microphone permission is required for encrypted voice calls. Enable it in iOS Settings."
                return
            }
        }

        let session = customSessionFactory?() ?? P2PSessionManager()
        prepareCallRoomSession(
            session: session,
            invitedName: token.hostDisplayName,
            invitedPhone: nil,
            initialToken: token
        )
        systemIntegration.reportCallStarted(
            peerName: token.hostDisplayName,
            speakerOn: isSpeakerOn,
            muted: isMuted
        )
        session.joinSession(
            token: token,
            clientDisplayName: localDisplayName,
            clientContactIdentifier: localPhoneOrHandle
        )
        syncFromSessionState(session.currentState, customStatus: nil)
    }

    private func prepareCallRoomSession(
        session: P2PSessionManager,
        invitedName: String?,
        invitedPhone: String?,
        initialToken: InviteToken?
    ) {
        let hadPriorSession = (activeSession != nil)
        teardownCurrentCallResources(recordHistory: false)

        // Request notification permission strictly in context when starting or joining a call (never at cold launch).
        systemIntegration.requestNotificationAuthorizationInContext()

        if registerInGlobalSessionRegistry {
            ActiveSessionRegistry.setActiveSession(session)
        }
        self.activeSession = session
        self.invitedContactName = invitedName
        self.invitedContactPhone = invitedPhone
        self.activeInviteToken = initialToken
        self.hasRecordedCurrentCall = false
        self.hasActivatedConnectedCallRoom = false

        self.isSafetyNumberVerifiedByUser = false
        self.securityEvents = []
        self.blockedIntruderCount = session.blockedIntruderAttempts
        self.isSessionLocked = session.isSessionLocked
        self.safetyNumber = session.safetyNumber
        self.callElapsedSeconds = 0
        self.tokenRemainingSeconds = initialToken?.remainingSeconds() ?? 0
        self.lastRttMs = 0
        self.packetLossPercent = 0
        self.isDirectUdpActive = false
        self.isUsingRendezvousControl = false
        if hadPriorSession {
            self.isMuted = false
            self.isSpeakerOn = false
        }
        self.isPeerMuted = false
        self.micLevel = 0
        self.speakerLevel = 0
        self.draftMessageText = ""
        self.unreadChatCount = 0
        self.isUserScrolledUpInChat = false
        self.chatTimelineRevision = 0
        self.isChatExpandedInCall = (session.currentState == .connectedSecure)

        let aBridge = AudioDelegateBridge(owner: self, session: session)
        let engine = AudioEngine(
            allowHardwareAudio: allowHardwareAudio,
            isManagedByCallKit: systemIntegration.isCallKitAvailable,
            delegate: aBridge
        )
        engine.setMuted(self.isMuted)
        engine.setSpeakerphoneOn(self.isSpeakerOn)
        if systemIntegration.isCallKitAudioSessionActive {
            engine.handleCallKitAudioSessionActivated()
        }
        self.audioBridge = aBridge
        self.audioEngine = engine

        let sBridge = SessionListenerBridge(owner: self, audioEngine: engine)
        self.sessionBridge = sBridge
        session.addListener(sBridge, retainStrongly: true)

        self.chatMessages = session.chatHistory
        self.isPresentingCallScreen = true
        syncFromSessionState(session.currentState, customStatus: nil)
        startCallStatsTimer()
    }

    private func syncFromSessionState(_ state: P2PSessionManager.State, customStatus: String?) {
        guard let session = activeSession else {
            syncLifecycleProtection()
            return
        }
        callState = state
        activeInviteToken = session.activeInviteToken
        isSessionLocked = session.isSessionLocked
        blockedIntruderCount = session.blockedIntruderAttempts

        switch state {
        case .hostingWaiting:
            let target = (invitedContactName?.isEmpty == false) ? invitedContactName! : "Invited Peer"
            peerDisplayName = target
            tokenRemainingSeconds = activeInviteToken?.remainingSeconds() ?? 0

        case .connecting, .handshaking:
            let hostTarget = activeInviteToken?.hostDisplayName ?? "Peer"
            peerDisplayName = hostTarget

        case .connectedSecure:
            peerDisplayName = session.peerDisplayName
            safetyNumber = session.safetyNumber
            setChatExpandedInCall(true)
            if !hasActivatedConnectedCallRoom {
                hasActivatedConnectedCallRoom = true
                if systemIntegration.isCallKitAudioSessionActive {
                    audioEngine?.handleCallKitAudioSessionActivated()
                }
                audioEngine?.start()
                systemIntegration.reportCallConnected(peerName: session.peerDisplayName, safetyNumber: session.safetyNumber)
                if isAppInBackground {
                    systemIntegration.postCallEventNotificationIfAuthorized(
                        title: "Encrypted Call Connected",
                        body: "\(session.peerDisplayName) joined your Pigeon call • SAS \(session.safetyNumber)"
                    )
                }
            }

        case .disconnected, .error:
            isMuted = false
            isPeerMuted = false
            isSpeakerOn = false
            micLevel = 0
            speakerLevel = 0
            audioEngine?.stop()
            systemIntegration.reportCallEnded()
            recordCallHistoryIfNeeded()

        case .idle:
            break
        }

        if let customStatus, !customStatus.isEmpty {
            callStatusText = customStatus
        }
        syncLifecycleProtection()
    }

    public func syncLifecycleProtection() {
        systemIntegration.setBackgroundGraceActive(requiresBackgroundSocketGrace)
        systemIntegration.setIdleTimerDisabled(shouldDisableIdleTimer)
    }

    public func handleAppDidEnterBackground() {
        isAppInBackground = true
        syncLifecycleProtection()
        systemIntegration.handleAppDidEnterBackground()
    }

    public func handleAppDidBecomeActive() {
        isAppInBackground = false
        syncLifecycleProtection()
        systemIntegration.handleAppDidBecomeActive()
    }

    public func handleCallScreenVisibilityChanged(isVisible: Bool) {
        if !isVisible && isCallEndedOrFailed {
            endCall()
            return
        }
        syncLifecycleProtection()
    }

    private func startCallStatsTimer() {
        statsTimerTask?.cancel()
        statsTimerTask = Task { @MainActor [weak self] in
            while !Task.isCancelled {
                try? await Task.sleep(nanoseconds: 1_000_000_000)
                guard let self, let session = self.activeSession else { break }

                if let token = session.activeInviteToken {
                    self.tokenRemainingSeconds = token.remainingSeconds()
                    if session.currentState == .hostingWaiting && token.isExpired() {
                        _ = self.expireWaitingHostInviteIfNeeded()
                        break
                    }
                }
                if session.currentState == .connectedSecure && session.connectedSinceEpochMs > 0 {
                    let elapsed = max(0, Int((InviteToken.currentEpochMs() - session.connectedSinceEpochMs) / 1000))
                    self.callElapsedSeconds = elapsed
                    self.lastRttMs = session.lastRttMs
                    self.isDirectUdpActive = session.isDirectUdpActive
                    self.isUsingRendezvousControl = session.isUsingRendezvousControl
                    self.packetLossPercent = self.audioEngine?.jitterBuffer.packetLossPercentage ?? 0.0
                }
            }
        }
    }

    // MARK: - In-Call Controls (Mute, Speaker, Chat, Images, End Call)

    public func toggleMute() {
        setMuted(!isMuted)
    }

    public func setMuted(_ muted: Bool) {
        applyMuteState(muted, notifyCallKit: true)
    }

    private func applyMuteState(_ muted: Bool, notifyCallKit: Bool) {
        let changed = (isMuted != muted)
        isMuted = muted
        audioEngine?.setMuted(muted)
        if muted {
            micLevel = 0
        }
        if changed {
            activeSession?.sendMuteState(muted)
        }
        if notifyCallKit {
            systemIntegration.reportMuteChanged(muted)
        }
    }

    public func toggleSpeaker() {
        setSpeaker(!isSpeakerOn)
    }

    public func setSpeaker(_ speakerOn: Bool) {
        isSpeakerOn = speakerOn
        systemIntegration.updatePreferredSpeaker(speakerOn)
        audioEngine?.setSpeakerphoneOn(speakerOn)
    }

    public func setChatExpandedInCall(_ expanded: Bool) {
        isChatExpandedInCall = expanded
        if expanded && !isUserScrolledUpInChat {
            unreadChatCount = 0
        }
    }

    public func setChatViewportAtBottom(_ isAtBottom: Bool) {
        isUserScrolledUpInChat = !isAtBottom
        if isAtBottom && isChatExpandedInCall {
            unreadChatCount = 0
        }
    }

    public func markChatMessagesRead() {
        unreadChatCount = 0
        isUserScrolledUpInChat = false
    }

    public func sendDraftChatMessage() {
        guard let session = activeSession, session.currentState == .connectedSecure else {
            showToast("Wait until your peer joins to send encrypted messages")
            return
        }
        let text = draftMessageText.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !text.isEmpty else { return }
        draftMessageText = ""

        do {
            if let sent = try session.sendTextMessage(text) {
                upsertChatMessage(sent)
            }
        } catch {
            bannerAlertMessage = error.localizedDescription
        }
    }

    public func sendCompressedImage(from rawData: Data) async {
        guard let session = activeSession, session.currentState == .connectedSecure else {
            showToast("Wait until your peer joins before sharing encrypted photos")
            return
        }
        isCompressingImage = true
        defer { isCompressingImage = false }

        do {
            let jpegBytes = try await Task.detached(priority: .userInitiated) {
                try ImageCompressor.compressDataToJpeg(rawData)
            }.value

            let msg = try session.sendImage(jpegBytes)
            upsertChatMessage(msg)
        } catch {
            bannerAlertMessage = "Failed to share encrypted image: \(error.localizedDescription)"
        }
    }

    public func shareMessageForActiveInvite() -> String? {
        guard let token = activeInviteToken else { return nil }
        return try? token.toShareMessage(invitedContactName: invitedContactName)
    }

    public func shareLinkForActiveInvite() -> String? {
        guard let token = activeInviteToken else { return nil }
        return try? token.toShareableLink()
    }

    @discardableResult
    internal func expireWaitingHostInviteIfNeeded() -> Bool {
        guard let session = activeSession,
              session.expireHostingInviteIfStillWaiting() else {
            return false
        }
        tokenRemainingSeconds = 0
        syncFromSessionState(.disconnected, customStatus: "One-time invite link expired.")
        return true
    }

    public func endCall() {
        recordCallHistoryIfNeeded()
        teardownCurrentCallResources(recordHistory: false)
        isMuted = false
        isPeerMuted = false
        isSpeakerOn = false
        isPresentingCallScreen = false
        callState = .idle
        syncLifecycleProtection()
    }

    public func showToast(_ text: String) {
        toastConfirmationMessage = text
        Task { @MainActor [weak self] in
            try? await Task.sleep(nanoseconds: 2_400_000_000)
            if self?.toastConfirmationMessage == text {
                self?.toastConfirmationMessage = nil
            }
        }
    }

    private func recordCallHistoryIfNeeded() {
        guard !hasRecordedCurrentCall, let session = activeSession else { return }
        hasRecordedCurrentCall = true

        let peer: String
        if session.currentState == .connectedSecure || session.connectedSinceEpochMs > 0 {
            peer = session.peerDisplayName
        } else if let invitedContactName, !invitedContactName.isEmpty {
            peer = invitedContactName
        } else if let tokenHost = session.activeInviteToken?.hostDisplayName, !session.isHostRole {
            peer = tokenHost
        } else {
            return
        }

        let duration: Int
        if session.connectedSinceEpochMs > 0 {
            duration = max(0, Int((InviteToken.currentEpochMs() - session.connectedSinceEpochMs) / 1000))
        } else {
            duration = callElapsedSeconds
        }

        let record = RecentCallRecord(
            peerName: peer,
            peerPhoneOrHandle: invitedContactPhone ?? "",
            role: session.isHostRole ? .hosted : .joined,
            startedAtEpochMs: session.connectedSinceEpochMs > 0 ? session.connectedSinceEpochMs : InviteToken.currentEpochMs(),
            durationSeconds: duration,
            safetyNumber: session.safetyNumber,
            wasContactLocked: session.activeInviteToken?.isContactRestricted ?? false
        )
        contactsRepository.recordRecentCall(record)
        recentCalls = contactsRepository.loadRecentCalls()
    }

    private func teardownCurrentCallResources(recordHistory: Bool) {
        if recordHistory {
            recordCallHistoryIfNeeded()
        }
        statsTimerTask?.cancel()
        statsTimerTask = nil

        audioEngine?.stop()
        audioEngine = nil
        audioBridge = nil

        if let session = activeSession {
            if let sBridge = sessionBridge {
                session.removeListener(sBridge)
            }
            if registerInGlobalSessionRegistry {
                ActiveSessionRegistry.clearActiveSession(session)
            } else {
                session.close()
            }
        }
        sessionBridge = nil
        activeSession = nil
        hasActivatedConnectedCallRoom = false
        systemIntegration.reportCallEnded()
    }

    fileprivate func upsertChatMessage(_ message: ChatMessage) {
        if let idx = chatMessages.firstIndex(where: { $0.messageId == message.messageId }) {
            chatMessages[idx] = message
            chatTimelineRevision &+= 1
        } else {
            chatMessages.append(message)
            chatTimelineRevision &+= 1
            if !message.isOutgoing && message.type != .system && (!isChatExpandedInCall || isUserScrolledUpInChat) {
                unreadChatCount += 1
            }
        }
    }

    // MARK: - Thread-Safe Bridges into `@MainActor`

    private final class SessionListenerBridge: P2PSessionManager.SessionListener, @unchecked Sendable {
        weak var owner: PigeonAppViewModel?
        let audioEngine: AudioEngine

        init(owner: PigeonAppViewModel, audioEngine: AudioEngine) {
            self.owner = owner
            self.audioEngine = audioEngine
        }

        func onStateChanged(newState: P2PSessionManager.State, statusMessage: String) {
            Task { @MainActor [weak owner] in
                owner?.syncFromSessionState(newState, customStatus: statusMessage)
            }
        }

        func onHandshakeCompleted(peerDisplayName: String, safetyNumber: String) {
            Task { @MainActor [weak owner] in
                guard let owner else { return }
                owner.peerDisplayName = peerDisplayName
                owner.safetyNumber = safetyNumber
                owner.syncFromSessionState(.connectedSecure, customStatus: "E2EE Voice & Chat Active with \(peerDisplayName)")
            }
        }

        func onChatMessageReceived(_ message: ChatMessage) {
            Task { @MainActor [weak owner] in
                owner?.upsertChatMessage(message)
            }
        }

        func onChatMessageUpdated(_ message: ChatMessage) {
            Task { @MainActor [weak owner] in
                owner?.upsertChatMessage(message)
            }
        }

        func onEncryptedAudioFrameReceived(sequenceNumber: Int64, adpcmFrame: Data) {
            // Fast-path: feed directly into thread-safe JitterBuffer without hopping through MainActor!
            audioEngine.onInboundAdpcmFrame(sequenceNumber: sequenceNumber, adpcmData: adpcmFrame)
        }

        func onPeerMuteChanged(peerMuted: Bool) {
            Task { @MainActor [weak owner] in
                guard let owner else { return }
                owner.isPeerMuted = peerMuted
                owner.callStatusText = peerMuted
                    ? "\(owner.peerDisplayName) muted their microphone"
                    : "E2EE Voice Active with \(owner.peerDisplayName)"
            }
        }

        func onLatencyUpdated(rttMs: Int64) {
            Task { @MainActor [weak owner] in
                owner?.lastRttMs = rttMs
            }
        }

        func onSecurityAlert(_ alertMessage: String) {
            Task { @MainActor [weak owner] in
                guard let owner else { return }
                owner.blockedIntruderCount = owner.activeSession?.blockedIntruderAttempts ?? owner.blockedIntruderCount
                owner.securityEvents.insert(alertMessage, at: 0)
                owner.showToast("Security Alert: \(alertMessage)")
                owner.systemIntegration.postSecurityNotificationIfAuthorized(body: alertMessage)
            }
        }
    }

    private final class AudioDelegateBridge: AudioEngineDelegate, @unchecked Sendable {
        weak var owner: PigeonAppViewModel?
        weak var session: P2PSessionManager?

        init(owner: PigeonAppViewModel, session: P2PSessionManager) {
            self.owner = owner
            self.session = session
        }

        func audioEngineDidEncodeFrame(_ adpcmFrame: Data) {
            session?.sendEncryptedAudioFrame(adpcmFrame)
        }

        func audioEngineDidUpdateLevels(micLevel: Int, speakerLevel: Int) {
            Task { @MainActor [weak owner] in
                owner?.micLevel = micLevel
                owner?.speakerLevel = speakerLevel
            }
        }

        func audioEngineDidEncounterError(_ message: String) {
            Task { @MainActor [weak owner] in
                owner?.showToast(message)
            }
        }

        func audioEngineDidChangeSpeakerRoute(_ isSpeakerOn: Bool) {
            Task { @MainActor [weak owner] in
                guard let owner else { return }
                owner.isSpeakerOn = isSpeakerOn
                owner.systemIntegration.updatePreferredSpeaker(isSpeakerOn)
            }
        }
    }
}
