import Contacts
import CoreGraphics
import Foundation
import ImageIO
import SwiftUI
import Testing
import UniformTypeIdentifiers
#if canImport(UIKit) && os(iOS)
import UIKit
#elseif canImport(AppKit)
import AppKit
#endif
#if canImport(PigeonCore)
@testable import PigeonCore
@testable import PigeonUI
#else
@testable import Pigeon
#endif

@Suite("ViewModel, Contacts Persistence, QR & HIG Workflow Tests", .serialized)
struct ViewModelAndHIGWorkflowTests {

    @MainActor
    private func renderViewSnapshot<V: View>(
        _ view: V,
        width: CGFloat = 393,
        height: CGFloat = 852,
        snapshotName: String? = nil
    ) -> CGImage? {
        #if canImport(UIKit) && os(iOS)
        let frame = CGRect(x: 0, y: 0, width: width, height: height)
        let window: UIWindow
        if let scene = UIApplication.shared.connectedScenes.compactMap({ $0 as? UIWindowScene }).first {
            window = UIWindow(windowScene: scene)
            window.frame = frame
        } else {
            window = UIWindow(frame: frame)
        }
        window.overrideUserInterfaceStyle = .dark
        let hosting = UIHostingController(rootView: view)
        hosting.overrideUserInterfaceStyle = .dark
        window.rootViewController = hosting
        window.isHidden = false
        hosting.view.frame = frame
        hosting.view.setNeedsLayout()
        hosting.view.layoutIfNeeded()
        RunLoop.main.run(until: Date(timeIntervalSinceNow: 0.015))

        let format = UIGraphicsImageRendererFormat()
        format.scale = 2.0
        format.opaque = true
        let renderer = UIGraphicsImageRenderer(size: frame.size, format: format)
        let uiImage = renderer.image { _ in
            _ = hosting.view.drawHierarchy(in: frame, afterScreenUpdates: true)
        }

        if let snapshotName,
           let outDir = ProcessInfo.processInfo.environment["PIGEON_SNAPSHOT_DIR"],
           !outDir.isEmpty,
           let pngData = uiImage.pngData() {
            try? FileManager.default.createDirectory(atPath: outDir, withIntermediateDirectories: true)
            let fileURL = URL(fileURLWithPath: outDir).appendingPathComponent("\(snapshotName).png")
            try? pngData.write(to: fileURL)
        }

        window.rootViewController = nil
        window.isHidden = true
        RunLoop.main.run(until: Date(timeIntervalSinceNow: 0.005))
        return uiImage.cgImage
        #elseif canImport(AppKit)
        let frame = NSRect(x: 0, y: 0, width: width, height: height)
        let window = NSWindow(
            contentRect: frame,
            styleMask: [.borderless],
            backing: .buffered,
            defer: false
        )
        let hosting = NSHostingView(rootView: view.frame(width: width, height: height))
        hosting.frame = frame
        window.contentView = hosting
        hosting.layoutSubtreeIfNeeded()
        RunLoop.main.run(until: Date(timeIntervalSinceNow: 0.01))
        guard let rep = hosting.bitmapImageRepForCachingDisplay(in: frame) else {
            window.contentView = nil
            return nil
        }
        hosting.cacheDisplay(in: frame, to: rep)
        window.contentView = nil
        return rep.cgImage
        #else
        let renderer = ImageRenderer(content: view.frame(width: width, height: height))
        return renderer.cgImage
        #endif
    }

    @Test("ContactsRepository & PigeonAppViewModel profile, contact hashing, deep link validation, and call history")
    @MainActor
    func viewModelWorkflowAndCallLifecycle() async throws {
        let suiteName = "com.pigeon.tests.\(UUID().uuidString)"
        let defaults = try #require(UserDefaults(suiteName: suiteName))
        defer { defaults.removePersistentDomain(forName: suiteName) }

        let repo = ContactsRepository(defaults: defaults, enableSystemContacts: false)
        let sysInt = CallSystemIntegration(enableSystemHooks: false)
        let hostVM = PigeonAppViewModel(
            contactsRepository: repo,
            systemIntegration: sysInt,
            allowHardwareAudio: false,
            requireMicPermissionCheck: false,
            registerInGlobalSessionRegistry: false
        )

        // 1. Save local identity & verify contact hash preview (trailing 9 digits of +1 555 867 5309)
        hostVM.localDisplayName = "Daoud iPhone"
        hostVM.localPhoneOrHandle = "+1 (555) 867-5309"
        hostVM.saveUserProfile()
        #expect(repo.localUserName == "Daoud iPhone")
        #expect(hostVM.normalizedLocalIdentifier == "558675309")
        #expect(hostVM.localContactHash.count == 16)

        // 2. Add custom contact & verify selection + contact-lock auto-toggle
        let added = hostVM.addNewContact(name: "Alice", phoneOrHandle: "555-234-5678", selectForCall: true)
        #expect(added)
        #expect(hostVM.contacts.count == 1)
        #expect(hostVM.selectedContact?.name == "Alice")
        #expect(hostVM.lockInviteToContact == true)

        // 3. Start hosting contact-locked call
        await hostVM.startHostingCall(overrideAddresses: ["127.0.0.1"])
        #expect(hostVM.isPresentingCallScreen)
        #expect(hostVM.callState == .hostingWaiting)
        #expect(hostVM.lockStatusBadgeText == "CONTACT-LOCKED (0/1)")

        let inviteLink = try #require(hostVM.shareLinkForActiveInvite())
        let qrImage = QRCodeRenderer.makeQRCodeCGImage(from: inviteLink)
        #expect(qrImage != nil)

        // 4. Create Client ViewModel; test deep link handling & contact-lock mismatch guard first!
        let clientDefaults = try #require(UserDefaults(suiteName: "\(suiteName).client"))
        defer { clientDefaults.removePersistentDomain(forName: "\(suiteName).client") }
        let clientRepo = ContactsRepository(defaults: clientDefaults, enableSystemContacts: false)
        let clientVM = PigeonAppViewModel(
            contactsRepository: clientRepo,
            systemIntegration: CallSystemIntegration(enableSystemHooks: false),
            allowHardwareAudio: false,
            requireMicPermissionCheck: false,
            registerInGlobalSessionRegistry: false
        )

        clientVM.localDisplayName = "WrongPeer"
        clientVM.localPhoneOrHandle = "+1-555-000-0000"
        clientVM.handleIncomingURL(try #require(URL(string: inviteLink)))

        // Live preview must succeed as a valid token, and detect contact mismatch before dialing
        if case .success(let previewToken) = clientVM.parsedJoinPreview {
            #expect(!clientVM.isLocalIdentityPermitted(for: previewToken))
        } else {
            Issue.record("Expected valid parsedJoinPreview from deep link")
        }

        await clientVM.joinCallFromInput()
        #expect(!clientVM.isPresentingCallScreen)
        #expect(clientVM.selectedTab == .identity) // Guided directly to Identity tab!

        // 5. Configure Alice's matching phone number on Client VM and join!
        clientVM.bannerAlertMessage = nil
        clientVM.localDisplayName = "Alice iPhone"
        clientVM.localPhoneOrHandle = "+1 (555) 234-5678"
        clientVM.saveUserProfile()

        await clientVM.joinCallFromInput()

        // Wait for loopback E2EE handshake between hostVM and clientVM
        for _ in 0..<60 {
            if hostVM.callState == .connectedSecure && clientVM.callState == .connectedSecure {
                break
            }
            try await Task.sleep(nanoseconds: 50_000_000)
        }

        #expect(hostVM.callState == .connectedSecure)
        #expect(clientVM.callState == .connectedSecure)
        #expect(hostVM.safetyNumber == clientVM.safetyNumber)
        #expect(hostVM.safetyNumber != "---")

        // 6. Send chat message from Host VM -> arrives in Client VM timeline
        hostVM.draftMessageText = "Hey Alice from iOS SwiftUI!"
        hostVM.sendDraftChatMessage()

        for _ in 0..<40 {
            if clientVM.chatMessages.contains(where: { $0.text == "Hey Alice from iOS SwiftUI!" }) {
                break
            }
            try await Task.sleep(nanoseconds: 50_000_000)
        }
        #expect(clientVM.chatMessages.contains(where: { $0.text == "Hey Alice from iOS SwiftUI!" }))

        // 7. Toggle mute & speakerphone, then end call -> Recent Call history recorded!
        hostVM.toggleMute()
        #expect(hostVM.isMuted)
        hostVM.toggleSpeaker()
        #expect(hostVM.isSpeakerOn)

        hostVM.endCall()
        clientVM.endCall()
        #expect(!hostVM.isPresentingCallScreen)
        #expect(!hostVM.recentCalls.isEmpty)
        #expect(hostVM.recentCalls.first?.peerName == "Alice iPhone")
    }

    @Test("iOS 18+ Limited Contacts auth, RFC 3986 SMS URL query encoding, image cache, and oversized text guard")
    @MainActor
    func limitedContactsAuthSmsEncodingImageCacheAndOversizedTextGuards() throws {
        // 1. iOS 18+ CNAuthorizationStatus.limited (rawValue == 4) must be recognized alongside .authorized
        #expect(ContactsRepository.hasContactsReadAccess(.authorized))
        if let limitedStatus = CNAuthorizationStatus(rawValue: 4) {
            #expect(ContactsRepository.hasContactsReadAccess(limitedStatus))
        }
        #expect(!ContactsRepository.hasContactsReadAccess(.notDetermined))
        #expect(!ContactsRepository.hasContactsReadAccess(.denied))
        #expect(!ContactsRepository.hasContactsReadAccess(.restricted))

        // 2. SMS URL composer must preserve '&', '=', '+', '?', and newlines inside body without truncation
        let kp = CryptoEngine.generateEphemeralKeyPair()
        let token = try InviteToken(
            sessionId: "sessSmsCheck",
            hostAddresses: ["192.168.1.50"],
            tcpPort: 5000,
            udpPort: 5001,
            hostPublicKey: kp.publicKeyDER,
            inviteSecret: CryptoEngine.randomBytes(16),
            hostDisplayName: "Alice & Bob +Ops",
            allowedContactHash: "",
            expiresAtEpochMs: InviteToken.currentEpochMs() + 600_000
        )
        let fullMessage = try token.toShareMessage(invitedContactName: "Charlie & Dana")
        let smsURL = try #require(PigeonTheme.makeSmsComposerURL(phone: "+1 (555) 234-5678", body: fullMessage))
        let components = try #require(URLComponents(url: smsURL, resolvingAgainstBaseURL: false))
        #expect(components.scheme == "sms")
        let bodyItem = try #require(components.queryItems?.first(where: { $0.name == "body" }))
        #expect(bodyItem.value == fullMessage)
        // And InviteToken.fromTokenOrLink must extract the exact token from the decoded SMS body
        #expect(try InviteToken.fromTokenOrLink(bodyItem.value) == token)

        // 3. Cached SwiftUI image decoding via NSCache
        let ctx = try #require(CGContext(
            data: nil,
            width: 64,
            height: 64,
            bitsPerComponent: 8,
            bytesPerRow: 0,
            space: CGColorSpaceCreateDeviceRGB(),
            bitmapInfo: CGImageAlphaInfo.premultipliedFirst.rawValue | CGBitmapInfo.byteOrder32Little.rawValue
        ))
        let cgImg = try #require(ctx.makeImage())
        let jpegBuf = NSMutableData()
        let dest = try #require(CGImageDestinationCreateWithData(jpegBuf as CFMutableData, UTType.jpeg.identifier as CFString, 1, nil))
        CGImageDestinationAddImage(dest, cgImg, nil)
        #expect(CGImageDestinationFinalize(dest))

        let firstDecode = PigeonTheme.decodeSwiftUIImage(from: jpegBuf as Data, cacheKey: "msg-photo-1")
        let cachedDecode = PigeonTheme.decodeSwiftUIImage(from: jpegBuf as Data, cacheKey: "msg-photo-1")
        #expect(firstDecode != nil)
        #expect(cachedDecode != nil)

        // 4. Oversized >32 KB chat text throws BinaryCodecError.utfTooLong without leaving ghost message in chatHistory
        let session = P2PSessionManager()
        defer { session.close() }
        let hugeString = String(repeating: "A", count: 40_000)
        #expect(throws: BinaryCodecError.self) {
            _ = try session.sendTextMessage(hugeString)
        }
        #expect(session.chatHistory.isEmpty)
    }

    @Test("Contextual notification prompt, CallKit mute/speaker sync, background grace & idle timer, ended state, and deep link dismissal")
    @MainActor
    func contextualNotificationsCallKitSyncBackgroundLifecycleAndDeepLinkOverEndedCall() async throws {
        let suiteName = "com.pigeon.tests.hig.\(UUID().uuidString)"
        let hostDefaults = try #require(UserDefaults(suiteName: "\(suiteName).host"))
        let clientDefaults = try #require(UserDefaults(suiteName: "\(suiteName).client"))
        defer {
            hostDefaults.removePersistentDomain(forName: "\(suiteName).host")
            clientDefaults.removePersistentDomain(forName: "\(suiteName).client")
        }

        let hostSys = CallSystemIntegration(enableSystemHooks: false)
        let clientSys = CallSystemIntegration(enableSystemHooks: false)

        let hostVM = PigeonAppViewModel(
            contactsRepository: ContactsRepository(defaults: hostDefaults, enableSystemContacts: false),
            systemIntegration: hostSys,
            allowHardwareAudio: false,
            requireMicPermissionCheck: false,
            registerInGlobalSessionRegistry: false
        )
        let clientVM = PigeonAppViewModel(
            contactsRepository: ContactsRepository(defaults: clientDefaults, enableSystemContacts: false),
            systemIntegration: clientSys,
            allowHardwareAudio: false,
            requireMicPermissionCheck: false,
            registerInGlobalSessionRegistry: false
        )

        // 1. Cold launch must NOT request notification authorization or hold wake/background assertions
        #expect(hostSys.contextualNotificationRequestCount == 0)
        #expect(clientSys.contextualNotificationRequestCount == 0)
        #expect(!hostSys.isBackgroundGraceActive)
        #expect(!hostSys.isIdleTimerDisabled)
        #expect(!hostVM.requiresBackgroundSocketGrace)
        #expect(!hostVM.shouldDisableIdleTimer)

        // 2. Hosting call triggers contextual notification authorization + background grace + screen-awake idle timer
        await hostVM.startHostingCall(overrideAddresses: ["127.0.0.1"])
        #expect(hostSys.contextualNotificationRequestCount == 1)
        #expect(hostVM.callState == .hostingWaiting)
        #expect(hostVM.isPresentingCallScreen)
        #expect(hostVM.requiresBackgroundSocketGrace)
        #expect(hostVM.shouldDisableIdleTimer)
        #expect(hostSys.isBackgroundGraceActive)
        #expect(hostSys.isIdleTimerDisabled)

        // 3. Switching to Messages/WhatsApp to send the invite link keeps background socket grace active
        //    while disabling screen-awake timer while backgrounded, then restores idle timer on return
        hostVM.handleAppDidEnterBackground()
        #expect(hostSys.isBackgroundGraceActive)
        #expect(!hostSys.isIdleTimerDisabled)

        hostVM.handleAppDidBecomeActive()
        #expect(hostSys.isBackgroundGraceActive)
        #expect(hostSys.isIdleTimerDisabled)

        // Pre-enabling Speakerphone while waiting updates CallSystemIntegration's preferred speaker route
        hostVM.toggleSpeaker()
        #expect(hostVM.isSpeakerOn)
        #expect(hostSys.currentPreferredSpeakerOn)

        // 4. Client joins -> contextual notification requested on client; once connectedSecure, setup background
        //    grace hands off cleanly while screen-awake protection stays enabled
        let inviteLink = try #require(hostVM.shareLinkForActiveInvite())
        clientVM.handleIncomingURL(try #require(URL(string: inviteLink)))
        await clientVM.joinCallFromInput()
        #expect(clientSys.contextualNotificationRequestCount == 1)

        for _ in 0..<60 {
            if hostVM.callState == .connectedSecure && clientVM.callState == .connectedSecure {
                break
            }
            try await Task.sleep(nanoseconds: 50_000_000)
        }
        #expect(hostVM.callState == .connectedSecure)
        #expect(clientVM.callState == .connectedSecure)
        #expect(!hostVM.requiresBackgroundSocketGrace)
        #expect(!hostSys.isBackgroundGraceActive)
        #expect(hostSys.isIdleTimerDisabled)

        // 5. Bidirectional CallKit mute synchronization without feedback loops
        #expect(hostSys.muteTransactionsRequestedCount == 0)
        hostVM.toggleMute()
        #expect(hostVM.isMuted)
        #expect(hostSys.currentMutedState)
        #expect(hostSys.muteTransactionsRequestedCount == 1)

        // CallKit echoing our own mute state back must NOT increment muteTransactionsRequestedCount
        hostSys.simulateSystemMuteAction(true)
        try await Task.sleep(nanoseconds: 30_000_000)
        #expect(hostSys.muteTransactionsRequestedCount == 1)

        for _ in 0..<40 {
            if clientVM.isPeerMuted { break }
            try await Task.sleep(nanoseconds: 30_000_000)
        }
        #expect(clientVM.isPeerMuted)

        // System unmute from Lock Screen / AirPods updates UI + notifies peer without echoing CXTransaction
        hostSys.simulateSystemMuteAction(false)
        for _ in 0..<40 {
            if !hostVM.isMuted && !clientVM.isPeerMuted { break }
            try await Task.sleep(nanoseconds: 30_000_000)
        }
        #expect(!hostVM.isMuted)
        #expect(!clientVM.isPeerMuted)
        #expect(!hostSys.currentMutedState)
        #expect(hostSys.muteTransactionsRequestedCount == 1)

        // 6. Chat unread counter when scrolled up / sheet open & timeline revision updates on delivery ACK
        hostVM.setChatViewportAtBottom(false)
        let revBefore = hostVM.chatTimelineRevision
        clientVM.draftMessageText = "Incoming while scrolled up"
        clientVM.sendDraftChatMessage()

        for _ in 0..<40 {
            if hostVM.unreadChatCount == 1 { break }
            try await Task.sleep(nanoseconds: 30_000_000)
        }
        #expect(hostVM.unreadChatCount == 1)
        #expect(hostVM.chatTimelineRevision > revBefore)

        // Scrolling back to bottom / tapping unread pill clears unread count
        hostVM.markChatMessagesRead()
        #expect(hostVM.unreadChatCount == 0)
        #expect(!hostVM.isUserScrolledUpInChat)

        // Opening a pigeon:// link during a LIVE call must NOT tear down the active call
        let thirdPartyKp = CryptoEngine.generateEphemeralKeyPair()
        let freshToken = try InviteToken(
            sessionId: "sessFresh123",
            hostAddresses: ["127.0.0.1"],
            tcpPort: 54321,
            udpPort: 54322,
            hostPublicKey: thirdPartyKp.publicKeyDER,
            inviteSecret: CryptoEngine.randomBytes(16),
            hostDisplayName: "Charlie iPhone",
            allowedContactHash: "",
            expiresAtEpochMs: InviteToken.currentEpochMs() + 600_000
        )
        let freshURL = try #require(URL(string: try freshToken.toShareableLink()))
        hostVM.handleIncomingURL(freshURL)
        #expect(hostVM.callState == .connectedSecure)
        #expect(hostVM.isPresentingCallScreen)

        // 7. Remote peer hangs up -> Host enters .disconnected (isCallEndedOrFailed == true, idle timer released)
        //    while keeping ActiveCallView presented so the user sees the Call Ended state & "Done" button
        clientVM.endCall()
        for _ in 0..<50 {
            if hostVM.callState == .disconnected { break }
            try await Task.sleep(nanoseconds: 30_000_000)
        }
        #expect(hostVM.callState == .disconnected)
        #expect(hostVM.isCallEndedOrFailed)
        #expect(hostVM.isPresentingCallScreen)
        #expect(!hostSys.isIdleTimerDisabled)
        #expect(!hostSys.isBackgroundGraceActive)

        // 8. Opening a pigeon:// deep link while ActiveCallView is in .disconnected/.error state immediately
        //    dismisses the finished call cover and reveals the new invite on CallDashboardView!
        hostVM.joinTokenInput = ""
        hostVM.selectedTab = .identity
        hostVM.handleIncomingURL(freshURL)
        #expect(!hostVM.isPresentingCallScreen)
        #expect(hostVM.callState == .idle)
        #expect(hostVM.selectedTab == .call)
        if case .success(let loadedToken) = hostVM.parsedJoinPreview {
            #expect(loadedToken.hostDisplayName == "Charlie iPhone")
        } else {
            Issue.record("Expected fresh invite token preview after dismissing ended call cover")
        }
    }

    @Test("Contact validation rejects punctuation-only handles ('---', '()', '+++') and prevents empty-hash collisions")
    @MainActor
    func contactValidationRejectsEmptyHashInputsAndPreservesValidContacts() throws {
        // 1. Punctuation-only inputs must normalize to empty string and empty hash
        for invalidRaw in ["---", "...", "___", "@", "@-._", "+++", "( )", "   "] {
            #expect(ContactItem.normalizeIdentifier(invalidRaw).isEmpty)
            #expect(ContactItem.computeContactHash(invalidRaw).isEmpty)
        }

        // Valid handles & phone numbers remain intact and deterministic
        #expect(ContactItem.normalizeIdentifier("@Alice-99") == "@alice-99")
        #expect(!ContactItem.computeContactHash("@Alice-99").isEmpty)
        #expect(!ContactItem.computeContactHash("+1 (555) 234-5678").isEmpty)

        let suiteName = "com.pigeon.tests.contacts.\(UUID().uuidString)"
        let defaults = try #require(UserDefaults(suiteName: suiteName))
        defer { defaults.removePersistentDomain(forName: suiteName) }

        let repo = ContactsRepository(defaults: defaults, enableSystemContacts: false)
        let vm = PigeonAppViewModel(
            contactsRepository: repo,
            systemIntegration: CallSystemIntegration(enableSystemHooks: false),
            allowHardwareAudio: false,
            requireMicPermissionCheck: false,
            registerInGlobalSessionRegistry: false
        )

        // 2. Repository throws structured errors for empty or punctuation-only handles
        #expect(throws: ContactsRepositoryError.missingNameOrHandle) {
            _ = try repo.addCustomContact(name: "   ", phoneOrHandle: "+1 555 234 5678")
        }
        #expect(throws: ContactsRepositoryError.invalidPhoneOrHandle) {
            _ = try repo.addCustomContact(name: "DashOnly", phoneOrHandle: "---")
        }
        #expect(throws: ContactsRepositoryError.invalidPhoneOrHandle) {
            _ = try repo.addCustomContact(name: "SymbolsOnly", phoneOrHandle: "+ () -")
        }

        // 3. ViewModel surfaces clear bannerAlertMessage and never clobbers saved contacts
        #expect(vm.addNewContact(name: "Alice", phoneOrHandle: "+1 555 111 2222", selectForCall: true))
        #expect(vm.addNewContact(name: "Bob", phoneOrHandle: "@bob_sec", selectForCall: false))
        #expect(vm.contacts.count == 2)

        vm.bannerAlertMessage = nil
        let invalidSaved = vm.addNewContact(name: "Broken", phoneOrHandle: "---", selectForCall: true)
        #expect(!invalidSaved)
        #expect(vm.bannerAlertMessage != nil)
        #expect(vm.contacts.count == 2)
        #expect(vm.selectedContact?.name == "Alice")

        // 4. Verify image clipboard guard & ShareableEncryptedPhoto wrapper
        #expect(!PigeonTheme.copyImageToClipboard(Data()))
        let photoItem = ShareableEncryptedPhoto(jpegData: Data([0xFF, 0xD8, 0xFF, 0xD9]))
        #expect(photoItem.jpegData.count == 4)
    }

    @Test("SwiftUI Apple HIG Views render cleanly across Hosting, Connected+Chat, and Disconnected/Error iPhone viewports")
    @MainActor
    func swiftUIViewsRenderCleanlyAcrossAllCallStates() async throws {
        let suiteName = "com.pigeon.tests.render.\(UUID().uuidString)"
        let defaults = try #require(UserDefaults(suiteName: suiteName))
        defer { defaults.removePersistentDomain(forName: suiteName) }

        let vm = PigeonAppViewModel(
            contactsRepository: ContactsRepository(defaults: defaults, enableSystemContacts: false),
            systemIntegration: CallSystemIntegration(enableSystemHooks: false),
            allowHardwareAudio: false,
            requireMicPermissionCheck: false,
            registerInGlobalSessionRegistry: false
        )

        // 1. Render Root TabView, Dashboard, Contacts, Identity, ChooseContact, AddContact & NetworkDiagnostics at iPhone viewport
        #expect(renderViewSnapshot(PigeonRootView(viewModel: vm), width: 393, height: 852, snapshotName: "01_root_dashboard") != nil)
        #expect(renderViewSnapshot(CallDashboardView(viewModel: vm), width: 393, height: 852, snapshotName: "02_dashboard") != nil)
        #expect(renderViewSnapshot(ContactsListView(viewModel: vm), width: 393, height: 852, snapshotName: "03_contacts") != nil)
        #expect(renderViewSnapshot(IdentitySecurityView(viewModel: vm), width: 393, height: 852, snapshotName: "04_identity") != nil)
        #expect(renderViewSnapshot(AddContactSheet(viewModel: vm), width: 393, height: 520, snapshotName: "05_add_contact") != nil)
        #expect(renderViewSnapshot(ChooseContactSheet(viewModel: vm, onRequestAddNew: {}), width: 393, height: 640, snapshotName: "06_choose_contact") != nil)
        #expect(renderViewSnapshot(NetworkDiagnosticsSheet(viewModel: vm), width: 393, height: 640, snapshotName: "07_network_diag") != nil)
        #expect(renderViewSnapshot(QRScannerSheet(onCodeScanned: { _ in }), width: 393, height: 640, snapshotName: "08_qr_scanner") != nil)

        // 2. Render ActiveCallView in .hostingWaiting (portrait, landscape 852x393, compact 375x667, and pending SafetyNumberSheet)
        vm.invitedContactPhone = "+1 555 234 5678"
        await vm.startHostingCall(overrideAddresses: ["127.0.0.1"])
        #expect(vm.callState == .hostingWaiting)
        vm.invitedContactPhone = "+1 555 234 5678"
        #expect(renderViewSnapshot(ActiveCallView(viewModel: vm), width: 393, height: 852, snapshotName: "09_call_hosting_qr") != nil)
        #expect(renderViewSnapshot(ActiveCallView(viewModel: vm), width: 852, height: 393, snapshotName: "09b_call_hosting_landscape") != nil)
        #expect(renderViewSnapshot(ActiveCallView(viewModel: vm), width: 375, height: 667, snapshotName: "09c_call_hosting_compact") != nil)
        #expect(renderViewSnapshot(SafetyNumberSheet(viewModel: vm), width: 393, height: 680, snapshotName: "09d_safety_number_pending") != nil)

        // 3. Render ActiveCallView in .connectedSecure with chat bubbles + unread badge + SafetyNumberSheet + landscape
        vm.callState = .connectedSecure
        vm.peerDisplayName = "Alice iPhone"
        vm.safetyNumber = "482-910"
        vm.isSessionLocked = true
        vm.chatMessages.append(
            ChatMessage(
                messageId: "m1",
                type: .text,
                senderName: "Alice iPhone",
                isOutgoing: false,
                timestampEpochMs: InviteToken.currentEpochMs(),
                text: "Can you hear me clearly?",
                isDelivered: true
            )
        )
        vm.isUserScrolledUpInChat = true
        vm.unreadChatCount = 1
        #expect(renderViewSnapshot(ActiveCallView(viewModel: vm), width: 393, height: 852, snapshotName: "10_call_connected_chat") != nil)
        #expect(renderViewSnapshot(ActiveCallView(viewModel: vm), width: 852, height: 393, snapshotName: "10b_call_connected_landscape") != nil)
        #expect(renderViewSnapshot(SafetyNumberSheet(viewModel: vm), width: 393, height: 680, snapshotName: "11_safety_number") != nil)

        // 4. Render ActiveCallView in .disconnected and pre-handshake .error states (verifying ended/failed summary + "Done" dock)
        vm.callState = .disconnected
        vm.callStatusText = "Alice iPhone ended the call."
        #expect(renderViewSnapshot(ActiveCallView(viewModel: vm), width: 393, height: 852, snapshotName: "12_call_ended") != nil)

        vm.safetyNumber = "---"
        vm.callElapsedSeconds = 0
        vm.chatMessages.removeAll()
        vm.unreadChatCount = 0
        vm.callState = .error
        vm.callStatusText = "Join rejected: Unauthorized contact."
        #expect(vm.lockStatusBadgeText == "FAILED")
        #expect(renderViewSnapshot(ActiveCallView(viewModel: vm), width: 393, height: 852, snapshotName: "13_call_error") != nil)

        // 5. Verify every SF Symbol used across PigeonUI exists in the iOS system symbol catalog
        #if canImport(UIKit) && os(iOS)
        let requiredSymbols = [
            "clock.badge.exclamationmark", "checkmark.seal.fill", "timer", "network",
            "exclamationmark.triangle.fill", "xmark.octagon.fill", "checkmark.shield.fill",
            "qrcode", "camera.badge.ellipsis", "camera.viewfinder", "square.and.arrow.down",
            "square.and.arrow.up", "person.crop.circle.badge.plus", "person.2.slash",
            "phone.fill", "trash", "plus.circle.fill", "chevron.right",
            "antenna.radiowaves.left.and.right", "person.crop.circle.badge.checkmark",
            "xmark.circle.fill", "chevron.up.chevron.down", "person.2.fill", "plus",
            "lock.shield.fill", "link.icloud.fill", "doc.on.clipboard", "qrcode.viewfinder",
            "clock.arrow.circlepath", "phone.arrow.up.right.fill", "phone.arrow.down.left.fill",
            "link.circle.fill", "person.text.rectangle.fill", "checkmark.circle.fill",
            "person.badge.shield.checkmark.fill", "lock.laptopcomputer",
            "iphone.and.arrow.forward", "lock.rotation", "person.crop.circle.badge.xmark",
            "keyboard.chevron.compact.down", "speaker.wave.3.fill", "speaker.wave.1.fill",
            "speaker.slash.fill", "waveform", "mic.slash.fill", "mic.fill", "phone.down.fill",
            "lock.fill", "phone.down.circle.fill", "clock", "link.badge.plus", "hourglass",
            "doc.on.doc.fill", "message.fill", "arrow.down.circle.fill", "doc.on.doc",
            "arrow.up.left.and.arrow.down.right", "photo.on.rectangle", "photo.badge.plus",
            "arrow.up.circle.fill", "exclamationmark.shield.fill", "key.radiowaves.forward.fill"
        ]
        for sym in requiredSymbols {
            #expect(UIImage(systemName: sym) != nil, "Missing SF Symbol on iOS: \(sym)")
        }
        #endif

        vm.endCall()
    }

    @Test("Pre-call speaker preference, rapid CallKit mute XPC echo race protection, host token expiry cleanup, and invalid deep link over ended call")
    @MainActor
    func preCallSpeakerRapidMuteRaceHostTokenExpiryAndInvalidDeepLink() async throws {
        let suiteName = "com.pigeon.tests.regressions.\(UUID().uuidString)"
        let defaults = try #require(UserDefaults(suiteName: suiteName))
        defer { defaults.removePersistentDomain(forName: suiteName) }

        let sys = CallSystemIntegration(enableSystemHooks: false)
        let vm = PigeonAppViewModel(
            contactsRepository: ContactsRepository(defaults: defaults, enableSystemContacts: false),
            systemIntegration: sys,
            allowHardwareAudio: false,
            requireMicPermissionCheck: false,
            registerInGlobalSessionRegistry: false
        )

        // 1. Pre-enabling speakerphone BEFORE startHostingCall must be preserved into CallSystemIntegration
        vm.setSpeaker(true)
        #expect(vm.isSpeakerOn)
        var capturedHostSession: P2PSessionManager?
        await vm.startHostingCall(
            customSessionFactory: {
                let s = P2PSessionManager()
                capturedHostSession = s
                return s
            },
            overrideAddresses: ["127.0.0.1"]
        )
        #expect(vm.callState == .hostingWaiting)
        #expect(vm.isSpeakerOn)
        #expect(sys.currentPreferredSpeakerOn)

        // 2. Rapid double-tap Mute (true -> false) while CallKit XPC echo for first tap (actionA1) is still in flight:
        //    stale local actionA1 callback must NOT flip vm.isMuted back to true!
        let localActionA1 = UUID()
        let localActionA2 = UUID()
        sys.registerPendingLocalMuteActionForTest(localActionA1)
        vm.setMuted(true)
        sys.registerPendingLocalMuteActionForTest(localActionA2)
        vm.setMuted(false)
        #expect(!vm.isMuted)

        let wasTreatedAsExternal1 = sys.handleProviderPerformMuteAction(actionUUID: localActionA1, isMuted: true)
        try await Task.sleep(nanoseconds: 25_000_000)
        #expect(!wasTreatedAsExternal1)
        #expect(!vm.isMuted)

        let wasTreatedAsExternal2 = sys.handleProviderPerformMuteAction(actionUUID: localActionA2, isMuted: false)
        #expect(!wasTreatedAsExternal2)
        #expect(!vm.isMuted)

        // Genuine external Lock Screen / AirPods stem mute (unregistered UUID) MUST update vm.isMuted!
        let externalActionApplied = sys.handleProviderPerformMuteAction(actionUUID: UUID(), isMuted: true)
        for _ in 0..<30 {
            if vm.isMuted { break }
            try await Task.sleep(nanoseconds: 15_000_000)
        }
        #expect(externalActionApplied)
        #expect(vm.isMuted)

        // 3. Expired one-time invite token during .hostingWaiting releases idle timer & background grace cleanly
        #expect(sys.isIdleTimerDisabled)
        #expect(sys.isBackgroundGraceActive)
        let hostSession = try #require(capturedHostSession)
        let origToken = try #require(hostSession.activeInviteToken)
        let expiredToken = try InviteToken(
            sessionId: origToken.sessionId,
            hostAddresses: origToken.hostAddresses,
            tcpPort: origToken.tcpPort,
            udpPort: origToken.udpPort,
            hostPublicKey: origToken.hostPublicKey,
            inviteSecret: origToken.inviteSecret,
            hostDisplayName: origToken.hostDisplayName,
            allowedContactHash: origToken.allowedContactHash,
            expiresAtEpochMs: InviteToken.currentEpochMs() - 2_000
        )
        hostSession.overrideActiveTokenForExpirationTest(expiredToken)

        #expect(vm.expireWaitingHostInviteIfNeeded())
        #expect(vm.callState == .disconnected)
        #expect(vm.isCallEndedOrFailed)
        #expect(vm.isPresentingCallScreen)
        #expect(!vm.shouldDisableIdleTimer)
        #expect(!sys.isIdleTimerDisabled)
        #expect(!sys.isBackgroundGraceActive)
        #expect(!vm.isSpeakerOn)
        #expect(!vm.isMuted)

        // 4. Opening a malformed pigeon:// link while ActiveCallView is presented in .disconnected state
        //    dismisses the finished call cover, triggers dashboard focus, and preserves bannerAlertMessage
        let focusBefore = vm.joinInviteFocusRevision
        vm.bannerAlertMessage = nil
        vm.handleIncomingURL(try #require(URL(string: "pigeon://call/join?token=INVALID_CORRUPT")))
        #expect(!vm.isPresentingCallScreen)
        #expect(vm.callState == .idle)
        #expect(vm.joinInviteFocusRevision > focusBefore)
        #expect(vm.bannerAlertMessage != nil)

        #expect(renderViewSnapshot(CallDashboardView(viewModel: vm), width: 393, height: 852) != nil)
    }

    @Test("Off-main-thread ContactsRepository refresh, cross-instance rapid AudioEngine redial race, and stale CallKit UUID isolation")
    @MainActor
    func mainThreadContactsSafetyAndHardwareAudioSimulatorLifecycle() async throws {
        final class HardwareProbeDelegate: AudioEngineDelegate, @unchecked Sendable {
            private let lock = NSLock()
            var errors: [String] = []
            var speakerEvents: [Bool] = []
            var encodedFramesCount: Int = 0

            func audioEngineDidEncodeFrame(_ adpcmFrame: Data) {
                lock.lock()
                encodedFramesCount += 1
                lock.unlock()
            }
            func audioEngineDidUpdateLevels(micLevel: Int, speakerLevel: Int) {}
            func audioEngineDidEncounterError(_ message: String) {
                lock.lock()
                errors.append(message)
                lock.unlock()
            }
            func audioEngineDidChangeSpeakerRoute(_ isSpeakerOn: Bool) {
                lock.lock()
                speakerEvents.append(isSpeakerOn)
                lock.unlock()
            }
        }

        let suiteName = "com.pigeon.tests.simhw.\(UUID().uuidString)"
        let defaults = try #require(UserDefaults(suiteName: suiteName))
        defer { defaults.removePersistentDomain(forName: suiteName) }

        // 1. ContactsRepository with enableSystemContacts: true must never block MainActor on init/loadAllContacts,
        //    and refreshSystemContacts() must execute cleanly on its background serial queue.
        let sysRepo = ContactsRepository(defaults: defaults, enableSystemContacts: true)
        _ = try sysRepo.addCustomContact(name: "Nadia", phoneOrHandle: "+966 55 123 4567")
        let immediateMainList = sysRepo.loadAllContacts()
        #expect(immediateMainList.contains(where: { $0.name == "Nadia" }))

        await sysRepo.refreshSystemContacts()
        let refreshedList = sysRepo.loadAllContacts(searchQuery: "nadia")
        #expect(refreshedList.count == 1)
        #expect(refreshedList.first?.name == "Nadia")

        // 2. Stale CallKit CXEndCallAction / CXSetMutedCallAction from an ended call must NOT kill or mute a newly started redial!
        let callSys = CallSystemIntegration(enableSystemHooks: false)
        let endCallbacks = SendableBox<Int>(0)
        let muteCallbacks = SendableBox<[Bool]>([])
        callSys.onSystemEndCallRequested = {
            endCallbacks.value = (endCallbacks.value ?? 0) + 1
        }
        callSys.onSystemMuteRequested = { muted in
            var current = muteCallbacks.value ?? []
            current.append(muted)
            muteCallbacks.value = current
        }

        let call1UUID = callSys.reportCallStarted(peerName: "Alice", speakerOn: false, muted: false)
        callSys.reportCallEnded()
        let call2UUID = callSys.reportCallStarted(peerName: "Bob", speakerOn: true, muted: false)

        // Delayed CallKit XPC echo for Call #1 must be ignored cleanly
        #expect(!callSys.handleProviderPerformEndCallAction(callUUID: call1UUID))
        #expect(!callSys.handleProviderPerformMuteAction(callUUID: call1UUID, actionUUID: UUID(), isMuted: true))
        #expect(endCallbacks.value == 0)
        #expect(muteCallbacks.value?.isEmpty == true)
        #expect(!callSys.currentMutedState)

        // Genuine Lock Screen / Dynamic Island end action for active Call #2 MUST fire onSystemEndCallRequested
        #expect(callSys.handleProviderPerformEndCallAction(callUUID: call2UUID))
        #expect(endCallbacks.value == 1)

        // 3. Concurrent double-tap on startHostingCall is serialized/ignored by isPreparingCall re-entrancy guard
        let guardVM = PigeonAppViewModel(
            contactsRepository: ContactsRepository(defaults: defaults, enableSystemContacts: false),
            systemIntegration: CallSystemIntegration(enableSystemHooks: false),
            allowHardwareAudio: false,
            requireMicPermissionCheck: false,
            registerInGlobalSessionRegistry: false
        )
        let factoryCalls = SendableBox<Int>(0)
        async let firstTap: Void = guardVM.startHostingCall(
            customSessionFactory: {
                factoryCalls.value = (factoryCalls.value ?? 0) + 1
                return P2PSessionManager()
            },
            overrideAddresses: ["127.0.0.1"]
        )
        async let duplicateTap: Void = guardVM.startHostingCall(
            customSessionFactory: {
                factoryCalls.value = (factoryCalls.value ?? 0) + 1
                return P2PSessionManager()
            },
            overrideAddresses: ["127.0.0.1"]
        )
        _ = await (firstTap, duplicateTap)
        #expect(factoryCalls.value == 1)
        #expect(!guardVM.isPreparingCall)
        guardVM.endCall()

        // 4. Cross-instance rapid AudioEngine stop() -> immediate new AudioEngine(speakerOn: true).start() race attack!
        #if os(iOS)
        let allowHw = true
        #else
        let allowHw = false
        #endif

        let probe1 = HardwareProbeDelegate()
        let engine1 = AudioEngine(allowHardwareAudio: allowHw, isManagedByCallKit: true, delegate: probe1)
        engine1.setSpeakerphoneOn(false)
        engine1.start()
        engine1.handleCallKitStartFailed()
        #if os(iOS)
        for _ in 0..<60 {
            if engine1.isHardwareGraphRunning { break }
            try await Task.sleep(nanoseconds: 25_000_000)
        }
        #expect(engine1.isHardwareGraphRunning)
        #expect(probe1.errors.isEmpty, "Unexpected engine1 audio errors: \(probe1.errors)")
        #endif

        // Immediately stop engine1 and within <1ms start engine2 with Speakerphone ON (3 rapid back-to-back handoffs)
        engine1.stop()
        var activeEngine: AudioEngine?
        var activeProbe = HardwareProbeDelegate()
        for round in 0..<3 {
            activeEngine?.stop()
            let nextProbe = HardwareProbeDelegate()
            let nextEngine = AudioEngine(allowHardwareAudio: allowHw, isManagedByCallKit: true, delegate: nextProbe)
            nextEngine.setSpeakerphoneOn(true)
            nextEngine.start()
            nextEngine.handleCallKitStartFailed()
            activeProbe = nextProbe
            activeEngine = nextEngine
            if round < 2 {
                try await Task.sleep(nanoseconds: 10_000_000) // 10ms rapid redial cadence
            }
        }

        let finalEngine = try #require(activeEngine)
        #if os(iOS)
        for _ in 0..<60 {
            if finalEngine.isHardwareGraphRunning { break }
            try await Task.sleep(nanoseconds: 25_000_000)
        }
        #expect(finalEngine.isHardwareGraphRunning)
        #expect(activeProbe.errors.isEmpty, "Unexpected finalEngine audio errors: \(activeProbe.errors)")
        #endif

        let voiceWave = (0..<AdpcmCodec.samplesPerFrame).map { Int16(sin(Double($0) * 0.2) * 8000.0) }
        let encoded = try AdpcmCodec().encode(voiceWave)
        finalEngine.onInboundAdpcmFrame(sequenceNumber: 0, adpcmData: encoded)
        finalEngine.onInboundAdpcmFrame(sequenceNumber: 1, adpcmData: encoded)
        #if os(iOS)
        if AudioEngine.hasMicrophonePermission() {
            for _ in 0..<40 {
                if finalEngine.capturedCallbackCount > 0 && activeProbe.encodedFramesCount > 0 { break }
                try await Task.sleep(nanoseconds: 20_000_000)
            }
            #expect(finalEngine.capturedCallbackCount > 0)
            #expect(activeProbe.encodedFramesCount > 0)
        } else {
            try await Task.sleep(nanoseconds: 60_000_000)
        }
        #else
        try await Task.sleep(nanoseconds: 60_000_000)
        #endif
        finalEngine.setMuted(true)
        #expect(finalEngine.isMuted)
        finalEngine.stop()
        try await Task.sleep(nanoseconds: 90_000_000)
        #expect(!finalEngine.isRunning)
        #expect(!finalEngine.isHardwareGraphRunning)
    }
}
