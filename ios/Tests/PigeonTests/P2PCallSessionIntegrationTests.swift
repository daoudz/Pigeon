import Foundation
import Testing
#if canImport(PigeonCore)
@testable import PigeonCore
#else
@testable import Pigeon
#endif

final class SendableBox<T>: @unchecked Sendable {
    private let lock = NSLock()
    private var _value: T?

    init(_ initial: T? = nil) {
        self._value = initial
    }

    var value: T? {
        get { lock.lock(); defer { lock.unlock() }; return _value }
        set { lock.lock(); _value = newValue; lock.unlock() }
    }

    /// Sets value only if currently nil, returning `true` if set.
    func setIfNil(_ candidate: T) -> Bool {
        lock.lock()
        defer { lock.unlock() }
        if _value == nil {
            _value = candidate
            return true
        }
        return false
    }
}

final class TestSessionObserver: P2PSessionManager.SessionListener, @unchecked Sendable {
    var onState: (@Sendable (P2PSessionManager.State, String) -> Void)?
    var onHandshake: (@Sendable (String, String) -> Void)?
    var onChatReceived: (@Sendable (ChatMessage) -> Void)?
    var onChatUpdated: (@Sendable (ChatMessage) -> Void)?
    var onAudioReceived: (@Sendable (Int64, Data) -> Void)?
    var onPeerMute: (@Sendable (Bool) -> Void)?
    var onLatency: (@Sendable (Int64) -> Void)?
    var onSecurity: (@Sendable (String) -> Void)?

    func onStateChanged(newState: P2PSessionManager.State, statusMessage: String) {
        onState?(newState, statusMessage)
    }
    func onHandshakeCompleted(peerDisplayName: String, safetyNumber: String) {
        onHandshake?(peerDisplayName, safetyNumber)
    }
    func onChatMessageReceived(_ message: ChatMessage) {
        onChatReceived?(message)
    }
    func onChatMessageUpdated(_ message: ChatMessage) {
        onChatUpdated?(message)
    }
    func onEncryptedAudioFrameReceived(sequenceNumber: Int64, adpcmFrame: Data) {
        onAudioReceived?(sequenceNumber, adpcmFrame)
    }
    func onPeerMuteChanged(peerMuted: Bool) {
        onPeerMute?(peerMuted)
    }
    func onLatencyUpdated(rttMs: Int64) {
        onLatency?(rttMs)
    }
    func onSecurityAlert(_ alertMessage: String) {
        onSecurity?(alertMessage)
    }
}

@Suite("P2P Encrypted Call Session Integration Tests", .serialized)
struct P2PCallSessionIntegrationTests {

    @Test("Full loopback encrypted call: ECDH P-256 handshake, text + ACK, 45 KB chunked SHA-256 image, and ADPCM voice")
    func fullEncryptedCallTextImageAndVoiceRoundtrip() throws {
        let host = P2PSessionManager()
        let client = P2PSessionManager()
        defer {
            client.close()
            host.close()
        }

        let hostHandshakeSem = DispatchSemaphore(value: 0)
        let clientHandshakeSem = DispatchSemaphore(value: 0)
        let clientTextSem = DispatchSemaphore(value: 0)
        let hostAckSem = DispatchSemaphore(value: 0)
        let hostImageSem = DispatchSemaphore(value: 0)
        let clientVoiceSem = DispatchSemaphore(value: 0)

        let receivedTextBox = SendableBox<ChatMessage>()
        let receivedImageBox = SendableBox<ChatMessage>()
        let receivedAudioBox = SendableBox<Data>()

        let hostObs = TestSessionObserver()
        hostObs.onHandshake = { _, _ in hostHandshakeSem.signal() }
        hostObs.onChatReceived = { msg in
            if msg.type == .image {
                receivedImageBox.value = msg
                hostImageSem.signal()
            }
        }
        hostObs.onChatUpdated = { msg in
            if msg.type == .text && msg.isDelivered {
                hostAckSem.signal()
            }
        }
        host.addListener(hostObs)

        let clientObs = TestSessionObserver()
        clientObs.onHandshake = { _, _ in clientHandshakeSem.signal() }
        clientObs.onChatReceived = { msg in
            if msg.type == .text {
                receivedTextBox.value = msg
                clientTextSem.signal()
            }
        }
        clientObs.onAudioReceived = { _, adpcm in
            if receivedAudioBox.setIfNil(adpcm) {
                clientVoiceSem.signal()
            }
        }
        client.addListener(clientObs)

        let hostToken = try host.startHosting(
            hostDisplayName: "DaoudHost",
            allowedContactHash: "",
            overrideAddresses: ["127.0.0.1"]
        )
        let parsedToken = try InviteToken.fromTokenOrLink(try hostToken.toShareableLink())
        client.joinSession(token: parsedToken, clientDisplayName: "BobClient", clientContactIdentifier: "")

        #expect(hostHandshakeSem.wait(timeout: .now() + .seconds(5)) == .success)
        #expect(clientHandshakeSem.wait(timeout: .now() + .seconds(5)) == .success)

        #expect(host.currentState == .connectedSecure)
        #expect(client.currentState == .connectedSecure)
        #expect(host.isSessionLocked)
        #expect(client.isSessionLocked)
        #expect(host.safetyNumber == client.safetyNumber)
        #expect(host.peerDisplayName == "BobClient")
        #expect(client.peerDisplayName == "DaoudHost")

        // 1. Encrypted text chat + delivery ACK
        _ = try host.sendTextMessage("Hello Bob, this iOS call is end-to-end encrypted! 🛡️")
        #expect(clientTextSem.wait(timeout: .now() + .seconds(5)) == .success)
        #expect(receivedTextBox.value?.text == "Hello Bob, this iOS call is end-to-end encrypted! 🛡️")
        #expect(hostAckSem.wait(timeout: .now() + .seconds(5)) == .success)

        // 2. Chunked 45 KB encrypted image transfer with SHA-256 verification
        let simulatedJpeg = CryptoEngine.randomBytes(45 * 1024)
        _ = try client.sendImage(simulatedJpeg)
        #expect(hostImageSem.wait(timeout: .now() + .seconds(5)) == .success)
        #expect(receivedImageBox.value?.imageBytes == simulatedJpeg)

        // 3. Encrypted 20ms IMA ADPCM voice frame
        let codec = AdpcmCodec()
        let voicePcm = (0..<AdpcmCodec.samplesPerFrame).map { i in
            Int16(sin(Double(i) * 0.2) * 12_000.0)
        }
        let encodedAdpcm = try codec.encode(voicePcm)
        host.sendEncryptedAudioFrame(encodedAdpcm)

        #expect(clientVoiceSem.wait(timeout: .now() + .seconds(5)) == .success)
        #expect(receivedAudioBox.value == encodedAdpcm)
    }

    @Test("Single-peer lockout blocks 3 concurrent third-party intruders and triggers security alerts")
    func singlePartyLockoutBlocksMultipleIntruders() throws {
        let host = P2PSessionManager()
        let peer1 = P2PSessionManager()
        let intruder2 = P2PSessionManager()
        let intruder3 = P2PSessionManager()
        let intruder4 = P2PSessionManager()
        defer {
            intruder4.close()
            intruder3.close()
            intruder2.close()
            peer1.close()
            host.close()
        }

        let peer1Connected = DispatchSemaphore(value: 0)
        let int2Rejected = DispatchSemaphore(value: 0)
        let int3Rejected = DispatchSemaphore(value: 0)
        let int4Rejected = DispatchSemaphore(value: 0)
        let alertSem = DispatchSemaphore(value: 0)

        let hostObs = TestSessionObserver()
        hostObs.onSecurity = { _ in alertSem.signal() }
        host.addListener(hostObs)

        let p1Obs = TestSessionObserver()
        p1Obs.onHandshake = { _, _ in peer1Connected.signal() }
        peer1.addListener(p1Obs)

        let i2Obs = TestSessionObserver()
        i2Obs.onState = { st, _ in if st == .error { int2Rejected.signal() } }
        intruder2.addListener(i2Obs)

        let i3Obs = TestSessionObserver()
        i3Obs.onState = { st, _ in if st == .error { int3Rejected.signal() } }
        intruder3.addListener(i3Obs)

        let i4Obs = TestSessionObserver()
        i4Obs.onState = { st, _ in if st == .error { int4Rejected.signal() } }
        intruder4.addListener(i4Obs)

        let token = try host.startHosting(
            hostDisplayName: "HostDevice",
            allowedContactHash: "",
            overrideAddresses: ["127.0.0.1"]
        )

        peer1.joinSession(token: token, clientDisplayName: "ValidPeer1", clientContactIdentifier: "")
        #expect(peer1Connected.wait(timeout: .now() + .seconds(5)) == .success)
        #expect(host.isSessionLocked)

        intruder2.joinSession(token: token, clientDisplayName: "Intruder2", clientContactIdentifier: "")
        #expect(int2Rejected.wait(timeout: .now() + .seconds(3)) == .success)

        intruder3.joinSession(token: token, clientDisplayName: "Intruder3", clientContactIdentifier: "")
        intruder4.joinSession(token: token, clientDisplayName: "Intruder4", clientContactIdentifier: "")
        #expect(int3Rejected.wait(timeout: .now() + .seconds(3)) == .success)
        #expect(int4Rejected.wait(timeout: .now() + .seconds(3)) == .success)

        for _ in 0..<3 {
            #expect(alertSem.wait(timeout: .now() + .seconds(3)) == .success)
        }
        #expect(host.blockedIntruderAttempts == 3)
        #expect(host.currentState == .connectedSecure)
        #expect(peer1.currentState == .connectedSecure)
    }

    @Test("Spoofed UDP packet with seq=999999 cannot poison replay window; mute & graceful CTRL_END_CALL delivered")
    func spoofedUdpCannotPoisonReplayWindowAndGracefulHangup() throws {
        let host = P2PSessionManager()
        let client = P2PSessionManager()
        defer {
            client.close()
            host.close()
        }

        let hostReady = DispatchSemaphore(value: 0)
        let clientReady = DispatchSemaphore(value: 0)
        let voiceAfterSpoof = DispatchSemaphore(value: 0)
        let muteReceived = DispatchSemaphore(value: 0)
        let hangupReceived = DispatchSemaphore(value: 0)

        let hostObs = TestSessionObserver()
        hostObs.onHandshake = { _, _ in hostReady.signal() }
        hostObs.onAudioReceived = { seq, _ in
            if seq == 1 { voiceAfterSpoof.signal() }
        }
        hostObs.onPeerMute = { muted in
            if muted { muteReceived.signal() }
        }
        hostObs.onChatReceived = { msg in
            if msg.type == .system && msg.text.contains("hung up") {
                hangupReceived.signal()
            }
        }
        host.addListener(hostObs)

        let clientObs = TestSessionObserver()
        clientObs.onHandshake = { _, _ in clientReady.signal() }
        client.addListener(clientObs)

        let token = try host.startHosting(
            hostDisplayName: "HostAlice",
            allowedContactHash: "",
            overrideAddresses: ["127.0.0.1"]
        )
        client.joinSession(token: token, clientDisplayName: "ClientBob", clientContactIdentifier: "")

        #expect(hostReady.wait(timeout: .now() + .seconds(5)) == .success)
        #expect(clientReady.wait(timeout: .now() + .seconds(5)) == .success)

        // 1. Attacker sends forged UDP packet with seq = 999,999 and invalid GCM tag
        let attacker = try PosixUdpSocket(port: 0)
        var forged = BinaryWriter(capacity: 42)
        forged.writeByte(0x50) // UDP_MAGIC
        forged.writeByte(CryptoEngine.channelClientToHostAudio)
        forged.writeInt64(999_999)
        forged.writeBytes(CryptoEngine.randomBytes(32))
        try attacker.send(forged.data, to: SocketEndpoint(host: "127.0.0.1", port: token.udpPort))
        attacker.close()

        Thread.sleep(forTimeInterval: 0.06)

        // 2. Legitimate seq=1 voice frame from Client must still be accepted!
        let adpcm = try AdpcmCodec().encode([Int16](repeating: 0, count: AdpcmCodec.samplesPerFrame))
        client.sendEncryptedAudioFrame(adpcm)
        #expect(voiceAfterSpoof.wait(timeout: .now() + .seconds(5)) == .success)

        // 3. Encrypted mute state sync
        client.sendMuteState(true)
        #expect(muteReceived.wait(timeout: .now() + .seconds(3)) == .success)

        // 4. Graceful CTRL_END_CALL hangup frame
        client.close()
        #expect(hangupReceived.wait(timeout: .now() + .seconds(3)) == .success)
    }

    @Test("Contact-restricted call rejects wrong contact and admits differently formatted matching phone")
    func contactRestrictedCallAdmitsOnlySelectedContact() throws {
        let host = P2PSessionManager()
        let mallory = P2PSessionManager()
        let alice = P2PSessionManager()
        defer {
            mallory.close()
            alice.close()
            host.close()
        }

        let aliceHash = ContactItem.computeContactHash("+1 (555) 867-5309")
        let restrictedToken = try host.startHosting(
            hostDisplayName: "DaoudHost",
            allowedContactHash: aliceHash,
            overrideAddresses: ["127.0.0.1"]
        )

        let malloryRejected = DispatchSemaphore(value: 0)
        let mObs = TestSessionObserver()
        mObs.onState = { st, _ in if st == .error { malloryRejected.signal() } }
        mallory.addListener(mObs)

        mallory.joinSession(token: restrictedToken, clientDisplayName: "Mallory", clientContactIdentifier: "+1-555-000-1111")
        #expect(malloryRejected.wait(timeout: .now() + .seconds(5)) == .success)
        #expect(mallory.currentState == .error)
        #expect(host.blockedIntruderAttempts == 1)

        let aliceConnected = DispatchSemaphore(value: 0)
        let aObs = TestSessionObserver()
        aObs.onHandshake = { _, _ in aliceConnected.signal() }
        alice.addListener(aObs)

        alice.joinSession(token: restrictedToken, clientDisplayName: "Alice", clientContactIdentifier: "555-867-5309")
        #expect(aliceConnected.wait(timeout: .now() + .seconds(5)) == .success)
        #expect(alice.currentState == .connectedSecure)
        #expect(host.currentState == .connectedSecure)
    }
}
