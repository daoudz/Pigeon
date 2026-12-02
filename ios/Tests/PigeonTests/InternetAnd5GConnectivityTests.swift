import Foundation
import Network
import Security
import Testing
#if canImport(PigeonCore)
@testable import PigeonCore
#else
@testable import Pigeon
#endif

/// Deterministic local RFC 5389 STUN UDP Responder for unit testing.
final class LocalStunServer: @unchecked Sendable {
    let socket: PosixUdpSocket
    var port: Int { socket.localPort }

    init() throws {
        self.socket = try PosixUdpSocket(port: 0, bindHost: "127.0.0.1")
        DispatchQueue.global(qos: .userInitiated).async { [socket] in
            while !socket.isClosed {
                guard let (pktData, sender) = try? socket.receive(maxBytes: 512),
                      pktData.count >= StunClient.stunHeaderBytes else {
                    continue
                }
                var reader = BinaryReader(data: pktData)
                guard let msgType = try? reader.readUInt16(),
                      let _ = try? reader.readUInt16(),
                      let cookie = try? reader.readInt32(),
                      msgType == StunClient.msgBindingRequest,
                      UInt32(bitPattern: cookie) == StunClient.magicCookie,
                      let txId = try? reader.readBytes(count: StunClient.transactionIdBytes),
                      let resp = try? StunClient.buildBindingResponse(
                          transactionId: txId,
                          mappedIp: sender.host,
                          mappedPort: sender.port
                      ) else {
                    continue
                }
                try? socket.send(resp, to: sender)
            }
        }
    }

    func close() {
        socket.close()
    }
}

/// Embedded MQTT v3.1.1 Broker for deterministic end-to-end Rendezvous & 5G CGNAT testing.
final class LocalMqttBroker: @unchecked Sendable {
    private final class ClientConn: @unchecked Sendable {
        let id = UUID()
        let stream: PosixTcpStream
        let writeLock = NSLock()
        let flagLock = NSLock()
        var blackholed = false

        init(stream: PosixTcpStream) {
            self.stream = stream
        }

        var isBlackholed: Bool {
            flagLock.lock(); defer { flagLock.unlock() }
            return blackholed
        }

        func setBlackhole(_ val: Bool) {
            flagLock.lock(); blackholed = val; flagLock.unlock()
        }

        func deliverPublish(topicBytes: Data, payload: Data) {
            let remLen = 2 + topicBytes.count + payload.count
            var pkt = BinaryWriter(capacity: 5 + remLen)
            pkt.writeByte(0x30)
            pkt.writeBytes(ServerlessRendezvousChannel.encodeRemainingLength(remLen))
            pkt.writeUInt16(UInt16(topicBytes.count))
            pkt.writeBytes(topicBytes)
            pkt.writeBytes(payload)

            writeLock.lock()
            defer { writeLock.unlock() }
            do {
                try stream.writeAll(pkt.data)
                try stream.flush()
            } catch {
                stream.close()
            }
        }
    }

    private let serverSocket: PosixTcpServerSocket
    private let lock = NSLock()
    private var topicSubs: [String: [ClientConn]] = [:]
    private var allClients: [ClientConn] = []
    private var _totalPublishesRouted = 0
    var dropPublishEveryN: Int = 0

    var port: Int { serverSocket.localPort }

    var totalPublishesRouted: Int {
        lock.lock(); defer { lock.unlock() }
        return _totalPublishesRouted
    }

    init() throws {
        self.serverSocket = try PosixTcpServerSocket(port: 0, bindHost: "127.0.0.1")
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            self?.acceptLoop()
        }
    }

    func simulateHalfOpenBlackholeOnLatestClient() {
        lock.lock()
        let target = allClients.last
        if let target {
            target.setBlackhole(true)
            for key in topicSubs.keys {
                topicSubs[key]?.removeAll { $0.id == target.id }
            }
        }
        lock.unlock()
    }

    func close() {
        serverSocket.close()
        lock.lock()
        let clients = allClients
        allClients.removeAll()
        topicSubs.removeAll()
        lock.unlock()
        for c in clients {
            c.stream.close()
        }
    }

    private func acceptLoop() {
        while !serverSocket.isClosed {
            guard let clientStream = try? serverSocket.accept() else { break }
            let conn = ClientConn(stream: clientStream)
            lock.lock()
            allClients.append(conn)
            lock.unlock()
            DispatchQueue.global(qos: .userInitiated).async { [weak self] in
                self?.serveClient(conn)
            }
        }
    }

    private func serveClient(_ conn: ClientConn) {
        defer {
            lock.lock()
            for key in topicSubs.keys {
                topicSubs[key]?.removeAll { $0.id == conn.id }
            }
            lock.unlock()
            conn.stream.close()
        }

        while !serverSocket.isClosed && !conn.stream.isClosed {
            guard let hdr = try? conn.stream.readByte(),
                  let remLen = try? ServerlessRendezvousChannel.readRemainingLength(from: conn.stream),
                  let body = try? conn.stream.readFully(count: remLen) else {
                break
            }

            if conn.isBlackholed {
                continue
            }

            let pktType = hdr & 0xF0
            if pktType == 0x10 { // CONNECT -> CONNACK
                conn.writeLock.lock()
                try? conn.stream.writeAll(Data([0x20, 0x02, 0x00, 0x00]))
                try? conn.stream.flush()
                conn.writeLock.unlock()
            } else if pktType == 0x80 { // SUBSCRIBE -> SUBACK
                var r = BinaryReader(data: body)
                guard let pktId = try? r.readUInt16(),
                      let topicLen = try? r.readUInt16(),
                      let topicData = try? r.readBytes(count: Int(topicLen)),
                      let topic = String(data: topicData, encoding: .utf8) else {
                    continue
                }
                lock.lock()
                var subs = topicSubs[topic] ?? []
                if !subs.contains(where: { $0.id == conn.id }) {
                    subs.append(conn)
                }
                topicSubs[topic] = subs
                lock.unlock()

                var subAck = BinaryWriter(capacity: 5)
                subAck.writeByte(0x90)
                subAck.writeByte(0x03)
                subAck.writeUInt16(pktId)
                subAck.writeByte(0x00)
                conn.writeLock.lock()
                try? conn.stream.writeAll(subAck.data)
                try? conn.stream.flush()
                conn.writeLock.unlock()
            } else if pktType == 0x30 { // PUBLISH
                let qos = (hdr >> 1) & 0x03
                var r = BinaryReader(data: body)
                guard let topicLen = try? r.readUInt16(),
                      let topicData = try? r.readBytes(count: Int(topicLen)),
                      let topic = String(data: topicData, encoding: .utf8) else {
                    continue
                }
                if qos == 1 || qos == 2 {
                    if let pktId = try? r.readUInt16(), qos == 1 {
                        var pubAck = BinaryWriter(capacity: 4)
                        pubAck.writeByte(0x40)
                        pubAck.writeByte(0x02)
                        pubAck.writeUInt16(pktId)
                        conn.writeLock.lock()
                        try? conn.stream.writeAll(pubAck.data)
                        try? conn.stream.flush()
                        conn.writeLock.unlock()
                    }
                }
                guard let payload = try? r.readBytes(count: r.remainingByteCount) else { continue }

                lock.lock()
                _totalPublishesRouted += 1
                let count = _totalPublishesRouted
                let dropN = dropPublishEveryN
                let subs = topicSubs[topic] ?? []
                lock.unlock()

                if dropN > 0 && count > 8 && count.isMultiple(of: dropN) {
                    continue
                }
                for sub in subs {
                    sub.deliverPublish(topicBytes: topicData, payload: payload)
                }
            } else if pktType == 0xC0 { // PINGREQ -> PINGRESP
                conn.writeLock.lock()
                try? conn.stream.writeAll(Data([0xD0, 0x00]))
                try? conn.stream.flush()
                conn.writeLock.unlock()
            } else if pktType == 0xE0 {
                break
            }
        }
    }
}

@Suite("4-Layer Internet, STUN, IPv6, Rendezvous & 5G CGNAT Connectivity Tests", .serialized)
struct InternetAnd5GConnectivityTests {

    @Test("Layer 1: RFC 5389 STUN IPv4/IPv6 XOR-MAPPED-ADDRESS, fallback MAPPED-ADDRESS, and live parallel failover")
    func layer1Rfc5389StunAndParallelFailover() throws {
        let txId = CryptoEngine.randomBytes(StunClient.transactionIdBytes)
        let req = try StunClient.buildBindingRequest(transactionId: txId)
        #expect(req.count == StunClient.stunHeaderBytes)

        // 1. IPv4 XOR-MAPPED-ADDRESS
        let resp4 = try StunClient.buildBindingResponse(transactionId: txId, mappedIp: "203.0.113.88", mappedPort: 54321)
        let parsed4 = try #require(StunClient.parseBindingResponse(data: resp4, expectedTransactionId: txId))
        #expect(parsed4.publicIp == "203.0.113.88")
        #expect(parsed4.publicPort == 54321)

        // 2. IPv6 XOR-MAPPED-ADDRESS (128-bit XOR with magic cookie + 96-bit transaction ID)
        let resp6 = try StunClient.buildBindingResponse(transactionId: txId, mappedIp: "2607:f8b0:4005:805::200e", mappedPort: 61234)
        let parsed6 = try #require(StunClient.parseBindingResponse(data: resp6, expectedTransactionId: txId))
        #expect(parsed6.publicIp == "2607:f8b0:4005:805::200e")
        #expect(parsed6.publicPort == 61234)

        // 3. Mismatched Transaction ID rejected
        let wrongTx = CryptoEngine.randomBytes(StunClient.transactionIdBytes)
        #expect(StunClient.parseBindingResponse(data: resp4, expectedTransactionId: wrongTx) == nil)
        #expect(StunClient.parseBindingResponse(data: nil, expectedTransactionId: txId) == nil)

        // 4. Non-aligned unknown attribute (5 bytes padded to 8) + fallback MAPPED-ADDRESS (0x0001)
        var customStun = BinaryWriter()
        customStun.writeUInt16(StunClient.msgBindingSuccessResponse)
        customStun.writeUInt16(12 + 12)
        customStun.writeInt32(Int32(bitPattern: StunClient.magicCookie))
        customStun.writeBytes(txId)
        customStun.writeUInt16(0x8022)
        customStun.writeUInt16(5)
        customStun.writeBytes([1, 2, 3, 4, 5, 0, 0, 0])
        customStun.writeUInt16(StunClient.attrMappedAddress)
        customStun.writeUInt16(8)
        customStun.writeByte(0)
        customStun.writeByte(StunClient.familyIpv4)
        customStun.writeUInt16(49152)
        customStun.writeBytes([198, 51, 100, 42])

        let fallbackParsed = try #require(StunClient.parseBindingResponse(data: customStun.data, expectedTransactionId: txId))
        #expect(fallbackParsed.publicIp == "198.51.100.42")
        #expect(fallbackParsed.publicPort == 49152)

        // 5. Live parallel STUN discovery with 2 dead blackhole servers + original timeout restoration
        let dead1 = try PosixUdpSocket(port: 0, bindHost: "127.0.0.1")
        let dead2 = try PosixUdpSocket(port: 0, bindHost: "127.0.0.1")
        let mockStun = try LocalStunServer()
        let voiceUdp = try PosixUdpSocket(port: 0)
        defer {
            dead1.close()
            dead2.close()
            mockStun.close()
            voiceUdp.close()
        }

        voiceUdp.soTimeoutMs = 3333
        let servers = [
            SocketEndpoint(host: "127.0.0.1", port: dead1.localPort),
            SocketEndpoint(host: "127.0.0.1", port: dead2.localPort),
            SocketEndpoint(host: "127.0.0.1", port: mockStun.port)
        ]

        let startNano = DispatchTime.now().uptimeNanoseconds
        let discovered = try #require(StunClient.discoverPublicEndpoint(
            udpSocket: voiceUdp,
            stunServers: servers,
            totalTimeoutMs: 450
        ))
        let elapsedMs = (DispatchTime.now().uptimeNanoseconds - startNano) / 1_000_000

        #expect(elapsedMs < 350)
        #expect(discovered.publicIp == "127.0.0.1")
        #expect(discovered.publicPort == voiceUdp.localPort)
        #expect(voiceUdp.soTimeoutMs == 3333)
    }

    @Test("Layer 2: Global Unicast IPv6 (2000::/3) filtering, zone stripping, and STUN candidate priority")
    func layer2GlobalUnicastIpv6AndZoneStripping() {
        #expect(NetworkUtils.isGlobalUnicastIpv6("2001:4860:4860::8888"))
        #expect(NetworkUtils.isGlobalUnicastIpv6("2607:f8b0:4005:805::200e"))
        #expect(NetworkUtils.isGlobalUnicastIpv6("3fff:ffff:ffff:ffff::1"))

        #expect(!NetworkUtils.isGlobalUnicastIpv6("::1"))
        #expect(!NetworkUtils.isGlobalUnicastIpv6("fe80::1"))
        #expect(!NetworkUtils.isGlobalUnicastIpv6("fec0::1"))
        #expect(!NetworkUtils.isGlobalUnicastIpv6("fc00::1"))
        #expect(!NetworkUtils.isGlobalUnicastIpv6("fd12:3456:789a::1"))
        #expect(!NetworkUtils.isGlobalUnicastIpv6("ff02::1"))
        #expect(!NetworkUtils.isGlobalUnicastIpv6("192.168.1.10"))

        #expect(NetworkUtils.stripIpv6Zone("2607:f8b0::1%pdp_ip0") == "2607:f8b0::1")
        #expect(NetworkUtils.stripIpv6Zone("[2001:db8::42%en0]") == "2001:db8::42")
        #expect(NetworkUtils.stripIpv6Zone("[2001:db8::42]%en0") == "2001:db8::42")
        #expect(NetworkUtils.stripIpv6Zone(" 198.51.100.7 ") == "198.51.100.7")
        #expect(NetworkUtils.stripIpv6Zone(nil) == nil)

        let candidates = NetworkUtils.getCandidateHostAddresses(stunPublicIp: "198.51.100.99")
        #expect(candidates.first == "198.51.100.99")
    }

    @Test("Layer 3: Blinded HKDF topic derivation, outer AES-256-GCM envelope, and direction anti-reflection")
    func layer3BlindedRendezvousEnvelopeAeadAndAntiReflection() throws {
        let secretA = CryptoEngine.randomBytes(CryptoEngine.inviteSecretBytes)
        let secretB = CryptoEngine.randomBytes(CryptoEngine.inviteSecretBytes)

        let hostCh = try ServerlessRendezvousChannel(sessionId: "sessAbc12345", inviteSecret: secretA, isHostRole: true)
        let clientCh = try ServerlessRendezvousChannel(sessionId: "sessAbc12345", inviteSecret: secretA, isHostRole: false)
        let otherCh = try ServerlessRendezvousChannel(sessionId: "sessAbc12345", inviteSecret: secretB, isHostRole: false)
        defer {
            hostCh.close()
            clientCh.close()
            otherCh.close()
        }

        #expect(hostCh.blindedTopicRoot == clientCh.blindedTopicRoot)
        #expect(hostCh.blindedTopicRoot.hasPrefix("pgn/v1/"))
        #expect(hostCh.blindedTopicRoot != otherCh.blindedTopicRoot)

        let keyData = CryptoEngine.randomBytes(32)
        let innerPayload = Data("Encrypted handshake frame".utf8)
        let wire = try ServerlessRendezvousChannel.encryptEnvelope(
            keyData: keyData,
            direction: ServerlessRendezvousChannel.dirClientToHost,
            packetType: ServerlessRendezvousChannel.pktData,
            clientConnId: 0x1122_3344_5566_7788,
            packetSeq: 7,
            data: innerPayload
        )

        let decrypted = try ServerlessRendezvousChannel.decryptEnvelope(
            keyData: keyData,
            expectedDirection: ServerlessRendezvousChannel.dirClientToHost,
            wire: wire
        )
        #expect(decrypted.packetType == ServerlessRendezvousChannel.pktData)
        #expect(decrypted.clientConnId == 0x1122_3344_5566_7788)
        #expect(decrypted.packetSeq == 7)
        #expect(decrypted.data == innerPayload)

        // Reflection attack (replaying C2H packet on H2C direction) must fail GCM AAD authentication
        #expect(throws: CryptoEngineError.self) {
            _ = try ServerlessRendezvousChannel.decryptEnvelope(
                keyData: keyData,
                expectedDirection: ServerlessRendezvousChannel.dirHostToClient,
                wire: wire
            )
        }
    }

    @Test("Layers 1-4: Full 5G CGNAT call over Blinded Rendezvous with UDP hole punching, lockout, and Symmetric fallback")
    func fullCallOverRendezvousWithCgnatHolePunchAndSymmetricFallback() throws {
        let localStun = try LocalStunServer()
        let localMqtt = try LocalMqttBroker()
        defer {
            localStun.close()
            localMqtt.close()
        }

        let stunServers = [SocketEndpoint(host: "127.0.0.1", port: localStun.port)]
        let brokers = [ServerlessRendezvousChannel.BrokerEndpoint(host: "127.0.0.1", port: localMqtt.port, useTls: false)]

        let host = P2PSessionManager()
        host.setStunServers(stunServers)
        host.setRendezvousBrokers(brokers)

        let client = P2PSessionManager()
        client.setStunServers(stunServers)
        client.setRendezvousBrokers(brokers)

        let intruder = P2PSessionManager()
        intruder.setStunServers(stunServers)
        intruder.setRendezvousBrokers(brokers)

        defer {
            intruder.close()
            client.close()
            host.close()
        }

        let hostReady = DispatchSemaphore(value: 0)
        let clientReady = DispatchSemaphore(value: 0)
        let clientTextSem = DispatchSemaphore(value: 0)
        let hostAckSem = DispatchSemaphore(value: 0)
        let hostImageSem = DispatchSemaphore(value: 0)
        let clientUdpVoiceSem = DispatchSemaphore(value: 0)
        let hostFallbackVoiceSem = DispatchSemaphore(value: 0)
        let intruderRejectedSem = DispatchSemaphore(value: 0)
        let hostAlertSem = DispatchSemaphore(value: 0)

        let gotTextBox = SendableBox<String>()
        let gotImageBox = SendableBox<Data>()
        let gotUdpVoiceBox = SendableBox<Data>()
        let gotFallbackVoiceBox = SendableBox<Data>()

        let hostObs = TestSessionObserver()
        hostObs.onHandshake = { _, _ in hostReady.signal() }
        hostObs.onChatReceived = { msg in
            if msg.type == .image {
                gotImageBox.value = msg.imageBytes
                hostImageSem.signal()
            }
        }
        hostObs.onChatUpdated = { msg in
            if msg.type == .text && msg.isDelivered { hostAckSem.signal() }
        }
        hostObs.onAudioReceived = { _, adpcm in
            if gotFallbackVoiceBox.setIfNil(adpcm) {
                hostFallbackVoiceSem.signal()
            }
        }
        hostObs.onSecurity = { _ in hostAlertSem.signal() }
        host.addListener(hostObs)

        let clientObs = TestSessionObserver()
        clientObs.onHandshake = { _, _ in clientReady.signal() }
        clientObs.onChatReceived = { msg in
            if msg.type == .text {
                gotTextBox.value = msg.text
                clientTextSem.signal()
            }
        }
        clientObs.onAudioReceived = { _, adpcm in
            if gotUdpVoiceBox.setIfNil(adpcm) {
                clientUdpVoiceSem.signal()
            }
        }
        client.addListener(clientObs)

        let intObs = TestSessionObserver()
        intObs.onState = { st, _ in if st == .error { intruderRejectedSem.signal() } }
        intruder.addListener(intObs)

        // 1. Host starts & discovers STUN endpoint, then CGNAT firewall blocks all inbound TCP
        let token = try host.startHosting(
            hostDisplayName: "5GHostAlice",
            allowedContactHash: "",
            overrideAddresses: ["127.0.0.1"]
        )
        #expect(host.localStunEndpoint != nil)
        host.simulateInboundTcpFirewallForTest()

        // 2. Client connects automatically over Blinded E2EE Serverless Rendezvous
        client.joinSession(token: token, clientDisplayName: "5GClientBob", clientContactIdentifier: "")
        #expect(hostReady.wait(timeout: .now() + .seconds(6)) == .success)
        #expect(clientReady.wait(timeout: .now() + .seconds(6)) == .success)

        #expect(host.isUsingRendezvousControl)
        #expect(client.isUsingRendezvousControl)
        #expect(host.safetyNumber == client.safetyNumber)
        #expect(client.localStunEndpoint != nil)

        // 3. Simultaneous bidirectional UDP hole punching locks onto direct P2P UDP
        let punchDeadline = Date().addingTimeInterval(3.0)
        while Date() < punchDeadline && (!host.isDirectUdpActive || !client.isDirectUdpActive) {
            Thread.sleep(forTimeInterval: 0.04)
        }
        #expect(host.isDirectUdpActive)
        #expect(client.isDirectUdpActive)

        // 4. Voice over hole-punched direct UDP
        let codec = AdpcmCodec()
        let pcm = (0..<AdpcmCodec.samplesPerFrame).map { Int16(sin(Double($0) * 0.25) * 10_000.0) }
        let adpcmVoice = try codec.encode(pcm)
        host.sendEncryptedAudioFrame(adpcmVoice)
        #expect(clientUdpVoiceSem.wait(timeout: .now() + .seconds(5)) == .success)
        #expect(gotUdpVoiceBox.value == adpcmVoice)

        // 5. Encrypted chat + ACK over Rendezvous
        _ = try host.sendTextMessage("Connected across 5G CGNAT via Blinded Rendezvous!")
        #expect(clientTextSem.wait(timeout: .now() + .seconds(5)) == .success)
        #expect(gotTextBox.value == "Connected across 5G CGNAT via Blinded Rendezvous!")
        #expect(hostAckSem.wait(timeout: .now() + .seconds(5)) == .success)

        // 6. 36 KB multi-chunk SHA-256 verified image over Rendezvous
        let imgBytes = CryptoEngine.randomBytes(36 * 1024)
        _ = try client.sendImage(imgBytes)
        #expect(hostImageSem.wait(timeout: .now() + .seconds(5)) == .success)
        #expect(gotImageBox.value == imgBytes)

        // 7. Single-peer lockout blocks Rendezvous intruder
        intruder.joinSession(token: token, clientDisplayName: "MobileIntruder", clientContactIdentifier: "")
        #expect(intruderRejectedSem.wait(timeout: .now() + .seconds(5)) == .success)
        #expect(hostAlertSem.wait(timeout: .now() + .seconds(5)) == .success)
        #expect(host.blockedIntruderAttempts == 1)

        // 8. Symmetric 5G CGNAT blocks UDP -> automatic batched datagram voice fallback!
        host.simulateSymmetricCgnatUdpBlockedForTest()
        client.simulateSymmetricCgnatUdpBlockedForTest()
        #expect(!client.isDirectUdpActive)

        let fallbackAdpcm = try codec.encode(pcm)
        client.sendEncryptedAudioFrame(fallbackAdpcm)
        #expect(hostFallbackVoiceSem.wait(timeout: .now() + .seconds(5)) == .success)
        #expect(gotFallbackVoiceBox.value == fallbackAdpcm)
    }

    @Test("Multi-broker redundancy deduplication, mid-call broker failover, and Wi-Fi -> 5G network handoff")
    func multiBrokerFailoverAndMidCallNetworkHandoff() throws {
        let localStun = try LocalStunServer()
        let broker1 = try LocalMqttBroker()
        let broker2 = try LocalMqttBroker()
        defer {
            localStun.close()
            broker1.close()
            broker2.close()
        }

        let stunServers = [SocketEndpoint(host: "127.0.0.1", port: localStun.port)]
        let brokers = [
            ServerlessRendezvousChannel.BrokerEndpoint(host: "127.0.0.1", port: broker1.port, useTls: false),
            ServerlessRendezvousChannel.BrokerEndpoint(host: "127.0.0.1", port: broker2.port, useTls: false)
        ]

        let host = P2PSessionManager()
        host.setStunServers(stunServers)
        host.setRendezvousBrokers(brokers)

        let client = P2PSessionManager()
        client.setStunServers(stunServers)
        client.setRendezvousBrokers(brokers)
        // Simulate one-way NAT initially
        client.simulateOneWayInboundUdpBlockedForTest(true)

        defer {
            client.close()
            host.close()
        }

        let hostReady = DispatchSemaphore(value: 0)
        let clientReady = DispatchSemaphore(value: 0)
        let failoverMsgSem = DispatchSemaphore(value: 0)
        let postHandoffVoiceSem = DispatchSemaphore(value: 0)

        let hostObs = TestSessionObserver()
        hostObs.onHandshake = { _, _ in hostReady.signal() }
        hostObs.onAudioReceived = { _, _ in postHandoffVoiceSem.signal() }
        host.addListener(hostObs)

        let clientObs = TestSessionObserver()
        clientObs.onHandshake = { _, _ in clientReady.signal() }
        clientObs.onChatReceived = { msg in
            if msg.type == .text && msg.text == "Survived Broker 1 outage!" {
                failoverMsgSem.signal()
            }
        }
        client.addListener(clientObs)

        let token = try host.startHosting(
            hostDisplayName: "RedundantHost",
            allowedContactHash: "",
            overrideAddresses: ["192.0.2.1"]
        )
        host.simulateInboundTcpFirewallForTest()
        client.joinSession(token: token, clientDisplayName: "MobileClient", clientContactIdentifier: "")

        #expect(hostReady.wait(timeout: .now() + .seconds(6)) == .success)
        #expect(clientReady.wait(timeout: .now() + .seconds(6)) == .success)

        // One-way NAT must NOT falsely mark direct UDP active
        Thread.sleep(forTimeInterval: 0.25)
        #expect(!host.isDirectUdpActive)
        #expect(!client.isDirectUdpActive)

        // Kill Broker 1 mid-call -> chat continues seamlessly over Broker 2
        broker1.close()
        Thread.sleep(forTimeInterval: 0.05)
        _ = try host.sendTextMessage("Survived Broker 1 outage!")
        #expect(failoverMsgSem.wait(timeout: .now() + .seconds(5)) == .success)

        // Unblock UDP & trigger mid-call Wi-Fi -> 5G network handoff on Client
        let oldPort = try #require(client.localStunEndpoint?.publicPort)
        client.simulateOneWayInboundUdpBlockedForTest(false)
        client.notifyNetworkChangedOrHandoff()

        let handoffDeadline = Date().addingTimeInterval(3.5)
        while Date() < handoffDeadline
            && (!host.isDirectUdpActive
                || !client.isDirectUdpActive
                || client.localStunEndpoint?.publicPort == oldPort) {
            Thread.sleep(forTimeInterval: 0.04)
        }

        #expect(client.localStunEndpoint?.publicPort != oldPort)
        #expect(host.isDirectUdpActive)
        #expect(client.isDirectUdpActive)

        let adpcm = try AdpcmCodec().encode([Int16](repeating: 1200, count: AdpcmCodec.samplesPerFrame))
        client.sendEncryptedAudioFrame(adpcm)
        #expect(postHandoffVoiceSem.wait(timeout: .now() + .seconds(4)) == .success)
    }

    @Test("Lossy 4G MQTT broker batched datagram voice prevents head-of-line blocking and flushes trailing partial batch")
    func rendezvousBatchedDatagramVoicePreventsHeadOfLineBlocking() throws {
        let localMqtt = try LocalMqttBroker()
        localMqtt.dropPublishEveryN = 5
        defer { localMqtt.close() }

        let brokers = [ServerlessRendezvousChannel.BrokerEndpoint(host: "127.0.0.1", port: localMqtt.port, useTls: false)]
        let host = P2PSessionManager()
        host.setRendezvousBrokers(brokers)
        let client = P2PSessionManager()
        client.setRendezvousBrokers(brokers)
        defer {
            client.close()
            host.close()
        }

        let hostReady = DispatchSemaphore(value: 0)
        let clientReady = DispatchSemaphore(value: 0)
        let clientTextsSem = DispatchSemaphore(value: 0)
        let hostAcksSem = DispatchSemaphore(value: 0)
        let hostTextsSem = DispatchSemaphore(value: 0)

        let counterLock = NSLock()
        let clientAudioCount = SendableBox<Int>(0)
        let hostAudioCount = SendableBox<Int>(0)

        let hostObs = TestSessionObserver()
        hostObs.onHandshake = { _, _ in hostReady.signal() }
        hostObs.onChatReceived = { msg in if msg.type == .text { hostTextsSem.signal() } }
        hostObs.onChatUpdated = { msg in if msg.type == .text && msg.isDelivered { hostAcksSem.signal() } }
        hostObs.onAudioReceived = { _, _ in
            counterLock.lock()
            hostAudioCount.value = (hostAudioCount.value ?? 0) + 1
            counterLock.unlock()
        }
        host.addListener(hostObs)

        let clientObs = TestSessionObserver()
        clientObs.onHandshake = { _, _ in clientReady.signal() }
        clientObs.onChatReceived = { msg in if msg.type == .text { clientTextsSem.signal() } }
        clientObs.onAudioReceived = { _, _ in
            counterLock.lock()
            clientAudioCount.value = (clientAudioCount.value ?? 0) + 1
            counterLock.unlock()
        }
        client.addListener(clientObs)

        let token = try host.startHosting(
            hostDisplayName: "WifiHost",
            allowedContactHash: "",
            overrideAddresses: ["192.0.2.1"]
        )
        host.simulateInboundTcpFirewallForTest()
        client.joinSession(token: token, clientDisplayName: "4GClient", clientContactIdentifier: "")

        #expect(hostReady.wait(timeout: .now() + .seconds(6)) == .success)
        #expect(clientReady.wait(timeout: .now() + .seconds(6)) == .success)

        host.simulateSymmetricCgnatUdpBlockedForTest()
        client.simulateSymmetricCgnatUdpBlockedForTest()

        let adpcm = try AdpcmCodec().encode((0..<AdpcmCodec.samplesPerFrame).map { Int16(sin(Double($0) * 0.25) * 9000.0) })
        let publishesBefore = localMqtt.totalPublishesRouted

        for i in 0..<75 {
            host.sendEncryptedAudioFrame(adpcm)
            client.sendEncryptedAudioFrame(adpcm)
            if i.isMultiple(of: 7) && (i / 7) < 10 {
                _ = try host.sendTextMessage("Host-msg-\(i / 7)")
            }
            if i.isMultiple(of: 15) && (i / 15) < 5 {
                _ = try client.sendTextMessage("Client-msg-\(i / 15)")
            }
            Thread.sleep(forTimeInterval: 0.02)
        }

        for _ in 0..<10 {
            #expect(clientTextsSem.wait(timeout: .now() + .seconds(5)) == .success)
            #expect(hostAcksSem.wait(timeout: .now() + .seconds(5)) == .success)
        }
        for _ in 0..<5 {
            #expect(hostTextsSem.wait(timeout: .now() + .seconds(5)) == .success)
        }

        let deadline = Date().addingTimeInterval(1.5)
        while Date() < deadline && ((clientAudioCount.value ?? 0) < 40 || (hostAudioCount.value ?? 0) < 40) {
            Thread.sleep(forTimeInterval: 0.03)
        }
        #expect((clientAudioCount.value ?? 0) >= 40)
        #expect((hostAudioCount.value ?? 0) >= 40)

        let publishesDuring = localMqtt.totalPublishesRouted - publishesBefore
        #expect(publishesDuring < 180)
    }

    @Test("Half-open MQTT blackhole recovers in <5s on network switch and rapid join/close race stays clean")
    func halfOpenMqttRecoveryAndJoinCloseRaceStability() throws {
        let localMqtt = try LocalMqttBroker()
        defer { localMqtt.close() }
        let brokers = [ServerlessRendezvousChannel.BrokerEndpoint(host: "127.0.0.1", port: localMqtt.port, useTls: false)]

        let host = P2PSessionManager()
        host.setRendezvousBrokers(brokers)
        let client = P2PSessionManager()
        client.setRendezvousBrokers(brokers)

        do {
            let hostReady = DispatchSemaphore(value: 0)
            let clientReady = DispatchSemaphore(value: 0)
            let postSwitchText = DispatchSemaphore(value: 0)
            let postSwitchAck = DispatchSemaphore(value: 0)

            let hostObs = TestSessionObserver()
            hostObs.onHandshake = { _, _ in hostReady.signal() }
            hostObs.onChatReceived = { msg in
                if msg.type == .text && msg.text == "After Wi-Fi->5G switch" {
                    postSwitchText.signal()
                }
            }
            host.addListener(hostObs)

            let clientObs = TestSessionObserver()
            clientObs.onHandshake = { _, _ in clientReady.signal() }
            clientObs.onChatUpdated = { msg in
                if msg.type == .text && msg.isDelivered && msg.text == "After Wi-Fi->5G switch" {
                    postSwitchAck.signal()
                }
            }
            client.addListener(clientObs)

            let token = try host.startHosting(
                hostDisplayName: "WifiHost",
                allowedContactHash: "",
                overrideAddresses: ["192.0.2.1"]
            )
            host.simulateInboundTcpFirewallForTest()
            client.joinSession(token: token, clientDisplayName: "MobileClient", clientContactIdentifier: "")

            #expect(hostReady.wait(timeout: .now() + .seconds(6)) == .success)
            #expect(clientReady.wait(timeout: .now() + .seconds(6)) == .success)

            // Blackhole Client's current MQTT socket silently (simulating dead Wi-Fi socket on 5G switch)
            localMqtt.simulateHalfOpenBlackholeOnLatestClient()
            let switchStart = DispatchTime.now().uptimeNanoseconds
            client.notifyNetworkChangedOrHandoff()
            _ = try client.sendTextMessage("After Wi-Fi->5G switch")

            #expect(postSwitchText.wait(timeout: .now() + .seconds(6)) == .success)
            #expect(postSwitchAck.wait(timeout: .now() + .seconds(6)) == .success)
            let recoveryMs = (DispatchTime.now().uptimeNanoseconds - switchStart) / 1_000_000
            #expect(recoveryMs < 5000)

            client.close()
            host.close()
        }

        // Verify .hostingWaiting Wi-Fi -> 5G network handoff probes & reconnects dead half-open Host MQTT socket
        do {
            let waitingHost = P2PSessionManager()
            waitingHost.setRendezvousBrokers(brokers)
            let lateClient = P2PSessionManager()
            lateClient.setRendezvousBrokers(brokers)
            defer {
                lateClient.close()
                waitingHost.close()
            }

            let hConnected = DispatchSemaphore(value: 0)
            let cConnected = DispatchSemaphore(value: 0)
            let whObs = TestSessionObserver()
            whObs.onHandshake = { _, _ in hConnected.signal() }
            waitingHost.addListener(whObs)
            let lcObs = TestSessionObserver()
            lcObs.onHandshake = { _, _ in cConnected.signal() }
            lateClient.addListener(lcObs)

            let waitTok = try waitingHost.startHosting(
                hostDisplayName: "WaitingHost",
                allowedContactHash: "",
                overrideAddresses: ["192.0.2.55"]
            )
            waitingHost.simulateInboundTcpFirewallForTest()
            Thread.sleep(forTimeInterval: 0.12)

            // Blackhole Host's MQTT connection while still in .hostingWaiting, then trigger network change
            localMqtt.simulateHalfOpenBlackholeOnLatestClient()
            waitingHost.notifyNetworkChangedOrHandoff()

            lateClient.joinSession(token: waitTok, clientDisplayName: "JoiningPeer", clientContactIdentifier: "")
            #expect(hConnected.wait(timeout: .now() + .seconds(6)) == .success)
            #expect(cConnected.wait(timeout: .now() + .seconds(6)) == .success)
        }

        // Rapid join/handoff/close race loop (12 iterations)
        for iter in 0..<12 {
            let h = P2PSessionManager()
            let c = P2PSessionManager()
            h.setRendezvousBrokers([ServerlessRendezvousChannel.BrokerEndpoint(host: "127.0.0.1", port: 1, useTls: false)])
            c.setRendezvousBrokers([ServerlessRendezvousChannel.BrokerEndpoint(host: "127.0.0.1", port: 1, useTls: false)])
            let tok = try h.startHosting(hostDisplayName: "H", allowedContactHash: "", overrideAddresses: ["127.0.0.1"])
            c.joinSession(token: tok, clientDisplayName: "C", clientContactIdentifier: "")
            if iter.isMultiple(of: 2) {
                Thread.sleep(forTimeInterval: 0.015)
                c.notifyNetworkChangedOrHandoff()
            }
            c.close()
            h.close()
            #expect(h.currentState == .disconnected)
            #expect(c.currentState == .disconnected)
        }
    }

    @Test("Layer 3 TLS 1.3: Live NWConnectionTlsStream MQTT broker rendezvous handshake, chat, and voice fallback")
    func tls13NwConnectionRendezvousEndToEndCall() throws {
        /// Embedded TLS 1.3 MQTT v3.1.1 broker backed by Apple `Network.framework` `NWListener`.
        final class LocalTlsMqttBroker: @unchecked Sendable {
            private final class TlsClientConn: @unchecked Sendable {
                let id = UUID()
                let stream: NWConnectionTlsStream
                let writeLock = NSLock()

                init(stream: NWConnectionTlsStream) {
                    self.stream = stream
                }

                func deliverPublish(topicBytes: Data, payload: Data) {
                    let remLen = 2 + topicBytes.count + payload.count
                    var pkt = BinaryWriter(capacity: 5 + remLen)
                    pkt.writeByte(0x30)
                    pkt.writeBytes(ServerlessRendezvousChannel.encodeRemainingLength(remLen))
                    pkt.writeUInt16(UInt16(topicBytes.count))
                    pkt.writeBytes(topicBytes)
                    pkt.writeBytes(payload)

                    writeLock.lock()
                    defer { writeLock.unlock() }
                    do {
                        try stream.writeAll(pkt.data)
                        try stream.flush()
                    } catch {
                        stream.close()
                    }
                }
            }

            let psk = Data("0123456789abcdef0123456789abcdef".utf8)
            private let listener: NWListener
            private let listenerQueue = DispatchQueue(label: "com.pigeon.tests.tlsbroker")
            private let lock = NSLock()
            private var topicSubs: [String: [TlsClientConn]] = [:]
            private var clients: [TlsClientConn] = []
            private(set) var boundPort: Int = 0

            init() throws {
                let tcpOpts = NWProtocolTCP.Options()
                tcpOpts.noDelay = true
                let tlsOpts = NWProtocolTLS.Options()
                let pskData = psk.withUnsafeBytes { DispatchData(bytes: $0) } as __DispatchData
                let pskId = Data("pigeon-loopback-tls".utf8).withUnsafeBytes { DispatchData(bytes: $0) } as __DispatchData
                sec_protocol_options_add_pre_shared_key(tlsOpts.securityProtocolOptions, pskData, pskId)
                sec_protocol_options_append_tls_ciphersuite(
                    tlsOpts.securityProtocolOptions,
                    tls_ciphersuite_t(rawValue: UInt16(TLS_AES_128_GCM_SHA256))!
                )
                let params = NWParameters(tls: tlsOpts, tcp: tcpOpts)
                params.requiredLocalEndpoint = .hostPort(host: "127.0.0.1", port: .any)

                self.listener = try NWListener(using: params)
                let readySem = DispatchSemaphore(value: 0)
                listener.stateUpdateHandler = { [weak self] state in
                    if case .ready = state {
                        self?.boundPort = Int(self?.listener.port?.rawValue ?? 0)
                        readySem.signal()
                    }
                }
                listener.newConnectionHandler = { [weak self] nwConn in
                    self?.acceptTlsConnection(nwConn)
                }
                listener.start(queue: listenerQueue)
                _ = readySem.wait(timeout: .now() + .seconds(3))
            }

            private func acceptTlsConnection(_ nwConn: NWConnection) {
                let connQueue = DispatchQueue(label: "com.pigeon.tests.tlsclient.\(UUID().uuidString.prefix(6))")
                let readySem = DispatchSemaphore(value: 0)
                nwConn.stateUpdateHandler = { state in
                    switch state {
                    case .ready, .failed, .cancelled:
                        readySem.signal()
                    default:
                        break
                    }
                }
                nwConn.start(queue: connQueue)
                DispatchQueue.global(qos: .userInitiated).async { [weak self] in
                    guard readySem.wait(timeout: .now() + .seconds(3)) == .success else {
                        nwConn.cancel()
                        return
                    }
                    let tlsStream = NWConnectionTlsStream(connection: nwConn, queue: connQueue, label: "tls-server-client")
                    let client = TlsClientConn(stream: tlsStream)
                    self?.lock.lock()
                    self?.clients.append(client)
                    self?.lock.unlock()
                    self?.serveTlsClient(client)
                }
            }

            private func serveTlsClient(_ conn: TlsClientConn) {
                defer {
                    lock.lock()
                    for k in topicSubs.keys {
                        topicSubs[k]?.removeAll { $0.id == conn.id }
                    }
                    lock.unlock()
                    conn.stream.close()
                }

                while !conn.stream.isClosed {
                    guard let hdr = try? conn.stream.readByte(),
                          let remLen = try? ServerlessRendezvousChannel.readRemainingLength(from: conn.stream),
                          let body = try? conn.stream.readFully(count: remLen) else {
                        break
                    }
                    let pktType = hdr & 0xF0
                    if pktType == 0x10 {
                        conn.writeLock.lock()
                        try? conn.stream.writeAll(Data([0x20, 0x02, 0x00, 0x00]))
                        conn.writeLock.unlock()
                    } else if pktType == 0x80 {
                        var r = BinaryReader(data: body)
                        guard let pktId = try? r.readUInt16(),
                              let tLen = try? r.readUInt16(),
                              let tBytes = try? r.readBytes(count: Int(tLen)),
                              let topic = String(data: tBytes, encoding: .utf8) else { continue }
                        lock.lock()
                        var list = topicSubs[topic] ?? []
                        list.append(conn)
                        topicSubs[topic] = list
                        lock.unlock()

                        var subAck = BinaryWriter(capacity: 5)
                        subAck.writeByte(0x90)
                        subAck.writeByte(0x03)
                        subAck.writeUInt16(pktId)
                        subAck.writeByte(0x00)
                        conn.writeLock.lock()
                        try? conn.stream.writeAll(subAck.data)
                        conn.writeLock.unlock()
                    } else if pktType == 0x30 {
                        var r = BinaryReader(data: body)
                        guard let tLen = try? r.readUInt16(),
                              let tBytes = try? r.readBytes(count: Int(tLen)),
                              let topic = String(data: tBytes, encoding: .utf8),
                              let payload = try? r.readBytes(count: r.remainingByteCount) else { continue }
                        lock.lock()
                        let subs = topicSubs[topic] ?? []
                        lock.unlock()
                        for sub in subs {
                            sub.deliverPublish(topicBytes: tBytes, payload: payload)
                        }
                    } else if pktType == 0xC0 {
                        conn.writeLock.lock()
                        try? conn.stream.writeAll(Data([0xD0, 0x00]))
                        conn.writeLock.unlock()
                    }
                }
            }

            func close() {
                listener.cancel()
                lock.lock()
                let list = clients
                clients.removeAll()
                topicSubs.removeAll()
                lock.unlock()
                for c in list {
                    c.stream.close()
                }
            }
        }

        let tlsBroker = try LocalTlsMqttBroker()
        defer { tlsBroker.close() }
        #expect(tlsBroker.boundPort > 0)

        let tlsEndpoints = [
            ServerlessRendezvousChannel.BrokerEndpoint(
                host: "127.0.0.1",
                port: tlsBroker.boundPort,
                useTls: true,
                testTlsPsk: tlsBroker.psk
            )
        ]

        let host = P2PSessionManager()
        host.setRendezvousBrokers(tlsEndpoints)
        let client = P2PSessionManager()
        client.setRendezvousBrokers(tlsEndpoints)
        defer {
            client.close()
            host.close()
        }

        let hostReady = DispatchSemaphore(value: 0)
        let clientReady = DispatchSemaphore(value: 0)
        let chatReceived = DispatchSemaphore(value: 0)
        let voiceReceived = DispatchSemaphore(value: 0)

        let hostObs = TestSessionObserver()
        hostObs.onHandshake = { _, _ in hostReady.signal() }
        hostObs.onAudioReceived = { _, _ in voiceReceived.signal() }
        host.addListener(hostObs)

        let clientObs = TestSessionObserver()
        clientObs.onHandshake = { _, _ in clientReady.signal() }
        clientObs.onChatReceived = { msg in
            if msg.type == .text && msg.text == "Hello over TLS 1.3 MQTT!" {
                chatReceived.signal()
            }
        }
        client.addListener(clientObs)

        let token = try host.startHosting(
            hostDisplayName: "TlsHost",
            allowedContactHash: "",
            overrideAddresses: ["192.0.2.1"]
        )
        host.simulateInboundTcpFirewallForTest()
        client.joinSession(token: token, clientDisplayName: "TlsClient", clientContactIdentifier: "")

        #expect(hostReady.wait(timeout: .now() + .seconds(6)) == .success)
        #expect(clientReady.wait(timeout: .now() + .seconds(6)) == .success)
        #expect(host.isUsingRendezvousControl)
        #expect(client.isUsingRendezvousControl)

        host.simulateSymmetricCgnatUdpBlockedForTest()
        client.simulateSymmetricCgnatUdpBlockedForTest()

        _ = try host.sendTextMessage("Hello over TLS 1.3 MQTT!")
        #expect(chatReceived.wait(timeout: .now() + .seconds(5)) == .success)

        let adpcm = try AdpcmCodec().encode([Int16](repeating: 1500, count: AdpcmCodec.samplesPerFrame))
        client.sendEncryptedAudioFrame(adpcm)
        #expect(voiceReceived.wait(timeout: .now() + .seconds(5)) == .success)
    }

    @Test("NAT64 IPv6 synthesis fallback preserves cancellableHandle for clean parallel TCP race cancellation")
    func nat64FallbackConnectionAndRaceCancellation() throws {
        // 1. IPv4 ENETUNREACH -> automatic NAT64 IPv6 synthesis -> connects to live ::1 TCP server & transfers fd cleanly
        let v6Server = try PosixTcpServerSocket(port: 0, bindHost: "::1")
        defer { v6Server.close() }

        let acceptedBox = SendableBox<PosixTcpStream>()
        let acceptSem = DispatchSemaphore(value: 0)
        DispatchQueue.global(qos: .userInitiated).async {
            if let accepted = try? v6Server.accept() {
                acceptedBox.value = accepted
                acceptSem.signal()
            }
        }

        let liveHandle = PosixTcpStream()
        #expect(!liveHandle.isClosed)
        var handleWasOpenEnteringNat64 = false
        let clientStream = try PosixTcpStream.connect(
            host: "192.0.2.77",
            port: v6Server.localPort,
            timeoutMs: 2500,
            cancellableHandle: liveHandle,
            nat64Synthesizer: { _, port in
                // Attempt 1 must have cleaned up its IPv4 fd WITHOUT prematurely closing cancellableHandle!
                handleWasOpenEnteringNat64 = !liveHandle.isClosed
                return SocketEndpoint(host: "::1", port: port)
            },
            simulatedIpv4UnreachableErrno: ENETUNREACH
        )
        defer {
            clientStream.close()
            acceptedBox.value?.close()
        }

        #expect(handleWasOpenEnteringNat64)
        #expect(liveHandle.isClosed)
        #expect(!clientStream.isClosed)
        #expect(acceptSem.wait(timeout: .now() + .seconds(2)) == .success)

        let payload = Data("NAT64-P2P-OK".utf8)
        try clientStream.writeAll(payload)
        let serverSide = try #require(acceptedBox.value)
        serverSide.readTimeoutMs = 2000
        let echoed = try serverSide.readFully(count: payload.count)
        #expect(echoed == payload)

        // 2. Parallel racer cancels cancellableHandle as IPv4 fails into NAT64 -> aborts immediately with SocketIOError.closed
        let raceHandle = PosixTcpStream()
        var nat64DialedAfterCancel = false
        #expect(throws: SocketIOError.closed) {
            _ = try PosixTcpStream.connect(
                host: "192.0.2.88",
                port: v6Server.localPort,
                timeoutMs: 3000,
                cancellableHandle: raceHandle,
                nat64Synthesizer: { _, port in
                    // Simulate another parallel TCP racer winning and closing raceHandle right before NAT64 dial
                    raceHandle.close()
                    return SocketEndpoint(host: "::1", port: port)
                },
                simulatedIpv4UnreachableErrno: EHOSTUNREACH
            )
            nat64DialedAfterCancel = true
        }
        #expect(!nat64DialedAfterCancel)
        #expect(raceHandle.isClosed)

        // 3. Pre-cancelled cancellableHandle skips both IPv4 and NAT64 synthesis immediately
        let preCancelled = PosixTcpStream()
        preCancelled.close()
        var synthesizerInvoked = false
        #expect(throws: SocketIOError.closed) {
            _ = try PosixTcpStream.connect(
                host: "192.0.2.99",
                port: v6Server.localPort,
                timeoutMs: 2000,
                cancellableHandle: preCancelled,
                nat64Synthesizer: { _, port in
                    synthesizerInvoked = true
                    return SocketEndpoint(host: "::1", port: port)
                },
                simulatedIpv4UnreachableErrno: EADDRNOTAVAIL
            )
        }
        #expect(!synthesizerInvoked)

        // 4. Mid-flight cancellation during NAT64 IPv6 pollWritable aborts well before 4000ms timeout
        let midFlightHandle = PosixTcpStream()
        let startNs = DispatchTime.now().uptimeNanoseconds
        DispatchQueue.global(qos: .userInitiated).asyncAfter(deadline: .now() + .milliseconds(75)) {
            midFlightHandle.close()
        }
        #expect(throws: SocketIOError.self) {
            _ = try PosixTcpStream.connect(
                host: "192.0.2.123",
                port: 65000,
                timeoutMs: 4000,
                cancellableHandle: midFlightHandle,
                nat64Synthesizer: { _, port in
                    SocketEndpoint(host: "2001:db8::1", port: port)
                },
                simulatedIpv4UnreachableErrno: ENETUNREACH
            )
        }
        let cancelElapsedMs = (DispatchTime.now().uptimeNanoseconds - startNs) / 1_000_000
        #expect(cancelElapsedMs < 800)
        #expect(midFlightHandle.isClosed)

        // 5. NAT64 addrinfo candidate selection prefers synthesized AF_INET6 even when AF_INET or ::ffff: precedes it
        let mixedCandidates: [(family: Int32, host: String)] = [
            (AF_INET, "203.0.113.5"),
            (AF_INET6, "::ffff:203.0.113.5"),
            (AF_INET6, "64:ff9b::cb00:7105")
        ]
        let nat64Selected = try #require(
            SocketEndpoint.selectEndpointFromAddrCandidates(mixedCandidates, port: 5000, preferIPv6ForNat64: true)
        )
        #expect(nat64Selected.isIPv6)
        #expect(nat64Selected.host == "64:ff9b::cb00:7105")

        // Standard RFC 6724 resolution preserves OS first-entry order
        let standardSelected = try #require(
            SocketEndpoint.selectEndpointFromAddrCandidates(mixedCandidates, port: 5000, preferIPv6ForNat64: false)
        )
        #expect(standardSelected.host == "203.0.113.5")

        // 6. P2PSessionManager.close() during active parallel TCP connect race aborts in-flight dials immediately (<600ms)
        let kp = CryptoEngine.generateEphemeralKeyPair()
        let blackholeToken = try InviteToken(
            sessionId: "sessRaceClose",
            hostAddresses: ["192.0.2.201", "198.51.100.202"],
            tcpPort: 65001,
            udpPort: 65002,
            hostPublicKey: kp.publicKeyDER,
            inviteSecret: CryptoEngine.randomBytes(16),
            hostDisplayName: "UnreachableHost",
            allowedContactHash: "",
            expiresAtEpochMs: InviteToken.currentEpochMs() + 60_000
        )
        let raceClient = P2PSessionManager()
        raceClient.setStunServers([SocketEndpoint(host: "127.0.0.1", port: 1)])
        raceClient.setRendezvousBrokers([
            ServerlessRendezvousChannel.BrokerEndpoint(host: "192.0.2.203", port: 65003, useTls: false)
        ])
        let disconnectedSem = DispatchSemaphore(value: 0)
        let raceObs = TestSessionObserver()
        raceObs.onState = { st, _ in
            if st == .disconnected { disconnectedSem.signal() }
        }
        raceClient.addListener(raceObs)
        raceClient.joinSession(token: blackholeToken, clientDisplayName: "Caller", clientContactIdentifier: "")
        Thread.sleep(forTimeInterval: 0.06)
        let closeStartNs = DispatchTime.now().uptimeNanoseconds
        raceClient.close()
        #expect(disconnectedSem.wait(timeout: .now() + .milliseconds(600)) == .success)
        let closeElapsedMs = (DispatchTime.now().uptimeNanoseconds - closeStartNs) / 1_000_000
        #expect(closeElapsedMs < 600)
        #expect(raceClient.currentState == .disconnected)
    }
}
