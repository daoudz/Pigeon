import CryptoKit
import Foundation

/// Blinded E2EE Serverless Rendezvous Stream Channel over Redundant Public MQTT v3.1.1 Brokers.
/// 100% wire-compatible with Android `com.pigeon.voice.net.ServerlessRendezvousChannel`.
public final class ServerlessRendezvousChannel: @unchecked Sendable {
    public struct BrokerEndpoint: Equatable, Hashable, Sendable, CustomStringConvertible {
        public let host: String
        public let port: Int
        public let useTls: Bool
        internal let testTlsPsk: Data?

        public init(host: String, port: Int, useTls: Bool) {
            self.init(host: host, port: port, useTls: useTls, testTlsPsk: nil)
        }

        internal init(host: String, port: Int, useTls: Bool, testTlsPsk: Data?) {
            let trimmed = host.trimmingCharacters(in: .whitespacesAndNewlines)
            precondition(!trimmed.isEmpty, "Broker host required")
            precondition((1...65535).contains(port), "Invalid broker port")
            self.host = trimmed
            self.port = port
            self.useTls = useTls
            self.testTlsPsk = testTlsPsk
        }

        public var description: String {
            "\(useTls ? "mqtts" : "mqtt")://\(host):\(port)"
        }
    }

    public static let envelopeMagic: UInt8 = 0x52 // 'R'
    public static let dirClientToHost: UInt8 = 0x01
    public static let dirHostToClient: UInt8 = 0x02

    public static let pktConnSyn: UInt8 = 0x01
    public static let pktConnSynAck: UInt8 = 0x02
    public static let pktData: UInt8 = 0x03
    public static let pktFin: UInt8 = 0x04
    public static let pktAck: UInt8 = 0x05
    public static let pktDatagram: UInt8 = 0x06

    private static let ackFlagNormal: UInt8 = 0x00
    private static let ackFlagNack: UInt8 = 0x01

    private static let brokerConnectTimeoutMs = 2800
    private static let synRetryIntervalMs = 350
    private static let maxEnvelopeDataBytes = 128 * 1024
    private static let streamWriteChunkBytes = 16 * 1024
    private static let maxReorderBufferPackets = 512
    private static let maxOutboundCachePackets = 2048
    private static let retransmitIntervalMs: Int64 = 220

    public static let defaultPublicBrokers: [BrokerEndpoint] = [
        BrokerEndpoint(host: "broker.hivemq.com", port: 8883, useTls: true),
        BrokerEndpoint(host: "broker.emqx.io", port: 8883, useTls: true)
    ]

    public let sessionId: String
    public let isHostRole: Bool
    public let brokerEndpoints: [BrokerEndpoint]
    public let blindedTopicRoot: String
    public let c2hTopic: String
    public let h2cTopic: String
    private let outerAeadKeyData: Data

    private let stateLock = NSLock()
    private var activeBrokers: [MqttBrokerConnection] = []
    private var hostStreams: [Int64: RendezvousStream] = [:]
    private var hostStreamListener: (@Sendable (RendezvousStream) -> Void)?
    private var clientStream: RendezvousStream?
    private var closed = false
    private var brokerConnectionsStarted = false

    private let firstBrokerReadySem = DispatchSemaphore(value: 0)
    private var firstBrokerSignaled = false
    private let clientSynAckSem = DispatchSemaphore(value: 0)
    private var clientSynAckSignaled = false

    public init(
        sessionId: String,
        inviteSecret: Data,
        isHostRole: Bool,
        customBrokers: [BrokerEndpoint]? = nil
    ) throws {
        let trimmedSession = sessionId.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmedSession.isEmpty else {
            throw InviteTokenError.invalidSessionId
        }
        guard inviteSecret.count >= CryptoEngine.inviteSecretBytes else {
            throw CryptoEngineError.invalidInviteSecret
        }

        self.sessionId = trimmedSession
        self.isHostRole = isHostRole
        if let customBrokers, !customBrokers.isEmpty {
            self.brokerEndpoints = customBrokers
        } else {
            self.brokerEndpoints = Self.defaultPublicBrokers
        }

        let salt = CryptoEngine.sha256(Data(("PIGEON_RV_SALT_V1:" + trimmedSession).utf8))
        let prk = CryptoEngine.hkdfExtract(salt: salt, ikm: inviteSecret)
        let topicBytes = try CryptoEngine.hkdfExpand(
            prk: prk,
            info: Data("PIGEON_RV_TOPIC_V1".utf8),
            outputLength: 16
        )
        let keyBytes = try CryptoEngine.hkdfExpand(
            prk: prk,
            info: Data("PIGEON_RV_AEAD_KEY_V1".utf8),
            outputLength: CryptoEngine.aesKeyBytes
        )

        self.blindedTopicRoot = "pgn/v1/" + Self.toHex(topicBytes)
        self.c2hTopic = self.blindedTopicRoot + "/c2h"
        self.h2cTopic = self.blindedTopicRoot + "/h2c"
        self.outerAeadKeyData = keyBytes
    }

    deinit {
        close()
    }

    public var isClosed: Bool {
        stateLock.lock()
        defer { stateLock.unlock() }
        return closed
    }

    public var connectedBrokerCount: Int {
        stateLock.lock()
        defer { stateLock.unlock() }
        return activeBrokers.count
    }

    public func startHost(listener: @escaping @Sendable (RendezvousStream) -> Void) {
        precondition(isHostRole, "Channel not initialized in Host role")
        stateLock.lock()
        self.hostStreamListener = listener
        stateLock.unlock()
        startBrokerConnections(subscribeTopic: c2hTopic)
    }

    public func awaitAtLeastOneBrokerReady(timeoutMs: Int) -> Bool {
        stateLock.lock()
        if firstBrokerSignaled {
            stateLock.unlock()
            return true
        }
        stateLock.unlock()

        let res = firstBrokerReadySem.wait(timeout: .now() + .milliseconds(max(50, timeoutMs)))
        if res == .success {
            // Re-signal so multiple callers can observe readiness
            firstBrokerReadySem.signal()
            return true
        }
        stateLock.lock()
        let ready = firstBrokerSignaled
        stateLock.unlock()
        return ready
    }

    public func connectClientStream(timeoutMs: Int) throws -> RendezvousStream {
        precondition(!isHostRole, "Cannot call connectClientStream in Host role")
        startBrokerConnections(subscribeTopic: h2cTopic)

        var connId: Int64 = 0
        while connId == 0 {
            var reader = BinaryReader(data: CryptoEngine.randomBytes(8))
            connId = (try? reader.readInt64()) ?? 1
        }

        let stream = RendezvousStream(owner: self, clientConnId: connId)
        stateLock.lock()
        self.clientStream = stream
        stateLock.unlock()

        let deadlineMs = PosixSocketHelpers.currentMonotonicMs() + Int64(max(1000, timeoutMs))
        let waitBrokerMs = min(3500, max(800, timeoutMs / 2))
        guard awaitAtLeastOneBrokerReady(timeoutMs: waitBrokerMs) else {
            throw SocketIOError.timeout
        }

        while !isClosed && PosixSocketHelpers.currentMonotonicMs() < deadlineMs {
            publishEnvelope(
                direction: Self.dirClientToHost,
                packetType: Self.pktConnSyn,
                clientConnId: connId,
                packetSeq: 0,
                data: Data()
            )
            let rem = Int(max(50, deadlineMs - PosixSocketHelpers.currentMonotonicMs()))
            let step = min(Self.synRetryIntervalMs, rem)
            if clientSynAckSem.wait(timeout: .now() + .milliseconds(step)) == .success {
                clientSynAckSem.signal()
                return stream
            }
            stateLock.lock()
            let synAcked = clientSynAckSignaled
            stateLock.unlock()
            if synAcked {
                return stream
            }
        }

        throw isClosed ? SocketIOError.closed : SocketIOError.timeout
    }

    public func notifyNetworkChanged() {
        if isClosed { return }
        stateLock.lock()
        let snapshot = activeBrokers
        stateLock.unlock()
        guard !snapshot.isEmpty else { return }

        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            guard let self, !self.isClosed else { return }
            let probeStartNano = DispatchTime.now().uptimeNanoseconds
            for conn in snapshot where !conn.isClosed {
                DispatchQueue.global(qos: .userInitiated).async {
                    conn.sendPingNow()
                }
            }

            let deadlineMs = PosixSocketHelpers.currentMonotonicMs() + 1500
            while !self.isClosed && PosixSocketHelpers.currentMonotonicMs() < deadlineMs {
                let allResolved = snapshot.allSatisfy { conn in
                    conn.isClosed || conn.hasInboundActivitySince(probeStartNano)
                }
                if allResolved { return }
                Thread.sleep(forTimeInterval: 0.1)
            }

            for conn in snapshot where !conn.isClosed && !conn.hasInboundActivitySince(probeStartNano) {
                conn.closeImmediate()
            }
        }
    }

    private func startBrokerConnections(subscribeTopic: String) {
        stateLock.lock()
        if brokerConnectionsStarted || closed {
            stateLock.unlock()
            return
        }
        brokerConnectionsStarted = true
        stateLock.unlock()

        for endpoint in brokerEndpoints {
            DispatchQueue.global(qos: .userInitiated).async { [weak self] in
                self?.connectToBrokerWithFallback(primary: endpoint, subscribeTopic: subscribeTopic)
            }
        }
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            self?.runRetransmitLoop()
        }
    }

    private func markBrokerReadyAndRegister(_ conn: MqttBrokerConnection) {
        stateLock.lock()
        if closed {
            stateLock.unlock()
            conn.closeImmediate()
            return
        }
        activeBrokers.append(conn)
        let shouldSignal = !firstBrokerSignaled
        firstBrokerSignaled = true
        stateLock.unlock()
        if shouldSignal {
            firstBrokerReadySem.signal()
        }
    }

    fileprivate func unregisterBroker(_ conn: MqttBrokerConnection) {
        stateLock.lock()
        activeBrokers.removeAll { $0 === conn }
        stateLock.unlock()
    }

    private func connectToBrokerWithFallback(primary: BrokerEndpoint, subscribeTopic: String) {
        while !isClosed {
            var wasConnected = false
            let conn = MqttBrokerConnection(owner: self, endpoint: primary, subscribeTopic: subscribeTopic)
            if conn.connectAndSubscribe() {
                if isClosed {
                    conn.closeImmediate()
                    return
                }
                wasConnected = true
                markBrokerReadyAndRegister(conn)
                syncUnackedPacketsToBroker(conn)
                conn.runLoops()
            } else if primary.useTls && primary.port == 8883 && !isClosed {
                let fallback = BrokerEndpoint(host: primary.host, port: 1883, useTls: false)
                let fallbackConn = MqttBrokerConnection(owner: self, endpoint: fallback, subscribeTopic: subscribeTopic)
                if fallbackConn.connectAndSubscribe() {
                    if isClosed {
                        fallbackConn.closeImmediate()
                        return
                    }
                    wasConnected = true
                    markBrokerReadyAndRegister(fallbackConn)
                    syncUnackedPacketsToBroker(fallbackConn)
                    fallbackConn.runLoops()
                }
            }

            if isClosed { return }
            Thread.sleep(forTimeInterval: wasConnected ? 0.15 : 1.0)
        }
    }

    private func syncUnackedPacketsToBroker(_ broker: MqttBrokerConnection) {
        guard !isClosed else { return }
        if isHostRole {
            stateLock.lock()
            let streams = Array(hostStreams.values)
            stateLock.unlock()
            for stream in streams {
                stream.republishUnackedPacketsToBroker(broker, maxPackets: 8)
            }
        } else {
            stateLock.lock()
            let stream = clientStream
            let synAcked = clientSynAckSignaled
            stateLock.unlock()
            if let stream {
                if !synAcked {
                    publishEnvelopeToSingleBroker(
                        broker,
                        direction: Self.dirClientToHost,
                        packetType: Self.pktConnSyn,
                        clientConnId: stream.clientConnId,
                        packetSeq: 0,
                        data: Data()
                    )
                }
                stream.republishUnackedPacketsToBroker(broker, maxPackets: 8)
            }
        }
    }

    private func runRetransmitLoop() {
        while !isClosed {
            Thread.sleep(forTimeInterval: Double(Self.retransmitIntervalMs) / 1000.0)
            if isClosed { return }
            let now = PosixSocketHelpers.currentMonotonicMs()
            if isHostRole {
                stateLock.lock()
                let streams = Array(hostStreams.values)
                stateLock.unlock()
                for s in streams {
                    s.checkAndRetransmitTimedOutPackets(nowMs: now)
                }
            } else {
                stateLock.lock()
                let stream = clientStream
                stateLock.unlock()
                stream?.checkAndRetransmitTimedOutPackets(nowMs: now)
            }
        }
    }

    fileprivate func publishEnvelopeToSingleBroker(
        _ broker: MqttBrokerConnection,
        direction: UInt8,
        packetType: UInt8,
        clientConnId: Int64,
        packetSeq: Int64,
        data: Data
    ) {
        guard !isClosed else { return }
        guard let encrypted = try? Self.encryptEnvelope(
            keyData: outerAeadKeyData,
            direction: direction,
            packetType: packetType,
            clientConnId: clientConnId,
            packetSeq: packetSeq,
            data: data
        ) else { return }
        let topic = (direction == Self.dirClientToHost) ? c2hTopic : h2cTopic
        broker.publishAsync(topic: topic, payload: encrypted, isDatagram: packetType == Self.pktDatagram)
    }

    fileprivate func publishEnvelope(
        direction: UInt8,
        packetType: UInt8,
        clientConnId: Int64,
        packetSeq: Int64,
        data: Data
    ) {
        guard !isClosed else { return }
        guard let encrypted = try? Self.encryptEnvelope(
            keyData: outerAeadKeyData,
            direction: direction,
            packetType: packetType,
            clientConnId: clientConnId,
            packetSeq: packetSeq,
            data: data
        ) else { return }
        let topic = (direction == Self.dirClientToHost) ? c2hTopic : h2cTopic
        let isDatagram = (packetType == Self.pktDatagram)
        stateLock.lock()
        let brokers = activeBrokers
        stateLock.unlock()
        for broker in brokers {
            broker.publishAsync(topic: topic, payload: encrypted, isDatagram: isDatagram)
        }
    }

    fileprivate func onInboundMqttPayload(_ payload: Data) {
        guard !isClosed, payload.count >= 1 + CryptoEngine.gcmNonceBytes + CryptoEngine.gcmTagBytes + 21 else {
            return
        }
        let expectedDir = isHostRole ? Self.dirClientToHost : Self.dirHostToClient
        guard let pkt = try? Self.decryptEnvelope(
            keyData: outerAeadKeyData,
            expectedDirection: expectedDir,
            wire: payload
        ) else {
            return
        }

        if isHostRole {
            handleHostInboundPacket(pkt)
        } else {
            handleClientInboundPacket(pkt)
        }
    }

    private func getOrCreateHostStream(connId: Int64) -> (RendezvousStream, Bool, (@Sendable (RendezvousStream) -> Void)?) {
        stateLock.lock()
        defer { stateLock.unlock() }
        if let existing = hostStreams[connId] {
            return (existing, false, nil)
        }
        let created = RendezvousStream(owner: self, clientConnId: connId)
        hostStreams[connId] = created
        return (created, true, hostStreamListener)
    }

    private func handleHostInboundPacket(_ pkt: EnvelopePacket) {
        let connId = pkt.clientConnId
        guard connId != 0 else { return }

        switch pkt.packetType {
        case Self.pktConnSyn:
            let (stream, isNew, listener) = getOrCreateHostStream(connId: connId)
            publishEnvelope(
                direction: Self.dirHostToClient,
                packetType: Self.pktConnSynAck,
                clientConnId: connId,
                packetSeq: 0,
                data: Data()
            )
            if let cachedFirst = stream.cachedInitialOutboundData {
                publishEnvelope(
                    direction: Self.dirHostToClient,
                    packetType: Self.pktData,
                    clientConnId: connId,
                    packetSeq: 1,
                    data: cachedFirst
                )
            }
            if isNew, let listener {
                DispatchQueue.global(qos: .userInitiated).async {
                    listener(stream)
                }
            }

        case Self.pktData:
            let (stream, isNew, listener) = getOrCreateHostStream(connId: connId)
            stream.onInboundData(seq: pkt.packetSeq, data: pkt.data)
            if isNew, let listener {
                DispatchQueue.global(qos: .userInitiated).async {
                    listener(stream)
                }
            }

        case Self.pktFin:
            stateLock.lock()
            let stream = hostStreams[connId]
            stateLock.unlock()
            stream?.onInboundFin(finSeq: pkt.packetSeq)

        case Self.pktAck:
            stateLock.lock()
            let stream = hostStreams[connId]
            stateLock.unlock()
            stream?.onInboundAck(ackNextSeq: pkt.packetSeq, ackData: pkt.data)

        case Self.pktDatagram:
            let (stream, isNew, listener) = getOrCreateHostStream(connId: connId)
            stream.onInboundDatagram(dgramSeq: pkt.packetSeq, data: pkt.data)
            if isNew, let listener {
                DispatchQueue.global(qos: .userInitiated).async {
                    listener(stream)
                }
            }

        default:
            break
        }
    }

    private func markClientSynAckReceived() {
        stateLock.lock()
        let shouldSignal = !clientSynAckSignaled
        clientSynAckSignaled = true
        stateLock.unlock()
        if shouldSignal {
            clientSynAckSem.signal()
        }
    }

    private func handleClientInboundPacket(_ pkt: EnvelopePacket) {
        stateLock.lock()
        let stream = clientStream
        stateLock.unlock()
        guard let stream, pkt.clientConnId == stream.clientConnId else { return }

        switch pkt.packetType {
        case Self.pktConnSynAck:
            markClientSynAckReceived()
        case Self.pktData:
            markClientSynAckReceived()
            stream.onInboundData(seq: pkt.packetSeq, data: pkt.data)
        case Self.pktFin:
            markClientSynAckReceived()
            stream.onInboundFin(finSeq: pkt.packetSeq)
        case Self.pktAck:
            markClientSynAckReceived()
            stream.onInboundAck(ackNextSeq: pkt.packetSeq, ackData: pkt.data)
        case Self.pktDatagram:
            markClientSynAckReceived()
            stream.onInboundDatagram(dgramSeq: pkt.packetSeq, data: pkt.data)
        default:
            break
        }
    }

    public func close() {
        stateLock.lock()
        if closed {
            stateLock.unlock()
            return
        }
        closed = true
        let cStream = clientStream
        let hStreams = Array(hostStreams.values)
        hostStreams.removeAll()
        let brokers = activeBrokers
        activeBrokers.removeAll()
        stateLock.unlock()

        cStream?.close()
        for s in hStreams {
            s.close()
        }
        for b in brokers {
            b.closeGracefully()
        }
        firstBrokerReadySem.signal()
        clientSynAckSem.signal()
    }

    // MARK: - Outer Envelope AEAD

    public struct EnvelopePacket: Equatable, Sendable {
        public let packetType: UInt8
        public let clientConnId: Int64
        public let packetSeq: Int64
        public let data: Data
    }

    public static func encryptEnvelope(
        keyData: Data,
        direction: UInt8,
        packetType: UInt8,
        clientConnId: Int64,
        packetSeq: Int64,
        data: Data
    ) throws -> Data {
        guard data.count <= maxEnvelopeDataBytes else {
            throw CryptoEngineError.authenticationFailed
        }

        var innerWriter = BinaryWriter(capacity: 21 + data.count)
        innerWriter.writeByte(packetType)
        innerWriter.writeInt64(clientConnId)
        innerWriter.writeInt64(packetSeq)
        innerWriter.writeInt32(Int32(data.count))
        innerWriter.writeBytes(data)

        let nonceData = CryptoEngine.randomBytes(CryptoEngine.gcmNonceBytes)
        let aad = Data([envelopeMagic, direction])

        do {
            let nonce = try AES.GCM.Nonce(data: nonceData)
            let sealed = try AES.GCM.seal(
                innerWriter.data,
                using: SymmetricKey(data: keyData),
                nonce: nonce,
                authenticating: aad
            )
            var wire = Data(capacity: 1 + CryptoEngine.gcmNonceBytes + sealed.ciphertext.count + CryptoEngine.gcmTagBytes)
            wire.append(envelopeMagic)
            wire.append(nonceData)
            wire.append(sealed.ciphertext)
            wire.append(sealed.tag)
            return wire
        } catch {
            throw CryptoEngineError.authenticationFailed
        }
    }

    public static func decryptEnvelope(
        keyData: Data,
        expectedDirection: UInt8,
        wire: Data
    ) throws -> EnvelopePacket {
        let minWireLen = 1 + CryptoEngine.gcmNonceBytes + CryptoEngine.gcmTagBytes + 21
        guard wire.count >= minWireLen, wire[wire.startIndex] == envelopeMagic else {
            throw CryptoEngineError.authenticationFailed
        }

        let nonceStart = wire.startIndex + 1
        let nonceEnd = nonceStart + CryptoEngine.gcmNonceBytes
        let nonceData = wire[nonceStart..<nonceEnd]
        let cipherAndTag = wire[nonceEnd..<wire.endIndex]
        let bodyLen = cipherAndTag.count - CryptoEngine.gcmTagBytes
        let ciphertext = cipherAndTag.prefix(bodyLen)
        let tag = cipherAndTag.suffix(CryptoEngine.gcmTagBytes)
        let aad = Data([envelopeMagic, expectedDirection])

        let inner: Data
        do {
            let nonce = try AES.GCM.Nonce(data: nonceData)
            let box = try AES.GCM.SealedBox(nonce: nonce, ciphertext: ciphertext, tag: tag)
            inner = try AES.GCM.open(box, using: SymmetricKey(data: keyData), authenticating: aad)
        } catch {
            throw CryptoEngineError.authenticationFailed
        }

        guard inner.count >= 21 else {
            throw CryptoEngineError.authenticationFailed
        }
        var reader = BinaryReader(data: inner)
        let packetType = try reader.readUInt8()
        let clientConnId = try reader.readInt64()
        let packetSeq = try reader.readInt64()
        let dataLen = Int(try reader.readInt32())
        guard dataLen >= 0, dataLen <= maxEnvelopeDataBytes, 21 + dataLen == inner.count else {
            throw CryptoEngineError.authenticationFailed
        }
        let payload = try reader.readBytes(count: dataLen)
        return EnvelopePacket(
            packetType: packetType,
            clientConnId: clientConnId,
            packetSeq: packetSeq,
            data: payload
        )
    }

    // MARK: - MQTT v3.1.1 Remaining Length Codec

    public static func encodeRemainingLength(_ length: Int) -> [UInt8] {
        var val = max(0, length)
        var out = [UInt8]()
        repeat {
            var encodedByte = UInt8(val % 128)
            val /= 128
            if val > 0 {
                encodedByte |= 128
            }
            out.append(encodedByte)
        } while val > 0
        return out
    }

    public static func readRemainingLength(from stream: ByteStreamTransport) throws -> Int {
        var multiplier = 1
        var value = 0
        while true {
            let encodedByte = Int(try stream.readByte())
            value += (encodedByte & 127) * multiplier
            multiplier *= 128
            if multiplier > 128 * 128 * 128 {
                throw SocketIOError.invalidEndpoint("Malformed MQTT remaining length")
            }
            if (encodedByte & 128) == 0 {
                break
            }
        }
        return value
    }

    private static func toHex(_ data: Data) -> String {
        data.map { String(format: "%02x", $0) }.joined()
    }

    // MARK: - Virtual Rendezvous Byte Stream

    public final class RendezvousStream: ByteStreamTransport, @unchecked Sendable {
        private struct OutboundEntry {
            let payload: Data
            var lastSentMs: Int64
        }

        private weak var owner: ServerlessRendezvousChannel?
        public let clientConnId: Int64
        public var remoteLabel: String {
            "RendezvousPeer#\(String(UInt64(bitPattern: clientConnId), radix: 16))"
        }
        public var directPeerHost: String? { nil }

        private let inboundLock = NSLock()
        private let inboundSem = DispatchSemaphore(value: 0)
        private var inboundByteBuffer = Data()
        private var nextExpectedInboundSeq: Int64 = 1
        private var pendingFinSeq: Int64 = -1
        private var inboundEofDelivered = false
        private var reorderBuffer: [Int64: Data] = [:]
        private var lastAckSentTimeMs: Int64 = 0
        private var lastNackSentTimeMs: Int64 = 0
        private var lastNackSentForSeq: Int64 = -1
        private var _readTimeoutMs: Int = 8000

        private let outboundLock = NSLock()
        private var outboundWriteBuffer = Data()
        private var outboundSeq: Int64 = 0
        private var outboundCache: [Int64: OutboundEntry] = [:]
        fileprivate private(set) var cachedInitialOutboundData: Data?
        private var _streamClosed = false

        private let datagramLock = NSLock()
        private var outboundDatagramSeq: Int64 = 0
        private let inboundDatagramWindow = CryptoEngine.ReplayWindow()
        private var earlyDatagramQueue: [Data] = []
        private var datagramListener: (@Sendable (Data) -> Void)?

        fileprivate init(owner: ServerlessRendezvousChannel, clientConnId: Int64) {
            self.owner = owner
            self.clientConnId = clientConnId
        }

        public var isClosed: Bool {
            outboundLock.lock()
            defer { outboundLock.unlock() }
            return _streamClosed
        }

        public var readTimeoutMs: Int {
            get {
                inboundLock.lock()
                defer { inboundLock.unlock() }
                return _readTimeoutMs
            }
            set {
                inboundLock.lock()
                defer { inboundLock.unlock() }
                _readTimeoutMs = max(0, newValue)
            }
        }

        public func setDatagramListener(_ listener: (@Sendable (Data) -> Void)?) {
            datagramLock.lock()
            self.datagramListener = listener
            let pending = listener != nil ? earlyDatagramQueue : []
            if listener != nil {
                earlyDatagramQueue.removeAll()
            }
            datagramLock.unlock()

            if let listener {
                for pkt in pending {
                    listener(pkt)
                }
            }
        }

        public func sendDatagram(_ payload: Data) {
            guard !payload.isEmpty, !isClosed, let owner, !owner.isClosed else { return }
            datagramLock.lock()
            outboundDatagramSeq += 1
            let seq = outboundDatagramSeq
            datagramLock.unlock()

            let dir = owner.isHostRole ? ServerlessRendezvousChannel.dirHostToClient : ServerlessRendezvousChannel.dirClientToHost
            owner.publishEnvelope(
                direction: dir,
                packetType: ServerlessRendezvousChannel.pktDatagram,
                clientConnId: clientConnId,
                packetSeq: seq,
                data: payload
            )
        }

        fileprivate func onInboundDatagram(dgramSeq: Int64, data: Data) {
            guard !isClosed, !data.isEmpty, dgramSeq > 0 else { return }
            guard inboundDatagramWindow.checkAndAccept(dgramSeq) else { return }

            datagramLock.lock()
            let listener = datagramListener
            if listener == nil {
                if earlyDatagramQueue.count >= 32 {
                    earlyDatagramQueue.removeFirst()
                }
                earlyDatagramQueue.append(data)
            }
            datagramLock.unlock()

            listener?(data)
        }

        fileprivate func onInboundData(seq: Int64, data: Data) {
            guard !isClosed, seq > 0 else { return }
            var ackSeqToSend: Int64 = -1
            var ackFlagToSend: UInt8 = ServerlessRendezvousChannel.ackFlagNormal
            var signaledNewData = false

            inboundLock.lock()
            if inboundEofDelivered {
                inboundLock.unlock()
                return
            }
            let now = PosixSocketHelpers.currentMonotonicMs()
            if seq < nextExpectedInboundSeq {
                if (now - lastAckSentTimeMs) >= 60 {
                    lastAckSentTimeMs = now
                    ackSeqToSend = nextExpectedInboundSeq
                    ackFlagToSend = reorderBuffer.isEmpty
                        ? ServerlessRendezvousChannel.ackFlagNormal
                        : ServerlessRendezvousChannel.ackFlagNack
                }
            } else if seq == nextExpectedInboundSeq {
                if !data.isEmpty {
                    inboundByteBuffer.append(data)
                    signaledNewData = true
                }
                nextExpectedInboundSeq += 1
                while let buffered = reorderBuffer.removeValue(forKey: nextExpectedInboundSeq) {
                    if !buffered.isEmpty {
                        inboundByteBuffer.append(buffered)
                        signaledNewData = true
                    }
                    nextExpectedInboundSeq += 1
                }
                if checkPendingFinLocked() {
                    signaledNewData = true
                }
                lastAckSentTimeMs = now
                ackSeqToSend = nextExpectedInboundSeq
                ackFlagToSend = reorderBuffer.isEmpty
                    ? ServerlessRendezvousChannel.ackFlagNormal
                    : ServerlessRendezvousChannel.ackFlagNack
            } else {
                if reorderBuffer[seq] == nil && reorderBuffer.count < ServerlessRendezvousChannel.maxReorderBufferPackets {
                    reorderBuffer[seq] = data
                }
                if lastNackSentForSeq != nextExpectedInboundSeq || (now - lastNackSentTimeMs) >= 45 {
                    lastNackSentForSeq = nextExpectedInboundSeq
                    lastNackSentTimeMs = now
                    ackSeqToSend = nextExpectedInboundSeq
                    ackFlagToSend = ServerlessRendezvousChannel.ackFlagNack
                }
            }
            inboundLock.unlock()

            if signaledNewData {
                inboundSem.signal()
            }
            if ackSeqToSend > 0, let owner {
                let dir = owner.isHostRole
                    ? ServerlessRendezvousChannel.dirHostToClient
                    : ServerlessRendezvousChannel.dirClientToHost
                owner.publishEnvelope(
                    direction: dir,
                    packetType: ServerlessRendezvousChannel.pktAck,
                    clientConnId: clientConnId,
                    packetSeq: ackSeqToSend,
                    data: Data([ackFlagToSend])
                )
            }
        }

        fileprivate func onInboundAck(ackNextSeq: Int64, ackData: Data) {
            guard !isClosed, ackNextSeq > 0, let owner else { return }
            let isNack = (!ackData.isEmpty && ackData[ackData.startIndex] == ServerlessRendezvousChannel.ackFlagNack)
            var toResend: [(Int64, Data)] = []

            outboundLock.lock()
            if ackNextSeq > 1 {
                outboundCache = outboundCache.filter { $0.key >= ackNextSeq }
            }
            if isNack && !outboundCache.isEmpty {
                let now = PosixSocketHelpers.currentMonotonicMs()
                let sortedKeys = outboundCache.keys.filter { $0 >= ackNextSeq }.sorted()
                var count = 0
                for k in sortedKeys {
                    guard var item = outboundCache[k] else { continue }
                    if (now - item.lastSentMs) >= 25 || count == 0 {
                        item.lastSentMs = now
                        outboundCache[k] = item
                        toResend.append((k, item.payload))
                    }
                    count += 1
                    if count >= 4 { break }
                }
            }
            outboundLock.unlock()

            if !toResend.isEmpty {
                let dir = owner.isHostRole
                    ? ServerlessRendezvousChannel.dirHostToClient
                    : ServerlessRendezvousChannel.dirClientToHost
                for (seq, payload) in toResend {
                    owner.publishEnvelope(
                        direction: dir,
                        packetType: ServerlessRendezvousChannel.pktData,
                        clientConnId: clientConnId,
                        packetSeq: seq,
                        data: payload
                    )
                }
            }
        }

        fileprivate func checkAndRetransmitTimedOutPackets(nowMs: Int64) {
            guard !isClosed, let owner else { return }
            var toResend: [(Int64, Data)] = []

            outboundLock.lock()
            if !outboundCache.isEmpty {
                let sortedKeys = outboundCache.keys.sorted()
                for k in sortedKeys {
                    guard var item = outboundCache[k] else { continue }
                    if (nowMs - item.lastSentMs) >= 240 {
                        item.lastSentMs = nowMs
                        outboundCache[k] = item
                        toResend.append((k, item.payload))
                        if toResend.count >= 3 { break }
                    }
                }
            }
            outboundLock.unlock()

            guard !toResend.isEmpty else { return }
            let dir = owner.isHostRole
                ? ServerlessRendezvousChannel.dirHostToClient
                : ServerlessRendezvousChannel.dirClientToHost
            for (seq, payload) in toResend {
                owner.publishEnvelope(
                    direction: dir,
                    packetType: ServerlessRendezvousChannel.pktData,
                    clientConnId: clientConnId,
                    packetSeq: seq,
                    data: payload
                )
            }
        }

        fileprivate func republishUnackedPacketsToBroker(_ broker: MqttBrokerConnection, maxPackets: Int) {
            guard !isClosed, let owner else { return }
            outboundLock.lock()
            let sorted = outboundCache.keys.sorted().prefix(maxPackets).compactMap { k in
                outboundCache[k].map { (k, $0.payload) }
            }
            outboundLock.unlock()

            let dir = owner.isHostRole
                ? ServerlessRendezvousChannel.dirHostToClient
                : ServerlessRendezvousChannel.dirClientToHost
            for (seq, payload) in sorted {
                owner.publishEnvelopeToSingleBroker(
                    broker,
                    direction: dir,
                    packetType: ServerlessRendezvousChannel.pktData,
                    clientConnId: clientConnId,
                    packetSeq: seq,
                    data: payload
                )
            }
        }

        fileprivate func onInboundFin(finSeq: Int64) {
            var signaled = false
            inboundLock.lock()
            if !inboundEofDelivered {
                if finSeq <= 0 || finSeq <= nextExpectedInboundSeq {
                    inboundEofDelivered = true
                    signaled = true
                } else {
                    pendingFinSeq = finSeq
                    signaled = checkPendingFinLocked()
                }
            }
            inboundLock.unlock()
            if signaled {
                inboundSem.signal()
            }
        }

        private func checkPendingFinLocked() -> Bool {
            if !inboundEofDelivered && pendingFinSeq > 0 && nextExpectedInboundSeq >= pendingFinSeq {
                inboundEofDelivered = true
                return true
            }
            return false
        }

        public func readByte() throws -> UInt8 {
            let d = try readFully(count: 1)
            return d[d.startIndex]
        }

        public func readFully(count: Int) throws -> Data {
            guard count > 0 else { return Data() }
            let startMs = PosixSocketHelpers.currentMonotonicMs()

            while true {
                inboundLock.lock()
                if inboundByteBuffer.count >= count {
                    let chunk = Data(inboundByteBuffer.prefix(count))
                    inboundByteBuffer.removeFirst(count)
                    inboundLock.unlock()
                    return chunk
                }
                if inboundEofDelivered || isClosed {
                    inboundLock.unlock()
                    throw SocketIOError.eof
                }
                let timeout = _readTimeoutMs
                inboundLock.unlock()

                if timeout > 0 {
                    let elapsed = Int(PosixSocketHelpers.currentMonotonicMs() - startMs)
                    let rem = timeout - elapsed
                    if rem <= 0 {
                        throw SocketIOError.timeout
                    }
                    _ = inboundSem.wait(timeout: .now() + .milliseconds(min(150, rem)))
                } else {
                    _ = inboundSem.wait(timeout: .now() + .milliseconds(150))
                }
            }
        }

        public func writeAll(_ data: Data) throws {
            guard !data.isEmpty else { return }
            var toPublish: [(Int64, Data)] = []

            outboundLock.lock()
            if _streamClosed {
                outboundLock.unlock()
                throw SocketIOError.closed
            }
            var offset = data.startIndex
            while offset < data.endIndex {
                let space = ServerlessRendezvousChannel.streamWriteChunkBytes - outboundWriteBuffer.count
                let take = min(space, data.endIndex - offset)
                outboundWriteBuffer.append(data[offset..<(offset + take)])
                offset += take
                if outboundWriteBuffer.count >= ServerlessRendezvousChannel.streamWriteChunkBytes {
                    if let flushed = popFlushPayloadLocked() {
                        toPublish.append(flushed)
                    }
                }
            }
            outboundLock.unlock()

            publishFlushedItems(toPublish)
        }

        public func flush() throws {
            var flushedItem: (Int64, Data)?
            outboundLock.lock()
            if !_streamClosed {
                flushedItem = popFlushPayloadLocked()
            }
            outboundLock.unlock()

            if let flushedItem {
                publishFlushedItems([flushedItem])
            }
        }

        private func popFlushPayloadLocked() -> (Int64, Data)? {
            guard !outboundWriteBuffer.isEmpty else { return nil }
            let payload = outboundWriteBuffer
            outboundWriteBuffer.removeAll(keepingCapacity: true)

            outboundSeq += 1
            let seq = outboundSeq
            if seq == 1 && (owner?.isHostRole == true) {
                cachedInitialOutboundData = payload
            }
            outboundCache[seq] = OutboundEntry(payload: payload, lastSentMs: PosixSocketHelpers.currentMonotonicMs())
            while outboundCache.count > ServerlessRendezvousChannel.maxOutboundCachePackets {
                if let minKey = outboundCache.keys.min() {
                    outboundCache.removeValue(forKey: minKey)
                } else {
                    break
                }
            }
            return (seq, payload)
        }

        private func publishFlushedItems(_ items: [(Int64, Data)]) {
            guard !items.isEmpty, let owner else { return }
            let dir = owner.isHostRole
                ? ServerlessRendezvousChannel.dirHostToClient
                : ServerlessRendezvousChannel.dirClientToHost
            for (seq, payload) in items {
                owner.publishEnvelope(
                    direction: dir,
                    packetType: ServerlessRendezvousChannel.pktData,
                    clientConnId: clientConnId,
                    packetSeq: seq,
                    data: payload
                )
            }
        }

        public func close() {
            var flushedBeforeFin: (Int64, Data)?
            var finSeq: Int64 = 0

            outboundLock.lock()
            if _streamClosed {
                outboundLock.unlock()
                return
            }
            flushedBeforeFin = popFlushPayloadLocked()
            _streamClosed = true
            outboundCache.removeAll()
            outboundSeq += 1
            finSeq = outboundSeq
            outboundLock.unlock()

            datagramLock.lock()
            earlyDatagramQueue.removeAll()
            datagramLock.unlock()

            if let flushedBeforeFin {
                publishFlushedItems([flushedBeforeFin])
            }

            if let owner, !owner.isClosed {
                let dir = owner.isHostRole
                    ? ServerlessRendezvousChannel.dirHostToClient
                    : ServerlessRendezvousChannel.dirClientToHost
                owner.publishEnvelope(
                    direction: dir,
                    packetType: ServerlessRendezvousChannel.pktFin,
                    clientConnId: clientConnId,
                    packetSeq: finSeq,
                    data: Data()
                )
            }

            inboundLock.lock()
            inboundEofDelivered = true
            inboundLock.unlock()
            inboundSem.signal()
        }
    }

    // MARK: - Minimal Non-Blocking MQTT v3.1.1 Broker Connection

    fileprivate final class MqttBrokerConnection: @unchecked Sendable {
        private weak var owner: ServerlessRendezvousChannel?
        private let endpoint: BrokerEndpoint
        private let subscribeTopic: String

        private let writeLock = NSLock()
        private let queueLock = NSLock()
        private var reliablePublishQueue: [Data] = []
        private var datagramPublishQueue: [Data] = []
        private let publishSem = DispatchSemaphore(value: 0)

        private let stateLock = NSLock()
        private var closed = false
        private var lastInboundActivityNano: UInt64 = DispatchTime.now().uptimeNanoseconds
        private var transport: ByteStreamTransport?

        init(owner: ServerlessRendezvousChannel, endpoint: BrokerEndpoint, subscribeTopic: String) {
            self.owner = owner
            self.endpoint = endpoint
            self.subscribeTopic = subscribeTopic
        }

        var isClosed: Bool {
            stateLock.lock()
            defer { stateLock.unlock() }
            return closed
        }

        func hasInboundActivitySince(_ nano: UInt64) -> Bool {
            stateLock.lock()
            defer { stateLock.unlock() }
            return lastInboundActivityNano >= nano
        }

        private func touchInboundActivity() {
            stateLock.lock()
            lastInboundActivityNano = DispatchTime.now().uptimeNanoseconds
            stateLock.unlock()
        }

        func connectAndSubscribe() -> Bool {
            do {
                let stream: ByteStreamTransport
                if endpoint.useTls {
                    stream = try NWConnectionTlsStream.connectTLS(
                        host: endpoint.host,
                        port: endpoint.port,
                        timeoutMs: ServerlessRendezvousChannel.brokerConnectTimeoutMs,
                        testPsk: endpoint.testTlsPsk
                    )
                } else {
                    stream = try PosixTcpStream.connect(
                        host: endpoint.host,
                        port: endpoint.port,
                        timeoutMs: ServerlessRendezvousChannel.brokerConnectTimeoutMs
                    )
                }
                stream.readTimeoutMs = ServerlessRendezvousChannel.brokerConnectTimeoutMs

                stateLock.lock()
                if closed {
                    stateLock.unlock()
                    stream.close()
                    return false
                }
                self.transport = stream
                stateLock.unlock()

                let clientId = "pgn-" + ServerlessRendezvousChannel.toHex(CryptoEngine.randomBytes(6))
                try sendMqttConnect(stream: stream, clientId: clientId)

                // Read CONNACK (0x20)
                let connAckHeader = try stream.readByte()
                let connAckLen = try ServerlessRendezvousChannel.readRemainingLength(from: stream)
                guard (connAckHeader & 0xF0) == 0x20, connAckLen >= 2 else {
                    closeImmediate()
                    return false
                }
                let connAckBody = try stream.readFully(count: connAckLen)
                guard connAckBody[connAckBody.startIndex + 1] == 0x00 else {
                    closeImmediate()
                    return false
                }

                // Send SUBSCRIBE (0x82)
                try sendMqttSubscribe(stream: stream, packetId: 1, topicFilter: subscribeTopic)

                // Wait for SUBACK (0x90)
                let subDeadline = PosixSocketHelpers.currentMonotonicMs() + Int64(ServerlessRendezvousChannel.brokerConnectTimeoutMs)
                var subAcked = false
                while PosixSocketHelpers.currentMonotonicMs() < subDeadline && !isClosed {
                    let hdr = try stream.readByte()
                    let remLen = try ServerlessRendezvousChannel.readRemainingLength(from: stream)
                    let body = try stream.readFully(count: remLen)
                    let pktType = hdr & 0xF0
                    if pktType == 0x90 {
                        if remLen >= 3 && body[body.startIndex + 2] != 0x80 {
                            subAcked = true
                            break
                        } else {
                            closeImmediate()
                            return false
                        }
                    } else if pktType == 0x30 {
                        handleMqttPublishPacket(stream: stream, hdr: hdr, body: body)
                    }
                }

                guard subAcked else {
                    closeImmediate()
                    return false
                }

                stream.readTimeoutMs = 45_000
                touchInboundActivity()
                return true
            } catch {
                closeImmediate()
                return false
            }
        }

        func sendPingNow() {
            guard !isClosed, let owner, !owner.isClosed else { return }
            // Non-blocking lock attempt: if writeLoop is stalled on a frozen socket buffer,
            // return immediately so notifyNetworkChanged() can force-close the dead socket after 1.5s!
            guard writeLock.try() else { return }
            defer { writeLock.unlock() }

            stateLock.lock()
            let stream = transport
            let alreadyClosed = closed
            stateLock.unlock()
            guard !alreadyClosed, let stream else { return }

            do {
                try stream.writeAll(Data([0xC0, 0x00]))
                try stream.flush()
            } catch {
                closeImmediate()
            }
        }

        func runLoops() {
            touchInboundActivity()
            DispatchQueue.global(qos: .userInitiated).async { [weak self] in
                self?.runWriteLoop()
            }
            DispatchQueue.global(qos: .utility).async { [weak self] in
                self?.runPingLoop()
            }
            runReadLoop()
        }

        private func dequeueNextFrame() -> Data? {
            queueLock.lock()
            defer { queueLock.unlock() }
            if !reliablePublishQueue.isEmpty {
                return reliablePublishQueue.removeFirst()
            }
            if !datagramPublishQueue.isEmpty {
                return datagramPublishQueue.removeFirst()
            }
            return nil
        }

        private func runWriteLoop() {
            while !isClosed && (owner?.isClosed == false) {
                _ = publishSem.wait(timeout: .now() + .milliseconds(500))
                if isClosed || (owner?.isClosed ?? true) { break }

                while !isClosed && (owner?.isClosed == false) {
                    guard let first = dequeueNextFrame() else { break }
                    var combined = first
                    var batched = 0
                    while batched < 8, let extra = dequeueNextFrame() {
                        combined.append(extra)
                        batched += 1
                    }

                    writeLock.lock()
                    stateLock.lock()
                    let stream = transport
                    let alreadyClosed = closed
                    stateLock.unlock()

                    if alreadyClosed || stream == nil {
                        writeLock.unlock()
                        return
                    }
                    do {
                        try stream?.writeAll(combined)
                        try stream?.flush()
                        writeLock.unlock()
                    } catch {
                        writeLock.unlock()
                        closeImmediate()
                        return
                    }
                }
            }
        }

        private func runReadLoop() {
            defer {
                owner?.unregisterBroker(self)
                closeImmediate()
            }
            stateLock.lock()
            guard let stream = transport else {
                stateLock.unlock()
                return
            }
            stateLock.unlock()

            do {
                while !isClosed && (owner?.isClosed == false) {
                    let hdr = try stream.readByte()
                    let remLen = try ServerlessRendezvousChannel.readRemainingLength(from: stream)
                    if remLen < 0 || remLen > 512 * 1024 { break }
                    let body = try stream.readFully(count: remLen)
                    touchInboundActivity()

                    if (hdr & 0xF0) == 0x30 {
                        handleMqttPublishPacket(stream: stream, hdr: hdr, body: body)
                    }
                }
            } catch {
                // Socket closed or timed out
            }
        }

        private func handleMqttPublishPacket(stream: ByteStreamTransport, hdr: UInt8, body: Data) {
            let qos = (hdr >> 1) & 0x03
            var reader = BinaryReader(data: body)
            guard let topicLenU16 = try? reader.readUInt16() else { return }
            let topicLen = Int(topicLenU16)
            guard topicLen >= 0, 2 + topicLen <= body.count else { return }
            _ = try? reader.readBytes(count: topicLen)

            if qos == 1 || qos == 2 {
                guard let pktId = try? reader.readUInt16() else { return }
                if qos == 1 {
                    sendMqttPubAck(stream: stream, packetId: pktId)
                }
            }

            let rem = reader.remainingByteCount
            if rem > 0, let payload = try? reader.readBytes(count: rem) {
                owner?.onInboundMqttPayload(payload)
            }
        }

        private func runPingLoop() {
            while !isClosed && (owner?.isClosed == false) {
                Thread.sleep(forTimeInterval: 15.0)
                if isClosed || (owner?.isClosed ?? true) { break }
                guard writeLock.try() else { continue }
                stateLock.lock()
                let stream = transport
                let alreadyClosed = closed
                stateLock.unlock()
                if alreadyClosed || stream == nil {
                    writeLock.unlock()
                    break
                }
                do {
                    try stream?.writeAll(Data([0xC0, 0x00]))
                    try stream?.flush()
                    writeLock.unlock()
                } catch {
                    writeLock.unlock()
                    closeImmediate()
                    break
                }
            }
        }

        func publishAsync(topic: String, payload: Data, isDatagram: Bool) {
            guard !isClosed, owner?.isClosed == false else { return }
            let topicBytes = Data(topic.utf8)
            let remLen = 2 + topicBytes.count + payload.count
            var writer = BinaryWriter(capacity: 5 + remLen)
            writer.writeByte(0x30) // PUBLISH QoS 0
            writer.writeBytes(ServerlessRendezvousChannel.encodeRemainingLength(remLen))
            writer.writeUInt16(UInt16(topicBytes.count))
            writer.writeBytes(topicBytes)
            writer.writeBytes(payload)
            let wireFrame = writer.data

            queueLock.lock()
            if isDatagram {
                if datagramPublishQueue.count >= 24 {
                    datagramPublishQueue.removeFirst()
                }
                datagramPublishQueue.append(wireFrame)
            } else {
                if reliablePublishQueue.count >= 512 {
                    reliablePublishQueue.removeFirst()
                }
                reliablePublishQueue.append(wireFrame)
            }
            queueLock.unlock()
            publishSem.signal()
        }

        private func sendMqttConnect(stream: ByteStreamTransport, clientId: String) throws {
            let idBytes = Data(clientId.utf8)
            var body = BinaryWriter(capacity: 12 + idBytes.count)
            body.writeUInt16(4)
            body.writeBytes(Data("MQTT".utf8))
            body.writeByte(0x04) // Protocol Level 4 (v3.1.1)
            body.writeByte(0x02) // Clean Session
            body.writeUInt16(30) // Keep Alive 30s
            body.writeUInt16(UInt16(idBytes.count))
            body.writeBytes(idBytes)

            var pkt = BinaryWriter(capacity: 5 + body.data.count)
            pkt.writeByte(0x10)
            pkt.writeBytes(ServerlessRendezvousChannel.encodeRemainingLength(body.data.count))
            pkt.writeBytes(body.data)

            writeLock.lock()
            defer { writeLock.unlock() }
            try stream.writeAll(pkt.data)
            try stream.flush()
        }

        private func sendMqttSubscribe(stream: ByteStreamTransport, packetId: UInt16, topicFilter: String) throws {
            let topicBytes = Data(topicFilter.utf8)
            var body = BinaryWriter(capacity: 5 + topicBytes.count)
            body.writeUInt16(packetId)
            body.writeUInt16(UInt16(topicBytes.count))
            body.writeBytes(topicBytes)
            body.writeByte(0x00) // QoS 0

            var pkt = BinaryWriter(capacity: 5 + body.data.count)
            pkt.writeByte(0x82)
            pkt.writeBytes(ServerlessRendezvousChannel.encodeRemainingLength(body.data.count))
            pkt.writeBytes(body.data)

            writeLock.lock()
            defer { writeLock.unlock() }
            try stream.writeAll(pkt.data)
            try stream.flush()
        }

        private func sendMqttPubAck(stream: ByteStreamTransport, packetId: UInt16) {
            guard writeLock.try() else { return }
            defer { writeLock.unlock() }
            var pkt = BinaryWriter(capacity: 4)
            pkt.writeByte(0x40)
            pkt.writeByte(0x02)
            pkt.writeUInt16(packetId)
            try? stream.writeAll(pkt.data)
            try? stream.flush()
        }

        func closeImmediate() {
            stateLock.lock()
            if closed {
                stateLock.unlock()
                return
            }
            closed = true
            let stream = transport
            transport = nil
            stateLock.unlock()

            owner?.unregisterBroker(self)
            queueLock.lock()
            reliablePublishQueue.removeAll()
            datagramPublishQueue.removeAll()
            queueLock.unlock()
            publishSem.signal()
            stream?.close()
        }

        func closeGracefully() {
            stateLock.lock()
            if closed {
                stateLock.unlock()
                return
            }
            closed = true
            let stream = transport
            transport = nil
            stateLock.unlock()

            owner?.unregisterBroker(self)

            if let stream, !stream.isClosed, writeLock.try() {
                var drained = Data()
                queueLock.lock()
                let takeCount = min(16, reliablePublishQueue.count)
                for i in 0..<takeCount {
                    drained.append(reliablePublishQueue[i])
                }
                reliablePublishQueue.removeAll()
                datagramPublishQueue.removeAll()
                queueLock.unlock()

                if !drained.isEmpty {
                    try? stream.writeAll(drained)
                    try? stream.flush()
                }
                writeLock.unlock()
            } else {
                queueLock.lock()
                reliablePublishQueue.removeAll()
                datagramPublishQueue.removeAll()
                queueLock.unlock()
            }
            publishSem.signal()
            stream?.close()
        }
    }
}
