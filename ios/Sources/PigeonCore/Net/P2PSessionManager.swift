import Foundation

/// Serverless Peer-to-Peer Encrypted Session Manager with 4-Layer Internet & 5G Connectivity.
/// 100% wire-compatible with Android `com.pigeon.voice.net.P2PSessionManager`.
public final class P2PSessionManager: @unchecked Sendable {
    public enum State: String, Sendable, Equatable {
        case idle = "IDLE"
        case hostingWaiting = "HOSTING_WAITING"
        case connecting = "CONNECTING"
        case handshaking = "HANDSHAKING"
        case connectedSecure = "CONNECTED_SECURE"
        case disconnected = "DISCONNECTED"
        case error = "ERROR"
    }

    public protocol SessionListener: AnyObject, Sendable {
        func onStateChanged(newState: State, statusMessage: String)
        func onHandshakeCompleted(peerDisplayName: String, safetyNumber: String)
        func onChatMessageReceived(_ message: ChatMessage)
        func onChatMessageUpdated(_ message: ChatMessage)
        func onEncryptedAudioFrameReceived(sequenceNumber: Int64, adpcmFrame: Data)
        func onPeerMuteChanged(peerMuted: Bool)
        func onLatencyUpdated(rttMs: Int64)
        func onSecurityAlert(_ alertMessage: String)
    }

    // Handshake frames
    private static let frameHelloChallenge: UInt8 = 0x01
    private static let frameAuthResponse: UInt8 = 0x02
    private static let frameAuthConfirm: UInt8 = 0x03
    private static let frameAuthReject: UInt8 = 0x04

    // Post-handshake AES-256-GCM encrypted control frames
    private static let frameCallControl: UInt8 = 0x10
    private static let framePing: UInt8 = 0x11
    private static let framePong: UInt8 = 0x12
    private static let frameUdpCandidates: UInt8 = 0x13
    private static let frameTextMessage: UInt8 = 0x20
    private static let frameMessageAck: UInt8 = 0x21
    private static let frameImageHeader: UInt8 = 0x30
    private static let frameImageChunk: UInt8 = 0x31
    private static let frameImageComplete: UInt8 = 0x32
    private static let frameAudioTcpFallback: UInt8 = 0x40

    // Call control subtypes
    private static let ctrlMuteOff: UInt8 = 0x00
    private static let ctrlMuteOn: UInt8 = 0x01
    private static let ctrlEndCall: UInt8 = 0x02

    // UDP & Datagram magic header bytes
    private static let udpMagic: UInt8 = 0x50 // 'P'
    private static let udpKeepaliveMagic: UInt8 = 0x51 // 'Q'
    private static let datagramMagicAudioBatch: UInt8 = 0x41 // 'A'

    private static let keepaliveFlagPeerUdpReceived: UInt8 = 0x01
    private static let keepaliveFlagBidirectionalLocked: UInt8 = 0x02

    public static let imageChunkSize = 16 * 1024 // 16 KB
    private static let maxFrameSize = 256 * 1024
    private static let handshakeTimeoutMs = 8000
    private static let connectTimeoutMs = 2500
    private static let directTcpHeadstartMs = 200
    private static let rendezvousConnectTimeoutMs = 7500
    private static let udpHealthyWindowMs: Int64 = 2500
    private static let rendezvousAudioBatchIntervalMs: Int64 = 160
    private static let rendezvousAudioMaxBatchFrames = 8

    private struct EncodedAudioFrame {
        let seqNum: Int64
        let ciphertext: Data
    }

    private final class WeakListenerBox {
        weak var listener: (any SessionListener)?
        let strongListener: (any SessionListener)?

        init(_ listener: any SessionListener, retainStrongly: Bool) {
            if retainStrongly {
                self.strongListener = listener
                self.listener = listener
            } else {
                self.strongListener = nil
                self.listener = listener
            }
        }

        var value: (any SessionListener)? {
            strongListener ?? listener
        }
    }

    private let stateLock = NSLock()
    private let tcpWriteLock = NSLock()
    private let handoffLock = NSLock()
    private let rendezvousAudioBatchLock = NSLock()

    private var listenerBoxes: [WeakListenerBox] = []
    private var _chatHistory: [ChatMessage] = []
    private var incomingImages: [String: IncomingImageTransfer] = [:]
    private var _localUdpCandidates: [SocketEndpoint] = []
    private var _peerUdpCandidates: [SocketEndpoint] = []

    private var _isClosed = false
    private var _isSessionLocked = false
    private var outboundControlSeq: Int64 = 0
    private var outboundAudioSeq: Int64 = 0
    private var outboundUdpKeepAliveSeq: Int64 = 0
    private let audioReplayWindow = CryptoEngine.ReplayWindow()
    private let udpKeepAliveReplayWindow = CryptoEngine.ReplayWindow()
    private var _blockedIntruderAttempts: Int = 0

    private var _currentState: State = .idle
    private var _isHostRole = false
    private var _localDisplayName = "Pigeon User"
    private var _peerDisplayName = "Remote Peer"
    private var _activeInviteToken: InviteToken?
    private var _sessionKeys: CryptoEngine.SessionKeys?
    private var lastInboundControlSeq: Int64 = -1
    private var _connectedSinceEpochMs: Int64 = 0
    private var _lastRttMs: Int64 = 0

    private var customStunServers: [SocketEndpoint]?
    private var customRendezvousBrokers: [ServerlessRendezvousChannel.BrokerEndpoint]?
    private var _localStunEndpoint: StunClient.StunEndpoint?
    private var allowProductionStunDiscovery = false

    private var serverSocket: PosixTcpServerSocket?
    private var activeControlTransport: ByteStreamTransport?
    private var hostRendezvousChannel: ServerlessRendezvousChannel?
    private var clientRendezvousChannel: ServerlessRendezvousChannel?
    private var activeRacingTcpHandles: [ObjectIdentifier: PosixTcpStream] = [:]

    private var udpSocket: PosixUdpSocket?
    private var peerUdpEndpoint: SocketEndpoint?
    private var lastUdpReceivedTimestampMs: Int64 = 0
    private var lastUdpAckedByPeerTimestampMs: Int64 = 0
    private var lastImmediateKeepAliveReplyMs: Int64 = 0
    private var lastImmediateKeepAliveFlagsSent: UInt8 = 0
    private var activeStunTxId: Data?
    private var dropInboundUdpForTest = false

    private var pendingRendezvousAudioBatch: [EncodedAudioFrame] = []
    private var lastRendezvousAudioFlushMs: Int64 = 0
    private var rendezvousAudioFlushScheduled = false

    public init() {}

    deinit {
        close()
    }

    // MARK: - Configuration & Inspection

    public func setStunServers(_ servers: [SocketEndpoint]?) {
        stateLock.lock()
        self.customStunServers = servers
        stateLock.unlock()
    }

    public func setRendezvousBrokers(_ brokers: [ServerlessRendezvousChannel.BrokerEndpoint]?) {
        stateLock.lock()
        self.customRendezvousBrokers = brokers
        stateLock.unlock()
    }

    public var localStunEndpoint: StunClient.StunEndpoint? {
        stateLock.lock()
        defer { stateLock.unlock() }
        return _localStunEndpoint
    }

    public var localUdpCandidates: [SocketEndpoint] {
        stateLock.lock()
        defer { stateLock.unlock() }
        return _localUdpCandidates
    }

    public var peerUdpCandidates: [SocketEndpoint] {
        stateLock.lock()
        defer { stateLock.unlock() }
        return _peerUdpCandidates
    }

    public var isUsingRendezvousControl: Bool {
        stateLock.lock()
        defer { stateLock.unlock() }
        return activeControlTransport is ServerlessRendezvousChannel.RendezvousStream
    }

    public var isDirectUdpActive: Bool {
        stateLock.lock()
        let lastRecv = lastUdpReceivedTimestampMs
        let lastAck = lastUdpAckedByPeerTimestampMs
        stateLock.unlock()
        let now = PosixSocketHelpers.currentMonotonicMs()
        return lastRecv > 0 && lastAck > 0
            && (now - lastRecv) < Self.udpHealthyWindowMs
            && (now - lastAck) < Self.udpHealthyWindowMs
    }

    public var currentState: State {
        stateLock.lock()
        defer { stateLock.unlock() }
        return _currentState
    }

    public var isHostRole: Bool {
        stateLock.lock()
        defer { stateLock.unlock() }
        return _isHostRole
    }

    public var isSessionLocked: Bool {
        stateLock.lock()
        defer { stateLock.unlock() }
        return _isSessionLocked
    }

    public var activeInviteToken: InviteToken? {
        stateLock.lock()
        defer { stateLock.unlock() }
        return _activeInviteToken
    }

    public var peerDisplayName: String {
        stateLock.lock()
        defer { stateLock.unlock() }
        return _peerDisplayName
    }

    public var safetyNumber: String {
        stateLock.lock()
        defer { stateLock.unlock() }
        return _sessionKeys?.safetyNumber ?? "---"
    }

    public var connectedSinceEpochMs: Int64 {
        stateLock.lock()
        defer { stateLock.unlock() }
        return _connectedSinceEpochMs
    }

    public var lastRttMs: Int64 {
        stateLock.lock()
        defer { stateLock.unlock() }
        return _lastRttMs
    }

    public var blockedIntruderAttempts: Int {
        stateLock.lock()
        defer { stateLock.unlock() }
        return _blockedIntruderAttempts
    }

    public var chatHistory: [ChatMessage] {
        stateLock.lock()
        defer { stateLock.unlock() }
        return _chatHistory
    }

    public var isClosed: Bool {
        stateLock.lock()
        defer { stateLock.unlock() }
        return _isClosed
    }

    public func addListener(_ listener: any SessionListener, retainStrongly: Bool = true) {
        stateLock.lock()
        listenerBoxes.removeAll { $0.value == nil || $0.value === listener }
        listenerBoxes.append(WeakListenerBox(listener, retainStrongly: retainStrongly))
        stateLock.unlock()
    }

    public func removeListener(_ listener: any SessionListener) {
        stateLock.lock()
        listenerBoxes.removeAll { $0.value == nil || $0.value === listener }
        stateLock.unlock()
    }

    private func currentListeners() -> [any SessionListener] {
        stateLock.lock()
        listenerBoxes.removeAll { $0.value == nil }
        let list = listenerBoxes.compactMap(\.value)
        stateLock.unlock()
        return list
    }

    // MARK: - Test Hooks (Deterministic CGNAT & Firewall Simulation)

    internal func simulateInboundTcpFirewallForTest() {
        stateLock.lock()
        let ss = serverSocket
        stateLock.unlock()
        ss?.close()
    }

    internal func simulateSymmetricCgnatUdpBlockedForTest() {
        stateLock.lock()
        lastUdpReceivedTimestampMs = 0
        lastUdpAckedByPeerTimestampMs = 0
        lastImmediateKeepAliveFlagsSent = 0
        let udp = udpSocket
        stateLock.unlock()
        udp?.close()
    }

    internal func simulateOneWayInboundUdpBlockedForTest(_ blockInboundUdp: Bool) {
        stateLock.lock()
        dropInboundUdpForTest = blockInboundUdp
        if blockInboundUdp {
            lastUdpReceivedTimestampMs = 0
            lastUdpAckedByPeerTimestampMs = 0
            lastImmediateKeepAliveFlagsSent = 0
        }
        stateLock.unlock()
    }

    internal func overrideActiveTokenForExpirationTest(_ token: InviteToken) {
        stateLock.lock()
        _activeInviteToken = token
        stateLock.unlock()
    }

    // MARK: - Mid-Call Wi-Fi <-> 5G Network Handoff

    public func notifyNetworkChangedOrHandoff() {
        if isClosed { return }
        let stateSnapshot = currentState
        if stateSnapshot == .hostingWaiting {
            stateLock.lock()
            let waitingRv = hostRendezvousChannel
            stateLock.unlock()
            waitingRv?.notifyNetworkChanged()
            return
        }
        if stateSnapshot != .connectedSecure { return }
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            guard let self else { return }
            self.handoffLock.lock()
            defer { self.handoffLock.unlock() }

            if self.isClosed || self.currentState != .connectedSecure {
                return
            }

            do {
                let newUdp = try PosixUdpSocket(port: 0)
                self.stateLock.lock()
                if self._isClosed {
                    self.stateLock.unlock()
                    newUdp.close()
                    return
                }
                self.lastUdpReceivedTimestampMs = 0
                self.lastUdpAckedByPeerTimestampMs = 0
                self.lastImmediateKeepAliveFlagsSent = 0
                self._localStunEndpoint = nil
                let oldUdp = self.udpSocket
                self.udpSocket = newUdp
                let activeRv = self.hostRendezvousChannel ?? self.clientRendezvousChannel
                self.stateLock.unlock()

                oldUdp?.close()

                self.populateLocalUdpCandidates(
                    localUdpPort: newUdp.localPort,
                    localUdpPort6: newUdp.localPort6,
                    stunEndpoint: nil,
                    extraAddresses: nil
                )

                DispatchQueue.global(qos: .userInteractive).async { [weak self] in
                    self?.runEncryptedUdpReadLoop()
                }

                self.sendAsyncStunDiscoveryProbes(socket: newUdp)
                activeRv?.notifyNetworkChanged()
                self.sendEncryptedUdpCandidatesFrame()
                self.sendEncryptedUdpHolePunchBurst()
            } catch {
                // Keep existing fallback transport active
            }
        }
    }

    // MARK: - Host Mode

    @discardableResult
    public func startHosting(
        hostDisplayName: String?,
        allowedContactHash: String?,
        overrideAddresses: [String]? = nil
    ) throws -> InviteToken {
        stateLock.lock()
        guard _currentState == .idle else {
            let st = _currentState
            stateLock.unlock()
            throw NSError(
                domain: "P2PSessionManager",
                code: -1,
                userInfo: [NSLocalizedDescriptionKey: "Session already active in state \(st.rawValue)"]
            )
        }
        _isHostRole = true
        let cleanHost = hostDisplayName?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        _localDisplayName = cleanHost.isEmpty ? "Host" : cleanHost
        let configuredStun = customStunServers
        let configuredBrokers = customRendezvousBrokers
        stateLock.unlock()

        let hostKeyPair = CryptoEngine.generateEphemeralKeyPair()
        let inviteSecret = CryptoEngine.randomBytes(CryptoEngine.inviteSecretBytes)
        let sessionId = String(UUID().uuidString.replacingOccurrences(of: "-", with: "").lowercased().prefix(12))

        let ss = try PosixTcpServerSocket(port: 0)
        let udp = try PosixUdpSocket(port: 0)

        stateLock.lock()
        if _isClosed {
            stateLock.unlock()
            ss.close()
            udp.close()
            throw SocketIOError.closed
        }
        self.serverSocket = ss
        self.udpSocket = udp
        let isProductionDiscovery = (overrideAddresses == nil || overrideAddresses?.isEmpty == true)
        self.allowProductionStunDiscovery = isProductionDiscovery
        stateLock.unlock()

        let tcpPort = ss.localPort
        let localUdpPort = udp.localPort

        var stunEndpoint: StunClient.StunEndpoint?
        if let configuredStun, !configuredStun.isEmpty {
            stunEndpoint = runStunDiscoveryOffThread(socket: udp, servers: configuredStun, totalTimeoutMs: 550, maxWaitMs: 900)
        } else if isProductionDiscovery {
            stunEndpoint = runStunDiscoveryOffThread(socket: udp, servers: nil, totalTimeoutMs: 550, maxWaitMs: 1100)
        }

        stateLock.lock()
        self._localStunEndpoint = stunEndpoint
        stateLock.unlock()

        let addresses: [String]
        if let overrideAddresses, !overrideAddresses.isEmpty {
            var list = [String]()
            if let stunEndpoint, !overrideAddresses.contains(stunEndpoint.publicIp) {
                list.append(stunEndpoint.publicIp)
            }
            list.append(contentsOf: overrideAddresses)
            addresses = list
        } else {
            addresses = NetworkUtils.getCandidateHostAddresses(stunPublicIp: stunEndpoint?.publicIp)
        }

        populateLocalUdpCandidates(
            localUdpPort: localUdpPort,
            localUdpPort6: udp.localPort6,
            stunEndpoint: stunEndpoint,
            extraAddresses: addresses
        )

        let advertisedUdpPort = (isProductionDiscovery && stunEndpoint != nil)
            ? (stunEndpoint?.publicPort ?? localUdpPort)
            : localUdpPort

        let token = try InviteToken(
            sessionId: sessionId,
            hostAddresses: addresses,
            tcpPort: tcpPort,
            udpPort: advertisedUdpPort,
            hostPublicKey: hostKeyPair.publicKeyDER,
            inviteSecret: inviteSecret,
            hostDisplayName: self._localDisplayName,
            allowedContactHash: allowedContactHash,
            expiresAtEpochMs: InviteToken.currentEpochMs() + InviteToken.defaultTtlMs
        )

        stateLock.lock()
        self._activeInviteToken = token
        if _isClosed {
            self.serverSocket = nil
            self.udpSocket = nil
            stateLock.unlock()
            ss.close()
            udp.close()
            return token
        }
        stateLock.unlock()

        updateState(.hostingWaiting, statusMessage: "Waiting for invited peer to join via link/token...")
        addSystemMessage("Session created (\(sessionId)). One-time token active. Waiting for peer...")

        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            self?.runHostAcceptLoop(hostKeyPair: hostKeyPair)
        }

        let enableRendezvous = isProductionDiscovery || (configuredBrokers != nil && !(configuredBrokers!.isEmpty))
        if enableRendezvous {
            let rvChannel = try ServerlessRendezvousChannel(
                sessionId: sessionId,
                inviteSecret: inviteSecret,
                isHostRole: true,
                customBrokers: configuredBrokers
            )
            stateLock.lock()
            if _isClosed {
                stateLock.unlock()
                rvChannel.close()
                return token
            }
            self.hostRendezvousChannel = rvChannel
            stateLock.unlock()

            rvChannel.startHost { [weak self] stream in
                self?.handleHostCandidateConnection(candidate: stream, hostKeyPair: hostKeyPair)
            }
        }

        return token
    }

    private final class StunDiscoveryStateBox: @unchecked Sendable {
        private let lock = NSLock()
        private var endpoint: StunClient.StunEndpoint?
        private var cancelled = false

        func setEndpoint(_ ep: StunClient.StunEndpoint?) {
            lock.lock()
            endpoint = ep
            lock.unlock()
        }

        var result: StunClient.StunEndpoint? {
            lock.lock()
            defer { lock.unlock() }
            return endpoint
        }

        func cancel() {
            lock.lock()
            cancelled = true
            lock.unlock()
        }

        var isCancelled: Bool {
            lock.lock()
            defer { lock.unlock() }
            return cancelled
        }
    }

    private static func isPrivateOrLoopbackHost(_ host: String?) -> Bool {
        guard let clean = NetworkUtils.stripIpv6Zone(host)?.lowercased(), !clean.isEmpty else {
            return false
        }
        if clean == "::1" || clean.hasPrefix("127.") || clean.hasPrefix("10.") || clean.hasPrefix("192.168.") {
            return true
        }
        if clean.hasPrefix("172.") {
            let parts = clean.split(separator: ".")
            if parts.count == 4, let second = Int(parts[1]), (16...31).contains(second) {
                return true
            }
        }
        return false
    }

    private func runStunDiscoveryOffThread(
        socket: PosixUdpSocket,
        servers: [SocketEndpoint]?,
        totalTimeoutMs: Int,
        maxWaitMs: Int
    ) -> StunClient.StunEndpoint? {
        let sem = DispatchSemaphore(value: 0)
        let stateBox = StunDiscoveryStateBox()

        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            defer { sem.signal() }
            let targetServers = (servers != nil && !(servers!.isEmpty))
                ? servers!
                : StunClient.getDefaultStunServers()
            guard !stateBox.isCancelled, self?.isClosed != true else { return }
            let ep = StunClient.discoverPublicEndpoint(
                udpSocket: socket,
                stunServers: targetServers,
                totalTimeoutMs: totalTimeoutMs,
                shouldCancel: { [weak self] in
                    stateBox.isCancelled || (self?.isClosed ?? true)
                }
            )
            stateBox.setEndpoint(ep)
        }

        if sem.wait(timeout: .now() + .milliseconds(maxWaitMs)) == .timedOut {
            // Cancel and wait for the bounded poll slice (<=50ms) to finish so `socket` is never read concurrently.
            stateBox.cancel()
            _ = sem.wait(timeout: .now() + .milliseconds(250))
        }
        return stateBox.result
    }

    private func sendAsyncStunDiscoveryProbes(socket: PosixUdpSocket?) {
        guard let socket, !socket.isClosed else { return }
        stateLock.lock()
        let custom = customStunServers
        stateLock.unlock()

        let servers = (custom != nil && !(custom!.isEmpty))
            ? custom!
            : StunClient.getDefaultStunServers()
        guard !servers.isEmpty else { return }

        let txId = CryptoEngine.randomBytes(StunClient.transactionIdBytes)
        stateLock.lock()
        self.activeStunTxId = txId
        stateLock.unlock()

        guard let reqBytes = try? StunClient.buildBindingRequest(transactionId: txId) else { return }
        for srv in servers {
            if socket.isClosed { break }
            try? socket.send(reqBytes, to: srv)
        }
    }

    private func populateLocalUdpCandidates(
        localUdpPort: Int,
        localUdpPort6: Int,
        stunEndpoint: StunClient.StunEndpoint?,
        extraAddresses: [String]?
    ) {
        var list = [SocketEndpoint]()
        if let stunEndpoint {
            Self.addUniqueCandidate(&list, stunEndpoint.socketEndpoint)
        }
        for ipv6 in NetworkUtils.getGlobalUnicastIpv6Addresses() {
            Self.addNumericCandidate(&list, ip: ipv6, port: localUdpPort6)
        }
        for ipv4 in NetworkUtils.getLocalIpv4Addresses() where ipv4 != "127.0.0.1" {
            Self.addNumericCandidate(&list, ip: ipv4, port: localUdpPort)
        }
        if let extraAddresses {
            for addr in extraAddresses {
                let targetPort = addr.contains(":") ? localUdpPort6 : localUdpPort
                Self.addNumericCandidate(&list, ip: addr, port: targetPort)
            }
        }
        if list.isEmpty {
            Self.addNumericCandidate(&list, ip: "127.0.0.1", port: localUdpPort)
        }

        stateLock.lock()
        _localUdpCandidates = list
        stateLock.unlock()
    }

    private func runHostAcceptLoop(hostKeyPair: CryptoEngine.EphemeralKeyPair) {
        while !isClosed {
            stateLock.lock()
            let ss = serverSocket
            stateLock.unlock()
            guard let ss, !ss.isClosed else { break }

            do {
                let clientStream = try ss.accept()
                if isClosed {
                    clientStream.close()
                    break
                }
                DispatchQueue.global(qos: .userInitiated).async { [weak self] in
                    self?.handleHostCandidateConnection(candidate: clientStream, hostKeyPair: hostKeyPair)
                }
            } catch {
                if !isClosed && !isSessionLocked && hostRendezvousChannel == nil {
                    updateState(.error, statusMessage: "Host server socket closed unexpectedly: \(error.localizedDescription)")
                }
                break
            }
        }
    }

    private func handleHostCandidateConnection(
        candidate: ByteStreamTransport,
        hostKeyPair: CryptoEngine.EphemeralKeyPair
    ) {
        candidate.readTimeoutMs = Self.handshakeTimeoutMs
        guard let token = activeInviteToken else {
            candidate.close()
            return
        }

        do {
            // 1. Reject immediately if session is already locked to 1 peer
            if isSessionLocked {
                incrementBlockedIntruders()
                try Self.sendPlainHandshakeFrame(
                    to: candidate,
                    frameType: Self.frameAuthReject,
                    payload: Data("Call is already locked to an authenticated peer. No third parties allowed.".utf8)
                )
                notifySecurityAlert("Blocked third-party join attempt from \(candidate.remoteLabel)")
                candidate.close()
                return
            }

            // 2. Check expiration
            if token.isExpired() {
                try Self.sendPlainHandshakeFrame(
                    to: candidate,
                    frameType: Self.frameAuthReject,
                    payload: Data("Invite token has expired.".utf8)
                )
                candidate.close()
                return
            }

            // 3. Send HELLO_CHALLENGE
            let hostNonce = CryptoEngine.randomBytes(CryptoEngine.nonceChallengeBytes)
            var challengeWriter = BinaryWriter(capacity: 48)
            try challengeWriter.writeUTF(token.sessionId)
            challengeWriter.writeBytes(hostNonce)
            try Self.sendPlainHandshakeFrame(
                to: candidate,
                frameType: Self.frameHelloChallenge,
                payload: challengeWriter.data
            )

            // 4. Read AUTH_RESPONSE
            let responseFrame = try Self.readPlainHandshakeFrame(from: candidate)
            guard responseFrame.frameType == Self.frameAuthResponse else {
                candidate.close()
                return
            }

            var respReader = BinaryReader(data: responseFrame.payload)
            let pubKeyLen = Int(try respReader.readUInt16())
            guard (1...512).contains(pubKeyLen) else {
                candidate.close()
                return
            }
            let clientPublicKey = try respReader.readBytes(count: pubKeyLen)
            let clientNonce = try respReader.readBytes(count: CryptoEngine.nonceChallengeBytes)
            let joinerName = try respReader.readUTF()
            let joinerContactHash = try respReader.readUTF()
            let joinerUdpPort = Int(try respReader.readInt32())
            let proofLen = Int(try respReader.readUInt8())
            let clientAuthProof = try respReader.readBytes(count: proofLen)
            let clientAdvertisedUdp = Self.readUdpCandidates(from: &respReader)

            // 5. Verify contact restriction if locked to a specific contact
            if !token.isContactPermitted(joinerContactHash) {
                incrementBlockedIntruders()
                try Self.sendPlainHandshakeFrame(
                    to: candidate,
                    frameType: Self.frameAuthReject,
                    payload: Data("Unauthorized contact: this call invite is locked to a specific contact.".utf8)
                )
                notifySecurityAlert("Blocked unauthorized contact attempt from '\(joinerName)'")
                candidate.close()
                return
            }

            // 6. Derive ECDH P-256 + HKDF-SHA256 session keys
            let ecdhSecret = try CryptoEngine.computeEcdhSharedSecret(
                privateKey: hostKeyPair.privateKey,
                peerPublicKeyDER: clientPublicKey
            )
            let derivedKeys = try CryptoEngine.deriveSessionKeys(
                ecdhSharedSecret: ecdhSecret,
                inviteSecretToken: token.inviteSecret,
                hostPublicKey: token.hostPublicKey,
                clientPublicKey: clientPublicKey,
                hostNonce: hostNonce,
                clientNonce: clientNonce
            )

            // 7. Verify client's HMAC authentication proof
            let expectedClientProof = derivedKeys.computeAuthProof(isHostRole: false, contactHash: joinerContactHash)
            guard CryptoEngine.constantTimeEquals(expectedClientProof, clientAuthProof) else {
                incrementBlockedIntruders()
                try Self.sendPlainHandshakeFrame(
                    to: candidate,
                    frameType: Self.frameAuthReject,
                    payload: Data("Invalid invite token secret or cryptographic proof.".utf8)
                )
                notifySecurityAlert("Blocked connection with invalid token proof from \(candidate.remoteLabel)")
                candidate.close()
                return
            }

            // 8. Atomically lock session (1/1 Peer)!
            stateLock.lock()
            if _isSessionLocked {
                _blockedIntruderAttempts += 1
                stateLock.unlock()
                try Self.sendPlainHandshakeFrame(
                    to: candidate,
                    frameType: Self.frameAuthReject,
                    payload: Data("Call already locked to another peer.".utf8)
                )
                notifySecurityAlert("Blocked concurrent third-party join attempt from \(candidate.remoteLabel)")
                candidate.close()
                return
            }
            _isSessionLocked = true
            let localName = _localDisplayName
            let localCands = _localUdpCandidates
            stateLock.unlock()

            // 9. Send AUTH_CONFIRM
            let hostAuthProof = derivedKeys.computeAuthProof(isHostRole: true, contactHash: token.allowedContactHash)
            var confirmWriter = BinaryWriter(capacity: 128)
            confirmWriter.writeByte(UInt8(hostAuthProof.count))
            confirmWriter.writeBytes(hostAuthProof)
            try confirmWriter.writeUTF(localName)
            try Self.writeUdpCandidates(&confirmWriter, candidates: localCands)
            try Self.sendPlainHandshakeFrame(
                to: candidate,
                frameType: Self.frameAuthConfirm,
                payload: confirmWriter.data
            )

            if isClosed {
                candidate.close()
                return
            }

            candidate.readTimeoutMs = 0
            let cleanPeer = joinerName.trimmingCharacters(in: .whitespacesAndNewlines)

            stateLock.lock()
            self.activeControlTransport = candidate
            self._sessionKeys = derivedKeys
            self._peerDisplayName = cleanPeer.isEmpty ? "Peer" : cleanPeer

            if let directHost = candidate.directPeerHost, joinerUdpPort > 0 {
                Self.addNumericCandidate(&_peerUdpCandidates, ip: directHost, port: joinerUdpPort)
            }
            for c in clientAdvertisedUdp {
                Self.addUniqueCandidate(&_peerUdpCandidates, c)
            }

            if let directHost = candidate.directPeerHost, joinerUdpPort > 0 {
                self.peerUdpEndpoint = SocketEndpoint(host: directHost, port: joinerUdpPort)
            } else if let first = _peerUdpCandidates.first {
                self.peerUdpEndpoint = first
            }
            self._connectedSinceEpochMs = InviteToken.currentEpochMs()
            stateLock.unlock()

            onEncryptedSessionEstablished()
        } catch {
            candidate.close()
        }
    }

    // MARK: - Client Join Mode

    public func joinSession(
        token: InviteToken,
        clientDisplayName: String?,
        clientContactIdentifier: String?
    ) {
        stateLock.lock()
        precondition(_currentState == .idle, "Session already active in state \(_currentState.rawValue)")
        if token.isExpired() {
            stateLock.unlock()
            updateState(.error, statusMessage: "This call invite token has expired.")
            return
        }
        _isHostRole = false
        _activeInviteToken = token
        let cleanClient = clientDisplayName?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        _localDisplayName = cleanClient.isEmpty ? "Peer" : cleanClient
        stateLock.unlock()

        updateState(.connecting, statusMessage: "Connecting to \(token.hostDisplayName)...")

        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            self?.runClientConnectAndHandshake(token: token, clientContactIdentifier: clientContactIdentifier)
        }
    }

    private func runClientConnectAndHandshake(token: InviteToken, clientContactIdentifier: String?) {
        if isClosed { return }

        let clientUdp: PosixUdpSocket
        do {
            clientUdp = try PosixUdpSocket(port: 0)
        } catch {
            if !isClosed {
                updateState(.error, statusMessage: "Failed to open local UDP voice socket: \(error.localizedDescription)")
            }
            return
        }

        stateLock.lock()
        if _isClosed {
            stateLock.unlock()
            clientUdp.close()
            return
        }
        self.udpSocket = clientUdp
        let configuredStun = customStunServers
        let configuredBrokers = customRendezvousBrokers
        let localName = _localDisplayName
        stateLock.unlock()

        let localUdpPort = clientUdp.localPort
        let isLocalLoopbackOnlyTest = (token.hostAddresses.count == 1
            && token.hostAddresses[0] == "127.0.0.1"
            && configuredStun == nil
            && configuredBrokers == nil)

        // Start Layer 1 STUN discovery concurrently while racing Direct TCP & Rendezvous
        let stunSem = DispatchSemaphore(value: 0)
        let stunState = StunDiscoveryStateBox()
        let launchedStun: Bool

        if let configuredStun, !configuredStun.isEmpty {
            launchedStun = true
            DispatchQueue.global(qos: .userInitiated).async { [weak self] in
                defer { stunSem.signal() }
                let ep = StunClient.discoverPublicEndpoint(
                    udpSocket: clientUdp,
                    stunServers: configuredStun,
                    totalTimeoutMs: 450,
                    shouldCancel: { [weak self] in
                        stunState.isCancelled || (self?.isClosed ?? true)
                    }
                )
                stunState.setEndpoint(ep)
            }
        } else if !isLocalLoopbackOnlyTest {
            launchedStun = true
            DispatchQueue.global(qos: .userInitiated).async { [weak self] in
                defer { stunSem.signal() }
                let servers = StunClient.getDefaultStunServers()
                guard !stunState.isCancelled, self?.isClosed != true else { return }
                let ep = StunClient.discoverPublicEndpoint(
                    udpSocket: clientUdp,
                    stunServers: servers,
                    totalTimeoutMs: 450,
                    shouldCancel: { [weak self] in
                        stunState.isCancelled || (self?.isClosed ?? true)
                    }
                )
                stunState.setEndpoint(ep)
            }
        } else {
            launchedStun = false
        }

        var lastError = "Unreachable host"
        guard let connectedConn = raceClientControlConnections(
            token: token,
            allowRendezvous: !isLocalLoopbackOnlyTest,
            lastErrorOut: &lastError
        ) else {
            if launchedStun {
                stunState.cancel()
                clientUdp.close()
                _ = stunSem.wait(timeout: .now() + .milliseconds(150))
            } else {
                clientUdp.close()
            }
            if !isClosed {
                updateState(.error, statusMessage: "Could not reach host (\(lastError))")
            }
            return
        }

        if isClosed {
            stunState.cancel()
            connectedConn.close()
            if launchedStun {
                _ = stunSem.wait(timeout: .now() + .milliseconds(150))
            }
            return
        }

        do {
            connectedConn.readTimeoutMs = Self.handshakeTimeoutMs
            updateState(.handshaking, statusMessage: "Performing ECDH P-256 key exchange & token verification...")

            // 1. Read HELLO_CHALLENGE or AUTH_REJECT
            let helloFrame = try Self.readPlainHandshakeFrame(from: connectedConn)
            if helloFrame.frameType == Self.frameAuthReject {
                let reason = String(data: helloFrame.payload, encoding: .utf8) ?? "Rejected"
                stunState.cancel()
                connectedConn.close()
                if launchedStun {
                    _ = stunSem.wait(timeout: .now() + .milliseconds(150))
                }
                updateState(.error, statusMessage: "Join rejected: \(reason)")
                return
            }
            guard helloFrame.frameType == Self.frameHelloChallenge else {
                stunState.cancel()
                connectedConn.close()
                if launchedStun {
                    _ = stunSem.wait(timeout: .now() + .milliseconds(150))
                }
                updateState(.error, statusMessage: "Unexpected handshake frame from host")
                return
            }

            var helloReader = BinaryReader(data: helloFrame.payload)
            let hostSessionId = try helloReader.readUTF()
            guard hostSessionId == token.sessionId else {
                stunState.cancel()
                connectedConn.close()
                if launchedStun {
                    _ = stunSem.wait(timeout: .now() + .milliseconds(150))
                }
                updateState(.error, statusMessage: "Session ID mismatch")
                return
            }
            let hostNonce = try helloReader.readBytes(count: CryptoEngine.nonceChallengeBytes)

            // Wait for STUN discovery on clientUdp to finish cleanly before starting UDP read loop.
            // On direct private LAN/Hotspot TCP (with default internet STUN), cap initial wait so offline
            // LAN/Hotspot calls connect immediately without stalling ~1s on unreachable public STUN servers.
            var stunEndpoint: StunClient.StunEndpoint?
            if launchedStun {
                let isDirectLan = (configuredStun == nil && Self.isPrivateOrLoopbackHost(connectedConn.directPeerHost))
                let waitBudgetMs = isDirectLan ? 40 : 950
                if stunSem.wait(timeout: .now() + .milliseconds(waitBudgetMs)) == .timedOut {
                    stunState.cancel()
                    _ = stunSem.wait(timeout: .now() + .milliseconds(250))
                }
                stunEndpoint = stunState.result
            }

            stateLock.lock()
            self._localStunEndpoint = stunEndpoint
            stateLock.unlock()
            populateLocalUdpCandidates(
                localUdpPort: localUdpPort,
                localUdpPort6: clientUdp.localPort6,
                stunEndpoint: stunEndpoint,
                extraAddresses: nil
            )

            // 2. Generate ephemeral client ECDH key pair & nonce
            let clientKeyPair = CryptoEngine.generateEphemeralKeyPair()
            let clientPublicKey = clientKeyPair.publicKeyDER
            let clientNonce = CryptoEngine.randomBytes(CryptoEngine.nonceChallengeBytes)

            // 3. Derive ECDH + PSK session keys
            let ecdhSecret = try CryptoEngine.computeEcdhSharedSecret(
                privateKey: clientKeyPair.privateKey,
                peerPublicKeyDER: token.hostPublicKey
            )
            let derivedKeys = try CryptoEngine.deriveSessionKeys(
                ecdhSharedSecret: ecdhSecret,
                inviteSecretToken: token.inviteSecret,
                hostPublicKey: token.hostPublicKey,
                clientPublicKey: clientPublicKey,
                hostNonce: hostNonce,
                clientNonce: clientNonce
            )

            let myContactHash = ContactItem.computeContactHash(clientContactIdentifier)
            let clientAuthProof = derivedKeys.computeAuthProof(isHostRole: false, contactHash: myContactHash)

            let isRv = connectedConn is ServerlessRendezvousChannel.RendezvousStream
            let advertisedClientUdpPort = (stunEndpoint != nil && isRv)
                ? (stunEndpoint?.publicPort ?? localUdpPort)
                : localUdpPort

            // 4. Send AUTH_RESPONSE
            var respWriter = BinaryWriter(capacity: 256)
            respWriter.writeUInt16(UInt16(clientPublicKey.count))
            respWriter.writeBytes(clientPublicKey)
            respWriter.writeBytes(clientNonce)
            try respWriter.writeUTF(localName)
            try respWriter.writeUTF(myContactHash)
            respWriter.writeInt32(Int32(advertisedClientUdpPort))
            respWriter.writeByte(UInt8(clientAuthProof.count))
            respWriter.writeBytes(clientAuthProof)
            try Self.writeUdpCandidates(&respWriter, candidates: localUdpCandidates)
            try Self.sendPlainHandshakeFrame(
                to: connectedConn,
                frameType: Self.frameAuthResponse,
                payload: respWriter.data
            )

            // 5. Read AUTH_CONFIRM or AUTH_REJECT
            let confirmFrame = try Self.readPlainHandshakeFrame(from: connectedConn)
            if confirmFrame.frameType == Self.frameAuthReject {
                let reason = String(data: confirmFrame.payload, encoding: .utf8) ?? "Rejected"
                connectedConn.close()
                updateState(.error, statusMessage: "Join rejected: \(reason)")
                return
            }
            guard confirmFrame.frameType == Self.frameAuthConfirm else {
                connectedConn.close()
                updateState(.error, statusMessage: "Invalid confirmation frame from host")
                return
            }

            var confirmReader = BinaryReader(data: confirmFrame.payload)
            let hostProofLen = Int(try confirmReader.readUInt8())
            let hostAuthProof = try confirmReader.readBytes(count: hostProofLen)
            let verifiedHostName = try confirmReader.readUTF()
            let hostAdvertisedUdp = Self.readUdpCandidates(from: &confirmReader)

            // 6. Verify host's mutual authentication proof
            let expectedHostProof = derivedKeys.computeAuthProof(isHostRole: true, contactHash: token.allowedContactHash)
            guard CryptoEngine.constantTimeEquals(expectedHostProof, hostAuthProof) else {
                connectedConn.close()
                updateState(.error, statusMessage: "Host authentication proof failed (potential MITM)")
                return
            }

            if isClosed {
                connectedConn.close()
                return
            }

            connectedConn.readTimeoutMs = 0
            let cleanHost = verifiedHostName.trimmingCharacters(in: .whitespacesAndNewlines)

            stateLock.lock()
            self._isSessionLocked = true
            self.activeControlTransport = connectedConn
            self._sessionKeys = derivedKeys
            self._peerDisplayName = cleanHost.isEmpty ? token.hostDisplayName : cleanHost

            if let directHost = connectedConn.directPeerHost, token.udpPort > 0 {
                Self.addNumericCandidate(&_peerUdpCandidates, ip: directHost, port: token.udpPort)
            }
            for c in hostAdvertisedUdp {
                Self.addUniqueCandidate(&_peerUdpCandidates, c)
            }
            for addr in token.hostAddresses {
                Self.addNumericCandidate(&_peerUdpCandidates, ip: addr, port: token.udpPort)
            }

            if let directHost = connectedConn.directPeerHost, token.udpPort > 0 {
                self.peerUdpEndpoint = SocketEndpoint(host: directHost, port: token.udpPort)
            } else if let primary = _peerUdpCandidates.first {
                self.peerUdpEndpoint = primary
            }
            self._connectedSinceEpochMs = InviteToken.currentEpochMs()
            stateLock.unlock()

            onEncryptedSessionEstablished()

            if stunEndpoint == nil && (!isLocalLoopbackOnlyTest || configuredStun != nil) {
                DispatchQueue.global(qos: .userInitiated).async { [weak self] in
                    guard let self else { return }
                    self.sendAsyncStunDiscoveryProbes(socket: self.udpSocket)
                }
            }
        } catch {
            connectedConn.close()
            if !isClosed {
                updateState(.error, statusMessage: "Handshake failed: \(error.localizedDescription)")
            }
        }
    }

    private final class ClientRaceStateBox: @unchecked Sendable {
        private let lock = NSLock()
        private var winner: ByteStreamTransport?
        private var lastError = "Unreachable host"
        private var pendingTcpHandles = [PosixTcpStream]()
        private var remainingAttempts: Int

        init(totalAttempts: Int) {
            self.remainingAttempts = totalAttempts
        }

        var hasWinner: Bool {
            lock.lock()
            defer { lock.unlock() }
            return winner != nil
        }

        func registerHandleIfOpen(_ handle: PosixTcpStream, sessionClosed: Bool) -> Bool {
            lock.lock()
            defer { lock.unlock() }
            if winner != nil || sessionClosed {
                return false
            }
            pendingTcpHandles.append(handle)
            return true
        }

        func tryClaimWinner(_ candidate: ByteStreamTransport) -> [PosixTcpStream]? {
            lock.lock()
            defer { lock.unlock() }
            guard winner == nil else { return nil }
            winner = candidate
            let handles = pendingTcpHandles
            pendingTcpHandles.removeAll()
            return handles
        }

        func recordError(_ message: String) {
            lock.lock()
            lastError = message
            lock.unlock()
        }

        func markAttemptFinished() -> Bool {
            lock.lock()
            defer { lock.unlock() }
            remainingAttempts -= 1
            return remainingAttempts == 0
        }

        func finalize() -> (winner: ByteStreamTransport?, remainingHandles: [PosixTcpStream], lastError: String) {
            lock.lock()
            defer { lock.unlock() }
            let handles = pendingTcpHandles
            pendingTcpHandles.removeAll()
            return (winner, handles, lastError)
        }
    }

    private func raceClientControlConnections(
        token: InviteToken,
        allowRendezvous: Bool,
        lastErrorOut: inout String
    ) -> ByteStreamTransport? {
        let hostAddrs = token.hostAddresses
        let raceState = ClientRaceStateBox(totalAttempts: hostAddrs.count + (allowRendezvous ? 1 : 0))

        let winnerSem = DispatchSemaphore(value: 0)
        let directTcpGroup = DispatchGroup()

        stateLock.lock()
        let configuredBrokers = customRendezvousBrokers
        stateLock.unlock()

        for hostAddr in hostAddrs {
            directTcpGroup.enter()
            DispatchQueue.global(qos: .userInitiated).async { [weak self] in
                defer {
                    directTcpGroup.leave()
                    if raceState.markAttemptFinished() {
                        winnerSem.signal()
                    }
                }
                guard let self, !self.isClosed else { return }

                let handle = PosixTcpStream()
                let handleKey = ObjectIdentifier(handle)
                guard raceState.registerHandleIfOpen(handle, sessionClosed: self.isClosed) else {
                    return
                }

                self.stateLock.lock()
                if self._isClosed {
                    self.stateLock.unlock()
                    handle.close()
                    return
                }
                self.activeRacingTcpHandles[handleKey] = handle
                self.stateLock.unlock()

                defer {
                    self.stateLock.lock()
                    self.activeRacingTcpHandles.removeValue(forKey: handleKey)
                    self.stateLock.unlock()
                }

                do {
                    let connected = try PosixTcpStream.connect(
                        host: hostAddr,
                        port: token.tcpPort,
                        timeoutMs: Self.connectTimeoutMs,
                        cancellableHandle: handle
                    )
                    if self.isClosed {
                        connected.close()
                        return
                    }
                    if let toCancel = raceState.tryClaimWinner(connected) {
                        for h in toCancel where h !== connected {
                            h.close()
                        }
                        winnerSem.signal()
                    } else {
                        connected.close()
                    }
                } catch {
                    handle.close()
                    raceState.recordError(error.localizedDescription)
                }
            }
        }

        if allowRendezvous {
            _ = directTcpGroup.wait(timeout: .now() + .milliseconds(Self.directTcpHeadstartMs))

            if !raceState.hasWinner && !isClosed {
                DispatchQueue.global(qos: .userInitiated).async { [weak self] in
                    defer {
                        if raceState.markAttemptFinished() {
                            winnerSem.signal()
                        }
                    }
                    guard let self, !self.isClosed else { return }

                    var rvChannel: ServerlessRendezvousChannel?
                    do {
                        let ch = try ServerlessRendezvousChannel(
                            sessionId: token.sessionId,
                            inviteSecret: token.inviteSecret,
                            isHostRole: false,
                            customBrokers: configuredBrokers
                        )
                        rvChannel = ch
                        self.stateLock.lock()
                        if self._isClosed {
                            self.stateLock.unlock()
                            ch.close()
                            return
                        }
                        self.clientRendezvousChannel = ch
                        self.stateLock.unlock()

                        let stream = try ch.connectClientStream(timeoutMs: Self.rendezvousConnectTimeoutMs)
                        if self.isClosed {
                            ch.close()
                            return
                        }

                        if let toCancel = raceState.tryClaimWinner(stream) {
                            for h in toCancel {
                                h.close()
                            }
                            winnerSem.signal()
                        } else {
                            stream.close()
                            ch.close()
                        }
                    } catch {
                        raceState.recordError(error.localizedDescription)
                        rvChannel?.close()
                    }
                }
            } else {
                if raceState.markAttemptFinished() {
                    winnerSem.signal()
                }
            }
        }

        let totalWaitMs = allowRendezvous
            ? (Self.rendezvousConnectTimeoutMs + 1500)
            : (Self.connectTimeoutMs + 500)
        _ = winnerSem.wait(timeout: .now() + .milliseconds(totalWaitMs))

        let finalized = raceState.finalize()
        let finalWinner = finalized.winner
        let remainingHandles = finalized.remainingHandles
        lastErrorOut = finalized.lastError

        for h in remainingHandles where (finalWinner as AnyObject?) !== h {
            h.close()
        }

        if let finalWinner, !(finalWinner is ServerlessRendezvousChannel.RendezvousStream) {
            stateLock.lock()
            let unusedRv = clientRendezvousChannel
            clientRendezvousChannel = nil
            stateLock.unlock()
            if let unusedRv {
                DispatchQueue.global(qos: .utility).async {
                    unusedRv.close()
                }
            }
        }

        return finalWinner
    }

    // MARK: - Post-Handshake Encrypted Loops

    private func onEncryptedSessionEstablished() {
        let peer = peerDisplayName
        let sas = safetyNumber

        updateState(.connectedSecure, statusMessage: "E2EE Connected with \(peer) • AES-256-GCM Locked")
        addSystemMessage(
            "End-to-End Encrypted session established with \(peer).\nSafety Number: \(sas)\nSession locked (1/1 peer) — no other party can join."
        )

        for l in currentListeners() {
            l.onHandshakeCompleted(peerDisplayName: peer, safetyNumber: sas)
        }

        stateLock.lock()
        let ctrl = activeControlTransport
        let hostRole = _isHostRole
        let currentStun = _localStunEndpoint
        let prodStun = allowProductionStunDiscovery
        let customStun = customStunServers
        let currentUdp = udpSocket
        stateLock.unlock()

        if let rvStream = ctrl as? ServerlessRendezvousChannel.RendezvousStream {
            rvStream.setDatagramListener { [weak self] data in
                self?.handleInboundRendezvousAudioDatagram(data)
            }
        }

        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            self?.runEncryptedTcpReadLoop()
        }
        DispatchQueue.global(qos: .userInteractive).async { [weak self] in
            self?.runEncryptedUdpReadLoop()
        }
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            self?.sendEncryptedUdpCandidatesFrame()
        }
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            self?.sendEncryptedUdpHolePunchBurst()
        }
        DispatchQueue.global(qos: .utility).async { [weak self] in
            self?.runPingLoop()
        }

        if hostRole && currentStun == nil && (prodStun || (customStun != nil && !(customStun!.isEmpty))) {
            DispatchQueue.global(qos: .userInitiated).async { [weak self] in
                self?.sendAsyncStunDiscoveryProbes(socket: currentUdp)
            }
        }
    }

    private func runEncryptedTcpReadLoop() {
        stateLock.lock()
        guard let transport = activeControlTransport, let keys = _sessionKeys else {
            stateLock.unlock()
            return
        }
        let hostRole = _isHostRole
        stateLock.unlock()

        let inboundChannel = hostRole
            ? CryptoEngine.channelClientToHostCtrl
            : CryptoEngine.channelHostToClientCtrl
        let inboundKey = keys.inboundControlKeyData(isHost: hostRole)

        do {
            while !isClosed && currentState == .connectedSecure {
                let frameType = try transport.readByte()
                var hdrReader = BinaryReader(data: try transport.readFully(count: 12))
                let seqNum = try hdrReader.readInt64()
                let cipherLen = Int(try hdrReader.readInt32())

                guard cipherLen >= CryptoEngine.gcmTagBytes && cipherLen <= Self.maxFrameSize else {
                    throw SocketIOError.invalidEndpoint("Invalid encrypted frame size: \(cipherLen)")
                }

                stateLock.lock()
                if seqNum <= lastInboundControlSeq {
                    stateLock.unlock()
                    throw CryptoEngineError.authenticationFailed
                }
                lastInboundControlSeq = seqNum
                stateLock.unlock()

                let ciphertext = try transport.readFully(count: cipherLen)
                let plaintext = try CryptoEngine.decryptFrame(
                    keyData: inboundKey,
                    channelId: inboundChannel,
                    frameType: frameType,
                    sequenceNumber: seqNum,
                    ciphertext: ciphertext
                )

                try handleDecryptedControlFrame(frameType: frameType, plaintext: plaintext)
            }
        } catch SocketIOError.eof, SocketIOError.closed {
            if !isClosed {
                updateState(.disconnected, statusMessage: "\(peerDisplayName) ended the call.")
            }
        } catch {
            if !isClosed {
                updateState(.disconnected, statusMessage: "Call disconnected: \(error.localizedDescription)")
            }
        }
        close()
    }

    private func handleDecryptedControlFrame(frameType: UInt8, plaintext: Data) throws {
        var reader = BinaryReader(data: plaintext)
        switch frameType {
        case Self.frameCallControl:
            let ctrlCode = try reader.readUInt8()
            if ctrlCode == Self.ctrlMuteOn || ctrlCode == Self.ctrlMuteOff {
                let muted = (ctrlCode == Self.ctrlMuteOn)
                for l in currentListeners() {
                    l.onPeerMuteChanged(peerMuted: muted)
                }
            } else if ctrlCode == Self.ctrlEndCall {
                let peer = peerDisplayName
                addSystemMessage("\(peer) hung up.")
                updateState(.disconnected, statusMessage: "\(peer) ended the call.")
                close()
            }

        case Self.framePing:
            let sentNano = try reader.readInt64()
            var pong = BinaryWriter(capacity: 8)
            pong.writeInt64(sentNano)
            try sendEncryptedControlFrame(frameType: Self.framePong, plaintext: pong.data)

        case Self.framePong:
            let sentNano = try reader.readInt64()
            let nowNano = Int64(bitPattern: DispatchTime.now().uptimeNanoseconds)
            let rtt = max(1, (nowNano &- sentNano) / 1_000_000)
            stateLock.lock()
            _lastRttMs = rtt
            stateLock.unlock()
            for l in currentListeners() {
                l.onLatencyUpdated(rttMs: rtt)
            }

        case Self.frameUdpCandidates:
            let incomingCandidates = Self.readUdpCandidates(from: &reader)
            var addedAny = false
            stateLock.lock()
            for cand in incomingCandidates {
                if Self.addUniqueCandidate(&_peerUdpCandidates, cand) {
                    addedAny = true
                }
            }
            if addedAny {
                lastUdpReceivedTimestampMs = 0
                lastUdpAckedByPeerTimestampMs = 0
                lastImmediateKeepAliveFlagsSent = 0
            }
            let directActive = (lastUdpReceivedTimestampMs > 0
                && lastUdpAckedByPeerTimestampMs > 0
                && (PosixSocketHelpers.currentMonotonicMs() - lastUdpReceivedTimestampMs) < Self.udpHealthyWindowMs
                && (PosixSocketHelpers.currentMonotonicMs() - lastUdpAckedByPeerTimestampMs) < Self.udpHealthyWindowMs)
            if (peerUdpEndpoint == nil || !directActive), let latest = incomingCandidates.first {
                peerUdpEndpoint = latest
            }
            stateLock.unlock()

            if addedAny || !isDirectUdpActive {
                DispatchQueue.global(qos: .userInitiated).async { [weak self] in
                    self?.sendEncryptedUdpHolePunchBurst()
                }
            }

        case Self.frameTextMessage:
            let msgId = try reader.readUTF()
            let sender = try reader.readUTF()
            let timestamp = try reader.readInt64()
            let text = try reader.readUTF()

            let incoming = ChatMessage.createText(
                messageId: msgId,
                senderName: sender,
                isOutgoing: false,
                text: text,
                timestampMs: timestamp
            )
            stateLock.lock()
            _chatHistory.append(incoming)
            stateLock.unlock()

            for l in currentListeners() {
                l.onChatMessageReceived(incoming)
            }

            var ackWriter = BinaryWriter(capacity: 48)
            try ackWriter.writeUTF(msgId)
            try sendEncryptedControlFrame(frameType: Self.frameMessageAck, plaintext: ackWriter.data)

        case Self.frameMessageAck:
            let ackedId = try reader.readUTF()
            markMessageDelivered(ackedId)

        case Self.frameImageHeader:
            let imageId = try reader.readUTF()
            let sender = try reader.readUTF()
            let totalBytes = Int(try reader.readInt32())
            let totalChunks = Int(try reader.readInt32())
            let hashLen = Int(try reader.readUInt8())
            guard hashLen == 32 else { break }
            let expectedHash = try reader.readBytes(count: 32)

            let expectedChunks = (totalBytes + Self.imageChunkSize - 1) / Self.imageChunkSize
            if totalBytes > 0 && totalBytes <= ImageCompressor.maxImageBytes
                && totalChunks > 0 && totalChunks <= 256
                && totalChunks == expectedChunks {
                stateLock.lock()
                if incomingImages.count >= 4 {
                    incomingImages.removeAll()
                }
                incomingImages[imageId] = IncomingImageTransfer(
                    imageId: imageId,
                    senderName: sender,
                    totalBytes: totalBytes,
                    totalChunks: totalChunks,
                    expectedSha256: expectedHash
                )
                stateLock.unlock()
            }

        case Self.frameImageChunk:
            let imageId = try reader.readUTF()
            let chunkIndex = Int(try reader.readInt32())
            let chunkLen = Int(try reader.readInt32())
            guard chunkLen > 0 && chunkLen <= Self.imageChunkSize else { break }
            let chunkData = try reader.readBytes(count: chunkLen)

            stateLock.lock()
            let transfer = incomingImages[imageId]
            stateLock.unlock()

            if let transfer, transfer.addChunk(index: chunkIndex, data: chunkData) {
                stateLock.lock()
                incomingImages.removeValue(forKey: imageId)
                stateLock.unlock()

                if let completeBytes = transfer.reassembleAndVerify() {
                    let imgMsg = ChatMessage.createImage(
                        messageId: imageId,
                        senderName: transfer.senderName,
                        isOutgoing: false,
                        imageBytes: completeBytes,
                        timestampMs: InviteToken.currentEpochMs(),
                        isDelivered: true
                    )
                    stateLock.lock()
                    _chatHistory.append(imgMsg)
                    stateLock.unlock()

                    for l in currentListeners() {
                        l.onChatMessageReceived(imgMsg)
                    }

                    var ackWriter = BinaryWriter(capacity: 48)
                    try ackWriter.writeUTF(imageId)
                    try sendEncryptedControlFrame(frameType: Self.frameImageComplete, plaintext: ackWriter.data)
                } else {
                    notifySecurityAlert("Dropped incoming image due to SHA-256 hash mismatch")
                }
            }

        case Self.frameImageComplete:
            let imageId = try reader.readUTF()
            markMessageDelivered(imageId)

        case Self.frameAudioTcpFallback:
            let audioSeq = try reader.readInt64()
            let adpcmLen = Int(try reader.readUInt16())
            if adpcmLen > 0 && adpcmLen <= 1024 {
                let adpcm = try reader.readBytes(count: adpcmLen)
                if audioReplayWindow.checkAndAccept(audioSeq) {
                    for l in currentListeners() {
                        l.onEncryptedAudioFrameReceived(sequenceNumber: audioSeq, adpcmFrame: adpcm)
                    }
                }
            }

        default:
            break
        }
    }

    private func runEncryptedUdpReadLoop() {
        stateLock.lock()
        guard let localUdp = udpSocket, let keys = _sessionKeys else {
            stateLock.unlock()
            return
        }
        let hostRole = _isHostRole
        stateLock.unlock()

        let expectedChannel = hostRole
            ? CryptoEngine.channelClientToHostAudio
            : CryptoEngine.channelHostToClientAudio
        let inboundAudioKey = keys.inboundAudioKeyData(isHost: hostRole)
        localUdp.soTimeoutMs = 0

        while !isClosed && currentState == .connectedSecure && !localUdp.isClosed {
            stateLock.lock()
            let stillCurrentSocket = (self.udpSocket === localUdp)
            stateLock.unlock()
            if !stillCurrentSocket { break }

            do {
                let (pktData, sender) = try localUdp.receive(maxBytes: 1200)
                let len = pktData.count

                // 1. Check async RFC 5389 STUN Binding Success Response (0x0101)
                stateLock.lock()
                let expectedStunTx = activeStunTxId
                let dropForTest = dropInboundUdpForTest
                stateLock.unlock()

                if let expectedStunTx,
                   len >= StunClient.stunHeaderBytes,
                   pktData[pktData.startIndex] == 0x01,
                   pktData[pktData.startIndex + 1] == 0x01 {
                    if let stunEp = StunClient.parseBindingResponse(data: pktData, expectedTransactionId: expectedStunTx) {
                        var inserted = false
                        stateLock.lock()
                        self.activeStunTxId = nil
                        self._localStunEndpoint = stunEp
                        inserted = Self.addPriorityCandidate(&_localUdpCandidates, stunEp.socketEndpoint)
                        stateLock.unlock()

                        if inserted {
                            DispatchQueue.global(qos: .userInitiated).async { [weak self] in
                                self?.sendEncryptedUdpCandidatesFrame()
                                self?.sendEncryptedUdpHolePunchBurst()
                            }
                        }
                    }
                    continue
                }

                if dropForTest { continue }

                guard len >= 10 + CryptoEngine.gcmTagBytes else { continue }
                let packetMagic = pktData[pktData.startIndex]
                let packetChannel = pktData[pktData.startIndex + 1]
                guard (packetMagic == Self.udpMagic || packetMagic == Self.udpKeepaliveMagic),
                      packetChannel == expectedChannel else {
                    continue
                }

                var hdrReader = BinaryReader(data: pktData.subdata(in: (pktData.startIndex + 2)..<(pktData.startIndex + 10)))
                guard let seqNum = try? hdrReader.readInt64() else { continue }

                let targetWindow = (packetMagic == Self.udpMagic) ? audioReplayWindow : udpKeepAliveReplayWindow

                // Pre-check BEFORE AEAD decryption (prevents replay-window poisoning DoS)
                guard targetWindow.isPotentiallyValid(seqNum) else { continue }

                let cipherSlice = pktData.subdata(in: (pktData.startIndex + 10)..<pktData.endIndex)
                guard let decryptedPayload = try? CryptoEngine.decryptFrame(
                    keyData: inboundAudioKey,
                    channelId: expectedChannel,
                    frameType: packetMagic,
                    sequenceNumber: seqNum,
                    ciphertext: cipherSlice
                ) else {
                    continue
                }

                guard targetWindow.checkAndAccept(seqNum) else { continue }

                let now = PosixSocketHelpers.currentMonotonicMs()
                var shouldReplyKeepAlive = false

                stateLock.lock()
                peerUdpEndpoint = sender
                lastUdpReceivedTimestampMs = now

                if packetMagic == Self.udpKeepaliveMagic {
                    let peerFlags: UInt8 = decryptedPayload.isEmpty ? 0 : decryptedPayload[decryptedPayload.startIndex]
                    if (peerFlags & Self.keepaliveFlagPeerUdpReceived) != 0 {
                        lastUdpAckedByPeerTimestampMs = now
                    }
                    let myReplyFlags = computeCurrentKeepAliveFlagsLocked(nowMs: now)
                    let bothLockedMask = Self.keepaliveFlagPeerUdpReceived | Self.keepaliveFlagBidirectionalLocked
                    if (peerFlags & bothLockedMask) != bothLockedMask {
                        if myReplyFlags != lastImmediateKeepAliveFlagsSent || (now - lastImmediateKeepAliveReplyMs) >= 25 {
                            lastImmediateKeepAliveFlagsSent = myReplyFlags
                            lastImmediateKeepAliveReplyMs = now
                            shouldReplyKeepAlive = true
                        }
                    }
                } else if packetMagic == Self.udpMagic && !decryptedPayload.isEmpty {
                    let notAckedYet = lastUdpAckedByPeerTimestampMs == 0
                        || (now - lastUdpAckedByPeerTimestampMs) >= Self.udpHealthyWindowMs
                    if notAckedYet && (now - lastImmediateKeepAliveReplyMs) >= 40 {
                        lastImmediateKeepAliveReplyMs = now
                        shouldReplyKeepAlive = true
                    }
                }
                stateLock.unlock()

                if shouldReplyKeepAlive {
                    DispatchQueue.global(qos: .userInitiated).async { [weak self] in
                        self?.sendEncryptedUdpKeepAlive(probeAllCandidates: false)
                    }
                }

                if packetMagic == Self.udpMagic && !decryptedPayload.isEmpty {
                    for l in currentListeners() {
                        l.onEncryptedAudioFrameReceived(sequenceNumber: seqNum, adpcmFrame: decryptedPayload)
                    }
                }
            } catch SocketIOError.timeout {
                localUdp.soTimeoutMs = 0
            } catch {
                if !isClosed { break }
            }
        }
    }

    private func computeCurrentKeepAliveFlagsLocked(nowMs: Int64) -> UInt8 {
        let heardFromPeer = lastUdpReceivedTimestampMs > 0
            && (nowMs - lastUdpReceivedTimestampMs) < Self.udpHealthyWindowMs
        let ackedByPeer = lastUdpAckedByPeerTimestampMs > 0
            && (nowMs - lastUdpAckedByPeerTimestampMs) < Self.udpHealthyWindowMs
        var flags: UInt8 = 0
        if heardFromPeer {
            flags |= Self.keepaliveFlagPeerUdpReceived
        }
        if heardFromPeer && ackedByPeer {
            flags |= Self.keepaliveFlagBidirectionalLocked
        }
        return flags
    }

    private func runPingLoop() {
        var lastControlPingMs: Int64 = 0
        while !isClosed && currentState == .connectedSecure {
            sendEncryptedUdpKeepAlive(probeAllCandidates: false)
            let now = PosixSocketHelpers.currentMonotonicMs()
            let pingIntervalMs: Int64 = isUsingRendezvousControl ? 3000 : 1000
            if lastControlPingMs == 0 || (now - lastControlPingMs) >= pingIntervalMs {
                lastControlPingMs = now
                var pingWriter = BinaryWriter(capacity: 8)
                pingWriter.writeInt64(Int64(bitPattern: DispatchTime.now().uptimeNanoseconds))
                try? sendEncryptedControlFrame(frameType: Self.framePing, plaintext: pingWriter.data)
            }
            Thread.sleep(forTimeInterval: 1.0)
        }
    }

    private func sendEncryptedUdpCandidatesFrame() {
        guard !isClosed && currentState == .connectedSecure else { return }
        let cands = localUdpCandidates
        guard !cands.isEmpty else { return }
        var writer = BinaryWriter(capacity: 128)
        if (try? Self.writeUdpCandidates(&writer, candidates: cands)) != nil {
            try? sendEncryptedControlFrame(frameType: Self.frameUdpCandidates, plaintext: writer.data)
        }
    }

    private func sendEncryptedUdpHolePunchBurst() {
        let delaysMs = [0, 60, 160, 350]
        for delay in delaysMs {
            if isClosed || currentState != .connectedSecure { return }
            if delay > 0 {
                Thread.sleep(forTimeInterval: Double(delay) / 1000.0)
            }
            sendEncryptedUdpKeepAlive(probeAllCandidates: true)
            if isDirectUdpActive { return }
        }
    }

    private func sendEncryptedUdpKeepAlive(probeAllCandidates: Bool) {
        stateLock.lock()
        guard !_isClosed, _currentState == .connectedSecure,
              let keys = _sessionKeys,
              let localUdp = udpSocket, !localUdp.isClosed else {
            stateLock.unlock()
            return
        }
        let hostRole = _isHostRole
        let lockedEp = peerUdpEndpoint
        let peerCands = _peerUdpCandidates
        let now = PosixSocketHelpers.currentMonotonicMs()
        let flags = computeCurrentKeepAliveFlagsLocked(nowMs: now)
        stateLock.unlock()

        var targets = [SocketEndpoint]()
        if let lockedEp, lockedEp.port > 0 {
            targets.append(lockedEp)
        }
        if probeAllCandidates || !isDirectUdpActive {
            for cand in peerCands {
                Self.addUniqueCandidate(&targets, cand)
            }
        }
        guard !targets.isEmpty else { return }

        let outboundChannel = hostRole
            ? CryptoEngine.channelHostToClientAudio
            : CryptoEngine.channelClientToHostAudio
        let outboundAudioKey = keys.outboundAudioKeyData(isHost: hostRole)
        let plaintext = Data([flags])

        for target in targets where target.port > 0 {
            stateLock.lock()
            outboundUdpKeepAliveSeq += 1
            let seqNum = outboundUdpKeepAliveSeq
            stateLock.unlock()

            guard let ciphertext = try? CryptoEngine.encryptFrame(
                keyData: outboundAudioKey,
                channelId: outboundChannel,
                frameType: Self.udpKeepaliveMagic,
                sequenceNumber: seqNum,
                plaintext: plaintext
            ) else { continue }

            var udpWriter = BinaryWriter(capacity: 10 + ciphertext.count)
            udpWriter.writeByte(Self.udpKeepaliveMagic)
            udpWriter.writeByte(outboundChannel)
            udpWriter.writeInt64(seqNum)
            udpWriter.writeBytes(ciphertext)
            try? localUdp.send(udpWriter.data, to: target)
        }
    }

    // MARK: - Voice, Text Chat & Image Sharing API

    public func sendEncryptedAudioFrame(_ adpcmFrame: Data) {
        guard !adpcmFrame.isEmpty && adpcmFrame.count <= 1024 else { return }

        stateLock.lock()
        guard !_isClosed, _currentState == .connectedSecure, let keys = _sessionKeys else {
            stateLock.unlock()
            return
        }
        outboundAudioSeq += 1
        let seqNum = outboundAudioSeq
        let hostRole = _isHostRole
        let localUdp = udpSocket
        let targetEp = peerUdpEndpoint
        let ctrl = activeControlTransport
        stateLock.unlock()

        let outboundChannel = hostRole
            ? CryptoEngine.channelHostToClientAudio
            : CryptoEngine.channelClientToHostAudio
        let outboundAudioKey = keys.outboundAudioKeyData(isHost: hostRole)
        var udpHealthy = isDirectUdpActive

        if let localUdp, !localUdp.isClosed, let targetEp, targetEp.port > 0 {
            do {
                let ciphertext = try CryptoEngine.encryptFrame(
                    keyData: outboundAudioKey,
                    channelId: outboundChannel,
                    frameType: Self.udpMagic,
                    sequenceNumber: seqNum,
                    plaintext: adpcmFrame
                )
                var udpWriter = BinaryWriter(capacity: 10 + ciphertext.count)
                udpWriter.writeByte(Self.udpMagic)
                udpWriter.writeByte(outboundChannel)
                udpWriter.writeInt64(seqNum)
                udpWriter.writeBytes(ciphertext)
                try localUdp.send(udpWriter.data, to: targetEp)
            } catch {
                udpHealthy = false
            }
        } else {
            udpHealthy = false
        }

        if !udpHealthy {
            if ctrl is ServerlessRendezvousChannel.RendezvousStream {
                if let fallbackCipher = try? CryptoEngine.encryptFrame(
                    keyData: outboundAudioKey,
                    channelId: outboundChannel,
                    frameType: Self.frameAudioTcpFallback,
                    sequenceNumber: seqNum,
                    plaintext: adpcmFrame
                ) {
                    queueRendezvousAudioFrame(seqNum: seqNum, ciphertext: fallbackCipher)
                }
            } else {
                var fallbackWriter = BinaryWriter(capacity: 10 + adpcmFrame.count)
                fallbackWriter.writeInt64(seqNum)
                fallbackWriter.writeUInt16(UInt16(adpcmFrame.count))
                fallbackWriter.writeBytes(adpcmFrame)
                try? sendEncryptedControlFrame(frameType: Self.frameAudioTcpFallback, plaintext: fallbackWriter.data)
            }
        }
    }

    private func queueRendezvousAudioFrame(seqNum: Int64, ciphertext: Data) {
        var flushImmediately = false
        var scheduleDelayedFlush = false

        rendezvousAudioBatchLock.lock()
        if isClosed || currentState != .connectedSecure {
            rendezvousAudioBatchLock.unlock()
            return
        }
        pendingRendezvousAudioBatch.append(EncodedAudioFrame(seqNum: seqNum, ciphertext: ciphertext))
        let now = PosixSocketHelpers.currentMonotonicMs()
        if pendingRendezvousAudioBatch.count >= Self.rendezvousAudioMaxBatchFrames {
            flushImmediately = true
        } else if pendingRendezvousAudioBatch.count == 1
            && (now - lastRendezvousAudioFlushMs) >= Self.rendezvousAudioBatchIntervalMs {
            flushImmediately = true
        } else if !rendezvousAudioFlushScheduled {
            rendezvousAudioFlushScheduled = true
            scheduleDelayedFlush = true
        }
        rendezvousAudioBatchLock.unlock()

        if flushImmediately {
            flushRendezvousAudioBatch()
        } else if scheduleDelayedFlush {
            DispatchQueue.global(qos: .userInteractive).async { [weak self] in
                guard let self else { return }
                while !self.isClosed && self.currentState == .connectedSecure {
                    var waitMs: Int64 = 0
                    self.rendezvousAudioBatchLock.lock()
                    if self.pendingRendezvousAudioBatch.isEmpty {
                        self.rendezvousAudioFlushScheduled = false
                        self.rendezvousAudioBatchLock.unlock()
                        return
                    }
                    let elapsed = PosixSocketHelpers.currentMonotonicMs() - self.lastRendezvousAudioFlushMs
                    waitMs = Self.rendezvousAudioBatchIntervalMs - elapsed
                    if waitMs <= 0 {
                        self.rendezvousAudioFlushScheduled = false
                        self.rendezvousAudioBatchLock.unlock()
                        break
                    }
                    self.rendezvousAudioBatchLock.unlock()
                    Thread.sleep(forTimeInterval: Double(min(waitMs, Self.rendezvousAudioBatchIntervalMs)) / 1000.0)
                }
                self.flushRendezvousAudioBatch()
            }
        }
    }

    private func flushRendezvousAudioBatch() {
        rendezvousAudioBatchLock.lock()
        guard !pendingRendezvousAudioBatch.isEmpty else {
            rendezvousAudioBatchLock.unlock()
            return
        }
        let batch = pendingRendezvousAudioBatch
        pendingRendezvousAudioBatch.removeAll()
        lastRendezvousAudioFlushMs = PosixSocketHelpers.currentMonotonicMs()
        rendezvousAudioBatchLock.unlock()

        stateLock.lock()
        let ctrl = activeControlTransport
        stateLock.unlock()

        guard let rvStream = ctrl as? ServerlessRendezvousChannel.RendezvousStream,
              !isClosed, currentState == .connectedSecure else {
            return
        }

        var writer = BinaryWriter(capacity: 2 + batch.count * 200)
        writer.writeByte(Self.datagramMagicAudioBatch)
        writer.writeByte(UInt8(min(255, batch.count)))
        for item in batch.prefix(255) {
            writer.writeInt64(item.seqNum)
            writer.writeUInt16(UInt16(item.ciphertext.count))
            writer.writeBytes(item.ciphertext)
        }
        rvStream.sendDatagram(writer.data)
    }

    private func handleInboundRendezvousAudioDatagram(_ data: Data) {
        stateLock.lock()
        guard !_isClosed, _currentState == .connectedSecure, let keys = _sessionKeys else {
            stateLock.unlock()
            return
        }
        let hostRole = _isHostRole
        stateLock.unlock()

        guard data.count >= 2, data[data.startIndex] == Self.datagramMagicAudioBatch else {
            return
        }

        let expectedChannel = hostRole
            ? CryptoEngine.channelClientToHostAudio
            : CryptoEngine.channelHostToClientAudio
        let inboundAudioKey = keys.inboundAudioKeyData(isHost: hostRole)

        var reader = BinaryReader(data: data.dropFirst())
        guard let countU8 = try? reader.readUInt8() else { return }
        let count = Int(countU8)
        guard (1...32).contains(count) else { return }

        for _ in 0..<count {
            guard let audioSeq = try? reader.readInt64(),
                  let cipherLenU16 = try? reader.readUInt16() else { return }
            let cipherLen = Int(cipherLenU16)
            guard cipherLen >= CryptoEngine.gcmTagBytes && cipherLen <= 1200,
                  let ciphertext = try? reader.readBytes(count: cipherLen) else {
                return
            }

            if !audioReplayWindow.isPotentiallyValid(audioSeq) {
                continue
            }
            if let adpcm = try? CryptoEngine.decryptFrame(
                keyData: inboundAudioKey,
                channelId: expectedChannel,
                frameType: Self.frameAudioTcpFallback,
                sequenceNumber: audioSeq,
                ciphertext: ciphertext
            ), !adpcm.isEmpty, audioReplayWindow.checkAndAccept(audioSeq) {
                for l in currentListeners() {
                    l.onEncryptedAudioFrameReceived(sequenceNumber: audioSeq, adpcmFrame: adpcm)
                }
            }
        }
    }

    @discardableResult
    public func sendTextMessage(_ text: String) throws -> ChatMessage? {
        let cleanText = text.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !cleanText.isEmpty else { return nil }
        guard cleanText.utf8.count <= 32_768 else {
            throw BinaryCodecError.utfTooLong(cleanText.utf8.count)
        }
        guard currentState == .connectedSecure else {
            throw NSError(
                domain: "P2PSessionManager",
                code: -2,
                userInfo: [NSLocalizedDescriptionKey: "Cannot send message before encrypted session is connected"]
            )
        }

        let msgId = UUID().uuidString
        let now = InviteToken.currentEpochMs()

        stateLock.lock()
        let sender = _localDisplayName
        let msg = ChatMessage.createText(
            messageId: msgId,
            senderName: sender,
            isOutgoing: true,
            text: cleanText,
            timestampMs: now
        )
        _chatHistory.append(msg)
        stateLock.unlock()

        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            guard let self else { return }
            do {
                var writer = BinaryWriter(capacity: 64 + cleanText.utf8.count)
                try writer.writeUTF(msgId)
                try writer.writeUTF(sender)
                writer.writeInt64(now)
                try writer.writeUTF(cleanText)
                try self.sendEncryptedControlFrame(frameType: Self.frameTextMessage, plaintext: writer.data)
            } catch {
                self.notifySecurityAlert("Failed to send text message: \(error.localizedDescription)")
            }
        }

        return msg
    }

    @discardableResult
    public func sendImage(_ jpegBytes: Data) throws -> ChatMessage {
        guard !jpegBytes.isEmpty else {
            throw ImageCompressorError.emptyImageData
        }
        guard jpegBytes.count <= ImageCompressor.maxImageBytes else {
            throw ImageCompressorError.exceedsSizeLimit(jpegBytes.count)
        }
        guard currentState == .connectedSecure else {
            throw NSError(
                domain: "P2PSessionManager",
                code: -3,
                userInfo: [NSLocalizedDescriptionKey: "Cannot send image before encrypted session is connected"]
            )
        }

        let imageId = UUID().uuidString
        let now = InviteToken.currentEpochMs()

        stateLock.lock()
        let sender = _localDisplayName
        var msg = ChatMessage.createImage(
            messageId: imageId,
            senderName: sender,
            isOutgoing: true,
            imageBytes: jpegBytes,
            timestampMs: now,
            isDelivered: false
        )
        msg.transferProgress = 0
        _chatHistory.append(msg)
        stateLock.unlock()

        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            guard let self else { return }
            do {
                let sha256 = CryptoEngine.sha256(jpegBytes)
                let totalChunks = (jpegBytes.count + Self.imageChunkSize - 1) / Self.imageChunkSize

                var headerWriter = BinaryWriter(capacity: 128)
                try headerWriter.writeUTF(imageId)
                try headerWriter.writeUTF(sender)
                headerWriter.writeInt32(Int32(jpegBytes.count))
                headerWriter.writeInt32(Int32(totalChunks))
                headerWriter.writeByte(UInt8(sha256.count))
                headerWriter.writeBytes(sha256)
                try self.sendEncryptedControlFrame(frameType: Self.frameImageHeader, plaintext: headerWriter.data)

                for idx in 0..<totalChunks {
                    let offset = idx * Self.imageChunkSize
                    let len = min(Self.imageChunkSize, jpegBytes.count - offset)
                    let slice = jpegBytes.subdata(in: offset..<(offset + len))

                    var chunkWriter = BinaryWriter(capacity: len + 48)
                    try chunkWriter.writeUTF(imageId)
                    chunkWriter.writeInt32(Int32(idx))
                    chunkWriter.writeInt32(Int32(len))
                    chunkWriter.writeBytes(slice)
                    try self.sendEncryptedControlFrame(frameType: Self.frameImageChunk, plaintext: chunkWriter.data)

                    let progress = ((idx + 1) * 100) / totalChunks
                    self.updateMessageProgress(messageId: imageId, progress: progress)
                }
            } catch {
                self.notifySecurityAlert("Image transfer error: \(error.localizedDescription)")
            }
        }

        return msg
    }

    public func sendMuteState(_ isMuted: Bool) {
        guard currentState == .connectedSecure else { return }
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            guard let self else { return }
            let code = isMuted ? Self.ctrlMuteOn : Self.ctrlMuteOff
            try? self.sendEncryptedControlFrame(frameType: Self.frameCallControl, plaintext: Data([code]))
        }
    }

    private func sendEncryptedControlFrame(frameType: UInt8, plaintext: Data) throws {
        guard !isClosed else { return }
        try writeEncryptedControlFrameInternal(frameType: frameType, plaintext: plaintext)
    }

    private func writeEncryptedControlFrameInternal(frameType: UInt8, plaintext: Data) throws {
        stateLock.lock()
        guard let keys = _sessionKeys, let out = activeControlTransport else {
            stateLock.unlock()
            return
        }
        let hostRole = _isHostRole
        stateLock.unlock()

        let outboundChannel = hostRole
            ? CryptoEngine.channelHostToClientCtrl
            : CryptoEngine.channelClientToHostCtrl
        let outboundKey = keys.outboundControlKeyData(isHost: hostRole)

        tcpWriteLock.lock()
        defer { tcpWriteLock.unlock() }

        stateLock.lock()
        outboundControlSeq += 1
        let seqNum = outboundControlSeq
        stateLock.unlock()

        let ciphertext = try CryptoEngine.encryptFrame(
            keyData: outboundKey,
            channelId: outboundChannel,
            frameType: frameType,
            sequenceNumber: seqNum,
            plaintext: plaintext
        )

        var frameWriter = BinaryWriter(capacity: 13 + ciphertext.count)
        frameWriter.writeByte(frameType)
        frameWriter.writeInt64(seqNum)
        frameWriter.writeInt32(Int32(ciphertext.count))
        frameWriter.writeBytes(ciphertext)
        try out.writeAll(frameWriter.data)
        try out.flush()
    }

    // MARK: - State & History Updates

    private func incrementBlockedIntruders() {
        stateLock.lock()
        _blockedIntruderAttempts += 1
        stateLock.unlock()
    }

    private func updateMessageProgress(messageId: String, progress: Int) {
        var updatedMsg: ChatMessage?
        stateLock.lock()
        if let idx = _chatHistory.firstIndex(where: { $0.messageId == messageId }) {
            _chatHistory[idx].transferProgress = progress
            updatedMsg = _chatHistory[idx]
        }
        stateLock.unlock()

        if let updatedMsg {
            for l in currentListeners() {
                l.onChatMessageUpdated(updatedMsg)
            }
        }
    }

    private func markMessageDelivered(_ messageId: String) {
        var updatedMsg: ChatMessage?
        stateLock.lock()
        if let idx = _chatHistory.firstIndex(where: { $0.messageId == messageId }) {
            _chatHistory[idx].isDelivered = true
            _chatHistory[idx].transferProgress = 100
            updatedMsg = _chatHistory[idx]
        }
        stateLock.unlock()

        if let updatedMsg {
            for l in currentListeners() {
                l.onChatMessageUpdated(updatedMsg)
            }
        }
    }

    private func addSystemMessage(_ text: String) {
        let sys = ChatMessage.createSystem(text)
        stateLock.lock()
        _chatHistory.append(sys)
        stateLock.unlock()
        for l in currentListeners() {
            l.onChatMessageReceived(sys)
        }
    }

    private func notifySecurityAlert(_ alert: String) {
        addSystemMessage("SECURITY: \(alert)")
        for l in currentListeners() {
            l.onSecurityAlert(alert)
        }
    }

    private func updateState(_ newState: State, statusMessage: String) {
        stateLock.lock()
        _currentState = newState
        stateLock.unlock()
        for l in currentListeners() {
            l.onStateChanged(newState: newState, statusMessage: statusMessage)
        }
    }

    /// Ends a host waiting session cleanly when its one-time `InviteToken` TTL expires before any peer joins.
    @discardableResult
    public func expireHostingInviteIfStillWaiting() -> Bool {
        stateLock.lock()
        guard !_isClosed,
              _currentState == .hostingWaiting,
              !_isSessionLocked,
              let token = _activeInviteToken,
              token.isExpired() else {
            stateLock.unlock()
            return false
        }
        stateLock.unlock()
        updateState(.disconnected, statusMessage: "One-time invite link expired.")
        close()
        return true
    }

    public func close() {
        rendezvousAudioBatchLock.lock()
        pendingRendezvousAudioBatch.removeAll()
        rendezvousAudioFlushScheduled = false
        rendezvousAudioBatchLock.unlock()

        stateLock.lock()
        if _isClosed {
            stateLock.unlock()
            return
        }
        _isClosed = true
        let shouldSendHangup = (_currentState == .connectedSecure && activeControlTransport != nil && _sessionKeys != nil)
        let connToClose = activeControlTransport
        let hostRvToClose = hostRendezvousChannel
        let clientRvToClose = clientRendezvousChannel
        let ssToClose = serverSocket
        let udpToClose = udpSocket
        let racingHandlesToClose = Array(activeRacingTcpHandles.values)
        let prevState = _currentState

        serverSocket = nil
        udpSocket = nil
        hostRendezvousChannel = nil
        clientRendezvousChannel = nil
        activeRacingTcpHandles.removeAll()
        stateLock.unlock()

        ssToClose?.close()
        udpToClose?.close()
        for handle in racingHandlesToClose {
            handle.close()
        }

        if prevState != .disconnected && prevState != .error {
            updateState(.disconnected, statusMessage: "Call ended")
        }

        let teardown: @Sendable () -> Void = { [weak self] in
            if shouldSendHangup {
                try? self?.writeEncryptedControlFrameInternal(
                    frameType: Self.frameCallControl,
                    plaintext: Data([Self.ctrlEndCall])
                )
            }
            self?.stateLock.lock()
            self?.activeControlTransport = nil
            self?.stateLock.unlock()

            connToClose?.close()
            hostRvToClose?.close()
            clientRvToClose?.close()
        }

        if Thread.isMainThread {
            DispatchQueue.global(qos: .userInitiated).async(execute: teardown)
        } else {
            teardown()
        }
    }

    // MARK: - Wire Helpers

    private static func writeUdpCandidates(_ writer: inout BinaryWriter, candidates: [SocketEndpoint]) throws {
        if candidates.isEmpty {
            writer.writeByte(0)
            return
        }
        let count = min(16, candidates.count)
        writer.writeByte(UInt8(count))
        for i in 0..<count {
            let cand = candidates[i]
            let ip = NetworkUtils.stripIpv6Zone(cand.host) ?? cand.host
            try writer.writeUTF(ip)
            writer.writeInt32(Int32(cand.port))
        }
    }

    private static func readUdpCandidates(from reader: inout BinaryReader) -> [SocketEndpoint] {
        var result = [SocketEndpoint]()
        guard reader.remainingByteCount > 0,
              let countU8 = try? reader.readUInt8() else {
            return result
        }
        let count = Int(countU8)
        guard (1...32).contains(count) else { return result }

        for _ in 0..<count {
            guard let ip = try? reader.readUTF(),
                  let port32 = try? reader.readInt32() else {
                break
            }
            addNumericCandidate(&result, ip: ip, port: Int(port32))
        }
        return result
    }

    @discardableResult
    private static func addNumericCandidate(_ list: inout [SocketEndpoint], ip: String?, port: Int) -> Bool {
        guard let cleanIp = NetworkUtils.stripIpv6Zone(ip), !cleanIp.isEmpty, (1...65535).contains(port) else {
            return false
        }
        var in4 = in_addr()
        var in6 = in6_addr()
        guard inet_pton(AF_INET, cleanIp, &in4) == 1 || inet_pton(AF_INET6, cleanIp, &in6) == 1 else {
            return false
        }
        return addUniqueCandidate(&list, SocketEndpoint(host: cleanIp, port: port))
    }

    @discardableResult
    private static func addUniqueCandidate(_ list: inout [SocketEndpoint], _ candidate: SocketEndpoint) -> Bool {
        guard (1...65535).contains(candidate.port), !candidate.host.isEmpty else { return false }
        if !list.contains(candidate) && list.count < 24 {
            list.append(candidate)
            return true
        }
        return false
    }

    @discardableResult
    private static func addPriorityCandidate(_ list: inout [SocketEndpoint], _ candidate: SocketEndpoint) -> Bool {
        guard (1...65535).contains(candidate.port), !candidate.host.isEmpty else { return false }
        if let existingIdx = list.firstIndex(of: candidate) {
            if existingIdx == 0 { return false }
            list.remove(at: existingIdx)
        }
        list.insert(candidate, at: 0)
        while list.count > 24 {
            list.removeLast()
        }
        return true
    }

    private struct PlainFrame {
        let frameType: UInt8
        let payload: Data
    }

    private static func sendPlainHandshakeFrame(
        to stream: ByteStreamTransport,
        frameType: UInt8,
        payload: Data
    ) throws {
        var writer = BinaryWriter(capacity: 5 + payload.count)
        writer.writeByte(frameType)
        writer.writeInt32(Int32(payload.count))
        writer.writeBytes(payload)
        try stream.writeAll(writer.data)
        try stream.flush()
    }

    private static func readPlainHandshakeFrame(from stream: ByteStreamTransport) throws -> PlainFrame {
        let type = try stream.readByte()
        var lenReader = BinaryReader(data: try stream.readFully(count: 4))
        let len = Int(try lenReader.readInt32())
        guard (0...32768).contains(len) else {
            throw SocketIOError.invalidEndpoint("Invalid handshake frame length: \(len)")
        }
        let payload = try stream.readFully(count: len)
        return PlainFrame(frameType: type, payload: payload)
    }

    // MARK: - Chunked Image Reassembly & SHA-256 Verification

    private final class IncomingImageTransfer: @unchecked Sendable {
        let imageId: String
        let senderName: String
        let totalBytes: Int
        let totalChunks: Int
        let expectedSha256: Data
        private let lock = NSLock()
        private var chunks: [Data?]
        private var receivedChunks = 0
        private var accumulatedBytes = 0

        init(
            imageId: String,
            senderName: String,
            totalBytes: Int,
            totalChunks: Int,
            expectedSha256: Data
        ) {
            self.imageId = imageId
            self.senderName = senderName
            self.totalBytes = totalBytes
            self.totalChunks = totalChunks
            self.expectedSha256 = expectedSha256
            self.chunks = [Data?](repeating: nil, count: totalChunks)
        }

        func addChunk(index: Int, data: Data) -> Bool {
            lock.lock()
            defer { lock.unlock() }
            guard (0..<totalChunks).contains(index), chunks[index] == nil else {
                return false
            }
            guard accumulatedBytes + data.count <= totalBytes else {
                return false
            }
            chunks[index] = data
            accumulatedBytes += data.count
            receivedChunks += 1
            return receivedChunks == totalChunks
        }

        func reassembleAndVerify() -> Data? {
            lock.lock()
            defer { lock.unlock() }
            var full = Data(capacity: totalBytes)
            for chunk in chunks {
                guard let chunk else { return nil }
                full.append(chunk)
            }
            guard full.count == totalBytes else { return nil }
            let actualSha256 = CryptoEngine.sha256(full)
            guard CryptoEngine.constantTimeEquals(expectedSha256, actualSha256) else {
                return nil
            }
            return full
        }
    }
}
