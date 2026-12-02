import Darwin
import Foundation

/// Lightweight, zero-dependency RFC 5389 STUN Client matching Android `com.pigeon.voice.net.StunClient`.
/// Queries redundant public STUN servers (`stun.l.google.com:19302`, `stun.cloudflare.com:3478`,
/// `stun1.l.google.com:19302`) in parallel on the active voice `PosixUdpSocket` to discover
/// the external NAT-mapped `publicIp:publicPort` for direct bidirectional UDP hole punching.
public enum StunClient {
    public static let stunHeaderBytes = 20
    public static let transactionIdBytes = 12
    public static let msgBindingRequest: UInt16 = 0x0001
    public static let msgBindingSuccessResponse: UInt16 = 0x0101
    public static let magicCookie: UInt32 = 0x2112_A442

    public static let attrMappedAddress: UInt16 = 0x0001
    public static let attrXorMappedAddress: UInt16 = 0x0020
    public static let attrXorMappedAddressAlt: UInt16 = 0x8020

    public static let familyIpv4: UInt8 = 0x01
    public static let familyIpv6: UInt8 = 0x02

    public static let defaultTimeoutMs = 1000

    private static let magicCookieBytes: [UInt8] = [0x21, 0x12, 0xA4, 0x42]

    private static let defaultPublicStunHosts: [(String, Int)] = [
        ("stun.l.google.com", 19302),
        ("stun.cloudflare.com", 3478),
        ("stun1.l.google.com", 19302)
    ]

    private static let fallbackNumericStunEndpoints: [(String, Int)] = [
        ("162.159.207.0", 3478),
        ("74.125.250.129", 19302)
    ]

    private static let dnsCacheTtlMs: Int64 = 5 * 60 * 1000
    private static let cacheLock = NSLock()
    nonisolated(unsafe) private static var cachedDefaultServers: [SocketEndpoint] = []
    nonisolated(unsafe) private static var cachedTimestampMs: Int64 = 0

    private final class EndpointCollector: @unchecked Sendable {
        private let lock = NSLock()
        private var items: [SocketEndpoint] = []

        func appendUnique(_ endpoint: SocketEndpoint) {
            lock.lock()
            if !items.contains(endpoint) {
                items.append(endpoint)
            }
            lock.unlock()
        }

        func snapshot(appendingFallbacks fallbacks: [(String, Int)]) -> [SocketEndpoint] {
            lock.lock()
            defer { lock.unlock() }
            for (ip, port) in fallbacks {
                let ep = SocketEndpoint(host: ip, port: port)
                if !items.contains(ep) {
                    items.append(ep)
                }
            }
            return items
        }
    }

    public struct StunEndpoint: Equatable, Hashable, Sendable, CustomStringConvertible {
        public let publicIp: String
        public let publicPort: Int

        public init(publicIp: String, publicPort: Int) throws {
            guard let cleaned = NetworkUtils.stripIpv6Zone(publicIp), !cleaned.isEmpty else {
                throw SocketIOError.invalidEndpoint("Empty STUN IP")
            }
            guard (1...65535).contains(publicPort) else {
                throw SocketIOError.invalidEndpoint("Invalid STUN port \(publicPort)")
            }
            self.publicIp = cleaned
            self.publicPort = publicPort
        }

        public var socketEndpoint: SocketEndpoint {
            SocketEndpoint(host: publicIp, port: publicPort)
        }

        public var description: String {
            publicIp.contains(":") ? "[\(publicIp)]:\(publicPort)" : "\(publicIp):\(publicPort)"
        }
    }

    public static func getDefaultStunServers() -> [SocketEndpoint] {
        let now = InviteToken.currentEpochMs()
        cacheLock.lock()
        if !cachedDefaultServers.isEmpty && (now - cachedTimestampMs) < dnsCacheTtlMs {
            let copy = cachedDefaultServers
            cacheLock.unlock()
            return copy
        }
        cacheLock.unlock()

        let group = DispatchGroup()
        let collector = EndpointCollector()

        for (host, port) in defaultPublicStunHosts {
            group.enter()
            DispatchQueue.global(qos: .userInitiated).async {
                defer { group.leave() }
                if let resolved = try? SocketEndpoint(host: host, port: port).resolvedNumericEndpoint() {
                    collector.appendUnique(resolved)
                }
            }
        }
        _ = group.wait(timeout: .now() + .milliseconds(500))

        let finalServers = collector.snapshot(appendingFallbacks: fallbackNumericStunEndpoints)

        if !finalServers.isEmpty {
            cacheLock.lock()
            cachedDefaultServers = finalServers
            cachedTimestampMs = InviteToken.currentEpochMs()
            cacheLock.unlock()
        }
        return finalServers
    }

    public static func discoverPublicEndpoint(udpSocket: PosixUdpSocket?) -> StunEndpoint? {
        guard let udpSocket, !udpSocket.isClosed else { return nil }
        let servers = getDefaultStunServers()
        guard !servers.isEmpty else { return nil }
        return discoverPublicEndpoint(
            udpSocket: udpSocket,
            stunServers: servers,
            totalTimeoutMs: defaultTimeoutMs
        )
    }

    public static func discoverPublicEndpoint(
        udpSocket: PosixUdpSocket?,
        stunServers: [SocketEndpoint],
        totalTimeoutMs: Int,
        shouldCancel: (() -> Bool)? = nil
    ) -> StunEndpoint? {
        guard let udpSocket, !udpSocket.isClosed, !stunServers.isEmpty else { return nil }
        if shouldCancel?() == true { return nil }

        var validServers = [SocketEndpoint]()
        for srv in stunServers {
            if shouldCancel?() == true { return nil }
            if let resolved = try? srv.resolvedNumericEndpoint(), !validServers.contains(resolved) {
                validServers.append(resolved)
            }
        }
        guard !validServers.isEmpty else { return nil }

        let effectiveTimeoutMs = max(100, totalTimeoutMs)
        let previousTimeout = udpSocket.soTimeoutMs
        defer {
            if !udpSocket.isClosed {
                udpSocket.soTimeoutMs = previousTimeout
            }
        }

        let txId = CryptoEngine.randomBytes(transactionIdBytes)
        guard let requestBytes = try? buildBindingRequest(transactionId: txId) else {
            return nil
        }

        sendBindingRequestsToAll(udpSocket: udpSocket, servers: validServers, requestBytes: requestBytes)

        let startMs = PosixSocketHelpers.currentMonotonicMs()
        let deadlineMs = startMs + Int64(effectiveTimeoutMs)
        let retryAtMs = startMs + max(80, Int64(effectiveTimeoutMs / 2))
        var retried = false

        while PosixSocketHelpers.currentMonotonicMs() < deadlineMs && !udpSocket.isClosed {
            if shouldCancel?() == true {
                break
            }
            let now = PosixSocketHelpers.currentMonotonicMs()
            if !retried && now >= retryAtMs {
                retried = true
                sendBindingRequestsToAll(udpSocket: udpSocket, servers: validServers, requestBytes: requestBytes)
            }

            let remaining = Int(max(20, deadlineMs - now))
            let rawSlice = retried ? remaining : Int(max(20, min(Int64(remaining), retryAtMs - now)))
            let sliceTimeout = (shouldCancel != nil) ? min(50, rawSlice) : rawSlice
            udpSocket.soTimeoutMs = sliceTimeout

            do {
                let (pktData, _) = try udpSocket.receive(maxBytes: 512)
                if let endpoint = parseBindingResponse(data: pktData, expectedTransactionId: txId) {
                    return endpoint
                }
            } catch SocketIOError.timeout {
                continue
            } catch {
                break
            }
        }
        return nil
    }

    private static func sendBindingRequestsToAll(
        udpSocket: PosixUdpSocket,
        servers: [SocketEndpoint],
        requestBytes: Data
    ) {
        for srv in servers {
            if udpSocket.isClosed { break }
            try? udpSocket.send(requestBytes, to: srv)
        }
    }

    public static func buildBindingRequest(transactionId: Data) throws -> Data {
        guard transactionId.count == transactionIdBytes else {
            throw SocketIOError.invalidEndpoint("STUN Transaction ID must be 12 bytes")
        }
        var writer = BinaryWriter(capacity: stunHeaderBytes)
        writer.writeUInt16(msgBindingRequest)
        writer.writeUInt16(0)
        writer.writeInt32(Int32(bitPattern: magicCookie))
        writer.writeBytes(transactionId)
        return writer.data
    }

    /// Builds a valid RFC 5389 STUN Binding Success Response (`0x0101`) with `XOR-MAPPED-ADDRESS` (`0x0020`).
    public static func buildBindingResponse(
        transactionId: Data,
        mappedIp: String,
        mappedPort: Int
    ) throws -> Data {
        guard transactionId.count == transactionIdBytes else {
            throw SocketIOError.invalidEndpoint("STUN Transaction ID must be 12 bytes")
        }
        let cleanIp = NetworkUtils.stripIpv6Zone(mappedIp) ?? mappedIp
        var in4 = in_addr()
        var in6 = in6_addr()
        let rawIp: [UInt8]
        let isIpv6: Bool

        if inet_pton(AF_INET, cleanIp, &in4) == 1 {
            rawIp = withUnsafeBytes(of: &in4) { Array($0) }
            isIpv6 = false
        } else if inet_pton(AF_INET6, cleanIp, &in6) == 1 {
            rawIp = withUnsafeBytes(of: &in6) { Array($0) }
            isIpv6 = true
        } else {
            throw SocketIOError.invalidEndpoint(mappedIp)
        }

        let attrValueLen: UInt16 = isIpv6 ? 20 : 8
        var writer = BinaryWriter(capacity: stunHeaderBytes + 4 + Int(attrValueLen))
        writer.writeUInt16(msgBindingSuccessResponse)
        writer.writeUInt16(4 + attrValueLen)
        writer.writeInt32(Int32(bitPattern: magicCookie))
        writer.writeBytes(transactionId)

        writer.writeUInt16(attrXorMappedAddress)
        writer.writeUInt16(attrValueLen)
        writer.writeByte(0x00)
        writer.writeByte(isIpv6 ? familyIpv6 : familyIpv4)

        let xorPort = UInt16(mappedPort & 0xFFFF) ^ UInt16(magicCookie >> 16)
        writer.writeUInt16(xorPort)

        let txBytes = Array(transactionId)
        var xorIp = [UInt8](repeating: 0, count: rawIp.count)
        for i in 0..<4 {
            xorIp[i] = rawIp[i] ^ magicCookieBytes[i]
        }
        if isIpv6 {
            for i in 4..<16 {
                xorIp[i] = rawIp[i] ^ txBytes[i - 4]
            }
        }
        writer.writeBytes(xorIp)
        return writer.data
    }

    public static func parseBindingResponse(data: Data?, expectedTransactionId: Data?) -> StunEndpoint? {
        guard let data, let expectedTransactionId,
              expectedTransactionId.count == transactionIdBytes,
              data.count >= stunHeaderBytes else {
            return nil
        }

        let bytes = Array(data)
        let txBytes = Array(expectedTransactionId)

        let msgType = (UInt16(bytes[0]) << 8) | UInt16(bytes[1])
        guard msgType == msgBindingSuccessResponse else { return nil }

        let msgLen = Int((UInt16(bytes[2]) << 8) | UInt16(bytes[3]))
        guard msgLen >= 0, stunHeaderBytes + msgLen <= bytes.count else { return nil }

        for i in 0..<4 where bytes[4 + i] != magicCookieBytes[i] {
            return nil
        }
        for i in 0..<transactionIdBytes where bytes[8 + i] != txBytes[i] {
            return nil
        }

        var fallbackMapped: StunEndpoint?
        var pos = stunHeaderBytes
        let limit = stunHeaderBytes + msgLen

        while pos + 4 <= limit {
            let attrType = (UInt16(bytes[pos]) << 8) | UInt16(bytes[pos + 1])
            let attrLen = Int((UInt16(bytes[pos + 2]) << 8) | UInt16(bytes[pos + 3]))
            let valOffset = pos + 4
            guard attrLen >= 0, valOffset + attrLen <= limit else { break }

            if attrType == attrXorMappedAddress || attrType == attrXorMappedAddressAlt {
                if let xorEp = parseAddressAttribute(
                    bytes: bytes,
                    valOffset: valOffset,
                    attrLen: attrLen,
                    isXor: true,
                    txBytes: txBytes
                ) {
                    return xorEp
                }
            } else if attrType == attrMappedAddress && fallbackMapped == nil {
                fallbackMapped = parseAddressAttribute(
                    bytes: bytes,
                    valOffset: valOffset,
                    attrLen: attrLen,
                    isXor: false,
                    txBytes: txBytes
                )
            }

            let paddedAttrLen = (attrLen + 3) & ~3
            pos = valOffset + paddedAttrLen
        }

        return fallbackMapped
    }

    private static func parseAddressAttribute(
        bytes: [UInt8],
        valOffset: Int,
        attrLen: Int,
        isXor: Bool,
        txBytes: [UInt8]
    ) -> StunEndpoint? {
        guard attrLen >= 8 else { return nil }
        let family = bytes[valOffset + 1]
        let rawPort = (UInt16(bytes[valOffset + 2]) << 8) | UInt16(bytes[valOffset + 3])
        let port = Int(isXor ? (rawPort ^ UInt16(magicCookie >> 16)) : rawPort)
        guard (1...65535).contains(port) else { return nil }

        if family == familyIpv4 {
            var ipBytes = [UInt8](repeating: 0, count: 4)
            for i in 0..<4 {
                let b = bytes[valOffset + 4 + i]
                ipBytes[i] = isXor ? (b ^ magicCookieBytes[i]) : b
            }
            var in4 = in_addr()
            ipBytes.withUnsafeBytes { src in
                withUnsafeMutableBytes(of: &in4) { dst in
                    dst.copyBytes(from: src)
                }
            }
            var buf = [CChar](repeating: 0, count: Int(INET_ADDRSTRLEN))
            guard inet_ntop(AF_INET, &in4, &buf, socklen_t(INET_ADDRSTRLEN)) != nil else { return nil }
            return try? StunEndpoint(publicIp: String(cString: buf), publicPort: port)
        } else if family == familyIpv6 {
            guard attrLen >= 20 else { return nil }
            var ipBytes = [UInt8](repeating: 0, count: 16)
            for i in 0..<4 {
                let b = bytes[valOffset + 4 + i]
                ipBytes[i] = isXor ? (b ^ magicCookieBytes[i]) : b
            }
            for i in 4..<16 {
                let b = bytes[valOffset + 4 + i]
                ipBytes[i] = isXor ? (b ^ txBytes[i - 4]) : b
            }
            var in6 = in6_addr()
            ipBytes.withUnsafeBytes { src in
                withUnsafeMutableBytes(of: &in6) { dst in
                    dst.copyBytes(from: src)
                }
            }
            var buf = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
            guard inet_ntop(AF_INET6, &in6, &buf, socklen_t(INET6_ADDRSTRLEN)) != nil else { return nil }
            return try? StunEndpoint(publicIp: String(cString: buf), publicPort: port)
        }
        return nil
    }
}
