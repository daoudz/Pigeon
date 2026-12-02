import Darwin
import Foundation
import Network

public enum SocketIOError: Error, LocalizedError, Equatable {
    case closed
    case timeout
    case eof
    case resolutionFailed(String)
    case systemError(String, Int32)
    case invalidEndpoint(String)

    public var errorDescription: String? {
        switch self {
        case .closed:
            return "Socket is closed"
        case .timeout:
            return "Socket operation timed out"
        case .eof:
            return "End of stream"
        case .resolutionFailed(let host):
            return "DNS resolution failed for \(host)"
        case .systemError(let op, let code):
            return "\(op) failed (errno \(code): \(String(cString: strerror(code))))"
        case .invalidEndpoint(let msg):
            return "Invalid endpoint: \(msg)"
        }
    }
}

/// Represents an IP/hostname + port endpoint (`InetSocketAddress` equivalent).
public struct SocketEndpoint: Hashable, Sendable, CustomStringConvertible {
    public let host: String
    public let port: Int

    public init(host: String, port: Int) {
        self.host = NetworkUtils.stripIpv6Zone(host) ?? host.trimmingCharacters(in: .whitespacesAndNewlines)
        self.port = port
    }

    public var isIPv6: Bool {
        host.contains(":")
    }

    public var description: String {
        isIPv6 ? "[\(host)]:\(port)" : "\(host):\(port)"
    }

    /// Resolves hostname or numeric IP to a concrete numeric IP string (`IPv4` or `IPv6`),
    /// preserving the OS's RFC 6724 destination address priority from `getaddrinfo`.
    public func resolvedNumericEndpoint() throws -> SocketEndpoint {
        var in4 = in_addr()
        if inet_pton(AF_INET, host, &in4) == 1 {
            return self
        }
        var in6 = in6_addr()
        if inet_pton(AF_INET6, host, &in6) == 1 {
            return self
        }
        return try resolveViaAddrInfo(sockType: SOCK_DGRAM, preferIPv6ForNat64: false)
    }

    /// Queries `getaddrinfo(AF_UNSPEC)` even for IPv4 literals so iOS DNS64/NAT64 (`64:ff9b::/96`)
    /// networks can synthesize an IPv6 endpoint when `AF_INET` is unreachable (Apple TN2437).
    internal func resolvedSynthesizedEndpoint(sockType: Int32) throws -> SocketEndpoint {
        try resolveViaAddrInfo(sockType: sockType, preferIPv6ForNat64: true)
    }

    internal static func selectEndpointFromAddrCandidates(
        _ candidates: [(family: Int32, host: String)],
        port: Int,
        preferIPv6ForNat64: Bool
    ) -> SocketEndpoint? {
        guard !candidates.isEmpty else { return nil }
        if !preferIPv6ForNat64 {
            return SocketEndpoint(host: candidates[0].host, port: port)
        }
        // Prefer synthesized non-IPv4-mapped AF_INET6 (e.g. 64:ff9b::/96 or carrier Pref64) even if AF_INET appears earlier
        if let pureV6 = candidates.first(where: {
            $0.family == AF_INET6 && !$0.host.lowercased().hasPrefix("::ffff:")
        }) {
            return SocketEndpoint(host: pureV6.host, port: port)
        }
        if let anyV6 = candidates.first(where: { $0.family == AF_INET6 }) {
            return SocketEndpoint(host: anyV6.host, port: port)
        }
        return SocketEndpoint(host: candidates[0].host, port: port)
    }

    private func resolveViaAddrInfo(sockType: Int32, preferIPv6ForNat64: Bool) throws -> SocketEndpoint {
        var hints = addrinfo()
        hints.ai_family = AF_UNSPEC
        hints.ai_socktype = sockType
        var resPtr: UnsafeMutablePointer<addrinfo>?
        let status = getaddrinfo(host, String(port), &hints, &resPtr)
        guard status == 0, let first = resPtr else {
            throw SocketIOError.resolutionFailed(host)
        }
        defer { freeaddrinfo(resPtr) }

        var candidates = [(family: Int32, host: String)]()
        var cursor: UnsafeMutablePointer<addrinfo>? = first
        while let ai = cursor {
            if ai.pointee.ai_family == AF_INET, let sa = ai.pointee.ai_addr {
                var sin = sa.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { $0.pointee }
                var buf = [CChar](repeating: 0, count: Int(INET_ADDRSTRLEN))
                if inet_ntop(AF_INET, &sin.sin_addr, &buf, socklen_t(INET_ADDRSTRLEN)) != nil {
                    candidates.append((AF_INET, String(cString: buf)))
                    if !preferIPv6ForNat64 { break }
                }
            } else if ai.pointee.ai_family == AF_INET6, let sa = ai.pointee.ai_addr {
                var sin6 = sa.withMemoryRebound(to: sockaddr_in6.self, capacity: 1) { $0.pointee }
                var buf = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
                if inet_ntop(AF_INET6, &sin6.sin6_addr, &buf, socklen_t(INET6_ADDRSTRLEN)) != nil,
                   let clean6 = NetworkUtils.stripIpv6Zone(String(cString: buf)),
                   !clean6.isEmpty {
                    candidates.append((AF_INET6, clean6))
                    if !preferIPv6ForNat64 { break }
                }
            }
            cursor = ai.pointee.ai_next
        }
        if let selected = Self.selectEndpointFromAddrCandidates(
            candidates,
            port: port,
            preferIPv6ForNat64: preferIPv6ForNat64
        ) {
            return selected
        }
        throw SocketIOError.resolutionFailed(host)
    }
}

internal enum PosixSocketHelpers {
    static func configureNoSigPipe(_ fd: Int32) {
        var one: Int32 = 1
        _ = setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, socklen_t(MemoryLayout<Int32>.size))
    }

    static func configureNonBlocking(_ fd: Int32, enabled: Bool) {
        let flags = fcntl(fd, F_GETFL, 0)
        guard flags >= 0 else { return }
        if enabled {
            _ = fcntl(fd, F_SETFL, flags | O_NONBLOCK)
        } else {
            _ = fcntl(fd, F_SETFL, flags & ~O_NONBLOCK)
        }
    }

    static func pollReadable(fd: Int32, timeoutMs: Int, isClosedCheck: () -> Bool) throws {
        let startMs = currentMonotonicMs()
        let infinite = timeoutMs <= 0

        while true {
            if isClosedCheck() {
                throw SocketIOError.closed
            }
            let sliceMs: Int32
            if infinite {
                sliceMs = 120
            } else {
                let elapsed = Int(currentMonotonicMs() - startMs)
                let remaining = timeoutMs - elapsed
                if remaining <= 0 {
                    throw SocketIOError.timeout
                }
                sliceMs = Int32(min(120, max(1, remaining)))
            }

            var pfd = pollfd(fd: fd, events: Int16(POLLIN), revents: 0)
            let rc = Darwin.poll(&pfd, 1, sliceMs)
            if rc > 0 {
                if (pfd.revents & Int16(POLLNVAL)) != 0 {
                    throw SocketIOError.closed
                }
                return
            } else if rc < 0 {
                let err = errno
                if err == EINTR {
                    continue
                }
                throw isClosedCheck() ? SocketIOError.closed : SocketIOError.systemError("poll(read)", err)
            }
        }
    }

    static func pollWritable(fd: Int32, timeoutMs: Int, isClosedCheck: () -> Bool) throws {
        let startMs = currentMonotonicMs()
        let effectiveTimeout = max(50, timeoutMs)

        while true {
            if isClosedCheck() {
                throw SocketIOError.closed
            }
            let elapsed = Int(currentMonotonicMs() - startMs)
            let remaining = effectiveTimeout - elapsed
            if remaining <= 0 {
                throw SocketIOError.timeout
            }
            let sliceMs = Int32(min(100, max(1, remaining)))
            var pfd = pollfd(fd: fd, events: Int16(POLLOUT), revents: 0)
            let rc = Darwin.poll(&pfd, 1, sliceMs)
            if rc > 0 {
                if (pfd.revents & Int16(POLLNVAL)) != 0 {
                    throw SocketIOError.closed
                }
                return
            } else if rc < 0 {
                let err = errno
                if err == EINTR { continue }
                throw isClosedCheck() ? SocketIOError.closed : SocketIOError.systemError("poll(write)", err)
            }
        }
    }

    static func currentMonotonicMs() -> Int64 {
        Int64(DispatchTime.now().uptimeNanoseconds / 1_000_000)
    }

    static func decodeSockAddr(_ storage: inout sockaddr_storage) -> SocketEndpoint? {
        let family = Int32(storage.ss_family)
        if family == AF_INET {
            return withUnsafePointer(to: &storage) { ptr in
                ptr.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { sinPtr in
                    var sin = sinPtr.pointee
                    var buf = [CChar](repeating: 0, count: Int(INET_ADDRSTRLEN))
                    guard inet_ntop(AF_INET, &sin.sin_addr, &buf, socklen_t(INET_ADDRSTRLEN)) != nil else {
                        return nil
                    }
                    let port = Int(UInt16(bigEndian: sin.sin_port))
                    return SocketEndpoint(host: String(cString: buf), port: port)
                }
            }
        } else if family == AF_INET6 {
            return withUnsafePointer(to: &storage) { ptr in
                ptr.withMemoryRebound(to: sockaddr_in6.self, capacity: 1) { sin6Ptr in
                    var sin6 = sin6Ptr.pointee
                    let port = Int(UInt16(bigEndian: sin6.sin6_port))
                    let raw = withUnsafeBytes(of: &sin6.sin6_addr) { Array($0) }
                    // Unwrap IPv4-mapped IPv6 ::ffff:a.b.c.d
                    if raw.prefix(10).allSatisfy({ $0 == 0 }) && raw[10] == 0xFF && raw[11] == 0xFF {
                        let ip4 = "\(raw[12]).\(raw[13]).\(raw[14]).\(raw[15])"
                        return SocketEndpoint(host: ip4, port: port)
                    }
                    var buf = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
                    guard inet_ntop(AF_INET6, &sin6.sin6_addr, &buf, socklen_t(INET6_ADDRSTRLEN)) != nil else {
                        return nil
                    }
                    let ip6 = NetworkUtils.stripIpv6Zone(String(cString: buf)) ?? String(cString: buf)
                    return SocketEndpoint(host: ip6, port: port)
                }
            }
        }
        return nil
    }
}

/// Thread-safe BSD UDP datagram socket supporting dual-stack IPv4 + IPv6 via native `AF_INET` + `AF_INET6` descriptors
/// (avoiding Darwin XNU `::ffff:` mapped-address routing quirks across loopback, Wi-Fi `en0`, and 5G `pdp_ip0`).
public final class PosixUdpSocket: @unchecked Sendable {
    private let stateLock = NSLock()
    private var fd4: Int32 = -1
    private var fd6: Int32 = -1
    private var closed = false
    private var _soTimeoutMs: Int = 0
    public let localPort: Int
    public let localPort6: Int

    public init(port: Int = 0, bindHost: String? = nil) throws {
        if let bindHost, !bindHost.isEmpty {
            if bindHost.contains(":") {
                let sock6 = try Self.openBoundUdp6(port: port, bindHost: bindHost)
                self.fd4 = -1
                self.fd6 = sock6.fd
                self.localPort = sock6.port
                self.localPort6 = sock6.port
            } else {
                let sock4 = try Self.openBoundUdp4(port: port, bindHost: bindHost)
                self.fd4 = sock4.fd
                self.fd6 = -1
                self.localPort = sock4.port
                self.localPort6 = sock4.port
            }
        } else {
            let sock4 = try Self.openBoundUdp4(port: port, bindHost: nil)
            self.fd4 = sock4.fd
            self.localPort = sock4.port
            if let sock6 = try? Self.openBoundUdp6(port: sock4.port, bindHost: nil) {
                self.fd6 = sock6.fd
                self.localPort6 = sock6.port
            } else if let anySock6 = try? Self.openBoundUdp6(port: 0, bindHost: nil) {
                self.fd6 = anySock6.fd
                self.localPort6 = anySock6.port
            } else {
                self.fd6 = -1
                self.localPort6 = sock4.port
            }
        }
    }

    private static func openBoundUdp4(port: Int, bindHost: String?) throws -> (fd: Int32, port: Int) {
        let sock = Darwin.socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP)
        guard sock >= 0 else {
            throw SocketIOError.systemError("socket(UDP4)", errno)
        }
        PosixSocketHelpers.configureNoSigPipe(sock)
        PosixSocketHelpers.configureNonBlocking(sock, enabled: true)
        var reuse: Int32 = 1
        _ = setsockopt(sock, SOL_SOCKET, SO_REUSEADDR, &reuse, socklen_t(MemoryLayout<Int32>.size))

        var sin = sockaddr_in()
        sin.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        sin.sin_family = sa_family_t(AF_INET)
        sin.sin_port = UInt16(port).bigEndian
        if let bindHost, !bindHost.isEmpty {
            guard inet_pton(AF_INET, bindHost, &sin.sin_addr) == 1 else {
                Darwin.close(sock)
                throw SocketIOError.invalidEndpoint(bindHost)
            }
        } else {
            sin.sin_addr.s_addr = INADDR_ANY.bigEndian
        }

        let bindRc = withUnsafePointer(to: &sin) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                Darwin.bind(sock, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        guard bindRc == 0 else {
            let err = errno
            Darwin.close(sock)
            throw SocketIOError.systemError("bind(UDP4)", err)
        }

        var boundSin = sockaddr_in()
        var len = socklen_t(MemoryLayout<sockaddr_in>.size)
        _ = withUnsafeMutablePointer(to: &boundSin) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                getsockname(sock, $0, &len)
            }
        }
        return (sock, Int(UInt16(bigEndian: boundSin.sin_port)))
    }

    private static func openBoundUdp6(port: Int, bindHost: String?) throws -> (fd: Int32, port: Int) {
        let sock = Darwin.socket(AF_INET6, SOCK_DGRAM, IPPROTO_UDP)
        guard sock >= 0 else {
            throw SocketIOError.systemError("socket(UDP6)", errno)
        }
        PosixSocketHelpers.configureNoSigPipe(sock)
        PosixSocketHelpers.configureNonBlocking(sock, enabled: true)
        var v6Only: Int32 = 1
        _ = setsockopt(sock, IPPROTO_IPV6, IPV6_V6ONLY, &v6Only, socklen_t(MemoryLayout<Int32>.size))
        var reuse: Int32 = 1
        _ = setsockopt(sock, SOL_SOCKET, SO_REUSEADDR, &reuse, socklen_t(MemoryLayout<Int32>.size))

        var sin6 = sockaddr_in6()
        sin6.sin6_len = UInt8(MemoryLayout<sockaddr_in6>.size)
        sin6.sin6_family = sa_family_t(AF_INET6)
        sin6.sin6_port = UInt16(port).bigEndian
        if let bindHost, !bindHost.isEmpty {
            guard inet_pton(AF_INET6, bindHost, &sin6.sin6_addr) == 1 else {
                Darwin.close(sock)
                throw SocketIOError.invalidEndpoint(bindHost)
            }
        } else {
            sin6.sin6_addr = in6addr_any
        }

        let bindRc = withUnsafePointer(to: &sin6) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                Darwin.bind(sock, $0, socklen_t(MemoryLayout<sockaddr_in6>.size))
            }
        }
        guard bindRc == 0 else {
            let err = errno
            Darwin.close(sock)
            throw SocketIOError.systemError("bind(UDP6)", err)
        }

        var boundSin6 = sockaddr_in6()
        var len = socklen_t(MemoryLayout<sockaddr_in6>.size)
        _ = withUnsafeMutablePointer(to: &boundSin6) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                getsockname(sock, $0, &len)
            }
        }
        return (sock, Int(UInt16(bigEndian: boundSin6.sin6_port)))
    }

    deinit {
        close()
    }

    public var isClosed: Bool {
        stateLock.lock()
        defer { stateLock.unlock() }
        return closed
    }

    public var soTimeoutMs: Int {
        get {
            stateLock.lock()
            defer { stateLock.unlock() }
            return _soTimeoutMs
        }
        set {
            stateLock.lock()
            defer { stateLock.unlock() }
            _soTimeoutMs = max(0, newValue)
        }
    }

    private func currentFds() throws -> (Int32, Int32) {
        stateLock.lock()
        defer { stateLock.unlock() }
        guard !closed, (fd4 >= 0 || fd6 >= 0) else {
            throw SocketIOError.closed
        }
        return (fd4, fd6)
    }

    public func send(_ data: Data, to endpoint: SocketEndpoint) throws {
        guard (1...65535).contains(endpoint.port) else {
            throw SocketIOError.invalidEndpoint(endpoint.description)
        }
        let resolved = try endpoint.resolvedNumericEndpoint()
        let (activeFd4, activeFd6) = try currentFds()

        if resolved.isIPv6 {
            guard activeFd6 >= 0 else {
                throw SocketIOError.invalidEndpoint("IPv6 UDP socket unavailable")
            }
            var sin6 = sockaddr_in6()
            sin6.sin6_len = UInt8(MemoryLayout<sockaddr_in6>.size)
            sin6.sin6_family = sa_family_t(AF_INET6)
            sin6.sin6_port = UInt16(resolved.port).bigEndian
            guard inet_pton(AF_INET6, resolved.host, &sin6.sin6_addr) == 1 else {
                throw SocketIOError.invalidEndpoint(resolved.host)
            }

            let sent = data.withUnsafeBytes { rawBuf in
                withUnsafePointer(to: &sin6) { sin6Ptr in
                    sin6Ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { saPtr in
                        Darwin.sendto(
                            activeFd6,
                            rawBuf.baseAddress,
                            data.count,
                            0,
                            saPtr,
                            socklen_t(MemoryLayout<sockaddr_in6>.size)
                        )
                    }
                }
            }
            if sent < 0 {
                throw isClosed ? SocketIOError.closed : SocketIOError.systemError("sendto(UDP6)", errno)
            }
        } else {
            guard activeFd4 >= 0 else {
                throw SocketIOError.invalidEndpoint("IPv4 UDP socket unavailable")
            }
            var sin = sockaddr_in()
            sin.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
            sin.sin_family = sa_family_t(AF_INET)
            sin.sin_port = UInt16(resolved.port).bigEndian
            guard inet_pton(AF_INET, resolved.host, &sin.sin_addr) == 1 else {
                throw SocketIOError.invalidEndpoint(resolved.host)
            }

            let sent = data.withUnsafeBytes { rawBuf in
                withUnsafePointer(to: &sin) { sinPtr in
                    sinPtr.withMemoryRebound(to: sockaddr.self, capacity: 1) { saPtr in
                        Darwin.sendto(
                            activeFd4,
                            rawBuf.baseAddress,
                            data.count,
                            0,
                            saPtr,
                            socklen_t(MemoryLayout<sockaddr_in>.size)
                        )
                    }
                }
            }
            if sent < 0 {
                let sendErr = errno
                // On IPv6-only NAT64 5G carriers, synthesize IPv6 endpoint via getaddrinfo if AF_INET is unreachable
                if (sendErr == ENETUNREACH || sendErr == EHOSTUNREACH || sendErr == EADDRNOTAVAIL),
                   activeFd6 >= 0,
                   let nat64 = try? resolved.resolvedSynthesizedEndpoint(sockType: SOCK_DGRAM),
                   nat64.isIPv6 {
                    try sendIpv6Datagram(data, to: nat64, fd6: activeFd6)
                    return
                }
                throw isClosed ? SocketIOError.closed : SocketIOError.systemError("sendto(UDP4)", sendErr)
            }
        }
    }

    private func sendIpv6Datagram(_ data: Data, to endpoint: SocketEndpoint, fd6: Int32) throws {
        var sin6 = sockaddr_in6()
        sin6.sin6_len = UInt8(MemoryLayout<sockaddr_in6>.size)
        sin6.sin6_family = sa_family_t(AF_INET6)
        sin6.sin6_port = UInt16(endpoint.port).bigEndian
        guard inet_pton(AF_INET6, endpoint.host, &sin6.sin6_addr) == 1 else {
            throw SocketIOError.invalidEndpoint(endpoint.host)
        }
        let sent = data.withUnsafeBytes { rawBuf in
            withUnsafePointer(to: &sin6) { sin6Ptr in
                sin6Ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { saPtr in
                    Darwin.sendto(
                        fd6,
                        rawBuf.baseAddress,
                        data.count,
                        0,
                        saPtr,
                        socklen_t(MemoryLayout<sockaddr_in6>.size)
                    )
                }
            }
        }
        if sent < 0 {
            throw isClosed ? SocketIOError.closed : SocketIOError.systemError("sendto(UDP6-NAT64)", errno)
        }
    }

    public func receive(maxBytes: Int = 2048) throws -> (data: Data, sender: SocketEndpoint) {
        var buf = [UInt8](repeating: 0, count: max(64, maxBytes))
        let startMs = PosixSocketHelpers.currentMonotonicMs()

        while true {
            let (activeFd4, activeFd6) = try currentFds()
            let timeout = soTimeoutMs
            let infinite = timeout <= 0

            let sliceMs: Int32
            if infinite {
                sliceMs = 120
            } else {
                let elapsed = Int(PosixSocketHelpers.currentMonotonicMs() - startMs)
                let rem = timeout - elapsed
                if rem <= 0 {
                    throw SocketIOError.timeout
                }
                sliceMs = Int32(min(120, max(1, rem)))
            }

            var pfds = [pollfd]()
            if activeFd4 >= 0 {
                pfds.append(pollfd(fd: activeFd4, events: Int16(POLLIN), revents: 0))
            }
            if activeFd6 >= 0 {
                pfds.append(pollfd(fd: activeFd6, events: Int16(POLLIN), revents: 0))
            }

            let rc = Darwin.poll(&pfds, nfds_t(pfds.count), sliceMs)
            if rc < 0 {
                let err = errno
                if err == EINTR { continue }
                throw isClosed ? SocketIOError.closed : SocketIOError.systemError("poll(UDP)", err)
            }
            if rc == 0 {
                continue
            }

            for item in pfds {
                if (item.revents & Int16(POLLNVAL)) != 0 {
                    throw SocketIOError.closed
                }
                if (item.revents & Int16(POLLIN | POLLHUP | POLLERR)) != 0 {
                    var storage = sockaddr_storage()
                    var addrLen = socklen_t(MemoryLayout<sockaddr_storage>.size)
                    let n = buf.withUnsafeMutableBytes { rawBuf in
                        withUnsafeMutablePointer(to: &storage) { storagePtr in
                            storagePtr.withMemoryRebound(to: sockaddr.self, capacity: 1) { saPtr in
                                Darwin.recvfrom(item.fd, rawBuf.baseAddress, rawBuf.count, 0, saPtr, &addrLen)
                            }
                        }
                    }
                    if n >= 0, let sender = PosixSocketHelpers.decodeSockAddr(&storage) {
                        return (Data(buf.prefix(n)), sender)
                    } else if n < 0 {
                        let err = errno
                        if err != EAGAIN && err != EWOULDBLOCK && err != EINTR {
                            throw isClosed ? SocketIOError.closed : SocketIOError.systemError("recvfrom", err)
                        }
                    }
                }
            }
        }
    }

    public func close() {
        stateLock.lock()
        if closed {
            stateLock.unlock()
            return
        }
        closed = true
        let old4 = fd4
        let old6 = fd6
        fd4 = -1
        fd6 = -1
        stateLock.unlock()

        if old4 >= 0 {
            _ = Darwin.shutdown(old4, SHUT_RDWR)
            _ = Darwin.close(old4)
        }
        if old6 >= 0 {
            _ = Darwin.shutdown(old6, SHUT_RDWR)
            _ = Darwin.close(old6)
        }
    }
}

/// Byte stream abstraction shared by POSIX TCP sockets and `NWConnection` TLS streams.
public protocol ByteStreamTransport: AnyObject, Sendable {
    var remoteLabel: String { get }
    var directPeerHost: String? { get }
    var readTimeoutMs: Int { get set }
    var isClosed: Bool { get }
    func readByte() throws -> UInt8
    func readFully(count: Int) throws -> Data
    func writeAll(_ data: Data) throws
    func flush() throws
    func close()
}

/// Dual-stack BSD TCP ServerSocket (`java.net.ServerSocket` equivalent).
public final class PosixTcpServerSocket: @unchecked Sendable {
    private let stateLock = NSLock()
    private var fd: Int32 = -1
    private var closed = false
    public let localPort: Int

    public init(port: Int = 0, bindHost: String? = nil, backlog: Int32 = 32) throws {
        if let bindHost, !bindHost.isEmpty, !bindHost.contains(":") {
            let sock = Darwin.socket(AF_INET, SOCK_STREAM, IPPROTO_TCP)
            guard sock >= 0 else {
                throw SocketIOError.systemError("socket(TCP4)", errno)
            }
            PosixSocketHelpers.configureNoSigPipe(sock)
            PosixSocketHelpers.configureNonBlocking(sock, enabled: true)
            var reuse: Int32 = 1
            _ = setsockopt(sock, SOL_SOCKET, SO_REUSEADDR, &reuse, socklen_t(MemoryLayout<Int32>.size))

            var sin = sockaddr_in()
            sin.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
            sin.sin_family = sa_family_t(AF_INET)
            sin.sin_port = UInt16(port).bigEndian
            guard inet_pton(AF_INET, bindHost, &sin.sin_addr) == 1 else {
                Darwin.close(sock)
                throw SocketIOError.invalidEndpoint(bindHost)
            }
            let bindRc = withUnsafePointer(to: &sin) {
                $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                    Darwin.bind(sock, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
                }
            }
            guard bindRc == 0, Darwin.listen(sock, backlog) == 0 else {
                let err = errno
                Darwin.close(sock)
                throw SocketIOError.systemError("bind/listen(TCP4)", err)
            }

            var boundSin = sockaddr_in()
            var len = socklen_t(MemoryLayout<sockaddr_in>.size)
            _ = withUnsafeMutablePointer(to: &boundSin) {
                $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                    getsockname(sock, $0, &len)
                }
            }
            self.fd = sock
            self.localPort = Int(UInt16(bigEndian: boundSin.sin_port))
        } else {
            let sock = Darwin.socket(AF_INET6, SOCK_STREAM, IPPROTO_TCP)
            guard sock >= 0 else {
                throw SocketIOError.systemError("socket(TCP6)", errno)
            }
            PosixSocketHelpers.configureNoSigPipe(sock)
            PosixSocketHelpers.configureNonBlocking(sock, enabled: true)
            var v6Only: Int32 = 0
            _ = setsockopt(sock, IPPROTO_IPV6, IPV6_V6ONLY, &v6Only, socklen_t(MemoryLayout<Int32>.size))
            var reuse: Int32 = 1
            _ = setsockopt(sock, SOL_SOCKET, SO_REUSEADDR, &reuse, socklen_t(MemoryLayout<Int32>.size))

            var sin6 = sockaddr_in6()
            sin6.sin6_len = UInt8(MemoryLayout<sockaddr_in6>.size)
            sin6.sin6_family = sa_family_t(AF_INET6)
            sin6.sin6_port = UInt16(port).bigEndian
            sin6.sin6_addr = in6addr_any

            let bindRc = withUnsafePointer(to: &sin6) {
                $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                    Darwin.bind(sock, $0, socklen_t(MemoryLayout<sockaddr_in6>.size))
                }
            }
            guard bindRc == 0, Darwin.listen(sock, backlog) == 0 else {
                let err = errno
                Darwin.close(sock)
                throw SocketIOError.systemError("bind/listen(TCP6)", err)
            }

            var boundSin6 = sockaddr_in6()
            var len = socklen_t(MemoryLayout<sockaddr_in6>.size)
            _ = withUnsafeMutablePointer(to: &boundSin6) {
                $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                    getsockname(sock, $0, &len)
                }
            }
            self.fd = sock
            self.localPort = Int(UInt16(bigEndian: boundSin6.sin6_port))
        }
    }

    deinit {
        close()
    }

    public var isClosed: Bool {
        stateLock.lock()
        defer { stateLock.unlock() }
        return closed
    }

    public func accept() throws -> PosixTcpStream {
        while true {
            stateLock.lock()
            let activeFd = fd
            let alreadyClosed = closed
            stateLock.unlock()

            if alreadyClosed || activeFd < 0 {
                throw SocketIOError.closed
            }

            try PosixSocketHelpers.pollReadable(fd: activeFd, timeoutMs: 0) { [weak self] in
                self?.isClosed ?? true
            }

            var storage = sockaddr_storage()
            var len = socklen_t(MemoryLayout<sockaddr_storage>.size)
            let clientFd = withUnsafeMutablePointer(to: &storage) { storagePtr in
                storagePtr.withMemoryRebound(to: sockaddr.self, capacity: 1) { saPtr in
                    Darwin.accept(activeFd, saPtr, &len)
                }
            }

            if clientFd >= 0 {
                let peerEp = PosixSocketHelpers.decodeSockAddr(&storage)
                return PosixTcpStream(
                    connectedFd: clientFd,
                    remoteHost: peerEp?.host,
                    remotePort: peerEp?.port ?? 0
                )
            } else {
                let err = errno
                if err == EAGAIN || err == EWOULDBLOCK || err == EINTR {
                    continue
                }
                throw isClosed ? SocketIOError.closed : SocketIOError.systemError("accept", err)
            }
        }
    }

    public func close() {
        stateLock.lock()
        if closed {
            stateLock.unlock()
            return
        }
        closed = true
        let oldFd = fd
        fd = -1
        stateLock.unlock()

        if oldFd >= 0 {
            _ = Darwin.shutdown(oldFd, SHUT_RDWR)
            _ = Darwin.close(oldFd)
        }
    }
}

/// Non-blocking/timeout-capable BSD TCP byte stream (`java.net.Socket` equivalent).
public final class PosixTcpStream: ByteStreamTransport, @unchecked Sendable {
    private let stateLock = NSLock()
    private let writeLock = NSLock()
    private var fd: Int32 = -1
    private var closed = false
    private var _readTimeoutMs: Int = 0

    public let directPeerHost: String?
    public let remoteLabel: String

    /// Creates an unconnected `PosixTcpStream` so a caller can register & cancel it even while `connect()` is in progress!
    public init() {
        self.fd = -1
        self.directPeerHost = nil
        self.remoteLabel = "tcp-connecting"
    }

    internal init(connectedFd: Int32, remoteHost: String?, remotePort: Int) {
        PosixSocketHelpers.configureNoSigPipe(connectedFd)
        PosixSocketHelpers.configureNonBlocking(connectedFd, enabled: true)
        var nodelay: Int32 = 1
        _ = setsockopt(connectedFd, IPPROTO_TCP, TCP_NODELAY, &nodelay, socklen_t(MemoryLayout<Int32>.size))
        self.fd = connectedFd
        self.directPeerHost = remoteHost
        self.remoteLabel = remoteHost.map { "\($0):\(remotePort)" } ?? "tcp-peer"
    }

    deinit {
        close()
    }

    public static func connect(
        host: String,
        port: Int,
        timeoutMs: Int,
        cancellableHandle: PosixTcpStream? = nil
    ) throws -> PosixTcpStream {
        try connect(
            host: host,
            port: port,
            timeoutMs: timeoutMs,
            cancellableHandle: cancellableHandle,
            nat64Synthesizer: nil,
            simulatedIpv4UnreachableErrno: nil
        )
    }

    internal static func connect(
        host: String,
        port: Int,
        timeoutMs: Int,
        cancellableHandle: PosixTcpStream? = nil,
        nat64Synthesizer: ((String, Int) throws -> SocketEndpoint)? = nil,
        simulatedIpv4UnreachableErrno: Int32? = nil
    ) throws -> PosixTcpStream {
        if cancellableHandle?.isClosed == true {
            throw SocketIOError.closed
        }
        let startMs = PosixSocketHelpers.currentMonotonicMs()
        let cleanHost = NetworkUtils.stripIpv6Zone(host) ?? host
        let resolved: SocketEndpoint
        do {
            resolved = try SocketEndpoint(host: cleanHost, port: port).resolvedNumericEndpoint()
        } catch {
            cancellableHandle?.close()
            throw error
        }
        let canFallbackToNat64 = !resolved.isIPv6
        do {
            return try connectResolved(
                resolved: resolved,
                timeoutMs: timeoutMs,
                cancellableHandle: cancellableHandle,
                allowRetryAfterFailure: canFallbackToNat64,
                simulatedIpv4UnreachableErrno: simulatedIpv4UnreachableErrno
            )
        } catch let SocketIOError.systemError(_, errCode)
            where canFallbackToNat64 && (errCode == ENETUNREACH || errCode == EHOSTUNREACH || errCode == EADDRNOTAVAIL) {
            if cancellableHandle?.isClosed == true {
                throw SocketIOError.closed
            }
            // Automatic NAT64 synthesis fallback on IPv6-only 5G cellular networks (Apple TN2437)
            let nat64: SocketEndpoint
            do {
                if let nat64Synthesizer {
                    nat64 = try nat64Synthesizer(cleanHost, port)
                } else {
                    nat64 = try SocketEndpoint(host: cleanHost, port: port).resolvedSynthesizedEndpoint(sockType: SOCK_STREAM)
                }
            } catch {
                cancellableHandle?.close()
                throw error
            }
            if nat64.isIPv6 {
                let elapsedMs = Int(PosixSocketHelpers.currentMonotonicMs() - startMs)
                let remainingTimeoutMs = max(50, timeoutMs - elapsedMs)
                return try connectResolved(
                    resolved: nat64,
                    timeoutMs: remainingTimeoutMs,
                    cancellableHandle: cancellableHandle,
                    allowRetryAfterFailure: false,
                    simulatedIpv4UnreachableErrno: nil
                )
            }
            cancellableHandle?.close()
            throw SocketIOError.systemError("connect(\(resolved))", errCode)
        } catch {
            cancellableHandle?.close()
            throw error
        }
    }

    private func cleanupAttemptSocket(allowRetry: Bool) {
        if !allowRetry {
            close()
            return
        }
        stateLock.lock()
        let oldFd = fd
        fd = -1
        stateLock.unlock()

        if oldFd >= 0 {
            _ = Darwin.shutdown(oldFd, SHUT_RDWR)
            _ = Darwin.close(oldFd)
        }
    }

    private static func connectResolved(
        resolved: SocketEndpoint,
        timeoutMs: Int,
        cancellableHandle: PosixTcpStream?,
        allowRetryAfterFailure: Bool,
        simulatedIpv4UnreachableErrno: Int32?
    ) throws -> PosixTcpStream {

        let family = resolved.isIPv6 ? AF_INET6 : AF_INET
        let sock = Darwin.socket(family, SOCK_STREAM, IPPROTO_TCP)
        guard sock >= 0 else {
            throw SocketIOError.systemError("socket(TCP)", errno)
        }
        PosixSocketHelpers.configureNoSigPipe(sock)
        PosixSocketHelpers.configureNonBlocking(sock, enabled: true)
        var nodelay: Int32 = 1
        _ = setsockopt(sock, IPPROTO_TCP, TCP_NODELAY, &nodelay, socklen_t(MemoryLayout<Int32>.size))

        let stream = cancellableHandle ?? PosixTcpStream()
        stream.stateLock.lock()
        if stream.closed {
            stream.stateLock.unlock()
            Darwin.close(sock)
            throw SocketIOError.closed
        }
        stream.fd = sock
        stream.stateLock.unlock()

        if !resolved.isIPv6, let simulatedErr = simulatedIpv4UnreachableErrno {
            stream.cleanupAttemptSocket(allowRetry: allowRetryAfterFailure)
            if stream.isClosed {
                throw SocketIOError.closed
            }
            throw SocketIOError.systemError("connect(\(resolved))", simulatedErr)
        }

        let rc: Int32
        if resolved.isIPv6 {
            var sin6 = sockaddr_in6()
            sin6.sin6_len = UInt8(MemoryLayout<sockaddr_in6>.size)
            sin6.sin6_family = sa_family_t(AF_INET6)
            sin6.sin6_port = UInt16(resolved.port).bigEndian
            guard inet_pton(AF_INET6, resolved.host, &sin6.sin6_addr) == 1 else {
                stream.close()
                throw SocketIOError.invalidEndpoint(resolved.host)
            }
            rc = withUnsafePointer(to: &sin6) {
                $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                    Darwin.connect(sock, $0, socklen_t(MemoryLayout<sockaddr_in6>.size))
                }
            }
        } else {
            var sin = sockaddr_in()
            sin.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
            sin.sin_family = sa_family_t(AF_INET)
            sin.sin_port = UInt16(resolved.port).bigEndian
            guard inet_pton(AF_INET, resolved.host, &sin.sin_addr) == 1 else {
                stream.close()
                throw SocketIOError.invalidEndpoint(resolved.host)
            }
            rc = withUnsafePointer(to: &sin) {
                $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                    Darwin.connect(sock, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
                }
            }
        }

        if rc != 0 {
            let err = errno
            if err != EINPROGRESS {
                stream.cleanupAttemptSocket(allowRetry: allowRetryAfterFailure)
                if stream.isClosed {
                    throw SocketIOError.closed
                }
                throw SocketIOError.systemError("connect(\(resolved))", err)
            }

            do {
                try PosixSocketHelpers.pollWritable(fd: sock, timeoutMs: timeoutMs) { [weak stream] in
                    stream?.isClosed ?? true
                }
            } catch {
                stream.close()
                throw error
            }

            if stream.isClosed {
                throw SocketIOError.closed
            }
            var soError: Int32 = 0
            var optLen = socklen_t(MemoryLayout<Int32>.size)
            if getsockopt(sock, SOL_SOCKET, SO_ERROR, &soError, &optLen) < 0 {
                let gErr = errno
                if stream.isClosed {
                    throw SocketIOError.closed
                }
                stream.close()
                throw SocketIOError.systemError("getsockopt(SO_ERROR)", gErr)
            }
            if soError != 0 {
                stream.cleanupAttemptSocket(allowRetry: allowRetryAfterFailure)
                if stream.isClosed {
                    throw SocketIOError.closed
                }
                throw SocketIOError.systemError("connect(\(resolved))", soError)
            }
        }

        // Return finalized connected wrapper transferring fd ownership cleanly
        stream.stateLock.lock()
        if stream.closed {
            let leftoverFd = stream.fd
            stream.fd = -1
            stream.stateLock.unlock()
            if leftoverFd >= 0 {
                _ = Darwin.shutdown(leftoverFd, SHUT_RDWR)
                _ = Darwin.close(leftoverFd)
            }
            throw SocketIOError.closed
        }
        let ownedFd = stream.fd
        stream.fd = -1
        stream.closed = true
        stream.stateLock.unlock()

        guard ownedFd >= 0 else {
            throw SocketIOError.closed
        }
        return PosixTcpStream(connectedFd: ownedFd, remoteHost: resolved.host, remotePort: resolved.port)
    }

    public var isClosed: Bool {
        stateLock.lock()
        defer { stateLock.unlock() }
        return closed
    }

    public var readTimeoutMs: Int {
        get {
            stateLock.lock()
            defer { stateLock.unlock() }
            return _readTimeoutMs
        }
        set {
            stateLock.lock()
            defer { stateLock.unlock() }
            _readTimeoutMs = max(0, newValue)
        }
    }

    public func readByte() throws -> UInt8 {
        let d = try readFully(count: 1)
        return d[d.startIndex]
    }

    public func readFully(count: Int) throws -> Data {
        guard count > 0 else { return Data() }
        var out = [UInt8](repeating: 0, count: count)
        var offset = 0

        while offset < count {
            stateLock.lock()
            let activeFd = fd
            let alreadyClosed = closed
            let timeout = _readTimeoutMs
            stateLock.unlock()

            if alreadyClosed || activeFd < 0 {
                throw SocketIOError.closed
            }

            try PosixSocketHelpers.pollReadable(fd: activeFd, timeoutMs: timeout) { [weak self] in
                self?.isClosed ?? true
            }

            let n = out.withUnsafeMutableBytes { rawBuf -> Int in
                guard let base = rawBuf.baseAddress else { return -1 }
                return Darwin.recv(activeFd, base.advanced(by: offset), count - offset, 0)
            }

            if n > 0 {
                offset += n
            } else if n == 0 {
                throw SocketIOError.eof
            } else {
                let err = errno
                if err == EAGAIN || err == EWOULDBLOCK || err == EINTR {
                    continue
                }
                throw isClosed ? SocketIOError.closed : SocketIOError.systemError("recv", err)
            }
        }
        return Data(out)
    }

    public func writeAll(_ data: Data) throws {
        guard !data.isEmpty else { return }
        writeLock.lock()
        defer { writeLock.unlock() }

        var offset = 0
        let total = data.count
        while offset < total {
            stateLock.lock()
            let activeFd = fd
            let alreadyClosed = closed
            stateLock.unlock()

            if alreadyClosed || activeFd < 0 {
                throw SocketIOError.closed
            }

            try PosixSocketHelpers.pollWritable(fd: activeFd, timeoutMs: 5000) { [weak self] in
                self?.isClosed ?? true
            }

            let n = data.withUnsafeBytes { rawBuf -> Int in
                guard let base = rawBuf.baseAddress else { return -1 }
                return Darwin.send(activeFd, base.advanced(by: offset), total - offset, 0)
            }

            if n > 0 {
                offset += n
            } else if n < 0 {
                let err = errno
                if err == EAGAIN || err == EWOULDBLOCK || err == EINTR {
                    continue
                }
                throw isClosed ? SocketIOError.closed : SocketIOError.systemError("send", err)
            }
        }
    }

    public func flush() throws {
        // TCP_NODELAY is enabled; kernel transmits immediately.
    }

    public func close() {
        stateLock.lock()
        if closed {
            stateLock.unlock()
            return
        }
        closed = true
        let oldFd = fd
        fd = -1
        stateLock.unlock()

        if oldFd >= 0 {
            _ = Darwin.shutdown(oldFd, SHUT_RDWR)
            _ = Darwin.close(oldFd)
        }
    }
}

/// Apple `Network.framework` TLS 1.2/1.3 stream transport (`SSLSocket` equivalent for MQTT `:8883` over TLS).
public final class NWConnectionTlsStream: ByteStreamTransport, @unchecked Sendable {
    private let connection: NWConnection
    private let queue: DispatchQueue
    private let bufferLock = NSLock()
    private let dataSignal = DispatchSemaphore(value: 0)
    private var inboundBuffer = Data()
    private var inboundError: Error?
    private var reachedEof = false
    private var closed = false
    private var _readTimeoutMs: Int = 0

    public let remoteLabel: String
    public var directPeerHost: String? { nil }

    internal init(connection: NWConnection, queue: DispatchQueue, label: String) {
        self.connection = connection
        self.queue = queue
        self.remoteLabel = label
        installPostHandshakeStateHandler()
        pumpReceive()
    }

    private func installPostHandshakeStateHandler() {
        connection.stateUpdateHandler = { [weak self] state in
            guard let self else { return }
            switch state {
            case .failed(let err):
                self.bufferLock.lock()
                if self.inboundError == nil {
                    self.inboundError = err
                }
                self.bufferLock.unlock()
                self.dataSignal.signal()
            case .cancelled:
                self.bufferLock.lock()
                self.closed = true
                self.reachedEof = true
                self.bufferLock.unlock()
                self.dataSignal.signal()
            default:
                break
            }
        }
    }

    deinit {
        close()
    }

    public static func connectTLS(host: String, port: Int, timeoutMs: Int) throws -> NWConnectionTlsStream {
        try connectTLS(host: host, port: port, timeoutMs: timeoutMs, testPsk: nil)
    }

    internal static func connectTLS(
        host: String,
        port: Int,
        timeoutMs: Int,
        testPsk: Data?
    ) throws -> NWConnectionTlsStream {
        guard let nwPort = NWEndpoint.Port(rawValue: UInt16(port)) else {
            throw SocketIOError.invalidEndpoint("\(host):\(port)")
        }
        let tcpOpts = NWProtocolTCP.Options()
        tcpOpts.noDelay = true
        let tlsOpts = NWProtocolTLS.Options()
        if let testPsk, !testPsk.isEmpty {
            let pskData = testPsk.withUnsafeBytes { DispatchData(bytes: $0) } as __DispatchData
            let pskId = Data("pigeon-loopback-tls".utf8).withUnsafeBytes { DispatchData(bytes: $0) } as __DispatchData
            sec_protocol_options_add_pre_shared_key(tlsOpts.securityProtocolOptions, pskData, pskId)
            sec_protocol_options_append_tls_ciphersuite(
                tlsOpts.securityProtocolOptions,
                tls_ciphersuite_t(rawValue: UInt16(TLS_AES_128_GCM_SHA256))!
            )
        }
        let params = NWParameters(tls: tlsOpts, tcp: tcpOpts)

        let queue = DispatchQueue(label: "com.pigeon.tls.\(UUID().uuidString.prefix(8))")
        let conn = NWConnection(host: NWEndpoint.Host(host), port: nwPort, using: params)
        let readySem = DispatchSemaphore(value: 0)
        final class ConnectResultBox: @unchecked Sendable {
            private let lock = NSLock()
            private var error: Error?
            private var signaled = false

            func tryComplete(error: Error?) -> Bool {
                lock.lock()
                defer { lock.unlock() }
                guard !signaled else { return false }
                signaled = true
                self.error = error
                return true
            }

            var finalError: Error? {
                lock.lock()
                defer { lock.unlock() }
                return error
            }
        }
        let resultBox = ConnectResultBox()

        conn.stateUpdateHandler = { state in
            switch state {
            case .ready:
                if resultBox.tryComplete(error: nil) {
                    readySem.signal()
                }
            case .failed(let err):
                if resultBox.tryComplete(error: err) {
                    readySem.signal()
                }
            case .cancelled:
                if resultBox.tryComplete(error: SocketIOError.closed) {
                    readySem.signal()
                }
            default:
                break
            }
        }
        conn.start(queue: queue)

        let waitRes = readySem.wait(timeout: .now() + .milliseconds(max(200, timeoutMs)))
        if waitRes == .timedOut {
            conn.cancel()
            throw SocketIOError.timeout
        }
        if let finalErr = resultBox.finalError {
            conn.cancel()
            throw finalErr
        }

        return NWConnectionTlsStream(connection: conn, queue: queue, label: "mqtts://\(host):\(port)")
    }

    private func pumpReceive() {
        connection.receive(minimumIncompleteLength: 1, maximumLength: 32 * 1024) { [weak self] content, _, isComplete, error in
            guard let self else { return }
            self.bufferLock.lock()
            if let content, !content.isEmpty {
                self.inboundBuffer.append(content)
            }
            if let error {
                self.inboundError = error
            }
            if isComplete {
                self.reachedEof = true
            }
            let shouldContinue = !self.closed && !self.reachedEof && self.inboundError == nil
            self.bufferLock.unlock()
            self.dataSignal.signal()

            if shouldContinue {
                self.pumpReceive()
            }
        }
    }

    public var isClosed: Bool {
        bufferLock.lock()
        defer { bufferLock.unlock() }
        return closed
    }

    public var readTimeoutMs: Int {
        get {
            bufferLock.lock()
            defer { bufferLock.unlock() }
            return _readTimeoutMs
        }
        set {
            bufferLock.lock()
            defer { bufferLock.unlock() }
            _readTimeoutMs = max(0, newValue)
        }
    }

    public func readByte() throws -> UInt8 {
        let d = try readFully(count: 1)
        return d[d.startIndex]
    }

    public func readFully(count: Int) throws -> Data {
        guard count > 0 else { return Data() }
        let startMs = PosixSocketHelpers.currentMonotonicMs()

        while true {
            bufferLock.lock()
            if inboundBuffer.count >= count {
                let chunk = Data(inboundBuffer.prefix(count))
                inboundBuffer.removeFirst(count)
                bufferLock.unlock()
                return chunk
            }
            if closed {
                bufferLock.unlock()
                throw SocketIOError.closed
            }
            if let inboundError {
                bufferLock.unlock()
                throw inboundError
            }
            if reachedEof {
                bufferLock.unlock()
                throw SocketIOError.eof
            }
            let timeout = _readTimeoutMs
            bufferLock.unlock()

            if timeout > 0 {
                let elapsed = Int(PosixSocketHelpers.currentMonotonicMs() - startMs)
                let rem = timeout - elapsed
                if rem <= 0 {
                    throw SocketIOError.timeout
                }
                _ = dataSignal.wait(timeout: .now() + .milliseconds(min(200, rem)))
            } else {
                _ = dataSignal.wait(timeout: .now() + .milliseconds(200))
            }
        }
    }

    public func writeAll(_ data: Data) throws {
        guard !data.isEmpty else { return }
        if isClosed { throw SocketIOError.closed }

        let sendSem = DispatchSemaphore(value: 0)
        final class SendErrorBox: @unchecked Sendable {
            private let lock = NSLock()
            private var error: Error?
            func set(_ err: Error?) { lock.lock(); error = err; lock.unlock() }
            var value: Error? { lock.lock(); defer { lock.unlock() }; return error }
        }
        let errBox = SendErrorBox()

        connection.send(content: data, completion: .contentProcessed { err in
            errBox.set(err)
            sendSem.signal()
        })

        let res = sendSem.wait(timeout: .now() + .milliseconds(5000))
        if res == .timedOut {
            throw SocketIOError.timeout
        }
        if let finalErr = errBox.value {
            throw finalErr
        }
    }

    public func flush() throws {}

    public func close() {
        bufferLock.lock()
        if closed {
            bufferLock.unlock()
            return
        }
        closed = true
        bufferLock.unlock()
        connection.cancel()
        dataSignal.signal()
    }
}
