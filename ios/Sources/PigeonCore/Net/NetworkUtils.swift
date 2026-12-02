import Darwin
import Foundation

/// Discovers active Global Unicast IPv6 (`2000::/3` on 5G/LTE/Dual-Stack Wi-Fi), local IPv4,
/// Personal Hotspot, and mesh-VPN (`utun` / WireGuard / Tailscale) addresses on Apple devices.
public enum NetworkUtils {
    public struct InterfaceAddressInfo: Equatable, Sendable, Identifiable {
        public var id: String { "\(interfaceName)-\(address)" }
        public let interfaceName: String
        public let interfaceKind: String
        public let address: String
        public let isIPv6: Bool
        public let priority: Int
    }

    /// Discovers all active non-loopback IPv4 addresses on the device, ordered by interface priority.
    public static func getLocalIpv4Addresses() -> [String] {
        let infos = enumerateActiveAddresses().filter { !$0.isIPv6 }
        var result = [String]()
        for item in infos where !result.contains(item.address) {
            result.append(item.address)
        }
        if result.isEmpty {
            result.append("127.0.0.1")
        }
        return result
    }

    /// Discovers all active Global Unicast IPv6 addresses (`2000::/3`) across 5G/LTE (`pdp_ip*`)
    /// and dual-stack Wi-Fi (`en*`) interfaces, excluding loopback (`::1`), link-local (`fe80::/10`),
    /// site-local (`fec0::/10`), multicast (`ff00::/8`), and RFC 4193 ULA (`fc00::/7`).
    public static func getGlobalUnicastIpv6Addresses() -> [String] {
        let infos = enumerateActiveAddresses().filter { $0.isIPv6 }
        var result = [String]()
        for item in infos where !result.contains(item.address) {
            result.append(item.address)
        }
        return result
    }

    /// Detailed interface list for the iOS Network Diagnostics sheet.
    public static func enumerateActiveAddresses() -> [InterfaceAddressInfo] {
        var scored = [InterfaceAddressInfo]()
        var ifaddrPtr: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&ifaddrPtr) == 0, let firstAddr = ifaddrPtr else {
            return []
        }
        defer { freeifaddrs(ifaddrPtr) }

        var cursor: UnsafeMutablePointer<ifaddrs>? = firstAddr
        while let current = cursor {
            let flags = Int32(current.pointee.ifa_flags)
            let isUp = (flags & IFF_UP) != 0
            let isLoopback = (flags & IFF_LOOPBACK) != 0

            if isUp && !isLoopback, let addr = current.pointee.ifa_addr {
                let ifName = String(cString: current.pointee.ifa_name).lowercased()
                let family = Int32(addr.pointee.sa_family)

                if family == AF_INET {
                    var sin = addr.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { $0.pointee }
                    var buf = [CChar](repeating: 0, count: Int(INET_ADDRSTRLEN))
                    if inet_ntop(AF_INET, &sin.sin_addr, &buf, socklen_t(INET_ADDRSTRLEN)) != nil {
                        let ip = String(cString: buf)
                        if !ip.hasPrefix("127.") && !ip.hasPrefix("169.254.") {
                            let prio = scoreIpv4Interface(ifName: ifName, ip: ip)
                            scored.append(InterfaceAddressInfo(
                                interfaceName: ifName,
                                interfaceKind: friendlyInterfaceKind(ifName),
                                address: ip,
                                isIPv6: false,
                                priority: prio
                            ))
                        }
                    }
                } else if family == AF_INET6 {
                    var sin6 = addr.withMemoryRebound(to: sockaddr_in6.self, capacity: 1) { $0.pointee }
                    let rawBytes = withUnsafeBytes(of: &sin6.sin6_addr) { Array($0) }
                    if isGlobalUnicastIpv6Bytes(rawBytes) {
                        var buf = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
                        if inet_ntop(AF_INET6, &sin6.sin6_addr, &buf, socklen_t(INET6_ADDRSTRLEN)) != nil {
                            if let clean = stripIpv6Zone(String(cString: buf)), !clean.isEmpty {
                                let prio = scoreIpv6Interface(ifName: ifName)
                                scored.append(InterfaceAddressInfo(
                                    interfaceName: ifName,
                                    interfaceKind: friendlyInterfaceKind(ifName),
                                    address: clean,
                                    isIPv6: true,
                                    priority: prio
                                ))
                            }
                        }
                    }
                }
            }
            cursor = current.pointee.ifa_next
        }

        scored.sort { $0.priority > $1.priority }
        return scored
    }

    /// Returns `true` if and only if the string represents a publicly routable Global Unicast IPv6
    /// address in the IANA `2000::/3` block (first 3 bits == `001`, i.e. first byte `0x20...0x3F`).
    public static func isGlobalUnicastIpv6(_ addressString: String?) -> Bool {
        guard let cleaned = stripIpv6Zone(addressString), !cleaned.isEmpty else {
            return false
        }
        var addr6 = in6_addr()
        guard inet_pton(AF_INET6, cleaned, &addr6) == 1 else {
            return false
        }
        let rawBytes = withUnsafeBytes(of: &addr6) { Array($0) }
        return isGlobalUnicastIpv6Bytes(rawBytes)
    }

    public static func isGlobalUnicastIpv6Bytes(_ rawBytes: [UInt8]) -> Bool {
        guard rawBytes.count == 16 else { return false }
        // Loopback ::1
        if rawBytes.dropLast().allSatisfy({ $0 == 0 }) && rawBytes[15] == 1 {
            return false
        }
        // Multicast ff00::/8
        if rawBytes[0] == 0xFF {
            return false
        }
        // Link-local fe80::/10 or Site-local fec0::/10
        if rawBytes[0] == 0xFE && ((rawBytes[1] & 0xC0) == 0x80 || (rawBytes[1] & 0xC0) == 0xC0) {
            return false
        }
        // Global Unicast IPv6 range 2000::/3 -> top 3 bits of first byte must be 001 (0x20...0x3F)
        return (rawBytes[0] & 0xE0) == 0x20
    }

    /// Strips any IPv6 interface scope zone suffix (e.g. `"2607:f8b0::1%en0"` -> `"2607:f8b0::1"`)
    /// and surrounding brackets if present.
    public static func stripIpv6Zone(_ hostAddress: String?) -> String? {
        guard let hostAddress else { return nil }
        var cleaned = hostAddress.trimmingCharacters(in: .whitespacesAndNewlines)
        if cleaned.hasPrefix("[") {
            cleaned.removeFirst()
            cleaned = cleaned.trimmingCharacters(in: .whitespacesAndNewlines)
        }
        if let pctIdx = cleaned.firstIndex(of: "%"), pctIdx > cleaned.startIndex {
            cleaned = String(cleaned[..<pctIdx]).trimmingCharacters(in: .whitespacesAndNewlines)
        }
        if cleaned.hasSuffix("]") {
            cleaned.removeLast()
            cleaned = cleaned.trimmingCharacters(in: .whitespacesAndNewlines)
        }
        return cleaned
    }

    /// Builds the priority-ordered candidate IP list for an `InviteToken` or UDP exchange:
    /// 1. STUN NAT-translated external public IP (if discovered)
    /// 2. Global Unicast IPv6 addresses (`2000::/3` on 5G/LTE or Wi-Fi)
    /// 3. Local / Hotspot / VPN IPv4 addresses
    public static func getCandidateHostAddresses(stunPublicIp: String?) -> [String] {
        var candidates = [String]()

        if let stunPublicIp, !stunPublicIp.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty,
           let cleanStun = stripIpv6Zone(stunPublicIp),
           !cleanStun.isEmpty, cleanStun != "127.0.0.1" {
            candidates.append(cleanStun)
        }

        for ipv6 in getGlobalUnicastIpv6Addresses() {
            if !candidates.contains(ipv6) && candidates.count < 16 {
                candidates.append(ipv6)
            }
        }

        for ipv4 in getLocalIpv4Addresses() {
            if ipv4 == "127.0.0.1" && !candidates.isEmpty {
                continue
            }
            if !candidates.contains(ipv4) && candidates.count < 16 {
                candidates.append(ipv4)
            }
        }

        if candidates.isEmpty {
            candidates.append("127.0.0.1")
        }
        return candidates
    }

    private static func scoreIpv4Interface(ifName: String, ip: String) -> Int {
        var score = 10
        if ifName == "en0" || ifName.hasPrefix("wlan") || ifName.hasPrefix("wifi") {
            score += 50
        } else if ifName.hasPrefix("bridge") || ifName.hasPrefix("ap") {
            score += 48 // iOS Personal Hotspot
        } else if ifName.hasPrefix("utun") || ifName.hasPrefix("tun") || ifName.hasPrefix("wg") || ifName.hasPrefix("ipsec") {
            score += 45 // WireGuard / Tailscale / Mesh VPN
        } else if ifName.hasPrefix("en") || ifName.hasPrefix("eth") || ifName.hasPrefix("usb") {
            score += 40
        } else if ifName.hasPrefix("pdp_ip") || ifName.hasPrefix("rmnet") || ifName.hasPrefix("cell") {
            score += 30 // Cellular 5G/LTE
        }
        if ip.hasPrefix("192.168.") || ip.hasPrefix("10.") || ip.hasPrefix("172.") {
            score += 20
        }
        return score
    }

    private static func scoreIpv6Interface(ifName: String) -> Int {
        var score = 40
        if ifName.hasPrefix("pdp_ip") || ifName.hasPrefix("rmnet") || ifName.hasPrefix("cell") {
            score += 45 // 5G/LTE carrier Global IPv6
        } else if ifName == "en0" || ifName.hasPrefix("en") || ifName.hasPrefix("wlan") || ifName.hasPrefix("wifi") {
            score += 40
        } else if ifName.hasPrefix("utun") || ifName.hasPrefix("tun") || ifName.hasPrefix("wg") {
            score += 35
        }
        return score
    }

    private static func friendlyInterfaceKind(_ ifName: String) -> String {
        if ifName == "en0" || ifName.hasPrefix("wlan") {
            return "Wi-Fi"
        } else if ifName.hasPrefix("pdp_ip") || ifName.hasPrefix("rmnet") {
            return "Cellular 5G/LTE"
        } else if ifName.hasPrefix("bridge") || ifName.hasPrefix("ap") {
            return "Hotspot"
        } else if ifName.hasPrefix("utun") || ifName.hasPrefix("ipsec") || ifName.hasPrefix("ppp") {
            return "VPN / Tunnel"
        } else if ifName.hasPrefix("en") {
            return "Ethernet / USB"
        }
        return "Network"
    }
}
