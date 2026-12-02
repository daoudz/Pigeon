import Foundation

public enum InviteTokenError: Error, LocalizedError, Equatable {
    case emptyInput
    case invalidFormat
    case unsupportedVersion(UInt8)
    case invalidSessionId
    case invalidAddresses
    case invalidPorts
    case invalidPublicKey
    case invalidSecret
    case trailingBytes
    case integrityCheckFailed
    case malformedPayload(String)

    public var errorDescription: String? {
        switch self {
        case .emptyInput:
            return "Empty invite token or link"
        case .invalidFormat:
            return "Invalid Pigeon invite token format (expected PGN1.<payload>.<signature>)"
        case .unsupportedVersion(let v):
            return "Unsupported Pigeon token version: \(v)"
        case .invalidSessionId:
            return "Session ID is required"
        case .invalidAddresses:
            return "At least one valid host address is required"
        case .invalidPorts:
            return "Invalid TCP or UDP port in token"
        case .invalidPublicKey:
            return "Invalid EC P-256 host public key in token"
        case .invalidSecret:
            return "Invite secret must be between 16 and 64 bytes"
        case .trailingBytes:
            return "Unexpected trailing bytes in token payload"
        case .integrityCheckFailed:
            return "Token integrity check failed (corrupted or tampered)"
        case .malformedPayload(let msg):
            return "Malformed Pigeon invite token: \(msg)"
        }
    }
}

/// Serverless P2P Call Invitation Token & `pigeon://` Deep Link Generator/Parser.
/// Wire-compatible byte-for-byte with Android `com.pigeon.voice.token.InviteToken`.
public struct InviteToken: Sendable, Equatable {
    public static let tokenPrefix = "PGN1"
    public static let deepLinkScheme = "pigeon"
    public static let deepLinkHost = "call"
    public static let deepLinkPath = "/join"
    public static let deepLinkBase = "pigeon://call/join?token="
    public static let defaultTtlMs: Int64 = 15 * 60 * 1000 // 15 minutes

    private static let formatVersion: UInt8 = 1
    private static let integrityTagBytes = 8

    public let sessionId: String
    public let hostAddresses: [String]
    public let tcpPort: Int
    public let udpPort: Int
    public let hostPublicKey: Data
    public let inviteSecret: Data
    public let hostDisplayName: String
    public let allowedContactHash: String
    public let expiresAtEpochMs: Int64

    public init(
        sessionId: String,
        hostAddresses: [String?],
        tcpPort: Int,
        udpPort: Int,
        hostPublicKey: Data,
        inviteSecret: Data,
        hostDisplayName: String?,
        allowedContactHash: String?,
        expiresAtEpochMs: Int64
    ) throws {
        let trimmedSession = sessionId.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmedSession.isEmpty else {
            throw InviteTokenError.invalidSessionId
        }

        var cleanedAddresses = [String]()
        for rawAddr in hostAddresses {
            guard let rawAddr else { continue }
            let trimmed = rawAddr.trimmingCharacters(in: .whitespacesAndNewlines)
            if !trimmed.isEmpty && !cleanedAddresses.contains(trimmed) {
                cleanedAddresses.append(trimmed)
                if cleanedAddresses.count == 16 {
                    break
                }
            }
        }
        guard !cleanedAddresses.isEmpty else {
            throw InviteTokenError.invalidAddresses
        }
        guard (1...65535).contains(tcpPort), (1...65535).contains(udpPort) else {
            throw InviteTokenError.invalidPorts
        }
        guard !hostPublicKey.isEmpty else {
            throw InviteTokenError.invalidPublicKey
        }
        guard inviteSecret.count >= CryptoEngine.inviteSecretBytes else {
            throw InviteTokenError.invalidSecret
        }

        self.sessionId = trimmedSession
        self.hostAddresses = cleanedAddresses
        self.tcpPort = tcpPort
        self.udpPort = udpPort
        self.hostPublicKey = hostPublicKey
        self.inviteSecret = inviteSecret

        let trimmedHost = hostDisplayName?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        self.hostDisplayName = trimmedHost.isEmpty ? "Pigeon Peer" : trimmedHost
        self.allowedContactHash = allowedContactHash?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        self.expiresAtEpochMs = expiresAtEpochMs
    }

    public var primaryHostAddress: String {
        hostAddresses[0]
    }

    public var isContactRestricted: Bool {
        !allowedContactHash.isEmpty
    }

    public func isExpired(currentEpochMs: Int64 = InviteToken.currentEpochMs()) -> Bool {
        currentEpochMs > expiresAtEpochMs
    }

    public func remainingSeconds(currentEpochMs: Int64 = InviteToken.currentEpochMs()) -> Int {
        max(0, Int((expiresAtEpochMs - currentEpochMs) / 1000))
    }

    public func isContactPermitted(_ joinerContactHash: String?) -> Bool {
        if !isContactRestricted {
            return true
        }
        guard let joinerContactHash else { return false }
        let trimmed = joinerContactHash.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return false }
        return CryptoEngine.constantTimeEquals(
            Data(allowedContactHash.utf8),
            Data(trimmed.utf8)
        )
    }

    /// Encodes this invitation into a compact, signed Base64URL string: `PGN1.<payload>.<hmac8>`
    public func toCompactToken() throws -> String {
        var writer = BinaryWriter(capacity: 256)
        writer.writeByte(Self.formatVersion)
        try writer.writeUTF(sessionId)
        writer.writeByte(UInt8(hostAddresses.count))
        for addr in hostAddresses {
            try writer.writeUTF(addr)
        }
        writer.writeInt32(Int32(tcpPort))
        writer.writeInt32(Int32(udpPort))
        writer.writeUInt16(UInt16(hostPublicKey.count))
        writer.writeBytes(hostPublicKey)
        writer.writeByte(UInt8(inviteSecret.count))
        writer.writeBytes(inviteSecret)
        try writer.writeUTF(hostDisplayName)
        try writer.writeUTF(allowedContactHash)
        writer.writeInt64(expiresAtEpochMs)

        let payloadBytes = writer.data
        let tag = Self.computeIntegrityTag(inviteSecret: inviteSecret, payloadBytes: payloadBytes)

        return "\(Self.tokenPrefix).\(Self.base64UrlEncodeUnpadded(payloadBytes)).\(Self.base64UrlEncodeUnpadded(tag))"
    }

    public func toShareableLink() throws -> String {
        try Self.deepLinkBase + toCompactToken()
    }

    public func toShareMessage(invitedContactName: String? = nil) throws -> String {
        let compact = try toCompactToken()
        let link = Self.deepLinkBase + compact
        var result = ""
        if let invitedContactName {
            let cleanName = invitedContactName.trimmingCharacters(in: .whitespacesAndNewlines)
            if !cleanName.isEmpty {
                result += "Hi \(cleanName), "
            }
        }
        result += "\(hostDisplayName) is inviting you to an encrypted Pigeon voice call.\n\n"
        result += "Tap link to join:\n\(link)\n\n"
        result += "Or paste this one-time secure token in Pigeon:\n\(compact)"
        return result
    }

    /// Parses an `InviteToken` from a raw `PGN1...` token, a `pigeon://` deep link URI,
    /// or an entire multi-line SMS / iMessage / WhatsApp invitation message.
    public static func fromTokenOrLink(_ rawInput: String?) throws -> InviteToken {
        guard let rawInput else {
            throw InviteTokenError.emptyInput
        }
        let trimmed = rawInput.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else {
            throw InviteTokenError.emptyInput
        }

        let candidate = extractCompactToken(from: trimmed)
        let parts = candidate.split(separator: ".", omittingEmptySubsequences: false).map(String.init)
        guard parts.count == 3, parts[0] == tokenPrefix, !parts[1].isEmpty, !parts[2].isEmpty else {
            throw InviteTokenError.invalidFormat
        }

        let payloadBytes = try base64UrlDecode(parts[1])
        let providedTag = try base64UrlDecode(parts[2])

        var reader = BinaryReader(data: payloadBytes)
        let version: UInt8
        do {
            version = try reader.readUInt8()
        } catch {
            throw InviteTokenError.malformedPayload(error.localizedDescription)
        }
        guard version == formatVersion else {
            throw InviteTokenError.unsupportedVersion(version)
        }

        do {
            let sessionId = try reader.readUTF()
            let addrCount = Int(try reader.readUInt8())
            guard (1...16).contains(addrCount) else {
                throw InviteTokenError.invalidAddresses
            }
            var addresses = [String]()
            addresses.reserveCapacity(addrCount)
            for _ in 0..<addrCount {
                addresses.append(try reader.readUTF())
            }

            let tcpPort = Int(try reader.readInt32())
            let udpPort = Int(try reader.readInt32())

            let pubKeyLen = Int(try reader.readUInt16())
            guard (1...512).contains(pubKeyLen) else {
                throw InviteTokenError.invalidPublicKey
            }
            let hostPublicKey = try reader.readBytes(count: pubKeyLen)

            let secretLen = Int(try reader.readUInt8())
            guard (CryptoEngine.inviteSecretBytes...64).contains(secretLen) else {
                throw InviteTokenError.invalidSecret
            }
            let inviteSecret = try reader.readBytes(count: secretLen)

            let hostDisplayName = try reader.readUTF()
            let allowedContactHash = try reader.readUTF()
            let expiresAtEpochMs = try reader.readInt64()

            guard reader.remainingByteCount == 0 else {
                throw InviteTokenError.trailingBytes
            }

            // Verify canonical Base64URL encoding and HMAC-SHA256 integrity tag
            let canonicalTag = base64UrlEncodeUnpadded(providedTag)
            let expectedTag = computeIntegrityTag(inviteSecret: inviteSecret, payloadBytes: payloadBytes)
            guard canonicalTag == parts[2],
                  CryptoEngine.constantTimeEquals(expectedTag, providedTag) else {
                throw InviteTokenError.integrityCheckFailed
            }

            // Validate EC P-256 SubjectPublicKeyInfo DER key
            _ = try CryptoEngine.decodePublicKey(hostPublicKey)

            return try InviteToken(
                sessionId: sessionId,
                hostAddresses: addresses,
                tcpPort: tcpPort,
                udpPort: udpPort,
                hostPublicKey: hostPublicKey,
                inviteSecret: inviteSecret,
                hostDisplayName: hostDisplayName,
                allowedContactHash: allowedContactHash,
                expiresAtEpochMs: expiresAtEpochMs
            )
        } catch let err as InviteTokenError {
            throw err
        } catch let err as CryptoEngineError {
            if case .invalidPublicKey = err {
                throw InviteTokenError.invalidPublicKey
            }
            throw InviteTokenError.malformedPayload(err.localizedDescription)
        } catch {
            throw InviteTokenError.malformedPayload(error.localizedDescription)
        }
    }

    public static func currentEpochMs() -> Int64 {
        Int64(Date().timeIntervalSince1970 * 1000.0)
    }

    private static func extractCompactToken(from input: String) -> String {
        let pattern = #"(PGN1\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+)"#
        guard let regex = try? NSRegularExpression(pattern: pattern),
              let match = regex.firstMatch(in: input, range: NSRange(input.startIndex..., in: input)),
              let range = Range(match.range(at: 1), in: input) else {
            return input
        }
        return String(input[range])
    }

    /// Matches Android `InviteToken.computeIntegrityTag`:
    /// Note that Android uses `Base64.getUrlEncoder().encodeToString(inviteSecret)` (WITH `=` padding!)
    /// when deriving `hmacKey`.
    private static func computeIntegrityTag(inviteSecret: Data, payloadBytes: Data) -> Data {
        let secretB64UrlPadded = base64UrlEncodePadded(inviteSecret)
        let hmacKey = CryptoEngine.sha256(Data(("PIGEON_TOKEN_MAC:" + secretB64UrlPadded).utf8))
        let fullMac = CryptoEngine.hmacSha256(key: hmacKey, data: payloadBytes)
        return fullMac.prefix(integrityTagBytes)
    }

    internal static func base64UrlEncodeUnpadded(_ data: Data) -> String {
        base64UrlEncodePadded(data).replacingOccurrences(of: "=", with: "")
    }

    internal static func base64UrlEncodePadded(_ data: Data) -> String {
        data.base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
    }

    internal static func base64UrlDecode(_ urlSafe: String) throws -> Data {
        for scalar in urlSafe.unicodeScalars {
            let v = scalar.value
            let valid = (v >= 0x41 && v <= 0x5A) // A-Z
                || (v >= 0x61 && v <= 0x7A) // a-z
                || (v >= 0x30 && v <= 0x39) // 0-9
                || v == 0x2D || v == 0x5F || v == 0x3D // - _ =
            if !valid {
                throw InviteTokenError.invalidFormat
            }
        }
        var base64 = urlSafe
            .replacingOccurrences(of: "-", with: "+")
            .replacingOccurrences(of: "_", with: "/")
        let rem = base64.count % 4
        if rem == 1 {
            throw InviteTokenError.invalidFormat
        } else if rem > 1 {
            base64 += String(repeating: "=", count: 4 - rem)
        }
        guard let decoded = Data(base64Encoded: base64) else {
            throw InviteTokenError.invalidFormat
        }
        return decoded
    }
}
