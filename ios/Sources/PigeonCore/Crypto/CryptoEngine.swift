import CryptoKit
import Foundation
import Security

public enum CryptoEngineError: Error, LocalizedError, Equatable {
    case emptyPublicKey
    case invalidPublicKey(String)
    case invalidSharedSecret
    case invalidInviteSecret
    case invalidHkdfLength(Int)
    case negativeSequenceNumber
    case ciphertextTooShort
    case authenticationFailed
    case invalidSafetyNumberBytes
    case randomGenerationFailed

    public var errorDescription: String? {
        switch self {
        case .emptyPublicKey:
            return "Empty EC P-256 public key bytes"
        case .invalidPublicKey(let detail):
            return "Invalid X.509 EC P-256 public key: \(detail)"
        case .invalidSharedSecret:
            return "Invalid ECDH shared secret"
        case .invalidInviteSecret:
            return "Invalid invite secret token (must be at least 16 bytes)"
        case .invalidHkdfLength(let len):
            return "Invalid HKDF output length: \(len)"
        case .negativeSequenceNumber:
            return "Negative sequence number is not permitted"
        case .ciphertextTooShort:
            return "Ciphertext is shorter than the 16-byte AES-GCM authentication tag"
        case .authenticationFailed:
            return "AES-256-GCM authentication failed (tampered ciphertext, wrong key, or AAD mismatch)"
        case .invalidSafetyNumberBytes:
            return "Safety number input must be at least 4 bytes"
        case .randomGenerationFailed:
            return "Cryptographic random number generator failed"
        }
    }
}

/// Core cryptographic engine providing 100% wire-protocol compatibility with Android Pigeon:
/// - Ephemeral ECDH (`secp256r1` / NIST P-256) using X.509 SubjectPublicKeyInfo DER keys
/// - RFC 5869 HKDF-SHA256 key derivation bound to the handshake transcript and one-time Invite Secret PSK
/// - Directional AES-256-GCM (128-bit tag) with deterministic 96-bit nonces and 10-byte AAD binding
/// - Thread-safe 64-packet sliding-window anti-replay filter with unauthenticated pre-check
/// - Human-verifiable 6-digit Safety Number (`SAS: XXX-XXX`) for MITM verification
public enum CryptoEngine {
    public static let aesKeyBytes = 32
    public static let gcmNonceBytes = 12
    public static let gcmTagBits = 128
    public static let gcmTagBytes = 16
    public static let inviteSecretBytes = 16
    public static let nonceChallengeBytes = 16

    public static let channelHostToClientCtrl: UInt8 = 0x01
    public static let channelClientToHostCtrl: UInt8 = 0x02
    public static let channelHostToClientAudio: UInt8 = 0x03
    public static let channelClientToHostAudio: UInt8 = 0x04

    public struct EphemeralKeyPair: Sendable {
        public let privateKey: P256.KeyAgreement.PrivateKey

        public init(privateKey: P256.KeyAgreement.PrivateKey = P256.KeyAgreement.PrivateKey()) {
            self.privateKey = privateKey
        }

        /// X.509 SubjectPublicKeyInfo DER encoding (91 bytes for P-256), identical to Java `PublicKey.getEncoded()`.
        public var publicKeyDER: Data {
            privateKey.publicKey.derRepresentation
        }
    }

    public static func randomBytes(_ count: Int) -> Data {
        guard count > 0 else { return Data() }
        var bytes = [UInt8](repeating: 0, count: count)
        let status = SecRandomCopyBytes(kSecRandomDefault, count, &bytes)
        if status == errSecSuccess {
            return Data(bytes)
        }
        var rng = SystemRandomNumberGenerator()
        for i in 0..<count {
            bytes[i] = UInt8.random(in: 0...255, using: &rng)
        }
        return Data(bytes)
    }

    public static func generateEphemeralKeyPair() -> EphemeralKeyPair {
        EphemeralKeyPair()
    }

    public static func decodePublicKey(_ encodedDER: Data) throws -> P256.KeyAgreement.PublicKey {
        guard !encodedDER.isEmpty else {
            throw CryptoEngineError.emptyPublicKey
        }
        do {
            return try P256.KeyAgreement.PublicKey(derRepresentation: encodedDER)
        } catch {
            throw CryptoEngineError.invalidPublicKey(error.localizedDescription)
        }
    }

    public static func computeEcdhSharedSecret(
        privateKey: P256.KeyAgreement.PrivateKey,
        peerPublicKeyDER: Data
    ) throws -> Data {
        let peerPublicKey = try decodePublicKey(peerPublicKeyDER)
        do {
            let sharedSecret = try privateKey.sharedSecretFromKeyAgreement(with: peerPublicKey)
            return sharedSecret.withUnsafeBytes { Data($0) }
        } catch {
            throw CryptoEngineError.invalidSharedSecret
        }
    }

    /// RFC 5869 HKDF-Extract using HMAC-SHA256.
    public static func hkdfExtract(salt: Data?, ikm: Data) -> Data {
        let actualSalt: Data
        if let salt, !salt.isEmpty {
            actualSalt = salt
        } else {
            actualSalt = Data(count: 32)
        }
        let mac = HMAC<SHA256>.authenticationCode(for: ikm, using: SymmetricKey(data: actualSalt))
        return Data(mac)
    }

    /// RFC 5869 HKDF-Expand using HMAC-SHA256.
    public static func hkdfExpand(prk: Data, info: Data?, outputLength: Int) throws -> Data {
        guard outputLength > 0 && outputLength <= 255 * 32 else {
            throw CryptoEngineError.invalidHkdfLength(outputLength)
        }
        let key = SymmetricKey(data: prk)
        var result = Data()
        result.reserveCapacity(outputLength)
        var t = Data()
        var counter: UInt8 = 1

        while result.count < outputLength {
            var hmac = HMAC<SHA256>(key: key)
            hmac.update(data: t)
            if let info {
                hmac.update(data: info)
            }
            hmac.update(data: Data([counter]))
            t = Data(hmac.finalize())

            let needed = min(t.count, outputLength - result.count)
            result.append(t.prefix(needed))
            counter &+= 1
        }
        return result
    }

    public static func hmacSha256(key: Data, data: Data) -> Data {
        let mac = HMAC<SHA256>.authenticationCode(for: data, using: SymmetricKey(data: key))
        return Data(mac)
    }

    public static func sha256(_ data: Data) -> Data {
        Data(SHA256.hash(data: data))
    }

    /// Constant-time byte slice comparison preventing timing side-channel leaks.
    public static func constantTimeEquals(_ a: Data, _ b: Data) -> Bool {
        guard a.count == b.count else { return false }
        var diff: UInt8 = 0
        for (lhs, rhs) in zip(a, b) {
            diff |= (lhs ^ rhs)
        }
        return diff == 0
    }

    public static func deriveSessionKeys(
        ecdhSharedSecret: Data,
        inviteSecretToken: Data,
        hostPublicKey: Data,
        clientPublicKey: Data,
        hostNonce: Data,
        clientNonce: Data
    ) throws -> SessionKeys {
        guard !ecdhSharedSecret.isEmpty else {
            throw CryptoEngineError.invalidSharedSecret
        }
        guard inviteSecretToken.count >= inviteSecretBytes else {
            throw CryptoEngineError.invalidInviteSecret
        }

        var transcriptHasher = SHA256()
        transcriptHasher.update(data: Data("PIGEON_V1_TRANSCRIPT".utf8))
        transcriptHasher.update(data: hostPublicKey)
        transcriptHasher.update(data: clientPublicKey)
        transcriptHasher.update(data: hostNonce)
        transcriptHasher.update(data: clientNonce)
        let transcriptHash = Data(transcriptHasher.finalize())

        var ikm = Data(capacity: ecdhSharedSecret.count + inviteSecretToken.count)
        ikm.append(ecdhSharedSecret)
        ikm.append(inviteSecretToken)

        let prk = hkdfExtract(salt: transcriptHash, ikm: ikm)
        let h2cCtrl = try hkdfExpand(prk: prk, info: Data("PIGEON_H2C_CTRL".utf8), outputLength: aesKeyBytes)
        let c2hCtrl = try hkdfExpand(prk: prk, info: Data("PIGEON_C2H_CTRL".utf8), outputLength: aesKeyBytes)
        let h2cAudio = try hkdfExpand(prk: prk, info: Data("PIGEON_H2C_AUDIO".utf8), outputLength: aesKeyBytes)
        let c2hAudio = try hkdfExpand(prk: prk, info: Data("PIGEON_C2H_AUDIO".utf8), outputLength: aesKeyBytes)
        let authKey = try hkdfExpand(prk: prk, info: Data("PIGEON_HANDSHAKE_AUTH".utf8), outputLength: aesKeyBytes)
        let sasBytes = try hkdfExpand(prk: prk, info: Data("PIGEON_SAS_SAFETY".utf8), outputLength: 8)

        let safetyNumber = try formatSafetyNumber(sasBytes)

        return SessionKeys(
            hostToClientControlKeyData: h2cCtrl,
            clientToHostControlKeyData: c2hCtrl,
            hostToClientAudioKeyData: h2cAudio,
            clientToHostAudioKeyData: c2hAudio,
            handshakeAuthKey: authKey,
            transcriptHash: transcriptHash,
            safetyNumber: safetyNumber
        )
    }

    /// Formats a 6-digit Safety Number (`XXX-XXX`) from the first 4 big-endian bytes using `0x7FFFFFFF` mask.
    public static func formatSafetyNumber(_ sasBytes: Data) throws -> String {
        guard sasBytes.count >= 4 else {
            throw CryptoEngineError.invalidSafetyNumberBytes
        }
        let b0 = UInt32(sasBytes[sasBytes.startIndex]) << 24
        let b1 = UInt32(sasBytes[sasBytes.startIndex + 1]) << 16
        let b2 = UInt32(sasBytes[sasBytes.startIndex + 2]) << 8
        let b3 = UInt32(sasBytes[sasBytes.startIndex + 3])
        let code = b0 | b1 | b2 | b3
        let sixDigits = Int(code & 0x7FFF_FFFF) % 1_000_000
        return String(format: "%03d-%03d", locale: Locale(identifier: "en_US_POSIX"), sixDigits / 1000, sixDigits % 1000)
    }

    public static func encryptFrame(
        keyData: Data,
        channelId: UInt8,
        frameType: UInt8,
        sequenceNumber: Int64,
        plaintext: Data
    ) throws -> Data {
        guard sequenceNumber >= 0 else {
            throw CryptoEngineError.negativeSequenceNumber
        }
        let nonceData = buildNonce(channelId: channelId, frameType: frameType, sequenceNumber: sequenceNumber)
        let aad = buildAad(channelId: channelId, frameType: frameType, sequenceNumber: sequenceNumber)

        do {
            let nonce = try AES.GCM.Nonce(data: nonceData)
            let sealed = try AES.GCM.seal(
                plaintext,
                using: SymmetricKey(data: keyData),
                nonce: nonce,
                authenticating: aad
            )
            var out = Data(capacity: plaintext.count + gcmTagBytes)
            out.append(sealed.ciphertext)
            out.append(sealed.tag)
            return out
        } catch {
            throw CryptoEngineError.authenticationFailed
        }
    }

    public static func decryptFrame(
        keyData: Data,
        channelId: UInt8,
        frameType: UInt8,
        sequenceNumber: Int64,
        ciphertext: Data
    ) throws -> Data {
        guard sequenceNumber >= 0 else {
            throw CryptoEngineError.negativeSequenceNumber
        }
        guard ciphertext.count >= gcmTagBytes else {
            throw CryptoEngineError.ciphertextTooShort
        }

        let nonceData = buildNonce(channelId: channelId, frameType: frameType, sequenceNumber: sequenceNumber)
        let aad = buildAad(channelId: channelId, frameType: frameType, sequenceNumber: sequenceNumber)
        let bodyLen = ciphertext.count - gcmTagBytes
        let body = ciphertext.prefix(bodyLen)
        let tag = ciphertext.suffix(gcmTagBytes)

        do {
            let nonce = try AES.GCM.Nonce(data: nonceData)
            let box = try AES.GCM.SealedBox(nonce: nonce, ciphertext: body, tag: tag)
            return try AES.GCM.open(box, using: SymmetricKey(data: keyData), authenticating: aad)
        } catch {
            throw CryptoEngineError.authenticationFailed
        }
    }

    private static func buildNonce(channelId: UInt8, frameType: UInt8, sequenceNumber: Int64) -> Data {
        var nonce = Data(capacity: gcmNonceBytes)
        nonce.append(channelId)
        nonce.append(frameType)
        nonce.append(0x50) // 'P'
        nonce.append(0x47) // 'G'
        var beSeq = sequenceNumber.bigEndian
        withUnsafeBytes(of: &beSeq) { nonce.append(contentsOf: $0) }
        return nonce
    }

    private static func buildAad(channelId: UInt8, frameType: UInt8, sequenceNumber: Int64) -> Data {
        var aad = Data(capacity: 10)
        aad.append(channelId)
        aad.append(frameType)
        var beSeq = sequenceNumber.bigEndian
        withUnsafeBytes(of: &beSeq) { aad.append(contentsOf: $0) }
        return aad
    }

    public struct SessionKeys: Sendable {
        public let hostToClientControlKeyData: Data
        public let clientToHostControlKeyData: Data
        public let hostToClientAudioKeyData: Data
        public let clientToHostAudioKeyData: Data
        public let handshakeAuthKey: Data
        public let transcriptHash: Data
        public let safetyNumber: String

        public func outboundControlKeyData(isHost: Bool) -> Data {
            isHost ? hostToClientControlKeyData : clientToHostControlKeyData
        }

        public func inboundControlKeyData(isHost: Bool) -> Data {
            isHost ? clientToHostControlKeyData : hostToClientControlKeyData
        }

        public func outboundAudioKeyData(isHost: Bool) -> Data {
            isHost ? hostToClientAudioKeyData : clientToHostAudioKeyData
        }

        public func inboundAudioKeyData(isHost: Bool) -> Data {
            isHost ? clientToHostAudioKeyData : hostToClientAudioKeyData
        }

        public func computeAuthProof(isHostRole: Bool, contactHash: String?) -> Data {
            let label = isHostRole ? "HOST_AUTH_V1:" : "CLIENT_AUTH_V1:"
            let normalizedContact = contactHash ?? ""
            let prefix = Data((label + normalizedContact).utf8)
            var payload = Data(capacity: prefix.count + transcriptHash.count)
            payload.append(prefix)
            payload.append(transcriptHash)
            return CryptoEngine.hmacSha256(key: handshakeAuthKey, data: payload)
        }
    }

    /// Thread-safe 64-packet sliding-window anti-replay tracker (RFC 6479) for UDP voice & datagram packets.
    public final class ReplayWindow: @unchecked Sendable {
        private static let windowSize: Int64 = 64
        private let lock = NSLock()
        private var highestSeq: Int64 = -1
        private var bitmap: UInt64 = 0

        public init() {}

        /// Non-mutating pre-check BEFORE AEAD decryption so spoofed UDP packets cannot advance or poison the window.
        public func isPotentiallyValid(_ seq: Int64) -> Bool {
            lock.lock()
            defer { lock.unlock() }

            if seq < 0 { return false }
            if highestSeq == -1 { return true }

            let diff = seq - highestSeq
            if diff > 0 { return true }

            let backDiff = -diff
            if backDiff >= Self.windowSize { return false }
            let mask: UInt64 = 1 << UInt64(backDiff)
            return (bitmap & mask) == 0
        }

        public func checkAndAccept(_ seq: Int64) -> Bool {
            lock.lock()
            defer { lock.unlock() }

            if seq < 0 { return false }
            if highestSeq == -1 {
                highestSeq = seq
                bitmap = 1
                return true
            }

            let diff = seq - highestSeq
            if diff > 0 {
                if diff >= Self.windowSize {
                    bitmap = 1
                } else {
                    bitmap = (bitmap << UInt64(diff)) | 1
                }
                highestSeq = seq
                return true
            } else {
                let backDiff = -diff
                if backDiff >= Self.windowSize {
                    return false
                }
                let mask: UInt64 = 1 << UInt64(backDiff)
                if (bitmap & mask) != 0 {
                    return false
                }
                bitmap |= mask
                return true
            }
        }
    }
}
