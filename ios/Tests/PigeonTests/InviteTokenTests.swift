import Foundation
import Testing
#if canImport(PigeonCore)
@testable import PigeonCore
#else
@testable import Pigeon
#endif

@Suite("InviteToken & Deep Link Codec Tests")
struct InviteTokenTests {

    @Test("Compact PGN1 token, pigeon:// deep link, and multi-line share message roundtrips")
    func tokenAndDeepLinkRoundtrips() throws {
        let kp = CryptoEngine.generateEphemeralKeyPair()
        let secret = CryptoEngine.randomBytes(CryptoEngine.inviteSecretBytes)
        let aliceHash = ContactItem.computeContactHash("+1 (555) 234-5678")
        let expires = InviteToken.currentEpochMs() + 600_000

        let original = try InviteToken(
            sessionId: "sess12345678",
            hostAddresses: ["192.168.1.42", "10.0.0.8"],
            tcpPort: 44551,
            udpPort: 44552,
            hostPublicKey: kp.publicKeyDER,
            inviteSecret: secret,
            hostDisplayName: "Daoud",
            allowedContactHash: aliceHash,
            expiresAtEpochMs: expires
        )

        // 1. Compact token
        let compact = try original.toCompactToken()
        #expect(compact.hasPrefix("PGN1."))
        let fromCompact = try InviteToken.fromTokenOrLink(compact)
        #expect(fromCompact == original)

        // 2. Clickable pigeon:// deep link
        let deepLink = try original.toShareableLink()
        #expect(deepLink.hasPrefix("pigeon://call/join?token=PGN1."))
        let fromLink = try InviteToken.fromTokenOrLink(deepLink)
        #expect(fromLink == original)

        // 3. Full SMS / iMessage / WhatsApp multi-line invitation message
        let shareMsg = try original.toShareMessage(invitedContactName: "Alice")
        let fromMsg = try InviteToken.fromTokenOrLink(shareMsg)
        #expect(fromMsg == original)
    }

    @Test("Java Modified UTF-8 wire compatibility for emojis, Arabic, and international display names")
    func modifiedUtf8EmojiAndInternationalRoundtrip() throws {
        let kp = CryptoEngine.generateEphemeralKeyPair()
        let secret = CryptoEngine.randomBytes(CryptoEngine.inviteSecretBytes)

        let original = try InviteToken(
            sessionId: "sessEmoji001",
            hostAddresses: ["2001:4860:4860::8888", "192.168.1.5"],
            tcpPort: 5100,
            udpPort: 5101,
            hostPublicKey: kp.publicKeyDER,
            inviteSecret: secret,
            hostDisplayName: "أحمد • Ahmed 🛡️👋",
            allowedContactHash: "",
            expiresAtEpochMs: InviteToken.currentEpochMs() + 300_000
        )

        let parsed = try InviteToken.fromTokenOrLink(try original.toShareableLink())
        #expect(parsed.hostDisplayName == "أحمد • Ahmed 🛡️👋")
        #expect(parsed == original)
    }

    @Test("Contact restriction and canonical phone/handle normalization match Android")
    func contactRestrictionAndPhoneNormalization() throws {
        let kp = CryptoEngine.generateEphemeralKeyPair()
        let secret = CryptoEngine.randomBytes(CryptoEngine.inviteSecretBytes)
        let aliceHash = ContactItem.computeContactHash("+1 (555) 867-5309")

        let restrictedToken = try InviteToken(
            sessionId: "sessContact1",
            hostAddresses: ["192.168.1.10"],
            tcpPort: 5000,
            udpPort: 5001,
            hostPublicKey: kp.publicKeyDER,
            inviteSecret: secret,
            hostDisplayName: "HostUser",
            allowedContactHash: aliceHash,
            expiresAtEpochMs: InviteToken.currentEpochMs() + 300_000
        )

        #expect(restrictedToken.isContactRestricted)

        // Local format without country code or punctuation must match
        let aliceLocalHash = ContactItem.computeContactHash("555-867-5309")
        #expect(restrictedToken.isContactPermitted(aliceLocalHash))

        // Different phone / empty / nil must be rejected
        let intruderHash = ContactItem.computeContactHash("555-999-0000")
        #expect(!restrictedToken.isContactPermitted(intruderHash))
        #expect(!restrictedToken.isContactPermitted(""))
        #expect(!restrictedToken.isContactPermitted(nil))

        // Handle normalization
        #expect(ContactItem.normalizeIdentifier("  @Alice_Dev.01  ") == "@alice_dev.01")
    }

    @Test("Tampered token payload, interior HMAC character, and non-canonical trailing pad bits rejected")
    func tamperedTokenRejected() throws {
        let kp = CryptoEngine.generateEphemeralKeyPair()
        let secret = CryptoEngine.randomBytes(CryptoEngine.inviteSecretBytes)

        let token = try InviteToken(
            sessionId: "sessTamper01",
            hostAddresses: ["192.168.1.5"],
            tcpPort: 6000,
            udpPort: 6001,
            hostPublicKey: kp.publicKeyDER,
            inviteSecret: secret,
            hostDisplayName: "Host",
            allowedContactHash: "",
            expiresAtEpochMs: InviteToken.currentEpochMs() + 300_000
        )

        let compact = try token.toCompactToken()
        var chars = Array(compact)

        // 1. Flip interior character of HMAC tag
        let interiorIdx = chars.count - 3
        chars[interiorIdx] = (chars[interiorIdx] == "A") ? "B" : "A"
        let tamperedInterior = String(chars)
        #expect(throws: InviteTokenError.self) {
            _ = try InviteToken.fromTokenOrLink(tamperedInterior)
        }

        // 2. Flip trailing character (including Base64URL pad bits)
        var tailChars = Array(compact)
        let lastIdx = tailChars.count - 1
        tailChars[lastIdx] = (tailChars[lastIdx] == "A") ? "B" : "A"
        let tamperedTail = String(tailChars)
        #expect(throws: InviteTokenError.self) {
            _ = try InviteToken.fromTokenOrLink(tamperedTail)
        }

        // 3. Empty or garbage input rejected
        #expect(throws: InviteTokenError.emptyInput) {
            _ = try InviteToken.fromTokenOrLink("   ")
        }
        #expect(throws: InviteTokenError.invalidFormat) {
            _ = try InviteToken.fromTokenOrLink("NOT_A_TOKEN")
        }
    }

    @Test("Sanitizes blank addresses and caps excess candidate host addresses at 16")
    func capsExcessHostAddresses() throws {
        let kp = CryptoEngine.generateEphemeralKeyPair()
        let secret = CryptoEngine.randomBytes(CryptoEngine.inviteSecretBytes)
        var manyAddresses: [String?] = [nil, "   "]
        for i in 1...22 {
            manyAddresses.append("192.168.1.\(i)")
        }

        let token = try InviteToken(
            sessionId: "sessManyIps",
            hostAddresses: manyAddresses,
            tcpPort: 7000,
            udpPort: 7001,
            hostPublicKey: kp.publicKeyDER,
            inviteSecret: secret,
            hostDisplayName: "HostMany",
            allowedContactHash: "",
            expiresAtEpochMs: InviteToken.currentEpochMs() + 300_000
        )

        #expect(token.hostAddresses.count == 16)
        let parsed = try InviteToken.fromTokenOrLink(try token.toCompactToken())
        #expect(parsed == token)
    }

    @Test("Independent Android Java wire-format byte vector parses identically in Swift")
    func androidJavaWireFormatVectorCompatibility() throws {
        // Construct raw Java DataOutputStream payload bytes manually bit-for-bit as Android InviteToken.java does:
        // [version=1][UTF "s1"][addrCount=1][UTF "10.0.0.2"][tcpPort=9001][udpPort=9002]
        // [pubKeyLen=91][X.509 DER P-256 key][secretLen=16][16B secret][UTF "AndroidHost"][UTF ""][expires=1900000000000]
        let kp = CryptoEngine.generateEphemeralKeyPair()
        let pubDER = kp.publicKeyDER
        let secret = Data((0..<16).map { UInt8($0 + 1) }) // 010203...10 (16 bytes -> padded Base64URL ends with "==")

        var rawPayload = Data()
        rawPayload.append(0x01) // FORMAT_VERSION = 1
        rawPayload.append(contentsOf: [0x00, 0x02]) // UTF length 2
        rawPayload.append(contentsOf: "s1".utf8)
        rawPayload.append(0x01) // 1 address
        rawPayload.append(contentsOf: [0x00, 0x08]) // UTF length 8
        rawPayload.append(contentsOf: "10.0.0.2".utf8)
        rawPayload.append(contentsOf: [0x00, 0x00, 0x23, 0x29]) // tcpPort 9001 BE
        rawPayload.append(contentsOf: [0x00, 0x00, 0x23, 0x2A]) // udpPort 9002 BE
        rawPayload.append(contentsOf: [0x00, UInt8(pubDER.count)]) // pubKeyLen 91 BE
        rawPayload.append(pubDER)
        rawPayload.append(0x10) // secretLen = 16
        rawPayload.append(secret)
        rawPayload.append(contentsOf: [0x00, 0x0B]) // UTF length 11
        rawPayload.append(contentsOf: "AndroidHost".utf8)
        rawPayload.append(contentsOf: [0x00, 0x00]) // empty allowedContactHash
        var expBE = Int64(1_900_000_000_000).bigEndian
        withUnsafeBytes(of: &expBE) { rawPayload.append(contentsOf: $0) }

        // Android Java Base64.getUrlEncoder().encodeToString(secret) KEEPS '=' padding:
        let paddedSecretB64Url = secret.base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
        #expect(paddedSecretB64Url.hasSuffix("=="))
        let hmacKey = CryptoEngine.sha256(Data(("PIGEON_TOKEN_MAC:" + paddedSecretB64Url).utf8))
        let tag8 = CryptoEngine.hmacSha256(key: hmacKey, data: rawPayload).prefix(8)

        let b64Payload = rawPayload.base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
        let b64Tag = Data(tag8).base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")

        let rawAndroidTokenString = "PGN1.\(b64Payload).\(b64Tag)"
        let decoded = try InviteToken.fromTokenOrLink(rawAndroidTokenString)
        #expect(decoded.sessionId == "s1")
        #expect(decoded.hostAddresses == ["10.0.0.2"])
        #expect(decoded.tcpPort == 9001)
        #expect(decoded.udpPort == 9002)
        #expect(decoded.hostDisplayName == "AndroidHost")
        #expect(decoded.expiresAtEpochMs == 1_900_000_000_000)
        #expect(try decoded.toCompactToken() == rawAndroidTokenString)
    }
}
