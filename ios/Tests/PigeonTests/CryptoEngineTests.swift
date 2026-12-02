import Foundation
import Testing
#if canImport(PigeonCore)
@testable import PigeonCore
#else
@testable import Pigeon
#endif

@Suite("CryptoEngine Cryptographic Suite Tests")
struct CryptoEngineTests {

    @Test("ECDH P-256 key agreement, HKDF-SHA256 derivation, SAS matching, and directional key isolation")
    func ecdhKeyAgreementAndSessionKeysDerivation() throws {
        let hostKp = CryptoEngine.generateEphemeralKeyPair()
        let clientKp = CryptoEngine.generateEphemeralKeyPair()

        // X.509 SubjectPublicKeyInfo DER for NIST P-256 is 91 bytes (matches Java KeyPair.getPublic().getEncoded())
        #expect(hostKp.publicKeyDER.count == 91)
        #expect(clientKp.publicKeyDER.count == 91)

        let hostSecret = try CryptoEngine.computeEcdhSharedSecret(
            privateKey: hostKp.privateKey,
            peerPublicKeyDER: clientKp.publicKeyDER
        )
        let clientSecret = try CryptoEngine.computeEcdhSharedSecret(
            privateKey: clientKp.privateKey,
            peerPublicKeyDER: hostKp.publicKeyDER
        )
        #expect(hostSecret == clientSecret)
        #expect(hostSecret.count == 32)

        let inviteSecret = CryptoEngine.randomBytes(CryptoEngine.inviteSecretBytes)
        let hostNonce = CryptoEngine.randomBytes(CryptoEngine.nonceChallengeBytes)
        let clientNonce = CryptoEngine.randomBytes(CryptoEngine.nonceChallengeBytes)

        let hostKeys = try CryptoEngine.deriveSessionKeys(
            ecdhSharedSecret: hostSecret,
            inviteSecretToken: inviteSecret,
            hostPublicKey: hostKp.publicKeyDER,
            clientPublicKey: clientKp.publicKeyDER,
            hostNonce: hostNonce,
            clientNonce: clientNonce
        )
        let clientKeys = try CryptoEngine.deriveSessionKeys(
            ecdhSharedSecret: clientSecret,
            inviteSecretToken: inviteSecret,
            hostPublicKey: hostKp.publicKeyDER,
            clientPublicKey: clientKp.publicKeyDER,
            hostNonce: hostNonce,
            clientNonce: clientNonce
        )

        #expect(hostKeys.safetyNumber == clientKeys.safetyNumber)
        #expect(hostKeys.outboundControlKeyData(isHost: true) == clientKeys.inboundControlKeyData(isHost: false))
        #expect(clientKeys.outboundControlKeyData(isHost: false) == hostKeys.inboundControlKeyData(isHost: true))
        #expect(hostKeys.outboundAudioKeyData(isHost: true) == clientKeys.inboundAudioKeyData(isHost: false))
        #expect(clientKeys.outboundAudioKeyData(isHost: false) == hostKeys.inboundAudioKeyData(isHost: true))

        // Directional keys must be cryptographically distinct
        #expect(!CryptoEngine.constantTimeEquals(
            hostKeys.outboundControlKeyData(isHost: true),
            hostKeys.inboundControlKeyData(isHost: true)
        ))
        #expect(!CryptoEngine.constantTimeEquals(
            hostKeys.outboundAudioKeyData(isHost: true),
            hostKeys.outboundControlKeyData(isHost: true)
        ))
    }

    @Test("AES-256-GCM encryption, authentication, and tamper/AAD/sequence rejection")
    func aesGcmEncryptDecryptAndTamperRejection() throws {
        let hostKp = CryptoEngine.generateEphemeralKeyPair()
        let clientKp = CryptoEngine.generateEphemeralKeyPair()
        let ecdh = try CryptoEngine.computeEcdhSharedSecret(
            privateKey: hostKp.privateKey,
            peerPublicKeyDER: clientKp.publicKeyDER
        )
        let keys = try CryptoEngine.deriveSessionKeys(
            ecdhSharedSecret: ecdh,
            inviteSecretToken: CryptoEngine.randomBytes(CryptoEngine.inviteSecretBytes),
            hostPublicKey: hostKp.publicKeyDER,
            clientPublicKey: clientKp.publicKeyDER,
            hostNonce: CryptoEngine.randomBytes(CryptoEngine.nonceChallengeBytes),
            clientNonce: CryptoEngine.randomBytes(CryptoEngine.nonceChallengeBytes)
        )

        let plaintext = Data("Secret voice & chat payload".utf8)
        var ciphertext = try CryptoEngine.encryptFrame(
            keyData: keys.outboundControlKeyData(isHost: true),
            channelId: CryptoEngine.channelHostToClientCtrl,
            frameType: 0x20,
            sequenceNumber: 42,
            plaintext: plaintext
        )
        #expect(ciphertext.count == plaintext.count + CryptoEngine.gcmTagBytes)

        let decrypted = try CryptoEngine.decryptFrame(
            keyData: keys.inboundControlKeyData(isHost: false),
            channelId: CryptoEngine.channelHostToClientCtrl,
            frameType: 0x20,
            sequenceNumber: 42,
            ciphertext: ciphertext
        )
        #expect(decrypted == plaintext)

        // 1. Wrong sequence number must fail GCM AAD authentication
        #expect(throws: CryptoEngineError.self) {
            _ = try CryptoEngine.decryptFrame(
                keyData: keys.inboundControlKeyData(isHost: false),
                channelId: CryptoEngine.channelHostToClientCtrl,
                frameType: 0x20,
                sequenceNumber: 43,
                ciphertext: ciphertext
            )
        }

        // 2. Wrong channel ID must fail GCM AAD authentication
        #expect(throws: CryptoEngineError.self) {
            _ = try CryptoEngine.decryptFrame(
                keyData: keys.inboundControlKeyData(isHost: false),
                channelId: CryptoEngine.channelClientToHostCtrl,
                frameType: 0x20,
                sequenceNumber: 42,
                ciphertext: ciphertext
            )
        }

        // 3. Negative sequence number & truncated ciphertext rejected
        #expect(throws: CryptoEngineError.negativeSequenceNumber) {
            _ = try CryptoEngine.encryptFrame(
                keyData: keys.outboundControlKeyData(isHost: true),
                channelId: CryptoEngine.channelHostToClientCtrl,
                frameType: 0x20,
                sequenceNumber: -1,
                plaintext: plaintext
            )
        }
        #expect(throws: CryptoEngineError.ciphertextTooShort) {
            _ = try CryptoEngine.decryptFrame(
                keyData: keys.inboundControlKeyData(isHost: false),
                channelId: CryptoEngine.channelHostToClientCtrl,
                frameType: 0x20,
                sequenceNumber: 42,
                ciphertext: Data([1, 2, 3])
            )
        }

        // 4. Flipped bit in ciphertext must fail GCM authentication
        ciphertext[0] ^= 0x01
        #expect(throws: CryptoEngineError.self) {
            _ = try CryptoEngine.decryptFrame(
                keyData: keys.inboundControlKeyData(isHost: false),
                channelId: CryptoEngine.channelHostToClientCtrl,
                frameType: 0x20,
                sequenceNumber: 42,
                ciphertext: ciphertext
            )
        }
    }

    @Test("64-packet ReplayWindow sliding bitmap and unauthenticated DoS pre-check")
    func replayWindowSlidingBitmapAndPrecheck() {
        let window = CryptoEngine.ReplayWindow()

        #expect(!window.checkAndAccept(-1))
        #expect(window.checkAndAccept(10))
        #expect(!window.checkAndAccept(10))

        // Out-of-order arrivals
        #expect(window.checkAndAccept(15))
        #expect(window.checkAndAccept(12))
        #expect(!window.checkAndAccept(12))
        #expect(window.checkAndAccept(11))

        // Large jump forward beyond 64-packet window
        #expect(window.checkAndAccept(100))
        #expect(!window.checkAndAccept(20)) // 100 - 20 >= 64 -> too old
        #expect(window.checkAndAccept(50))  // 100 - 50 < 64 -> inside window
        #expect(!window.checkAndAccept(50)) // duplicate

        // Unauthenticated pre-check with huge sequence number must NOT mutate window state
        let window2 = CryptoEngine.ReplayWindow()
        #expect(window2.checkAndAccept(1))
        #expect(window2.isPotentiallyValid(500_000))
        #expect(window2.checkAndAccept(2))
        #expect(!window2.isPotentiallyValid(2))
    }

    @Test("Safety Number (SAS) formatting handles 0x80000000 without negative overflow")
    func safetyNumberMinValueEdgeCase() throws {
        let minValBytes = Data([0x80, 0x00, 0x00, 0x00])
        let sas = try CryptoEngine.formatSafetyNumber(minValBytes)
        #expect(sas == "000-000")
        #expect(!sas.contains("--"))

        #expect(throws: CryptoEngineError.invalidSafetyNumberBytes) {
            _ = try CryptoEngine.formatSafetyNumber(Data([0x01, 0x02]))
        }
    }
}
