import Foundation

/// Callable contact model (either imported from Apple `CNContactStore` or saved in Pigeon).
/// Provides deterministic phone/handle normalization and privacy-preserving 16-hex SHA-256 hashing
/// matching Android `com.pigeon.voice.contacts.ContactItem`.
public struct ContactItem: Identifiable, Codable, Equatable, Hashable, Sendable {
    public let id: String
    public let name: String
    public let phoneOrHandle: String
    public let isSystemContact: Bool
    public var lastCalledEpochMs: Int64

    public init(
        id: String = UUID().uuidString,
        name: String?,
        phoneOrHandle: String?,
        isSystemContact: Bool = false,
        lastCalledEpochMs: Int64 = 0
    ) {
        self.id = id
        let cleanName = name?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        self.name = cleanName.isEmpty ? "Unknown Contact" : cleanName
        self.phoneOrHandle = phoneOrHandle?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        self.isSystemContact = isSystemContact
        self.lastCalledEpochMs = lastCalledEpochMs
    }

    public var contactHash: String {
        Self.computeContactHash(phoneOrHandle)
    }

    public var initials: String {
        let trimmed = name.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return "?" }
        let parts = trimmed.split(whereSeparator: { $0.isWhitespace })
        if parts.count >= 2, let first = parts[0].first, let second = parts[1].first {
            return "\(first)\(second)".uppercased(with: Locale(identifier: "en_US_POSIX"))
        }
        if let first = trimmed.first {
            return String(first).uppercased(with: Locale(identifier: "en_US_POSIX"))
        }
        return "?"
    }

    /// Normalizes a phone number or handle identically to Android `ContactItem.normalizeIdentifier`:
    /// - Phone numbers (`alphaCount == 0 && digits.count >= 7`) normalize to the trailing 9 digits
    ///   so `+1 (555) 867-5309` and `555-867-5309` produce the exact same identifier.
    /// - Handles normalize to lowercase `[a-z0-9@._-]`.
    public static func normalizeIdentifier(_ raw: String?) -> String {
        guard let raw else { return "" }
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
            .lowercased(with: Locale(identifier: "en_US_POSIX"))
        guard !trimmed.isEmpty else { return "" }

        var digits = ""
        var alphaCount = 0
        for scalar in trimmed.unicodeScalars {
            if scalar.value >= 0x30 && scalar.value <= 0x39 {
                digits.unicodeScalars.append(scalar)
            } else if CharacterSet.letters.contains(scalar) {
                alphaCount += 1
            }
        }

        if alphaCount == 0 && digits.count >= 7 {
            if digits.count > 9 {
                return String(digits.suffix(9))
            }
            return digits
        }

        var handle = ""
        var hasAlphanumeric = false
        for scalar in trimmed.unicodeScalars {
            let v = scalar.value
            let isAlphaNum = (v >= 0x61 && v <= 0x7A) // a-z
                || (v >= 0x30 && v <= 0x39) // 0-9
            let allowed = isAlphaNum
                || v == 0x40 || v == 0x2E || v == 0x5F || v == 0x2D // @ . _ -
            if allowed {
                if isAlphaNum {
                    hasAlphanumeric = true
                }
                handle.unicodeScalars.append(scalar)
            }
        }
        return hasAlphanumeric ? handle : ""
    }

    /// Computes a 16-character lowercase hex SHA-256 digest prefix of `"PIGEON_CONTACT_V1:" + normalized`.
    public static func computeContactHash(_ rawIdentifier: String?) -> String {
        let normalized = normalizeIdentifier(rawIdentifier)
        guard !normalized.isEmpty else { return "" }
        let digest = CryptoEngine.sha256(Data(("PIGEON_CONTACT_V1:" + normalized).utf8))
        return digest.prefix(8).map { String(format: "%02x", $0) }.joined()
    }
}
