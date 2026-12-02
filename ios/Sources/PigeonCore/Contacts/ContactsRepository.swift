import Contacts
import Foundation

public enum ContactsRepositoryError: LocalizedError, Equatable, Sendable {
    case missingNameOrHandle
    case invalidPhoneOrHandle

    public var errorDescription: String? {
        switch self {
        case .missingNameOrHandle:
            return "Contact name and phone or handle are required."
        case .invalidPhoneOrHandle:
            return "Enter a valid phone number or handle containing at least one letter or digit."
        }
    }
}

/// Represents a completed or attempted encrypted Pigeon call in local device history.
public struct RecentCallRecord: Identifiable, Codable, Equatable, Sendable {
    public enum Role: String, Codable, Sendable {
        case hosted
        case joined
    }

    public let id: String
    public let peerName: String
    public let peerPhoneOrHandle: String
    public let role: Role
    public let startedAtEpochMs: Int64
    public let durationSeconds: Int
    public let safetyNumber: String
    public let wasContactLocked: Bool

    public init(
        id: String = UUID().uuidString,
        peerName: String,
        peerPhoneOrHandle: String = "",
        role: Role,
        startedAtEpochMs: Int64 = InviteToken.currentEpochMs(),
        durationSeconds: Int = 0,
        safetyNumber: String = "---",
        wasContactLocked: Bool = false
    ) {
        self.id = id
        self.peerName = peerName
        self.peerPhoneOrHandle = peerPhoneOrHandle
        self.role = role
        self.startedAtEpochMs = startedAtEpochMs
        self.durationSeconds = max(0, durationSeconds)
        self.safetyNumber = safetyNumber
        self.wasContactLocked = wasContactLocked
    }
}

/// Repository for managing the local user's Pigeon identity, saved Pigeon contacts,
/// Apple system contacts (`CNContactStore`), and local Recent Call history.
public final class ContactsRepository: @unchecked Sendable {
    private static let keyCustomContacts = "pigeon.custom_contacts_json"
    private static let keyLocalUserName = "pigeon.local_user_name"
    private static let keyLocalUserPhone = "pigeon.local_user_phone"
    private static let keyRecentCalls = "pigeon.recent_calls_json"

    private let defaults: UserDefaults
    private let lock = NSLock()
    private let enableSystemContacts: Bool
    private let contactsFetchQueue = DispatchQueue(
        label: "com.pigeon.contacts.system-fetch",
        qos: .userInitiated
    )
    private var cachedCustomContacts: [ContactItem]?
    private var cachedSystemContacts: [ContactItem] = []
    private var hasLoadedSystemContacts = false

    public init(defaults: UserDefaults = .standard, enableSystemContacts: Bool = true) {
        self.defaults = defaults
        self.enableSystemContacts = enableSystemContacts
    }

    public var isSystemContactsEnabled: Bool {
        enableSystemContacts
    }

    public var localUserName: String {
        lock.lock()
        defer { lock.unlock() }
        let stored = defaults.string(forKey: Self.keyLocalUserName)?
            .trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        if !stored.isEmpty {
            return stored
        }
        return Self.defaultDeviceDisplayName()
    }

    public var localUserPhoneOrHandle: String {
        lock.lock()
        defer { lock.unlock() }
        return defaults.string(forKey: Self.keyLocalUserPhone)?
            .trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
    }

    public func saveLocalUserProfile(displayName: String?, phoneOrHandle: String?) {
        lock.lock()
        defer { lock.unlock() }
        let cleanName = displayName?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        let cleanPhone = phoneOrHandle?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        defaults.set(cleanName, forKey: Self.keyLocalUserName)
        defaults.set(cleanPhone, forKey: Self.keyLocalUserPhone)
    }

    public var contactsAuthorizationStatus: CNAuthorizationStatus {
        guard enableSystemContacts else { return .notDetermined }
        return CNContactStore.authorizationStatus(for: .contacts)
    }

    /// Returns `true` for both full `.authorized` access and iOS 18+ `.limited` (`rawValue == 4`) Selected Contacts access.
    public static func hasContactsReadAccess(_ status: CNAuthorizationStatus) -> Bool {
        status == .authorized || status.rawValue == 4
    }

    public func requestSystemContactsAccess() async -> Bool {
        guard enableSystemContacts else { return false }
        let store = CNContactStore()
        do {
            let granted = try await store.requestAccess(for: .contacts)
            if granted {
                await refreshSystemContacts()
            }
            return granted
        } catch {
            return false
        }
    }

    private func clearCachedSystemContacts() {
        lock.lock()
        cachedSystemContacts = []
        hasLoadedSystemContacts = false
        lock.unlock()
    }

    /// Queries Apple's `CNContactStore` strictly on a background queue (`!Thread.isMainThread`)
    /// and caches the normalized contact items in memory for instant zero-I/O UI filtering.
    public func refreshSystemContacts() async {
        guard enableSystemContacts else { return }
        guard Self.hasContactsReadAccess(CNContactStore.authorizationStatus(for: .contacts)) else {
            clearCachedSystemContacts()
            return
        }

        await withCheckedContinuation { continuation in
            contactsFetchQueue.async { [weak self] in
                guard let self else {
                    continuation.resume()
                    return
                }
                let fetched = self.querySystemContacts()
                self.lock.lock()
                self.cachedSystemContacts = fetched
                self.hasLoadedSystemContacts = true
                self.lock.unlock()
                continuation.resume()
            }
        }
    }

    public func loadAllContacts(searchQuery: String? = nil) -> [ContactItem] {
        var combined = [ContactItem]()
        var seenHashes = Set<String>()

        let customList = loadCustomContacts()
        for item in customList {
            let h = item.contactHash
            if !h.isEmpty {
                seenHashes.insert(h)
            }
            combined.append(item)
        }

        if enableSystemContacts && Self.hasContactsReadAccess(CNContactStore.authorizationStatus(for: .contacts)) {
            let sysContacts: [ContactItem]
            lock.lock()
            let alreadyCached = hasLoadedSystemContacts
            let cachedCopy = cachedSystemContacts
            lock.unlock()

            if alreadyCached || Thread.isMainThread {
                // Never block the main UI thread with CNContactStore XPC enumeration
                sysContacts = cachedCopy
            } else {
                let fetched = querySystemContacts()
                lock.lock()
                cachedSystemContacts = fetched
                hasLoadedSystemContacts = true
                lock.unlock()
                sysContacts = fetched
            }

            for sys in sysContacts {
                let h = sys.contactHash
                if !h.isEmpty && seenHashes.contains(h) {
                    continue
                }
                if !h.isEmpty {
                    seenHashes.insert(h)
                }
                combined.append(sys)
            }
        }

        if let searchQuery {
            let q = searchQuery.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            if !q.isEmpty {
                combined = combined.filter { item in
                    item.name.lowercased().contains(q)
                        || item.phoneOrHandle.lowercased().contains(q)
                }
            }
        }

        combined.sort {
            $0.name.localizedCaseInsensitiveCompare($1.name) == .orderedAscending
        }
        return combined
    }

    @discardableResult
    public func addCustomContact(name: String, phoneOrHandle: String) throws -> ContactItem {
        let cleanName = name.trimmingCharacters(in: .whitespacesAndNewlines)
        let cleanPhone = phoneOrHandle.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !cleanName.isEmpty, !cleanPhone.isEmpty else {
            throw ContactsRepositoryError.missingNameOrHandle
        }
        let targetHash = ContactItem.computeContactHash(cleanPhone)
        guard !targetHash.isEmpty else {
            throw ContactsRepositoryError.invalidPhoneOrHandle
        }

        lock.lock()
        defer { lock.unlock() }

        let current = loadCustomContactsLocked()
        let created = ContactItem(
            id: UUID().uuidString,
            name: cleanName,
            phoneOrHandle: cleanPhone,
            isSystemContact: false,
            lastCalledEpochMs: InviteToken.currentEpochMs()
        )

        var updated = [created]
        for existing in current where existing.contactHash.isEmpty || existing.contactHash != targetHash {
            updated.append(existing)
        }
        saveCustomContactsLocked(updated)
        return created
    }

    public func deleteCustomContact(id: String) {
        lock.lock()
        defer { lock.unlock() }
        let updated = loadCustomContactsLocked().filter { $0.id != id }
        saveCustomContactsLocked(updated)
    }

    public func loadCustomContacts() -> [ContactItem] {
        lock.lock()
        defer { lock.unlock() }
        return loadCustomContactsLocked()
    }

    public func loadRecentCalls() -> [RecentCallRecord] {
        lock.lock()
        defer { lock.unlock() }
        guard let raw = defaults.data(forKey: Self.keyRecentCalls),
              let decoded = try? JSONDecoder().decode([RecentCallRecord].self, from: raw) else {
            return []
        }
        return decoded
    }

    public func recordRecentCall(_ record: RecentCallRecord) {
        lock.lock()
        defer { lock.unlock() }
        var list = (defaults.data(forKey: Self.keyRecentCalls))
            .flatMap { try? JSONDecoder().decode([RecentCallRecord].self, from: $0) } ?? []
        list.insert(record, at: 0)
        if list.count > 30 {
            list = Array(list.prefix(30))
        }
        if let encoded = try? JSONEncoder().encode(list) {
            defaults.set(encoded, forKey: Self.keyRecentCalls)
        }
    }

    public func deleteRecentCall(id: String) {
        lock.lock()
        defer { lock.unlock() }
        guard let raw = defaults.data(forKey: Self.keyRecentCalls),
              var list = try? JSONDecoder().decode([RecentCallRecord].self, from: raw) else {
            return
        }
        list.removeAll { $0.id == id }
        if let encoded = try? JSONEncoder().encode(list) {
            defaults.set(encoded, forKey: Self.keyRecentCalls)
        }
    }

    public func clearRecentCalls() {
        lock.lock()
        defer { lock.unlock() }
        defaults.removeObject(forKey: Self.keyRecentCalls)
    }

    private func loadCustomContactsLocked() -> [ContactItem] {
        if let cachedCustomContacts {
            return cachedCustomContacts
        }
        guard let raw = defaults.data(forKey: Self.keyCustomContacts),
              let decoded = try? JSONDecoder().decode([ContactItem].self, from: raw) else {
            cachedCustomContacts = []
            return []
        }
        cachedCustomContacts = decoded
        return decoded
    }

    private func saveCustomContactsLocked(_ list: [ContactItem]) {
        cachedCustomContacts = list
        if let encoded = try? JSONEncoder().encode(list) {
            defaults.set(encoded, forKey: Self.keyCustomContacts)
        }
    }

    private func querySystemContacts() -> [ContactItem] {
        let store = CNContactStore()
        let keysToFetch: [CNKeyDescriptor] = [
            CNContactIdentifierKey as CNKeyDescriptor,
            CNContactGivenNameKey as CNKeyDescriptor,
            CNContactFamilyNameKey as CNKeyDescriptor,
            CNContactOrganizationNameKey as CNKeyDescriptor,
            CNContactPhoneNumbersKey as CNKeyDescriptor,
            CNContactEmailAddressesKey as CNKeyDescriptor
        ]
        let request = CNContactFetchRequest(keysToFetch: keysToFetch)
        request.sortOrder = .userDefault

        var results = [ContactItem]()
        do {
            try store.enumerateContacts(with: request) { contact, stop in
                let fullName = [contact.givenName, contact.familyName]
                    .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
                    .filter { !$0.isEmpty }
                    .joined(separator: " ")
                let displayName = fullName.isEmpty
                    ? contact.organizationName.trimmingCharacters(in: .whitespacesAndNewlines)
                    : fullName

                for labeledPhone in contact.phoneNumbers {
                    let num = labeledPhone.value.stringValue.trimmingCharacters(in: .whitespacesAndNewlines)
                    if !num.isEmpty && !ContactItem.computeContactHash(num).isEmpty {
                        results.append(ContactItem(
                            id: "\(contact.identifier)-\(num)",
                            name: displayName.isEmpty ? num : displayName,
                            phoneOrHandle: num,
                            isSystemContact: true,
                            lastCalledEpochMs: 0
                        ))
                    }
                    if results.count >= 5_000 {
                        stop.pointee = true
                        return
                    }
                }

                if contact.phoneNumbers.isEmpty {
                    for labeledEmail in contact.emailAddresses {
                        let email = (labeledEmail.value as String).trimmingCharacters(in: .whitespacesAndNewlines)
                        if !email.isEmpty && !ContactItem.computeContactHash(email).isEmpty {
                            results.append(ContactItem(
                                id: "\(contact.identifier)-\(email)",
                                name: displayName.isEmpty ? email : displayName,
                                phoneOrHandle: email,
                                isSystemContact: true,
                                lastCalledEpochMs: 0
                            ))
                        }
                        if results.count >= 5_000 {
                            stop.pointee = true
                            return
                        }
                    }
                }
            }
        } catch {
            // Contacts access revoked or unavailable
        }
        return results
    }

    private static func defaultDeviceDisplayName() -> String {
        #if os(iOS)
        return "iPhone Peer"
        #else
        let host = ProcessInfo.processInfo.hostName
            .replacingOccurrences(of: ".local", with: "")
            .replacingOccurrences(of: "-", with: " ")
            .trimmingCharacters(in: .whitespacesAndNewlines)
        if !host.isEmpty && !host.lowercased().contains("localhost") {
            return host
        }
        return "iPhone Peer"
        #endif
    }
}
