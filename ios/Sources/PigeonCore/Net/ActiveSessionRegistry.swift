import Foundation

/// Process-wide coordinator holding the active `P2PSessionManager` so SwiftUI views,
/// `CallKit` actions, and `NWPathMonitor` network handoffs operate on the live session seamlessly.
public enum ActiveSessionRegistry {
    private static let lock = NSLock()
    nonisolated(unsafe) private static var _activeSession: P2PSessionManager?

    public static var activeSession: P2PSessionManager? {
        lock.lock()
        defer { lock.unlock() }
        return _activeSession
    }

    public static func setActiveSession(_ session: P2PSessionManager?) {
        var previousToClose: P2PSessionManager?
        lock.lock()
        if let existing = _activeSession, existing !== session {
            previousToClose = existing
        }
        _activeSession = session
        lock.unlock()
        previousToClose?.close()
    }

    public static func clearActiveSession(_ expected: P2PSessionManager) {
        var matched: P2PSessionManager?
        lock.lock()
        if _activeSession === expected {
            matched = _activeSession
            _activeSession = nil
        }
        lock.unlock()
        matched?.close()
    }

    public static func terminateAll() {
        lock.lock()
        let existing = _activeSession
        _activeSession = nil
        lock.unlock()
        existing?.close()
    }
}
