import Foundation
import Network
@preconcurrency import UserNotifications
#if canImport(UIKit) && os(iOS)
import UIKit
#endif
#if canImport(CallKit) && os(iOS)
import AVFAudio
import CallKit
#endif

/// Coordinates active network path monitoring (`NWPathMonitor`) for seamless mid-call Wi-Fi <-> 5G handoff,
/// iOS `CallKit` call lifecycle + bidirectional mute & audio route state, `UIApplication` background socket grace
/// protection while sharing one-time invite links, screen idle-timer management, and contextual notifications.
public final class CallSystemIntegration: NSObject, @unchecked Sendable {
    private let monitorQueue = DispatchQueue(label: "com.pigeon.network.handoff")
    private var pathMonitor: NWPathMonitor?
    private let lock = NSLock()
    private var lastPathSignature: String?

    private var activeCallUUID: UUID?
    private var startedCallUUID: UUID?
    private var connectedCallUUID: UUID?
    private var pendingConnectedCall: (uuid: UUID, peerName: String, safetyNumber: String)?
    private var localEndingCallUUIDs: Set<UUID> = []
    private var currentCallMuted = false
    private var preferredSpeakerOn = false
    private var _isAudioSessionActivated = false
    private var _didCallKitStartFail = false
    private var _muteTransactionsRequested = 0
    private var pendingLocalMuteActionUUIDs: Set<UUID> = []
    private var _isBackgroundGraceActive = false
    private var _isIdleTimerDisabled = false
    private var _hasRequestedContextualNotifications = false
    private var _contextualNotificationRequestCount = 0

    public var onPathStatusChanged: (@Sendable (String) -> Void)?
    public var onSystemMuteRequested: (@Sendable (Bool) -> Void)?
    public var onSystemEndCallRequested: (@Sendable () -> Void)?
    public var onAudioSessionActivated: (@Sendable () -> Void)?
    public var onAudioSessionDeactivated: (@Sendable () -> Void)?
    public var onCallKitStartFailed: (@Sendable () -> Void)?

    #if canImport(UIKit) && os(iOS)
    @MainActor private var uiBackgroundTaskId: UIBackgroundTaskIdentifier = .invalid
    @MainActor private var lastBackgroundTaskRenewMs: Int64 = 0
    private var activeBackgroundTaskShadow: UIBackgroundTaskIdentifier = .invalid
    private var appLifecycleObservers: [NSObjectProtocol] = []
    #endif

    #if canImport(CallKit) && os(iOS)
    private let callKitQueue = DispatchQueue(label: "com.pigeon.callkit.provider", qos: .userInitiated)
    private var cxProvider: CXProvider?
    private let cxController = CXCallController()
    #endif

    public let isCallKitAvailable: Bool
    private let enableSystemHooks: Bool

    public init(enableSystemHooks: Bool = true) {
        self.enableSystemHooks = enableSystemHooks
        #if canImport(CallKit) && os(iOS)
        self.isCallKitAvailable = enableSystemHooks
        #else
        self.isCallKitAvailable = false
        #endif
        super.init()
        #if canImport(CallKit) && os(iOS)
        if enableSystemHooks {
            let config = CXProviderConfiguration()
            config.supportsVideo = false
            config.maximumCallsPerCallGroup = 1
            config.maximumCallGroups = 1
            config.includesCallsInRecents = false
            config.supportedHandleTypes = [.generic, .phoneNumber]
            let provider = CXProvider(configuration: config)
            provider.setDelegate(self, queue: callKitQueue)
            self.cxProvider = provider
        }
        #endif
        #if canImport(UIKit) && os(iOS)
        if enableSystemHooks {
            registerUIKitLifecycleObservers()
        }
        #endif
    }

    deinit {
        stopMonitoringNetwork()
        #if canImport(UIKit) && os(iOS)
        let observers = appLifecycleObservers
        for obs in observers {
            NotificationCenter.default.removeObserver(obs)
        }
        if enableSystemHooks {
            lock.lock()
            let wasIdleDisabled = _isIdleTimerDisabled
            let leakedBgTask = activeBackgroundTaskShadow
            activeBackgroundTaskShadow = .invalid
            lock.unlock()
            if wasIdleDisabled || leakedBgTask != .invalid {
                if Thread.isMainThread {
                    MainActor.assumeIsolated {
                        if wasIdleDisabled {
                            UIApplication.shared.isIdleTimerDisabled = false
                        }
                        if leakedBgTask != .invalid {
                            UIApplication.shared.endBackgroundTask(leakedBgTask)
                        }
                    }
                } else {
                    Task { @MainActor in
                        if wasIdleDisabled {
                            UIApplication.shared.isIdleTimerDisabled = false
                        }
                        if leakedBgTask != .invalid {
                            UIApplication.shared.endBackgroundTask(leakedBgTask)
                        }
                    }
                }
            }
        }
        #endif
        #if canImport(CallKit) && os(iOS)
        cxProvider?.invalidate()
        #endif
    }

    // MARK: - Observable State Accessors

    public var currentMutedState: Bool {
        lock.lock()
        defer { lock.unlock() }
        return currentCallMuted
    }

    public var currentPreferredSpeakerOn: Bool {
        lock.lock()
        defer { lock.unlock() }
        return preferredSpeakerOn
    }

    public var isCallKitAudioSessionActive: Bool {
        lock.lock()
        defer { lock.unlock() }
        return _isAudioSessionActivated
    }

    public var didCallKitStartFail: Bool {
        lock.lock()
        defer { lock.unlock() }
        return _didCallKitStartFail
    }

    internal var isActiveCallMarkedStarted: Bool {
        lock.lock()
        defer { lock.unlock() }
        return activeCallUUID != nil && startedCallUUID == activeCallUUID
    }

    internal var isActiveCallMarkedConnected: Bool {
        lock.lock()
        defer { lock.unlock() }
        return activeCallUUID != nil && connectedCallUUID == activeCallUUID
    }

    public var muteTransactionsRequestedCount: Int {
        lock.lock()
        defer { lock.unlock() }
        return _muteTransactionsRequested
    }

    public var isBackgroundGraceActive: Bool {
        lock.lock()
        defer { lock.unlock() }
        return _isBackgroundGraceActive
    }

    public var isIdleTimerDisabled: Bool {
        lock.lock()
        defer { lock.unlock() }
        return _isIdleTimerDisabled
    }

    public var contextualNotificationRequestCount: Int {
        lock.lock()
        defer { lock.unlock() }
        return _contextualNotificationRequestCount
    }

    // MARK: - Network Handoff Monitoring

    public func startMonitoringNetwork() {
        guard enableSystemHooks else { return }
        lock.lock()
        if pathMonitor != nil {
            lock.unlock()
            return
        }
        let monitor = NWPathMonitor()
        pathMonitor = monitor
        lock.unlock()

        monitor.pathUpdateHandler = { [weak self] path in
            guard let self else { return }
            let interfaces = path.availableInterfaces.map { "\($0.name)(\($0.type))" }.joined(separator: ",")
            let sig = "\(path.status)-\(interfaces)"

            self.lock.lock()
            let previous = self.lastPathSignature
            self.lastPathSignature = sig
            self.lock.unlock()

            let summary = Self.describePath(path)
            self.onPathStatusChanged?(summary)

            if let previous, previous != sig, path.status == .satisfied {
                if let active = ActiveSessionRegistry.activeSession,
                   (active.currentState == .connectedSecure || active.currentState == .hostingWaiting) {
                    active.notifyNetworkChangedOrHandoff()
                }
            }
        }
        monitor.start(queue: monitorQueue)
    }

    public func stopMonitoringNetwork() {
        lock.lock()
        let monitor = pathMonitor
        pathMonitor = nil
        lastPathSignature = nil
        lock.unlock()
        monitor?.cancel()
    }

    // MARK: - CallKit Lifecycle, Mute & Speaker Synchronization

    @discardableResult
    public func reportCallStarted(peerName: String, speakerOn: Bool = false, muted: Bool = false) -> UUID {
        let uuid = UUID()
        lock.lock()
        activeCallUUID = uuid
        startedCallUUID = nil
        connectedCallUUID = nil
        pendingConnectedCall = nil
        _didCallKitStartFail = false
        currentCallMuted = muted
        preferredSpeakerOn = speakerOn
        pendingLocalMuteActionUUIDs.removeAll()
        lock.unlock()

        guard enableSystemHooks else { return uuid }
        #if canImport(CallKit) && os(iOS)
        let handle = CXHandle(type: .generic, value: peerName)
        let startAction = CXStartCallAction(call: uuid, handle: handle)
        startAction.isVideo = false
        startAction.contactIdentifier = peerName
        let transaction = CXTransaction(action: startAction)
        cxController.request(transaction) { [weak self] error in
            guard let self else { return }
            if error != nil {
                self.lock.lock()
                let isStillCurrent = (self.activeCallUUID == uuid)
                if isStillCurrent {
                    self.activeCallUUID = nil
                    self.startedCallUUID = nil
                    self.connectedCallUUID = nil
                    self.pendingConnectedCall = nil
                    self._didCallKitStartFail = true
                }
                self.localEndingCallUUIDs.remove(uuid)
                self.lock.unlock()
                if isStillCurrent {
                    self.onCallKitStartFailed?()
                }
                return
            }

            self.lock.lock()
            let isStillCurrent = (self.activeCallUUID == uuid)
            let shouldSyncInitialMute = (isStillCurrent && self.currentCallMuted)
            if !isStillCurrent {
                self.localEndingCallUUIDs.insert(uuid)
            }
            self.lock.unlock()

            guard isStillCurrent else {
                // Call was cancelled/replaced while CXStartCallAction was in flight — end the stale CallKit UUID immediately.
                let cleanupEnd = CXEndCallAction(call: uuid)
                self.cxController.request(CXTransaction(action: cleanupEnd)) { [weak self] endErr in
                    self?.lock.lock()
                    self?.localEndingCallUUIDs.remove(uuid)
                    self?.lock.unlock()
                    if endErr != nil {
                        self?.cxProvider?.reportCall(with: uuid, endedAt: Date(), reason: .unanswered)
                    }
                }
                return
            }

            if shouldSyncInitialMute {
                self.dispatchCallKitMuteTransaction(callUUID: uuid, muted: true)
            }
        }
        #endif
        return uuid
    }

    public func updatePreferredSpeaker(_ speakerOn: Bool) {
        lock.lock()
        preferredSpeakerOn = speakerOn
        lock.unlock()
    }

    /// Reports an in-app mute toggle to `CallKit` (`CXSetMutedCallAction`) so Lock Screen, Dynamic Island,
    /// and Bluetooth headset controls stay synchronized without feedback loops or stale XPC echo races.
    public func reportMuteChanged(_ muted: Bool) {
        lock.lock()
        guard currentCallMuted != muted else {
            lock.unlock()
            return
        }
        currentCallMuted = muted
        _muteTransactionsRequested += 1
        #if canImport(CallKit) && os(iOS)
        let uuid = activeCallUUID
        #endif
        lock.unlock()

        guard enableSystemHooks else { return }
        #if canImport(CallKit) && os(iOS)
        guard let uuid else { return }
        dispatchCallKitMuteTransaction(callUUID: uuid, muted: muted)
        #endif
    }

    #if canImport(CallKit) && os(iOS)
    private func dispatchCallKitMuteTransaction(callUUID: UUID, muted: Bool) {
        let muteAction = CXSetMutedCallAction(call: callUUID, muted: muted)
        let actionUUID = muteAction.uuid
        lock.lock()
        pendingLocalMuteActionUUIDs.insert(actionUUID)
        lock.unlock()
        cxController.request(CXTransaction(action: muteAction)) { [weak self] error in
            if error != nil {
                self?.lock.lock()
                self?.pendingLocalMuteActionUUIDs.remove(actionUUID)
                self?.lock.unlock()
            }
        }
    }
    #endif

    internal func registerPendingLocalMuteActionForTest(_ actionUUID: UUID) {
        lock.lock()
        pendingLocalMuteActionUUIDs.insert(actionUUID)
        lock.unlock()
    }

    /// Handles `CXProviderDelegate.provider(_:perform: CXSetMutedCallAction)`, suppressing app-originated
    /// `CXSetMutedCallAction` echoes by `action.uuid` and ignoring stale call UUIDs.
    @discardableResult
    internal func handleProviderPerformMuteAction(
        callUUID: UUID? = nil,
        actionUUID: UUID,
        isMuted: Bool
    ) -> Bool {
        lock.lock()
        if pendingLocalMuteActionUUIDs.remove(actionUUID) != nil {
            lock.unlock()
            return false
        }
        if let callUUID, let currentUUID = activeCallUUID, callUUID != currentUUID {
            lock.unlock()
            return false
        }
        if callUUID != nil && activeCallUUID == nil {
            lock.unlock()
            return false
        }
        currentCallMuted = isMuted
        lock.unlock()
        onSystemMuteRequested?(isMuted)
        return true
    }

    /// Handles `CXProviderDelegate.provider(_:perform: CXStartCallAction)` state transition and returns any
    /// fast-LAN `reportCallConnected` metadata that arrived before `callservicesd` executed `CXStartCallAction`.
    internal func handleProviderPerformStartCallAction(
        callUUID: UUID
    ) -> (shouldFulfill: Bool, speakerOn: Bool, deferredConnected: (peerName: String, safetyNumber: String)?) {
        lock.lock()
        let isCurrent = (activeCallUUID == callUUID && !localEndingCallUUIDs.contains(callUUID))
        guard isCurrent else {
            lock.unlock()
            return (false, false, nil)
        }
        startedCallUUID = callUUID
        let speakerPref = preferredSpeakerOn
        var deferred: (peerName: String, safetyNumber: String)?
        if let pending = pendingConnectedCall, pending.uuid == callUUID {
            deferred = (pending.peerName, pending.safetyNumber)
            pendingConnectedCall = nil
            connectedCallUUID = callUUID
        }
        lock.unlock()
        return (true, speakerPref, deferred)
    }

    /// Handles `CXProviderDelegate.provider(_:perform: CXEndCallAction)`, suppressing app-originated
    /// `CXEndCallAction` echoes or stale call UUIDs so rapid call redials are never killed by delayed XPC callbacks.
    @discardableResult
    internal func handleProviderPerformEndCallAction(callUUID: UUID) -> Bool {
        lock.lock()
        let wasLocallyEnded = (localEndingCallUUIDs.remove(callUUID) != nil)
        guard !wasLocallyEnded, activeCallUUID == callUUID else {
            lock.unlock()
            return false
        }
        activeCallUUID = nil
        startedCallUUID = nil
        connectedCallUUID = nil
        pendingConnectedCall = nil
        _didCallKitStartFail = false
        currentCallMuted = false
        preferredSpeakerOn = false
        pendingLocalMuteActionUUIDs.removeAll()
        lock.unlock()

        setBackgroundGraceActive(false)
        setIdleTimerDisabled(false)
        onSystemEndCallRequested?()
        return true
    }

    /// Applies an incoming system mute action (from Lock Screen, Dynamic Island, or AirPods stem press).
    internal func simulateSystemMuteAction(_ muted: Bool) {
        _ = handleProviderPerformMuteAction(actionUUID: UUID(), isMuted: muted)
    }

    /// Records the `connectedAt` transition if `CXStartCallAction` has already fulfilled, or buffers it so
    /// `provider(_:perform: CXStartCallAction)` emits `startedConnectingAt` -> `connectedAt` in strict order.
    @discardableResult
    internal func recordCallConnectedTransition(peerName: String, safetyNumber: String) -> UUID? {
        lock.lock()
        guard let uuid = activeCallUUID else {
            lock.unlock()
            return nil
        }
        if startedCallUUID == uuid {
            connectedCallUUID = uuid
            pendingConnectedCall = nil
            lock.unlock()
            return uuid
        } else {
            pendingConnectedCall = (uuid: uuid, peerName: peerName, safetyNumber: safetyNumber)
            lock.unlock()
            return nil
        }
    }

    public func reportCallConnected(peerName: String, safetyNumber: String) {
        let readyStartedUUID = recordCallConnectedTransition(peerName: peerName, safetyNumber: safetyNumber)
        guard enableSystemHooks, let uuid = readyStartedUUID else { return }
        #if canImport(CallKit) && os(iOS)
        callKitQueue.async { [weak self] in
            guard let self else { return }
            self.lock.lock()
            let stillCurrent = (self.activeCallUUID == uuid && !self.localEndingCallUUIDs.contains(uuid))
            self.lock.unlock()
            guard stillCurrent, let provider = self.cxProvider else { return }
            Self.emitCallKitConnectedUpdate(
                provider: provider,
                uuid: uuid,
                peerName: peerName,
                safetyNumber: safetyNumber
            )
        }
        #endif
    }

    #if canImport(CallKit) && os(iOS)
    fileprivate static func emitCallKitConnectedUpdate(
        provider: CXProvider,
        uuid: UUID,
        peerName: String,
        safetyNumber: String
    ) {
        provider.reportOutgoingCall(with: uuid, connectedAt: Date())
        let update = CXCallUpdate()
        update.localizedCallerName = "\(peerName) • SAS \(safetyNumber)"
        update.hasVideo = false
        update.supportsHolding = false
        update.supportsGrouping = false
        update.supportsUngrouping = false
        provider.reportCall(with: uuid, updated: update)
    }
    #endif

    public func reportCallEnded() {
        lock.lock()
        currentCallMuted = false
        preferredSpeakerOn = false
        pendingLocalMuteActionUUIDs.removeAll()
        startedCallUUID = nil
        connectedCallUUID = nil
        pendingConnectedCall = nil
        _didCallKitStartFail = false
        let uuid = activeCallUUID
        activeCallUUID = nil
        if let uuid {
            localEndingCallUUIDs.insert(uuid)
        }
        lock.unlock()

        setBackgroundGraceActive(false)
        setIdleTimerDisabled(false)

        guard enableSystemHooks else { return }
        #if canImport(CallKit) && os(iOS)
        guard let uuid else { return }
        let endAction = CXEndCallAction(call: uuid)
        cxController.request(CXTransaction(action: endAction)) { [weak self] error in
            if error != nil {
                self?.lock.lock()
                self?.localEndingCallUUIDs.remove(uuid)
                self?.lock.unlock()
                self?.cxProvider?.reportCall(with: uuid, endedAt: Date(), reason: .remoteEnded)
            }
        }
        #endif
    }

    // MARK: - iOS Background Grace Task & Screen Idle Timer Protection

    /// Holds an iOS `UIApplication` background task grace period while waiting in `HOSTING_WAITING`,
    /// `CONNECTING`, or `HANDSHAKING` so switching to Messages/WhatsApp/Signal to send the one-time invite
    /// link does not immediately suspend listening/rendezvous sockets.
    public func setBackgroundGraceActive(_ active: Bool, reason: String = "com.pigeon.call.setup") {
        lock.lock()
        _isBackgroundGraceActive = active
        lock.unlock()

        #if canImport(UIKit) && os(iOS)
        if enableSystemHooks {
            dispatchUIKitBackgroundTaskSync(forceRenew: false, reason: reason)
        }
        #endif
    }

    public func handleAppDidEnterBackground() {
        lock.lock()
        let shouldProtect = _isBackgroundGraceActive
        lock.unlock()

        #if canImport(UIKit) && os(iOS)
        if enableSystemHooks && shouldProtect {
            dispatchUIKitBackgroundTaskSync(
                forceRenew: true,
                reason: "com.pigeon.call.invite-share"
            )
        }
        #endif
    }

    public func handleAppDidBecomeActive() {
        lock.lock()
        let shouldProtect = _isBackgroundGraceActive
        lock.unlock()

        #if canImport(UIKit) && os(iOS)
        if enableSystemHooks {
            dispatchUIKitBackgroundTaskSync(
                forceRenew: shouldProtect,
                reason: "com.pigeon.call.foreground-rearm"
            )
        }
        #endif
    }

    /// Prevents iOS auto-lock screen dimming while displaying the call QR code or active encrypted call room.
    public func setIdleTimerDisabled(_ disabled: Bool) {
        lock.lock()
        let changed = (_isIdleTimerDisabled != disabled)
        _isIdleTimerDisabled = disabled
        lock.unlock()

        #if canImport(UIKit) && os(iOS)
        if enableSystemHooks && changed {
            if Thread.isMainThread {
                MainActor.assumeIsolated {
                    UIApplication.shared.isIdleTimerDisabled = disabled
                }
            } else {
                Task { @MainActor in
                    UIApplication.shared.isIdleTimerDisabled = disabled
                }
            }
        }
        #endif
    }

    #if canImport(UIKit) && os(iOS)
    private func registerUIKitLifecycleObservers() {
        let nc = NotificationCenter.default
        let bgObs = nc.addObserver(
            forName: UIApplication.didEnterBackgroundNotification,
            object: nil,
            queue: nil
        ) { [weak self] _ in
            self?.handleAppDidEnterBackground()
        }
        let fgObs = nc.addObserver(
            forName: UIApplication.willEnterForegroundNotification,
            object: nil,
            queue: nil
        ) { [weak self] _ in
            self?.handleAppDidBecomeActive()
        }
        appLifecycleObservers = [bgObs, fgObs]
    }

    /// Acquires or releases the `UIApplication` background task synchronously when already on the main thread
    /// (critical during `didEnterBackgroundNotification` so SpringBoard cannot suspend the app before `Task` scheduling).
    private func dispatchUIKitBackgroundTaskSync(forceRenew: Bool, reason: String) {
        if Thread.isMainThread {
            MainActor.assumeIsolated {
                self.applyUIKitBackgroundTaskOnMain(forceRenew: forceRenew, reason: reason)
            }
        } else {
            Task { @MainActor [weak self] in
                self?.applyUIKitBackgroundTaskOnMain(forceRenew: forceRenew, reason: reason)
            }
        }
    }

    @MainActor
    private func applyUIKitBackgroundTaskOnMain(forceRenew: Bool, reason: String) {
        let active = isBackgroundGraceActive
        if !active {
            if uiBackgroundTaskId != .invalid {
                let oldId = uiBackgroundTaskId
                uiBackgroundTaskId = .invalid
                updateBackgroundTaskShadow(.invalid)
                UIApplication.shared.endBackgroundTask(oldId)
            }
            return
        }

        let nowMs = Int64(DispatchTime.now().uptimeNanoseconds / 1_000_000)
        if uiBackgroundTaskId != .invalid && (!forceRenew || (nowMs - lastBackgroundTaskRenewMs) < 250) {
            return
        }

        let previousId = uiBackgroundTaskId
        var createdId: UIBackgroundTaskIdentifier = .invalid
        createdId = UIApplication.shared.beginBackgroundTask(withName: reason) { [weak self] in
            let expireBlock = { @MainActor [weak self] in
                guard let self else { return }
                let expiringId = (self.uiBackgroundTaskId != .invalid) ? self.uiBackgroundTaskId : createdId
                self.uiBackgroundTaskId = .invalid
                self.updateBackgroundTaskShadow(.invalid)
                let wasWaiting = self.clearBackgroundGraceFlagOnExpiration()
                if expiringId != .invalid {
                    UIApplication.shared.endBackgroundTask(expiringId)
                }
                if wasWaiting {
                    self.postCallEventNotificationIfAuthorized(
                        title: "Pigeon Call Invite Waiting",
                        body: "Return to Pigeon to keep your one-time call invitation active."
                    )
                }
            }
            if Thread.isMainThread {
                MainActor.assumeIsolated(expireBlock)
            } else {
                Task { @MainActor in expireBlock() }
            }
        }
        uiBackgroundTaskId = createdId
        lastBackgroundTaskRenewMs = nowMs
        updateBackgroundTaskShadow(createdId)
        if previousId != .invalid && previousId != createdId {
            UIApplication.shared.endBackgroundTask(previousId)
        }
    }

    private func updateBackgroundTaskShadow(_ taskId: UIBackgroundTaskIdentifier) {
        lock.lock()
        activeBackgroundTaskShadow = taskId
        lock.unlock()
    }

    private func clearBackgroundGraceFlagOnExpiration() -> Bool {
        lock.lock()
        defer { lock.unlock() }
        let wasWaiting = _isBackgroundGraceActive
        _isBackgroundGraceActive = false
        return wasWaiting
    }
    #endif

    // MARK: - Contextual Local Notifications (Apple HIG Compliant)

    /// Requests notification permission strictly in context (when hosting or joining an encrypted call),
    /// never on cold app launch.
    public func requestNotificationAuthorizationInContext() {
        lock.lock()
        if _hasRequestedContextualNotifications {
            lock.unlock()
            return
        }
        _hasRequestedContextualNotifications = true
        _contextualNotificationRequestCount += 1
        lock.unlock()

        guard enableSystemHooks, Bundle.main.bundleIdentifier != nil else { return }
        UNUserNotificationCenter.current().getNotificationSettings { settings in
            guard settings.authorizationStatus == .notDetermined else { return }
            UNUserNotificationCenter.current().requestAuthorization(options: [.alert, .sound]) { _, _ in }
        }
    }

    public func postSecurityNotificationIfAuthorized(body: String) {
        postCallEventNotificationIfAuthorized(title: "Pigeon Security Alert", body: body)
    }

    public func postCallEventNotificationIfAuthorized(title: String, body: String) {
        guard enableSystemHooks, Bundle.main.bundleIdentifier != nil else { return }
        UNUserNotificationCenter.current().getNotificationSettings { settings in
            guard settings.authorizationStatus == .authorized || settings.authorizationStatus == .provisional else {
                return
            }
            let content = UNMutableNotificationContent()
            content.title = title
            content.body = body
            content.sound = .default
            let req = UNNotificationRequest(
                identifier: "pigeon-evt-\(UUID().uuidString)",
                content: content,
                trigger: nil
            )
            UNUserNotificationCenter.current().add(req)
        }
    }

    private static func describePath(_ path: NWPath) -> String {
        guard path.status == .satisfied else {
            return "Offline • Waiting for Network"
        }
        if path.usesInterfaceType(.wifi) {
            return "Wi-Fi Ready • P2P & 5G Fallback"
        } else if path.usesInterfaceType(.cellular) {
            return "5G / Cellular Ready • Zero-Server E2EE"
        } else if path.usesInterfaceType(.wiredEthernet) {
            return "Ethernet Ready • Direct P2P"
        }
        return "Network Ready • P2P & Rendezvous"
    }
}

#if canImport(CallKit) && os(iOS)
extension CallSystemIntegration: CXProviderDelegate {
    public func providerDidReset(_ provider: CXProvider) {
        lock.lock()
        let hadCall = (activeCallUUID != nil)
        activeCallUUID = nil
        localEndingCallUUIDs.removeAll()
        currentCallMuted = false
        preferredSpeakerOn = false
        _isAudioSessionActivated = false
        pendingLocalMuteActionUUIDs.removeAll()
        lock.unlock()
        setBackgroundGraceActive(false)
        setIdleTimerDisabled(false)
        onAudioSessionDeactivated?()
        if hadCall {
            onSystemEndCallRequested?()
        }
    }

    public func provider(_ provider: CXProvider, perform action: CXStartCallAction) {
        lock.lock()
        let isCurrent = (activeCallUUID == action.callUUID && !localEndingCallUUIDs.contains(action.callUUID))
        let speakerPref = preferredSpeakerOn
        lock.unlock()
        guard isCurrent else {
            action.fail()
            return
        }
        // Configure category & mode BEFORE fulfilling CXStartCallAction so callservicesd activates it cleanly
        // without post-activation category churn.
        try? AudioEngine.configureVoiceChatAudioSession(speakerOn: speakerPref, applyPortOverride: false)
        action.fulfill()
    }

    public func provider(_ provider: CXProvider, perform action: CXSetMutedCallAction) {
        _ = handleProviderPerformMuteAction(
            callUUID: action.callUUID,
            actionUUID: action.uuid,
            isMuted: action.isMuted
        )
        action.fulfill()
    }

    public func provider(_ provider: CXProvider, perform action: CXEndCallAction) {
        _ = handleProviderPerformEndCallAction(callUUID: action.callUUID)
        action.fulfill()
    }

    public func provider(_ provider: CXProvider, didActivate audioSession: AVAudioSession) {
        lock.lock()
        _isAudioSessionActivated = true
        let speakerPref = preferredSpeakerOn
        let mutedPref = currentCallMuted
        lock.unlock()
        // Only re-apply category/mode if another subsystem altered it; never call setActive(true) here
        // because CallKit's callservicesd already activated the VoIP session at elevated priority.
        if audioSession.category != .playAndRecord || audioSession.mode != .voiceChat {
            try? AudioEngine.configureVoiceChatAudioSession(
                speakerOn: speakerPref,
                applyPortOverride: false,
                session: audioSession
            )
        }
        AudioEngine.applyPreferredOutputPort(speakerOn: speakerPref, session: audioSession)
        if !mutedPref && AVAudioApplication.shared.isInputMuted {
            try? AVAudioApplication.shared.setInputMuted(false)
        }
        onAudioSessionActivated?()
    }

    public func provider(_ provider: CXProvider, didDeactivate audioSession: AVAudioSession) {
        lock.lock()
        _isAudioSessionActivated = false
        lock.unlock()
        onAudioSessionDeactivated?()
    }
}
#endif
