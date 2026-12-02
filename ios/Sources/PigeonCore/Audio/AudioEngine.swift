import AudioToolbox
import AVFAudio
import CoreAudioTypes
import Foundation
import os

public protocol AudioEngineDelegate: AnyObject, Sendable {
    func audioEngineDidEncodeFrame(_ adpcmFrame: Data)
    func audioEngineDidUpdateLevels(micLevel: Int, speakerLevel: Int)
    func audioEngineDidEncounterError(_ message: String)
    func audioEngineDidChangeSpeakerRoute(_ isSpeakerOn: Bool)
}

public extension AudioEngineDelegate {
    func audioEngineDidChangeSpeakerRoute(_ isSpeakerOn: Bool) {}
}

/// Real-time lock-guarded SPSC PCM16 ring buffer with zero heap allocations after initialization.
internal final class RealtimeCaptureRingBuffer: @unchecked Sendable {
    let capacity: Int
    private let storage: UnsafeMutablePointer<Int16>
    private let lockPtr: UnsafeMutablePointer<os_unfair_lock_s>
    private var readIndex = 0
    private var writeIndex = 0
    private var availableCount = 0
    private var _callbackCount: UInt64 = 0
    private var _nonZeroSampleCount: UInt64 = 0

    init(capacity: Int = 32_768) {
        let cap = max(1024, capacity)
        self.capacity = cap
        self.storage = UnsafeMutablePointer<Int16>.allocate(capacity: cap)
        self.storage.initialize(repeating: 0, count: cap)
        self.lockPtr = UnsafeMutablePointer<os_unfair_lock_s>.allocate(capacity: 1)
        self.lockPtr.initialize(to: os_unfair_lock_s())
    }

    deinit {
        lockPtr.deinitialize(count: 1)
        lockPtr.deallocate()
        storage.deinitialize(count: capacity)
        storage.deallocate()
    }

    /// Real-time safe write invoked from CoreAudio's input I/O callback (`O(count)` `Int16` copy, zero allocations).
    func write(_ src: UnsafePointer<Int16>, count: Int) {
        guard count > 0 else { return }
        var localNonZero: UInt64 = 0
        for i in 0..<count where src[i] != 0 {
            localNonZero &+= 1
        }

        os_unfair_lock_lock(lockPtr)
        _callbackCount &+= 1
        _nonZeroSampleCount &+= localNonZero

        let effectiveCount: Int
        let srcStartOffset: Int
        if count >= capacity {
            effectiveCount = capacity
            srcStartOffset = count - capacity
            readIndex = 0
            writeIndex = 0
            availableCount = 0
        } else {
            effectiveCount = count
            srcStartOffset = 0
            let overflow = (availableCount + effectiveCount) - capacity
            if overflow > 0 {
                readIndex = (readIndex + overflow) % capacity
                availableCount -= overflow
            }
        }

        let firstChunk = min(effectiveCount, capacity - writeIndex)
        (storage + writeIndex).update(from: src + srcStartOffset, count: firstChunk)
        let secondChunk = effectiveCount - firstChunk
        if secondChunk > 0 {
            storage.update(from: src + srcStartOffset + firstChunk, count: secondChunk)
        }
        writeIndex = (writeIndex + effectiveCount) % capacity
        availableCount += effectiveCount
        os_unfair_lock_unlock(lockPtr)
    }

    /// Drains all buffered samples into `destination` (resizing only on the non-realtime consumer queue if needed).
    func drain(into destination: inout [Int16]) -> (count: Int, callbacks: UInt64, nonZeroSamples: UInt64) {
        os_unfair_lock_lock(lockPtr)
        let toRead = availableCount
        let callbacks = _callbackCount
        let nonZero = _nonZeroSampleCount
        if toRead == 0 {
            os_unfair_lock_unlock(lockPtr)
            return (0, callbacks, nonZero)
        }
        if destination.count < toRead {
            os_unfair_lock_unlock(lockPtr)
            destination = [Int16](repeating: 0, count: max(toRead, 4096))
            os_unfair_lock_lock(lockPtr)
        }
        let actualRead = min(availableCount, destination.count)
        let firstChunk = min(actualRead, capacity - readIndex)
        destination.withUnsafeMutableBufferPointer { dstBuf in
            guard let dstBase = dstBuf.baseAddress else { return }
            dstBase.update(from: storage + readIndex, count: firstChunk)
            let secondChunk = actualRead - firstChunk
            if secondChunk > 0 {
                (dstBase + firstChunk).update(from: storage, count: secondChunk)
            }
        }
        readIndex = (readIndex + actualRead) % capacity
        availableCount -= actualRead
        let snapCallbacks = _callbackCount
        let snapNonZero = _nonZeroSampleCount
        os_unfair_lock_unlock(lockPtr)
        return (actualRead, snapCallbacks, snapNonZero)
    }

    func snapshotCounters() -> (callbacks: UInt64, nonZeroSamples: UInt64) {
        os_unfair_lock_lock(lockPtr)
        let cb = _callbackCount
        let nz = _nonZeroSampleCount
        os_unfair_lock_unlock(lockPtr)
        return (cb, nz)
    }
}

/// Zero-allocation fractional resampler state for 16 kHz `JitterBuffer` -> hardware output sample rate playout.
internal struct PlayoutResamplerState: Sendable {
    var frameCursor: Int = AdpcmCodec.samplesPerFrame
    var prevSample: Int16 = 0
    var currSample: Int16 = 0
    var phase: Double = 1.0
    var levelTick: Int = 0

    init() {}
}

/// Low-latency Native Apple Full-Duplex Voice Engine:
/// - Uses direct CoreAudio `kAudioUnitSubType_VoiceProcessingIO` (with `RemoteIO` fallback) on iOS so Apple's
///   DSP performs hardware multi-mic beamforming, Acoustic Echo Cancellation (AEC), Noise Suppression (NS),
///   and Automatic Gain Control (AGC) directly into a 1-channel `Int16` stream at 20ms latency — completely
///   avoiding `AVAudioEngine` multi-channel discrete/unknown layout bugs, Objective-C format exceptions,
///   and `installTap`'s 100ms buffering quantum.
/// - Respects `CallKit`'s `AVAudioSession` activation ownership (`provider(_:didActivate:)`) without clashing
///   `setActive(true)` calls that starve hardware input into all-zero silence.
/// - Encodes 20ms (320-sample @ 16 kHz) speech frames into 164-byte 4-bit IMA ADPCM packets and renders
///   incoming frames smoothly via `JitterBuffer` + PLC.
public final class AudioEngine: @unchecked Sendable {
    private static let noiseGateThreshold = 110
    private static let hardwareQueue = DispatchQueue(
        label: "com.pigeon.audio.hardware",
        qos: .userInteractive
    )
    private static let captureEncodeQueue = DispatchQueue(
        label: "com.pigeon.audio.encode",
        qos: .userInteractive
    )
    private static let ownershipLock = NSLock()
    nonisolated(unsafe) private static var activeHardwareOwners: Set<ObjectIdentifier> = []

    private static func registerHardwareOwner(_ id: ObjectIdentifier) {
        ownershipLock.lock()
        activeHardwareOwners.insert(id)
        ownershipLock.unlock()
    }

    private static func unregisterHardwareOwner(_ id: ObjectIdentifier) -> Bool {
        ownershipLock.lock()
        activeHardwareOwners.remove(id)
        let anyRemaining = !activeHardwareOwners.isEmpty
        ownershipLock.unlock()
        return anyRemaining
    }

    private static var hasActiveHardwareOwners: Bool {
        ownershipLock.lock()
        defer { ownershipLock.unlock() }
        return !activeHardwareOwners.isEmpty
    }

    public weak var delegate: (any AudioEngineDelegate)?
    public let jitterBuffer = JitterBuffer(
        samplesPerFrame: AdpcmCodec.samplesPerFrame,
        minPrebufferFrames: 2,
        maxQueueFrames: 20
    )

    private let stateLock = NSLock()
    private let outboundCodec = AdpcmCodec()
    private let allowHardwareAudio: Bool
    private let isManagedByCallKit: Bool

    private var _isRunning = false
    private var _isMuted = false
    private var _isSpeakerOn = false
    private var _callKitAudioActivated = false
    private var _callKitStartFailed = false
    private var _isApplyingConfiguration = false
    private var _pendingConfigurationRebuild = false
    private var _preferVoiceProcessing = true
    private var _voiceProcessingStallRetries = 0
    private var _graphGeneration: UInt64 = 0
    private var _capturedTapBuffersInCurrentGraph: UInt64 = 0
    private var _capturedNonZeroSamplesInCurrentGraph: UInt64 = 0
    private var lastMicLevel = 0
    private var lastSpeakerLevel = 0

    #if os(iOS)
    private var activeIOUnit: ActiveCoreAudioUnit?
    #else
    private var avEngine: AVAudioEngine?
    private var sourceNode: AVAudioSourceNode?
    private var micSinkNode: AVAudioMixerNode?
    #endif

    private var notificationObservers: [NSObjectProtocol] = []
    private var routeChangeObserver: NSObjectProtocol?
    private var captureAccumulator: [Int16] = []
    private var captureLevelTick = 0

    public init(
        allowHardwareAudio: Bool = true,
        isManagedByCallKit: Bool = false,
        delegate: (any AudioEngineDelegate)? = nil
    ) {
        self.allowHardwareAudio = allowHardwareAudio
        self.isManagedByCallKit = isManagedByCallKit
        self.delegate = delegate
        if allowHardwareAudio {
            registerRouteChangeObserverIfNeeded()
        }
    }

    deinit {
        stop()
    }

    public var isRunning: Bool {
        stateLock.lock()
        defer { stateLock.unlock() }
        return _isRunning
    }

    public var isMuted: Bool {
        stateLock.lock()
        defer { stateLock.unlock() }
        return _isMuted
    }

    public var isSpeakerphoneOn: Bool {
        stateLock.lock()
        defer { stateLock.unlock() }
        return _isSpeakerOn
    }

    internal var isWaitingForCallKitActivation: Bool {
        stateLock.lock()
        defer { stateLock.unlock() }
        return isManagedByCallKit && !_callKitAudioActivated && !_callKitStartFailed
    }

    internal var isHardwareGraphRunning: Bool {
        stateLock.lock()
        defer { stateLock.unlock() }
        return isHardwareUnitRunningLocked()
    }

    internal var capturedCallbackCount: UInt64 {
        stateLock.lock()
        #if os(iOS)
        let ringCounters = activeIOUnit?.context.ringBuffer.snapshotCounters()
        let current = max(_capturedTapBuffersInCurrentGraph, ringCounters?.callbacks ?? 0)
        #else
        let current = _capturedTapBuffersInCurrentGraph
        #endif
        stateLock.unlock()
        return current
    }

    internal var capturedNonZeroSampleCount: UInt64 {
        stateLock.lock()
        #if os(iOS)
        let ringCounters = activeIOUnit?.context.ringBuffer.snapshotCounters()
        let current = max(_capturedNonZeroSamplesInCurrentGraph, ringCounters?.nonZeroSamples ?? 0)
        #else
        let current = _capturedNonZeroSamplesInCurrentGraph
        #endif
        stateLock.unlock()
        return current
    }

    internal var captureRenderErrorCount: UInt64 {
        stateLock.lock()
        #if os(iOS)
        let errs = activeIOUnit?.context.snapshotRenderErrors().count ?? 0
        #else
        let errs: UInt64 = 0
        #endif
        stateLock.unlock()
        return errs
    }

    internal var isHardwareInputEnabled: Bool {
        stateLock.lock()
        defer { stateLock.unlock() }
        #if os(iOS)
        return activeIOUnit?.context.inputEnabled ?? false
        #else
        return avEngine != nil
        #endif
    }

    private func isHardwareUnitRunningLocked() -> Bool {
        #if os(iOS)
        guard let unit = activeIOUnit?.audioUnit else { return false }
        var runningFlag: UInt32 = 0
        var propSize = UInt32(MemoryLayout<UInt32>.size)
        let status = AudioUnitGetProperty(
            unit,
            kAudioOutputUnitProperty_IsRunning,
            kAudioUnitScope_Global,
            0,
            &runningFlag,
            &propSize
        )
        return status == noErr && runningFlag != 0
        #else
        return avEngine?.isRunning == true
        #endif
    }

    public static func hasMicrophonePermission() -> Bool {
        #if os(iOS)
        return AVAudioApplication.shared.recordPermission == .granted
        #else
        return true
        #endif
    }

    public static func requestMicrophonePermission() async -> Bool {
        #if os(iOS)
        return await AVAudioApplication.requestRecordPermission()
        #else
        return true
        #endif
    }

    #if os(iOS)
    /// Configures `AVAudioSession` for full-duplex VoIP voice chat.
    /// Pass `applyPortOverride: false` inside `CXStartCallAction` before CallKit activates the session,
    /// then apply port override once `provider(_:didActivate:)` activates it.
    public static func configureVoiceChatAudioSession(
        speakerOn: Bool,
        applyPortOverride: Bool = true,
        session: AVAudioSession = .sharedInstance()
    ) throws {
        // 0x4 == AVAudioSessionCategoryOptionAllowBluetooth / AllowBluetoothHFP (bidirectional VoIP HFP)
        let bluetoothHfpOption = AVAudioSession.CategoryOptions(rawValue: 0x4)
        try session.setCategory(
            .playAndRecord,
            mode: .voiceChat,
            options: [bluetoothHfpOption]
        )
        try? session.setPreferredSampleRate(48_000.0)
        try? session.setAllowHapticsAndSystemSoundsDuringRecording(true)
        try? session.setPreferredIOBufferDuration(0.02)
        if session.currentRoute.inputs.isEmpty && session.preferredInput != nil {
            try? session.setPreferredInput(nil)
        }
        if applyPortOverride {
            applyPreferredOutputPort(speakerOn: speakerOn, session: session)
        }
    }

    /// Applies speakerphone vs. default route override on an `AVAudioSession` without disrupting active Bluetooth/headset routes.
    public static func applyPreferredOutputPort(
        speakerOn: Bool,
        session: AVAudioSession = .sharedInstance()
    ) {
        if speakerOn {
            try? session.overrideOutputAudioPort(.speaker)
        } else if isBuiltInSpeakerRouteActive(session: session) || !hasExternalAudioRoute(session: session) {
            try? session.overrideOutputAudioPort(.none)
        }
    }

    /// Returns `true` when an external Bluetooth, USB-C, wired headset, or CarPlay route is active.
    private static func hasExternalAudioRoute(
        session: AVAudioSession = .sharedInstance()
    ) -> Bool {
        let externalPorts: Set<AVAudioSession.Port> = [
            .bluetoothHFP, .bluetoothA2DP, .bluetoothLE,
            .headphones, .headsetMic, .usbAudio, .carAudio
        ]
        return session.currentRoute.outputs.contains { externalPorts.contains($0.portType) }
            || session.currentRoute.inputs.contains { externalPorts.contains($0.portType) }
    }

    /// Returns `true` when the active `AVAudioSession` output route is the iPhone/iPad built-in speaker.
    public static func isBuiltInSpeakerRouteActive(
        session: AVAudioSession = .sharedInstance()
    ) -> Bool {
        session.currentRoute.outputs.contains { $0.portType == .builtInSpeaker }
    }
    #endif

    /// Notifies `AudioEngine` that `CallKit` (`provider(_:didActivate:)`) activated the system `AVAudioSession`.
    public func handleCallKitAudioSessionActivated() {
        stateLock.lock()
        _callKitAudioActivated = true
        _callKitStartFailed = false
        let running = _isRunning
        let speakerPref = _isSpeakerOn
        let hwAllowed = allowHardwareAudio
        stateLock.unlock()

        guard hwAllowed else { return }
        registerRouteChangeObserverIfNeeded()
        guard running else { return }

        Self.hardwareQueue.async { [weak self] in
            guard let self else { return }
            self.stateLock.lock()
            let needGraph = self._isRunning && self.allowHardwareAudio && !self.isHardwareUnitRunningLocked()
            #if os(iOS)
            let currentGen = self._graphGeneration
            let existingToken = self.activeIOUnit?.token
            #endif
            self.stateLock.unlock()
            if needGraph {
                self.rebuildAndStartHardwareGraphOnQueue()
            } else {
                #if os(iOS)
                Self.applyPreferredOutputPort(speakerOn: speakerPref)
                self.handleExternalRouteChange(isBuiltInSpeaker: Self.isBuiltInSpeakerRouteActive())
                #if !targetEnvironment(simulator)
                if let existingToken, Self.hasMicrophonePermission() {
                    self.scheduleCaptureStallWatchdogOnQueue(generation: currentGen, unitToken: existingToken)
                }
                #endif
                #endif
            }
        }
    }

    /// Notifies `AudioEngine` that `CXStartCallAction` failed so it can fall back to standalone `AVAudioSession` activation.
    public func handleCallKitStartFailed() {
        stateLock.lock()
        _callKitStartFailed = true
        let hwAllowed = allowHardwareAudio && _isRunning
        stateLock.unlock()

        if hwAllowed {
            Self.hardwareQueue.async { [weak self] in
                guard let self else { return }
                self.stateLock.lock()
                let needGraph = self._isRunning && self.allowHardwareAudio && !self.isHardwareUnitRunningLocked()
                self.stateLock.unlock()
                if needGraph {
                    self.rebuildAndStartHardwareGraphOnQueue()
                }
            }
        }
    }

    /// Notifies `AudioEngine` that `CallKit` (`provider(_:didDeactivate:)`) deactivated the system `AVAudioSession`.
    public func handleCallKitAudioSessionDeactivated() {
        stateLock.lock()
        _callKitAudioActivated = false
        let hwAllowed = allowHardwareAudio
        #if os(iOS)
        let oldUnit = activeIOUnit
        activeIOUnit = nil
        #else
        let oldEngine = avEngine
        let oldSrc = sourceNode
        let oldSink = micSinkNode
        avEngine = nil
        sourceNode = nil
        micSinkNode = nil
        #endif
        stateLock.unlock()

        guard hwAllowed else { return }
        #if os(iOS)
        if let oldUnit {
            Self.hardwareQueue.async {
                Self.teardownCoreAudioUnit(oldUnit)
            }
        }
        #else
        if oldEngine != nil {
            Self.hardwareQueue.async {
                Self.teardownMacEngineInstance(engine: oldEngine, sourceNode: oldSrc, micSinkNode: oldSink)
            }
        }
        #endif
    }

    public func start() {
        stateLock.lock()
        if _isRunning {
            stateLock.unlock()
            return
        }
        _isRunning = true
        _preferVoiceProcessing = true
        _voiceProcessingStallRetries = 0
        captureAccumulator.removeAll(keepingCapacity: true)
        captureLevelTick = 0
        outboundCodec.resetEncoder()
        stateLock.unlock()

        jitterBuffer.reset()

        guard allowHardwareAudio else { return }
        Self.registerHardwareOwner(ObjectIdentifier(self))
        registerRouteChangeObserverIfNeeded()
        registerAudioLifecycleObserversIfNeeded()
        Self.hardwareQueue.async { [weak self] in
            self?.rebuildAndStartHardwareGraphOnQueue()
        }
    }

    private func recordCapturedStats(generation: UInt64, callbacks: UInt64, nonZeroSamples: UInt64) {
        stateLock.lock()
        if _graphGeneration == generation {
            if callbacks > _capturedTapBuffersInCurrentGraph {
                _capturedTapBuffersInCurrentGraph = callbacks
            }
            if nonZeroSamples > _capturedNonZeroSamplesInCurrentGraph {
                _capturedNonZeroSamplesInCurrentGraph = nonZeroSamples
            }
        }
        stateLock.unlock()
    }

    private func rebuildAndStartHardwareGraphOnQueue() {
        stateLock.lock()
        guard _isRunning && allowHardwareAudio else {
            stateLock.unlock()
            return
        }
        _isApplyingConfiguration = true
        _pendingConfigurationRebuild = false
        _graphGeneration &+= 1
        let generation = _graphGeneration
        _capturedTapBuffersInCurrentGraph = 0
        _capturedNonZeroSamplesInCurrentGraph = 0
        let speakerPref = _isSpeakerOn
        let mutedPref = _isMuted
        let preferVP = _preferVoiceProcessing
        let stallRetries = _voiceProcessingStallRetries
        let callKitActive = _callKitAudioActivated
        let callKitFailed = _callKitStartFailed
        #if os(iOS)
        let oldUnit = activeIOUnit
        activeIOUnit = nil
        #else
        let oldEngine = avEngine
        let oldSrc = sourceNode
        let oldSink = micSinkNode
        avEngine = nil
        sourceNode = nil
        micSinkNode = nil
        #endif
        stateLock.unlock()

        var needsFollowupRebuild = false
        defer {
            stateLock.lock()
            _isApplyingConfiguration = false
            if _isRunning && allowHardwareAudio && _pendingConfigurationRebuild {
                _pendingConfigurationRebuild = false
                needsFollowupRebuild = true
            }
            stateLock.unlock()
            if needsFollowupRebuild {
                Self.hardwareQueue.asyncAfter(deadline: .now() + .milliseconds(60)) { [weak self] in
                    self?.rebuildAndStartHardwareGraphOnQueue()
                }
            }
        }

        #if os(iOS)
        if let oldUnit {
            Self.teardownCoreAudioUnit(oldUnit)
        }
        #else
        Self.teardownMacEngineInstance(engine: oldEngine, sourceNode: oldSrc, micSinkNode: oldSink)
        #endif

        guard isRunning else { return }

        do {
            #if os(iOS)
            let session = AVAudioSession.sharedInstance()
            if isManagedByCallKit && !callKitActive && !callKitFailed {
                // Do NOT touch AVAudioSession while CXStartCallAction is in flight on callKitQueue;
                // CallKit's provider(_:perform: CXStartCallAction) configures category/mode and
                // provider(_:didActivate:) triggers handleCallKitAudioSessionActivated().
                // Arm a 1.2s fallback watchdog for regions/environments where CallKit withholds didActivate.
                Self.hardwareQueue.asyncAfter(deadline: .now() + .milliseconds(1200)) { [weak self] in
                    guard let self else { return }
                    self.stateLock.lock()
                    let shouldFallback = self._isRunning
                        && self.allowHardwareAudio
                        && self.isManagedByCallKit
                        && !self._callKitAudioActivated
                        && !self._callKitStartFailed
                        && self.activeIOUnit == nil
                    if shouldFallback {
                        self._callKitStartFailed = true
                    }
                    self.stateLock.unlock()
                    if shouldFallback {
                        self.rebuildAndStartHardwareGraphOnQueue()
                    }
                }
                return
            }

            let standaloneSessionMode = (!isManagedByCallKit || callKitFailed)
            if standaloneSessionMode || stallRetries > 0 || session.category != .playAndRecord || session.mode != .voiceChat {
                try Self.configureVoiceChatAudioSession(
                    speakerOn: speakerPref,
                    applyPortOverride: false,
                    session: session
                )
            }
            guard isRunning else { return }

            // CRITICAL: Only call session.setActive(true) in standalone mode or after confirmed capture stall (>=2 retries)!
            // On initial CallKit start (stallRetries == 0), callservicesd ALREADY activated the session in
            // provider(_:didActivate:); avoiding redundant setActive(true) prevents clashing with CallKit's VoIP session,
            // while allowing stallRetries >= 2 to recover if CallKit's idle session went stale while sharing links in other apps.
            if standaloneSessionMode || stallRetries >= 2 {
                try session.setActive(true, options: [])
            }
            guard isRunning else { return }

            if !mutedPref && AVAudioApplication.shared.isInputMuted {
                try? AVAudioApplication.shared.setInputMuted(false)
            }
            if session.currentRoute.inputs.isEmpty && session.preferredInput != nil {
                try? session.setPreferredInput(nil)
            }
            Self.applyPreferredOutputPort(speakerOn: speakerPref, session: session)

            let hasMicPerm = Self.hasMicrophonePermission()
            let createdUnit: ActiveCoreAudioUnit
            do {
                // First pass NEVER allows silent speaker-only downgrade when mic permission is granted!
                createdUnit = try buildAndStartCoreAudioUnit(
                    generation: generation,
                    preferVoiceProcessing: preferVP,
                    initiallyMuted: mutedPref,
                    allowOutputOnlyFallback: false,
                    session: session
                )
            } catch {
                guard isRunning else { return }
                // Reconfigure + explicitly activate AVAudioSession (recovers stale/interrupted CallKit or route sessions),
                // then retry mic-enabled VoiceProcessingIO & RemoteIO before ever allowing output-only fallback.
                try Self.configureVoiceChatAudioSession(
                    speakerOn: speakerPref,
                    applyPortOverride: true,
                    session: session
                )
                try session.setActive(true, options: [])
                if !mutedPref && AVAudioApplication.shared.isInputMuted {
                    try? AVAudioApplication.shared.setInputMuted(false)
                }
                guard isRunning else { return }
                createdUnit = try buildAndStartCoreAudioUnit(
                    generation: generation,
                    preferVoiceProcessing: preferVP,
                    initiallyMuted: mutedPref,
                    allowOutputOnlyFallback: true,
                    session: session
                )
            }

            stateLock.lock()
            guard _isRunning else {
                stateLock.unlock()
                Self.teardownCoreAudioUnit(createdUnit)
                return
            }
            self.activeIOUnit = createdUnit
            stateLock.unlock()

            handleExternalRouteChange(isBuiltInSpeaker: Self.isBuiltInSpeakerRouteActive(session: session))

            if hasMicPerm && !createdUnit.context.inputEnabled {
                delegate?.audioEngineDidEncounterError("Microphone input temporarily unavailable; retrying capture...")
            }

            #if !targetEnvironment(simulator)
            if hasMicPerm || createdUnit.context.inputEnabled {
                scheduleCaptureStallWatchdogOnQueue(generation: generation, unitToken: createdUnit.token)
            }
            #endif

            #else
            try startMacHardwareEngineOnQueue(generation: generation)
            #endif
        } catch {
            guard isRunning else { return }
            if !isManagedByCallKit || callKitFailed {
                delegate?.audioEngineDidEncounterError("Audio initialization error: \(error.localizedDescription)")
            }
        }
    }

    // MARK: - iOS Direct CoreAudio VoiceProcessingIO / RemoteIO AudioUnit

    internal static let voiceProcessingIOSubType: OSType = 0x7670_696F // 'vpio' (kAudioUnitSubType_VoiceProcessingIO)
    internal static let remoteIOSubType: OSType = 0x7269_6F63          // 'rioc' (kAudioUnitSubType_RemoteIO)

    /// Computes the deterministic AudioUnit instantiation priority order.
    /// When `hasMicPermission == true`, ALL mic-enabled (`enableMic: true`) subtypes (`VoiceProcessingIO`, then `RemoteIO`)
    /// MUST be attempted before ANY speaker-only (`enableMic: false`) fallback is ever considered.
    internal static func orderedAudioUnitAttempts(
        preferVoiceProcessing: Bool,
        hasMicPermission: Bool,
        allowOutputOnlyFallback: Bool,
        isSimulator: Bool
    ) -> [(subType: OSType, isVoiceProcessing: Bool, enableMic: Bool)] {
        let subtypes: [(OSType, Bool)]
        if isSimulator || !preferVoiceProcessing {
            subtypes = [(remoteIOSubType, false)]
        } else {
            subtypes = [(voiceProcessingIOSubType, true), (remoteIOSubType, false)]
        }

        if !hasMicPermission {
            return subtypes.map { ($0.0, $0.1, false) }
        }

        var ordered: [(OSType, Bool, Bool)] = subtypes.map { ($0.0, $0.1, true) }
        if allowOutputOnlyFallback {
            ordered.append(contentsOf: subtypes.map { ($0.0, $0.1, false) })
        }
        return ordered
    }

    /// Applies bounded software speech pre-gain (+8 dB / 2.5x with soft saturation protection) for raw `RemoteIO`
    /// fallback streams that lack `VoiceProcessingIO`'s hardware AGC, without amplifying quiet room hiss (`rms < 90`).
    internal static func applyRemoteIOMicBoostIfNeeded(_ samples: inout [Int16]) {
        let count = samples.count
        guard count > 0 else { return }
        var sumSq: Int64 = 0
        for s in samples {
            let v = Int64(s)
            sumSq += v * v
        }
        let rms = (Double(sumSq) / Double(count)).squareRoot()
        guard rms >= 90.0 && rms < 9_000.0 else { return }

        // Target ~4,500 RMS with max 2.5x gain so distant speakerphone speech is clear without clipping loud voices
        let desiredGain = min(2.5, max(1.0, 4_500.0 / rms))
        guard desiredGain > 1.05 else { return }

        for i in 0..<count {
            let scaled = Int((Double(samples[i]) * desiredGain).rounded())
            samples[i] = Int16(max(-32768, min(32767, scaled)))
        }
    }

    #if os(iOS)
    private final class CoreAudioIOContext: @unchecked Sendable {
        static let maxFramesPerSlice = 8192

        var audioUnit: AudioComponentInstance?
        let isVoiceProcessingUnit: Bool
        let inputEnabled: Bool
        let clientSampleRate: Double
        let jitterBuffer: JitterBuffer
        let ringBuffer = RealtimeCaptureRingBuffer(capacity: 32_768)
        let drainSignal: DispatchSourceUserDataAdd

        let inputScratchPtr: UnsafeMutablePointer<Int16>
        private let playFramePtr: UnsafeMutablePointer<Int16>
        private var playoutState = PlayoutResamplerState()

        private let statusLockPtr: UnsafeMutablePointer<os_unfair_lock_s>
        private var pendingSpeakerLevel: Int = -1
        private var renderErrorCount: UInt64 = 0
        private var lastRenderErrorStatus: OSStatus = noErr

        init(
            isVoiceProcessingUnit: Bool,
            inputEnabled: Bool,
            clientSampleRate: Double,
            jitterBuffer: JitterBuffer,
            drainQueue: DispatchQueue
        ) {
            self.isVoiceProcessingUnit = isVoiceProcessingUnit
            self.inputEnabled = inputEnabled
            self.clientSampleRate = clientSampleRate
            self.jitterBuffer = jitterBuffer
            self.drainSignal = DispatchSource.makeUserDataAddSource(queue: drainQueue)

            self.inputScratchPtr = UnsafeMutablePointer<Int16>.allocate(capacity: Self.maxFramesPerSlice)
            self.inputScratchPtr.initialize(repeating: 0, count: Self.maxFramesPerSlice)

            self.playFramePtr = UnsafeMutablePointer<Int16>.allocate(capacity: AdpcmCodec.samplesPerFrame)
            self.playFramePtr.initialize(repeating: 0, count: AdpcmCodec.samplesPerFrame)

            self.statusLockPtr = UnsafeMutablePointer<os_unfair_lock_s>.allocate(capacity: 1)
            self.statusLockPtr.initialize(to: os_unfair_lock_s())
        }

        deinit {
            statusLockPtr.deinitialize(count: 1)
            statusLockPtr.deallocate()
            playFramePtr.deinitialize(count: AdpcmCodec.samplesPerFrame)
            playFramePtr.deallocate()
            inputScratchPtr.deinitialize(count: Self.maxFramesPerSlice)
            inputScratchPtr.deallocate()
        }

        func renderSpeakerSamples(
            into outPtr: UnsafeMutablePointer<Int16>,
            frameCount: Int
        ) -> (emittedLevel: Int?, isAllSilence: Bool) {
            AudioEngine.renderPlayoutPcm16(
                into: outPtr,
                frameCount: frameCount,
                outputSampleRate: clientSampleRate,
                jitterBuffer: jitterBuffer,
                frameScratchPtr: playFramePtr,
                state: &playoutState
            )
        }

        func storePendingSpeakerLevel(_ level: Int) {
            os_unfair_lock_lock(statusLockPtr)
            pendingSpeakerLevel = level
            os_unfair_lock_unlock(statusLockPtr)
        }

        func consumePendingSpeakerLevel() -> Int? {
            os_unfair_lock_lock(statusLockPtr)
            let lvl = pendingSpeakerLevel
            pendingSpeakerLevel = -1
            os_unfair_lock_unlock(statusLockPtr)
            return lvl >= 0 ? lvl : nil
        }

        func recordRenderError(_ status: OSStatus) {
            os_unfair_lock_lock(statusLockPtr)
            renderErrorCount &+= 1
            lastRenderErrorStatus = status
            os_unfair_lock_unlock(statusLockPtr)
        }

        func snapshotRenderErrors() -> (count: UInt64, lastStatus: OSStatus) {
            os_unfair_lock_lock(statusLockPtr)
            let c = renderErrorCount
            let s = lastRenderErrorStatus
            os_unfair_lock_unlock(statusLockPtr)
            return (c, s)
        }
    }

    private struct ActiveCoreAudioUnit {
        let token: UUID
        let audioUnit: AudioComponentInstance
        let context: CoreAudioIOContext
        let unmanagedRef: Unmanaged<CoreAudioIOContext>
    }

    private static let ioUnitInputCallback: AURenderCallback = { inRefCon, ioActionFlags, inTimeStamp, inBusNumber, inNumberFrames, _ in
        let ctx = Unmanaged<CoreAudioIOContext>.fromOpaque(inRefCon).takeUnretainedValue()
        guard let unit = ctx.audioUnit,
              ctx.inputEnabled,
              inNumberFrames > 0 else {
            return noErr
        }

        // Fast-path: zero-allocation render directly into pre-allocated scratch storage
        if Int(inNumberFrames) <= CoreAudioIOContext.maxFramesPerSlice {
            var audioBuf = AudioBuffer(
                mNumberChannels: 1,
                mDataByteSize: inNumberFrames * 2,
                mData: UnsafeMutableRawPointer(ctx.inputScratchPtr)
            )
            var bufferList = AudioBufferList(mNumberBuffers: 1, mBuffers: audioBuf)
            let status = AudioUnitRender(unit, ioActionFlags, inTimeStamp, inBusNumber, inNumberFrames, &bufferList)
            if status == noErr {
                let renderedSamples = min(Int(inNumberFrames), Int(bufferList.mBuffers.mDataByteSize) / 2)
                if renderedSamples > 0,
                   let samplePtr = bufferList.mBuffers.mData?.assumingMemoryBound(to: Int16.self) {
                    ctx.ringBuffer.write(samplePtr, count: renderedSamples)
                    ctx.drainSignal.add(data: 1)
                }
                return noErr
            }
        }

        // Fallback: let CoreAudio supply its own pre-allocated internal render buffer (ShouldAllocateBuffer == 1)
        // when AUVoiceIO's internal sample-rate converter produces a non-matching slice byte size during route switches.
        var unitManagedBuf = AudioBuffer(
            mNumberChannels: 1,
            mDataByteSize: 0,
            mData: nil
        )
        var unitBufferList = AudioBufferList(mNumberBuffers: 1, mBuffers: unitManagedBuf)
        let fallbackStatus = AudioUnitRender(unit, ioActionFlags, inTimeStamp, inBusNumber, inNumberFrames, &unitBufferList)
        guard fallbackStatus == noErr else {
            ctx.recordRenderError(fallbackStatus)
            return fallbackStatus
        }

        let renderedSamples = Int(unitBufferList.mBuffers.mDataByteSize) / 2
        if renderedSamples > 0,
           let samplePtr = unitBufferList.mBuffers.mData?.assumingMemoryBound(to: Int16.self) {
            ctx.ringBuffer.write(samplePtr, count: renderedSamples)
            ctx.drainSignal.add(data: 1)
        }
        return noErr
    }

    private static let ioUnitRenderCallback: AURenderCallback = { inRefCon, ioActionFlags, _, _, inNumberFrames, ioData in
        guard let ioData else { return noErr }
        let abl = UnsafeMutableAudioBufferListPointer(ioData)
        guard !abl.isEmpty, let outRaw = abl[0].mData else { return noErr }

        let frames = Int(inNumberFrames)
        let byteSize = inNumberFrames * 2
        let outPtr = outRaw.assumingMemoryBound(to: Int16.self)
        let ctx = Unmanaged<CoreAudioIOContext>.fromOpaque(inRefCon).takeUnretainedValue()

        let (emittedLevel, isAllSilence) = ctx.renderSpeakerSamples(into: outPtr, frameCount: frames)
        abl[0].mDataByteSize = byteSize
        if abl.count > 1 {
            for idx in 1..<abl.count {
                if let extra = abl[idx].mData?.assumingMemoryBound(to: Int16.self) {
                    extra.update(from: outPtr, count: frames)
                    abl[idx].mDataByteSize = byteSize
                }
            }
        }
        if isAllSilence {
            ioActionFlags.pointee.insert(.unitRenderAction_OutputIsSilence)
        }
        if let lvl = emittedLevel {
            ctx.storePendingSpeakerLevel(lvl)
            ctx.drainSignal.add(data: 1)
        }
        return noErr
    }

    private func buildAndStartCoreAudioUnit(
        generation: UInt64,
        preferVoiceProcessing: Bool,
        initiallyMuted: Bool,
        allowOutputOnlyFallback: Bool,
        session: AVAudioSession
    ) throws -> ActiveCoreAudioUnit {
        let hasMicPerm = Self.hasMicrophonePermission()
        let rawSessionRate = session.sampleRate
        let preferredRate = (rawSessionRate >= 8_000 && rawSessionRate <= 96_000) ? rawSessionRate : 48_000.0

        #if targetEnvironment(simulator)
        let runningInSimulator = true
        #else
        let runningInSimulator = false
        #endif

        let attempts = Self.orderedAudioUnitAttempts(
            preferVoiceProcessing: preferVoiceProcessing,
            hasMicPermission: hasMicPerm,
            allowOutputOnlyFallback: allowOutputOnlyFallback,
            isSimulator: runningInSimulator
        )

        var lastOSStatus: OSStatus = -1
        for attempt in attempts {
            guard isRunning else {
                throw CancellationError()
            }
            do {
                return try instantiateSingleAudioUnit(
                    subType: attempt.subType,
                    isVoiceProcessingUnit: attempt.isVoiceProcessing,
                    enableMicInput: attempt.enableMic,
                    preferredSampleRate: preferredRate,
                    initiallyMuted: initiallyMuted,
                    generation: generation
                )
            } catch is CancellationError {
                throw CancellationError()
            } catch let err as NSError {
                lastOSStatus = OSStatus(err.code)
            }
        }

        throw NSError(
            domain: NSOSStatusErrorDomain,
            code: Int(lastOSStatus),
            userInfo: [NSLocalizedDescriptionKey: "CoreAudio AudioUnit failed to start (OSStatus \(lastOSStatus))"]
        )
    }

    private func instantiateSingleAudioUnit(
        subType: OSType,
        isVoiceProcessingUnit: Bool,
        enableMicInput: Bool,
        preferredSampleRate: Double,
        initiallyMuted: Bool,
        generation: UInt64
    ) throws -> ActiveCoreAudioUnit {
        guard isRunning else { throw CancellationError() }

        var compDesc = AudioComponentDescription(
            componentType: kAudioUnitType_Output,
            componentSubType: subType,
            componentManufacturer: kAudioUnitManufacturer_Apple,
            componentFlags: 0,
            componentFlagsMask: 0
        )
        guard let component = AudioComponentFindNext(nil, &compDesc) else {
            throw NSError(domain: NSOSStatusErrorDomain, code: -10879)
        }

        var maybeUnit: AudioComponentInstance?
        let newStatus = AudioComponentInstanceNew(component, &maybeUnit)
        guard newStatus == noErr, let unit = maybeUnit else {
            throw NSError(domain: NSOSStatusErrorDomain, code: Int(newStatus == noErr ? -1 : newStatus))
        }

        var unitTransferred = false
        defer {
            if !unitTransferred {
                AudioComponentInstanceDispose(unit)
            }
        }

        let kOutputBus: AudioUnitElement = 0
        let kInputBus: AudioUnitElement = 1

        var enableOutFlag: UInt32 = 1
        let outEnableStatus = AudioUnitSetProperty(
            unit,
            kAudioOutputUnitProperty_EnableIO,
            kAudioUnitScope_Output,
            kOutputBus,
            &enableOutFlag,
            UInt32(MemoryLayout<UInt32>.size)
        )
        guard outEnableStatus == noErr else {
            throw NSError(domain: NSOSStatusErrorDomain, code: Int(outEnableStatus))
        }

        if enableMicInput {
            var enableInFlag: UInt32 = 1
            let inEnableStatus = AudioUnitSetProperty(
                unit,
                kAudioOutputUnitProperty_EnableIO,
                kAudioUnitScope_Input,
                kInputBus,
                &enableInFlag,
                UInt32(MemoryLayout<UInt32>.size)
            )
            guard inEnableStatus == noErr else {
                throw NSError(domain: NSOSStatusErrorDomain, code: Int(inEnableStatus))
            }
        }

        // Resolve exact client sample rate accepted by both Speaker (Bus 0 Input) and Mic (Bus 1 Output)
        var candidateRates: [Double] = [preferredSampleRate]
        var hwAsbd = AudioStreamBasicDescription()
        var propSize = UInt32(MemoryLayout<AudioStreamBasicDescription>.size)
        let queryStatus = AudioUnitGetProperty(
            unit,
            kAudioUnitProperty_StreamFormat,
            enableMicInput ? kAudioUnitScope_Input : kAudioUnitScope_Output,
            enableMicInput ? kInputBus : kOutputBus,
            &hwAsbd,
            &propSize
        )
        if queryStatus == noErr, hwAsbd.mSampleRate >= 8_000 && hwAsbd.mSampleRate <= 96_000 {
            candidateRates.append(hwAsbd.mSampleRate)
        }
        candidateRates.append(contentsOf: [48_000.0, 24_000.0, 16_000.0, 44_100.0])

        var matchedRate: Double?
        var triedRates: [Double] = []
        for rate in candidateRates {
            if triedRates.contains(where: { abs($0 - rate) < 0.5 }) { continue }
            triedRates.append(rate)
            if Self.applyMonoInt16StreamFormat(unit: unit, sampleRate: rate, includeInputBus: enableMicInput) {
                matchedRate = rate
                break
            }
        }
        guard let resolvedRate = matchedRate else {
            throw NSError(domain: NSOSStatusErrorDomain, code: Int(kAudioUnitErr_FormatNotSupported))
        }

        if enableMicInput {
            // Keep ShouldAllocateBuffer == 1 so AUVoiceIO's internal sample-rate/format converter always has
            // pre-allocated slice buffers during 44.1k <-> 48k <-> 24k Bluetooth HFP transitions!
            var enableAutoAlloc: UInt32 = 1
            _ = AudioUnitSetProperty(
                unit,
                kAudioUnitProperty_ShouldAllocateBuffer,
                kAudioUnitScope_Output,
                kInputBus,
                &enableAutoAlloc,
                UInt32(MemoryLayout<UInt32>.size)
            )
        }

        var maxSlice: UInt32 = 4096
        _ = AudioUnitSetProperty(
            unit,
            kAudioUnitProperty_MaximumFramesPerSlice,
            kAudioUnitScope_Global,
            0,
            &maxSlice,
            UInt32(MemoryLayout<UInt32>.size)
        )

        if isVoiceProcessingUnit {
            var bypassVP: UInt32 = 0
            _ = AudioUnitSetProperty(
                unit,
                kAUVoiceIOProperty_BypassVoiceProcessing,
                kAudioUnitScope_Global,
                0,
                &bypassVP,
                UInt32(MemoryLayout<UInt32>.size)
            )
            var enableAgc: UInt32 = 1
            _ = AudioUnitSetProperty(
                unit,
                kAUVoiceIOProperty_VoiceProcessingEnableAGC,
                kAudioUnitScope_Global,
                0,
                &enableAgc,
                UInt32(MemoryLayout<UInt32>.size)
            )
            var muteUplink: UInt32 = initiallyMuted ? 1 : 0
            _ = AudioUnitSetProperty(
                unit,
                kAUVoiceIOProperty_MuteOutput,
                kAudioUnitScope_Global,
                0,
                &muteUplink,
                UInt32(MemoryLayout<UInt32>.size)
            )
        }

        guard let targetPcm16Format = AVAudioFormat(
            commonFormat: .pcmFormatInt16,
            sampleRate: Double(AdpcmCodec.sampleRateHz),
            channels: 1,
            interleaved: true
        ) else {
            throw NSError(domain: "AudioEngine", code: -1)
        }

        let context = CoreAudioIOContext(
            isVoiceProcessingUnit: isVoiceProcessingUnit,
            inputEnabled: enableMicInput,
            clientSampleRate: resolvedRate,
            jitterBuffer: self.jitterBuffer,
            drainQueue: Self.captureEncodeQueue
        )
        context.audioUnit = unit

        let converterBox = AdaptiveConverterBox(
            initialSampleRate: resolvedRate,
            targetFormat: targetPcm16Format
        )
        var drainScratch = [Int16](repeating: 0, count: 4096)

        context.drainSignal.setEventHandler { [weak self, context] in
            guard let self else { return }
            if let spkLvl = context.consumePendingSpeakerLevel() {
                self.updateSpeakerLevel(spkLvl)
            }
            guard context.inputEnabled else { return }
            let drained = context.ringBuffer.drain(into: &drainScratch)
            self.recordCapturedStats(
                generation: generation,
                callbacks: drained.callbacks,
                nonZeroSamples: drained.nonZeroSamples
            )
            guard drained.count > 0, self.isRunning else { return }

            var converted: [Int16] = drainScratch.withUnsafeBufferPointer { rawBuf in
                guard let base = rawBuf.baseAddress else { return [] }
                return Self.convertMonoPcm16(
                    base,
                    count: drained.count,
                    inputSampleRate: context.clientSampleRate,
                    converter: converterBox.monoConverter(forSampleRate: context.clientSampleRate),
                    targetFormat: targetPcm16Format
                )
            }
            guard !converted.isEmpty else { return }
            if !context.isVoiceProcessingUnit {
                Self.applyRemoteIOMicBoostIfNeeded(&converted)
            }
            converted.withUnsafeBufferPointer { convPtr in
                if let base = convPtr.baseAddress {
                    self.processCapturedPcmSamples(base, count: convPtr.count)
                }
            }
        }
        context.drainSignal.resume()

        let unmanagedCtx = Unmanaged.passRetained(context)
        var callbackOwnershipTransferred = false
        defer {
            if !callbackOwnershipTransferred {
                context.drainSignal.cancel()
                context.audioUnit = nil
                unmanagedCtx.release()
            }
        }

        var renderCb = AURenderCallbackStruct(
            inputProc: Self.ioUnitRenderCallback,
            inputProcRefCon: unmanagedCtx.toOpaque()
        )
        let renderCbStatus = AudioUnitSetProperty(
            unit,
            kAudioUnitProperty_SetRenderCallback,
            kAudioUnitScope_Input,
            kOutputBus,
            &renderCb,
            UInt32(MemoryLayout<AURenderCallbackStruct>.size)
        )
        guard renderCbStatus == noErr else {
            throw NSError(domain: NSOSStatusErrorDomain, code: Int(renderCbStatus))
        }

        if enableMicInput {
            var inputCb = AURenderCallbackStruct(
                inputProc: Self.ioUnitInputCallback,
                inputProcRefCon: unmanagedCtx.toOpaque()
            )
            let inputCbStatus = AudioUnitSetProperty(
                unit,
                kAudioOutputUnitProperty_SetInputCallback,
                kAudioUnitScope_Global,
                kInputBus,
                &inputCb,
                UInt32(MemoryLayout<AURenderCallbackStruct>.size)
            )
            guard inputCbStatus == noErr else {
                throw NSError(domain: NSOSStatusErrorDomain, code: Int(inputCbStatus))
            }
        }

        guard isRunning else { throw CancellationError() }

        let initStatus = AudioUnitInitialize(unit)
        guard initStatus == noErr else {
            throw NSError(domain: NSOSStatusErrorDomain, code: Int(initStatus))
        }

        guard isRunning else {
            AudioUnitUninitialize(unit)
            throw CancellationError()
        }

        let startStatus = AudioOutputUnitStart(unit)
        guard startStatus == noErr else {
            AudioUnitUninitialize(unit)
            throw NSError(domain: NSOSStatusErrorDomain, code: Int(startStatus))
        }

        unitTransferred = true
        callbackOwnershipTransferred = true
        return ActiveCoreAudioUnit(
            token: UUID(),
            audioUnit: unit,
            context: context,
            unmanagedRef: unmanagedCtx
        )
    }

    private static func applyMonoInt16StreamFormat(
        unit: AudioComponentInstance,
        sampleRate: Double,
        includeInputBus: Bool
    ) -> Bool {
        var asbd = AudioStreamBasicDescription(
            mSampleRate: sampleRate,
            mFormatID: kAudioFormatLinearPCM,
            mFormatFlags: kLinearPCMFormatFlagIsSignedInteger | kLinearPCMFormatFlagIsPacked,
            mBytesPerPacket: 2,
            mFramesPerPacket: 1,
            mBytesPerFrame: 2,
            mChannelsPerFrame: 1,
            mBitsPerChannel: 16,
            mReserved: 0
        )
        let size = UInt32(MemoryLayout<AudioStreamBasicDescription>.size)
        let spkStatus = AudioUnitSetProperty(
            unit,
            kAudioUnitProperty_StreamFormat,
            kAudioUnitScope_Input,
            0,
            &asbd,
            size
        )
        guard spkStatus == noErr else { return false }
        if includeInputBus {
            let micStatus = AudioUnitSetProperty(
                unit,
                kAudioUnitProperty_StreamFormat,
                kAudioUnitScope_Output,
                1,
                &asbd,
                size
            )
            guard micStatus == noErr else { return false }
        }
        return true
    }

    private static func teardownCoreAudioUnit(_ active: ActiveCoreAudioUnit) {
        let unit = active.audioUnit
        _ = AudioOutputUnitStop(unit)

        var emptyCb = AURenderCallbackStruct(inputProc: nil, inputProcRefCon: nil)
        let cbSize = UInt32(MemoryLayout<AURenderCallbackStruct>.size)
        _ = AudioUnitSetProperty(unit, kAudioUnitProperty_SetRenderCallback, kAudioUnitScope_Input, 0, &emptyCb, cbSize)
        _ = AudioUnitSetProperty(unit, kAudioOutputUnitProperty_SetInputCallback, kAudioUnitScope_Global, 1, &emptyCb, cbSize)

        _ = AudioUnitUninitialize(unit)
        _ = AudioComponentInstanceDispose(unit)

        active.context.audioUnit = nil
        active.context.drainSignal.cancel()
        active.unmanagedRef.release()
    }
    #endif

    // MARK: - macOS Fallback Engine (Non-iOS SwiftPM Host)

    #if !os(iOS)
    private func startMacHardwareEngineOnQueue(generation: UInt64) throws {
        guard let targetPcm16Format = AVAudioFormat(
            commonFormat: .pcmFormatInt16,
            sampleRate: Double(AdpcmCodec.sampleRateHz),
            channels: 1,
            interleaved: true
        ),
        let playbackFloatFormat = AVAudioFormat(
            commonFormat: .pcmFormatFloat32,
            sampleRate: Double(AdpcmCodec.sampleRateHz),
            channels: 1,
            interleaved: false
        ) else {
            throw NSError(domain: "AudioEngine", code: -1)
        }

        let engine = AVAudioEngine()
        _ = engine.outputNode
        _ = engine.mainMixerNode
        let inputNode = engine.inputNode
        let hwOutputFormat = inputNode.outputFormat(forBus: 0)
        let hasValidOutputFormat = hwOutputFormat.sampleRate > 0 && hwOutputFormat.channelCount > 0

        var renderPlayFrame = [Int16](repeating: 0, count: AdpcmCodec.samplesPerFrame)
        var renderCursor = AdpcmCodec.samplesPerFrame
        var renderLevelTick = 0
        let jb = self.jitterBuffer

        let srcNode = AVAudioSourceNode(format: playbackFloatFormat) { [weak self] _, _, frameCount, audioBufferList -> OSStatus in
            let abl = UnsafeMutableAudioBufferListPointer(audioBufferList)
            guard !abl.isEmpty, let outPtr = abl[0].mData?.assumingMemoryBound(to: Float.self) else {
                return noErr
            }
            let requested = Int(frameCount)
            let byteSize = frameCount * UInt32(MemoryLayout<Float>.size)
            guard let self else {
                for i in 0..<requested { outPtr[i] = 0 }
                abl[0].mDataByteSize = byteSize
                return noErr
            }
            var produced = 0
            while produced < requested {
                if renderCursor >= AdpcmCodec.samplesPerFrame {
                    let hasVoice = jb.popFrame(&renderPlayFrame)
                    renderCursor = 0
                    renderLevelTick &+= 1
                    if (renderLevelTick & 3) == 0 {
                        let lvl = hasVoice ? AdpcmCodec.calculateNormalizedLevel(renderPlayFrame, count: AdpcmCodec.samplesPerFrame) : 0
                        self.updateSpeakerLevel(lvl)
                    }
                }
                let take = min(AdpcmCodec.samplesPerFrame - renderCursor, requested - produced)
                for i in 0..<take {
                    outPtr[produced + i] = Float(renderPlayFrame[renderCursor + i]) / 32768.0
                }
                renderCursor += take
                produced += take
            }
            abl[0].mDataByteSize = byteSize
            return noErr
        }

        engine.attach(srcNode)
        engine.connect(srcNode, to: engine.mainMixerNode, format: playbackFloatFormat)

        var createdSink: AVAudioMixerNode?
        if hasValidOutputFormat {
            let sink = AVAudioMixerNode()
            engine.attach(sink)
            engine.connect(inputNode, to: sink, format: hwOutputFormat)
            engine.connect(sink, to: engine.mainMixerNode, format: nil)
            sink.outputVolume = 0.0
            createdSink = sink

            let converterBox = AdaptiveConverterBox(initialSampleRate: hwOutputFormat.sampleRate, targetFormat: targetPcm16Format)
            var cbCount: UInt64 = 0
            var nzCount: UInt64 = 0
            inputNode.installTap(onBus: 0, bufferSize: 1024, format: hwOutputFormat) { [weak self] buffer, _ in
                guard let self, self.isRunning else { return }
                cbCount &+= 1
                let converted = Self.convertInputBufferToPcm16(
                    buffer,
                    converter: converterBox.monoConverter(forSampleRate: buffer.format.sampleRate),
                    targetFormat: targetPcm16Format
                )
                for s in converted where s != 0 { nzCount &+= 1 }
                self.recordCapturedStats(generation: generation, callbacks: cbCount, nonZeroSamples: nzCount)
                converted.withUnsafeBufferPointer { ptr in
                    if let base = ptr.baseAddress, !converted.isEmpty {
                        self.processCapturedPcmSamples(base, count: ptr.count)
                    }
                }
            }
        }

        stateLock.lock()
        guard _isRunning else {
            stateLock.unlock()
            Self.teardownMacEngineInstance(engine: engine, sourceNode: srcNode, micSinkNode: createdSink)
            return
        }
        self.avEngine = engine
        self.sourceNode = srcNode
        self.micSinkNode = createdSink
        stateLock.unlock()

        engine.prepare()
        try engine.start()
    }

    private static func teardownMacEngineInstance(
        engine: AVAudioEngine?,
        sourceNode: AVAudioSourceNode?,
        micSinkNode: AVAudioMixerNode?
    ) {
        guard let engine else { return }
        engine.inputNode.removeTap(onBus: 0)
        engine.stop()
        if let micSinkNode { engine.detach(micSinkNode) }
        if let sourceNode { engine.detach(sourceNode) }
    }
    #endif

    // MARK: - Capture Stall & All-Zero Silence Watchdog

    internal enum WatchdogRecoveryDecision: Equatable {
        case healthy
        case retryVoiceProcessing
        case fallbackToRemoteIO
    }

    /// Evaluates whether a hardware capture stream is stalled (`!inputEnabled || !unitRunning || callbacks == 0` or `renderErrors > 0`)
    /// or starved into bit-exact digital zero silence (`nonZeroSamples == 0` while unmuted — real microphone ADCs always exhibit
    /// non-zero thermal/room LSBs unless muted/starved by OS session state).
    internal static func evaluateCaptureWatchdogDecision(
        hasMicPermission: Bool,
        inputEnabled: Bool = true,
        isMuted: Bool,
        unitRunning: Bool,
        callbacks: UInt64,
        nonZeroSamples: UInt64,
        renderErrors: UInt64 = 0,
        priorRetries: Int
    ) -> WatchdogRecoveryDecision {
        guard hasMicPermission, priorRetries < 3 else {
            return .healthy
        }
        let isStalled = !inputEnabled || !unitRunning || callbacks == 0 || (renderErrors > 0 && nonZeroSamples == 0)
        let isAllZeroStarved = !isMuted && nonZeroSamples == 0
        guard isStalled || isAllZeroStarved else {
            return .healthy
        }
        return (priorRetries + 1 >= 2) ? .fallbackToRemoteIO : .retryVoiceProcessing
    }

    #if os(iOS) && !targetEnvironment(simulator)
    private func scheduleCaptureStallWatchdogOnQueue(generation: UInt64, unitToken: UUID) {
        Self.hardwareQueue.asyncAfter(deadline: .now() + .milliseconds(1200)) { [weak self] in
            guard let self else { return }
            self.stateLock.lock()
            guard self._isRunning,
                  self.allowHardwareAudio,
                  self._graphGeneration == generation,
                  let active = self.activeIOUnit,
                  active.token == unitToken else {
                self.stateLock.unlock()
                return
            }
            let ringSnap = active.context.ringBuffer.snapshotCounters()
            let renderErrSnap = active.context.snapshotRenderErrors()
            let callbacks = max(self._capturedTapBuffersInCurrentGraph, ringSnap.callbacks)
            let nonZero = max(self._capturedNonZeroSamplesInCurrentGraph, ringSnap.nonZeroSamples)
            let unitRunning = self.isHardwareUnitRunningLocked()
            let inputEnabled = active.context.inputEnabled
            let muted = self._isMuted
            let hasPerm = Self.hasMicrophonePermission()
            let decision = Self.evaluateCaptureWatchdogDecision(
                hasMicPermission: hasPerm,
                inputEnabled: inputEnabled,
                isMuted: muted,
                unitRunning: unitRunning,
                callbacks: callbacks,
                nonZeroSamples: nonZero,
                renderErrors: renderErrSnap.count,
                priorRetries: self._voiceProcessingStallRetries
            )
            var shouldRebuild = false
            switch decision {
            case .healthy:
                break
            case .retryVoiceProcessing:
                self._voiceProcessingStallRetries += 1
                shouldRebuild = true
            case .fallbackToRemoteIO:
                self._voiceProcessingStallRetries += 1
                self._preferVoiceProcessing = false
                shouldRebuild = true
            }
            self.stateLock.unlock()

            if shouldRebuild {
                if !muted && AVAudioApplication.shared.isInputMuted {
                    try? AVAudioApplication.shared.setInputMuted(false)
                }
                self.rebuildAndStartHardwareGraphOnQueue()
            }
        }
    }
    #endif

    // MARK: - Deterministic Playout & Capture Resampling / Multi-Channel DSP

    /// Renders `frameCount` mono `Int16` samples at `outputSampleRate` from 16 kHz `JitterBuffer` with zero heap allocations.
    internal static func renderPlayoutPcm16(
        into outPtr: UnsafeMutablePointer<Int16>,
        frameCount: Int,
        outputSampleRate: Double,
        jitterBuffer: JitterBuffer,
        frameScratchPtr: UnsafeMutablePointer<Int16>,
        state: inout PlayoutResamplerState
    ) -> (emittedLevel: Int?, isAllSilence: Bool) {
        guard frameCount > 0 else { return (nil, true) }
        var emittedLevel: Int?
        var anyNonZero = false

        @inline(__always)
        func pullNext16kFrame() {
            let hasVoice = jitterBuffer.popFrame(into: frameScratchPtr, capacity: AdpcmCodec.samplesPerFrame)
            state.frameCursor = 0
            state.levelTick &+= 1
            if (state.levelTick & 3) == 0 {
                if hasVoice {
                    var sumSq: Int64 = 0
                    for idx in 0..<AdpcmCodec.samplesPerFrame {
                        let s = Int64(frameScratchPtr[idx])
                        sumSq += s * s
                    }
                    let rms = (Double(sumSq) / Double(AdpcmCodec.samplesPerFrame)).squareRoot()
                    if rms < 20.0 {
                        emittedLevel = 0
                    } else {
                        let db = 20.0 * log10(rms / 32768.0)
                        emittedLevel = max(0, min(100, Int((((db + 55.0) / 55.0) * 100.0).rounded())))
                    }
                } else {
                    emittedLevel = 0
                }
            }
        }

        let targetRate = outputSampleRate > 0 ? outputSampleRate : Double(AdpcmCodec.sampleRateHz)
        if abs(targetRate - Double(AdpcmCodec.sampleRateHz)) < 1.0 {
            var produced = 0
            while produced < frameCount {
                if state.frameCursor >= AdpcmCodec.samplesPerFrame {
                    pullNext16kFrame()
                }
                let take = min(AdpcmCodec.samplesPerFrame - state.frameCursor, frameCount - produced)
                for i in 0..<take {
                    let s = frameScratchPtr[state.frameCursor + i]
                    if s != 0 { anyNonZero = true }
                    outPtr[produced + i] = s
                }
                state.frameCursor += take
                produced += take
            }
            if frameCount > 0 {
                state.currSample = outPtr[frameCount - 1]
                state.prevSample = state.currSample
                state.phase = 1.0
            }
            return (emittedLevel, !anyNonZero)
        }

        let step = Double(AdpcmCodec.sampleRateHz) / targetRate
        for i in 0..<frameCount {
            while state.phase >= 1.0 {
                state.phase -= 1.0
                state.prevSample = state.currSample
                if state.frameCursor >= AdpcmCodec.samplesPerFrame {
                    pullNext16kFrame()
                }
                state.currSample = frameScratchPtr[state.frameCursor]
                state.frameCursor += 1
            }
            let interp = Double(state.prevSample) + state.phase * Double(Int(state.currSample) - Int(state.prevSample))
            let sample = Int16(max(-32768, min(32767, Int(interp.rounded()))))
            if sample != 0 { anyNonZero = true }
            outPtr[i] = sample
            state.phase += step
        }
        return (emittedLevel, !anyNonZero)
    }

    /// Resamples a 1-channel `Int16` buffer at `inputSampleRate` (e.g. 48 kHz or 24 kHz) into 16 kHz mono `Int16`.
    internal static func convertMonoPcm16(
        _ samplesPtr: UnsafePointer<Int16>,
        count: Int,
        inputSampleRate: Double,
        converter: AVAudioConverter? = nil,
        targetFormat: AVAudioFormat
    ) -> [Int16] {
        guard count > 0, inputSampleRate > 0 else { return [] }
        if abs(inputSampleRate - targetFormat.sampleRate) < 1.0 {
            return Array(UnsafeBufferPointer(start: samplesPtr, count: count))
        }

        guard let monoFloatFormat = AVAudioFormat(
            standardFormatWithSampleRate: inputSampleRate,
            channels: 1
        ),
        let monoBuffer = AVAudioPCMBuffer(
            pcmFormat: monoFloatFormat,
            frameCapacity: AVAudioFrameCount(count)
        ),
        let dstFloats = monoBuffer.floatChannelData?[0] else {
            return []
        }

        let invScale: Float = 1.0 / 32768.0
        for i in 0..<count {
            dstFloats[i] = Float(samplesPtr[i]) * invScale
        }
        monoBuffer.frameLength = AVAudioFrameCount(count)
        return resampleMonoFloatBufferToPcm16(
            monoBuffer,
            monoSourceFormat: monoFloatFormat,
            converter: converter,
            targetFormat: targetFormat
        )
    }

    /// Extracts a single clean mono `Float` stream in `[-1.0, 1.0]` from any hardware `AVAudioPCMBuffer`,
    /// handling multi-mic `DiscreteInOrder` / `Unknown` / stripped-layout (`channelLayout == nil`) buffers
    /// without zeroing or destructive out-of-phase reference cancellation.
    internal static func extractMonoFloatSamples(from buffer: AVAudioPCMBuffer) -> [Float] {
        let frames = Int(buffer.frameLength)
        let format = buffer.format
        let channels = Int(format.channelCount)
        guard frames > 0, format.sampleRate > 0, channels > 0 else { return [] }

        let layoutTag = format.channelLayout?.layoutTag
        let highTag = (layoutTag ?? 0) & 0xFFFF_0000
        let isExplicitStereo = (layoutTag == kAudioChannelLayoutTag_Stereo)
        let isDiscreteOrUnknownLayout = (layoutTag == nil)
            || (highTag == kAudioChannelLayoutTag_DiscreteInOrder)
            || (highTag == kAudioChannelLayoutTag_Unknown)
        let allowPhaseCheckedStereoMix = (channels == 2) && (isExplicitStereo || !isDiscreteOrUnknownLayout || layoutTag == nil)
        let isExplicitDiscreteOrUnknown = (highTag == kAudioChannelLayoutTag_DiscreteInOrder)
            || (highTag == kAudioChannelLayoutTag_Unknown)

        @inline(__always)
        func sanitize(_ v: Float) -> Float {
            v.isFinite ? v : 0.0
        }

        switch format.commonFormat {
        case .pcmFormatFloat32:
            if !format.isInterleaved, let chData = buffer.floatChannelData {
                if channels == 1 {
                    let c0 = chData[0]
                    var out = [Float](repeating: 0, count: frames)
                    for i in 0..<frames { out[i] = sanitize(c0[i]) }
                    return out
                }
                return reduceDeinterleavedChannels(
                    frames: frames,
                    channels: channels,
                    allowStereoMixIfInPhase: allowPhaseCheckedStereoMix && !isExplicitDiscreteOrUnknown
                ) { ch, idx in
                    sanitize(chData[ch][idx])
                }
            } else {
                let abl = UnsafeMutableAudioBufferListPointer(buffer.mutableAudioBufferList)
                guard !abl.isEmpty, let rawPtr = abl[0].mData?.assumingMemoryBound(to: Float.self) else {
                    return []
                }
                let stride = max(1, Int(abl[0].mNumberChannels))
                let availableFrames = min(frames, Int(abl[0].mDataByteSize) / (MemoryLayout<Float>.size * stride))
                guard availableFrames > 0 else { return [] }
                return reduceDeinterleavedChannels(
                    frames: availableFrames,
                    channels: min(channels, stride),
                    allowStereoMixIfInPhase: allowPhaseCheckedStereoMix && !isExplicitDiscreteOrUnknown
                ) { ch, idx in
                    sanitize(rawPtr[idx * stride + ch])
                }
            }

        case .pcmFormatInt16:
            let scale: Float = 1.0 / 32768.0
            if !format.isInterleaved, let chData = buffer.int16ChannelData {
                return reduceDeinterleavedChannels(
                    frames: frames,
                    channels: channels,
                    allowStereoMixIfInPhase: allowPhaseCheckedStereoMix && !isExplicitDiscreteOrUnknown
                ) { ch, idx in
                    Float(chData[ch][idx]) * scale
                }
            } else {
                let abl = UnsafeMutableAudioBufferListPointer(buffer.mutableAudioBufferList)
                guard !abl.isEmpty, let rawPtr = abl[0].mData?.assumingMemoryBound(to: Int16.self) else {
                    return []
                }
                let stride = max(1, Int(abl[0].mNumberChannels))
                let availableFrames = min(frames, Int(abl[0].mDataByteSize) / (MemoryLayout<Int16>.size * stride))
                guard availableFrames > 0 else { return [] }
                return reduceDeinterleavedChannels(
                    frames: availableFrames,
                    channels: min(channels, stride),
                    allowStereoMixIfInPhase: allowPhaseCheckedStereoMix && !isExplicitDiscreteOrUnknown
                ) { ch, idx in
                    Float(rawPtr[idx * stride + ch]) * scale
                }
            }

        case .pcmFormatInt32:
            let scale: Float = 1.0 / 2_147_483_648.0
            if !format.isInterleaved, let chData = buffer.int32ChannelData {
                return reduceDeinterleavedChannels(
                    frames: frames,
                    channels: channels,
                    allowStereoMixIfInPhase: allowPhaseCheckedStereoMix && !isExplicitDiscreteOrUnknown
                ) { ch, idx in
                    Float(chData[ch][idx]) * scale
                }
            } else {
                let abl = UnsafeMutableAudioBufferListPointer(buffer.mutableAudioBufferList)
                guard !abl.isEmpty, let rawPtr = abl[0].mData?.assumingMemoryBound(to: Int32.self) else {
                    return []
                }
                let stride = max(1, Int(abl[0].mNumberChannels))
                let availableFrames = min(frames, Int(abl[0].mDataByteSize) / (MemoryLayout<Int32>.size * stride))
                guard availableFrames > 0 else { return [] }
                return reduceDeinterleavedChannels(
                    frames: availableFrames,
                    channels: min(channels, stride),
                    allowStereoMixIfInPhase: allowPhaseCheckedStereoMix && !isExplicitDiscreteOrUnknown
                ) { ch, idx in
                    Float(rawPtr[idx * stride + ch]) * scale
                }
            }

        default:
            return []
        }
    }

    private static func reduceDeinterleavedChannels(
        frames: Int,
        channels: Int,
        allowStereoMixIfInPhase: Bool,
        sampleAt: (Int, Int) -> Float
    ) -> [Float] {
        var out = [Float](repeating: 0, count: frames)
        if channels <= 1 {
            for i in 0..<frames { out[i] = sampleAt(0, i) }
            return out
        }

        if allowStereoMixIfInPhase && channels == 2 {
            var peak0: Float = 0
            var peak1: Float = 0
            var mixedPeak: Float = 0
            var dotProduct: Double = 0
            for i in 0..<frames {
                let s0 = sampleAt(0, i)
                let s1 = sampleAt(1, i)
                let a0 = abs(s0)
                let a1 = abs(s1)
                if a0 > peak0 { peak0 = a0 }
                if a1 > peak1 { peak1 = a1 }
                let m = abs(0.5 * (s0 + s1))
                if m > mixedPeak { mixedPeak = m }
                dotProduct += Double(s0) * Double(s1)
            }
            let maxSinglePeak = max(peak0, peak1)
            // Only average L+R when both channels are active AND in-phase (prevents stripped-layout
            // DiscreteInOrder/Unknown 2ch streams with inverted reference on ch1 from cancelling to 0.0!).
            if peak0 > 1e-5 && peak1 > 1e-5 && dotProduct >= 0 && mixedPeak >= 0.45 * maxSinglePeak {
                for i in 0..<frames {
                    out[i] = 0.5 * (sampleAt(0, i) + sampleAt(1, i))
                }
            } else if peak0 <= 1e-5 && peak1 > peak0 {
                for i in 0..<frames { out[i] = sampleAt(1, i) }
            } else {
                for i in 0..<frames { out[i] = sampleAt(0, i) }
            }
            return out
        }

        var peak0: Float = 0
        for i in 0..<frames {
            let a = abs(sampleAt(0, i))
            if a > peak0 { peak0 = a }
        }
        var selectedChannel = 0
        if peak0 <= 1e-5 {
            var bestPeak = peak0
            for ch in 1..<channels {
                var chPeak: Float = 0
                for i in 0..<frames {
                    let a = abs(sampleAt(ch, i))
                    if a > chPeak { chPeak = a }
                }
                if chPeak > bestPeak && chPeak > 1e-5 {
                    bestPeak = chPeak
                    selectedChannel = ch
                }
            }
        }

        for i in 0..<frames {
            out[i] = sampleAt(selectedChannel, i)
        }
        return out
    }

    /// Converts an arbitrary hardware `AVAudioPCMBuffer` (any sample rate, channel count, or `DiscreteInOrder` layout)
    /// into 16 kHz mono `Int16` samples.
    internal static func convertInputBufferToPcm16(
        _ buffer: AVAudioPCMBuffer,
        converter: AVAudioConverter? = nil,
        targetFormat: AVAudioFormat
    ) -> [Int16] {
        let inputSampleRate = buffer.format.sampleRate
        guard buffer.frameLength > 0, inputSampleRate > 0 else { return [] }

        let monoFloats = extractMonoFloatSamples(from: buffer)
        guard !monoFloats.isEmpty else { return [] }

        if abs(inputSampleRate - targetFormat.sampleRate) < 1.0 {
            var directPcm = [Int16](repeating: 0, count: monoFloats.count)
            for i in 0..<monoFloats.count {
                let scaled = Int((monoFloats[i] * 32767.0).rounded())
                directPcm[i] = Int16(max(-32768, min(32767, scaled)))
            }
            return directPcm
        }

        guard let monoSourceFormat = AVAudioFormat(
            standardFormatWithSampleRate: inputSampleRate,
            channels: 1
        ),
        let monoBuffer = AVAudioPCMBuffer(
            pcmFormat: monoSourceFormat,
            frameCapacity: AVAudioFrameCount(monoFloats.count)
        ),
        let monoDstPtr = monoBuffer.floatChannelData?[0] else {
            return []
        }

        monoFloats.withUnsafeBufferPointer { srcPtr in
            if let base = srcPtr.baseAddress {
                monoDstPtr.update(from: base, count: monoFloats.count)
            }
        }
        monoBuffer.frameLength = AVAudioFrameCount(monoFloats.count)
        return resampleMonoFloatBufferToPcm16(
            monoBuffer,
            monoSourceFormat: monoSourceFormat,
            converter: converter,
            targetFormat: targetFormat
        )
    }

    private static func resampleMonoFloatBufferToPcm16(
        _ monoBuffer: AVAudioPCMBuffer,
        monoSourceFormat: AVAudioFormat,
        converter: AVAudioConverter?,
        targetFormat: AVAudioFormat
    ) -> [Int16] {
        let count = Int(monoBuffer.frameLength)
        guard count > 0 else { return [] }

        let activeConverter: AVAudioConverter
        if let converter,
           converter.inputFormat == monoSourceFormat,
           converter.outputFormat == targetFormat,
           !converter.downmix {
            activeConverter = converter
        } else if let fresh = AVAudioConverter(from: monoSourceFormat, to: targetFormat) {
            activeConverter = fresh
        } else {
            return []
        }

        let ratio = targetFormat.sampleRate / monoSourceFormat.sampleRate
        let outCapacity = AVAudioFrameCount(max(320, Int((Double(count) * ratio).rounded(.up)) + 32))
        guard let convertedBuf = AVAudioPCMBuffer(pcmFormat: targetFormat, frameCapacity: outCapacity) else {
            return []
        }

        var provided = false
        var convError: NSError?
        let status = activeConverter.convert(to: convertedBuf, error: &convError) { _, outStatus in
            if provided {
                outStatus.pointee = .noDataNow
                return nil
            }
            provided = true
            outStatus.pointee = .haveData
            return monoBuffer
        }
        guard status != .error,
              convError == nil,
              convertedBuf.frameLength > 0,
              let int16Ptr = convertedBuf.int16ChannelData?[0] else {
            return []
        }
        return Array(UnsafeBufferPointer(start: int16Ptr, count: Int(convertedBuf.frameLength)))
    }

    // MARK: - Route Change, Interruption, Reset & Mute Observers

    private func registerRouteChangeObserverIfNeeded() {
        #if os(iOS)
        stateLock.lock()
        if routeChangeObserver != nil {
            stateLock.unlock()
            return
        }
        stateLock.unlock()

        let nc = NotificationCenter.default
        let obs = nc.addObserver(
            forName: AVAudioSession.routeChangeNotification,
            object: AVAudioSession.sharedInstance(),
            queue: nil
        ) { [weak self] notification in
            guard let self else { return }
            self.stateLock.lock()
            let applyingConfig = self._isApplyingConfiguration
            let running = self._isRunning
            let hwAllowed = self.allowHardwareAudio
            let callKitActive = self._callKitAudioActivated
            if applyingConfig && running && hwAllowed {
                self._pendingConfigurationRebuild = true
            }
            self.stateLock.unlock()

            guard !applyingConfig, (running || callKitActive) else { return }
            let rawReason = notification.userInfo?[AVAudioSessionRouteChangeReasonKey] as? UInt
            self.handleExternalRouteChange(
                isBuiltInSpeaker: Self.isBuiltInSpeakerRouteActive(),
                reasonRawValue: rawReason
            )

            guard running && hwAllowed else { return }
            Self.hardwareQueue.async { [weak self] in
                guard let self else { return }
                self.stateLock.lock()
                guard self._isRunning && self.allowHardwareAudio && !self._isApplyingConfiguration else {
                    self.stateLock.unlock()
                    return
                }
                let unitRunning = self.isHardwareUnitRunningLocked()
                let configuredRate = self.activeIOUnit?.context.clientSampleRate ?? 0
                self.stateLock.unlock()

                let liveSessionRate = AVAudioSession.sharedInstance().sampleRate
                let rateChanged = configuredRate > 0
                    && liveSessionRate >= 8_000
                    && abs(liveSessionRate - configuredRate) >= 1.0
                if !unitRunning || rateChanged {
                    self.rebuildAndStartHardwareGraphOnQueue()
                }
            }
        }

        stateLock.lock()
        if routeChangeObserver == nil {
            routeChangeObserver = obs
            stateLock.unlock()
        } else {
            stateLock.unlock()
            nc.removeObserver(obs)
        }
        #endif
    }

    /// Synchronizes external route transitions (Bluetooth HFP / AirPods, Control Center, CallKit route picker,
    /// wired headset plug/unplug) back to `_isSpeakerOn` and notifies the delegate without echo loops.
    internal func handleExternalRouteChange(isBuiltInSpeaker: Bool, reasonRawValue: UInt? = nil) {
        stateLock.lock()
        let changed = (_isSpeakerOn != isBuiltInSpeaker)
        _isSpeakerOn = isBuiltInSpeaker
        stateLock.unlock()

        if changed {
            delegate?.audioEngineDidChangeSpeakerRoute(isBuiltInSpeaker)
        }
    }

    private func registerAudioLifecycleObserversIfNeeded() {
        stateLock.lock()
        if !notificationObservers.isEmpty {
            stateLock.unlock()
            return
        }
        stateLock.unlock()

        let nc = NotificationCenter.default
        var added: [NSObjectProtocol] = []

        #if os(iOS)
        let interObs = nc.addObserver(
            forName: AVAudioSession.interruptionNotification,
            object: AVAudioSession.sharedInstance(),
            queue: nil
        ) { [weak self] notification in
            guard let self, self.isRunning else { return }
            guard let rawType = notification.userInfo?[AVAudioSessionInterruptionTypeKey] as? UInt,
                  let type = AVAudioSession.InterruptionType(rawValue: rawType) else {
                return
            }
            if type == .ended {
                Self.hardwareQueue.async { [weak self] in
                    self?.rebuildAndStartHardwareGraphOnQueue()
                }
            }
        }
        added.append(interObs)

        let resetObs = nc.addObserver(
            forName: AVAudioSession.mediaServicesWereResetNotification,
            object: AVAudioSession.sharedInstance(),
            queue: nil
        ) { [weak self] _ in
            guard let self, self.isRunning else { return }
            Self.hardwareQueue.async { [weak self] in
                self?.rebuildAndStartHardwareGraphOnQueue()
            }
        }
        added.append(resetObs)

        let appMuteObs = nc.addObserver(
            forName: AVAudioApplication.inputMuteStateChangeNotification,
            object: nil,
            queue: nil
        ) { [weak self] notification in
            guard let self, self.isRunning, self.allowHardwareAudio else { return }
            guard let appMuted = notification.userInfo?[AVAudioApplication.muteStateKey] as? Bool,
                  appMuted else {
                return
            }
            // Debounce by 150ms so genuine AirPods/CallKit CXSetMutedCallAction updates `_isMuted` on MainActor first,
            // while clearing any spurious OS input mute when the call remains unmuted.
            Self.hardwareQueue.asyncAfter(deadline: .now() + .milliseconds(150)) { [weak self] in
                guard let self, self.isRunning, self.allowHardwareAudio, !self.isMuted else { return }
                if AVAudioApplication.shared.isInputMuted {
                    try? AVAudioApplication.shared.setInputMuted(false)
                }
            }
        }
        added.append(appMuteObs)
        #else
        let configObs = nc.addObserver(
            forName: .AVAudioEngineConfigurationChange,
            object: nil,
            queue: nil
        ) { [weak self] notification in
            guard let self, self.isRunning else { return }
            self.stateLock.lock()
            let applyingConfig = self._isApplyingConfiguration
            guard let currentEngine = self.avEngine,
                  let sender = notification.object as? AVAudioEngine,
                  sender === currentEngine else {
                self.stateLock.unlock()
                return
            }
            if applyingConfig {
                self._pendingConfigurationRebuild = true
                self.stateLock.unlock()
                return
            }
            self.stateLock.unlock()
            Self.hardwareQueue.async { [weak self] in
                self?.rebuildAndStartHardwareGraphOnQueue()
            }
        }
        added.append(configObs)
        #endif

        stateLock.lock()
        if _isRunning {
            notificationObservers.append(contentsOf: added)
            stateLock.unlock()
        } else {
            stateLock.unlock()
            for obs in added {
                nc.removeObserver(obs)
            }
        }
    }

    // MARK: - ADPCM Frame Encoding, Playout Feed & Controls

    internal func processCapturedPcmSamples(_ ptr: UnsafePointer<Int16>, count: Int) {
        var framesToEncode: [[Int16]] = []
        var mutedNow = false
        var shouldEmitMutedTick = false

        stateLock.lock()
        mutedNow = _isMuted
        if mutedNow {
            captureAccumulator.removeAll(keepingCapacity: true)
            outboundCodec.resetEncoder()
            lastMicLevel = 0
            captureLevelTick &+= 1
            shouldEmitMutedTick = ((captureLevelTick & 3) == 0)
        } else {
            captureAccumulator.append(contentsOf: UnsafeBufferPointer(start: ptr, count: count))
            while captureAccumulator.count >= AdpcmCodec.samplesPerFrame {
                let slice = Array(captureAccumulator.prefix(AdpcmCodec.samplesPerFrame))
                captureAccumulator.removeFirst(AdpcmCodec.samplesPerFrame)
                framesToEncode.append(slice)
            }
        }
        let spk = lastSpeakerLevel
        stateLock.unlock()

        if mutedNow {
            if shouldEmitMutedTick {
                delegate?.audioEngineDidUpdateLevels(micLevel: 0, speakerLevel: spk)
            }
            return
        }

        for var pcmFrame in framesToEncode {
            AdpcmCodec.applyNoiseGateAndLimiter(
                &pcmFrame,
                count: AdpcmCodec.samplesPerFrame,
                gateThreshold: Self.noiseGateThreshold
            )

            var adpcmBytes = [UInt8](repeating: 0, count: AdpcmCodec.adpcmBytesPerFrame)
            var shouldEmitLevel = false
            var currentSpk = 0
            let micLvl = AdpcmCodec.calculateNormalizedLevel(pcmFrame, count: AdpcmCodec.samplesPerFrame)

            stateLock.lock()
            let encodeOk = (try? outboundCodec.encodeInto(
                pcmFrame,
                sampleCount: AdpcmCodec.samplesPerFrame,
                outBuffer: &adpcmBytes
            )) != nil
            captureLevelTick &+= 1
            if (captureLevelTick & 3) == 0 {
                lastMicLevel = micLvl
                currentSpk = lastSpeakerLevel
                shouldEmitLevel = true
            }
            stateLock.unlock()

            if encodeOk {
                delegate?.audioEngineDidEncodeFrame(Data(adpcmBytes))
            }
            if shouldEmitLevel {
                delegate?.audioEngineDidUpdateLevels(micLevel: micLvl, speakerLevel: currentSpk)
            }
        }
    }

    private func updateSpeakerLevel(_ level: Int) {
        stateLock.lock()
        lastSpeakerLevel = level
        let mic = lastMicLevel
        stateLock.unlock()
        delegate?.audioEngineDidUpdateLevels(micLevel: mic, speakerLevel: level)
    }

    public func onInboundAdpcmFrame(sequenceNumber: Int64, adpcmData: Data) {
        guard isRunning, adpcmData.count > AdpcmCodec.adpcmHeaderBytes else { return }
        if let decoded = try? AdpcmCodec.decode(adpcmData) {
            jitterBuffer.pushOwnedFrame(sequenceNumber: sequenceNumber, ownedPcmSamples: decoded)
        }
    }

    public func setMuted(_ muted: Bool) {
        stateLock.lock()
        _isMuted = muted
        if muted {
            lastMicLevel = 0
        }
        let spk = lastSpeakerLevel
        let hwAllowed = allowHardwareAudio && _isRunning
        stateLock.unlock()

        #if os(iOS)
        if hwAllowed {
            Self.hardwareQueue.async { [weak self] in
                guard let self else { return }
                if !muted && AVAudioApplication.shared.isInputMuted {
                    try? AVAudioApplication.shared.setInputMuted(false)
                }
                self.stateLock.lock()
                let unit = self.activeIOUnit?.audioUnit
                let isVP = self.activeIOUnit?.context.isVoiceProcessingUnit ?? false
                let latestMuted = self._isMuted
                self.stateLock.unlock()
                if let unit, isVP {
                    var muteFlag: UInt32 = latestMuted ? 1 : 0
                    _ = AudioUnitSetProperty(
                        unit,
                        kAUVoiceIOProperty_MuteOutput,
                        kAudioUnitScope_Global,
                        0,
                        &muteFlag,
                        UInt32(MemoryLayout<UInt32>.size)
                    )
                }
            }
        }
        #endif

        if muted {
            delegate?.audioEngineDidUpdateLevels(micLevel: 0, speakerLevel: spk)
        }
    }

    public func setSpeakerphoneOn(_ speakerOn: Bool) {
        stateLock.lock()
        _isSpeakerOn = speakerOn
        let running = _isRunning
        let callKitActive = _callKitAudioActivated
        let callKitFailed = _callKitStartFailed
        stateLock.unlock()

        #if os(iOS)
        let sessionActive = callKitActive || ((!isManagedByCallKit || callKitFailed) && running)
        if allowHardwareAudio && sessionActive {
            Self.hardwareQueue.async {
                Self.applyPreferredOutputPort(speakerOn: speakerOn)
            }
        }
        #endif
    }

    public func stop() {
        stateLock.lock()
        let wasRunning = _isRunning
        let wasCallKitFailed = _callKitStartFailed
        _isRunning = false
        _callKitAudioActivated = false
        _callKitStartFailed = false
        _isApplyingConfiguration = false
        _pendingConfigurationRebuild = false
        _graphGeneration &+= 1
        _capturedTapBuffersInCurrentGraph = 0
        _capturedNonZeroSamplesInCurrentGraph = 0
        #if os(iOS)
        let oldUnit = activeIOUnit
        activeIOUnit = nil
        #else
        let oldEngine = avEngine
        let oldSrc = sourceNode
        let oldSink = micSinkNode
        avEngine = nil
        sourceNode = nil
        micSinkNode = nil
        #endif
        let observers = notificationObservers
        let routeObs = routeChangeObserver
        notificationObservers.removeAll()
        routeChangeObserver = nil
        captureAccumulator.removeAll()
        lastMicLevel = 0
        lastSpeakerLevel = 0
        stateLock.unlock()

        for obs in observers {
            NotificationCenter.default.removeObserver(obs)
        }
        if let routeObs {
            NotificationCenter.default.removeObserver(routeObs)
        }

        guard wasRunning, allowHardwareAudio else { return }

        _ = Self.unregisterHardwareOwner(ObjectIdentifier(self))
        let managedByCK = isManagedByCallKit
        Self.hardwareQueue.async {
            #if os(iOS)
            if let oldUnit {
                Self.teardownCoreAudioUnit(oldUnit)
            }
            // Coalesce AVAudioSession deactivation by 150ms so rapid call redials (stop -> start)
            // never thrash coreaudiod / HALC_ProxySystem with setActive(false) -> setActive(true),
            // while still deactivating cleanly once all AudioEngine instances remain stopped.
            if !Self.hasActiveHardwareOwners {
                Self.hardwareQueue.asyncAfter(deadline: .now() + .milliseconds(150)) {
                    guard !Self.hasActiveHardwareOwners else { return }
                    Self.applyPreferredOutputPort(speakerOn: false)
                    if !managedByCK || wasCallKitFailed {
                        try? AVAudioSession.sharedInstance().setActive(false, options: [.notifyOthersOnDeactivation])
                    }
                }
            }
            #else
            Self.teardownMacEngineInstance(engine: oldEngine, sourceNode: oldSrc, micSinkNode: oldSink)
            #endif
        }
    }
}

/// Thread-safe stateful resampler cache converting 1-channel standard `Float32` at the live hardware sample rate
/// into 16 kHz mono `Int16` without invoking CoreAudio's discrete-channel matrix mixer.
private final class AdaptiveConverterBox: @unchecked Sendable {
    private let lock = NSLock()
    private let targetFormat: AVAudioFormat
    private var cachedSampleRate: Double = 0
    private var cachedConverter: AVAudioConverter?

    init(initialSampleRate: Double, targetFormat: AVAudioFormat) {
        self.targetFormat = targetFormat
        if initialSampleRate > 0, abs(initialSampleRate - targetFormat.sampleRate) >= 1.0 {
            self.cachedSampleRate = initialSampleRate
            self.cachedConverter = Self.makeMonoConverter(sampleRate: initialSampleRate, to: targetFormat)
        }
    }

    func monoConverter(forSampleRate sampleRate: Double) -> AVAudioConverter? {
        guard sampleRate > 0, abs(sampleRate - targetFormat.sampleRate) >= 1.0 else {
            return nil
        }
        lock.lock()
        defer { lock.unlock() }
        if let existing = cachedConverter, abs(cachedSampleRate - sampleRate) < 0.5 {
            return existing
        }
        let created = Self.makeMonoConverter(sampleRate: sampleRate, to: targetFormat)
        cachedSampleRate = sampleRate
        cachedConverter = created
        return created
    }

    private static func makeMonoConverter(sampleRate: Double, to targetFormat: AVAudioFormat) -> AVAudioConverter? {
        guard let monoInputFormat = AVAudioFormat(standardFormatWithSampleRate: sampleRate, channels: 1) else {
            return nil
        }
        return AVAudioConverter(from: monoInputFormat, to: targetFormat)
    }
}
