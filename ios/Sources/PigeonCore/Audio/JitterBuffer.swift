import Foundation

/// Adaptive low-latency voice Jitter Buffer with Packet Loss Concealment (PLC).
/// Reorders out-of-order UDP voice packets, prevents latency accumulation via adaptive queue trimming,
/// and synthesizes attenuated continuation frames during transient packet drops.
public final class JitterBuffer: @unchecked Sendable {
    public let samplesPerFrame: Int
    public let minPrebufferFrames: Int
    public let maxQueueFrames: Int

    private let lock = NSLock()
    private var packetQueue: [Int64: [Int16]] = [:]
    private var sortedSeqs: [Int64] = []
    private var lastPlayedFrame: [Int16]

    private var isPrimed = false
    private var nextExpectedSeq: Int64 = -1
    private var consecutivePlcCount = 0

    private var _receivedCount: Int64 = 0
    private var _lostCount: Int64 = 0
    private var _duplicateOrLateCount: Int64 = 0
    private var _trimmedCount: Int64 = 0

    public init(
        samplesPerFrame: Int = AdpcmCodec.samplesPerFrame,
        minPrebufferFrames: Int = 2,
        maxQueueFrames: Int = 10
    ) {
        precondition(
            samplesPerFrame > 0 && minPrebufferFrames >= 1 && maxQueueFrames >= minPrebufferFrames,
            "Invalid JitterBuffer configuration"
        )
        self.samplesPerFrame = samplesPerFrame
        self.minPrebufferFrames = minPrebufferFrames
        self.maxQueueFrames = maxQueueFrames
        self.lastPlayedFrame = [Int16](repeating: 0, count: samplesPerFrame)
    }

    public func pushFrame(sequenceNumber: Int64, pcmSamples: [Int16]) {
        guard sequenceNumber >= 0, pcmSamples.count >= samplesPerFrame else { return }
        let stored = pcmSamples.count == samplesPerFrame
            ? pcmSamples
            : Array(pcmSamples.prefix(samplesPerFrame))
        pushOwnedFrame(sequenceNumber: sequenceNumber, ownedPcmSamples: stored)
    }

    internal func pushOwnedFrame(sequenceNumber: Int64, ownedPcmSamples: [Int16]) {
        lock.lock()
        defer { lock.unlock() }

        guard sequenceNumber >= 0, ownedPcmSamples.count >= samplesPerFrame else { return }

        if nextExpectedSeq != -1 && sequenceNumber < nextExpectedSeq {
            _duplicateOrLateCount += 1
            return
        }
        if packetQueue[sequenceNumber] != nil {
            _duplicateOrLateCount += 1
            return
        }

        let stored = ownedPcmSamples.count == samplesPerFrame
            ? ownedPcmSamples
            : Array(ownedPcmSamples.prefix(samplesPerFrame))
        packetQueue[sequenceNumber] = stored
        insertSortedSeq(sequenceNumber)
        _receivedCount += 1

        while sortedSeqs.count > maxQueueFrames {
            let droppedSeq = sortedSeqs.removeFirst()
            packetQueue.removeValue(forKey: droppedSeq)
            _trimmedCount += 1
            if nextExpectedSeq != -1 && droppedSeq >= nextExpectedSeq {
                nextExpectedSeq = droppedSeq + 1
            }
        }

        if !isPrimed && sortedSeqs.count >= minPrebufferFrames, let firstKey = sortedSeqs.first {
            isPrimed = true
            consecutivePlcCount = 0
            if nextExpectedSeq == -1 {
                nextExpectedSeq = firstKey
            } else if firstKey > nextExpectedSeq {
                _lostCount += (firstKey - nextExpectedSeq)
                nextExpectedSeq = firstKey
            }
        }
    }

    /// Pops the next 20ms PCM frame into `outBuffer`.
    /// Returns `true` if a real or PLC concealed frame was produced, `false` if pre-buffering silence.
    public func popFrame(_ outBuffer: inout [Int16]) -> Bool {
        precondition(outBuffer.count >= samplesPerFrame, "outBuffer too small")

        lock.lock()
        defer { lock.unlock() }

        return outBuffer.withUnsafeMutableBufferPointer { bufPtr in
            guard let base = bufPtr.baseAddress else { return false }
            return popFrameLocked(into: base)
        }
    }

    /// Real-time safe pointer variant avoiding Swift `Array` uniqueness / ARC traffic on CoreAudio I/O threads.
    internal func popFrame(into outPtr: UnsafeMutablePointer<Int16>, capacity: Int) -> Bool {
        guard capacity >= samplesPerFrame else { return false }
        lock.lock()
        defer { lock.unlock() }
        return popFrameLocked(into: outPtr)
    }

    private func popFrameLocked(into outBuffer: UnsafeMutablePointer<Int16>) -> Bool {
        if !isPrimed {
            for i in 0..<samplesPerFrame { outBuffer[i] = 0 }
            return false
        }

        if sortedSeqs.isEmpty {
            if consecutivePlcCount < 3 {
                consecutivePlcCount += 1
                generatePlcFrame(into: outBuffer, plcStep: consecutivePlcCount)
                return true
            } else {
                isPrimed = false
                consecutivePlcCount = 0
                for i in 0..<samplesPerFrame {
                    outBuffer[i] = 0
                    lastPlayedFrame[i] = 0
                }
                return false
            }
        }

        let firstAvailableSeq = sortedSeqs[0]
        if nextExpectedSeq == -1 {
            nextExpectedSeq = firstAvailableSeq
        }

        if firstAvailableSeq == nextExpectedSeq {
            sortedSeqs.removeFirst()
            if let frame = packetQueue.removeValue(forKey: firstAvailableSeq) {
                for i in 0..<samplesPerFrame {
                    outBuffer[i] = frame[i]
                    lastPlayedFrame[i] = frame[i]
                }
            }
            nextExpectedSeq += 1
            consecutivePlcCount = 0
            return true
        } else if firstAvailableSeq > nextExpectedSeq {
            _lostCount += 1
            nextExpectedSeq += 1
            if consecutivePlcCount < 3 {
                consecutivePlcCount += 1
                generatePlcFrame(into: outBuffer, plcStep: consecutivePlcCount)
            } else {
                sortedSeqs.removeFirst()
                if let frame = packetQueue.removeValue(forKey: firstAvailableSeq) {
                    for i in 0..<samplesPerFrame {
                        outBuffer[i] = frame[i]
                        lastPlayedFrame[i] = frame[i]
                    }
                }
                nextExpectedSeq = firstAvailableSeq + 1
                consecutivePlcCount = 0
            }
            return true
        } else {
            let stale = sortedSeqs.removeFirst()
            packetQueue.removeValue(forKey: stale)
            return popFrameLocked(into: outBuffer)
        }
    }

    private func generatePlcFrame(into outBuffer: UnsafeMutablePointer<Int16>, plcStep: Int) {
        let shift = min(plcStep, 3)
        for i in 0..<samplesPerFrame {
            outBuffer[i] = lastPlayedFrame[i] >> shift
        }
    }

    private func insertSortedSeq(_ seq: Int64) {
        var low = 0
        var high = sortedSeqs.count
        while low < high {
            let mid = (low + high) / 2
            if sortedSeqs[mid] < seq {
                low = mid + 1
            } else {
                high = mid
            }
        }
        sortedSeqs.insert(seq, at: low)
    }

    public func reset() {
        lock.lock()
        defer { lock.unlock() }
        packetQueue.removeAll()
        sortedSeqs.removeAll()
        for i in 0..<samplesPerFrame { lastPlayedFrame[i] = 0 }
        isPrimed = false
        nextExpectedSeq = -1
        consecutivePlcCount = 0
    }

    public var bufferedFrameCount: Int {
        lock.lock()
        defer { lock.unlock() }
        return sortedSeqs.count
    }

    public var receivedCount: Int64 {
        lock.lock()
        defer { lock.unlock() }
        return _receivedCount
    }

    public var lostCount: Int64 {
        lock.lock()
        defer { lock.unlock() }
        return _lostCount
    }

    public var duplicateOrLateCount: Int64 {
        lock.lock()
        defer { lock.unlock() }
        return _duplicateOrLateCount
    }

    public var trimmedCount: Int64 {
        lock.lock()
        defer { lock.unlock() }
        return _trimmedCount
    }

    public var packetLossPercentage: Double {
        lock.lock()
        defer { lock.unlock() }
        let total = _receivedCount + _lostCount
        guard total > 0 else { return 0.0 }
        return (Double(_lostCount) * 100.0) / Double(total)
    }
}
