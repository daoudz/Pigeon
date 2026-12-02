import Foundation

/// High-performance 4-bit IMA ADPCM speech codec and voice DSP processor.
/// Bit-exact wire match with Android `com.pigeon.voice.audio.AdpcmCodec`:
/// Compresses 16-bit signed PCM audio (256 kbps @ 16 kHz mono) to 4-bit IMA ADPCM
/// (65.6 kbps @ 16 kHz mono, 164 bytes per 20ms frame of 320 samples).
public final class AdpcmCodec: @unchecked Sendable {
    public static let sampleRateHz = 16_000
    public static let frameDurationMs = 20
    public static let samplesPerFrame = (sampleRateHz * frameDurationMs) / 1000 // 320 samples
    public static let pcmBytesPerFrame = samplesPerFrame * 2 // 640 bytes
    public static let adpcmHeaderBytes = 4
    public static let adpcmBytesPerFrame = adpcmHeaderBytes + (samplesPerFrame / 2) // 164 bytes

    private static let indexTable: [Int] = [
        -1, -1, -1, -1, 2, 4, 6, 8,
        -1, -1, -1, -1, 2, 4, 6, 8
    ]

    private static let stepTable: [Int] = [
        7, 8, 9, 10, 11, 12, 13, 14, 16, 17,
        19, 21, 23, 25, 28, 31, 34, 37, 41, 45,
        50, 55, 60, 66, 73, 80, 88, 97, 107, 118,
        130, 143, 157, 173, 190, 209, 230, 253, 279, 307,
        337, 371, 408, 449, 494, 544, 598, 658, 724, 796,
        876, 963, 1060, 1166, 1282, 1411, 1552, 1707, 1878, 2066,
        2272, 2499, 2749, 3024, 3327, 3660, 4026, 4428, 4871, 5358,
        5894, 6484, 7132, 7845, 8630, 9493, 10442, 11487, 12635, 13899,
        15289, 16818, 18500, 20350, 22385, 24623, 27086, 29794, 32767
    ]

    private var encodePredictor: Int = 0
    private var encodeStepIndex: Int = 0

    public init() {}

    public func resetEncoder() {
        encodePredictor = 0
        encodeStepIndex = 0
    }

    public func encode(_ pcmSamples: [Int16], sampleCount: Int? = nil) throws -> Data {
        let count = sampleCount ?? pcmSamples.count
        guard count > 0, count % 2 == 0, pcmSamples.count >= count else {
            throw NSError(
                domain: "AdpcmCodec",
                code: -1,
                userInfo: [NSLocalizedDescriptionKey: "sampleCount must be a positive even integer"]
            )
        }
        var out = [UInt8](repeating: 0, count: Self.adpcmHeaderBytes + (count / 2))
        try encodeInto(pcmSamples, sampleCount: count, outBuffer: &out)
        return Data(out)
    }

    public func encodeInto(_ pcmSamples: [Int16], sampleCount: Int, outBuffer: inout [UInt8]) throws {
        let requiredLen = Self.adpcmHeaderBytes + (sampleCount / 2)
        guard sampleCount > 0, sampleCount % 2 == 0, pcmSamples.count >= sampleCount, outBuffer.count >= requiredLen else {
            throw NSError(
                domain: "AdpcmCodec",
                code: -2,
                userInfo: [NSLocalizedDescriptionKey: "Invalid PCM sample count or output buffer size"]
            )
        }

        var predictor = encodePredictor
        var stepIndex = encodeStepIndex

        // 4-byte state header: [predictor LE int16, stepIndex uint8, 0]
        outBuffer[0] = UInt8(truncatingIfNeeded: predictor & 0xFF)
        outBuffer[1] = UInt8(truncatingIfNeeded: (predictor >> 8) & 0xFF)
        outBuffer[2] = UInt8(truncatingIfNeeded: stepIndex & 0xFF)
        outBuffer[3] = 0

        var outIdx = Self.adpcmHeaderBytes
        var i = 0
        while i < sampleCount {
            let nibbleLow = Self.encodeSample(pcmSamples[i], predictor: &predictor, stepIndex: &stepIndex)
            let nibbleHigh = Self.encodeSample(pcmSamples[i + 1], predictor: &predictor, stepIndex: &stepIndex)
            outBuffer[outIdx] = UInt8((nibbleLow & 0x0F) | ((nibbleHigh & 0x0F) << 4))
            outIdx += 1
            i += 2
        }

        encodePredictor = predictor
        encodeStepIndex = stepIndex
    }

    private static func encodeSample(_ sample: Int16, predictor: inout Int, stepIndex: inout Int) -> Int {
        var step = stepTable[stepIndex]
        var diff = Int(sample) - predictor
        var nibble = 0
        if diff < 0 {
            nibble = 8
            diff = -diff
        }

        var vpdiff = step >> 3
        if diff >= step {
            nibble |= 4
            diff -= step
            vpdiff += step
        }
        step >>= 1
        if diff >= step {
            nibble |= 2
            diff -= step
            vpdiff += step
        }
        step >>= 1
        if diff >= step {
            nibble |= 1
            vpdiff += step
        }

        if (nibble & 8) != 0 {
            predictor -= vpdiff
        } else {
            predictor += vpdiff
        }
        predictor = max(-32768, min(32767, predictor))

        stepIndex += indexTable[nibble]
        stepIndex = max(0, min(stepTable.count - 1, stepIndex))
        return nibble
    }

    public static func decode(_ adpcmFrame: Data) throws -> [Int16] {
        guard adpcmFrame.count > adpcmHeaderBytes else {
            throw NSError(
                domain: "AdpcmCodec",
                code: -3,
                userInfo: [NSLocalizedDescriptionKey: "Invalid ADPCM frame length"]
            )
        }
        let sampleCount = (adpcmFrame.count - adpcmHeaderBytes) * 2
        var out = [Int16](repeating: 0, count: sampleCount)
        _ = try decodeInto(adpcmFrame, byteLength: adpcmFrame.count, outPcm: &out)
        return out
    }

    public static func decodeInto(_ adpcmFrame: Data, byteLength: Int, outPcm: inout [Int16]) throws -> Int {
        guard byteLength > adpcmHeaderBytes, adpcmFrame.count >= byteLength else {
            throw NSError(
                domain: "AdpcmCodec",
                code: -4,
                userInfo: [NSLocalizedDescriptionKey: "Invalid ADPCM frame length"]
            )
        }
        let sampleCount = (byteLength - adpcmHeaderBytes) * 2
        guard outPcm.count >= sampleCount else {
            throw NSError(
                domain: "AdpcmCodec",
                code: -5,
                userInfo: [NSLocalizedDescriptionKey: "Output PCM buffer too small"]
            )
        }

        return adpcmFrame.withUnsafeBytes { rawBuf -> Int in
            guard let base = rawBuf.baseAddress?.assumingMemoryBound(to: UInt8.self) else {
                return 0
            }
            let pred16 = Int16(bitPattern: UInt16(base[0]) | (UInt16(base[1]) << 8))
            var predictor = Int(pred16)
            var stepIndex = min(Int(base[2]), stepTable.count - 1)

            var pcmIdx = 0
            for i in adpcmHeaderBytes..<byteLength {
                let packed = Int(base[i])

                // Low nibble
                let nibble0 = packed & 0x0F
                let step0 = stepTable[stepIndex]
                var vpdiff0 = step0 >> 3
                if (nibble0 & 4) != 0 { vpdiff0 += step0 }
                if (nibble0 & 2) != 0 { vpdiff0 += (step0 >> 1) }
                if (nibble0 & 1) != 0 { vpdiff0 += (step0 >> 2) }
                predictor += ((nibble0 & 8) != 0) ? -vpdiff0 : vpdiff0
                predictor = max(-32768, min(32767, predictor))
                stepIndex = max(0, min(stepTable.count - 1, stepIndex + indexTable[nibble0]))
                outPcm[pcmIdx] = Int16(predictor)
                pcmIdx += 1

                // High nibble
                let nibble1 = (packed >> 4) & 0x0F
                let step1 = stepTable[stepIndex]
                var vpdiff1 = step1 >> 3
                if (nibble1 & 4) != 0 { vpdiff1 += step1 }
                if (nibble1 & 2) != 0 { vpdiff1 += (step1 >> 1) }
                if (nibble1 & 1) != 0 { vpdiff1 += (step1 >> 2) }
                predictor += ((nibble1 & 8) != 0) ? -vpdiff1 : vpdiff1
                predictor = max(-32768, min(32767, predictor))
                stepIndex = max(0, min(stepTable.count - 1, stepIndex + indexTable[nibble1]))
                outPcm[pcmIdx] = Int16(predictor)
                pcmIdx += 1
            }
            return sampleCount
        }
    }

    public static func applyNoiseGateAndLimiter(_ samples: inout [Int16], count: Int, gateThreshold: Int) {
        guard count > 0, samples.count >= count else { return }
        var sumSq: Int64 = 0
        for i in 0..<count {
            let s = Int64(samples[i])
            sumSq += s * s
        }
        let rms = (Double(sumSq) / Double(count)).squareRoot()
        let gateActive = rms < Double(gateThreshold)

        for i in 0..<count {
            var s = Int(samples[i])
            if gateActive {
                s >>= 2
            } else if s > 28_000 {
                s = 28_000 + ((s - 28_000) >> 2)
            } else if s < -28_000 {
                s = -28_000 + ((s + 28_000) >> 2)
            }
            samples[i] = Int16(max(-32768, min(32767, s)))
        }
    }

    public static func isVoiceActive(_ samples: [Int16], count: Int, rmsThreshold: Int) -> Bool {
        guard count > 0, samples.count >= count else { return false }
        var sumSq: Int64 = 0
        for i in 0..<count {
            let s = Int64(samples[i])
            sumSq += s * s
        }
        let rms = (Double(sumSq) / Double(count)).squareRoot()
        return rms >= Double(rmsThreshold)
    }

    public static func calculateNormalizedLevel(_ samples: [Int16], count: Int) -> Int {
        guard count > 0, samples.count >= count else { return 0 }
        var sumSq: Int64 = 0
        for i in 0..<count {
            let s = Int64(samples[i])
            sumSq += s * s
        }
        let rms = (Double(sumSq) / Double(count)).squareRoot()
        if rms < 20.0 {
            return 0
        }
        let db = 20.0 * log10(rms / 32768.0)
        let level = Int((((db + 55.0) / 55.0) * 100.0).rounded())
        return max(0, min(100, level))
    }
}
