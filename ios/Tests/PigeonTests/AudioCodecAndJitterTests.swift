import AVFAudio
import CoreGraphics
import Foundation
import ImageIO
import Testing
import UniformTypeIdentifiers
#if canImport(PigeonCore)
@testable import PigeonCore
#else
@testable import Pigeon
#endif

@Suite("Audio Codec, Adaptive JitterBuffer & ImageCompressor Tests")
struct AudioCodecAndJitterTests {

    @Test("IMA ADPCM 4x compression ratio (640B -> 164B) and >0.96 speech waveform correlation")
    func adpcmCompressionRatioAndWaveformFidelity() throws {
        let codec = AdpcmCodec()
        var originalPcm = [Int16](repeating: 0, count: AdpcmCodec.samplesPerFrame)

        for i in 0..<originalPcm.count {
            let t = Double(i) / Double(AdpcmCodec.sampleRateHz)
            let val = 10_000.0 * sin(2.0 * .pi * 400.0 * t)
                + 5_000.0 * sin(2.0 * .pi * 1100.0 * t)
            originalPcm[i] = Int16(val.rounded())
        }

        let compressed = try codec.encode(originalPcm)
        #expect(compressed.count == AdpcmCodec.adpcmBytesPerFrame)

        let decodedPcm = try AdpcmCodec.decode(compressed)
        #expect(decodedPcm.count == originalPcm.count)

        var dot = 0.0
        var normOrig = 0.0
        var normDec = 0.0
        for i in 16..<originalPcm.count {
            let a = Double(originalPcm[i])
            let b = Double(decodedPcm[i])
            dot += a * b
            normOrig += a * a
            normDec += b * b
        }
        let correlation = dot / (normOrig.squareRoot() * normDec.squareRoot())
        #expect(correlation > 0.96)
    }

    @Test("Noise gate attenuation, soft limiter, VAD, and normalized dB meter")
    func noiseGateLimiterAndLevelCalculation() {
        var quietNoise = (0..<AdpcmCodec.samplesPerFrame).map { i in
            Int16(i.isMultiple(of: 2) ? 40 : -40)
        }
        #expect(!AdpcmCodec.isVoiceActive(quietNoise, count: quietNoise.count, rmsThreshold: 150))
        AdpcmCodec.applyNoiseGateAndLimiter(&quietNoise, count: quietNoise.count, gateThreshold: 150)
        #expect(abs(Int(quietNoise[0])) == 10)

        let loudVoice = (0..<AdpcmCodec.samplesPerFrame).map { i in
            Int16(i.isMultiple(of: 2) ? 16_000 : -16_000)
        }
        #expect(AdpcmCodec.isVoiceActive(loudVoice, count: loudVoice.count, rmsThreshold: 150))
        let level = AdpcmCodec.calculateNormalizedLevel(loudVoice, count: loudVoice.count)
        #expect(level > 75)
    }

    @Test("JitterBuffer out-of-order reordering, duplicate rejection, PLC, and burst latency trimming")
    func jitterBufferReorderingPlcAndAdaptiveTrimming() {
        let frameLen = 320
        let jb = JitterBuffer(samplesPerFrame: frameLen, minPrebufferFrames: 2, maxQueueFrames: 5)
        var out = [Int16](repeating: 0, count: frameLen)

        // 1. Pre-buffering comfort silence with only 1 frame
        jb.pushFrame(sequenceNumber: 2, pcmSamples: [Int16](repeating: 2000, count: frameLen))
        #expect(!jb.popFrame(&out))

        // 2. Out-of-order frame 1 primes buffer [1, 2]; duplicate frame 1 ignored
        jb.pushFrame(sequenceNumber: 1, pcmSamples: [Int16](repeating: 1000, count: frameLen))
        jb.pushFrame(sequenceNumber: 1, pcmSamples: [Int16](repeating: 9999, count: frameLen))
        #expect(jb.duplicateOrLateCount == 1)

        // 3. Pop in strict sequence order
        #expect(jb.popFrame(&out))
        #expect(out[0] == 1000)
        #expect(jb.popFrame(&out))
        #expect(out[0] == 2000)

        // 4. Packet loss of seq 3 -> PLC synthesizes 50% attenuated continuation (2000 >> 1 = 1000)
        jb.pushFrame(sequenceNumber: 4, pcmSamples: [Int16](repeating: 4000, count: frameLen))
        #expect(jb.popFrame(&out))
        #expect(out[0] == 1000)
        #expect(jb.lostCount == 1)

        #expect(jb.popFrame(&out))
        #expect(out[0] == 4000)

        // 5. Adaptive burst trimming when exceeding maxQueueFrames (5)
        for seq: Int64 in 5...12 {
            jb.pushFrame(sequenceNumber: seq, pcmSamples: [Int16](repeating: Int16(seq * 100), count: frameLen))
        }
        #expect(jb.bufferedFrameCount == 5)
        #expect(jb.trimmedCount > 0)
    }

    @Test("JitterBuffer underrun re-prime resynchronizes sequence numbers cleanly")
    func jitterBufferUnderrunReprime() {
        let frameLen = 320
        let jb = JitterBuffer(samplesPerFrame: frameLen, minPrebufferFrames: 2, maxQueueFrames: 6)
        var out = [Int16](repeating: 0, count: frameLen)

        jb.pushFrame(sequenceNumber: 1, pcmSamples: [Int16](repeating: 1000, count: frameLen))
        jb.pushFrame(sequenceNumber: 2, pcmSamples: [Int16](repeating: 2000, count: frameLen))
        #expect(jb.popFrame(&out))
        #expect(jb.popFrame(&out))

        // 3 PLC frames + 4th empty pop unprimes buffer
        #expect(jb.popFrame(&out))
        #expect(jb.popFrame(&out))
        #expect(jb.popFrame(&out))
        #expect(!jb.popFrame(&out))

        // Frames 3..19 lost; frames 20 and 21 re-prime
        jb.pushFrame(sequenceNumber: 20, pcmSamples: [Int16](repeating: 20_000, count: frameLen))
        jb.pushFrame(sequenceNumber: 21, pcmSamples: [Int16](repeating: 21_000, count: frameLen))

        #expect(jb.popFrame(&out))
        #expect(out[0] == 20_000)
        #expect(jb.popFrame(&out))
        #expect(out[0] == 21_000)
        #expect(jb.lostCount == 17)
    }

    @Test("ImageCompressor downsamples high-resolution images to <=1024px JPEG and validates bounds")
    func imageCompressorDownsamplingAndBounds() throws {
        // Panorama & invalid dimension checks
        #expect(ImageCompressor.calculateInSampleSize(rawWidth: 1080, rawHeight: 8000, reqWidth: 1024, reqHeight: 1024) >= 4)
        #expect(ImageCompressor.calculateInSampleSize(rawWidth: 8000, rawHeight: 1080, reqWidth: 1024, reqHeight: 1024) >= 4)
        #expect(ImageCompressor.calculateInSampleSize(rawWidth: 0, rawHeight: 0, reqWidth: 1024, reqHeight: 1024) == 1)
        #expect(ImageCompressor.calculateInSampleSize(rawWidth: 2000, rawHeight: 2000, reqWidth: 0, reqHeight: -5) == 1)

        // Real 2200x1400 PNG -> downsampled JPEG <= 1024px
        let width = 2200
        let height = 1400
        let colorSpace = CGColorSpaceCreateDeviceRGB()
        let ctx = try #require(CGContext(
            data: nil,
            width: width,
            height: height,
            bitsPerComponent: 8,
            bytesPerRow: width * 4,
            space: colorSpace,
            bitmapInfo: CGImageAlphaInfo.noneSkipLast.rawValue
        ))
        ctx.setFillColor(red: 0.1, green: 0.7, blue: 0.4, alpha: 1.0)
        ctx.fill(CGRect(x: 0, y: 0, width: width, height: height))
        let cgImg = try #require(ctx.makeImage())

        let pngData = NSMutableData()
        let dest = try #require(CGImageDestinationCreateWithData(pngData as CFMutableData, UTType.png.identifier as CFString, 1, nil))
        CGImageDestinationAddImage(dest, cgImg, nil)
        #expect(CGImageDestinationFinalize(dest))

        let compressedJpeg = try ImageCompressor.compressDataToJpeg(pngData as Data)
        #expect(!compressedJpeg.isEmpty)
        #expect(compressedJpeg.count <= ImageCompressor.maxImageBytes)

        let verifySrc = try #require(CGImageSourceCreateWithData(compressedJpeg as CFData, nil))
        let verifyImg = try #require(CGImageSourceCreateImageAtIndex(verifySrc, 0, nil))
        #expect(verifyImg.width <= ImageCompressor.maxDimensionPx)
        #expect(verifyImg.height <= ImageCompressor.maxDimensionPx)

        #expect(throws: ImageCompressorError.emptyImageData) {
            _ = try ImageCompressor.compressDataToJpeg(Data())
        }
        #expect(throws: ImageCompressorError.invalidImageSource) {
            _ = try ImageCompressor.compressDataToJpeg(Data([0x01, 0x02, 0x03, 0x04]))
        }
    }

    @Test("AudioEngine 48 kHz Float32 hardware buffer resampling -> 16 kHz PCM16 -> ADPCM -> JitterBuffer roundtrip")
    func audioEngine48kHzFloatResamplingAndPipelineRoundtrip() throws {
        final class TestAudioCollector: AudioEngineDelegate, @unchecked Sendable {
            private let lock = NSLock()
            var encodedFrames: [Data] = []
            var levelEvents: [(Int, Int)] = []

            func audioEngineDidEncodeFrame(_ adpcmFrame: Data) {
                lock.lock()
                encodedFrames.append(adpcmFrame)
                lock.unlock()
            }

            func audioEngineDidUpdateLevels(micLevel: Int, speakerLevel: Int) {
                lock.lock()
                levelEvents.append((micLevel, speakerLevel))
                lock.unlock()
            }

            func audioEngineDidEncounterError(_ message: String) {}
        }

        let hwFormat = try #require(AVAudioFormat(
            commonFormat: .pcmFormatFloat32,
            sampleRate: 48_000,
            channels: 1,
            interleaved: false
        ))
        let targetFormat = try #require(AVAudioFormat(
            commonFormat: .pcmFormatInt16,
            sampleRate: Double(AdpcmCodec.sampleRateHz),
            channels: 1,
            interleaved: true
        ))
        let converter = try #require(AVAudioConverter(from: hwFormat, to: targetFormat))

        let collector = TestAudioCollector()
        let senderEngine = AudioEngine(allowHardwareAudio: false, isManagedByCallKit: true, delegate: collector)
        let receiverEngine = AudioEngine(allowHardwareAudio: false, isManagedByCallKit: true)
        senderEngine.start()
        receiverEngine.start()
        defer {
            senderEngine.stop()
            receiverEngine.stop()
        }

        // Feed 6 consecutive 1024-sample 48 kHz Float32 buffers (~128 ms -> >= 6 frames of 20 ms @ 16 kHz)
        var phase = 0.0
        for _ in 0..<6 {
            let buf = try #require(AVAudioPCMBuffer(pcmFormat: hwFormat, frameCapacity: 1024))
            buf.frameLength = 1024
            let ch0 = try #require(buf.floatChannelData?[0])
            for i in 0..<1024 {
                ch0[i] = Float(0.45 * sin(phase))
                phase += (2.0 * .pi * 440.0) / 48_000.0
            }

            let pcm16 = AudioEngine.convertInputBufferToPcm16(buf, converter: converter, targetFormat: targetFormat)
            #expect(!pcm16.isEmpty)
            pcm16.withUnsafeBufferPointer { ptr in
                if let base = ptr.baseAddress {
                    senderEngine.processCapturedPcmSamples(base, count: ptr.count)
                }
            }
        }

        #expect(collector.encodedFrames.count >= 5)
        #expect(!collector.levelEvents.isEmpty)

        for (idx, frame) in collector.encodedFrames.enumerated() {
            #expect(frame.count == AdpcmCodec.adpcmBytesPerFrame)
            receiverEngine.onInboundAdpcmFrame(sequenceNumber: Int64(idx + 1), adpcmData: frame)
        }

        var playedOut = [Int16](repeating: 0, count: AdpcmCodec.samplesPerFrame)
        #expect(receiverEngine.jitterBuffer.popFrame(&playedOut))
        #expect(AdpcmCodec.isVoiceActive(playedOut, count: playedOut.count, rmsThreshold: 500))

        // Verify mute suppresses outbound encoding and resets mic level to 0
        let countBeforeMute = collector.encodedFrames.count
        senderEngine.setMuted(true)
        let silenceChunk = [Int16](repeating: 8000, count: 640)
        silenceChunk.withUnsafeBufferPointer { ptr in
            if let base = ptr.baseAddress {
                senderEngine.processCapturedPcmSamples(base, count: ptr.count)
            }
        }
        #expect(collector.encodedFrames.count == countBeforeMute)

        // Verify 2-channel stereo 48 kHz Float32 input downmixes both channels cleanly into 16 kHz mono Int16
        let stereoFormat = try #require(AVAudioFormat(
            commonFormat: .pcmFormatFloat32,
            sampleRate: 48_000,
            channels: 2,
            interleaved: false
        ))
        let stereoConverter = try #require(AVAudioConverter(from: stereoFormat, to: targetFormat))
        stereoConverter.downmix = true
        let stereoBuf = try #require(AVAudioPCMBuffer(pcmFormat: stereoFormat, frameCapacity: 960))
        stereoBuf.frameLength = 960
        let leftPtr = try #require(stereoBuf.floatChannelData?[0])
        let rightPtr = try #require(stereoBuf.floatChannelData?[1])
        for i in 0..<960 {
            leftPtr[i] = 0.0
            rightPtr[i] = Float(0.6 * sin((2.0 * .pi * 440.0 * Double(i)) / 48_000.0))
        }
        let downmixedMono = AudioEngine.convertInputBufferToPcm16(
            stereoBuf,
            converter: stereoConverter,
            targetFormat: targetFormat
        )
        #expect(!downmixedMono.isEmpty)
        #expect(AdpcmCodec.isVoiceActive(downmixedMono, count: downmixedMono.count, rmsThreshold: 500))
    }

    @Test("AudioEngine external route change notifications sync speakerphone state without duplicate callbacks")
    func audioEngineExternalRouteChangeSync() {
        final class RouteObserverDelegate: AudioEngineDelegate, @unchecked Sendable {
            private let lock = NSLock()
            var routeEvents: [Bool] = []

            func audioEngineDidEncodeFrame(_ adpcmFrame: Data) {}
            func audioEngineDidUpdateLevels(micLevel: Int, speakerLevel: Int) {}
            func audioEngineDidEncounterError(_ message: String) {}
            func audioEngineDidChangeSpeakerRoute(_ isSpeakerOn: Bool) {
                lock.lock()
                routeEvents.append(isSpeakerOn)
                lock.unlock()
            }
        }

        let routeDelegate = RouteObserverDelegate()
        let engine = AudioEngine(allowHardwareAudio: false, isManagedByCallKit: true, delegate: routeDelegate)
        engine.start()
        defer { engine.stop() }

        #expect(!engine.isSpeakerphoneOn)

        // Control Center / CallKit switches output route to built-in Speaker
        engine.handleExternalRouteChange(isBuiltInSpeaker: true)
        #expect(engine.isSpeakerphoneOn)
        #expect(routeDelegate.routeEvents == [true])

        // Duplicate notification with unchanged route must NOT emit redundant callback
        engine.handleExternalRouteChange(isBuiltInSpeaker: true)
        #expect(routeDelegate.routeEvents == [true])

        // AirPods / Bluetooth HFP connects -> external route switches away from built-in Speaker
        engine.handleExternalRouteChange(isBuiltInSpeaker: false)
        #expect(!engine.isSpeakerphoneOn)
        #expect(routeDelegate.routeEvents == [true, false])
    }

    @Test("AudioEngine CallKit session activation ownership & CXStartCallAction failure fallback")
    func audioEngineCallKitActivationOwnershipAndStartFailureFallback() {
        let managedEngine = AudioEngine(allowHardwareAudio: false, isManagedByCallKit: true)
        managedEngine.start()
        defer { managedEngine.stop() }

        // While CallKit owns the call and didActivate has not yet fired, engine defers session activation to CallKit
        #expect(managedEngine.isWaitingForCallKitActivation)

        // Once CallKit delivers provider(_:didActivate:), engine marks CallKit session active
        managedEngine.handleCallKitAudioSessionActivated()
        #expect(!managedEngine.isWaitingForCallKitActivation)

        // Deactivation returns ownership to waiting state until next activation or fallback
        managedEngine.handleCallKitAudioSessionDeactivated()
        #expect(managedEngine.isWaitingForCallKitActivation)

        // If CXStartCallAction fails, handleCallKitStartFailed switches to standalone session activation fallback
        managedEngine.handleCallKitStartFailed()
        #expect(!managedEngine.isWaitingForCallKitActivation)
    }

    @Test("iPhone Pro multi-mic VoiceProcessingIO DiscreteInOrder & Unknown (2..5ch) layouts preserve voice without zeroing or reference echo bleed")
    func multiChannelVoiceProcessingDiscreteAndUnknownLayouts() throws {
        let targetFormat = try #require(AVAudioFormat(
            commonFormat: .pcmFormatInt16,
            sampleRate: Double(AdpcmCodec.sampleRateHz),
            channels: 1,
            interleaved: true
        ))

        // 1. DiscreteInOrder & Unknown 2ch, 3ch, 4ch (iPhone 17 Pro 4-mic array), and 5ch layouts:
        //    Previously AVAudioConverter(downmix: true) output all-zero samples on every single one of these layouts!
        for baseTag in [kAudioChannelLayoutTag_DiscreteInOrder, kAudioChannelLayoutTag_Unknown] {
            for channels: UInt32 in [2, 3, 4, 5] {
                let layout = try #require(AVAudioChannelLayout(layoutTag: baseTag | channels))
                let vpioFormat = AVAudioFormat(
                    commonFormat: .pcmFormatFloat32,
                    sampleRate: 48_000,
                    interleaved: false,
                    channelLayout: layout
                )
                let buf = try #require(AVAudioPCMBuffer(pcmFormat: vpioFormat, frameCapacity: 960))
                buf.frameLength = 960
                let chData = try #require(buf.floatChannelData)

                for i in 0..<960 {
                    // Channel 0: clean 440 Hz voice signal (0.5 amplitude)
                    chData[0][i] = Float(0.5 * sin((2.0 * .pi * 440.0 * Double(i)) / 48_000.0))
                    // Auxiliary channels 1..<N: inverted reference signal that would cancel channel 0 if mistakenly summed!
                    for aux in 1..<Int(channels) {
                        chData[aux][i] = -chData[0][i]
                    }
                }

                // Even if caller passes a legacy converter with downmix = true, convertInputBufferToPcm16 must NOT output zeros
                let legacyConverter = try #require(AVAudioConverter(from: vpioFormat, to: targetFormat))
                legacyConverter.downmix = true

                let converted = AudioEngine.convertInputBufferToPcm16(
                    buf,
                    converter: legacyConverter,
                    targetFormat: targetFormat
                )
                #expect(converted.count >= 300)
                #expect(AdpcmCodec.isVoiceActive(converted, count: converted.count, rmsThreshold: 6_000))
            }
        }

        // 2. External USB-C multi-channel discrete interface where Channel 0 is dead (0.0) and XLR mic is on Channel 1
        let usbLayout = try #require(AVAudioChannelLayout(layoutTag: kAudioChannelLayoutTag_DiscreteInOrder | 4))
        let usbFormat = AVAudioFormat(
            commonFormat: .pcmFormatFloat32,
            sampleRate: 48_000,
            interleaved: false,
            channelLayout: usbLayout
        )
        let usbBuf = try #require(AVAudioPCMBuffer(pcmFormat: usbFormat, frameCapacity: 960))
        usbBuf.frameLength = 960
        let usbCh = try #require(usbBuf.floatChannelData)
        for i in 0..<960 {
            usbCh[0][i] = 0.0
            usbCh[1][i] = Float(0.45 * sin((2.0 * .pi * 520.0 * Double(i)) / 48_000.0))
            usbCh[2][i] = 0.0
            usbCh[3][i] = 0.0
        }
        let usbConverted = AudioEngine.convertInputBufferToPcm16(usbBuf, targetFormat: targetFormat)
        #expect(AdpcmCodec.isVoiceActive(usbConverted, count: usbConverted.count, rmsThreshold: 5_000))

        // 3. Direct 16 kHz Int16 interleaved fast-path, 24 kHz HFP wideband, NaN sanitization, and empty buffer boundary
        let emptyBuf = try #require(AVAudioPCMBuffer(pcmFormat: usbFormat, frameCapacity: 64))
        emptyBuf.frameLength = 0
        #expect(AudioEngine.convertInputBufferToPcm16(emptyBuf, targetFormat: targetFormat).isEmpty)

        let direct16kInt16Fmt = try #require(AVAudioFormat(
            commonFormat: .pcmFormatInt16,
            sampleRate: 16_000,
            channels: 1,
            interleaved: true
        ))
        let directBuf = try #require(AVAudioPCMBuffer(pcmFormat: direct16kInt16Fmt, frameCapacity: 320))
        directBuf.frameLength = 320
        let i16Ptr = try #require(directBuf.int16ChannelData?[0])
        for i in 0..<320 {
            i16Ptr[i] = Int16(12_000.0 * sin((2.0 * .pi * 400.0 * Double(i)) / 16_000.0))
        }
        let directOut = AudioEngine.convertInputBufferToPcm16(directBuf, targetFormat: targetFormat)
        #expect(directOut.count == 320)
        #expect(AdpcmCodec.isVoiceActive(directOut, count: directOut.count, rmsThreshold: 7_000))

        let nanFmt = try #require(AVAudioFormat(standardFormatWithSampleRate: 24_000, channels: 1))
        let nanBuf = try #require(AVAudioPCMBuffer(pcmFormat: nanFmt, frameCapacity: 480))
        nanBuf.frameLength = 480
        let nanPtr = try #require(nanBuf.floatChannelData?[0])
        nanPtr[0] = .nan
        nanPtr[1] = .infinity
        for i in 2..<480 {
            nanPtr[i] = Float(0.4 * sin((2.0 * .pi * 440.0 * Double(i)) / 24_000.0))
        }
        let sanitizedOut = AudioEngine.convertInputBufferToPcm16(nanBuf, targetFormat: targetFormat)
        #expect(!sanitizedOut.isEmpty)
        #expect(AdpcmCodec.isVoiceActive(sanitizedOut, count: sanitizedOut.count, rmsThreshold: 4_000))
    }

    @Test("AVAudioEngine full-duplex pull graph actively captures 4-channel DiscreteInOrder mic via muted sink with zero speaker bleed")
    func avAudioEngineFullDuplexPullGraphCapturesDiscreteMicWithoutSidetone() throws {
        final class EncodedCollector: AudioEngineDelegate, @unchecked Sendable {
            private let lock = NSLock()
            var frames: [Data] = []
            func audioEngineDidEncodeFrame(_ adpcmFrame: Data) {
                lock.lock()
                frames.append(adpcmFrame)
                lock.unlock()
            }
            func audioEngineDidUpdateLevels(micLevel: Int, speakerLevel: Int) {}
            func audioEngineDidEncounterError(_ message: String) {}
        }

        let collector = EncodedCollector()
        let pigeonAudio = AudioEngine(allowHardwareAudio: false, isManagedByCallKit: true, delegate: collector)
        pigeonAudio.start()
        defer { pigeonAudio.stop() }

        let targetFormat = try #require(AVAudioFormat(
            commonFormat: .pcmFormatInt16,
            sampleRate: Double(AdpcmCodec.sampleRateHz),
            channels: 1,
            interleaved: true
        ))
        let renderOutFormat = try #require(AVAudioFormat(standardFormatWithSampleRate: 48_000, channels: 1))
        let playFormat = try #require(AVAudioFormat(standardFormatWithSampleRate: 16_000, channels: 1))
        let layout4 = try #require(AVAudioChannelLayout(layoutTag: kAudioChannelLayoutTag_DiscreteInOrder | 4))
        let micFormat4 = AVAudioFormat(
            commonFormat: .pcmFormatFloat32,
            sampleRate: 48_000,
            interleaved: false,
            channelLayout: layout4
        )

        let engine = AVAudioEngine()
        try engine.enableManualRenderingMode(.realtime, format: renderOutFormat, maximumFrameCount: 512)

        var micPhase = 0.0
        let simulatedMic4Ch = AVAudioSourceNode(format: micFormat4) { _, _, frames, abl -> OSStatus in
            let ptrs = UnsafeMutableAudioBufferListPointer(abl)
            for idx in 0..<Int(frames) {
                let sample = Float(0.55 * sin(micPhase))
                micPhase += (2.0 * .pi * 440.0) / 48_000.0
                ptrs[0].mData?.assumingMemoryBound(to: Float.self)[idx] = sample
                for c in 1..<ptrs.count {
                    ptrs[c].mData?.assumingMemoryBound(to: Float.self)[idx] = 0.0
                }
            }
            return noErr
        }
        let simulatedPeerPlayback = AVAudioSourceNode(format: playFormat) { _, _, frames, abl -> OSStatus in
            let ptr = UnsafeMutableAudioBufferListPointer(abl)[0].mData!.assumingMemoryBound(to: Float.self)
            for i in 0..<Int(frames) { ptr[i] = 0.25 }
            return noErr
        }

        let micSink = AVAudioMixerNode()
        engine.attach(simulatedPeerPlayback)
        engine.attach(simulatedMic4Ch)
        engine.attach(micSink)
        engine.connect(simulatedPeerPlayback, to: engine.mainMixerNode, format: playFormat)
        engine.connect(simulatedMic4Ch, to: micSink, format: nil)
        engine.connect(micSink, to: engine.mainMixerNode, format: nil)
        micSink.outputVolume = 0.0

        let mono48kFmt = try #require(AVAudioFormat(standardFormatWithSampleRate: 48_000, channels: 1))
        let monoConverter = try #require(AVAudioConverter(from: mono48kFmt, to: targetFormat))

        simulatedMic4Ch.installTap(onBus: 0, bufferSize: 512, format: nil) { buffer, _ in
            let pcm16 = AudioEngine.convertInputBufferToPcm16(
                buffer,
                converter: monoConverter,
                targetFormat: targetFormat
            )
            pcm16.withUnsafeBufferPointer { ptr in
                if let base = ptr.baseAddress {
                    pigeonAudio.processCapturedPcmSamples(base, count: ptr.count)
                }
            }
        }

        try engine.start()
        let outBuf = try #require(AVAudioPCMBuffer(pcmFormat: engine.manualRenderingFormat, frameCapacity: 512))
        let renderBlock = engine.manualRenderingBlock
        for _ in 0..<30 {
            outBuf.frameLength = 512
            var outErr: OSStatus = 0
            _ = renderBlock(512, outBuf.mutableAudioBufferList, &outErr)
            RunLoop.current.run(until: Date(timeIntervalSinceNow: 0.008))
        }
        simulatedMic4Ch.removeTap(onBus: 0)
        engine.stop()

        // 1. Mic tap was actively pulled and encoded real non-silent ADPCM voice packets!
        #expect(collector.frames.count >= 4)
        let decodedFirst = try AdpcmCodec.decode(collector.frames[1])
        #expect(AdpcmCodec.isVoiceActive(decodedFirst, count: decodedFirst.count, rmsThreshold: 4_000))

        // 2. Rendered speaker output contains ONLY peer playback (~0.25) with zero local mic sidetone bleed!
        let speakerSample = try #require(outBuf.floatChannelData?[0][32])
        #expect(abs(speakerSample - 0.25) < 0.02)
    }

    @Test("Stripped channelLayout (tapTag == 0x0) out-of-phase 2ch & Stereo AVAudioEngine Discrete/Unknown 2..4ch never cancel to zero")
    func strippedLayoutOutOfPhase2ChAndStereoEngineGraphPreserveVoice() throws {
        let targetFormat = try #require(AVAudioFormat(
            commonFormat: .pcmFormatInt16,
            sampleRate: Double(AdpcmCodec.sampleRateHz),
            channels: 1,
            interleaved: true
        ))

        // 1. Exact reproduction of CoreAudio tap stripping channelLayout (layoutTag == nil) on a 2ch DiscreteInOrder
        //    buffer where ch1 carries an inverted reference (-ch0): previously averaged 0.5*(+0.5 + -0.5) == 0.0!
        let strippedFmt = try #require(AVAudioFormat(
            commonFormat: .pcmFormatFloat32,
            sampleRate: 48_000,
            channels: 2,
            interleaved: false
        ))
        #expect(strippedFmt.channelLayout == nil)
        let strippedBuf = try #require(AVAudioPCMBuffer(pcmFormat: strippedFmt, frameCapacity: 960))
        strippedBuf.frameLength = 960
        let c0 = try #require(strippedBuf.floatChannelData?[0])
        let c1 = try #require(strippedBuf.floatChannelData?[1])
        for i in 0..<960 {
            let v = Float(0.5 * sin((2.0 * .pi * 440.0 * Double(i)) / 48_000.0))
            c0[i] = v
            c1[i] = -v
        }
        let preserved = AudioEngine.convertInputBufferToPcm16(strippedBuf, targetFormat: targetFormat)
        #expect(preserved.count >= 300)
        #expect(AdpcmCodec.isVoiceActive(preserved, count: preserved.count, rmsThreshold: 6_000))

        // 2. Live 2-channel Stereo AVAudioEngine graph with 2ch, 3ch, and 4ch DiscreteInOrder & Unknown sources
        //    carrying inverted (-sample) reference on ALL auxiliary channels 1..<N: must NEVER cancel to silence!
        let stereoOutFmt = try #require(AVAudioFormat(standardFormatWithSampleRate: 48_000, channels: 2))
        for tag in [kAudioChannelLayoutTag_DiscreteInOrder, kAudioChannelLayoutTag_Unknown] {
            for ch: UInt32 in [2, 3, 4] {
                let engine = AVAudioEngine()
                try engine.enableManualRenderingMode(.realtime, format: stereoOutFmt, maximumFrameCount: 512)
                let layout = try #require(AVAudioChannelLayout(layoutTag: tag | ch))
                let micFmt = AVAudioFormat(
                    commonFormat: .pcmFormatFloat32,
                    sampleRate: 48_000,
                    interleaved: false,
                    channelLayout: layout
                )
                var phase = 0.0
                let micNode = AVAudioSourceNode(format: micFmt) { _, _, frames, abl -> OSStatus in
                    let ptrs = UnsafeMutableAudioBufferListPointer(abl)
                    for idx in 0..<Int(frames) {
                        let s = Float(0.5 * sin(phase))
                        phase += (2.0 * .pi * 440.0) / 48_000.0
                        ptrs[0].mData?.assumingMemoryBound(to: Float.self)[idx] = s
                        for aux in 1..<ptrs.count {
                            ptrs[aux].mData?.assumingMemoryBound(to: Float.self)[idx] = -s
                        }
                    }
                    return noErr
                }
                let sink = AVAudioMixerNode()
                engine.attach(micNode)
                engine.attach(sink)
                engine.connect(micNode, to: sink, format: micFmt)
                engine.connect(sink, to: engine.mainMixerNode, format: stereoOutFmt)
                sink.outputVolume = 0.0

                let capturedPcm = SendableBox<[Int16]>([])
                micNode.installTap(onBus: 0, bufferSize: 512, format: micFmt) { buf, _ in
                    let out = AudioEngine.convertInputBufferToPcm16(buf, targetFormat: targetFormat)
                    if !out.isEmpty {
                        var cur = capturedPcm.value ?? []
                        cur.append(contentsOf: out)
                        capturedPcm.value = cur
                    }
                }
                try engine.start()
                let renderBuf = try #require(AVAudioPCMBuffer(pcmFormat: engine.manualRenderingFormat, frameCapacity: 512))
                let rb = engine.manualRenderingBlock
                for _ in 0..<18 {
                    renderBuf.frameLength = 512
                    var err: OSStatus = 0
                    _ = rb(512, renderBuf.mutableAudioBufferList, &err)
                    RunLoop.current.run(until: Date(timeIntervalSinceNow: 0.005))
                }
                micNode.removeTap(onBus: 0)
                engine.stop()

                let samples = capturedPcm.value ?? []
                #expect(samples.count >= 640)
                #expect(AdpcmCodec.isVoiceActive(samples, count: samples.count, rmsThreshold: 5_000))
            }
        }
    }

    @Test("CoreAudio VoiceProcessingIO ring buffer, mono Int16 resampler, zero-alloc playout interpolator, and all-zero silence watchdog")
    func coreAudioRingBufferPlayoutResamplerAndAllZeroWatchdog() throws {
        let targetFormat = try #require(AVAudioFormat(
            commonFormat: .pcmFormatInt16,
            sampleRate: Double(AdpcmCodec.sampleRateHz),
            channels: 1,
            interleaved: true
        ))

        // 1. RealtimeCaptureRingBuffer wrap-around, overflow trimming, and non-zero sample accounting
        let ring = RealtimeCaptureRingBuffer(capacity: 1024)
        let silentChunk = [Int16](repeating: 0, count: 480)
        silentChunk.withUnsafeBufferPointer { ptr in
            ring.write(ptr.baseAddress!, count: ptr.count)
        }
        var drainBuf = [Int16](repeating: 0, count: 256)
        let silentDrain = ring.drain(into: &drainBuf)
        #expect(silentDrain.count == 480)
        #expect(silentDrain.callbacks == 1)
        #expect(silentDrain.nonZeroSamples == 0)

        // Write 900 + 500 samples into 1024-sample ring -> wraps cleanly and retains latest 1024 samples
        let waveA = (0..<900).map { Int16(1000 + ($0 % 500)) }
        let waveB = (0..<500).map { Int16(5000 + $0) }
        waveA.withUnsafeBufferPointer { ring.write($0.baseAddress!, count: $0.count) }
        waveB.withUnsafeBufferPointer { ring.write($0.baseAddress!, count: $0.count) }
        let wrappedDrain = ring.drain(into: &drainBuf)
        #expect(wrappedDrain.count == 1024)
        #expect(wrappedDrain.callbacks == 3)
        #expect(wrappedDrain.nonZeroSamples == 1400)
        #expect(drainBuf[wrappedDrain.count - 1] == 5499)

        // 2. convertMonoPcm16 from 48 kHz, 24 kHz, and 16 kHz mono Int16 -> 16 kHz mono Int16
        for rate in [48_000.0, 24_000.0, 16_000.0] {
            let frameLen = Int(rate * 0.04) // 40 ms
            let src = (0..<frameLen).map { i in
                Int16((14_000.0 * sin((2.0 * .pi * 440.0 * Double(i)) / rate)).rounded())
            }
            let resampled = src.withUnsafeBufferPointer { ptr in
                AudioEngine.convertMonoPcm16(
                    ptr.baseAddress!,
                    count: ptr.count,
                    inputSampleRate: rate,
                    targetFormat: targetFormat
                )
            }
            #expect(resampled.count >= 600)
            #expect(AdpcmCodec.isVoiceActive(resampled, count: resampled.count, rmsThreshold: 6_000))
        }

        // 3. Zero-allocation renderPlayoutPcm16 at 16 kHz, 24 kHz, and 48 kHz + silence detection
        let jb = JitterBuffer(samplesPerFrame: AdpcmCodec.samplesPerFrame, minPrebufferFrames: 2, maxQueueFrames: 10)
        var state = PlayoutResamplerState()
        let scratchPtr = UnsafeMutablePointer<Int16>.allocate(capacity: AdpcmCodec.samplesPerFrame)
        let outPtr = UnsafeMutablePointer<Int16>.allocate(capacity: 960)
        defer {
            scratchPtr.deallocate()
            outPtr.deallocate()
        }

        // Empty jitter buffer -> isAllSilence == true
        let emptyRender = AudioEngine.renderPlayoutPcm16(
            into: outPtr,
            frameCount: 960,
            outputSampleRate: 48_000,
            jitterBuffer: jb,
            frameScratchPtr: scratchPtr,
            state: &state
        )
        #expect(emptyRender.isAllSilence)

        // Push 5 frames of 440 Hz tone @ 16 kHz and render at 48 kHz (960 frames = 20 ms)
        for seq: Int64 in 1...5 {
            let tone = (0..<AdpcmCodec.samplesPerFrame).map { i in
                Int16((12_000.0 * sin((2.0 * .pi * 440.0 * Double(i)) / 16_000.0)).rounded())
            }
            jb.pushFrame(sequenceNumber: seq, pcmSamples: tone)
        }
        var gotLevel: Int?
        for _ in 0..<4 {
            let res = AudioEngine.renderPlayoutPcm16(
                into: outPtr,
                frameCount: 960,
                outputSampleRate: 48_000,
                jitterBuffer: jb,
                frameScratchPtr: scratchPtr,
                state: &state
            )
            #expect(!res.isAllSilence)
            if let lvl = res.emittedLevel { gotLevel = lvl }
        }
        let renderedSlice = Array(UnsafeBufferPointer(start: outPtr, count: 960))
        #expect(AdpcmCodec.isVoiceActive(renderedSlice, count: renderedSlice.count, rmsThreshold: 5_000))
        #expect((gotLevel ?? 0) > 60)

        // 4. All-zero silence & stall watchdog decision matrix:
        //    - Callbacks > 0 with nonZeroSamples == 0 while unmuted MUST trigger retry -> fallbackToRemoteIO!
        #expect(
            AudioEngine.evaluateCaptureWatchdogDecision(
                hasMicPermission: true,
                isMuted: false,
                unitRunning: true,
                callbacks: 25,
                nonZeroSamples: 0,
                priorRetries: 0
            ) == .retryVoiceProcessing
        )
        #expect(
            AudioEngine.evaluateCaptureWatchdogDecision(
                hasMicPermission: true,
                isMuted: false,
                unitRunning: true,
                callbacks: 25,
                nonZeroSamples: 0,
                priorRetries: 1
            ) == .fallbackToRemoteIO
        )
        //    - Legitimately muted user with nonZeroSamples == 0 MUST NOT false-trigger recovery!
        #expect(
            AudioEngine.evaluateCaptureWatchdogDecision(
                hasMicPermission: true,
                isMuted: true,
                unitRunning: true,
                callbacks: 25,
                nonZeroSamples: 0,
                priorRetries: 0
            ) == .healthy
        )
        //    - Healthy capture with non-zero ADC samples stays .healthy
        #expect(
            AudioEngine.evaluateCaptureWatchdogDecision(
                hasMicPermission: true,
                isMuted: false,
                unitRunning: true,
                callbacks: 25,
                nonZeroSamples: 120,
                priorRetries: 0
            ) == .healthy
        )
    }
}
