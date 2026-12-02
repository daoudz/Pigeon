import CoreImage
import CoreImage.CIFilterBuiltins
import SwiftUI
#if canImport(PigeonCore)
import PigeonCore
#endif
#if os(iOS)
@preconcurrency import AVFoundation
import UIKit
#endif

/// Crisp vector-scaled QR Code generator using Apple `CoreImage` (`CIQRCodeGenerator`).
public enum QRCodeRenderer {
    public static func makeQRCodeCGImage(from string: String, scale: CGFloat = 10) -> CGImage? {
        guard !string.isEmpty,
              let filter = CIFilter(name: "CIQRCodeGenerator") else {
            return nil
        }
        filter.setValue(Data(string.utf8), forKey: "inputMessage")
        filter.setValue("M", forKey: "inputCorrectionLevel")

        guard let outputImage = filter.outputImage else { return nil }
        let transformed = outputImage.transformed(by: CGAffineTransform(scaleX: scale, y: scale))
        let swContext = CIContext(options: [.useSoftwareRenderer: true])
        if let cg = swContext.createCGImage(transformed, from: transformed.extent) {
            return cg
        }
        return CIContext().createCGImage(transformed, from: transformed.extent)
    }
}

public struct InviteQRCodeView: View {
    public let payload: String
    public var size: CGFloat = 156

    public init(payload: String, size: CGFloat = 156) {
        self.payload = payload
        self.size = size
    }

    public var body: some View {
        Group {
            if let cgImage = QRCodeRenderer.makeQRCodeCGImage(from: payload) {
                Image(decorative: cgImage, scale: 1.0, orientation: .up)
                    .interpolation(.none)
                    .resizable()
                    .scaledToFit()
                    .padding(10)
                    .background(Color.white)
                    .clipShape(RoundedRectangle(cornerRadius: 14, style: .continuous))
            } else {
                RoundedRectangle(cornerRadius: 14, style: .continuous)
                    .fill(PigeonTheme.surfaceElevated)
                    .overlay(
                        Image(systemName: "qrcode")
                            .font(.largeTitle)
                            .foregroundStyle(PigeonTheme.textSecondary)
                    )
            }
        }
        .frame(width: size, height: size)
        .accessibilityLabel("One-time call invite QR code")
    }
}

/// Native iOS Camera QR Scanner Sheet for scanning `pigeon://call/join?token=PGN1...` invites in person.
public struct QRScannerSheet: View {
    @Environment(\.dismiss) private var dismiss
    public let onCodeScanned: (String) -> Void
    @State private var manualFallbackInput: String = ""
    @State private var cameraAuthStatus: CameraPermissionState = .checking

    private enum CameraPermissionState: Equatable {
        case checking
        case authorized
        case denied
        case unavailable
    }

    public init(onCodeScanned: @escaping (String) -> Void) {
        self.onCodeScanned = onCodeScanned
    }

    public var body: some View {
        NavigationStack {
            ZStack {
                PigeonTheme.background.ignoresSafeArea()

                VStack(spacing: 20) {
                    #if os(iOS)
                    switch cameraAuthStatus {
                    case .checking:
                        ProgressView("Preparing Camera...")
                            .tint(PigeonTheme.emerald)
                            .frame(height: 220)
                    case .authorized:
                        CameraQRPreviewRepresentable { code in
                            PigeonTheme.notificationHaptic(isSuccess: true)
                            onCodeScanned(code)
                            dismiss()
                        }
                        .frame(maxWidth: .infinity)
                        .frame(height: 320)
                        .clipShape(RoundedRectangle(cornerRadius: 22, style: .continuous))
                        .overlay(
                            RoundedRectangle(cornerRadius: 22, style: .continuous)
                                .strokeBorder(PigeonTheme.emerald.opacity(0.6), lineWidth: 2)
                        )
                        .padding(.horizontal)
                    case .denied:
                        cameraFallbackCard(isPermissionDenied: true)
                    case .unavailable:
                        cameraFallbackCard(isPermissionDenied: false)
                    }
                    #else
                    cameraFallbackCard(isPermissionDenied: false)
                    #endif

                    #if os(iOS)
                    if cameraAuthStatus == .checking || cameraAuthStatus == .authorized {
                        Text("Point your camera at the host phone's Pigeon QR code to load the one-time encrypted call invite.")
                            .font(.subheadline)
                            .foregroundStyle(PigeonTheme.textSecondary)
                            .multilineTextAlignment(.center)
                            .padding(.horizontal, 24)
                    }
                    #endif

                    Spacer()
                }
                .padding(.top, 16)
            }
            .navigationTitle("Scan Call QR Code")
            #if os(iOS)
            .navigationBarTitleDisplayMode(.inline)
            #endif
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel") { dismiss() }
                }
            }
            .task {
                await resolveCameraPermission()
            }
        }
        .preferredColorScheme(.dark)
    }

    @MainActor
    private func resolveCameraPermission() async {
        #if os(iOS)
        guard AVCaptureDevice.default(for: .video) != nil else {
            cameraAuthStatus = .unavailable
            return
        }
        switch AVCaptureDevice.authorizationStatus(for: .video) {
        case .authorized:
            cameraAuthStatus = .authorized
        case .notDetermined:
            let granted = await AVCaptureDevice.requestAccess(for: .video)
            cameraAuthStatus = granted ? .authorized : .denied
        case .denied, .restricted:
            cameraAuthStatus = .denied
        @unknown default:
            cameraAuthStatus = .denied
        }
        #else
        cameraAuthStatus = .unavailable
        #endif
    }

    private func cameraFallbackCard(isPermissionDenied: Bool) -> some View {
        VStack(spacing: 14) {
            Image(systemName: isPermissionDenied ? "camera.badge.ellipsis" : "camera.viewfinder")
                .font(.system(size: 48))
                .foregroundStyle(isPermissionDenied ? PigeonTheme.warning : PigeonTheme.emerald)

            Text(isPermissionDenied ? "Camera Access Needed" : "Camera Not Available")
                .font(.headline)
                .foregroundStyle(PigeonTheme.textPrimary)

            Text(
                isPermissionDenied
                    ? "Enable Camera access in iOS Settings to scan QR invites, or paste the PGN1 token below:"
                    : "Paste a PGN1 token or pigeon:// link below:"
            )
            .font(.caption)
            .foregroundStyle(PigeonTheme.textSecondary)
            .multilineTextAlignment(.center)

            if isPermissionDenied {
                Button {
                    PigeonTheme.openAppSettings()
                } label: {
                    Text("Open iOS Settings")
                        .font(.caption.weight(.bold))
                        .padding(.horizontal, 16)
                        .pigeonActionSurface(
                            tint: PigeonTheme.cyanAccent,
                            height: 38,
                            cornerRadius: 10,
                            expandHorizontally: false
                        )
                }
                .buttonStyle(.plain)
            }

            HStack(spacing: 8) {
                TextField("pigeon://call/join?token=...", text: $manualFallbackInput)
                    .textFieldStyle(.plain)
                    .foregroundStyle(PigeonTheme.textPrimary)
                    .autocorrectionDisabled()
                    #if os(iOS)
                    .textInputAutocapitalization(.never)
                    #endif
                    .padding(12)
                    .background(PigeonTheme.surfaceElevated)
                    .clipShape(RoundedRectangle(cornerRadius: 10, style: .continuous))

                Button {
                    guard !manualFallbackInput.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else { return }
                    onCodeScanned(manualFallbackInput)
                    dismiss()
                } label: {
                    Text("Use")
                        .font(.subheadline.weight(.bold))
                        .foregroundStyle(.black)
                        .padding(.horizontal, 16)
                        .frame(height: 42)
                        .background(PigeonTheme.emerald)
                        .clipShape(RoundedRectangle(cornerRadius: 10, style: .continuous))
                }
                .buttonStyle(.plain)
            }
        }
        .pigeonCard()
        .padding(.horizontal)
    }
}

#if os(iOS)
private struct CameraQRPreviewRepresentable: UIViewControllerRepresentable {
    let onScanned: (String) -> Void

    func makeUIViewController(context: Context) -> ScannerViewController {
        let vc = ScannerViewController()
        vc.onScanned = onScanned
        return vc
    }

    func updateUIViewController(_ uiViewController: ScannerViewController, context: Context) {}

    final class ScannerViewController: UIViewController, AVCaptureMetadataOutputObjectsDelegate {
        var onScanned: ((String) -> Void)?
        private let sessionQueue = DispatchQueue(label: "com.pigeon.qr.camera", qos: .userInitiated)
        nonisolated(unsafe) private let captureSession = AVCaptureSession()
        private var previewLayer: AVCaptureVideoPreviewLayer?
        private var didDeliverResult = false

        override func viewDidLoad() {
            super.viewDidLoad()
            view.backgroundColor = .black

            // Prevent QR camera teardown from reconfiguring or deactivating our VoIP AVAudioSession when joining a call.
            captureSession.automaticallyConfiguresApplicationAudioSession = false

            guard let videoDevice = AVCaptureDevice.default(for: .video),
                  let videoInput = try? AVCaptureDeviceInput(device: videoDevice),
                  captureSession.canAddInput(videoInput) else {
                return
            }
            captureSession.addInput(videoInput)

            let metadataOutput = AVCaptureMetadataOutput()
            if captureSession.canAddOutput(metadataOutput) {
                captureSession.addOutput(metadataOutput)
                metadataOutput.setMetadataObjectsDelegate(self, queue: .main)
                if metadataOutput.availableMetadataObjectTypes.contains(.qr) {
                    metadataOutput.metadataObjectTypes = [.qr]
                }
            }

            let layer = AVCaptureVideoPreviewLayer(session: captureSession)
            layer.videoGravity = .resizeAspectFill
            layer.frame = view.layer.bounds
            view.layer.addSublayer(layer)
            self.previewLayer = layer

            let session = captureSession
            sessionQueue.async {
                if !session.isRunning {
                    session.startRunning()
                }
            }
        }

        override func viewDidLayoutSubviews() {
            super.viewDidLayoutSubviews()
            previewLayer?.frame = view.layer.bounds
        }

        override func viewWillDisappear(_ animated: Bool) {
            super.viewWillDisappear(animated)
            // Always serialize stopRunning() after startRunning() on sessionQueue so rapid dismissal
            // during camera hardware bring-up never races or leaves the camera indicator active.
            let session = captureSession
            sessionQueue.async {
                if session.isRunning {
                    session.stopRunning()
                }
            }
        }

        nonisolated func metadataOutput(
            _ output: AVCaptureMetadataOutput,
            didOutput metadataObjects: [AVMetadataObject],
            from connection: AVCaptureConnection
        ) {
            let scannedValue = metadataObjects
                .compactMap { ($0 as? AVMetadataMachineReadableCodeObject)?.stringValue }
                .first { !$0.isEmpty }
            guard let scannedValue else { return }

            MainActor.assumeIsolated {
                guard !self.didDeliverResult else { return }
                self.didDeliverResult = true
                let session = self.captureSession
                self.sessionQueue.async {
                    if session.isRunning {
                        session.stopRunning()
                    }
                }
                self.onScanned?(scannedValue)
            }
        }
    }
}
#endif
