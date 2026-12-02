<div align="center">

# Pigeon — Serverless P2P Encrypted Voice Calls, Text Chat & Photo Sharing (Android & iOS)

**Direct peer-to-peer (P2P) end-to-end encrypted VoIP voice calls, real-time text chat, and verified photo sharing between Android and iOS devices over Wi-Fi LAN, 4G/5G mobile networks, and the Internet — with zero custom servers.**

[![Release v0.1](https://img.shields.io/github/v/release/daoudz/Pigeon?include_prereleases&label=Android%20Release&color=00E676)](https://github.com/daoudz/Pigeon/releases/tag/v0.1)
[![iOS CI](https://github.com/daoudz/Pigeon/actions/workflows/ios.yml/badge.svg)](https://github.com/daoudz/Pigeon/actions/workflows/ios.yml)
[![Android](https://img.shields.io/badge/Android-8.0%2B%20(API%2026--34)-3DDC84?logo=android&logoColor=white)](https://github.com/daoudz/Pigeon/releases/tag/v0.1)
[![iOS](https://img.shields.io/badge/iOS-17.0%2B%20(Swift%20%26%20SwiftUI)-000000?logo=apple&logoColor=white)](#ios-native-swift--swiftui)
[![Interop](https://img.shields.io/badge/Cross--Platform-Android%20%E2%86%94%20iOS%20Wire%20Compatible-29B6F6)](#cross-platform-interoperability-android--ios)
[![Encryption](https://img.shields.io/badge/E2EE-ECDH%20P--256%20%2B%20AES--256--GCM-00B0FF)](#security--end-to-end-encryption)
[![License: GPL v3](https://img.shields.io/badge/License-GPLv3-blue.svg)](LICENSE)

[**Download Android APK (v0.1)**](https://github.com/daoudz/Pigeon/releases/tag/v0.1) · [**iOS App (`ios/`)**](#ios-native-swift--swiftui) · [**Screenshots**](#screenshots) · [**How It Works**](#how-it-works-lan--4g5g-internet-architecture) · [**Security Model**](#security--end-to-end-encryption) · [**Build from Source**](#building-from-source--running-tests)

</div>

---

## Overview

**Pigeon** is a native, high-performance **serverless voice communication app for Android and iOS** with **zero third-party dependencies** on iOS and pure Java on Android. Instead of relying on a centralized VoIP backend or user accounts, **any Android phone or iPhone acts as the call host (server)** and generates a cryptographically signed **one-time call link** (`pigeon://call/join?token=...`), compact token (`PGN1...`), or scannable **QR Code** (iOS) that the invited peer taps, pastes, or scans to join an exclusive, end-to-end encrypted 1-on-1 session.

Because both clients implement the exact same v1 binary wire protocol, **Android ↔ Android**, **iPhone ↔ iPhone**, and **Android ↔ iPhone** calls interoperate seamlessly across **local Wi-Fi / hotspot LANs** and **4G/5G Carrier-Grade NAT (CGNAT)** using a 4-layer zero-server traversal stack (RFC 5389 STUN, Global Unicast IPv6, blinded AES-256-GCM rendezvous, and simultaneous UDP hole punching with automatic batched fallback).

---

## Platforms in This Repository

| Platform | Directory | Stack | Minimum OS | Distribution |
| :--- | :--- | :--- | :--- | :--- |
| **Android** | Repository root (`app/`) | Pure Java 17 (`minSdk 26`, `targetSdk 34`) | Android 8.0+ | [**Download `Pigeon-v0.1-release.apk`**](https://github.com/daoudz/Pigeon/releases/tag/v0.1) |
| **iOS** | [`ios/`](ios/) ([iOS README](ios/README.md)) | Native Swift 5.10/6 + SwiftUI, CryptoKit, CoreAudio/AVFAudio, CallKit, Network | iOS 17.0+ | Build & install via Xcode (see [iOS Installation](#option-2-install-on-ios-iphone--ipad)) |

---

## Screenshots

| Main Dashboard (Host & Join) | Contact Picker & Lock | Host Call Room & One-Time Link | Cryptographic Call Security |
| :---: | :---: | :---: | :---: |
| ![Pigeon Android Main Dashboard — Host Encrypted Call Server and Join via One-Time Token](docs/screenshots/01-main-dashboard.png) | ![Pigeon Android Contact Picker — Choose Contact to Call and Lock Invite](docs/screenshots/02-choose-contact.png) | ![Pigeon Android Call Screen — One-Time Join Link, Icon Mute Button, Live Audio Meters, and Encrypted Chat](docs/screenshots/03-call-host-invite.png) | ![Pigeon Android Cryptographic Call Security Dialog — ECDH P-256, HKDF-SHA256, AES-256-GCM, and Safety Number](docs/screenshots/04-security-sas-dialog.png) |

---

## Key Features

- **Zero-Server Peer-to-Peer Architecture** — No accounts, no phone number registration, and no backend server to deploy or maintain. Any Android or iOS device can host or join an encrypted call on demand.
- **Cross-Platform Android ↔ iOS Interoperability** — Identical v1 binary framing, Java Modified UTF-8 string encoding, ECDH P-256 + HKDF-SHA256 transcript derivation, AES-256-GCM directional keys, 6-digit Safety Numbers (`SAS`), and 16 kHz IMA ADPCM voice packets.
- **One-Time Invite Links, Deep Linking & QR Codes** — Share a signed `pigeon://call/join?token=PGN1...` link via SMS, iMessage, WhatsApp, Signal, or clipboard. iOS also supports instant high-contrast **QR Code** generation (`CIQRCodeGenerator`) and a native **AVFoundation Camera QR Scanner**.
- **Exclusive Single-Peer Lockout (No Third Parties)** — Once the invited peer completes the cryptographic handshake, the session atomically locks (`1/1 Peer`). Any third-party attempt to reuse the token is immediately rejected (`FRAME_AUTH_REJECT`) and triggers an on-screen security alert.
- **Contact-Bound Invitations** — Pick a contact from Android Contacts (`ContactsContract`), iPhone Contacts (`CNContactStore`), or saved Pigeon contacts and lock the invite so only that recipient's normalized `SHA-256` contact hash is admitted.
- **End-to-End Encrypted Voice, Text & Images** — Ephemeral **NIST P-256 ECDH** + **128-bit one-time token PSK** + **RFC 5869 HKDF-SHA256** deriving directional **AES-256-GCM** keys, plus a 6-digit **Safety Number (`SAS: XXX-XXX`)** for out-of-band MITM verification.
- **Clear, Low-Latency Wideband Voice** — 16 kHz speech capture with hardware **Acoustic Echo Cancellation (AEC)**, **Noise Suppression (NS)**, and **Automatic Gain Control (AGC)** (Android `VOICE_COMMUNICATION` / iOS `VoiceProcessingIO` + `AVAudioSession` `.voiceChat` + `CallKit`), paired with a zero-allocation **4-bit IMA ADPCM codec** (4x bandwidth reduction: 256 kbps to 65.6 kbps) and an adaptive **Jitter Buffer with Packet Loss Concealment (PLC)**.
- **Works Over Wi-Fi LAN, 4G/5G Cellular & Internet** — Combines direct LAN/VPN/IPv6 sockets with parallel RFC 5389 STUN discovery, simultaneous bidirectional UDP hole punching, mid-call Wi-Fi ↔ 5G handoff, and automatic out-of-band batched voice fallback under strict Symmetric CGNAT.
- **Encrypted In-Call Text Chat & Image Sharing** — Send real-time UTF-8 messages with encrypted delivery receipts (`✓ E2EE Delivered`) and share memory-safe downsampled JPEG images (`<=1024px`) streamed in 16 KB AES-256-GCM chunks with end-to-end **SHA-256** integrity verification.

---

## iOS (Native Swift & SwiftUI)

The native iOS client lives in [`ios/`](ios/) and is engineered from the ground up with Apple's native frameworks (`SwiftUI`, `CryptoKit`, `AVFAudio` / `CoreAudio`, `Network`, `Contacts`, `CallKit`, `PhotosUI`, `CoreImage`, and `ImageIO`) with **zero third-party dependencies**.

### Apple Human Interface Guidelines (HIG) Highlights
- **Focused 3-Tab Navigation (`TabView`)**: **Call** (Host/Join action cards, live Network Readiness pill opening a 4-Layer Diagnostics sheet, and Recent Encrypted Sessions), **Contacts** (`.searchable` merged directory with `CNContactStore` and one-tap Contact-Locked Call), and **Identity & Security** (Display Name, Phone/Handle, and live 16-hex `SHA-256` contact-binding hash preview).
- **In-Person QR Invite & Camera Scanner**: Instant QR code generation alongside native `ShareLink` / SMS, plus a built-in `AVFoundation` QR scanner.
- **Pre-Flight Live Token Inspector (`InvitePreviewCard`)**: Validates HMAC-SHA256 signatures immediately on paste/scan and shows Host Name, remaining validity countdown, and Open vs. Contact-Locked policy before joining.
- **Native Dark Call Room & Interactive Security Sheet**: Dark presentation sheets (`.presentationDetents([.medium, .large])`) for `SAS` verification, cipher inspection, blocked intruder logs, `PhotosPicker`, pinch-to-zoom image viewer, tactile haptics, VoiceOver support, and `CallKit` + `AVAudioSession` (`.voiceChat`) multi-mic voice processing.

### Cross-Platform Interoperability (Android ↔ iOS)

| Component | Android (`app/`) | iOS (`ios/`) | Wire Format |
| :--- | :--- | :--- | :--- |
| **One-Time Invite Token** | `InviteToken.java` | `InviteToken.swift` + `BinaryCodec.swift` | `PGN1.<payload>.<hmac8>` & `pigeon://call/join?token=...` |
| **Key Agreement & KDF** | `CryptoEngine.java` (JCA P-256 + HKDF) | `CryptoEngine.swift` (`CryptoKit` P-256 + HKDF) | 91B X.509 SPKI DER + `PIGEON_V1_TRANSCRIPT` |
| **Frame AEAD & Anti-Replay** | `AES/GCM/NoPadding` + 64-pkt `ReplayWindow` | `CryptoKit` `AES.GCM` + 64-pkt `ReplayWindow` | 96-bit `[ch, type, 'P', 'G', seq]` nonce + 10B AAD |
| **Safety Number (SAS)** | `PIGEON_SAS_SAFETY` 6-digit `XXX-XXX` | `PIGEON_SAS_SAFETY` 6-digit `XXX-XXX` | Matches digit-for-digit across platforms |
| **Contact-Bound Calls** | `ContactItem.java` | `ContactItem.swift` | `PIGEON_CONTACT_V1:` 16-hex `SHA-256` digest |
| **Wideband Voice & PLC** | `AudioEngine.java` + `AdpcmCodec.java` | `AudioEngine.swift` (`VoiceProcessingIO`) + `AdpcmCodec.swift` | 20 ms (320-sample) → 164B 4-bit IMA ADPCM |
| **4-Layer Connectivity** | `StunClient`, `NetworkUtils`, `ServerlessRendezvousChannel`, `P2PSessionManager` | `StunClient`, `NetworkUtils`, `ServerlessRendezvousChannel`, `P2PSessionManager` | RFC 5389 STUN, IPv6 `2000::/3`, TLS 8883 MQTT v3.1.1, 3-way UDP punch |
| **Chat & Photo Sharing** | `ImageCompressor.java` + `P2PSessionManager.java` | `ImageCompressor.swift` (`ImageIO`) + `P2PSessionManager.swift` | UTF-8 + delivery ACKs + 16 KB AEAD JPEG chunks + `SHA-256` |

---

## How It Works (LAN + 4G/5G Internet Architecture)

```mermaid
flowchart LR
    subgraph Host["Host Phone (Android or iOS Call Server)"]
        HUI["Dashboard & Call Room UI"]
        HToken["InviteToken (PGN1 + HMAC-SHA256)"]
        HSess["P2PSessionManager"]
        HAudio["AudioEngine (16 kHz AEC/NS/AGC + IMA ADPCM)"]
    end

    subgraph Traversal["4-Layer Zero-Server Connectivity Stack"]
        L1["Layer 1: Parallel RFC 5389 STUN (Google / Cloudflare)"]
        L2["Layer 2: Local IPv4 + Global IPv6 Parallel TCP Racing"]
        L3["Layer 3: Blinded AES-256-GCM MQTT Rendezvous"]
        L4["Layer 4: Bidirectional UDP Hole Punch + Batched Fallback"]
    end

    subgraph Client["Joining Phone (Android or iOS Peer)"]
        CUI["Dashboard & Call Room UI"]
        CSess["P2PSessionManager"]
        CAudio["AudioEngine (Adaptive JitterBuffer + PLC)"]
    end

    HToken -->|"One-Time Link / Token / QR Code"| CUI
    HSess <--> L1 & L2 & L3 & L4 <--> CSess
    HAudio <-->|"AES-256-GCM Encrypted 20 ms ADPCM Voice"| CAudio
```

1. **Layer 1 — Parallel RFC 5389 STUN (`StunClient`)**: Queries redundant public STUN servers (`stun.l.google.com:19302`, `stun.cloudflare.com:3478`, `stun1.l.google.com:19302`) directly from the call's voice UDP socket to discover the external NAT-mapped `publicIp:publicUdpPort`.
2. **Layer 2 — Direct LAN & Global Unicast IPv6 (`NetworkUtils`)**: Discovers Wi-Fi LAN, mobile hotspot, USB tethering, mesh VPN (WireGuard/Tailscale), and Global Unicast IPv6 (`2000::/3`, excluding RFC 4193 ULA and link-local addresses) and races direct TCP candidates in parallel for sub-50 ms LAN joins.
3. **Layer 3 — Blinded E2EE Serverless Rendezvous (`ServerlessRendezvousChannel`)**: When NAT or 5G CGNAT blocks unsolicited inbound TCP, both peers connect outbound over TLS to redundant public MQTT v3.1.1 brokers on a one-way HKDF-blinded topic (`pgn/v1/<32-hex>`) with an outer **AES-256-GCM** envelope key derived from `sessionId + inviteSecret`. Brokers never see plaintext metadata, handshakes, messages, or audio.
4. **Layer 4 — Bidirectional UDP Hole Punching & Mid-Call Handoff (`P2PSessionManager`, `CallForegroundService` / `CallSystemIntegration`)**: Both peers exchange all STUN/IPv6/LAN UDP candidates and run 3-way encrypted hole-punch verification (`0x51`) to establish direct P2P UDP voice. On strict Symmetric 4G/5G CGNAT, encrypted voice automatically streams via out-of-band batched datagrams (`160 ms` / up to 8 frames) so text chat and image transfers are never head-of-line blocked. Network path monitoring (`ConnectivityManager.NetworkCallback` on Android, `NWPathMonitor` on iOS) automatically rebinds UDP and refreshes candidates during mid-call Wi-Fi ↔ 5G switches.

---

## Security & End-to-End Encryption

| Security Layer | Mechanism |
| :--- | :--- |
| **Key Agreement** | Ephemeral **ECDH (NIST P-256 / `secp256r1`)** combined with a 128-bit one-time Invite Token secret (PSK) |
| **Key Derivation** | **RFC 5869 HKDF-SHA256** bound to the full SHA-256 handshake transcript hash (`hostPub`, `clientPub`, `hostNonce`, `clientNonce`) |
| **Cipher & Integrity** | Directional **AES-256-GCM** (128-bit authentication tag) with deterministic 96-bit nonces and AAD binding channel, frame type, and 64-bit sequence number |
| **Anti-Replay** | Strict monotonic sequence verification on TCP/reliable control frames + `O(1)` 64-packet sliding-window bitmap (`ReplayWindow`) verified *after* GCM authentication on UDP |
| **MITM Detection** | 6-digit human-verifiable **Safety Number (`SAS: XXX-XXX`)** displayed on both phones |
| **Access Control** | Atomic **1-on-1 Session Lockout** (`isSessionLocked`) + optional **SHA-256 Contact Binding** + active `FRAME_AUTH_REJECT` & intruder alerts |
| **Image Integrity** | 16 KB AES-256-GCM encrypted chunks + full-payload **SHA-256** digest verification before display |

---

## Quick Start

### Option 1: Install Prebuilt Android APK (v0.1)
1. Download **`Pigeon-v0.1-release.apk`** from the [**GitHub Releases (v0.1)**](https://github.com/daoudz/Pigeon/releases/tag/v0.1) page on Android (Android 8.0 / API 26 or higher).
2. Install the APK and grant Microphone (and optional Contacts / Notifications) permissions.
3. **Start a call in 3 steps**:
   - **Phone A (Host)**: Optionally tap **Choose Contact** → tap **Generate Token & Host Call** → tap **Send to Contact** or **Copy Link & Token**.
   - **Phone B (Joiner)**: Tap the received `pigeon://call/join?token=...` link (or tap **Paste** → **Verify & Join Call**).
   - **Verify**: Confirm the 6-digit **SAS** safety number matches on both screens and start talking, texting, or sharing encrypted photos.

### Option 2: Install on iOS (iPhone & iPad)
> **Note on iOS direct install links:** Unlike Android APKs, Apple requires every iOS app to be cryptographically signed before installation on a physical iPhone. Public one-tap beta install links require **Apple TestFlight** (via a paid Apple Developer Program account). Until a public TestFlight link is published, you have two free ways to install Pigeon on iOS:

#### A. Sideload Prebuilt Unsigned `.ipa` (AltStore / SideStore / Sideloadly — No Xcode Required)
1. Download **`Pigeon-iOS-unsigned.ipa`** from the latest [**iOS CI & Unsigned IPA**](https://github.com/daoudz/Pigeon/actions/workflows/ios.yml) workflow run artifact (or from [GitHub Releases](https://github.com/daoudz/Pigeon/releases) once attached to a release).
2. Install it onto your iPhone using **AltStore**, **SideStore**, or **Sideloadly** with your own free Apple ID.
3. On first launch, trust your developer profile in **Settings → General → VPN & Device Management**.

#### B. Build & Install from Source via Xcode (macOS)
1. Open **`ios/Pigeon.xcodeproj`** in **Xcode 15.4 / 16.0+** on macOS.
2. Select the **`Pigeon`** target → **Signing & Capabilities** → choose your Apple ID under **Team** (a free personal Apple ID works) and change the Bundle Identifier if prompted.
3. Connect your iPhone (iOS 17.0+), select it as the run destination, and press **⌘R**.
4. On first launch on a free Apple ID, trust the developer profile in **Settings → General → VPN & Device Management**.

---

## Building from Source & Running Tests

### Android
**Prerequisites:** JDK 17+, Android SDK (`compileSdk 34`, Build Tools `34.0.0`).

```bash
# macOS / Linux — run all 33 Debug & Release unit/integration tests and compile the Debug APK
./gradlew testDebugUnitTest testReleaseUnitTest assembleDebug

# Build the Release APK
./gradlew assembleRelease
```

```powershell
# Windows
.\gradlew.bat testDebugUnitTest testReleaseUnitTest assembleDebug
.\gradlew.bat assembleRelease
```

### iOS
**Prerequisites:** macOS with Xcode 15.4 / 16.0+ (or Swift 5.10+ toolchain for CLI tests).

```bash
# Run all 42 automated Swift Testing unit & integration tests across 6 suites
cd ios
swift test
```

Or open **`ios/Pigeon.xcodeproj`** in Xcode and press **⌘R** (Run) or **⌘U** (Test).

### Automated Test Coverage
- **Android (33 tests across 6 JUnit suites)**: `CryptoEngineTest`, `InviteTokenTest`, `AudioCodecAndJitterTest`, `P2PCallSessionIntegrationTest`, `InternetAnd5GConnectivityTest`, and `UiLayoutAndStringsVerificationTest`.
- **iOS (42 tests across 6 Swift Testing suites)**: `CryptoEngineTests`, `InviteTokenTests`, `AudioCodecAndJitterTests` (including multi-mic `VoiceProcessingIO` capture & silence watchdog), `P2PCallSessionIntegrationTests`, `InternetAnd5GConnectivityTests` (including live TLS 1.3 MQTT rendezvous & NAT64 IPv6 fallback), and `ViewModelAndHIGWorkflowTests`.

---

## Project Structure

```text
Pigeon/
├── app/                                      # Android app (Java 17, minSdk 26, targetSdk 34)
│   └── src/main/java/com/pigeon/voice/
│       ├── audio/                            # AdpcmCodec, AudioEngine (AEC/NS/AGC), JitterBuffer
│       ├── contacts/                         # ContactItem & ContactsRepository (ContactsContract)
│       ├── crypto/                           # CryptoEngine (ECDH P-256, HKDF, AES-256-GCM, SAS)
│       ├── net/                              # StunClient, NetworkUtils, ServerlessRendezvousChannel, P2PSessionManager
│       ├── service/                          # CallForegroundService (WakeLock, WifiLock, NetworkCallback)
│       ├── token/                            # InviteToken (PGN1 & pigeon:// deep links)
│       └── ui/                               # MainActivity, CallActivity, ChatAdapter
├── ios/                                      # Native iOS 17+ app (Swift & SwiftUI, zero 3P dependencies)
│   ├── Pigeon.xcodeproj/                     # Xcode project (iPhone & iPad)
│   ├── Package.swift                         # SwiftPM manifest for modular builds & CLI tests
│   ├── Pigeon/                               # App entry, Info.plist, PrivacyInfo.xcprivacy, Assets
│   ├── Sources/
│   │   ├── PigeonCore/                       # Audio, Contacts, Crypto, Net, Protocol, Services
│   │   └── PigeonUI/                         # Apple HIG SwiftUI Components, Theme/QR & Views
│   ├── Tests/PigeonTests/                    # 42 automated Swift Testing tests across 6 suites
│   └── README.md                             # iOS-specific architecture & HIG documentation
├── docs/screenshots/                         # App screenshots
├── build.gradle.kts / settings.gradle.kts    # Android Gradle configuration
├── LICENSE                                   # GNU General Public License v3.0
└── README.md
```

---

## License

This project is licensed under the **GNU General Public License v3.0 (GPL-3.0)** — see the [LICENSE](LICENSE) file for full details.
