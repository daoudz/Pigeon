<div align="center">

# Pigeon for iOS — Serverless P2P Encrypted Voice Calls, Text Chat & Photo Sharing

**Direct peer-to-peer (P2P) end-to-end encrypted VoIP voice calls, real-time text chat, and verified photo sharing for iPhone & iPad — 100% wire-interoperable with [Pigeon for Android](https://github.com/daoudz/Pigeon) and requiring zero custom servers.**

[![Platform](https://img.shields.io/badge/Platform-iOS%2017.0%2B-000000?logo=apple&logoColor=white)](#building--running)
[![Language](https://img.shields.io/badge/Swift-5.10%20%2F%206-F05138?logo=swift&logoColor=white)](#project-architecture)
[![Encryption](https://img.shields.io/badge/E2EE-ECDH%20P--256%20%2B%20AES--256--GCM-00E676)](#security--end-to-end-encryption)
[![Interop](https://img.shields.io/badge/Cross--Platform-iOS%20%E2%86%94%20Android%20Wire%20Compatible-29B6F6)](#cross-platform-interoperability-with-android)
[![License: GPL v3](https://img.shields.io/badge/License-GPLv3-blue.svg)](#license)

</div>

---

## Overview

**Pigeon for iOS** is the native Swift & SwiftUI counterpart to [daoudz/Pigeon](https://github.com/daoudz/Pigeon), engineered from the ground up using Apple's native frameworks (`SwiftUI`, `CryptoKit`, `AVFAudio`, `Network`, `Contacts`, `CallKit`, `PhotosUI`, `CoreImage`, and `ImageIO`) with **zero third-party dependencies**.

Any iPhone (or Android phone) can host an encrypted 1-on-1 call on demand by generating a signed one-time call link (`pigeon://call/join?token=PGN1...`), compact token (`PGN1...`), or scannable **QR Code**. Once the invited peer completes the ephemeral **ECDH P-256 + PSK** handshake, the session atomically locks (`1/1 Peer`) and rejects any third-party token reuse attempts.

---

## Apple Human Interface Guidelines (HIG) UI/UX Enhancements

Compared to the single-screen Android layout and modal alert dialogs, Pigeon for iOS introduces a native iOS 17+ experience following **Apple Human Interface Guidelines**:

1. **Focused 3-Tab Navigation (`TabView`)**:
   - **Call**: Streamlined Host & Join action cards, interactive **Network Readiness Pill** (opening a live **4-Layer Connectivity & Interface Diagnostics Sheet** instead of cluttering the header with raw IPs), and **Recent Encrypted Sessions** with one-tap redial.
   - **Contacts**: Native `.searchable` directory merging saved Pigeon contacts and iPhone Contacts (`CNContactStore`) with privacy-first onboarding, swipe-to-delete, and one-tap **Contact-Locked Call** buttons.
   - **Identity & Security**: Dedicated grouped editor for **Display Name** and **Phone / Handle** with a live preview of the normalized tail and 16-hex `SHA-256` contact-binding hash.
2. **In-Person QR Code Invite & Camera Scanner**:
   - Hosting generates an instant high-contrast **QR Code** (`CIQRCodeGenerator`) alongside native iOS `ShareLink` and direct **SMS / iMessage** actions.
   - Joining includes a native **AVFoundation Camera QR Scanner** in addition to one-tap clipboard paste and `pigeon://` deep linking.
3. **Pre-Flight Live Token Inspector (`InvitePreviewCard`)**:
   - Pasting or scanning a `PGN1` token immediately validates the cryptographic HMAC-SHA256 signature and displays the **Host Name**, **Remaining Validity Countdown**, **Open vs. Contact-Locked Policy**, and an instant warning if a contact-locked invite requires updating your configured Phone/Handle.
4. **Native Dark Call Room & Interactive Security Sheet**:
   - Replaces Android's bright white `AlertDialog` popups with native dark iOS presentation sheets (`.presentationDetents([.medium, .large])`) for **6-Digit Safety Number (`SAS: XXX-XXX`) Verification**, cipher inspection, and blocked intruder logs.
   - Uses Apple's privacy-preserving **`PhotosPicker`**, pinch-to-zoom full-screen photo inspection, tactile Haptics, VoiceOver accessibility labels, and **`CallKit` + `AVAudioSession` (`.voiceChat`)** integration.

---

## Feature Parity & Cross-Platform Interoperability with Android

Pigeon for iOS implements the exact v1 binary wire protocol of [daoudz/Pigeon](https://github.com/daoudz/Pigeon), allowing **iPhone ↔ iPhone** and **iPhone ↔ Android** encrypted calls seamlessly:

| Component | iOS Native Implementation | Wire Compatibility |
| :--- | :--- | :--- |
| **One-Time Invite Token** | `InviteToken` + `BinaryCodec` (Big-Endian + Java Modified UTF-8) | `PGN1.<payload>.<hmac8>` & `pigeon://call/join?token=...` |
| **Key Agreement & KDF** | `CryptoKit` `P256.KeyAgreement` (91B X.509 SPKI DER) + RFC 5869 `HKDF-SHA256` | Exact `PIGEON_V1_TRANSCRIPT` & directional keys |
| **Frame AEAD & Anti-Replay** | `CryptoKit` `AES.GCM` (96-bit deterministic `[ch, type, 'P', 'G', seq]` nonce + 10B AAD) | 64-packet `ReplayWindow` with pre-AEAD DoS check |
| **Safety Number (SAS)** | 6-digit `XXX-XXX` derived from `PIGEON_SAS_SAFETY` | Matches Android `SAS` digit-for-digit |
| **Contact-Bound Calls** | `ContactItem` canonical 9-digit phone tail / handle `SHA-256` prefix | `PIGEON_CONTACT_V1:` 16-hex digest |
| **Wideband Voice & PLC** | `AVAudioEngine` (`.voiceChat` hardware AEC/NS/AGC) + 16 kHz `AdpcmCodec` + `JitterBuffer` | 20ms (320-sample) -> 164-byte 4-bit IMA ADPCM |
| **4-Layer Connectivity** | `StunClient` (RFC 5389) + Dual-Stack `NetworkUtils` (`2000::/3`) + `ServerlessRendezvousChannel` (TLS 8883 MQTT v3.1.1) + 3-way UDP Hole Punching | Full LAN, Wi-Fi, 4G/5G CGNAT & mid-call `NWPathMonitor` handoff |
| **Chat & Photo Sharing** | UTF-8 chat + delivery ACKs + `ImageIO` <=1024px JPEG streamed in 16 KB AEAD chunks | End-to-end `SHA-256` full-image verification |

---

## Project Architecture

```text
Pigeon/
├── Pigeon.xcodeproj/                         # Native iOS 17.0+ Xcode project
├── Package.swift                             # SwiftPM manifest for modular builds & CLI tests
├── Pigeon/                                   # iOS App target entry, Info.plist, PrivacyInfo & Assets
│   ├── PigeonApp.swift
│   ├── Info.plist                            # pigeon:// URL scheme, audio background mode, usage keys
│   ├── PrivacyInfo.xcprivacy                 # Apple App Store Privacy Manifest (CA92.1)
│   └── Assets.xcassets/                      # 1024x1024 AppIcon & Pigeon Emerald AccentColor
├── Sources/
│   ├── PigeonCore/                           # Zero-dependency protocol, crypto, audio, P2P & ViewModel
│   │   ├── Audio/                            # AdpcmCodec, JitterBuffer, AVAudioEngine Voice I/O
│   │   ├── Contacts/                         # ContactItem normalization & CNContactStore repository
│   │   ├── Crypto/                           # CryptoEngine (P-256, HKDF, AES-256-GCM, SAS, ReplayWindow)
│   │   ├── Net/                              # PosixSockets, StunClient, NetworkUtils, Rendezvous, P2PSessionManager
│   │   ├── Protocol/                         # BinaryCodec (MUTF-8) & InviteToken
│   │   └── Services/                         # CallSystemIntegration (NWPathMonitor/CallKit) & PigeonAppViewModel
│   └── PigeonUI/                             # Apple HIG SwiftUI Design System & Views
│       ├── Components/                       # ShieldLogoView, AudioLevelMeterView, InvitePreviewCard
│       ├── Theme/                            # PigeonTheme & CoreImage QRCodeRenderer + iOS Camera QRScannerSheet
│       └── Views/                            # PigeonRootView, CallDashboardView, ContactsListView,
│                                             # IdentitySecurityView, ActiveCallView, SafetyNumberSheet, FullScreenImageSheet
└── Tests/
    └── PigeonTests/                          # 6 comprehensive automated Swift Testing suites
```

---

## Building & Running

### Option 1: Open in Xcode (iPhone / iOS Simulator)
1. Open **`ios/Pigeon.xcodeproj`** in **Xcode 15.4 / 16.0+**.
2. Select the **`Pigeon`** scheme and choose an iPhone Simulator or physical iPhone (iOS 17.0+).
3. Set your Apple Development Team under **Signing & Capabilities** if deploying to a physical iPhone, then press **⌘R** to build and run (or **⌘U** to run all unit & integration tests).

### Option 2: Run Automated Tests via Swift CLI
```bash
cd ios
swift test
```

---

## License

Licensed under the **GNU General Public License v3.0 (GPL-3.0)** — see the root [LICENSE](../LICENSE) file and [main README](../README.md).
