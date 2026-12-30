<p align="center">
  <img src="assets/logo.png" alt="NetPulse VPN Android Icon" width="108" />
</p>

# ⚡ NetPulse VPN for Android — Smart Tunnel & Speed Suite

[![Build & Release APK](https://github.com/SPW-SL/netpulse-vpn-android/actions/workflows/build-release.yml/badge.svg)](https://github.com/SPW-SL/netpulse-vpn-android/actions/workflows/build-release.yml)
[![Latest APK](https://img.shields.io/github/v/release/SPW-SL/netpulse-vpn-android?color=06b6d4&label=Download%20APK)](https://github.com/SPW-SL/netpulse-vpn-android/releases/latest)
[![Android](https://img.shields.io/badge/Android-7.0%2B%20(API%2024--35)-10b981)](https://github.com/SPW-SL/netpulse-vpn-android/releases/latest)
[![Kotlin](https://img.shields.io/badge/Kotlin-2.0%20%2B%20Compose-7F52FF)](https://kotlinlang.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-10b981.svg)](LICENSE)

**NetPulse VPN for Android** is the native **Kotlin + Jetpack Compose** companion to [**NetPulse VPN for Windows**](https://github.com/SPW-SL/netpulse-vpn) — inspired by **NetMod Syna**, designed for **1-tap daily simplicity** while packing live notification speed & data cap monitoring, Quick Settings tile control, Per-App Split Tunneling, and full **Windows ↔ Android `.npv` Locked Config compatibility**.

> **📥 Direct APK Download:** Grab [**`NetPulseVPN-android-arm64-v8a.apk`**](https://github.com/SPW-SL/netpulse-vpn-android/releases/latest/download/NetPulseVPN-android-arm64-v8a.apk) *(recommended for modern 64-bit Android phones)* or [**`NetPulseVPN-android-universal.apk`**](https://github.com/SPW-SL/netpulse-vpn-android/releases/latest/download/NetPulseVPN-android-universal.apk) *(all CPU architectures)* from [**Releases**](https://github.com/SPW-SL/netpulse-vpn-android/releases/latest).

---

## ✨ Key Features

- **Dual Interface (`Simple Mode` & `Advanced Mode`)**:
  - **Simple Mode**: 1-Tap glowing Connect Ring, live 60-second dual-line speed chart, daily/monthly quota bar, clipboard/QR/`.npv` quick paste, `⚡ Smart Fastest` server selector, and quick automation switches.
  - **Advanced Mode**: Unlocks 5 tabs (`Home`, `Servers`, `Data`, `Tools`, `Settings & Logs`).
- **Native `Xray-core v26` Android TUN Engine (`AndroidLibXrayLite`)**:
  - Supports **`VLESS`** (`Reality`, `XTLS-RPRX-Vision`, `WebSocket`, `gRPC`, `HTTPUpgrade`, `XHTTP`, `TLS`), **`VMess`**, **`Trojan`**, **`Shadowsocks`**, and **`Hysteria2`** (`Salamander` obfs) with `Xray v26+` flat outbound schema, TCP-tunneled DNS, automatic Cloudflare WebSocket `http/1.1` ALPN, and `flow=none` sanitization.
- **Auto-Switch V2Ray Link (Wi-Fi ↔ Mobile Data)**:
  - Assign separate V2Ray/VPN profiles for **📶 Wi-Fi** and **📱 Mobile Data** — NetPulse monitors your underlying non-VPN radio and automatically switches the selected V2Ray link (and hot-swaps the active VPN tunnel seamlessly if connected!) whenever your phone transitions between Wi-Fi and 4G/5G Mobile Data.
- **Cross-Platform `.npv` / `npv://` Locked Configs (Windows ↔ Android)**:
  - Uses the exact same **PBKDF2-SHA256 + AES-256-GCM** `NPV1` vault format as [NetPulse VPN for Windows](https://github.com/SPW-SL/netpulse-vpn) — export a locked `.npv` profile on your PC and import/unlock it directly on your Android phone (or vice-versa)!
- **Live Notification Speed Bar, Data Quotas & Auto-Cutoff**:
  - Persistent notification displays live **`↓ Download  ↑ Upload • Today's Data`** with a 1-tap `Disconnect` button.
  - 7-day usage bar chart, configurable **Daily (MB)** and **Monthly (GB)** caps, **80% warning notifications**, and optional **100% auto-disconnect**.
- **Android OS Automation & Per-App Split Tunneling**:
  - **1-Tap Quick Settings Tile** in Android's swipe-down status bar.
  - **Auto-Connect on Phone Boot** (`BOOT_COMPLETED` receiver) & **Smart Failover** watchdog.
  - **Per-App VPN Filter**: Choose specific Android apps to tunnel or bypass.
  - **Wi-Fi Hotspot Proxy Sharing**: Share your VPN tunnel over Android Wi-Fi Hotspot (`0.0.0.0:10808`).
- **Built-in NetMod Tools**:
  - **HTTP Payload & Header Generator**, **Concurrent SNI / CDN Bug Host Scanner**, **QR Code Generator & Gallery QR Scanner**, and **Through-Tunnel Speed Benchmark**.

---

## 🛠️ Building From Source

Requires **JDK 17 or 21** and **Android SDK (API 35)**. The Gradle build automatically downloads official `libv2ray.aar` (`v26.12.22`) into `app/libs/` on first build:

```bash
# Run automated unit tests
./gradlew testDebugUnitTest

# Build signed release APKs (arm64-v8a + universal)
./gradlew assembleRelease
```

## 📄 License

Released under the [MIT License](LICENSE).
