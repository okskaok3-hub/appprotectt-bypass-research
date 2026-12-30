# AppProtectt SDK — Protection Analysis & Complete Bypass

![Android](https://img.shields.io/badge/Android-API%2033-3DDC84?logo=android&logoColor=white)
![Frida](https://img.shields.io/badge/Frida-16.7.19-orange?logo=frida)
![Security Research](https://img.shields.io/badge/Security-Research-red)

Research documenting the five-layer protection architecture of AppProtectt, a commercial Android anti-tamper SDK used by fintech applications. Includes a complete Frida-based bypass achieving full app functionality on a rooted emulator, along with six security findings.

---

## Table of Contents

- [Overview](#overview)
- [Protection Architecture](#protection-architecture)
- [Security Findings](#security-findings)
- [Bypass Techniques](#bypass-techniques)
- [Tools Used](#tools-used)
- [Repository Structure](#repository-structure)
- [Disclaimer](#disclaimer)
- [License](#license)

---

## Overview

**AppProtectt** (`ai.protectt.app.security.*`) is a commercial mobile application protection SDK that provides anti-tamper, anti-hooking, root detection, and emulator detection capabilities. It is deployed in production fintech applications to protect sensitive financial operations.

This research reverse-engineers the SDK's five protection layers — from native emulator abort to background detector threads — and demonstrates that all layers can be defeated with a single Frida script. The bypass achieves full app functionality including UI rendering and API communication on a rooted Android emulator.

The core weakness is a purely client-side protection model: no server-side attestation, no integrity binding, and all enforcement via `System.exit()` calls that can be hooked away.

---

## Protection Architecture

```mermaid
flowchart TD
    A[App.onCreate] --> B[AppProtectInitializer]
    B --> C[ReleaseAppProtectRuntime.initialize]
    C --> D["System.loadLibrary('app')"]
    C --> E[SDK init chain]
    E --> F[Debuggable check]
    F -->|not debuggable| G[doInitV native]
    G -->|emulator detected| I[SIGABRT]
    G -->|passes| J[background detectors]
    A --> K[NativeInteractor static init]
    K --> L[loadLibrary fqvsvgwg + wueszxzj]
    K --> M["checkManager → rrr()"]
    M -->|"≠ '4.13.0'"| N[random crash]
    J --> O[detector threads via pthread_create]
    O --> P[Gum / Linker / Signal detectors]
    P -->|detected| Q["exit(1)"]
    F --> R[Java rule engine]
    R -->|rule match| S["System.exit(0)"]
```

**Layer 1 — Native Emulator Abort:** `doInitV()` in `libfqvsvgwg.so` reads system properties and `Build.getRadioVersion()` to fingerprint the environment. Emulator indicators trigger `SIGABRT`.

**Layer 2 — Version-Gated Integrity Check:** `NativeInteractor.checkManager()` calls native `rrr()` and expects the string `"4.13.0"`. Any other return triggers one of 12 randomized crash paths (System.exit, OOM loop, RuntimeException, etc.).

**Layer 3 — Background Detector Threads:** `libwueszxzj.so` spawns pthreads during `JNI_OnLoad` that continuously scan for Frida, root, and hooking artifacts. Detection calls `exit(1)` from three functions targeting Frida Gum, linker artifacts, and signal integrity.

**Layer 4 — Java Rule Engine:** `NativeInteractor` detection getters feed server-side rules. The response handler can call `System.exit(0)` via a coroutine.

**Layer 5 — Third-Party SDKs:** Talsec (`libsecurity.so`) and RootBeer (`libtoolChecker.so`, via Sumsub KYC) provide independent root/hook detection.

---

## Security Findings

| # | Finding | Risk |
|---|---------|------|
| 1 | **Emulator detection relies on mutable system properties** — The core emulator gate checks world-writable system properties (`sys.oem_unlock_allowed`, `sys.usb.configfs`) defeatable with `setprop` and a single native function replacement. | **Medium** |
| 2 | **Hardcoded version string as integrity gate** — `checkManager()` compares `rrr()` output against the literal `"4.13.0"`. A 19-byte JNI hook bypasses the entire integrity check. | **Medium** |
| 3 | **Detector threads defeatable via `pthread_create` interception — no watchdog** — Hooking `pthread_create` and filtering by address range blocks all detector threads. No heartbeat detects their absence. | **Medium** |
| 4 | **`FLAG_DEBUGGABLE` skips native protection entirely** — A debuggable app flag causes the startup path to skip `doInitV()`, bypassing the entire native layer. | **Low** |
| 5 | **All termination paths are client-side `System.exit`** — Every enforcement action ultimately calls `System.exit()` or `Runtime.exit()`, neutralizable by hooking two Java methods. | **Medium** |
| 6 | **No attestation or server-side binding** — No Play Integrity / SafetyNet attestation, no device binding, no challenge-response. The server accepts API calls from a bypassed client. | **High** |

---

## Bypass Techniques

The complete bypass uses a spawn-gated Frida script that installs hooks before `Application.onCreate` runs. Key techniques:

1. **System property manipulation** — `setprop` to satisfy emulator property checks
2. **`pthread_create` interception** — Block detector threads by address range before they execute
3. **`dlopen` hook chain** — Patch native functions as libraries load, then detach (prevents EGL crash)
4. **JNI vtable `rrr()` spoof** — Return `"4.13.0"` via `NewStringUTF` at vtable index 167
5. **Native function replacement** — No-op detector functions and emulator fingerprint check
6. **`System.exit` / `Runtime.exit` blocking** — Hook as no-ops to neutralize all kill paths

See [`docs/ANALYSIS.md`](docs/ANALYSIS.md) for the full technical writeup and [`scripts/bypass.js`](scripts/bypass.js) for the annotated bypass script.

---

## Tools Used

| Tool | Version | Purpose |
|------|---------|---------|
| Frida | 16.7.19 | Dynamic instrumentation framework |
| jadx | latest | Java/Kotlin decompilation |
| Ghidra | latest | Native binary reverse engineering |
| Android Emulator | API 33 | Test environment (x86_64, rooted) |
| adb | latest | Android Debug Bridge |
| Python | 3.x | Frida spawn-gated launcher |

> **Note:** Frida 17.x has a broken Java bridge (`Java.perform` throws `ReferenceError`). Use 16.7.19.

---

## Repository Structure

```
├── README.md
├── LICENSE
├── docs/
│   ├── ANALYSIS.md          # Full protection analysis
│   └── index.html           # Visual explainer (GitHub Pages)
├── scripts/
│   ├── bypass.js            # Frida bypass script
│   └── launcher.py          # Spawn-gated Frida launcher
└── diagrams/                # Architecture diagrams
```

---

## Disclaimer

This research was conducted under authorized vulnerability disclosure. Do not use these techniques against systems you do not have permission to test.

---

## License

[MIT](LICENSE)
