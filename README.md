# AppProtectt SDK — Protection Analysis & Complete Bypass

![Android](https://img.shields.io/badge/Android-API%2033-3DDC84?logo=android&logoColor=white)
![Frida](https://img.shields.io/badge/Frida-16.7.19-orange?logo=frida)
![Security Research](https://img.shields.io/badge/Security-Research-red)

![Five concentric protection shields around an Android phone, pierced by green Frida hooks](docs/hero.webp)

Research documenting the five-layer protection architecture of AppProtectt, a commercial Android anti-tamper SDK used by fintech applications. Includes a complete Frida-based bypass achieving full app functionality on a rooted emulator.

---

## Table of Contents

- [Overview](#overview)
- [Vendor — Protectt.ai](#vendor--protecttai)
- [Protection Architecture](#protection-architecture)
- [Bypass Techniques](#bypass-techniques)
- [Automation Pipeline](#automation-pipeline)
- [Tools Used](#tools-used)
- [Repository Structure](#repository-structure)
- [Disclaimer](#disclaimer)
- [License](#license)

---

## Overview

**AppProtectt by Protectt.ai Labs Pvt. Ltd.** (`ai.protectt.app.security.*`) is a commercial mobile application protection SDK that provides anti-tamper, anti-hooking, root detection, and emulator detection capabilities. It is deployed in production fintech applications to protect sensitive financial operations.

This research reverse-engineers the SDK's five protection layers — from native emulator abort to background detector threads — and demonstrates that all layers can be defeated with a single Frida script. The bypass achieves full app functionality including UI rendering and API communication on a rooted Android emulator.

The core weakness is a purely client-side protection model: no server-side attestation, no integrity binding, and all enforcement via `System.exit()` calls that can be hooked away.

> **Verified through AppProtectt SDK 4.13.0** — reversed from Aspora `tech.vance.app` 9.0.27 (x86_64). This is the latest SDK build covered by this research. Newer SDK releases are not tested: library names are randomized per build and offsets shift, so run `scripts/fingerprint.py` to check whether a target build matches the signature DB before assuming it applies.

---

## Vendor — Protectt.ai

AppProtectt is developed by **Protectt.ai Labs Pvt. Ltd.**, a mobile application security company focused on runtime protection for the BFSI and fintech sector. The SDK is marketed as a RASP (Runtime Application Self-Protection) solution with autonomous runtime controls powered by AI and behavioral science.

| Detail | Value |
|--------|-------|
| **Company** | Protectt.ai Labs Pvt. Ltd. |
| **Founded** | 2018, Mumbai, India |
| **HQ** | Runwal Square, 9th Floor, JB Nagar, Andheri East, Mumbai 400059 |
| **Founders** | Manish Mimani (CEO), Mohanraj Selvaraj (Co-Founder & Head of Engineering) |
| **Other Offices** | Dover DE (USA), Dubai (UAE) |
| **Market** | BFSI, fintech, and government mobile applications (India-focused) |
| **Compliance Claims** | RBI DPSC, SEBI CSCRF, NPCI IS-003, IRDAI 2023, PCI DSS, ISO 27001, OWASP MASVS |
| **Marketplaces** | AWS Marketplace, Microsoft Marketplace |
| **Website** | [protectt.ai](https://protectt.ai/) |
| **Contact** | consult@protectt.ai |

### Marketed Claims vs. Reversed Binary

The following table maps the vendor's public marketing claims to what was actually observed during reverse engineering of the SDK binary (version 4.13.0):

| Marketed Claim | Observed in Binary |
|---|---|
| "150+ autonomous runtime controls" | Five discrete layers: native abort, integrity gate, detector threads, rule engine, third-party SDKs |
| "Configure Policies — Block, Warn, Log, Close" | Server rule engine (ruleid 47/250/1036) dispatches to `System.exit(0)` |
| "OTA policy updates" | `ReleaseAppProtectRuntime` processes server-delivered rules dynamically |
| "Anti-hooking" | Frida Gum detector (`sub_7da20`), linker artifact detector (`sub_7d520`) |
| "Root detection" | `sys.oem_unlock_allowed` check, su path enumeration, Magisk mount detection |
| "Emulator detection" | `doInitV()` — `Build.getRadioVersion()`, `ro.product.*`, `sys.usb.configfs` |
| SDK version "4.13.0" | Hardcoded in native `rrr()` integrity check |
| "Single line of code integration" | `AppProtectInitializer` via Hilt / AndroidX Startup |
| "&lt;2 MB SDK size" | Two native libraries (`libfqvsvgwg.so`, `libwueszxzj.so`) plus Java layer |
| "Sub-50 ms latency" | Not independently verified |

> **Note:** The package namespace `ai.protectt.*` maps directly to the company domain `protectt.ai`, confirming attribution.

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

## Automation Pipeline

The deterministic parts of the workflow are automated — everything except reverse-engineering a brand-new SDK version:

```
APK set → fingerprint.py → signatures/appprotectt.json → generate_bypass.py → bypass.generated.js → pipeline.py --device → PASS/FAIL
```

| Script | Role |
|--------|------|
| `scripts/fingerprint.py` | Static scan, no device: finds `ai.protectt` in DEX, classifies protection libs by marker strings, extracts the SDK version, sha256-matches against the signature DB |
| `signatures/appprotectt.json` | Per-binary signature DB — lib sha256 → offsets (emulator lib + detector lib) |
| `scripts/generate_bypass.py` | Rewrites the `CONFIG` block of `bypass.js` for a matched signature |
| `scripts/pipeline.py` | End-to-end orchestrator: fingerprint → match → generate → spawn-gated Frida launch → logcat verdict |

```bash
# static only — no device needed
python scripts/pipeline.py --apk-dir apk/ --dry-run

# full run on a rooted emulator with frida-server 16.7.19
python scripts/pipeline.py --apk-dir apk/ --device emulator-5554 --package tech.vance.app --install --report report.json
```

**New SDK version?** Library names are randomized per build (random 8-letter strings) and offsets shift, so the pipeline identifies protection libs by content markers, not names. When a lib hash is unknown, the pipeline stops and prints the candidate hashes; reverse the two libs (Ghidra / zword), add an entry to `signatures/appprotectt.json`, and re-run. The signature DB is the only manual step.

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
├── signatures/
│   └── appprotectt.json     # Per-binary signature DB (sha256 → offsets)
├── scripts/
│   ├── bypass.js            # Frida bypass script (template)
│   ├── launcher.py          # Spawn-gated Frida launcher
│   ├── fingerprint.py       # Static APK fingerprinter
│   ├── generate_bypass.py   # CONFIG generator
│   └── pipeline.py          # End-to-end orchestrator
└── diagrams/                # Architecture diagrams
```

---

## Disclaimer

This research was conducted under authorized vulnerability disclosure. Do not use these techniques against systems you do not have permission to test.

---

## License

[MIT](LICENSE)
