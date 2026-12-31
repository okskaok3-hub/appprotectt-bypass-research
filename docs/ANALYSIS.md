# AppProtectt — Protection Analysis & Bypass

SDK: `ai.protectt.app.security.*`
SDK version: **4.13.0** (verified — latest tested build)
Date: 2026-12-30

---

## 1. Executive Summary

AppProtectt is a commercial Android anti-tamper SDK with five protection layers:

1. **Startup native abort** — `doInitV()` in `libfqvsvgwg.so` triggers
   `SIGABRT` on emulator/root indicators (Build radio version,
   `sys.oem_unlock_allowed`, `ro.product.*` fingerprint, `sys.usb.configfs`).
2. **Version-gated integrity check** — `NativeInteractor.checkManager()` calls
   native `rrr()`; any return value other than `"4.13.0"` triggers a randomized
   crash (one of 12 paths: `System.exit`, exceptions, OOM loop, etc.).
3. **Background detector threads** — `libwueszxzj.so` spawns pthreads during
   `JNI_OnLoad` that scan for Frida/root/hook artifacts and call `exit(1)` from
   three functions: `sub_7da20` (Frida Gum), `sub_7d520` (linker), `sub_67f50`
   (signal/integrity).
4. **Java-side detection reporting** — `NativeInteractor` detection getters feed
   server-side rules; the response handler can call `System.exit(0)`.
5. **Third-party SDKs** — Talsec (`libsecurity.so`) and RootBeer
   (`libtoolChecker.so`, via Sumsub KYC SDK) add independent root/hook checks.

**All five layers were bypassed** on a rooted API 33 x86_64 emulator using
Frida 16.7.19 with a spawn-gated script. The app reaches full onboarding UI
and stays alive indefinitely.

---


## 2. Vendor Information

**AppProtectt** is a Runtime Application Self-Protection (RASP) SDK developed by **Protectt.ai Labs Pvt. Ltd.**, a mobile security company founded in 2018 in Mumbai, India. The SDK targets BFSI, fintech, and government mobile applications, with a heavy India market focus. The package namespace `ai.protectt.*` observed throughout the reversed binary maps directly to the company's domain **protectt.ai**.

**Key Facts:**

- **Founders**: Manish Mimani (CEO), Mohanraj Selvaraj (Co-Founder & Head of Engineering)
- **Headquarters**: Runwal Square, 9th Floor, JB Nagar, Andheri East, Mumbai 400059, India
- **Additional offices**: Dover, Delaware, USA; Dubai, UAE
- **Compliance claims**: RBI DPSC, SEBI CSCRF, NPCI IS-003, IRDAI 2023, PCI DSS, ISO 27001, OWASP MASVS
- **Listed on**: AWS Marketplace, Microsoft Marketplace
- **Latest release**: New version launched February 2026 in Dubai
- **Marketing claims**: 150+ autonomous runtime controls, AI & behavioral-science powered, sub-50ms latency, <2MB SDK footprint, "100 billion app sessions"
- **Website**: https://protectt.ai/
- **LinkedIn**: https://www.linkedin.com/company/protectt-ai-labs-pvt-ltd
- **Contact**: consult@protectt.ai

### Marketed Features vs. Reversed Binary

| Marketed Claim | Evidence Found in Binary |
|---|---|
| "150+ autonomous runtime controls" | 5 layers identified: native abort, integrity gate, detector threads, rule engine, 3rd-party SDKs |
| "Configure Policies — Block, Warn, Log, Close" | Server rule engine (`ruleid` 47/250/1036) → `System.exit(0)` |
| "OTA policy updates" | `ReleaseAppProtectRuntime` processes server rules dynamically |
| "Anti-hooking" | Frida Gum detector (`sub_7da20`), linker detector (`sub_7d520`) |
| "Root detection" | `sys.oem_unlock_allowed`, su path checks, Magisk mount detection |
| "Emulator detection" | `doInitV()` — `Build.getRadioVersion`, `ro.product.*`, `sys.usb.configfs` |
| SDK version "4.13.0" | Hardcoded in `rrr()` integrity check |
| "Single line of code integration" | `AppProtectInitializer` via Hilt/AndroidX Startup |

---

## 3. Protection Architecture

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

---

## 4. Java Layer Details

### 4.1 Startup Chain

`App.onCreate` → Hilt initializers →
`AppProtectInitializer.create(Context)` →
`ReleaseAppProtectRuntime.initialize(Application, ...)`:

1. `nativeBridge.ensureLibraryLoaded()` → `System.loadLibrary("app")`.
2. `nativeBridge.createClientInfo(...)` calls native functions in `libapp.so`
   to build client metadata (package name, channel, license key).
3. SDK initializer receives build timestamp, variant, and version code.

### 4.2 Debuggable Branch

In the SDK's gate method:

```java
if ((app.getApplicationInfo().flags & 2) != 0) {   // FLAG_DEBUGGABLE
    // Skip native protection entirely
} else {
    NativeInteractor.INSTANCE.strV25();              // → native doInitV()
}
```

A repackaged `android:debuggable="true"` app skips `strV25()` entirely, though
signature/integrity checks elsewhere would need separate bypass.

### 4.3 `NativeInteractor` — Static Init & `checkManager`

```java
// klo.yui.bnm.NativeInteractor
static {
    System.loadLibrary("fqvsvgwg");
    System.loadLibrary("wueszxzj");
    libraryLoaded = true;
    INSTANCE.checkManager();
}
```

`checkManager()`:
```java
String str;
try { str = rrr(); } catch (UnsatisfiedLinkError e) { str = "not_defined"; }
if (Intrinsics.areEqual(str, "4.13.0")) return;
switch (Random.INSTANCE.nextInt(0, 12)) {
    case 3:  System.exit(1);
    case 5:  while (true) { new ArrayList().add(new byte[16384]); }  // OOM
    case 8:  ThreadsKt.thread$default(...); Thread.sleep(100);
             throw new RuntimeException("Thread termination fallback crash");
    // ... 9 more branches
}
```

### 4.4 Detection Getters

Used by `ReleaseAppProtectRuntime` rule engine:

| Getter | Native | Expected safe value |
|---|---|---|
| `getDetectIsFridaRunning()` → `str1000()` | must equal `getStrF1()` | match sentinel |
| `getFridaSoLoadedFlag()` → `str1003()` | — | `"G"` |
| `isMagiskMountPathIdentify()` → `iMP()` | — | `false` |
| `rootOemFromNDK()` → `getOE()` | — | not `"NOT GETTING"` |
| `checkEmulatorUsb()` → `getEmuUsb()` | — | not `[sys.usb.configfs]: [0]` |
| `suPaths()` → `getSP()` | — | empty |
| `sessionVerify()` → `str1004()` | — | `"failed"` |
| `appInteg007(Context)` → `getAI007()` | — | non-empty, non-`"null"` |

Rule examples: `ruleid == 250` → frida comparison; `ruleid == 1036 &&
sessionVerify() != "failed"` → block UI. The exit coroutine calls
`System.exit(0)`.

---

## 5. Native Layer Details

### 5.1 Library Mapping

The `.so` libs are loaded directly from the split APK (16 KB aligned,
uncompressed). ELF `p_vaddr = 0`, so **module base = mapping start address**.

| Lib | APK data_start (mmap offset) |
|---|---|
| `libfqvsvgwg.so` | `0xa5c000` |
| `libwueszxzj.so` | `0x2db4000` (range `base..base+0xef000`) |

Runtime code patching via `mprotect`/`writeU8` fails on these file-backed
mappings; Frida `Interceptor.replace` works because it uses its own patching
mechanism.

### 5.2 `libfqvsvgwg.so` — `doInitV()`

JNI entry `Java_klo_yui_bnm_NativeInteractor_doInitV` at `0x53e10` (5-byte
`jmp` to `0x517b0`). The function:

1. Calls `Build.getRadioVersion()` via JNI.
2. `sub_506d0`: reads `sys.oem_unlock_allowed` → returns `"NOT GETTING"` if
   unset/≤0, else `"TRUE"`/`"FALSE"`.
3. Reads `ro.build.version.sdk`.
4. Reads `sys.usb.configfs` via `__system_property_get`.
5. `sub_50f30`: reads `ro.product.brand`, `ro.product.device`,
   `ro.build.fingerprint` (emulator fingerprint check).
6. **Abort condition**: `sub_50f30() != 0` (emulator fingerprint), **OR**
   `Build.getRadioVersion()` ∈ `{null, "", "1.0.0.0", "G9300ZCU2API3",
   "MPSS.AT.2.0.c4.7-00070-8998_GEN_PACK-2.179387.1.214666.1"}` while SDK ≥ 24
   and `sub_506d0() == "NOT GETTING"` and `sys.usb.configfs == "0"`.
7. On abort → `call abort` at `0x51ffb` (PLT `0x88fa0`).

**Bypass**: `setprop sys.oem_unlock_allowed 1` + `setprop sys.usb.configfs 1`
(so `sub_506d0` returns `"TRUE"` ≠ `"NOT GETTING"`), plus replace `sub_50f30`
with `return 0`.

### 5.3 `libwueszxzj.so` — Detector Threads & Exit Sites

PLT stubs: `0xecad0` = `exit`; `0xecb00` = `abort`.

| Function | Exit site | Purpose |
|---|---|---|
| `sub_7da20` | `0x7e052` → `exit(1)` | Frida Gum detector — opens obfuscated path via `sub_68980(...)`, logs `AppProtectt: G-M..1.1` |
| `sub_7d520` | `0x7d8ac` → `exit(1)` | Linker detector — opens obfuscated path, logs `L-J..1.1`, calls `sub_6d370("lin")` |
| `sub_67f50` | `0x683d9` → `exit(1)` | Signal/integrity — installs signal handlers (SIGABRT/SIGSEGV/SIGFPE/SIGILL/SIGBUS via `sigaction(...,0x68ff0)`), checks decoded paths |

Thread entry at `0x75600` calls `sub_7da20` and `sub_7d520`, spawned via
`pthread_create` during `JNI_OnLoad`. String decoder `sub_68980(...)` decodes
obfuscated paths used for Frida/root artifact scanning.

### 5.4 Other Native Libs

| Lib | Purpose |
|---|---|
| `libapp.so` (320 KB) | `ReleaseAppProtectNativeBridge` JNI (`nativeLoadCheck`, `nativeForceClose`, ...) |
| `libsecurity.so` | Talsec SDK (`LIBFRIDAH` string) |
| `libtoolChecker.so` | RootBeer native (used by Sumsub KYC SDK) |
| `libclib.so`, `libc40a.so`, `libd124.so`, `libe9ee.so`, `libedf7.so` | Obfuscated AppProtectt modules |

---

## 6. Bypass Engineering Log

### 6.1 Toolchain Notes

- **Frida 17.x broke Java bridge** — `Java.perform` threw `ReferenceError:
  'Java' is not defined`. Fix: downgrade to **Frida 16.7.19** (both Python
  package and `frida-server`).
- **Spawn mode** — `device.spawn` fails with "need Gadget to attach on jailed
  Android" when `frida-server` isn't running. `frida-ps` working doesn't prove
  server liveness (Frida 17 helper mode); verify with `adb shell ps -A | grep
  frida`.

### 6.2 Early Crash & Race Condition

App crashed before Java hooks could fire: `SIGABRT` at
`libfqvsvgwg.so+0x51fff` ← `NativeInteractor.strV25` ← `AppProtectInitializer`.

Spawn gating (`device.spawn` → script load → `device.resume`) doesn't make
`Java.perform` run before `Application.onCreate`; native hooks installed at
script load time (before resume) were required.

### 6.3 Patching Mechanism

`Memory.patchCode()` and `Memory.protect('rwx')` + `writeU8` on APK-mapped
`.so` pages failed (access violation or silent no-op), even though
`Memory.protect` returned true. **`Interceptor.replace` worked** on the same
mappings.

Module discovery: `Process.enumerateModules()` does not list APK-embedded libs.
Fix: parse `/proc/self/maps` in the `android_dlopen_ext` `onLeave` hook, match
the split APK exec mapping at known file offsets.

### 6.4 EGL Crash from Persistent dlopen Hooks

Keeping `dlopen`/`android_dlopen_ext` hooks attached caused RenderThread
crashes:
- GPU `auto` → SIGSEGV in `libEGL.so egl_display_t::initialize → strstr`
- `swiftshader`/`software` → `Failed to create context, error =
  EGL_NOT_INITIALIZED`
- `swangle` and `host` GPU modes failed to boot the emulator

**Fix**: detach both dlopen hooks once both target libs are patched. EGL then
initializes normally.

### 6.5 JNI_OnLoad Thread Race

Detector threads spawn during `JNI_OnLoad` (inside `dlopen`, before our
`onLeave` runs) and can reach `exit(1)` before patches are applied.

Attempted fix: replace native `exit`/`_exit` with `pthread_exit(NULL)` to kill
only the detector thread → caused `SIGTRAP`/`SIGSEGV` (thread continued past
exit to `__stack_chk_fail`).

**Working fix**: hook `pthread_create` at script load. If `start_routine` falls
within `libwueszxzj`'s address range (`base..base+0xef000`), substitute a dummy
start routine returning `NULL`. Both detector threads are blocked before
executing.

### 6.6 Java `System.exit` Blocking

The SDK's coroutine calls `System.exit(0)`. Hooking `System.exit(int)` and
`Runtime.exit(int)` as no-ops (with stack logging) keeps the app alive.

---

## 7. Bypass Recipe

### 7.1 Environment

- **Emulator**: Android 13 / API 33, `google_apis`, x86_64, rooted.
  GPU: `hw.gpu.mode=auto`.
- **Frida**: `frida-server-16.7.19-android-x86_64` on device; `frida==16.7.19`
  Python package.

```bash
adb root
adb shell "setprop sys.oem_unlock_allowed 1; setprop sys.usb.configfs 1"
adb push frida-server-16.7.19-android-x86_64 /data/local/tmp/frida-server
adb shell chmod 755 /data/local/tmp/frida-server
adb shell /data/local/tmp/frida-server &
```

### 7.2 Spawn-Gated Launch

```bash
python launcher.py -p <package_name> -s bypass.js
```

### 7.3 Hook Summary

**At script load (before resume):**

1. **`pthread_create` hook** — if `start_routine` ∈ `libwueszxzj` range
   (maps: split APK offset `0x2db4000`, size `0xef000`),
   replace with dummy returning `NULL`. Blocks both detector threads.

2. **`android_dlopen_ext` / `dlopen` hook** — on `onLeave`:
   - `libfqvsvgwg.so` loaded → find base (maps offset `0xa5c000`), replace
     `base+0x50f30` with `return 0` (kills emulator fingerprint check).
   - `libwueszxzj.so` loaded → find base (maps offset `0x2db4000`):
     - `base+0x72680` (`rrr`) → JNI `NewStringUTF(env, "4.13.0")` via vtable
       index 167.
     - `base+0x7da20`, `base+0x7d520` → no-op void.
     - `base+0x67f50` → `return 0`.
   - Once both libs patched → **detach dlopen hooks** (prevents EGL crash).

**After resume (`Java.perform`):**

3. **`System.exit(int)` and `Runtime.exit(int)`** → log stack, return (no-op).

### 7.4 Verification

- App PID stays alive indefinitely.
- App renders full onboarding UI with functional navigation.
- No EGL crash; detector log appears from blocked path; no native `exit(1)`;
  no `doInitV` abort.

---

## 8. Address Index

| Lib | Address | Symbol / Purpose |
|---|---|---|
| `libfqvsvgwg.so` | `0x53e10` | `NativeInteractor_doInitV` (jmp → `0x517b0`) |
| | `0x517b0` | `doInitV` body (emulator checks) |
| | `0x50f30` | emulator product/fingerprint check → bool |
| | `0x506d0` | `sys.oem_unlock_allowed` reader |
| | `0x51ffb` | `call abort` (PLT `0x88fa0`) |
| `libwueszxzj.so` | `0x72680` | `NativeInteractor_rrr` (19 bytes) |
| | `0x75600` | detector thread entry |
| | `0x7da20` | Gum detector; exit at `0x7e052` |
| | `0x7d520` | Linker detector; exit at `0x7d8ac` |
| | `0x67f50` | Signal/integrity detector; exit at `0x683d9` |
| | `0x71780` | `NativeInteractor_dotTextFileHash` |
| | `0xecad0` | PLT `exit` |
| | `0xecb00` | PLT `abort` |
| `libapp.so` | — | `ReleaseAppProtectNativeBridge` JNI |
| `libsecurity.so` | — | Talsec native (`LIBFRIDAH`) |
| `libtoolChecker.so` | — | RootBeer native |

---

## 9. What Would Have Stopped This — Play Integrity

AppProtectt's five layers are all client-side. A production-grade defence
additionally binds each sensitive server request to a Google Play Integrity
verdict. Aspora makes no Play Integrity call; this section records what that
would change.

### How the verdict works

The app requests an encrypted integrity token from Google Play services and
forwards it to its own backend. The backend calls
`playintegrity.googleapis.com` `decodeIntegrityToken` and receives a JSON
payload with five sections:

| Field | Values | Meaning |
|---|---|---|
| `requestDetails` | package, `requestHash` / `nonce`, timestamp | must match the original request |
| `appIntegrity` | `PLAY_RECOGNIZED` / `UNRECOGNIZED_VERSION` / `UNEVALUATED` | binary + cert match Play records |
| `deviceIntegrity` | `MEETS_DEVICE_INTEGRITY`, `MEETS_BASIC_INTEGRITY`, `MEETS_STRONG_INTEGRITY` (or empty) | device trust |
| `accountDetails` | `LICENSED` / `UNLICENSED` / `UNEVALUATED` | Play entitlement |
| `environmentDetails` | app-access risk, Play Protect | optional |

### Verdict labels after the May 2025 change

Android 13+ device verdicts now require **hardware-backed key attestation**
(Android Platform Key Attestation from the TEE). Consequences:

| Label | Android 13+ requirement | Rooted emulator |
|---|---|---|
| `MEETS_BASIC_INTEGRITY` | key attestation root of trust is Google's | usually achievable |
| `MEETS_DEVICE_INTEGRITY` | locked bootloader + certified OEM image, hardware-backed | **fails** |
| `MEETS_STRONG_INTEGRITY` | DEVICE + recent security patches, all partitions | **fails** |
| *(empty)* | signs of tampering, hooking, root, emulator | **what a bypassed client gets** |

### Why it closes the gap

- The verdict is produced **server-side by Google** and verified by the
  **app's own backend** — nothing on the device can be hooked to change it.
- A Frida bypass of client checks is irrelevant: the server rejects the
  request before touching business logic.
- Binding the token with `requestHash` prevents replay; a missing token on
  a sensitive endpoint (payment, KYC) is the tell.

### Current bypass landscape (Dec 2026)

| Tool | Status | Achieves |
|---|---|---|
| PlayIntegrityFork (osm0sis) v19 | maintained | BASIC verdict; legacy DEVICE on Android ≤12 |
| PIF inject-s (KOWX712) v4.9 | maintained | same, ships no keybox |
| TrickyStore + leaked keybox | until revoked | can fake DEVICE on 13+ with extracted attestation keys |
| Emulator | — | no TEE → empty device verdict |

The hardware attestation requirement means software-only spoofing no longer
reaches `MEETS_DEVICE_INTEGRITY` on Android 13+.

### Implementation checklist for the defender

1. Request the token per sensitive action; send it with the request.
2. Verify `requestDetails.requestHash` + timestamp freshness server-side.
3. Check `appRecognitionVerdict == PLAY_RECOGNIZED`, `appLicensingVerdict == LICENSED`.
4. Fail **closed** on errors — quota, Play services missing, empty verdict.
5. Reject `isTestingResponse: true` in production.
6. Require the verdict on every privileged endpoint, not just login.
