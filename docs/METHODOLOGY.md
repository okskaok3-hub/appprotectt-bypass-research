---
name: android-protection-bypass
description: Methodology for analyzing and bypassing Android anti-tamper, anti-root, anti-frida, and integrity-check SDKs. Use when reverse engineering Android app protections, bypassing emulator detection, defeating root/hook detection, or analyzing commercial protection SDKs.
---

# Android Protection Bypass Methodology

## 1. Reconnaissance

### Identify Protection SDKs

Decompile with jadx, then search for known package prefixes and native libs:

| SDK | Java/Kotlin signatures | Native libs |
|---|---|---|
| AppProtectt | `ai.protectt.app.security.*`, `NativeInteractor` | `libfqvsvgwg.so`, `libwueszxzj.so`, `libapp.so` (randomized names per build) |
| Talsec (freeRASP) | `com.aheaditec.talsec_security.*` | `libsecurity.so` |
| RootBeer | `com.scottyab.rootbeer.*` | `libtoolChecker.so` (often bundled via Sumsub KYC) |
| DexGuard / iXGuard | Obfuscated; look for `com.guardsquare.*` in assets | `libdexguard.so` |
| Promon SHIELD | `com.promon.shield.*` | `libshield.so` |
| Appdome | `com.appdome.*` | Various fused libs |
| Zimperium (zIAP) | `com.zimperium.*` | `libz9.*` |

**AndroidManifest.xml**: Check `<application android:debuggable>`, custom `<meta-data>` tags for SDK config keys, service declarations for background monitors.

**Native libs**: List all `.so` files. Random-looking names (e.g. `libfqvsvgwg.so`) often indicate protection SDKs. Cross-reference with `JNI_OnLoad` exports and registered native methods in Java.

**Tools**: jadx for Java decompilation (`jadx -d out/ base.apk`), Ghidra/IDA/zword for native `.so` analysis, `aapt dump xmltree` for manifest.

## 2. Protection Layer Taxonomy

### Emulator Detection
- **System properties**: `ro.product.model`, `ro.product.brand`, `ro.product.device`, `ro.hardware`, `ro.product.manufacturer`, `sys.oem_unlock_allowed`, `sys.usb.configfs`, `ro.kernel.qemu`
- **Build fields**: `Build.getRadioVersion()` (null on emulator), `Build.FINGERPRINT` (contains "generic"/"sdk"), `Build.HARDWARE` ("goldfish"/"ranchu")
- **Files**: `/dev/goldfish_pipe`, `/dev/qemu_pipe`, `/system/lib/libc_malloc_debug.so`, `/sys/qemu_trace`
- **Sensors**: Accelerometer/gyroscope returning constant values

### Root Detection
- **su binary**: `/system/bin/su`, `/system/xbin/su`, `/sbin/su`, `/data/local/su`
- **Magisk**: `/sbin/.magisk`, mount points in `/proc/self/mounts` containing `magisk`
- **Busybox**: `/system/xbin/busybox`
- **SELinux**: `getenforce` returning "Permissive"
- **RootBeer native**: `libtoolChecker.so` checks for su, magisk, busybox via native file access

### Frida/Hook Detection
- **Port scanning**: TCP connect to 27042 (default frida-server port)
- **Maps scanning**: Read `/proc/self/maps` looking for `frida-agent`, `frida-gadget`, `gmain`, `gum-js-loop`
- **Gum library detection**: Check for `frida_gum_*` symbols or memory patterns
- **dlopen monitoring**: Watch for unexpected library loads
- **Linker namespace checks**: Detect injected libraries via linker data structures
- **Signal-based**: Install handlers for SIGTRAP/SIGSEGV to detect breakpoints

### Integrity Checks
- **APK signature**: `PackageManager.getPackageInfo` with `GET_SIGNATURES`
- **Dex hash**: CRC32/SHA of `classes.dex`
- **Native lib hash**: Hash of `.so` files at runtime
- **Debuggable flag**: `ApplicationInfo.flags & FLAG_DEBUGGABLE` — some SDKs skip native protection entirely if set
- **Installer check**: `getInstallingPackageName()` must be a known store

### Runtime Termination
- **Java**: `System.exit(0)`, `Runtime.getRuntime().exit(0)`
- **Native**: `exit(1)`, `_exit(1)`, `abort()`, `raise(SIGABRT)`, `kill(getpid(), SIGKILL)`
- **Background threads**: `pthread_create` spawning detector loops that call `exit(1)` on detection
- **Signal handlers**: Custom SIGABRT/SIGSEGV handlers that terminate

### Server-Side (hardest to bypass)
- **Play Integrity API** / legacy SafetyNet attestation
- **Device binding**: Server stores device fingerprint, validates on each request
- **Challenge-response**: Server sends nonce, client signs with attestation key
- If none present → purely client-side protection (high-severity finding)

## 3. Bypass Techniques

### 3.1 System Property Spoofing
```bash
# Mutable properties — set before app launch
adb shell setprop sys.oem_unlock_allowed 0
adb shell setprop sys.usb.configfs 1
```
For read-only properties, hook `__system_property_get` in Frida:
```javascript
Interceptor.attach(Module.findExportByName(null, "__system_property_get"), {
    onEnter: function(args) { this.name = args[0].readCString(); this.buf = args[1]; },
    onLeave: function(ret) {
        if (this.name === "ro.product.model") this.buf.writeUtf8String("Pixel 6");
    }
});
```
Safe return values: `ro.product.model` → real device name, `ro.hardware` → "qcom", `ro.product.brand` → "google", `ro.kernel.qemu` → "0".

### 3.2 Native Function Replacement (Frida Interceptor)

**`Interceptor.replace()`** — full function replacement; use for detection functions that must return a specific value:
```javascript
Interceptor.replace(addr, new NativeCallback(function() { return 0; }, 'int', []));
```

**`Interceptor.attach()`** — observe/modify args and return; use when you need to selectively alter behavior:
```javascript
Interceptor.attach(addr, { onLeave: function(ret) { ret.replace(0); } });
```

**JNI return value spoofing** — when a native method must return a Java String via JNI:
```javascript
var versionStr = Memory.allocUtf8String("4.13.0");
Interceptor.replace(nativeMethodAddr, new NativeCallback(function(env, thiz) {
    var vt = env.readPointer();
    // JNIEnv vtable index 167 = NewStringUTF
    var NewStringUTF = new NativeFunction(
        vt.add(167 * Process.pointerSize).readPointer(),
        'pointer', ['pointer', 'pointer']
    );
    return NewStringUTF(env, versionStr);
}, 'pointer', ['pointer', 'pointer']));
```

**CRITICAL**: `Memory.patchCode()` and `Memory.protect('rwx')` + `writeU8` FAIL on file-backed APK mappings (mmap'd from the APK zip). The kernel ignores write permissions on file-backed pages. MUST use `Interceptor.replace()` instead.

### 3.3 Thread Blocking

Hook `pthread_create` to intercept detector threads before they run:
```javascript
var pthread_create = Module.findExportByName(null, "pthread_create");
var dummy = new NativeCallback(function(arg) { return NULL; }, 'pointer', ['pointer']);

Interceptor.attach(pthread_create, {
    onEnter: function(args) {
        var startRoutine = args[2];
        var base = getLibBase("wueszxzj"); // or target lib name
        if (base) {
            var offset = startRoutine.sub(base);
            if (offset.compare(ptr(0)) >= 0 && offset.compare(ptr(0xFFFFF)) < 0) {
                args[2] = dummy; // Replace with no-op
            }
        }
    }
});
```

Hook `pthread_create` BEFORE `dlopen` of the target library — detector threads spawn during `JNI_OnLoad` (inside the dlopen call itself). This is a race condition; spawn gating ensures the hook is in place.

**Why not replace `exit`/`_exit` with `pthread_exit`**: The detector thread's stack check logic continues after the failed exit and hits invalid state, causing SIGTRAP/SIGSEGV. Block at creation, not at termination.

### 3.4 Module Base Discovery

APK-embedded `.so` libs (not extracted) do NOT appear in `Process.enumerateModules()`. Find them via `/proc/self/maps`:
```javascript
function findModuleBase(expectedOffset) {
    var lines = File.readAllText("/proc/self/maps").split("\n");
    for (var i = 0; i < lines.length; i++) {
        var l = lines[i];
        if (l.indexOf("split_config.") === -1 && l.indexOf("base.apk") === -1) continue;
        var p = l.split(/\s+/);
        if (p.length < 6) continue;
        if (p[1].indexOf("x") !== -1 && parseInt(p[2], 16) === expectedOffset) {
            return ptr("0x" + p[0].split("-")[0]);
        }
    }
    return null;
}
```

Key facts:
- The file offset in maps (column 3) is the zip `data_start` (compressed data offset), NOT the local file header offset.
- ELF `p_vaddr = 0` means the module base equals the mapping start address.
- Split APKs use 16KB page alignment on modern Android.

### 3.5 dlopen Hook Pattern

```javascript
var patchedLibs = {};
["android_dlopen_ext", "dlopen"].forEach(function(sym) {
    var addr = Module.findExportByName(null, sym);
    if (!addr) return;
    Interceptor.attach(addr, {
        onEnter: function(args) { this.path = args[0].readCString(); },
        onLeave: function(ret) {
            if (this.path.indexOf("targetlib") !== -1 && !patchedLibs["targetlib"]) {
                patchedLibs["targetlib"] = true;
                // Apply patches here — library is now loaded
            }
            // Detach after all targets patched
            if (Object.keys(patchedLibs).length >= EXPECTED_COUNT) {
                Interceptor.detachAll(); // Or track and detach specific listeners
            }
        }
    });
});
```

**CRITICAL**: Detach dlopen hooks after all target libs are patched. Persistent hooks intercept every subsequent `dlopen` including EGL/GPU driver loads, causing:
- `eglInitialize` failures
- SIGSEGV in `libEGL.so` `strstr`
- `EGL_NOT_INITIALIZED` errors
- RenderThread crashes
- Blank screen with no crash

Use `onLeave` not `onEnter` — the library must be fully loaded (relocated, `JNI_OnLoad` complete) before patching.

### 3.6 Java-Side Hooks
```javascript
Java.perform(function() {
    // Block all exit calls
    Java.use("java.lang.System").exit.implementation = function(code) {
        console.log("[!] System.exit(" + code + ") blocked");
    };
    Java.use("java.lang.Runtime").exit.implementation = function(code) {
        console.log("[!] Runtime.exit(" + code + ") blocked");
    };

    // Find callers via stack trace
    // Java.use("android.util.Log").getStackTraceString(Java.use("java.lang.Exception").$new())
});
```

Hook detection getter methods on the SDK's interactor class to return safe values (false for `isRooted`, `isEmulator`, etc.).

### 3.7 Spawn Gating

```python
import frida
device = frida.get_usb_device()
pid = device.spawn(["com.target.package"])
session = device.attach(pid)
script = session.create_script(open("bypass.js").read())
script.load()          # Native hooks install NOW (before app runs)
device.resume(pid)     # App starts; Java.perform runs after VM init
```

- Native `Interceptor` hooks are active immediately at `script.load()`.
- `Java.perform` callbacks execute only after `resume()` when the Java VM is ready.
- Cannot use `Java.perform` for hooks that must be in place before `Application.onCreate`.
- Frida 17.x broke the built-in Java bridge — `Java.perform` throws `ReferenceError`. Use Frida 16.7.19.

## 4. Common Pitfalls

| Pitfall | Symptom | Fix |
|---|---|---|
| Frida 17.x removed Java bridge | `ReferenceError` in `Java.perform` | Downgrade to Frida 16.7.19 |
| `frida-ps` works but server is dead | Connects but no Java bridge / spawn fails | Frida 17 runs in helper mode; verify with `frida -U -f pkg` |
| `Memory.protect` returns true but writes fail | Patches silently don't apply; detection still triggers | File-backed pages; use `Interceptor.replace()` |
| Persistent dlopen hooks | Blank screen, EGL crashes, SIGSEGV in `libEGL.so` | Detach hooks after target libs patched |
| Detector threads spawn in JNI_OnLoad | Threads run before dlopen returns | Hook `pthread_create` before any dlopen of target lib |
| Replacing `exit` with `pthread_exit` | SIGTRAP/SIGSEGV from stack check continuation | Block threads at `pthread_create` instead |
| Emulator GPU mode `swiftshader`/`software` | EGL errors with persistent hooks or blank screen | Use `auto` GPU mode; `swangle`/`host` may also fail to boot |
| Native hooks not active at app start | Detection fires before hooks install | Use spawn gating, not attach mode |

## 5. Verification Checklist

- [ ] `adb shell pidof <package>` returns a PID that persists (>30 seconds)
- [ ] App renders UI normally — no blank screen, no immediate crash
- [ ] `adb logcat | grep -i "sigabrt\|fatal\|exit"` shows no kills
- [ ] System.exit hook logs show blocked calls (SDK still attempting termination = bypass working)
- [ ] No detector thread `exit(1)` in logcat
- [ ] Can interact with app features: login, navigation, core functionality
- [ ] App survives backgrounding and foregrounding

## 6. Security Assessment Framework

After achieving a working bypass, assess the protection's resilience:

| Finding | Severity | Indicator |
|---|---|---|
| No Play Integrity / SafetyNet attestation; purely client-side protection | High | No attestation API calls in decompiled code or network traffic |
| All termination via `System.exit` / `Runtime.exit`; no server-side session invalidation | Medium | All kill paths hookable from Java; server accepts requests after bypass |
| Hardcoded version/hash strings as integrity gates | Medium | Static string comparison in native code; trivially spoofable |
| No detector thread watchdog/heartbeat | Medium | Killed threads are never restarted; no periodic liveness check |
| `FLAG_DEBUGGABLE` skips native protection | Low | Setting debuggable=true in manifest causes SDK to skip native init |
| Detection results reported to server but not enforced | Low | Server receives "rooted=true" but doesn't block the session |

## 7. Tool Reference

| Tool | Purpose | Notes |
|---|---|---|
| Frida 16.7.19 | Dynamic instrumentation | Use 16.x for Java bridge; spawn mode for pre-onCreate hooks |
| jadx | Java/Kotlin decompilation | `jadx -d out/ base.apk`; use `--deobf` for obfuscated apps |
| Ghidra / IDA / zword | Native binary analysis | Identify detection functions, thread routines, JNI methods |
| Android Emulator | Test environment | API 33 x86_64 `google_apis`; root via `adb root`; GPU mode `auto` |
| adb | Device communication | `setprop`, `install-multiple` for split APKs, `logcat` for monitoring |
| apktool | APK unpacking/repacking | `apktool d app.apk`; resource extraction, manifest analysis |
| MobSF | Automated mobile analysis | Quick recon: permissions, exported components, hardcoded secrets |
| objection | Frida-based exploration | `objection -g pkg explore`; quick method tracing and class enumeration |
| GuerrillaMail / temp email | Account creation | OTP-based registration on emulator without real phone number |
