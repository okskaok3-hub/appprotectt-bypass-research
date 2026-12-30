/**
 * AppProtectt SDK — Complete Frida Bypass Script
 *
 * Defeats all five protection layers:
 *   1. Native emulator abort (doInitV)
 *   2. Version-gated integrity check (rrr → "4.13.0")
 *   3. Background detector threads (pthread_create interception)
 *   4. Java-side System.exit kill paths
 *   5. Third-party SDK checks (blocked indirectly via thread/exit hooks)
 *
 * Usage:
 *   frida -U -f <package> -l bypass.js --no-pause
 *   OR via launcher.py (recommended for spawn-gated timing)
 *
 * Requirements:
 *   - Frida 16.7.19 (17.x breaks Java bridge)
 *   - Rooted Android emulator, API 33, x86_64
 *   - System properties pre-set:
 *       adb shell setprop sys.oem_unlock_allowed 1
 *       adb shell setprop sys.usb.configfs 1
 *
 * IMPORTANT: All offsets are target-specific. Update CONFIG for your binary.
 */

"use strict";

// ============================================================================
// CONFIGURATION (target-specific — update for each app version)
// ============================================================================

const CONFIG = {
    // Split APK containing native libs (x86_64 build)
    APK_NAME: "split_config.x86_64.apk",

    // libfqvsvgwg.so — emulator detection library
    LIB_EMULATOR: {
        NAME: "fqvsvgwg",                // Library name (without lib/.so)
        MAP_OFFSET: 0xa5c000,            // File offset in APK mmap (from /proc/self/maps)
        FINGERPRINT_CHECK: 0x50f30,      // sub_50f30: product fingerprint check → bool
    },

    // libwueszxzj.so — detector threads + integrity checks
    LIB_DETECTOR: {
        NAME: "wueszxzj",                // Library name (without lib/.so)
        MAP_OFFSET: 0x2db4000,           // File offset in APK mmap
        SIZE: 0xef000,                   // Total mapped size (for pthread range check)
        RRR_FUNC: 0x72680,              // NativeInteractor_rrr (returns version string)
        VERSION_STRING: "4.13.0",        // Expected version — must match exactly
        JNI_NEW_STRING_UTF_INDEX: 167,   // JNIEnv vtable index for NewStringUTF
        DETECTORS: [0x7da20, 0x7d520],   // Detector functions to no-op (void return)
        DETECTOR_RET0: [0x67f50],        // Detector functions to replace with return 0
    },
};

// ============================================================================
// UTILITY: Find executable base address from /proc/self/maps
// ============================================================================

/**
 * Scan /proc/self/maps for the first executable mapping of the split APK
 * at the given file offset. Since these libs are mapped directly from the
 * APK (p_vaddr = 0), the mapping start address IS the module base.
 *
 * @param {number} fileOffset - Expected file offset in the APK mapping
 * @returns {NativePointer|null} - Base address or null if not found
 */
function findBaseByMapOffset(fileOffset) {
    var lines = File.readAllText("/proc/self/maps").split("\n");
    for (var i = 0; i < lines.length; i++) {
        var line = lines[i];

        // Only look at mappings from our split APK
        if (line.indexOf(CONFIG.APK_NAME) === -1) continue;

        var parts = line.split(/\s+/);
        if (parts.length < 6) continue;

        // Check: executable permission AND correct file offset
        if (parts[1].indexOf("x") !== -1 && parseInt(parts[2], 16) === fileOffset) {
            return ptr("0x" + parts[0].split("-")[0]);
        }
    }
    return null;
}

// ============================================================================
// LAYER 3: Block detector threads via pthread_create interception
// ============================================================================
// This MUST be installed at script load time (before resume), because
// libwueszxzj.so spawns detector threads during JNI_OnLoad — which runs
// inside dlopen, before our dlopen onLeave callback fires.
//
// Strategy: hook pthread_create globally. If start_routine falls within
// libwueszxzj's address range, replace it with a dummy that returns NULL.
// The threads are created but do nothing.

console.log("[*] Installing pthread_create hook (detector thread blocker)");

var pthreadCreate = Module.findExportByName(null, "pthread_create");
var dummyStartRoutine = new NativeCallback(function (arg) {
    return NULL;
}, "pointer", ["pointer"]);

Interceptor.attach(pthreadCreate, {
    onEnter: function (args) {
        var base = findBaseByMapOffset(CONFIG.LIB_DETECTOR.MAP_OFFSET);
        if (base !== null) {
            var routineOffset = args[2].sub(base);
            // Check if start_routine is within the detector library's range
            if (routineOffset.compare(ptr(0)) >= 0 &&
                routineOffset.compare(ptr(CONFIG.LIB_DETECTOR.SIZE)) < 0) {
                console.log("[+] Blocked detector thread: start_routine at offset 0x" +
                    routineOffset.toString(16));
                args[2] = dummyStartRoutine;
            }
        }
    },
});

// ============================================================================
// LAYERS 1 & 2: Patch native libs as they load via dlopen hook
// ============================================================================
// We hook android_dlopen_ext and dlopen to intercept library loading.
// On each library's onLeave, we find its base and patch critical functions.
//
// CRITICAL: Detach dlopen hooks after both libs are patched. Keeping them
// attached causes EGL initialization crashes (SIGSEGV in libEGL.so strstr).

console.log("[*] Installing dlopen hooks (native lib patcher)");

var versionStr = Memory.allocUtf8String(CONFIG.LIB_DETECTOR.VERSION_STRING);
var libsPatched = { emulator: false, detector: false };
var dlopenHooks = [];

["android_dlopen_ext", "dlopen"].forEach(function (sym) {
    var addr = Module.findExportByName(null, sym);
    if (!addr) return;

    var hook = Interceptor.attach(addr, {
        onEnter: function (args) {
            var pathPtr = args[0];
            this.path = pathPtr ? pathPtr.readCString() : "";
        },
        onLeave: function (retval) {
            if (!this.path) return;

            // --- LAYER 1: Patch emulator fingerprint check ---
            if (!libsPatched.emulator &&
                this.path.indexOf(CONFIG.LIB_EMULATOR.NAME) !== -1) {

                var base = findBaseByMapOffset(CONFIG.LIB_EMULATOR.MAP_OFFSET);
                if (base) {
                    console.log("[+] Patching " + CONFIG.LIB_EMULATOR.NAME +
                        " at base " + base);

                    // Replace fingerprint check with return 0 (not an emulator)
                    Interceptor.replace(
                        base.add(CONFIG.LIB_EMULATOR.FINGERPRINT_CHECK),
                        new NativeCallback(function () { return 0; }, "int", [])
                    );

                    libsPatched.emulator = true;
                    console.log("[+] Emulator fingerprint check → return 0");
                }
            }

            // --- LAYER 2 & 3: Patch detector lib functions ---
            if (!libsPatched.detector &&
                this.path.indexOf(CONFIG.LIB_DETECTOR.NAME) !== -1) {

                var base = findBaseByMapOffset(CONFIG.LIB_DETECTOR.MAP_OFFSET);
                if (base) {
                    console.log("[+] Patching " + CONFIG.LIB_DETECTOR.NAME +
                        " at base " + base);

                    // --- Spoof rrr() to return the expected version string ---
                    // rrr() is a JNI function: jstring rrr(JNIEnv* env, jobject thiz)
                    // We call NewStringUTF via the JNI vtable to return "4.13.0"
                    Interceptor.replace(
                        base.add(CONFIG.LIB_DETECTOR.RRR_FUNC),
                        new NativeCallback(function (env, thiz) {
                            var vtable = env.readPointer();
                            var newStringUTF = new NativeFunction(
                                vtable.add(CONFIG.LIB_DETECTOR.JNI_NEW_STRING_UTF_INDEX *
                                    Process.pointerSize).readPointer(),
                                "pointer",
                                ["pointer", "pointer"]
                            );
                            return newStringUTF(env, versionStr);
                        }, "pointer", ["pointer", "pointer"])
                    );
                    console.log("[+] rrr() → returns '" +
                        CONFIG.LIB_DETECTOR.VERSION_STRING + "'");

                    // --- No-op detector functions (void return) ---
                    var noopVoid = new NativeCallback(function () {}, "void", []);
                    CONFIG.LIB_DETECTOR.DETECTORS.forEach(function (offset) {
                        Interceptor.replace(base.add(offset), noopVoid);
                        console.log("[+] Detector 0x" + offset.toString(16) + " → no-op");
                    });

                    // --- No-op detector functions (return 0) ---
                    var noopRet0 = new NativeCallback(function () {
                        return 0;
                    }, "uint64", []);
                    CONFIG.LIB_DETECTOR.DETECTOR_RET0.forEach(function (offset) {
                        Interceptor.replace(base.add(offset), noopRet0);
                        console.log("[+] Detector 0x" + offset.toString(16) + " → return 0");
                    });

                    libsPatched.detector = true;
                }
            }

            // --- Detach dlopen hooks once both libs are patched ---
            // This prevents EGL crashes caused by Interceptor on dlopen
            if (libsPatched.emulator && libsPatched.detector) {
                console.log("[+] Both libs patched — detaching dlopen hooks");
                dlopenHooks.forEach(function (h) { h.detach(); });
            }
        },
    });

    dlopenHooks.push(hook);
});

// ============================================================================
// LAYER 4: Block all Java-side kill paths
// ============================================================================
// Every enforcement action (detector threads, rule engine, integrity check)
// ultimately calls System.exit() or Runtime.exit(). Hooking both as no-ops
// neutralizes all kill paths.

console.log("[*] Installing System.exit / Runtime.exit hooks");

Java.perform(function () {
    var System = Java.use("java.lang.System");
    System.exit.implementation = function (code) {
        console.log("[!] System.exit(" + code + ") blocked");
        // Intentionally empty — do not exit
    };

    var Runtime = Java.use("java.lang.Runtime");
    Runtime.exit.implementation = function (code) {
        console.log("[!] Runtime.exit(" + code + ") blocked");
        // Intentionally empty — do not exit
    };

    console.log("[+] Java exit hooks installed");
});

console.log("[*] AppProtectt bypass fully loaded — all 5 layers defeated");
