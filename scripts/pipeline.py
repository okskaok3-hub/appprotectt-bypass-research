#!/usr/bin/env python3
"""End-to-end AppProtectt bypass pipeline.

  1. fingerprint  — static scan of the APK set (no device)
  2. match        — look up protection libraries in the signature DB
  3. generate     — write target-specific bypass script from the signature
  4. deploy       — spawn-gated Frida launch on device + verdict

The manual reverse-engineering step (finding offsets in a NEW version) is the
only part not automated: when the lib hash is unknown, the pipeline stops and
asks you to add a signature entry to signatures/appprotectt.json.

Usage:
    python pipeline.py --apk-dir apk/ --dry-run
    python pipeline.py --apk-dir apk/ --device emulator-5554 --package tech.vance.app
    python pipeline.py --apk-dir apk/ --device emulator-5554 --package tech.vance.app --install

Requirements:
    pip install frida==16.7.19        (only for the device stage)
    frida-server 16.7.19 running on the device
    adb in PATH (or --adb)
"""

import argparse
import json
import os
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

from fingerprint import fingerprint, DEFAULT_DB  # noqa: E402
from generate_bypass import generate, DEFAULT_TEMPLATE  # noqa: E402

DEFAULT_OUT = os.path.join(HERE, "bypass.generated.js")
RESUME_DELAY = 2.0
SETTLE_SECONDS = 12.0

FATAL_MARKERS = ("Fatal signal", "SIGABRT", "SIGSEGV", "SIGILL", "SIGBUS")


def run(cmd, timeout=60):
    """Run a command; return (rc, stdout, stderr)."""
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return p.returncode, p.stdout, p.stderr
    except FileNotFoundError:
        return 127, "", f"command not found: {cmd[0]}"
    except subprocess.TimeoutExpired:
        return 124, "", f"timeout after {timeout}s: {' '.join(cmd)}"


def adb(args, serial=None, adb="adb", timeout=60):
    cmd = [adb] + (["-s", serial] if serial else []) + args
    return run(cmd, timeout=timeout)


def device_stage(package, script_path, serial, adb_bin, resume_delay, settle, install_apks):
    """Spawn-gated Frida launch + logcat verdict. Returns a result dict."""
    try:
        import frida
    except ImportError:
        return {"verdict": "ERROR", "reason": "frida not installed (pip install frida==16.7.19)"}

    if install_apks:
        print(f"[*] Installing {len(install_apks)} APKs...")
        rc, out, err = adb(["install-multiple", "-r"] + install_apks, serial, adb_bin, timeout=300)
        if rc != 0:
            return {"verdict": "ERROR", "reason": f"adb install-multiple failed: {err.strip() or out.strip()}"}
        print("[+] Installed")

    # clear logcat so the verdict only sees this launch
    adb(["logcat", "-c"], serial, adb_bin)

    print(f"[*] Connecting to Frida device {serial or '(usb)'}...")
    try:
        device = frida.get_device(serial, timeout=10) if serial else frida.get_usb_device(timeout=10)
    except Exception as e:  # noqa: BLE001
        return {"verdict": "ERROR", "reason": f"frida device connect failed: {e}"}

    print(f"[*] Device: {device.name} — spawning {package} (suspended)...")
    try:
        pid = device.spawn([package])
    except Exception as e:  # noqa: BLE001
        return {"verdict": "ERROR", "reason": f"spawn failed: {e}"}
    print(f"[*] PID {pid} — attaching + loading script...")

    with open(script_path, "r", encoding="utf-8") as f:
        script_source = f.read()

    session = device.attach(pid)
    detached = {"reason": None}

    def on_detached(reason, crash):
        detached["reason"] = reason

    session.on("detached", on_detached)
    script = session.create_script(script_source)
    script.on("message", lambda m, d: print(f"[script] {m.get('payload', m)}"))
    script.load()

    time.sleep(resume_delay)
    print(f"[*] Resuming PID {pid}...")
    device.resume(pid)

    # monitor
    deadline = time.time() + settle
    while time.time() < deadline:
        if detached["reason"]:
            break
        time.sleep(0.5)

    rc, pid_out, _ = adb(["shell", "pidof", package], serial, adb_bin, timeout=15)
    alive = bool(pid_out.strip())

    rc, dump, _ = adb(["shell", "dumpsys", "activity", "activities"], serial, adb_bin, timeout=30)
    resumed = package in dump and any(
        package in line and "ResumedActivity" in line for line in dump.splitlines()
    )

    rc, log, _ = adb(["logcat", "-d", "-v", "brief"], serial, adb_bin, timeout=30)
    fatal_lines = [ln for ln in log.splitlines() if any(m in ln for m in FATAL_MARKERS)]
    protect_lines = [ln for ln in log.splitlines() if "AppProtectt" in ln or "G-M..1.1" in ln]

    try:
        script.unload()
        session.detach()
    except Exception:  # noqa: BLE001
        pass

    result = {
        "pid": pid,
        "alive_after_settle": alive,
        "resumed_activity": resumed,
        "detached_reason": detached["reason"],
        "fatal_lines": fatal_lines[:20],
        "protectt_log_lines": protect_lines[:20],
    }

    if not alive:
        result["verdict"] = "FAIL"
        result["reason"] = "process died (RASP kill or crash)"
    elif fatal_lines:
        result["verdict"] = "FAIL"
        result["reason"] = "fatal signal in logcat"
    elif detached["reason"] and detached["reason"] != "process-terminated":
        result["verdict"] = "FAIL"
        result["reason"] = f"frida detached: {detached['reason']}"
    elif resumed:
        result["verdict"] = "PASS"
        result["reason"] = "app alive, main activity resumed, no fatal signal"
    else:
        result["verdict"] = "PASS"
        result["reason"] = "app alive, no fatal signal (activity not detected in dumpsys)"
    return result


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--apk", action="append", default=[], help="APK file (repeatable)")
    ap.add_argument("--apk-dir", action="append", default=[], help="Directory of APKs (repeatable)")
    ap.add_argument("--db", default=DEFAULT_DB, help="Signature database JSON")
    ap.add_argument("--template", default=DEFAULT_TEMPLATE, help="bypass.js template")
    ap.add_argument("--out", default=DEFAULT_OUT, help="generated script path")
    ap.add_argument("--dry-run", action="store_true", help="stop after generating the script")
    ap.add_argument("--package", default=None, help="Target package (default: from signature)")
    ap.add_argument("--device", default=None, help="adb/frida serial, e.g. emulator-5554")
    ap.add_argument("--adb", default="adb", help="adb binary (default: adb)")
    ap.add_argument("--install", action="store_true", help="adb install-multiple the scanned APKs first")
    ap.add_argument("--resume-delay", type=float, default=RESUME_DELAY, help="seconds before resume")
    ap.add_argument("--settle", type=float, default=SETTLE_SECONDS, help="seconds to monitor after resume")
    ap.add_argument("--report", default=None, help="write JSON report to this path")
    args = ap.parse_args()

    paths = args.apk + args.apk_dir
    if not paths:
        ap.error("give --apk or --apk-dir")

    # 1. fingerprint
    print("[1/4] Fingerprinting APK set (static)...")
    fp = fingerprint(paths, args.db)
    print(f"      detected={fp['detected']} dex_hits={fp['dex_hits']} version={fp['version']}")
    if not fp["detected"]:
        print("[!] AppProtectt not detected", file=sys.stderr)
        sys.exit(1)

    # 2. match
    print("[2/4] Matching protection libraries against signature DB...")
    if not fp["match"]:
        print(
            "[!] Unknown protection lib hash — no signature match.\n"
            "    Reverse the libs and add an entry to signatures/appprotectt.json:\n"
            + "\n".join(f"      {l['role']}: {l['path']} sha256={l['sha256']}" for l in fp["libs"]),
            file=sys.stderr,
        )
        sys.exit(2)
    entry = fp["match"]["entry"]
    print(f"      matched AppProtectt {entry['sdk_version']} ({entry['app']} {entry.get('app_version','')})")

    # 3. generate
    print("[3/4] Generating target-specific bypass script...")
    script = generate(entry, args.template)
    with open(args.out, "w", encoding="utf-8", newline="\n") as f:
        f.write(script)
    print(f"      wrote {args.out}")

    if args.dry_run:
        print("[+] Dry run complete — script ready for device stage")
        return

    # 4. deploy
    package = args.package or entry.get("app")
    if not package:
        print("[!] --package required (no app in signature entry)", file=sys.stderr)
        sys.exit(2)
    if not args.device:
        print("[!] --device required for the device stage (or use --dry-run)", file=sys.stderr)
        sys.exit(2)

    print(f"[4/4] Device stage: {package} on {args.device}...")
    install_apks = []
    if args.install:
        from fingerprint import collect_apks

        install_apks = collect_apks(paths)
    result = device_stage(
        package, args.out, args.device, args.adb, args.resume_delay, args.settle, install_apks
    )

    print()
    print(f"VERDICT: {result['verdict']} — {result.get('reason', '')}")
    if result.get("fatal_lines"):
        print("Fatal lines:")
        for ln in result["fatal_lines"]:
            print("  " + ln)
    if result.get("protectt_log_lines"):
        print("AppProtectt log lines:")
        for ln in result["protectt_log_lines"]:
            print("  " + ln)

    if args.report:
        report = {
            "fingerprint": fp,
            "signature": {"sdk_version": entry.get("sdk_version"), "app": entry.get("app")},
            "script": args.out,
            "device_result": result,
        }
        with open(args.report, "w", encoding="utf-8") as f:
            json.dump(report, f, indent=2)
        print(f"[+] report written to {args.report}")

    sys.exit(0 if result["verdict"] == "PASS" else 1)


if __name__ == "__main__":
    main()
