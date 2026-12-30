#!/usr/bin/env python3
"""
Spawn-gated Frida launcher for AppProtectt bypass.

Spawns the target app in suspended state, attaches and loads the bypass script,
then resumes execution. This ensures native hooks are installed before
Application.onCreate runs — critical because detector threads spawn during
JNI_OnLoad (inside the first dlopen call).

Requirements:
    pip install frida==16.7.19
    frida-server 16.7.19 running on the device

    NOTE: Frida 17.x breaks the Java bridge (Java.perform throws ReferenceError).
          Use 16.7.19 for both the Python package and frida-server.

Usage:
    python launcher.py                          # USB device, default package
    python launcher.py -p com.example.app       # Custom package
    python launcher.py -d emulator-5554         # Specific device
    python launcher.py -s /path/to/bypass.js    # Custom script path
"""

import argparse
import os
import signal
import sys
import time

try:
    import frida
except ImportError:
    print("Error: frida not installed. Run: pip install frida==16.7.19")
    sys.exit(1)


DEFAULT_PACKAGE = "TARGET_PACKAGE"
DEFAULT_SCRIPT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "bypass.js")
RESUME_DELAY = 2.0  # seconds between script load and resume


def on_message(message, data):
    """Handle messages from the Frida script."""
    if message["type"] == "send":
        print(f"[script] {message['payload']}")
    elif message["type"] == "error":
        print(f"[error] {message.get('description', message)}", file=sys.stderr)
    else:
        print(f"[msg] {message}")


def get_device(device_id=None, timeout=10):
    """Get a Frida device by ID, or the first USB device."""
    if device_id:
        return frida.get_device(device_id, timeout=timeout)
    return frida.get_usb_device(timeout=timeout)


def main():
    parser = argparse.ArgumentParser(
        description="Spawn-gated Frida launcher for AppProtectt bypass",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
    %(prog)s -p com.example.app
    %(prog)s -d emulator-5554 -s bypass.js
    %(prog)s --resume-delay 3.0
        """,
    )
    parser.add_argument(
        "-p", "--package",
        default=DEFAULT_PACKAGE,
        help=f"Target package name (default: {DEFAULT_PACKAGE})",
    )
    parser.add_argument(
        "-d", "--device",
        default=None,
        help="Frida device ID (default: first USB device)",
    )
    parser.add_argument(
        "-s", "--script",
        default=DEFAULT_SCRIPT,
        help=f"Path to Frida bypass script (default: {DEFAULT_SCRIPT})",
    )
    parser.add_argument(
        "--resume-delay",
        type=float,
        default=RESUME_DELAY,
        help=f"Delay (seconds) between script load and resume (default: {RESUME_DELAY})",
    )
    parser.add_argument(
        "--timeout",
        type=int,
        default=10,
        help="Device connection timeout in seconds (default: 10)",
    )
    args = parser.parse_args()

    if args.package == DEFAULT_PACKAGE:
        print(f"Warning: using default package '{DEFAULT_PACKAGE}'. "
              f"Set with -p <package>", file=sys.stderr)

    # Read the bypass script
    if not os.path.isfile(args.script):
        print(f"Error: script not found: {args.script}", file=sys.stderr)
        sys.exit(1)

    with open(args.script, "r") as f:
        script_source = f.read()

    print(f"[*] Connecting to device: {args.device or 'USB'}...")
    try:
        device = get_device(args.device, timeout=args.timeout)
    except frida.TimedOutError:
        print("Error: device connection timed out. Is frida-server running?", file=sys.stderr)
        print("  adb shell /data/local/tmp/frida-server &", file=sys.stderr)
        sys.exit(1)

    print(f"[*] Device: {device.name}")
    print(f"[*] Spawning {args.package} (suspended)...")

    try:
        pid = device.spawn([args.package])
    except frida.ExecutableNotFoundError:
        print(f"Error: package '{args.package}' not found on device.", file=sys.stderr)
        sys.exit(1)

    print(f"[*] PID: {pid}")
    print(f"[*] Attaching...")

    session = device.attach(pid)
    session.on("detached", lambda reason, crash: print(f"\n[!] Detached: {reason}"))

    print(f"[*] Loading script: {args.script}")
    script = session.create_script(script_source)
    script.on("message", on_message)
    script.load()

    print(f"[*] Script loaded. Waiting {args.resume_delay}s before resume...")
    time.sleep(args.resume_delay)

    print(f"[*] Resuming PID {pid}...")
    device.resume(pid)
    print(f"[+] App running with bypass active. Press Ctrl+C to detach.\n")

    # Keep alive until interrupted
    try:
        signal.pause() if hasattr(signal, "pause") else _wait_forever()
    except KeyboardInterrupt:
        print("\n[*] Detaching...")
        try:
            script.unload()
            session.detach()
        except Exception:
            pass
        print("[*] Done.")


def _wait_forever():
    """Fallback for platforms without signal.pause (Windows)."""
    try:
        while True:
            time.sleep(3600)
    except KeyboardInterrupt:
        raise


if __name__ == "__main__":
    main()
