#!/usr/bin/env python3
"""Generate a target-specific bypass.js from a signature entry.

Reads a signature entry (from the signature DB or a fingerprint JSON with a
`match`) and rewrites the CONFIG block of scripts/bypass.js for that target.

Usage:
    python generate_bypass.py --fingerprint fp.json --out bypass.generated.js
    python generate_bypass.py --db ../signatures/appprotectt.json --entry 0
    python generate_bypass.py --db ../signatures/appprotectt.json --entry 0 --print
"""

import argparse
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
DEFAULT_TEMPLATE = os.path.join(HERE, "bypass.js")
DEFAULT_DB = os.path.join(HERE, "..", "signatures", "appprotectt.json")
DEFAULT_OUT = os.path.join(HERE, "bypass.generated.js")

CONFIG_RE = re.compile(r"const CONFIG = \{.*?\n\};", re.S)


def _hex(v):
    """Normalise an offset (int or '0x..' string) to a JS hex literal."""
    if isinstance(v, int):
        return hex(v)
    s = str(v).strip()
    if not s.startswith("0x"):
        s = hex(int(s, 0))
    return s


def _lib_name(name):
    """'libfqvsvgwg.so' -> 'fqvsvgwg' (NAME is matched against dlopen paths)."""
    if name.startswith("lib") and name.endswith(".so"):
        return name[3:-3]
    return name


def build_config_block(entry):
    """Build the JS CONFIG block for a signature entry."""
    emu = entry["libs"]["emulator"]
    det = entry["libs"]["detector"]
    detectors = ", ".join(_hex(x) for x in det.get("detectors", []))
    ret0 = ", ".join(_hex(x) for x in det.get("detector_ret0", []))
    apk_name = entry.get("apk") or "split_config.x86_64.apk"

    return (
        "const CONFIG = {\n"
        "    // Split APK containing native libs (x86_64 build)\n"
        f'    APK_NAME: "{apk_name}",\n'
        "\n"
        f"    // {emu['name']} — emulator detection library\n"
        "    LIB_EMULATOR: {\n"
        f'        NAME: "{_lib_name(emu["name"])}",\n'
        f"        MAP_OFFSET: {_hex(emu['map_offset'])},\n"
        f"        FINGERPRINT_CHECK: {_hex(emu['fingerprint_check'])},\n"
        "    },\n"
        "\n"
        f"    // {det['name']} — detector threads + integrity checks\n"
        "    LIB_DETECTOR: {\n"
        f'        NAME: "{_lib_name(det["name"])}",\n'
        f"        MAP_OFFSET: {_hex(det['map_offset'])},\n"
        f"        SIZE: {_hex(det['size_mapped'])},\n"
        f"        RRR_FUNC: {_hex(det['rrr'])},\n"
        f'        VERSION_STRING: "{det["version_string"]}",\n'
        f"        JNI_NEW_STRING_UTF_INDEX: {det['jni_new_string_utf_index']},\n"
        f"        DETECTORS: [{detectors}],\n"
        f"        DETECTOR_RET0: [{ret0}],\n"
        "    },\n"
        "};"
    )


def generate(entry, template_path=DEFAULT_TEMPLATE):
    """Return the bypass script text with CONFIG replaced for `entry`."""
    with open(template_path, "r", encoding="utf-8") as f:
        template = f.read()
    if not CONFIG_RE.search(template):
        raise ValueError(f"CONFIG block not found in {template_path}")
    block = build_config_block(entry)
    out = CONFIG_RE.sub(lambda _m: block, template, count=1)
    # sanity: every required key made it in
    for key in ("APK_NAME", "LIB_EMULATOR", "LIB_DETECTOR", "FINGERPRINT_CHECK", "RRR_FUNC", "DETECTORS"):
        if key not in out:
            raise ValueError(f"generated script missing key: {key}")
    return out


def load_entry_from_fingerprint(path):
    with open(path, "r", encoding="utf-8") as f:
        fp = json.load(f)
    match = fp.get("match")
    if not match or "entry" not in match:
        raise SystemExit(
            "[!] fingerprint has no signature match — reverse the libs and add an entry "
            "to signatures/appprotectt.json first"
        )
    return match["entry"]


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    src = ap.add_mutually_exclusive_group(required=True)
    src.add_argument("--fingerprint", help="fingerprint JSON produced by fingerprint.py")
    src.add_argument("--db", help="signature database JSON")
    ap.add_argument("--entry", type=int, default=0, help="entry index in the DB (default 0)")
    ap.add_argument("--template", default=DEFAULT_TEMPLATE, help="bypass.js template")
    ap.add_argument("--out", default=DEFAULT_OUT, help="output path")
    ap.add_argument("--print", dest="print_only", action="store_true", help="print instead of writing")
    args = ap.parse_args()

    if args.fingerprint:
        entry = load_entry_from_fingerprint(args.fingerprint)
    else:
        with open(args.db, "r", encoding="utf-8") as f:
            db = json.load(f)
        entries = db.get("entries", [])
        if not entries:
            raise SystemExit("[!] signature DB is empty")
        entry = entries[args.entry]

    script = generate(entry, args.template)
    if args.print_only:
        print(script)
    else:
        with open(args.out, "w", encoding="utf-8", newline="\n") as f:
            f.write(script)
        print(f"[+] wrote {args.out} (AppProtectt {entry.get('sdk_version')}, {entry.get('app')})", file=sys.stderr)


if __name__ == "__main__":
    main()
