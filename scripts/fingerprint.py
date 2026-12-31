#!/usr/bin/env python3
"""Static APK fingerprinter for AppProtectt RASP.

Detects the AppProtectt SDK in an APK set without a device:
  * scans DEX files for `ai.protectt` class markers
  * scans native libraries for AppProtectt marker strings and classifies
    them (emulator detection / detector + integrity)
  * extracts the SDK version from the detector library
  * hashes protection libraries and matches them against the signature DB

Output JSON is consumed by generate_bypass.py and pipeline.py.

Usage:
    python fingerprint.py --apk-dir apk/
    python fingerprint.py --apk base.apk --apk split_config.x86_64.apk
    python fingerprint.py --apk-dir apk/ --db ../signatures/appprotectt.json --out fp.json
"""

import argparse
import hashlib
import json
import os
import re
import sys
import zipfile

# Marker strings observed in AppProtectt native libraries.
# Strong (detector/integrity lib): the SDK logs under the "AppProtectt" tag
# and emits "G-M..1.1" strings. Weak markers appear in all protection libs.
STRONG_MARKERS = (b"AppProtectt", b"G-M..1.1")
WEAK_MARKERS = (b"protectt", b"/rtqe/ugnh/", b"app_protectt_jwt_token")

DEX_MARKER = b"ai.protectt"
VERSION_RE = re.compile(rb"^\d+\.\d+\.\d+$")
PRINTABLE_RE = re.compile(rb"[ -~]{4,}")
LIB_RE = re.compile(r"^lib/[^/]+/[^/]+\.so$")

DEFAULT_DB = os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "..", "signatures", "appprotectt.json"
)


def open_apks(path):
    """Yield (name, ZipFile) for a .apk, or nested .apk members of .apks/.xapk."""
    z = zipfile.ZipFile(path)
    nested = [n for n in z.namelist() if n.endswith(".apk")]
    if nested:
        for n in nested:
            import io

            yield f"{os.path.basename(path)}!{n}", zipfile.ZipFile(io.BytesIO(z.read(n)))
    else:
        yield os.path.basename(path), z


def collect_apks(paths):
    """Expand files/dirs into a list of APK paths."""
    out = []
    for p in paths:
        if os.path.isdir(p):
            for name in sorted(os.listdir(p)):
                if name.endswith(".apk") or name.endswith(".apks") or name.endswith(".xapk"):
                    out.append(os.path.join(p, name))
        else:
            out.append(p)
    return out


def scan_dex(z):
    """Return (hit_count, sample_strings) for `ai.protectt` in DEX files."""
    hits = 0
    samples = set()
    for name in z.namelist():
        if not name.endswith(".dex"):
            continue
        data = z.read(name)
        hits += data.count(DEX_MARKER)
        for s in PRINTABLE_RE.findall(data):
            if DEX_MARKER in s:
                samples.add(s.decode("ascii", "replace"))
    return hits, sorted(samples)[:12]


def scan_libs(z, apk_name):
    """Scan native libs for AppProtectt markers; return classified lib records."""
    libs = []
    for name in z.namelist():
        if not LIB_RE.match(name):
            continue
        data = z.read(name)
        strings = PRINTABLE_RE.findall(data)
        strong = any(m in s for s in strings for m in STRONG_MARKERS)
        weak = any(m in s.lower() for s in strings for m in WEAK_MARKERS)
        if not (strong or weak):
            continue
        role = "detector" if strong else "emulator"
        versions = sorted({s.decode("ascii") for s in strings if VERSION_RE.match(s)})
        libs.append(
            {
                "apk": apk_name,
                "path": name,
                "role": role,
                "size": len(data),
                "sha256": hashlib.sha256(data).hexdigest(),
                "version_candidates": versions,
            }
        )
    return libs


def load_db(path):
    if not path or not os.path.isfile(path):
        return {"entries": []}
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


def build_sha_index(db):
    idx = {}
    for i, entry in enumerate(db.get("entries", [])):
        for role, lib in entry.get("libs", {}).items():
            if lib.get("sha256"):
                idx[lib["sha256"]] = (i, role)
    return idx


def match_db(libs, db):
    """Match scanned libs against the signature DB by sha256."""
    idx = build_sha_index(db)
    for lib in libs:
        hit = idx.get(lib["sha256"])
        if hit:
            i, role = hit
            lib["db_match"] = {"entry_index": i, "role": role}
            entry = db["entries"][i]
            return {"entry_index": i, "entry": entry}
    return None


def fingerprint(apk_paths, db_path=DEFAULT_DB):
    """Run the full static scan. Returns a JSON-serialisable dict."""
    db = load_db(db_path)
    all_apks = collect_apks(apk_paths)

    dex_hits = 0
    dex_samples = []
    libs = []
    for apk in all_apks:
        for name, z in open_apks(apk):
            h, s = scan_dex(z)
            dex_hits += h
            dex_samples.extend(s)
            libs.extend(scan_libs(z, name))

    # de-duplicate libs by sha256 (same lib may appear in several splits)
    seen = set()
    uniq = []
    for lib in libs:
        if lib["sha256"] in seen:
            continue
        seen.add(lib["sha256"])
        uniq.append(lib)
    libs = uniq

    match = match_db(libs, db)
    if match:
        version = match["entry"].get("sdk_version")
    else:
        cands = []
        for lib in libs:
            if lib["role"] == "detector":
                cands.extend(lib["version_candidates"])
        uniq_c = sorted(set(cands))
        version = uniq_c[0] if len(uniq_c) == 1 else None

    return {
        "sdk": "AppProtectt",
        "detected": dex_hits > 0 or bool(libs),
        "dex_hits": dex_hits,
        "dex_samples": sorted(set(dex_samples))[:12],
        "version": version,
        "libs": libs,
        "match": match,
    }


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--apk", action="append", default=[], help="APK file (repeatable)")
    ap.add_argument("--apk-dir", action="append", default=[], help="Directory of APKs (repeatable)")
    ap.add_argument("--db", default=DEFAULT_DB, help="Signature database JSON")
    ap.add_argument("--out", default=None, help="Write JSON fingerprint to this file")
    args = ap.parse_args()

    paths = args.apk + args.apk_dir
    if not paths:
        ap.error("give --apk or --apk-dir")

    fp = fingerprint(paths, args.db)
    text = json.dumps(fp, indent=2)
    if args.out:
        with open(args.out, "w", encoding="utf-8") as f:
            f.write(text + "\n")
        print(f"[+] fingerprint written to {args.out}", file=sys.stderr)
    print(text)

    if not fp["detected"]:
        print("[!] AppProtectt not detected in this APK set", file=sys.stderr)
        sys.exit(1)
    if fp["match"]:
        print(
            f"[+] matched signature: AppProtectt {fp['match']['entry'].get('sdk_version')} "
            f"({fp['match']['entry'].get('app')})",
            file=sys.stderr,
        )
    else:
        print("[!] no signature match — unknown lib hash (see libs[].sha256)", file=sys.stderr)


if __name__ == "__main__":
    main()
