#!/usr/bin/env python3
"""
PhantomDiff - Forensic detector and auto-sanitizer for invisible characters,
homoglyphs, and silent encoding anomalies in code and data files.
"""

import argparse
import json
import shutil
import sys
import unicodedata
from pathlib import Path

INVISIBLE_CHARS = {
    "\u200b": "ZERO WIDTH SPACE",
    "\u200c": "ZERO WIDTH NON-JOINER",
    "\u200d": "ZERO WIDTH JOINER",
    "\ufeff": "BYTE ORDER MARK (BOM)",
    "\u202e": "RIGHT-TO-LEFT OVERRIDE (Trojan Source Risk)",
    "\u00a0": "NO-BREAK SPACE",
}

IGNORED_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", "dist", "build"}

def is_binary(raw: bytes) -> bool:
    return b"\x00" in raw[:8192]

def scan_file(filepath: Path, fix: bool = False) -> dict:
    findings = []
    try:
        raw = filepath.read_bytes()
    except Exception as e:
        return {"file": str(filepath), "error": str(e), "findings": [], "fixed": False}

    if is_binary(raw):
        return {"file": str(filepath), "skipped": "binary", "findings": [], "fixed": False}

    has_mixed_eol = b"\r\n" in raw and b"\n" in raw.replace(b"\r\n", b"")
    if has_mixed_eol:
        findings.append({"location": "FILE", "code": "EOL", "description": "Mixed CRLF and LF line endings detected"})

    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        findings.append({"location": "FILE", "code": "ENC", "description": "Non-UTF-8 encoding detected (potential silent corruption)"})
        text = raw.decode("latin-1", errors="replace")

    for line_num, line in enumerate(text.splitlines(), start=1):
        for col, ch in enumerate(line, start=1):
            if ch in INVISIBLE_CHARS:
                findings.append({"location": f"L{line_num}:C{col}", "code": hex(ord(ch)), "description": INVISIBLE_CHARS[ch]})
            elif ord(ch) > 127:
                name = unicodedata.name(ch, "UNKNOWN")
                if "CYRILLIC" in name or "GREEK" in name:
                    findings.append({"location": f"L{line_num}:C{col}", "code": hex(ord(ch)), "description": f"Potential Homoglyph ({name})"})

    fixed = False
    if fix and findings:
        backup_path = filepath.with_suffix(filepath.suffix + ".bak")
        shutil.copy2(filepath, backup_path)

        sanitized = text.replace("\r\n", "\n").replace("\r", "\n")
        sanitized = sanitized.replace("\u00a0", " ")
        for ch in INVISIBLE_CHARS:
            if ch != "\u00a0":
                sanitized = sanitized.replace(ch, "")

        filepath.write_text(sanitized, encoding="utf-8", newline="\n")
        fixed = True

    return {"file": str(filepath), "findings": findings, "fixed": fixed}

def collect_targets(target: Path, recursive: bool) -> list[Path]:
    if target.is_file():
        return [target]
    if target.is_dir():
        if not recursive:
            print(f"[ERROR] {target} is a directory. Use -r / --recursive to scan directories.", file=sys.stderr)
            sys.exit(2)
        files = []
        for path in target.rglob("*"):
            if path.is_file() and not any(part in IGNORED_DIRS for part in path.parts):
                files.append(path)
        return sorted(files)
    print(f"[ERROR] Path not found: {target}", file=sys.stderr)
    sys.exit(2)

def main():
    parser = argparse.ArgumentParser(
        description="Forensic CLI detector and sanitizer for invisible anomalies in code and datasets."
    )
    parser.add_argument("target", type=Path, help="File or directory path to scan")
    parser.add_argument("-r", "--recursive", action="store_true", help="Recursively scan directories")
    parser.add_argument("--fix", action="store_true", help="Auto-sanitize invisible characters and normalize line endings (.bak backup)")
    parser.add_argument("--json", action="store_true", dest="as_json", help="Output results in JSON format for CI/CD")
    args = parser.parse_args()

    targets = collect_targets(args.target, args.recursive)
    results = [scan_file(f, fix=args.fix) for f in targets]
    total_anomalies = sum(len(r["findings"]) for r in results)

    if args.as_json:
        print(json.dumps({"total_anomalies": total_anomalies, "results": results}, indent=2))
    else:
        for r in results:
            if r.get("skipped"):
                continue
            if r.get("error"):
                print(f"[ERROR] {r['file']}: {r['error']}")
            elif not r["findings"]:
                print(f"[CLEAN] {r['file']}: No invisible anomalies detected.")
            else:
                print(f"[ALERT] {r['file']}: {len(r['findings'])} anomaly(ies) found:")
                for f in r["findings"]:
                    print(f"  - {f['location']} [{f['code']}]: {f['description']}")
                if r["fixed"]:
                    print(f"  [FIXED] Sanitized {r['file']} (backup saved as .bak). Homoglyphs require manual review.")

    sys.exit(1 if total_anomalies > 0 and not args.fix else 0)

if __name__ == "__main__":
    main()
