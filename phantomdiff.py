#!/usr/bin/env python3
"""
PhantomDiff - Forensic detector and auto-sanitizer for invisible characters,
homoglyphs, and silent encoding anomalies in code and data files.
"""

import argparse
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

def scan_file(filepath: Path, fix: bool = False):
    findings = []
    try:
        raw = filepath.read_bytes()
    except Exception as e:
        print(f"[ERROR] Cannot read {filepath}: {e}")
        sys.exit(1)

    has_mixed_eol = b"\r\n" in raw and b"\n" in raw.replace(b"\r\n", b"")
    if has_mixed_eol:
        findings.append(("FILE", "EOL", "Mixed CRLF and LF line endings detected"))

    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        findings.append(("FILE", "ENC", "Non-UTF-8 encoding detected (potential silent corruption)"))
        text = raw.decode("latin-1", errors="replace")

    for line_num, line in enumerate(text.splitlines(), start=1):
        for col, ch in enumerate(line, start=1):
            if ch in INVISIBLE_CHARS:
                findings.append((f"L{line_num}:C{col}", hex(ord(ch)), INVISIBLE_CHARS[ch]))
            elif ord(ch) > 127:
                name = unicodedata.name(ch, "UNKNOWN")
                if "CYRILLIC" in name or "GREEK" in name:
                    findings.append((f"L{line_num}:C{col}", hex(ord(ch)), f"Potential Homoglyph ({name})"))

    if not findings:
        print(f"[CLEAN] {filepath}: No invisible anomalies detected.")
        return

    print(f"[ALERT] {filepath}: {len(findings)} anomaly(ies) found:")
    for loc, code, desc in findings:
        print(f"  - {loc} [{code}]: {desc}")

    if fix:
        backup_path = filepath.with_suffix(filepath.suffix + ".bak")
        shutil.copy2(filepath, backup_path)

        sanitized = text.replace("\r\n", "\n").replace("\r", "\n")
        sanitized = sanitized.replace("\u00a0", " ")
        for ch in INVISIBLE_CHARS:
            if ch != "\u00a0":
                sanitized = sanitized.replace(ch, "")

        filepath.write_text(sanitized, encoding="utf-8", newline="\n")
        print(f"[FIXED] Sanitized {filepath} (backup saved to {backup_path.name}).")
        print("  Note: Homoglyphs were reported only and require manual review.")

def main():
    parser = argparse.ArgumentParser(
        description="Forensic CLI detector and sanitizer for invisible anomalies in code and datasets."
    )
    parser.add_argument("file", type=Path, help="Path to the file to scan")
    parser.add_argument(
        "--fix",
        action="store_true",
        help="Auto-sanitize invisible characters and normalize line endings (creates a .bak backup)",
    )
    args = parser.parse_args()
    scan_file(args.file, fix=args.fix)

if __name__ == "__main__":
    main()
