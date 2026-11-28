#!/usr/bin/env python3
"""
PhantomDiff - Forensic detector for invisible characters, homoglyphs,
and silent encoding anomalies in code and data files.
"""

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

def scan_file(filepath: Path):
    findings = []
    try:
        raw = filepath.read_bytes()
    except Exception as e:
        print(f"[ERROR] Cannot read {filepath}: {e}")
        return

    # Check mixed line endings
    if b"\r\n" in raw and b"\n" in raw.replace(b"\r\n", b""):
        findings.append(("FILE", 0, "Mixed CRLF and LF line endings detected"))

    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        findings.append(("FILE", 0, "Non-UTF-8 encoding detected (potential silent corruption)"))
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
    else:
        print(f"[ALERT] {filepath}: {len(findings)} anomaly(ies) found:")
        for loc, code, desc in findings:
            print(f"  - {loc} [{code}]: {desc}")

if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: python phantomdiff.py <file_path>")
        sys.exit(1)
    scan_file(Path(sys.argv[1]))
