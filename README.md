# PhantomDiff

**Forensic CLI detector and auto-sanitizer for invisible anomalies in source code and datasets.**

Standard `diff` tools only show what your eyes can see. **PhantomDiff** catches silent threats and data-corruption bugs that break pipelines invisibly:
- Zero-width characters (`\u200b`, `\ufeff`)
- Bidirectional Trojan Source overrides (`\u202e`)
- Cyrillic/Greek homoglyphs masquerading as Latin variables or IDs
- Mixed `CRLF`/`LF` line endings and silent encoding shifts

## Zero Dependencies
Runs on pure Python 3 standard library. No `pip install` required.

## Quick Start
```bash
# Scan a single file
python phantomdiff.py path/to/your/file.csv

# Recursively scan a whole directory
python phantomdiff.py ./my-project --recursive

# Auto-sanitize invisible characters (creates a .bak backup)
python phantomdiff.py path/to/your/file.csv --fix

# Output JSON for CI/CD pipelines (exits with code 1 if anomalies are found)
python phantomdiff.py ./my-project -r --json
```

## Roadmap
- [x] Recursive directory scanning (`-r` / `--recursive`)
- [x] GitHub Action integration for CI/CD PR checks
- [x] Auto-sanitizer mode (`--fix`)
- [x] JSON output mode (`--json`)

## Contributing
Pull requests are welcome! Read [CONTRIBUTING.md](CONTRIBUTING.md) to get started.
