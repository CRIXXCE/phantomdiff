# PhantomDiff

**Forensic CLI detector for invisible anomalies in source code and datasets.**

Standard `diff` tools only show what your eyes can see. **PhantomDiff** catches silent threats and data-corruption bugs that break pipelines invisibly:
- Zero-width characters (`\u200b`, `\ufeff`)
- Bidirectional Trojan Source overrides (`\u202e`)
- Cyrillic/Greek homoglyphs masquerading as Latin variables or IDs
- Mixed `CRLF`/`LF` line endings and silent encoding shifts

## Zero Dependencies
Runs on pure Python 3 standard library. No `pip install` required.

## Quick Start
```bash
python phantomdiff.py path/to/your/file.csv
```
# Scan a file
python phantomdiff.py path/to/your/file.csv

# Auto-sanitize invisible characters (creates a .bak backup)
python phantomdiff.py path/to/your/file.csv --fix

## Roadmap
- [ ] Recursive directory scanning
- [ ] GitHub Action integration for CI/CD PR checks
- [x] Auto-sanitizer mode (`--fix`)

## Contributing
Pull requests are welcome! Check the open issues or propose a new anomaly rule.
