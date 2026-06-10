# AIGuard

**AI-Generated Code Security Scanner**

AIGuard is a blazing fast security scanner built in Rust to detect the most widespread, high-impact developer problem of 2026: **The insecurity of AI-generated code at scale**.

As AI coding assistants have become ubiquitous, developers are merging generated code 3–4× faster than they can verify it. This has created a "verification crisis" where 45% of AI-generated code contains OWASP Top 10 vulnerabilities, and security findings are introduced at 10× the normal rate.

AIGuard specifically targets the anti-patterns hallucinated by AI tools:
- Hardcoded secrets and API keys
- Command and SQL injection flaws
- Weak cryptography
- Insecure deserialization (like `pickle` and `yaml`)
- "Slopsquatting" and wildcard dependency versions

## Approach

AIGuard uses a high-performance regex engine written in Rust to scan codebases line-by-line. Unlike traditional static analysis tools that are too slow for real-time AI generation, AIGuard is designed for sub-10ms scans.

**Key Features:**
- **Zero-cost abstraction:** Written in Rust for maximum speed.
- **False-positive reduction:** Automatically suppresses findings in placeholder text (e.g., `YOUR_API_KEY`, `example123`).
- **Comprehensive rules:** 401 built-in rules targeting secrets, vulnerabilities, dependency risks, and config errors.
- **CI/CD Ready:** Exits with code `1` if critical or high vulnerabilities are detected, `0` otherwise. Output available in colored terminal or JSON formats.

## Build & Run

### Prerequisites
- Rust and Cargo (stable toolchain)

### Build
```bash
cargo build --release
```

### Run
To scan a directory (e.g., `test_samples/`):
```bash
./target/release/aiguard test_samples/
```

To output results as JSON:
```bash
./target/release/aiguard test_samples/ --format json
```

To fail only on Critical severity:
```bash
./target/release/aiguard test_samples/ --min-severity critical
```

## Example Output

```text
  ╭──────────────────────────────────────────────────────────╮
  │  🛡  AIGuard v0.1.0                                                │
  │  AI-Generated Code Security Scanner                              │
  ╰──────────────────────────────────────────────────────────╯

  Scanning: test_samples/

   CRITICAL 

    ✗ VLN-001 SQL Injection via String Formatting
    ├─ File:  test_samples/vulnerable_app.py:28:12
    ├─ Code:  cursor.execute(f"SELECT * FROM users WHERE id = {user_id}")
    └─ Fix:   Use parameterized queries: cursor.execute("SELECT * FROM users WHERE id = %s", (user_id,))

... [truncated for brevity] ...

  ══════════════════════════════════════════════════════════════
    Summary
  ──────────────────────────────────────────────────────────────
    Files scanned:  4          Critical:  12
    Files skipped:  0          High:      14
    Total findings: 35         Medium:    9
    Scan time:      7ms        Low:       0
  ══════════════════════════════════════════════════════════════
    Result: FAIL (12 critical, 14 high findings)
  ══════════════════════════════════════════════════════════════
```

## License

This project is licensed under the **GNU General Public License v3.0 or later** (GPL-3.0-or-later). See the [LICENSE](LICENSE) file for more details.
