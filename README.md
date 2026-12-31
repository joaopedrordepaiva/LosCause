# LosCause — MagicAjax.NET LosFormatter RCE Exploit

## 📋 Overview

**LosCause** is an exploit for the **MagicAjax.NET unauthenticated remote code execution vulnerability** (CVE-PENDING) discovered in mock testing environments.

---

## 🎯 Quick Start

### Detect Vulnerability
```bash
python3 loscause.py http://target/page.aspx --test-only
```

### Execute Command
```bash
python3 loscause.py http://target/page.aspx --command "cmd.exe /c whoami" --verbose
```

---

## 🚀 Usage

### Syntax
```bash
python3 loscause.py (--test-only | --command CMD) [--timeout TIMEOUT]
                   [--verify-tls] [--user-agent USER_AGENT] [--verbose]
                   [--output FILE] [--format {terminal,json}] [-h]
                   url
```

### Arguments

**Target:**
- `url` — Target .aspx URL (e.g., http://target/path/page.aspx)

**Exploitation (choose one):**
- `--test-only` — Only run differential sink test, do not exploit
- `--command CMD` — Command to execute (e.g., "cmd.exe /c whoami")

**Connection:**
- `--timeout TIMEOUT` — Request timeout in seconds (default: 15.0)
- `--verify-tls` — Verify TLS certificate (default: off)
- `--user-agent USER_AGENT` — HTTP User-Agent header
- `--verbose` — Print raw requests and responses

**Output:**
- `--output FILE` — Write JSON results to file
- `--format {terminal,json}` — Output format (default: terminal)
- `-h, --help` — Show help message and exit

### Exit Codes
```
0 — not vulnerable or no command executed
1 — RCE confirmed (HTTP 500 / gadget fired)
2 — error or unreachable target
```

---

## ⚠️ Disclaimer

This tool is provided for **educational and authorized testing purposes only**. Users are responsible for ensuring they have explicit written authorization before testing any system or network. Unauthorized access to computer systems is illegal. Use only in controlled lab environments or with proper authorization from system owners.

