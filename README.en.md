# Defensive Security Lab Scanner

Defensive hardening audit for **localhost and your own lab** — HTTP headers, application config, log detection, and an OWASP Top 10 checklist. Written in Python (standard library only), with tests and CI.

> 🇧🇷 Versão em português: [README.md](README.md)

## Scope and limits (by design)

This project is **defensive**. It helps you harden your own lab service and learn to read attack signals in your logs.

**What it does**

- Sends **exactly one plain GET** to a `localhost`/`127.0.0.1`/`::1` target (or a private lab IP, only with explicit confirmation that the lab is yours) and analyzes the response headers.
- Reviews a local JSON config file (debug on, weak secret, open CORS, TLS verification off, …) without ever printing secret values.
- Analyzes **your own** access log (Apache/Nginx combined format) and detects patterns: auth-failure bursts, 404 bursts, known scanner user-agents, and requests for sensitive paths.
- Generates an OWASP Top 10 (2021) checklist stating, per category, what is automated here and what still needs manual review.

**What it does NOT do — and refuses to do**

- ❌ No scanning third parties: public targets are refused in code (`target.py`), including the cloud metadata address (`169.254.169.254`) and lab hostnames that resolve to a public IP.
- ❌ No payloads, no fuzzing, no route/directory enumeration.
- ❌ No brute force and no login attempts (it only *detects* that pattern in your log).
- ❌ No exploitation, no bypasses, no following redirects to another host.

Testing a system you do not own requires the owner's formal authorization and professional pentest tooling — not this project.

## Usage

Requires Python 3.11+. No external dependencies.

```bash
git clone https://github.com/IranVilacas/defensive-security-lab-scanner.git
cd defensive-security-lab-scanner
export PYTHONPATH=src          # or: pip install -e .

# 1) Audit your own locally running service (e.g. python -m http.server 8000)
python -m lab_scanner scan http://127.0.0.1:8000/

# Private-IP lab (only if it is yours — both flags are required)
python -m lab_scanner scan http://192.168.1.10:8000/ --allow-private-lab --confirm-own-lab

# 2) Analyze saved headers, config and logs (sample files included)
python -m lab_scanner headers examples/headers.example.json --https
python -m lab_scanner config  examples/lab-config.example.json
python -m lab_scanner logs    examples/sample-access.log

# 3) OWASP checklist
python -m lab_scanner checklist

# JSON output / English / fail CI on high findings
python -m lab_scanner --lang en --format json logs examples/sample-access.log
python -m lab_scanner --fail-on high config examples/lab-config.example.json
```

A public target is refused (exit code 2):

```bash
$ python -m lab_scanner scan https://example.com/
error: target refused: only localhost / *.localhost (or a confirmed *.local/*.lab lab) hostnames are allowed
```

## What is checked

| Area | Checks |
|---|---|
| Headers | CSP (missing / `unsafe-inline`/`unsafe-eval`), HSTS on HTTPS, `X-Content-Type-Options`, clickjacking protection, Referrer-Policy, Permissions-Policy, version disclosure (`Server`/`X-Powered-By`), CORS `*` (with credentials = high), cookies missing `HttpOnly`/`Secure`/`SameSite` |
| Config (JSON) | `debug` on, weak/short secret, CORS/`allowed_hosts` wildcard, TLS verification off, session cookie without `Secure`, password minimum < 12 |
| Logs | ≥10 401/403 failures from one IP, ≥20 404s from one IP, known scanner user-agent, requests to `/.env`, `/.git`, traversal, etc., 5xx error burst |
| Checklist | OWASP Top 10 (2021) A01–A10 with automated vs. manual coverage |

Every finding carries severity, an OWASP reference, minimal evidence, and a suggested fix in PT/EN, plus a 0–100 posture score.

> ⚠️ **Tool honesty:** "no findings" only means the automated checks above passed. It does not prove the absence of vulnerabilities (injection, access control, and business logic need code review/testing in your lab).

## Architecture

```
src/lab_scanner/
  target.py       # allow-list: loopback by default; private lab only when confirmed
  scanner.py      # one GET to the allowed target; never follows redirects
  headers.py      # pure header/cookie/CORS analysis
  config_check.py # local JSON config review (never leaks secrets)
  log_analysis.py # detection over your own logs (combined format)
  checklist.py    # OWASP Top 10: automated vs. manual
  findings.py     # finding model + scoring
  report.py       # PT/EN Markdown report
  cli.py          # scan/headers/config/logs/checklist commands
tests/            # unittest (stdlib) — includes a local 127.0.0.1 server
examples/         # synthetic headers/config/log to experiment with
docs/             # lab usage notes
.github/workflows/ci.yml  # tests on Python 3.11/3.12 + anti-public-target smoke test
```

Decisions worth highlighting:

- **The target lock is the main feature**, not a README warning: it runs before any socket and has dedicated tests (public IPs, metadata, credentials in URL, lab DNS pointing outside).
- **Zero dependencies**: runs anywhere with Python 3.11+; CI installs nothing.
- **Pure analysis functions** (`headers`, `config`, `logs`) separated from the single network touchpoint (`scanner.py`) — easy to test and audit.

## Tests

```bash
PYTHONPATH=src python -m unittest discover -s tests -v
```

Tests start an ephemeral HTTP server on `127.0.0.1`, assert the scan makes **exactly one** request, and that a public target is blocked before any connection.

## Roadmap

- [ ] YAML/TOML config support in addition to JSON
- [ ] Time-window log detection (burst within X minutes, not just totals)
- [ ] Simple HTML report from the JSON output
- [ ] Diff two reports (before/after hardening)

## License

MIT — see [LICENSE](LICENSE). Use only on systems you own or with formal authorization.
