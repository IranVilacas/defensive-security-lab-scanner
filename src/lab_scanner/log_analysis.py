"""Detection over the owner's own access logs.

This is blue-team log review: it counts patterns that suggest someone
probed *your* service (auth-failure bursts, 404 bursts, known scanner
user-agents, requests for sensitive paths). It generates no traffic,
no payloads and no login attempts.
"""

from __future__ import annotations

import re
from collections import Counter
from dataclasses import dataclass

from .findings import Finding

# Apache/Nginx combined log format.
_COMBINED = re.compile(
    r'^(?P<ip>\S+) \S+ \S+ \[[^\]]+\] "(?P<method>[A-Z]+) (?P<path>\S+) [^"]*" '
    r"(?P<status>\d{3}) \S+(?: \"[^\"]*\" \"(?P<ua>[^\"]*)\")?"
)

_SCANNER_UAS = ("sqlmap", "nikto", "nmap", "masscan", "zgrab", "nuclei", "dirbuster", "gobuster")
# Sensitive paths whose *appearance in your log* is a detection signal.
_SENSITIVE_PATHS = ("/.env", "/.git", "/wp-admin", "/wp-login", "/phpmyadmin", "/.aws")


@dataclass(frozen=True)
class LogEntry:
    ip: str
    method: str
    path: str
    status: int
    user_agent: str = ""


def parse_log(text: str) -> list[LogEntry]:
    entries: list[LogEntry] = []
    for line in text.splitlines():
        match = _COMBINED.match(line.strip())
        if match:
            entries.append(LogEntry(
                ip=match.group("ip"),
                method=match.group("method"),
                path=match.group("path"),
                status=int(match.group("status")),
                user_agent=match.group("ua") or "",
            ))
    return entries


def analyze_logs(
    entries: list[LogEntry],
    *,
    auth_failure_threshold: int = 10,
    not_found_threshold: int = 20,
    server_error_threshold: int = 20,
) -> list[Finding]:
    findings: list[Finding] = []

    auth_failures = Counter(e.ip for e in entries if e.status in {401, 403})
    for ip, count in auth_failures.most_common():
        if count >= auth_failure_threshold:
            findings.append(Finding(
                "log-auth-failure-burst", "high",
                f"{count} falhas de autenticação (401/403) de {ip} — possível força bruta contra você",
                f"{count} auth failures (401/403) from {ip} — possible brute force against you",
                "Ative rate-limit/lockout progressivo e MFA; revise as contas afetadas.",
                "Enable rate limiting/progressive lockout and MFA; review affected accounts.",
                owasp="A07:2021 Identification and Authentication Failures",
                evidence=f"{ip} x{count}"))

    not_found = Counter(e.ip for e in entries if e.status == 404)
    for ip, count in not_found.most_common():
        if count >= not_found_threshold:
            findings.append(Finding(
                "log-404-burst", "medium",
                f"{count} respostas 404 para {ip} — possível varredura de rotas",
                f"{count} 404 responses to {ip} — possible route scanning",
                "Revise as rotas pedidas; considere WAF/rate-limit para IPs abusivos.",
                "Review requested routes; consider WAF/rate limiting for abusive IPs.",
                owasp="A09:2021 Security Logging and Monitoring Failures",
                evidence=f"{ip} x{count}"))

    scanner_hits = Counter(
        e.ip for e in entries
        if any(token in e.user_agent.lower() for token in _SCANNER_UAS)
    )
    for ip, count in scanner_hits.most_common():
        findings.append(Finding(
            "log-scanner-ua", "medium",
            f"User-agent de ferramenta de varredura vindo de {ip} ({count} requisições)",
            f"Scanner user-agent from {ip} ({count} requests)",
            "Confirme se foi um teste autorizado seu; se não, trate como reconhecimento hostil.",
            "Confirm it was your own authorized test; otherwise treat as hostile recon.",
            owasp="A09:2021 Security Logging and Monitoring Failures",
            evidence=f"{ip} x{count}"))

    sensitive = Counter(
        e.ip for e in entries
        if any(e.path.lower().startswith(p) for p in _SENSITIVE_PATHS) or "../" in e.path
    )
    for ip, count in sensitive.most_common():
        findings.append(Finding(
            "log-sensitive-path", "medium",
            f"{count} pedidos a caminhos sensíveis/traversal vindos de {ip}",
            f"{count} sensitive-path/traversal requests from {ip}",
            "Garanta que esses caminhos retornam 404 e nunca exponha .env/.git no servidor.",
            "Ensure those paths return 404 and never expose .env/.git on the server.",
            owasp="A01:2021 Broken Access Control",
            evidence=f"{ip} x{count}"))

    server_errors = sum(1 for e in entries if e.status >= 500)
    if server_errors >= server_error_threshold:
        findings.append(Finding(
            "log-5xx-burst", "low",
            f"{server_errors} erros 5xx no período — verifique estabilidade e logs da aplicação",
            f"{server_errors} 5xx errors in the period — check stability and app logs",
            "Correlacione com deploys e exceções; erros verbosos vazam detalhes internos.",
            "Correlate with deploys and exceptions; verbose errors leak internals.",
            owasp="A09:2021 Security Logging and Monitoring Failures",
            evidence=f"5xx x{server_errors}"))

    return findings
