"""Single-request audit of an allow-listed lab target.

Exactly one plain GET is sent to a target that already passed
``validate_target``. No payloads, no fuzzing, no credential attempts,
no path enumeration, no redirect chasing to another host.
"""

from __future__ import annotations

import http.client
import ssl
from dataclasses import dataclass
from urllib.parse import urlparse

from .findings import Finding, score
from .headers import analyze_headers
from .target import validate_target

USER_AGENT = "DefensiveLabScanner/0.1 (own-lab hardening audit)"


class BlockedTargetError(ValueError):
    """Raised when the allow-list refuses a target."""


@dataclass(frozen=True)
class ScanResult:
    url: str
    status: int
    headers: tuple[tuple[str, str], ...]
    findings: tuple[Finding, ...]
    score: int

    def to_dict(self) -> dict:
        return {
            "url": self.url,
            "status": self.status,
            "score": self.score,
            "headers": dict(self.headers),
            "findings": [f.to_dict() for f in self.findings],
        }


def scan_url(
    url: str,
    *,
    allow_private_lab: bool = False,
    confirm_own_lab: bool = False,
    timeout: float = 3.0,
    max_bytes: int = 65_536,
) -> ScanResult:
    check = validate_target(
        url, allow_private_lab=allow_private_lab, confirm_own_lab=confirm_own_lab
    )
    if not check.allowed:
        raise BlockedTargetError(f"target refused: {check.reason}")

    parsed = urlparse(url)
    is_https = parsed.scheme == "https"
    port = parsed.port or (443 if is_https else 80)
    path = parsed.path or "/"
    if parsed.query:
        path = f"{path}?{parsed.query}"

    if is_https:
        conn: http.client.HTTPConnection = http.client.HTTPSConnection(
            parsed.hostname, port, timeout=timeout,
            context=ssl.create_default_context(),
        )
    else:
        conn = http.client.HTTPConnection(parsed.hostname, port, timeout=timeout)
    try:
        conn.request("GET", path, headers={"User-Agent": USER_AGENT, "Accept": "*/*"})
        response = conn.getresponse()
        response.read(max_bytes)  # drain a bounded slice; body is not analyzed
        headers = tuple((k, v) for k, v in response.getheaders())
        status = response.status
    finally:
        conn.close()

    findings = analyze_headers(headers, is_https=is_https)
    if 300 <= status < 400:
        location = dict((k.lower(), v) for k, v in headers).get("location", "")
        findings.append(Finding(
            "scan-redirect", "info",
            f"Resposta é um redirecionamento ({status}) — audite o destino separadamente se for seu",
            f"Response is a redirect ({status}) — audit the destination separately if it is yours",
            "Esta ferramenta não segue redirecionamentos automaticamente.",
            "This tool does not follow redirects automatically.",
            evidence=location[:120]))
    return ScanResult(url, status, headers, tuple(findings), score(findings))
