"""Defensive analysis of HTTP response headers and cookies.

Pure function over a header mapping: it sends nothing and tries nothing.
It only reports missing/weak hardening on a response the owner already
obtained from their own lab service.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping

from .findings import Finding


def _norm(headers: Mapping[str, str] | Iterable[tuple[str, str]]) -> dict[str, list[str]]:
    items = headers.items() if isinstance(headers, Mapping) else headers
    out: dict[str, list[str]] = {}
    for name, value in items:
        out.setdefault(name.strip().lower(), []).append(value.strip())
    return out


def analyze_headers(
    headers: Mapping[str, str] | Iterable[tuple[str, str]],
    *,
    is_https: bool = False,
) -> list[Finding]:
    h = _norm(headers)
    findings: list[Finding] = []

    def add(*args, **kwargs):
        findings.append(Finding(*args, **kwargs))

    def first(name: str) -> str | None:
        values = h.get(name)
        return values[0] if values else None

    # Content-Security-Policy (OWASP A03/A05)
    csp = first("content-security-policy")
    if not csp:
        add("hdr-csp-missing", "medium",
            "Content-Security-Policy ausente", "Missing Content-Security-Policy",
            "Defina uma CSP restritiva (ex.: default-src 'self').",
            "Set a restrictive CSP (e.g. default-src 'self').",
            owasp="A05:2021 Security Misconfiguration")
    else:
        lowered = csp.lower()
        if "unsafe-inline" in lowered or "unsafe-eval" in lowered:
            add("hdr-csp-unsafe", "medium",
                "CSP permite unsafe-inline/unsafe-eval",
                "CSP allows unsafe-inline/unsafe-eval",
                "Remova unsafe-* e use nonces/hashes para scripts.",
                "Remove unsafe-* and use nonces/hashes for scripts.",
                owasp="A03:2021 Injection", evidence=csp[:120])

    # HSTS only makes sense over HTTPS.
    if is_https and not first("strict-transport-security"):
        add("hdr-hsts-missing", "medium",
            "Strict-Transport-Security ausente em HTTPS",
            "Missing Strict-Transport-Security on HTTPS",
            "Adicione HSTS (ex.: max-age=31536000; includeSubDomains).",
            "Add HSTS (e.g. max-age=31536000; includeSubDomains).",
            owasp="A02:2021 Cryptographic Failures")

    if (first("x-content-type-options") or "").lower() != "nosniff":
        add("hdr-nosniff", "low",
            "X-Content-Type-Options ausente ou diferente de nosniff",
            "X-Content-Type-Options missing or not nosniff",
            "Defina X-Content-Type-Options: nosniff.",
            "Set X-Content-Type-Options: nosniff.",
            owasp="A05:2021 Security Misconfiguration")

    xfo = (first("x-frame-options") or "").upper()
    if xfo not in {"DENY", "SAMEORIGIN"} and "frame-ancestors" not in (csp or "").lower():
        add("hdr-frame", "low",
            "Proteção contra clickjacking ausente (X-Frame-Options/frame-ancestors)",
            "No clickjacking protection (X-Frame-Options/frame-ancestors)",
            "Defina X-Frame-Options: SAMEORIGIN ou CSP frame-ancestors 'self'.",
            "Set X-Frame-Options: SAMEORIGIN or CSP frame-ancestors 'self'.",
            owasp="A05:2021 Security Misconfiguration")

    if not first("referrer-policy"):
        add("hdr-referrer", "low",
            "Referrer-Policy ausente", "Missing Referrer-Policy",
            "Defina Referrer-Policy: no-referrer ou strict-origin-when-cross-origin.",
            "Set Referrer-Policy: no-referrer or strict-origin-when-cross-origin.",
            owasp="A05:2021 Security Misconfiguration")

    if not first("permissions-policy"):
        add("hdr-permissions", "info",
            "Permissions-Policy ausente", "Missing Permissions-Policy",
            "Restrinja APIs do navegador que o app não usa (câmera, microfone, geolocalização).",
            "Restrict browser APIs the app does not use (camera, microphone, geolocation).",
            owasp="A05:2021 Security Misconfiguration")

    # Information disclosure
    for name in ("server", "x-powered-by", "x-aspnet-version"):
        value = first(name)
        if value and any(ch.isdigit() for ch in value):
            add(f"hdr-disclosure-{name}", "low",
                f"Cabeçalho {name} expõe versão: {value}",
                f"{name} header discloses a version: {value}",
                "Remova ou generalize cabeçalhos de versão.",
                "Remove or generalize version headers.",
                owasp="A05:2021 Security Misconfiguration", evidence=value)

    # CORS: wildcard origin together with credentials is the dangerous combo.
    acao = first("access-control-allow-origin")
    acac = (first("access-control-allow-credentials") or "").lower() == "true"
    if acao == "*" and acac:
        add("hdr-cors-wildcard-credentials", "high",
            "CORS permite qualquer origem com credenciais",
            "CORS allows any origin with credentials",
            "Liste origens explícitas; nunca combine '*' com credenciais.",
            "List explicit origins; never combine '*' with credentials.",
            owasp="A05:2021 Security Misconfiguration")
    elif acao == "*":
        add("hdr-cors-wildcard", "low",
            "CORS permite qualquer origem (*)", "CORS allows any origin (*)",
            "Restrinja Access-Control-Allow-Origin às origens necessárias.",
            "Restrict Access-Control-Allow-Origin to the origins you need.",
            owasp="A05:2021 Security Misconfiguration")

    # Cookies
    for cookie in h.get("set-cookie", []):
        lowered = cookie.lower()
        name = cookie.split("=", 1)[0].strip() or "cookie"
        missing = []
        if "httponly" not in lowered:
            missing.append("HttpOnly")
        if is_https and "secure" not in lowered:
            missing.append("Secure")
        if "samesite" not in lowered:
            missing.append("SameSite")
        if missing:
            add("hdr-cookie-flags", "medium",
                f"Cookie '{name}' sem: {', '.join(missing)}",
                f"Cookie '{name}' missing: {', '.join(missing)}",
                "Defina HttpOnly, Secure (HTTPS) e SameSite=Lax/Strict nos cookies de sessão.",
                "Set HttpOnly, Secure (HTTPS) and SameSite=Lax/Strict on session cookies.",
                owasp="A07:2021 Identification and Authentication Failures",
                evidence=name)

    return findings
