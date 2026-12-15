"""Defensive review of a local JSON application config (own lab only).

Reads a file the owner provides and flags risky settings. It never
connects anywhere and never prints secret values back.
"""

from __future__ import annotations

from typing import Any

from .findings import Finding

_WEAK_SECRETS = {"", "secret", "changeme", "change-me", "dev", "test", "password", "123456"}


def _walk(node: Any, path: str = ""):
    if isinstance(node, dict):
        for key, value in node.items():
            yield f"{path}.{key}" if path else str(key), str(key).lower(), value
            yield from _walk(value, f"{path}.{key}" if path else str(key))
    elif isinstance(node, list):
        for i, value in enumerate(node):
            yield from _walk(value, f"{path}[{i}]")


def analyze_config(config: dict) -> list[Finding]:
    findings: list[Finding] = []
    for path, key, value in _walk(config):
        if key in {"debug", "debug_mode"} and value is True:
            findings.append(Finding(
                "cfg-debug", "high",
                f"Modo debug ligado ({path})", f"Debug mode enabled ({path})",
                "Desligue o debug fora do desenvolvimento local.",
                "Turn debug off outside local development.",
                owasp="A05:2021 Security Misconfiguration", evidence=path))
        if key in {"secret_key", "secret", "jwt_secret", "app_key"} and isinstance(value, str):
            if value.lower() in _WEAK_SECRETS or len(value) < 32:
                findings.append(Finding(
                    "cfg-weak-secret", "high",
                    f"Segredo fraco/curto em {path} (valor não exibido)",
                    f"Weak/short secret at {path} (value not shown)",
                    "Use um segredo aleatório de 32+ caracteres, fora do repositório.",
                    "Use a random 32+ character secret, kept out of the repository.",
                    owasp="A02:2021 Cryptographic Failures", evidence=path))
        if key in {"cors_origins", "allowed_origins", "access_control_allow_origin"}:
            values = value if isinstance(value, list) else [value]
            if "*" in values:
                findings.append(Finding(
                    "cfg-cors-wildcard", "medium",
                    f"CORS liberado para qualquer origem ({path})",
                    f"CORS open to any origin ({path})",
                    "Liste apenas as origens do seu front-end.",
                    "List only your front-end origins.",
                    owasp="A05:2021 Security Misconfiguration", evidence=path))
        if key in {"allowed_hosts", "hosts"} and isinstance(value, list) and "*" in value:
            findings.append(Finding(
                "cfg-allowed-hosts", "medium",
                f"allowed_hosts aceita qualquer host ({path})",
                f"allowed_hosts accepts any host ({path})",
                "Liste os hostnames reais da aplicação.",
                "List the application's real hostnames.",
                owasp="A05:2021 Security Misconfiguration", evidence=path))
        if key in {"verify_tls", "tls_verify", "ssl_verify"} and value is False:
            findings.append(Finding(
                "cfg-tls-verify-off", "high",
                f"Verificação TLS desligada ({path})",
                f"TLS verification disabled ({path})",
                "Mantenha a verificação de certificados ligada.",
                "Keep certificate verification on.",
                owasp="A02:2021 Cryptographic Failures", evidence=path))
        if key in {"session_cookie_secure", "cookie_secure"} and value is False:
            findings.append(Finding(
                "cfg-cookie-secure-off", "medium",
                f"Cookie de sessão sem Secure ({path})",
                f"Session cookie without Secure ({path})",
                "Ative Secure nos cookies de sessão sob HTTPS.",
                "Enable Secure on session cookies under HTTPS.",
                owasp="A07:2021 Identification and Authentication Failures",
                evidence=path))
        if key in {"password_min_length", "min_password_length"} and isinstance(value, int):
            if value < 12:
                findings.append(Finding(
                    "cfg-password-length", "medium",
                    f"Senha mínima curta: {value} ({path})",
                    f"Short minimum password length: {value} ({path})",
                    "Exija pelo menos 12 caracteres (ideal: frases-senha).",
                    "Require at least 12 characters (passphrases preferred).",
                    owasp="A07:2021 Identification and Authentication Failures",
                    evidence=path))
    return findings
