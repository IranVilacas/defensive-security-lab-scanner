"""OWASP Top 10 (2021) checklist with honest automation coverage.

Each category lists what this tool checks automatically and what still
needs manual review. The tool never claims a category is "safe" just
because the automated slice found nothing.
"""

from __future__ import annotations

CHECKLIST: list[dict] = [
    {
        "id": "A01:2021",
        "name_en": "Broken Access Control",
        "name_pt": "Controle de acesso quebrado",
        "automated": ["log: sensitive-path/traversal requests in your access log"],
        "manual_pt": "Testar (no seu lab) se cada rota exige login e se um usuário acessa dados de outro; negar por padrão.",
        "manual_en": "In your lab, verify every route requires auth and users cannot reach each other's data; deny by default.",
    },
    {
        "id": "A02:2021",
        "name_en": "Cryptographic Failures",
        "name_pt": "Falhas criptográficas",
        "automated": ["headers: HSTS on HTTPS", "config: weak/short secrets, TLS verification off"],
        "manual_pt": "Senhas com hash forte (Argon2/bcrypt), TLS em tudo, segredos fora do Git.",
        "manual_en": "Strong password hashing (Argon2/bcrypt), TLS everywhere, secrets out of Git.",
    },
    {
        "id": "A03:2021",
        "name_en": "Injection",
        "name_pt": "Injeção",
        "automated": ["headers: CSP unsafe-inline/unsafe-eval"],
        "manual_pt": "Consultas parametrizadas/ORM, validação de entrada e escape de saída — revisão de código, sem payloads.",
        "manual_en": "Parameterized queries/ORM, input validation and output escaping — code review, no payloads.",
    },
    {
        "id": "A04:2021",
        "name_en": "Insecure Design",
        "name_pt": "Design inseguro",
        "automated": [],
        "manual_pt": "Modelagem de ameaças das funções críticas (login, pagamento, upload) antes de codar.",
        "manual_en": "Threat-model critical flows (login, payment, upload) before coding.",
    },
    {
        "id": "A05:2021",
        "name_en": "Security Misconfiguration",
        "name_pt": "Configuração de segurança incorreta",
        "automated": [
            "headers: CSP, nosniff, frame protection, Referrer/Permissions-Policy, version disclosure, CORS",
            "config: debug on, CORS/allowed_hosts wildcard",
        ],
        "manual_pt": "Desligar páginas de erro verbosas e serviços que não usa; revisar permissões de arquivos.",
        "manual_en": "Disable verbose error pages and unused services; review file permissions.",
    },
    {
        "id": "A06:2021",
        "name_en": "Vulnerable and Outdated Components",
        "name_pt": "Componentes vulneráveis e desatualizados",
        "automated": [],
        "manual_pt": "Manter dependências atualizadas e rodar auditoria do ecossistema (pip-audit, npm audit) no CI.",
        "manual_en": "Keep dependencies updated and run ecosystem audits (pip-audit, npm audit) in CI.",
    },
    {
        "id": "A07:2021",
        "name_en": "Identification and Authentication Failures",
        "name_pt": "Falhas de identificação e autenticação",
        "automated": [
            "headers: cookie HttpOnly/Secure/SameSite",
            "config: session cookie Secure off, short password minimum",
            "log: auth-failure bursts (brute-force detection)",
        ],
        "manual_pt": "MFA, rate-limit no login, recuperação de senha segura e sessões com expiração.",
        "manual_en": "MFA, login rate limiting, safe password recovery and expiring sessions.",
    },
    {
        "id": "A08:2021",
        "name_en": "Software and Data Integrity Failures",
        "name_pt": "Falhas de integridade de software e dados",
        "automated": [],
        "manual_pt": "Assinaturas/checksums de artefatos, CI protegido e lockfiles versionados.",
        "manual_en": "Artifact signatures/checksums, protected CI and committed lockfiles.",
    },
    {
        "id": "A09:2021",
        "name_en": "Security Logging and Monitoring Failures",
        "name_pt": "Falhas de registro e monitoramento",
        "automated": ["log: 404 bursts, scanner user-agents, 5xx bursts"],
        "manual_pt": "Logar login/logout e erros de acesso sem gravar senhas/tokens; alertar sobre anomalias.",
        "manual_en": "Log auth events and access errors without recording passwords/tokens; alert on anomalies.",
    },
    {
        "id": "A10:2021",
        "name_en": "Server-Side Request Forgery (SSRF)",
        "name_pt": "SSRF (falsificação de requisição no servidor)",
        "automated": ["this tool itself: loopback/own-lab allow-list as a worked example"],
        "manual_pt": "Se o app busca URLs do usuário, use allow-list e bloqueie IPs privados/metadata.",
        "manual_en": "If the app fetches user URLs, use an allow-list and block private/metadata IPs.",
    },
]


def checklist() -> list[dict]:
    return [dict(item) for item in CHECKLIST]


def checklist_markdown(lang: str = "pt") -> str:
    title = (
        "# Checklist OWASP Top 10 (2021) — cobertura desta ferramenta"
        if lang == "pt"
        else "# OWASP Top 10 (2021) checklist — this tool's coverage"
    )
    lines = [title, ""]
    for item in CHECKLIST:
        name = item["name_pt"] if lang == "pt" else item["name_en"]
        manual = item["manual_pt"] if lang == "pt" else item["manual_en"]
        auto_label = "Automático aqui" if lang == "pt" else "Automated here"
        manual_label = "Revisão manual" if lang == "pt" else "Manual review"
        none_label = "nada — só manual" if lang == "pt" else "none — manual only"
        lines.append(f"## {item['id']} — {name}")
        lines.append(f"- **{auto_label}:** {'; '.join(item['automated']) or none_label}")
        lines.append(f"- **{manual_label}:** {manual}")
        lines.append("")
    return "\n".join(lines)
