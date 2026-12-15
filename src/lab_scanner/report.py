"""Render findings as Markdown (PT/EN). JSON uses Finding.to_dict()."""

from __future__ import annotations

from .findings import Finding, score

_SEVERITY_PT = {"info": "info", "low": "baixa", "medium": "média", "high": "alta"}


def findings_markdown(
    findings: list[Finding] | tuple[Finding, ...],
    *,
    title: str,
    lang: str = "pt",
) -> str:
    lines = [f"# {title}", ""]
    if lang == "pt":
        lines.append(f"**Pontuação de postura:** {score(list(findings))}/100 · "
                     f"**Achados:** {len(findings)}")
    else:
        lines.append(f"**Posture score:** {score(list(findings))}/100 · "
                     f"**Findings:** {len(findings)}")
    lines.append("")
    if not findings:
        lines.append(
            "Nenhum achado nas verificações automáticas. Isso não prova ausência "
            "de vulnerabilidades — complete a revisão manual do checklist OWASP."
            if lang == "pt" else
            "No findings from the automated checks. That does not prove the "
            "absence of vulnerabilities — complete the OWASP manual review."
        )
        return "\n".join(lines) + "\n"
    for finding in findings:
        severity = _SEVERITY_PT[finding.severity] if lang == "pt" else finding.severity
        heading = finding.title_pt if lang == "pt" else finding.title_en
        fix = finding.recommendation_pt if lang == "pt" else finding.recommendation_en
        fix_label = "Correção" if lang == "pt" else "Fix"
        lines.append(f"## [{severity}] {heading}")
        if finding.owasp:
            lines.append(f"- OWASP: {finding.owasp}")
        if finding.evidence:
            lines.append(f"- {'Evidência' if lang == 'pt' else 'Evidence'}: `{finding.evidence}`")
        lines.append(f"- **{fix_label}:** {fix}")
        lines.append("")
    return "\n".join(lines)
