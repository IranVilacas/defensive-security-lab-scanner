"""Command-line interface.

Exit codes: 0 = ran (findings may exist), 1 = runtime error,
2 = target refused by the allow-list / usage error.
Use --fail-on high|medium|low to gate CI on findings.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .checklist import checklist, checklist_markdown
from .config_check import analyze_config
from .findings import SEVERITIES, Finding, score
from .headers import analyze_headers
from .log_analysis import analyze_logs, parse_log
from .report import findings_markdown
from .scanner import BlockedTargetError, scan_url


def _emit(findings: list[Finding], *, title: str, fmt: str, lang: str, extra: dict | None = None) -> None:
    if fmt == "json":
        payload = {
            "title": title,
            "score": score(findings),
            "findings": [f.to_dict() for f in findings],
            **(extra or {}),
        }
        print(json.dumps(payload, ensure_ascii=False, indent=2))
    else:
        print(findings_markdown(findings, title=title, lang=lang), end="")


def _fail_on(findings: list[Finding], level: str | None) -> int:
    if not level:
        return 0
    threshold = SEVERITIES.index(level)
    return 1 if any(SEVERITIES.index(f.severity) >= threshold for f in findings) else 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="lab-scanner",
        description="Defensive hardening audit for localhost / your own lab only. "
                    "No payloads, no brute force, no third-party targets.",
    )
    parser.add_argument("--lang", choices=["pt", "en"], default="pt")
    parser.add_argument("--format", choices=["markdown", "json"], default="markdown")
    parser.add_argument("--fail-on", choices=["low", "medium", "high"], default=None)
    sub = parser.add_subparsers(dest="command", required=True)

    scan = sub.add_parser("scan", help="one GET to a localhost/own-lab URL, analyze headers")
    scan.add_argument("url")
    scan.add_argument("--allow-private-lab", action="store_true",
                      help="allow RFC1918 / *.local lab targets")
    scan.add_argument("--confirm-own-lab", action="store_true",
                      help="confirm the private lab is yours (required with --allow-private-lab)")
    scan.add_argument("--timeout", type=float, default=3.0)

    headers = sub.add_parser("headers", help="analyze a JSON file of response headers")
    headers.add_argument("file")
    headers.add_argument("--https", action="store_true")

    config = sub.add_parser("config", help="review a local JSON app config")
    config.add_argument("file")

    logs = sub.add_parser("logs", help="detect attack patterns in your own access log")
    logs.add_argument("file")

    sub.add_parser("checklist", help="OWASP Top 10 checklist and automation coverage")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        if args.command == "scan":
            result = scan_url(
                args.url,
                allow_private_lab=args.allow_private_lab,
                confirm_own_lab=args.confirm_own_lab,
                timeout=args.timeout,
            )
            findings = list(result.findings)
            _emit(findings, title=f"Lab scan: {result.url} (HTTP {result.status})",
                  fmt=args.format, lang=args.lang,
                  extra={"url": result.url, "status": result.status})
            return _fail_on(findings, args.fail_on)
        if args.command == "headers":
            data = json.loads(Path(args.file).read_text(encoding="utf-8"))
            findings = analyze_headers(data, is_https=args.https)
            _emit(findings, title="Headers", fmt=args.format, lang=args.lang)
            return _fail_on(findings, args.fail_on)
        if args.command == "config":
            data = json.loads(Path(args.file).read_text(encoding="utf-8"))
            findings = analyze_config(data)
            _emit(findings, title="Config", fmt=args.format, lang=args.lang)
            return _fail_on(findings, args.fail_on)
        if args.command == "logs":
            entries = parse_log(Path(args.file).read_text(encoding="utf-8", errors="replace"))
            findings = analyze_logs(entries)
            _emit(findings, title=f"Logs ({len(entries)} entries)",
                  fmt=args.format, lang=args.lang,
                  extra={"entries_parsed": len(entries)})
            return _fail_on(findings, args.fail_on)
        if args.command == "checklist":
            if args.format == "json":
                print(json.dumps(checklist(), ensure_ascii=False, indent=2))
            else:
                print(checklist_markdown(args.lang))
            return 0
    except BlockedTargetError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except (OSError, json.JSONDecodeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
