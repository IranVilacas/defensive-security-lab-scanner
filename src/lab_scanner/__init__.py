"""Defensive security lab scanner — localhost / own-lab hardening audit."""

from .checklist import checklist, checklist_markdown
from .config_check import analyze_config
from .findings import Finding, score
from .headers import analyze_headers
from .log_analysis import analyze_logs, parse_log
from .scanner import BlockedTargetError, ScanResult, scan_url
from .target import TargetCheck, validate_target

__version__ = "0.1.0"

__all__ = [
    "BlockedTargetError",
    "Finding",
    "ScanResult",
    "TargetCheck",
    "analyze_config",
    "analyze_headers",
    "analyze_logs",
    "checklist",
    "checklist_markdown",
    "parse_log",
    "scan_url",
    "score",
    "validate_target",
]
