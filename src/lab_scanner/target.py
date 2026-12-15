"""Target allow-listing: the safety core of this project.

Only loopback targets are accepted by default. Private (RFC 1918) lab
addresses are accepted only when the caller explicitly confirms the lab
is their own. Public, link-local (including cloud metadata addresses)
and credential-bearing URLs are always refused.

This module never sends traffic; it only decides whether a target is
allowed at all.
"""

from __future__ import annotations

import ipaddress
import socket
from dataclasses import dataclass, field
from urllib.parse import urlparse

LOOPBACK_HOSTNAMES = {"localhost"}
LAB_SUFFIXES = (".localhost", ".local", ".lab", ".internal")


@dataclass(frozen=True)
class TargetCheck:
    allowed: bool
    reason: str
    url: str
    hostname: str | None = None
    resolved_ips: tuple[str, ...] = field(default_factory=tuple)


def _classify(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> str:
    if ip.is_loopback:
        return "loopback"
    if ip.is_link_local or ip.is_multicast or ip.is_unspecified or ip.is_reserved:
        return "blocked"
    if ip.is_private:
        return "private"
    return "public"


def _resolve(hostname: str) -> tuple[str, ...]:
    infos = socket.getaddrinfo(hostname, None)
    seen: list[str] = []
    for info in infos:
        ip = str(info[4][0])
        if ip not in seen:
            seen.append(ip)
    return tuple(seen)


def validate_target(
    url: str,
    *,
    allow_private_lab: bool = False,
    confirm_own_lab: bool = False,
    resolver=_resolve,
) -> TargetCheck:
    """Return whether ``url`` may be audited. Refuses by default."""
    parsed = urlparse(url)
    if parsed.scheme not in {"http", "https"}:
        return TargetCheck(False, "only http/https URLs are allowed", url)
    if parsed.username or parsed.password:
        return TargetCheck(False, "URLs with embedded credentials are refused", url)
    hostname = parsed.hostname
    if not hostname:
        return TargetCheck(False, "URL has no hostname", url)
    hostname = hostname.lower().rstrip(".")

    if allow_private_lab and not confirm_own_lab:
        return TargetCheck(
            False,
            "private lab targets require explicit own-lab confirmation",
            url,
            hostname,
        )

    # Literal IP address?
    try:
        literal = ipaddress.ip_address(hostname)
    except ValueError:
        literal = None

    if literal is not None:
        kind = _classify(literal)
        if kind == "loopback":
            return TargetCheck(True, "loopback target", url, hostname, (str(literal),))
        if kind == "private" and allow_private_lab:
            return TargetCheck(
                True, "private lab target (confirmed own lab)", url, hostname,
                (str(literal),),
            )
        return TargetCheck(
            False, f"{kind} IP targets are refused", url, hostname, (str(literal),)
        )

    if hostname in LOOPBACK_HOSTNAMES or hostname.endswith(".localhost"):
        return TargetCheck(True, "loopback hostname", url, hostname)

    if not hostname.endswith(LAB_SUFFIXES):
        return TargetCheck(
            False,
            "only localhost / *.localhost (or a confirmed *.local/*.lab lab) "
            "hostnames are allowed",
            url,
            hostname,
        )
    if not allow_private_lab:
        return TargetCheck(
            False, "lab hostnames require --allow-private-lab --confirm-own-lab",
            url, hostname,
        )

    # Lab hostname: every resolved address must be loopback/private.
    # A name that resolves to a public address is refused, which also
    # guards against a lab name being pointed at a third party.
    try:
        ips = resolver(hostname)
    except OSError:
        return TargetCheck(False, "lab hostname could not be resolved", url, hostname)
    if not ips:
        return TargetCheck(False, "lab hostname resolved to no addresses", url, hostname)
    for raw in ips:
        kind = _classify(ipaddress.ip_address(raw))
        if kind not in {"loopback", "private"}:
            return TargetCheck(
                False,
                f"lab hostname resolves to a {kind} address ({raw}); refused",
                url,
                hostname,
                ips,
            )
    return TargetCheck(True, "confirmed own-lab hostname", url, hostname, ips)
