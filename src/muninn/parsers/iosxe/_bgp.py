"""Transcript and placeholder handling for IOS-XE BGP commands."""

import re

from muninn.patterns import IPV4_ADDRESS

IP = rf"(?:{IPV4_ADDRESS}|[a-fA-F0-9:]*:[a-fA-F0-9:.]*)"
RD = rf"(?:{IPV4_ADDRESS}|\d+(?:\.\d+)?):\d+"
VRF = (
    r"(?!(?:all|detail|interface|neighbors|rd|summary|vrf|ipv[46]|vpnv[46]|"
    r"l2vpn|evpn|vpls|unicast|routes|advertised-routes|received-routes)\s)[^\s|*]+"
)

MISSING = r"(?i:--?|n/a|none|unknown|not set)"
NUMBER = rf"(?:\d+|{MISSING})"


def present(value: str | None) -> bool:
    """Exclude placeholders without treating a printed zero as missing."""
    return bool(value and not re.fullmatch(MISSING, value))


def bgp_lines(output: str) -> list[str]:
    """Keep data indentation and remove a final standalone CLI prompt."""
    lines = [line.rstrip() for line in output.splitlines() if line.strip()]
    while lines and re.fullmatch(r"\S+[>#]", lines[-1].strip()):
        lines.pop()
    return lines
