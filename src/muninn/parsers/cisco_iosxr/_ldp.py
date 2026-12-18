"""Shared IOS-XR LDP fields."""

import re


def parse_vrf(line: str) -> tuple[str, str]:
    """Read a VRF name and its hexadecimal ID."""
    m = re.fullmatch(r"VRF: '([^']+)' \((0x[\da-fA-F]+)\)", line)
    if not m:
        raise ValueError("Invalid LDP VRF")
    return m[1], m[2]
