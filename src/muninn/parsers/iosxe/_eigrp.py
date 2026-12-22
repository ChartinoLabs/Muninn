"""Shared IOS-XE IPv6 EIGRP row handling."""

import re


def unwrap_neighbors(output: str) -> str:
    """Move the continuation address between the handle and interface."""
    return re.sub(
        r"(?m)^[ \t]*(\d+)[ \t]+Link-local address:"
        r"([^\n]+)\n[ \t]*([\da-fA-F:]+)[ \t\r]*$",
        r"\1 \3 \2",
        output,
    )
