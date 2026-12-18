"""Shared IOS-XR multicast output handling."""

import re
from collections.abc import Iterator

from muninn.os import OS
from muninn.patterns import INTERFACE_NAME, IPV4_ADDRESS
from muninn.utils import canonical_interface_name

# XR slot paths can include RP and CPU identifiers.
XR_INTERFACE = rf"(?:{INTERFACE_NAME}|[A-Za-z-]+\d+(?:/[A-Za-z]*\d+)+(?:\.\d+)?)"
ADDRESS = rf"(?:{IPV4_ADDRESS}|[\da-fA-F]*:[\da-fA-F]*:[\da-fA-F:.]*)"


def unfold(output: str, start: str, continuation: str) -> list[str]:
    """Join indented continuations only within the specified kind of row."""
    rows: list[str] = []
    active = False
    for raw in output.splitlines():
        line = raw.strip()
        if active and raw[:1].isspace() and re.fullmatch(continuation, line):
            rows[-1] += " " + line
        else:
            rows.append(line)
            active = bool(re.search(start, line))
    return rows


def blocks(
    output: str | list[str], header: str, prefix: str, *, allow_empty: bool = False
) -> Iterator[tuple[re.Match[str], list[str]]]:
    """Split on row headers and reject damaged boundaries."""
    current = None
    lines: list[str] = []
    for raw in output.splitlines() if isinstance(output, str) else output:
        line = raw.strip()
        if re.match(prefix, line):
            if current:
                yield current, lines
            current = re.fullmatch(header, line)
            if not current:
                raise ValueError(f"Malformed header: {line}")
            lines = []
        elif line:
            lines.append(line)
    if current:
        yield current, lines
    elif not allow_empty:
        raise ValueError("Missing multicast header")


def present(value: str) -> bool:
    """Exclude empty and placeholder values."""
    return value.strip().lower() not in {"", "-", "none", "n/a", "?"}


def labels(lines: list[str]) -> dict[str, str]:
    """Collect non-placeholder colon-delimited labels."""
    result = {}
    for line in lines:
        label, _, value = line.partition(":")
        value = value.strip()
        if present(value):
            key = label.strip()
            if key in {"Flags", "MVPN Payload"} and key in result:
                value = result[key] + " " + value
            result[key] = value
    return result


def interface(name: str) -> str:
    """Normalize XR interface names."""
    return canonical_interface_name(name, os=OS.CISCO_IOSXR)


def counters(lines: list[str], fields: dict[str, str]) -> dict[str, int]:
    """Read labelled route counts."""
    result = {}
    for line in lines:
        label, _, value = line.partition("=")
        if label.strip() in fields and present(value):
            key = fields[label.strip()]
            if key in result:
                raise ValueError(f"Repeated count: {label}")
            result[key] = int(value)
    if not result:
        raise ValueError("No route counts")
    return result


ROUTES = {
    "No. of (*,G) routes": "wildcard_routes",
    "No. of (S,G) routes": "source_routes",
}
