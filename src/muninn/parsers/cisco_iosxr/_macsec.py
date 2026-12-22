"""Shared IOS-XR MACsec table handling."""

import re
from collections.abc import Iterator
from typing import TypeVar

from muninn.os import OS
from muninn.utils import canonical_interface_name

_Row = TypeVar("_Row")


def session_rows(
    output: str, pattern: re.Pattern[str]
) -> Iterator[tuple[str | None, str, dict[str, str]]]:
    """Join wrapped PSK and CKN columns before grouping rows by interface."""
    node: str | None = None
    pending: dict[str, str] = {}
    for line in output.splitlines():
        line = line.strip()
        if not line:
            continue
        if pending:
            if re.fullmatch(r"(?:PRIMARY|FALLBACK|EAP)(?:\s+\S+)?", line):
                mode, *tail = line.split()
                pending.update(psk_eap=mode, ckn="".join(tail))
                continue
            if not pending["ckn"] and re.fullmatch(r"[a-fA-F0-9]+", line):
                pending["ckn"] = line
                continue
            yield (
                node,
                canonical_interface_name(pending["interface"], os=OS.CISCO_IOSXR),
                pending,
            )
            pending = {}
        if line.startswith("NODE:"):
            node = line.removeprefix("NODE:").strip()
        elif match := pattern.fullmatch(line):
            pending = match.groupdict("")
    if pending:
        yield (
            node,
            canonical_interface_name(pending["interface"], os=OS.CISCO_IOSXR),
            pending,
        )


def add_role(rows: dict[str, _Row], role: str, entry: _Row) -> None:
    """An interface can have one principal and one fallback session."""
    key = "fallback" if role == "FALLBACK" else "principal"
    if key in rows:
        raise ValueError(f"Duplicate MACsec {key} session on an interface")
    rows[key] = entry


# XR pads labels with dots to a fixed width. Long labels leave one dot
# or none, and some releases wrap the word "seconds" onto a new line.
_COUNTER = re.compile(r"([^.]+)\.+\s*(.+)|(.+ MAC NULL)\s+(\d+)", re.I)
_SECTION = re.compile(r"(?:[\w ]+ (?:Statistics|Failures)|MKA Session Totals)", re.I)


def statistics_sections(output: str) -> dict[str, dict[str, str]]:
    """Group printed values without synthesizing missing counters."""
    sections: dict[str, dict[str, str]] = {}
    current: dict[str, str] = {}
    for line in output.splitlines():
        line = line.strip()
        if _SECTION.fullmatch(line):
            name = line.lower().replace(" ", "_")
            if (
                name == "ca_failures"
                and name in sections
                and "session_ca_failures" not in sections
            ):
                sections["session_ca_failures"] = sections.pop(name)
            if name in sections:
                raise ValueError(f"Repeated MKA section {name}")
            current = sections[name] = {}
        elif match := _COUNTER.fullmatch(line):
            label, value = match.group(1, 2) if match[1] else match.group(3, 4)
            field = re.sub("[^a-z0-9]+", "_", label.lower()).strip("_")
            if field in {"mkpdus_transmitted", "mkpdus_validated_rx"}:
                direction = "tx" if field == "mkpdus_transmitted" else "rx"
                current = sections.setdefault(direction, {})
                field = "total"
            if field in current:
                raise ValueError(f"Repeated MKA counter {field}")
            current[field] = value
    return sections


def counters(section: dict[str, str], schema: type, prefix: str = "") -> dict[str, int]:
    """Keep only numeric labels declared in the section's result type."""
    return {
        name.removeprefix(prefix): int(value)
        for name, value in section.items()
        if name.removeprefix(prefix) in schema.__annotations__ and value.isdecimal()
    }
