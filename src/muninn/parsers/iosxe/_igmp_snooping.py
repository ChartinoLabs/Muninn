"""Shared IOS-XE IGMP snooping settings and ports."""

import re
from collections.abc import Callable

from muninn.os import OS
from muninn.parsers.iosxe._multicast import missing
from muninn.patterns import INTERFACE_NAME_RE, SEPARATOR_DASH_RE
from muninn.utils import canonical_interface_name


def unset(value: str) -> bool:
    """Recognize placeholders in snooping settings and tables."""
    return missing(value) or value.casefold() in {"--", "unknown"}


def port_name(value: str) -> str:
    """Keep local port labels and expand abbreviated interfaces."""
    if value in {"Switch", "Router"}:
        return value
    if not INTERFACE_NAME_RE.fullmatch(value):
        raise ValueError(f"Invalid snooping port: {value}")
    return canonical_interface_name(value, os=OS.CISCO_IOSXE)


def sections(
    output: str, *, global_heading: str, vlan_heading: str
) -> tuple[list[str], list[str], dict[str, list[str]]]:
    """Separate the optional introduction, global settings, and VLAN blocks."""
    intro: list[str] = []
    global_lines: list[str] = []
    vlans: dict[str, list[str]] = {}
    current = intro
    for raw in output.splitlines():
        line = raw.strip()
        if not line or SEPARATOR_DASH_RE.fullmatch(line):
            continue
        if line == global_heading:
            if current is not intro:
                raise ValueError(f"Unexpected global heading: {line}")
            current = global_lines
        elif match := re.fullmatch(vlan_heading, line):
            if match[1] in vlans:
                raise ValueError(f"Duplicate VLAN: {line}")
            current = vlans[match[1]] = []
        else:
            current.append(line)
    return intro, global_lines, vlans


FieldMap = dict[str, tuple[str, Callable[[str], str | int | None]]]


def settings(lines: list[str], labels: FieldMap) -> dict[str, str | int]:
    """Read each labeled setting once and report errors with the full row."""
    result: dict[str, str | int] = {}
    seen: set[str] = set()
    for line in lines:
        label, sep, value = line.partition(":")
        label, value = label.strip(), value.strip()
        if not sep or label not in labels:
            raise ValueError(f"Invalid snooping setting: {line}")
        key, convert = labels[label]
        if key in seen:
            raise ValueError(f"Duplicate snooping setting: {line}")
        seen.add(key)
        if not unset(value):
            try:
                if (converted := convert(value)) is not None:
                    result[key] = converted
            except ValueError as exc:
                raise ValueError(f"Invalid snooping setting: {line}") from exc
    return result
