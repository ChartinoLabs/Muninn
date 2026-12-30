"""IPv6 routing protocol sections shared by RIP and protocol reports."""

import re
from collections.abc import Iterator
from itertools import pairwise
from typing import NotRequired, TypedDict

from muninn.parsers.iosxe._routing import add, interface, present
from muninn.parsers.iosxe.show_ip_protocols import RoutingProtocol
from muninn.patterns import INTERFACE_NAME


class Redistribution(TypedDict):
    """Redistribution settings for a protocol or named process."""

    protocol: str
    instance: NotRequired[str]
    metric: NotRequired[str | int]
    route_types: NotRequired[list[str]]
    route_map: NotRequired[str]
    include_connected: NotRequired[bool]


_REDISTRIBUTE = re.compile(
    r"Redistributing protocol (\S+(?: (?!with |route-map |include-connected$|\()\S+)?)"
    r"(?: with (?:(transparent) metric|metric (\S+)))?"
    r"(?: \(([^)]+)\))?(?: route-map (\S+))?( include-connected)?"
)
_SECTION = re.compile(
    r"Interfaces(?: \(Area \S+\))?:|Redistribution:|Neighbor\(s\):|Distance:"
)


def sections(rows: list[str]) -> Iterator[tuple[str, list[str]]]:
    """Group list sections, leaving individual settings as single lines."""
    headings = [i for i, row in enumerate(rows) if _SECTION.fullmatch(row)]
    headings.append(len(rows))
    for row in rows[: headings[0]]:
        yield row, []
    for start, end in pairwise(headings):
        yield rows[start], rows[start + 1 : end]


def interfaces(rows: list[str]) -> tuple[list[str], list[str]]:
    """Return the listed interfaces and the subset marked passive."""
    names: list[str] = []
    passive: list[str] = []
    if rows == ["None"]:
        return names, passive
    for line in rows:
        match = re.fullmatch(rf"({INTERFACE_NAME})( \(passive\))?", line)
        if not match or (name := interface(match[1])) in names:
            raise ValueError(f"Invalid or duplicate interface: {line}")
        names.append(name)
        if match[2]:
            passive.append(name)
    return names, passive


def redistribution(rows: list[str]) -> dict[RoutingProtocol, Redistribution]:
    """Use the complete printed protocol identifier, including its instance."""
    entries: dict[str, Redistribution] = {}
    if rows[:1] == ["None"]:
        if len(rows) > 1:
            raise ValueError(f"Unexpected redistribution after None: {rows[1]}")
        return entries
    for line in rows:
        match = _REDISTRIBUTE.fullmatch(line)
        if not match:
            raise ValueError(f"Invalid redistribution: {line}")
        key, transparent, metric, types, route_map, connected = match.groups()
        protocol, _, instance = key.partition(" ")
        entry = Redistribution(protocol=protocol)
        if instance:
            entry["instance"] = instance
        value = transparent or metric
        if value and present(value):
            entry["metric"] = int(value) if value.isdecimal() else value
        if types:
            entry["route_types"] = types.split(", ")
        if route_map and present(route_map):
            entry["route_map"] = route_map
        if connected:
            entry["include_connected"] = True
        add(entries, key, entry, line)
    return entries


def settings(
    line: str, patterns: tuple[re.Pattern[str], ...], *, text: tuple[str, ...] = ()
) -> dict[str, object]:
    """Read named values from one complete settings line."""
    for pattern in patterns:
        if match := pattern.fullmatch(line):
            return {
                key: value if key in text else int(value)
                for key, value in match.groupdict().items()
                if present(value)
            }
    raise ValueError(f"Invalid protocol setting: {line}")
