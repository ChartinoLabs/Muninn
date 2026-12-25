"""Parser for 'show lacp aggregate-ethernet all' on PAN-OS."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import cli_lines, labeled_fields, populated
from muninn.patterns import INTERFACE_NAME_RE, SEPARATOR_DASH_RE
from muninn.registry import register
from muninn.schema import InterfaceName
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.paloalto_panos.show_lacp_aggregate_ethernet_all import (
        ShowLacpAggregateEthernetAllResultWithNulls,
    )


class SystemEntry(TypedDict, total=False):
    """Local or partner LACP system information."""

    system_priority: int
    system_mac: str
    key: int


class PortState(TypedDict, total=False):
    """Local or partner port state."""

    number: int
    priority: int
    mode: str
    rate: str
    key: int
    state: str


class PortCounters(TypedDict, total=False):
    """Protocol traffic and errors for one port."""

    lacpdus_sent: int
    lacpdus_received: int
    marker_sent: int
    marker_received: int
    marker_response_sent: int
    marker_response_received: int
    unknown: int
    illegal: int


class MemberEntry(TypedDict, total=False):
    """Member state with the corresponding port information and counters."""

    bundled: str
    rx_state: str
    mux_state: str
    sel_state: str
    local: PortState
    partner: PortState
    counters: PortCounters


class GroupEntry(TypedDict):
    """Settings and members of one aggregate Ethernet group."""

    members: dict[InterfaceName, MemberEntry]
    status: str
    mode: NotRequired[str]
    rate: NotRequired[str]
    max_port: NotRequired[int]
    fast_failover: NotRequired[str]
    pre_negotiation: NotRequired[str]
    local: NotRequired[SystemEntry]
    partner: NotRequired[SystemEntry]


class ShowLacpAggregateEthernetAllResult(TypedDict):
    """LACP details by aggregate interface."""

    ae_groups: dict[InterfaceName, GroupEntry]


_MEMBERS = "Members: Bndl Rx state Mux state Sel state"
_HEADERS = {
    "Interface Port",
    "Interface LACPDUs Marker Marker Response Error",
}
_SETTINGS = {"Status", "Mode", "Rate", "Max-port", "Fast-failover", "Pre-negotiation"}


def _interface(name: str) -> str:
    return canonical_interface_name(name, os=OS.PALOALTO_PANOS)


def _heading(line: str, expected: str) -> list[int]:
    if " ".join(line.split()) != expected:
        raise ValueError(f"Invalid LACP columns: {line}")
    return [m.start() for m in re.finditer(r"\S+", line)]


def _columns(line: str, starts: list[int]) -> list[str]:
    """Place sparse rows under their headings without shifting later values."""
    tokens = line.split()
    if len(tokens) == len(starts) + 1:
        return tokens
    if len(tokens) < 2 or len(tokens) > len(starts) + 1:
        raise ValueError(f"Invalid LACP row: {line}")
    values = [tokens[0]] + [""] * len(starts)
    for token in list(re.finditer(r"\S+", line))[1:]:
        pos = sum(start <= token.start() for start in starts)
        if values[pos]:
            raise ValueError(f"Misaligned LACP row: {line}")
        values[pos] = token[0]
    return values


def _members(lines: list[str]) -> dict[str, MemberEntry]:
    members: dict[str, MemberEntry] = {}
    starts = [lines[0].index(label) for label in ("Bndl", "Rx", "Mux", "Sel")]
    for line in lines[1:]:
        tokens = _columns(line, starts)
        if (
            not INTERFACE_NAME_RE.fullmatch(tokens[0])
            or _interface(tokens[0]) in members
        ):
            raise ValueError(f"Invalid or duplicate member: {line}")
        fields = ("bundled", "rx_state", "mux_state", "sel_state")
        members[_interface(tokens[0])] = cast(
            MemberEntry,
            {
                field: value
                for field, value in zip(fields, tokens[1:], strict=True)
                if populated(value)
            },
        )
    return members


def _system(lines: list[str]) -> SystemEntry:
    fields = labeled_fields(lines, {"System Priority", "System MAC", "Key"})
    entry = SystemEntry()
    try:
        if value := fields.get("System Priority"):
            entry["system_priority"] = int(value)
        if value := fields.get("System MAC"):
            entry["system_mac"] = value
        if value := fields.get("Key"):
            entry["key"] = int(value)
    except ValueError as exc:
        raise ValueError(f"Invalid LACP system: {lines}") from exc
    return entry


def _port(line: str, starts: list[int]) -> tuple[str, PortState]:
    try:
        name, number, priority, mode, rate, key, state = _columns(line, starts)
        port = PortState()
        if populated(number):
            port["number"] = int(number)
        if populated(priority):
            port["priority"] = int(priority)
        if populated(mode):
            port["mode"] = mode
        if populated(rate):
            port["rate"] = rate
        if populated(key):
            port["key"] = int(key)
        if populated(state):
            port["state"] = state
        return name, port
    except ValueError as exc:
        raise ValueError(f"Invalid port state: {line}") from exc


def _port_states(members: dict[str, MemberEntry], lines: list[str]) -> None:
    member = None
    if not lines:
        return
    starts = _heading(lines[0], "Number Priority Mode Rate Key State")
    for line in lines[1:]:
        name, port = _port(line, starts)
        if name == "Partner":
            if member is None or "partner" in member:
                raise ValueError(f"Unmatched partner: {line}")
            member["partner"] = port
        else:
            member = members.get(_interface(name))
            if member is None or "local" in member:
                raise ValueError(f"Unknown or duplicate local port: {line}")
            member["local"] = port


def _counters(members: dict[str, MemberEntry], lines: list[str]) -> None:
    if not lines:
        return
    starts = _heading(lines[0], "Sent Recv Sent Recv Sent Recv Unknown Illegal")
    for line in lines[1:]:
        name, *counts = _columns(line, starts)
        member = members.get(_interface(name))
        if member is None or "counters" in member:
            raise ValueError(f"Unknown or duplicate port counters: {line}")
        fields = (
            "lacpdus_sent",
            "lacpdus_received",
            "marker_sent",
            "marker_received",
            "marker_response_sent",
            "marker_response_received",
            "unknown",
            "illegal",
        )
        try:
            member["counters"] = cast(
                PortCounters,
                {
                    field: int(value)
                    for field, value in zip(fields, counts, strict=True)
                    if populated(value)
                },
            )
        except ValueError as exc:
            raise ValueError(f"Invalid port counters: {line}") from exc


def _sections(lines: list[str]) -> dict[str, list[str]]:
    if not lines or " ".join(lines[0].split()) != _MEMBERS:
        raise ValueError(f"Missing member heading: {lines[:1]}")
    sections: dict[str, list[str]] = {"Members": [lines[0]]}
    current = "Members"
    for raw in lines[1:]:
        line = raw.strip()
        label, colon, rest = line.partition(":")
        if " ".join(line.split()) in _HEADERS:
            continue
        if line in {"Port State", "Port Counters"}:
            current = line
        elif colon and label in {"Local", "Partner"}:
            current = label
            line = rest.strip()
        elif current == "Members" and label in _SETTINGS:
            current = "Settings"
        else:
            sections[current].append(
                raw if current in {"Members", "Port State", "Port Counters"} else line
            )
            continue
        if current in sections:
            raise ValueError(f"Duplicate LACP section: {line}")
        sections[current] = [] if not line or current.startswith("Port ") else [line]
    return sections


def _group(lines: list[str]) -> GroupEntry:
    sections = _sections(lines)
    settings = labeled_fields(sections.get("Settings", []), _SETTINGS)
    if "Status" not in settings:
        raise ValueError(f"Missing LACP status in {lines}")
    members = _members(sections["Members"])
    group = GroupEntry(members=members, status=settings["Status"])
    if value := settings.get("Mode"):
        group["mode"] = value
    if value := settings.get("Rate"):
        group["rate"] = value
    if value := settings.get("Max-port"):
        if not value.isdecimal():
            raise ValueError(f"Invalid Max-port: {value}")
        group["max_port"] = int(value)
    if value := settings.get("Fast-failover"):
        group["fast_failover"] = value
    if value := settings.get("Pre-negotiation"):
        group["pre_negotiation"] = value
    if "Local" in sections:
        group["local"] = _system(sections["Local"])
    if "Partner" in sections:
        group["partner"] = _system(sections["Partner"])
    _port_states(members, sections.get("Port State", []))
    _counters(members, sections.get("Port Counters", []))
    return group


@register(OS.PALOALTO_PANOS, "show lacp aggregate-ethernet all")
class ShowLacpAggregateEthernetAllParser(
    BaseParser[
        ShowLacpAggregateEthernetAllResult,
        "ShowLacpAggregateEthernetAllResultWithNulls",
    ]
):
    """Parse LACP group details and member tables."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.LAG})

    @classmethod
    def parse(cls, output: str) -> ShowLacpAggregateEthernetAllResult:
        """Join the state and counter rows to each group's member list."""
        blocks: dict[str, list[str]] = {}
        rows = None
        for raw in cli_lines(output, cls.command):
            line = " ".join(raw.split())
            if (
                line == "LACP:"
                or SEPARATOR_DASH_RE.fullmatch(line)
                or re.fullmatch(r"\*+", line)
            ):
                continue
            if match := re.fullmatch(r"AE group: (\S+)", line):
                name = _interface(match[1])
                if name in blocks:
                    raise ValueError(f"Duplicate AE group: {line}")
                rows = blocks[name] = []
            elif rows is not None:
                rows.append(raw)
            else:
                raise ValueError(f"Missing AE group before: {line}")
        if not blocks:
            raise ValueError("No LACP groups found")
        return {"ae_groups": {name: _group(lines) for name, lines in blocks.items()}}
