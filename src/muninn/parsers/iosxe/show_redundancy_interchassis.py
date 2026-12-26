"""Parse IOS-XE 'show redundancy interchassis' output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._columns import MISSING, is_unset, output_lines
from muninn.parsers.iosxe._evpn import cells
from muninn.parsers.iosxe._fields import CELL, add, blocks
from muninn.patterns import INTERFACE_NAME, IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import InterfaceName, NeighborAddress, SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_redundancy_interchassis import (
        ShowRedundancyInterchassisResultWithNulls,
    )


GroupId = Annotated[str, SchemaDoc("Decimal redundancy group ID.")]
Application = Annotated[str, SchemaDoc("Redundancy application name.")]
Protocol = Annotated[str, SchemaDoc("Neighbor monitoring protocol.")]


class Neighbor(TypedDict, total=False):
    """Fast-failure detection state and path to a neighbor."""

    status: str
    type: str
    next_hop: str
    interface: str


class Member(TypedDict, total=False):
    """A group member's connection, monitoring, and application states."""

    name: str
    status: str
    neighbors: dict[Protocol, Neighbor]
    application_states: dict[Application, str]


class Backbone(TypedDict, total=False):
    """Backbone interface state and protocol."""

    status: str
    protocol: str


class GroupEntry(TypedDict):
    """Interchassis redundancy group and its members."""

    group_id_hex: str
    applications_connected: NotRequired[list[str]]
    monitor_mode: NotRequired[str]
    members: NotRequired[dict[NeighborAddress, Member]]
    backbone_interfaces: NotRequired[dict[InterfaceName, Backbone]]


class ShowRedundancyInterchassisResult(TypedDict):
    """Redundancy groups and the separate ICRM neighbor table."""

    groups: dict[GroupId, GroupEntry]
    neighbors: NotRequired[dict[NeighborAddress, Neighbor]]


_GROUP = r"Redundancy Group (\d+) \((0[xX][\da-fA-F]+)\)"
_MEMBER = re.compile(rf'member ip:\s+({IPV4_ADDRESS})\s+"([^"]*)",\s+(.+)')
_BACKBONE = re.compile(rf"backbone int ({INTERFACE_NAME}):\s+(.+) \((.+)\)")
_PATH = re.compile(
    rf"(\S+) neighbor:\s+({INTERFACE_NAME}|{MISSING}),\s+"
    rf"next hop ({IPV4_ADDRESS}|{MISSING}),\s+(.+)"
)
_TABLE = "ICRM fast-failure detection neighbor table"
_ROW = re.compile(
    rf"({IPV4_ADDRESS})\s+({CELL})\s+({CELL})"
    rf"\s+({IPV4_ADDRESS}|{MISSING})\s+({INTERFACE_NAME}|{MISSING})"
)


def _neighbor(status: str, hop: str, interface: str) -> Neighbor:
    entry = Neighbor()
    if not is_unset(status):
        entry["status"] = status
    if not is_unset(hop):
        entry["next_hop"] = hop
    if not is_unset(interface):
        entry["interface"] = canonical_interface_name(interface, os=OS.CISCO_IOSXE)
    return entry


def _table(lines: list[str]) -> dict[str, Neighbor]:
    neighbors: dict[str, Neighbor] = {}
    starts: list[int] = []
    for line in lines:
        if " ".join(line.split()) == "IP Address Status Type Next-hop IP Interface":
            starts = [
                m.start() for m in re.finditer(r"IP\s+Address|Next-hop\s+IP|\S+", line)
            ]
            continue
        if re.fullmatch(r"[=\s]+", line):
            continue
        if not starts:
            raise ValueError(f"Missing ICRM heading before: {line}")
        match = _ROW.fullmatch(line)
        if not match:
            row = " ".join(value or "-" for value in cells(line, starts))
            match = _ROW.fullmatch(row)
        if not match:
            raise ValueError(f"Invalid ICRM neighbor: {line}")
        address, status, kind, hop, interface = match.groups()
        entry = _neighbor(status, hop, interface)
        if not is_unset(kind):
            entry["type"] = kind
        add(neighbors, address, entry, line)
    if not neighbors:
        raise ValueError("Missing ICRM neighbors")
    return neighbors


def _member_detail(member: Member, line: str, states: set[str]) -> None:
    if match := _PATH.fullmatch(line):
        protocol, interface, hop, status = match.groups()
        entry = _neighbor(status, hop, interface)
        add(member.setdefault("neighbors", {}), protocol, entry, line)
    elif match := re.fullmatch(r"(\S+) state:\s+(.+)", line):
        if match[1] in states:
            raise ValueError(f"Duplicate application state: {line}")
        states.add(match[1])
        if not is_unset(match[2]):
            member.setdefault("application_states", {})[match[1]] = match[2]
    else:
        raise ValueError(f"Invalid member detail: {line}")


def _backbone(group: GroupEntry, match: re.Match[str]) -> None:
    name = canonical_interface_name(match[1], os=OS.CISCO_IOSXE)
    entry = Backbone()
    if not is_unset(match[2]):
        entry["status"] = match[2]
    if not is_unset(match[3]):
        entry["protocol"] = match[3]
    add(group.setdefault("backbone_interfaces", {}), name, entry, match[0])


def _group(hex_id: str, lines: list[str]) -> GroupEntry:
    group = GroupEntry(group_id_hex=hex_id)
    member = None
    states: set[str] = set()
    labels: set[str] = set()
    for line in lines:
        if match := _MEMBER.fullmatch(line):
            member = Member()
            states.clear()
            if not is_unset(match[2]):
                member["name"] = match[2]
            if not is_unset(match[3]):
                member["status"] = match[3]
            add(group.setdefault("members", {}), match[1], member, line)
        elif match := _BACKBONE.fullmatch(line):
            member = None
            _backbone(group, match)
        elif member is not None:
            _member_detail(member, line, states)
        else:
            _group_field(group, line, labels)
    return group


def _group_field(group: GroupEntry, line: str, labels: set[str]) -> None:
    label, sep, value = line.partition(":")
    if not sep or label in labels:
        raise ValueError(f"Invalid redundancy group field: {line}")
    labels.add(label)
    value = value.strip()
    if label == "Applications connected":
        group["applications_connected"] = [
            app.strip() for app in value.split(",") if not is_unset(app.strip())
        ]
    elif label == "Monitor mode":
        if not is_unset(value):
            group["monitor_mode"] = value
    else:
        raise ValueError(f"Unexpected redundancy group field: {line}")


@register(
    OS.CISCO_IOSXE,
    r"show redundancy interchassis (?P<group_id>\d+)",
    doc_template="show redundancy interchassis <group-id>",
)
@register(OS.CISCO_IOSXE, "show redundancy interchassis")
class ShowRedundancyInterchassisParser(
    BaseParser[
        ShowRedundancyInterchassisResult, "ShowRedundancyInterchassisResultWithNulls"
    ]
):
    """Parse all interchassis groups or a selected group."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.REDUNDANCY, ParserTag.SYSTEM}
    )

    @classmethod
    def parse(cls, output: str) -> ShowRedundancyInterchassisResult:
        """Keep the ICRM table independent of the last group printed."""
        rows = output_lines(output, r"redundancy interchassis(?: \d+)?")
        lines = [row.strip() for row in rows]
        result = ShowRedundancyInterchassisResult(groups={})
        if _TABLE in lines:
            index = lines.index(_TABLE)
            result["neighbors"] = _table(lines[index + 1 :])
            lines = lines[:index]
        for heading, body in blocks(lines, _GROUP):
            group = _group(heading[2], body)
            add(result["groups"], heading[1], group, heading[0])
        if not result["groups"]:
            raise ValueError("Missing interchassis redundancy groups")
        return result
