"""Parser for 'show ethernet-switching interfaces' on Junos."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import cli_lines, populated, unwrap_names
from muninn.registry import register
from muninn.schema import InterfaceName, SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.juniper_junos.show_ethernet_switching_interfaces import (
        ShowEthernetSwitchingInterfacesResultWithNulls,
    )

VlanName = Annotated[str, SchemaDoc("VLAN member name.")]


class VlanMember(TypedDict):
    """Tagging and blocking status on one VLAN."""

    tag: NotRequired[int]
    tagging: NotRequired[str]
    blocking: NotRequired[str]


class InterfaceEntry(TypedDict):
    """Switching interface state and VLAN membership."""

    state: str
    vlan_members: NotRequired[dict[VlanName, VlanMember]]


class ShowEthernetSwitchingInterfacesResult(TypedDict):
    """Ethernet switching interfaces by logical name."""

    interfaces: dict[InterfaceName, InterfaceEntry]


_HEADER = "Interface State VLAN members Tag Tagging Blocking"
_INTERFACE = re.compile(r"(\S+)\s+(\S+)(?:\s+(\S+))?")


def _add_vlan(
    entry: InterfaceEntry, name: str, line: str, end: int, header: str
) -> None:
    # Read whole tokens so a wide name cannot split the tagging mode.
    member = VlanMember()
    tail = list(re.compile(r"\S+").finditer(line, end))
    shift = 0
    if tail and (tail[0][0].isdecimal() or tail[0].start() < header.index("Tagging")):
        shift = max(0, tail[0].start() - header.index("Tag") - 1)
        tag = tail.pop(0)[0]
        if populated(tag):
            if not tag.isdecimal():
                raise ValueError(f"Invalid VLAN tag: {line}")
            member["tag"] = int(tag)
    if tail and tail[0].start() < header.index("Blocking") + shift:
        tagging = tail.pop(0)[0]
        if populated(tagging):
            member["tagging"] = tagging
    if tail:
        blocking = line[tail[0].start() :]
        if populated(blocking):
            member["blocking"] = blocking
    members = entry.setdefault("vlan_members", {})
    if name in members:
        raise ValueError(f"Duplicate VLAN membership: {line}")
    members[name] = member


@register(OS.JUNIPER_JUNOS, "show ethernet-switching interfaces")
class ShowEthernetSwitchingInterfacesParser(
    BaseParser[
        ShowEthernetSwitchingInterfacesResult,
        "ShowEthernetSwitchingInterfacesResultWithNulls",
    ]
):
    """Parse Junos switching ports and their VLANs."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.SWITCHING, ParserTag.INTERFACES, ParserTag.VLAN}
    )

    @classmethod
    def parse(cls, output: str) -> ShowEthernetSwitchingInterfacesResult:
        """Associate indented VLAN rows with the preceding interface."""
        lines = cli_lines(output, cls.command)
        if lines and re.fullmatch(r"\{master:\d+\}", lines[-1]):
            lines.pop()
        if not lines or " ".join(lines[0].split()) != _HEADER:
            raise ValueError("Missing Ethernet switching interface header")
        interfaces: dict[str, InterfaceEntry] = {}
        entry = None
        for line in unwrap_names(lines[1:]):
            if match := _INTERFACE.match(line):
                name = canonical_interface_name(match[1], os=OS.JUNIPER_JUNOS)
                if not re.search(r"\d$", name) or name in interfaces:
                    raise ValueError(f"Invalid or duplicate interface: {line}")
                entry = interfaces[name] = InterfaceEntry(state=match[2])
                if match[3]:
                    _add_vlan(entry, match[3], line, match.end(), lines[0])
            elif (
                entry is not None
                and (match := re.match(r"\s+(\S+)", line))
                and match.start(1) >= lines[0].index("VLAN")
                and match.start(1) < lines[0].index("Tag")
            ):
                _add_vlan(entry, match[1], line, match.end(), lines[0])
            else:
                raise ValueError(f"Invalid switching interface: {line}")
        if not interfaces:
            raise ValueError("No switching interfaces found")
        return {"interfaces": interfaces}
