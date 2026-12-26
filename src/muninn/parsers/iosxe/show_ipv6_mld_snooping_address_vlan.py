"""Parse IOS-XE IPv6 MLD snooping groups for a VLAN."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._ipv6_multicast import ADDRESS, absent, table_rows
from muninn.patterns import INTERFACE_NAME_RE
from muninn.registry import register
from muninn.schema import GroupAddress, SourceAddress, VlanId
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ipv6_mld_snooping_address_vlan import (
        ShowIpv6MldSnoopingAddressVlanResultWithNulls,
    )


class Membership(TypedDict):
    """MLD snooping group and its port list."""

    type: NotRequired[str]
    version: NotRequired[str]
    ports: NotRequired[list[str]]


class Group(Membership):
    """A group can also have source-specific port lists."""

    sources: NotRequired[dict[SourceAddress, Membership]]


class ShowIpv6MldSnoopingAddressVlanResult(TypedDict):
    """Snooping groups by VLAN and address."""

    vlans: dict[VlanId, dict[GroupAddress, Group]]


FLAGS = "Flags: M -- MLD snooping, S -- Static, E -- EVPN sync"
HEADING = "Vlan Group Type Version Port List"
_ROW = re.compile(rf"(?:(\d+) |/)({ADDRESS}) (\S+) (\S+) (.+)")


def _group(match: re.Match[str]) -> Group:
    entry = Group()
    if not absent(match[3]):
        entry["type"] = match[3]
    if not absent(match[4]):
        entry["version"] = match[4]
    if not absent(match[5]):
        ports = [name.strip() for name in match[5].split(",")]
        if not all(INTERFACE_NAME_RE.fullmatch(name) for name in ports):
            raise ValueError(f"Invalid snooping port: {match.string}")
        entry["ports"] = [
            canonical_interface_name(name, os=OS.CISCO_IOSXE) for name in ports
        ]
    return entry


def unfold_ports(output: str) -> str:
    """Keep comma-wrapped member ports in their original row."""
    return re.sub(r",[ \t]*\r?\n[ \t]+(?=[A-Za-z])", ",", output)


def _align_addresses(output: str) -> str:
    """Treat an overflowing address like a wrapped key, keeping port alignment."""
    lines = unfold_ports(output).expandtabs().splitlines()
    start = 0
    for i, line in enumerate(lines):
        if " ".join(line.split()) == HEADING:
            start = line.index("Type")
        elif start and (key := re.match(rf" *(?:\d+ +|/){ADDRESS}", line)):
            if key.end() >= start and (tail := line[key.end() :].lstrip()):
                # An address can touch the type or push it beyond its column.
                rest = tail.split(maxsplit=1)
                fields = rest[0]
                if len(rest) == 2:
                    column = len(line) - len(rest[1])
                    fields = fields.ljust(column - start) + rest[1]
                lines[i] = key[0] + "\n" + " " * start + fields
    return "\n".join(lines)


@register(
    OS.CISCO_IOSXE,
    rf"show ipv6 mld snooping address vlan (?P<vlan_id>\d+) (?P<group>{ADDRESS})",
    doc_template="show ipv6 mld snooping address vlan <vlan-id> <group>",
)
@register(
    OS.CISCO_IOSXE,
    r"show ipv6 mld snooping address vlan (?P<vlan_id>\d+)",
    doc_template="show ipv6 mld snooping address vlan <vlan-id>",
)
class ShowIpv6MldSnoopingAddressVlanParser(
    BaseParser[
        ShowIpv6MldSnoopingAddressVlanResult,
        "ShowIpv6MldSnoopingAddressVlanResultWithNulls",
    ]
):
    """Parse show ipv6 mld snooping address vlan."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.MULTICAST})

    @classmethod
    def parse(cls, output: str) -> ShowIpv6MldSnoopingAddressVlanResult:
        """Read version text and comma-separated port lists."""
        vlans: dict[str, dict[str, Group]] = {}
        group = None
        headers = (FLAGS, HEADING) if "Flags:" in output else (HEADING,)
        for line in table_rows(
            _align_addresses(output) if len(headers) == 2 else output,
            *headers,
            key=rf"(?:\d+\s+|/){ADDRESS}",
            columns=("Type", "Version", "Port"),
        ):
            match = _ROW.fullmatch(line)
            if not match:
                raise ValueError(f"Invalid snooping row: {line}")
            if vlan := match[1]:
                groups = vlans.setdefault(vlan, {})
                if match[2] in groups:
                    raise ValueError(f"Duplicate snooping group: {line}")
                group = groups[match[2]] = _group(match)
            elif group is not None:
                sources = group.setdefault("sources", {})
                if match[2] in sources:
                    raise ValueError(f"Duplicate snooping source: {line}")
                sources[match[2]] = _group(match)
            else:
                raise ValueError(f"Missing group for snooping source: {line}")
        return {"vlans": vlans}
