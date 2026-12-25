"""Parse IOS-XE show ip igmp snooping groups."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._igmp_snooping import port_name
from muninn.parsers.iosxe._multicast import missing, unset
from muninn.patterns import IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import GroupAddress, VlanId
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ip_igmp_snooping_groups import (
        ShowIpIgmpSnoopingGroupsResultWithNulls,
    )


class Group(TypedDict):
    """Snooping membership."""

    type: NotRequired[str]
    version: NotRequired[str]
    ports: list[str]


class ShowIpIgmpSnoopingGroupsResult(TypedDict):
    """Groups by VLAN and address."""

    vlans: dict[VlanId, dict[GroupAddress, Group]]


def join_ports(output: str) -> str:
    """Join comma-terminated port lists wrapped onto an indented line."""
    return re.sub(r"(?<=\d),[ \t]*\r?\n[ \t]+(?=[A-Za-z])", ", ", output)


def group_row(
    line: str, heading: str, *, sources: bool = False
) -> tuple[str, str, Group]:
    """Locate the type, version, and ports even when a column is blank."""
    match = re.fullmatch(rf"(\d+)\s+({IPV4_ADDRESS})\s+(\S+)(?:\s+(\S.*))?", line)
    if not match:
        raise ValueError(f"Invalid snooping group: {line}")
    vlan, address, kind, columns = match.groups("")
    port_column = heading.find("Port")
    version = ""
    if port_column >= 0 and match.start(3) >= port_column and (sources or not columns):
        kind, columns = "", line[match.start(3) :]
    elif (
        sources and "Version" in heading and match.start(3) >= heading.index("Version")
    ):
        version, kind = kind, ""
    elif columns and (port_column < 0 or match.start(4) < port_column):
        version, *ports = columns.split()
        columns = " ".join(ports)
    # Retain the released groups parser's interpretation of type and version.
    absent = unset if sources else missing
    entry = Group(ports=[])
    if not absent(kind):
        entry["type"] = kind
    if not absent(version):
        entry["version"] = version
    try:
        for port in re.split(r"[,\s]+", columns):
            if not unset(port):
                entry["ports"].append(port_name(port))
    except ValueError as exc:
        raise ValueError(f"Invalid snooping group: {line}") from exc
    return vlan, address, entry


@register(
    OS.CISCO_IOSXE,
    rf"show ip igmp snooping groups vlan (?P<vlan>\d+) (?P<group>{IPV4_ADDRESS})",
    doc_template="show ip igmp snooping groups vlan <vlan> <group>",
)
@register(OS.CISCO_IOSXE, "show ip igmp snooping groups")
@register(OS.CISCO_IOSXE, r"show ip igmp vrf (?P<vrf>\S+) snooping groups")
class ShowIpIgmpSnoopingGroupsParser(
    BaseParser[
        ShowIpIgmpSnoopingGroupsResult, "ShowIpIgmpSnoopingGroupsResultWithNulls"
    ]
):
    """Parse show ip igmp snooping groups."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.MULTICAST})

    @classmethod
    def parse(cls, output: str) -> ShowIpIgmpSnoopingGroupsResult:
        """Extract show ip igmp snooping groups data."""
        vlans: dict[str, dict[str, Group]] = {}
        heading = ""
        for raw in join_ports(output).splitlines():
            line = raw.strip()
            if line.startswith("Vlan") and "Port List" in line:
                heading = line
            elif re.match(r"\d+\s+\d+\.", line):
                vlan, address, entry = group_row(line, heading)
                vlans.setdefault(vlan, {})[address] = entry
        if not vlans:
            raise ValueError("No snooping groups found")
        return {"vlans": vlans}
