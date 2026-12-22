"""Parse IOS-XE show ip igmp snooping groups."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._multicast import missing
from muninn.patterns import INTERFACE_NAME_RE, IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import SchemaDoc, VlanId
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ip_igmp_snooping_groups import (
        ShowIpIgmpSnoopingGroupsResultWithNulls,
    )

GroupAddress = Annotated[str, SchemaDoc("Multicast group address.")]


class Group(TypedDict):
    """Snooping membership."""

    type: NotRequired[str]
    version: NotRequired[str]
    ports: list[str]


class ShowIpIgmpSnoopingGroupsResult(TypedDict):
    """Groups by VLAN and address."""

    vlans: dict[VlanId, dict[GroupAddress, Group]]


def _group(kind: str, columns: str, blank_version: bool) -> Group:
    entry = Group(ports=[])
    if not missing(kind):
        entry["type"] = kind
    if not blank_version:
        version, columns = columns.split(maxsplit=1)
        if not missing(version):
            entry["version"] = version
    for port in re.split(r",?\s+", columns):
        if missing(port):
            continue
        if not INTERFACE_NAME_RE.fullmatch(port):
            raise ValueError(f"Invalid snooping port: {port}")
        entry["ports"].append(canonical_interface_name(port, os=OS.CISCO_IOSXE))
    return entry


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
        port_column = None
        for raw in output.splitlines():
            line = raw.strip()
            if line.startswith("Vlan") and "Port List" in line:
                port_column = line.index("Port List")
            elif re.match(r"\d+\s+\d+\.", line):
                match = re.fullmatch(
                    rf"(\d+)\s+({IPV4_ADDRESS})\s+(\S+)\s+(\S.*)", line
                )
                if not match:
                    raise ValueError(f"Invalid snooping group: {line}")
                vlan, address, kind, columns = match.groups()
                blank = port_column is not None and match.start(4) >= port_column
                vlans.setdefault(vlan, {})[address] = _group(kind, columns, blank)
        if not vlans:
            raise ValueError("No snooping groups found")
        return {"vlans": vlans}
