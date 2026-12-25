"""Parse IOS-XE show ip igmp snooping groups vlan <vlan> count."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import add
from muninn.parsers.iosxe._multicast import content_lines, counter
from muninn.registry import register
from muninn.schema import VlanId
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ip_igmp_snooping_groups_vlan_count import (
        ShowIpIgmpSnoopingGroupsVlanCountResultWithNulls,
    )


class IgmpGroupsCount(TypedDict, total=False):
    """VLAN total when reported."""

    igmp_groups_count: int


class ShowIpIgmpSnoopingGroupsVlanCountResult(TypedDict):
    """Group totals by VLAN."""

    vlans: dict[VlanId, IgmpGroupsCount]


@register(
    OS.CISCO_IOSXE,
    r"show ip igmp snooping groups vlan (?P<vlan>\d+) count",
    doc_template="show ip igmp snooping groups vlan <vlan> count",
)
class ShowIpIgmpSnoopingGroupsVlanCountParser(
    BaseParser[
        ShowIpIgmpSnoopingGroupsVlanCountResult,
        "ShowIpIgmpSnoopingGroupsVlanCountResultWithNulls",
    ]
):
    """Parse show ip igmp snooping groups vlan <vlan> count."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.MULTICAST})

    @classmethod
    def parse(cls, output: str) -> ShowIpIgmpSnoopingGroupsVlanCountResult:
        """Read the VLAN identifier from the printed total."""
        vlans: dict[str, IgmpGroupsCount] = {}
        for line in content_lines(output):
            match = re.fullmatch(r"Total number of groups in Vlan (\d+):\s*(.*)", line)
            if not match:
                raise ValueError(f"Invalid VLAN group count: {line}")
            entry = IgmpGroupsCount()
            if (value := counter(match[2], line)) is not None:
                entry["igmp_groups_count"] = value
            add(vlans, match[1], entry, line)
        if not vlans:
            raise ValueError("No VLAN group counts")
        return {"vlans": vlans}
