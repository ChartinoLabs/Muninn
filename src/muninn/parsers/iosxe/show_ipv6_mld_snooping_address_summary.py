"""Parse IOS-XE MLD snooping group summaries."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._ipv6_multicast import ADDRESS, absent, interface, rows
from muninn.parsers.iosxe.show_ipv6_mld_snooping_address_vlan import (
    FLAGS,
    HEADING,
    unfold_ports,
)
from muninn.registry import register
from muninn.schema import GroupAddress, VlanId
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ipv6_mld_snooping_address_summary import (
        ShowIpv6MldSnoopingAddressSummaryResultWithNulls,
    )


class Group(TypedDict, total=False):
    """Host type and member ports for the requested group."""

    host_type: str
    member_ports: list[str]


class ShowIpv6MldSnoopingAddressSummaryResult(TypedDict):
    """Group summaries by VLAN and IPv6 address."""

    vlans: dict[VlanId, dict[GroupAddress, Group]]


@register(
    OS.CISCO_IOSXE,
    r"show ipv6 mld snooping address vlan (?P<vlan_id>\d+) "
    rf"(?P<group>{ADDRESS}) summary",
    doc_template="show ipv6 mld snooping address vlan <vlan-id> <group> summary",
)
class ShowIpv6MldSnoopingAddressSummaryParser(
    BaseParser[
        ShowIpv6MldSnoopingAddressSummaryResult,
        "ShowIpv6MldSnoopingAddressSummaryResultWithNulls",
    ]
):
    """Parse show ipv6 mld snooping address summary."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.MULTICAST})

    @classmethod
    def parse(cls, output: str) -> ShowIpv6MldSnoopingAddressSummaryResult:
        """Read the labeled summary below the snooping table heading."""
        vlans: dict[str, dict[str, Group]] = {}
        group = None
        headers = (FLAGS, HEADING) if "Flags:" in output else (HEADING,)
        for line in rows(unfold_ports(output), *headers):
            if match := re.fullmatch(
                rf"Group Address \(Vlan (\d+)\) *: *({ADDRESS})", line
            ):
                groups = vlans.setdefault(match[1], {})
                if match[2] in groups:
                    raise ValueError(f"Duplicate MLD group summary: {line}")
                group = groups[match[2]] = Group()
            elif group is None:
                raise ValueError(f"Expected MLD group summary: {line}")
            elif line.startswith("Host type :") and "host_type" not in group:
                value = line.removeprefix("Host type :").strip()
                if not absent(value):
                    group["host_type"] = value
            elif line.startswith("Member Ports :") and "member_ports" not in group:
                value = line.removeprefix("Member Ports :").strip()
                if not absent(value):
                    group["member_ports"] = [
                        interface(port.strip(), line) for port in value.split(",")
                    ]
            else:
                raise ValueError(f"Invalid or duplicate MLD group detail: {line}")
        return {"vlans": vlans}
