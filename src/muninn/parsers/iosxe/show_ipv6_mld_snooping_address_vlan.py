"""Parse IOS-XE IPv6 MLD snooping groups for a VLAN."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._ipv6_multicast import ADDRESS, absent, table_rows
from muninn.patterns import INTERFACE_NAME_RE
from muninn.registry import register
from muninn.schema import GroupAddress, VlanId
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ipv6_mld_snooping_address_vlan import (
        ShowIpv6MldSnoopingAddressVlanResultWithNulls,
    )


class Group(TypedDict):
    """MLD snooping group and its port list."""

    type: NotRequired[str]
    version: NotRequired[str]
    ports: NotRequired[list[str]]


class ShowIpv6MldSnoopingAddressVlanResult(TypedDict):
    """Snooping groups by VLAN and address."""

    vlans: dict[VlanId, dict[GroupAddress, Group]]


_ROW = re.compile(rf"(\d+) ({ADDRESS}) (\S+) (\S+) (.+)")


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
        for line in table_rows(
            output,
            "Vlan Group Type Version Port List",
            key=rf"\d+\s+{ADDRESS}",
            columns=("Type", "Version", "Port"),
        ):
            match = _ROW.fullmatch(line)
            if not match or match[2] in vlans.get(match[1], {}):
                raise ValueError(f"Invalid or duplicate snooping group: {line}")
            vlans.setdefault(match[1], {})[match[2]] = _group(match)
        return {"vlans": vlans}
