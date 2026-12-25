"""Parse IOS-XE IPv6 MLD snooping queriers."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._ipv6_multicast import ADDRESS, absent, interface, table_rows
from muninn.registry import register
from muninn.schema import SchemaDoc, VlanId
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ipv6_mld_snooping_querier import (
        ShowIpv6MldSnoopingQuerierResultWithNulls,
    )

QuerierAddress = Annotated[str, SchemaDoc("MLD querier IPv6 address.")]


class Querier(TypedDict, total=False):
    """Version and port of an MLD querier."""

    mld_version: str
    port: str


class ShowIpv6MldSnoopingQuerierResult(TypedDict):
    """MLD queriers by VLAN and IPv6 address."""

    vlans: dict[VlanId, dict[QuerierAddress, Querier]]


@register(OS.CISCO_IOSXE, "show ipv6 mld snooping querier")
class ShowIpv6MldSnoopingQuerierParser(
    BaseParser[
        ShowIpv6MldSnoopingQuerierResult, "ShowIpv6MldSnoopingQuerierResultWithNulls"
    ]
):
    """Parse show ipv6 mld snooping querier."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.MULTICAST})

    @classmethod
    def parse(cls, output: str) -> ShowIpv6MldSnoopingQuerierResult:
        """Join the version and port continuation after a long address."""
        vlans: dict[str, dict[str, Querier]] = {}
        for line in table_rows(
            output,
            "Vlan IP Address MLD Version Port",
            key=rf"\d+\s+{ADDRESS}",
            columns=("MLD", "Port"),
        ):
            match = re.fullmatch(rf"(\d+) ({ADDRESS}) (\S+) (\S+)", line)
            if not match or match[2] in vlans.get(match[1], {}):
                raise ValueError(f"Invalid or duplicate MLD querier: {line}")
            entry = Querier()
            if not absent(match[3]):
                entry["mld_version"] = match[3]
            if not absent(match[4]):
                entry["port"] = (
                    match[4] if match[4] == "Switch" else interface(match[4], line)
                )
            vlans.setdefault(match[1], {})[match[2]] = entry
        return {"vlans": vlans}
