"""Parse IOS-XE bridge domain MAC tables."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import CELL, add, is_placeholder, sparse_row
from muninn.parsers.iosxe._l2vpn import match_columns
from muninn.parsers.iosxe._security import Lines
from muninn.patterns import INTERFACE_NAME, MAC_ADDRESS
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_bridge_domain_mac_table import (
        ShowPlatformSoftwareBridgeDomainMacTableResultWithNulls,
    )


DomainId = Annotated[str, SchemaDoc("Bridge domain ID.")]
MacAddress = Annotated[str, SchemaDoc("MAC address in dotted notation.")]


class MacEntry(TypedDict, total=False):
    """Forwarding manager next hop and flags."""

    nhop_type: str
    nhop_name_or_index: str
    flags: str


class BridgeDomain(TypedDict):
    """MAC entries within a bridge domain."""

    mac_addresses: dict[MacAddress, MacEntry]


class ShowPlatformSoftwareBridgeDomainMacTableResult(TypedDict):
    """Forwarding tables by bridge domain."""

    bridge_domains: dict[DomainId, BridgeDomain]


def _entry(row: re.Match[str]) -> MacEntry:
    entry = MacEntry()
    if not is_placeholder(row[3]):
        entry["nhop_type"] = row[3]
    if not is_placeholder(row[4]):
        name = row[4]
        if re.fullmatch(rf"{INTERFACE_NAME}(?:\.EFP\d+)?", name):
            name = canonical_interface_name(name, os=OS.CISCO_IOSXE)
        entry["nhop_name_or_index"] = name
    if not is_placeholder(row[5]):
        entry["flags"] = row[5]
    return entry


@register(
    OS.CISCO_IOSXE,
    r"show platform software bridge-domain fp active (?P<bd_id>\d+) mac-table",
    doc_template="show platform software bridge-domain fp active <bd-id> mac-table",
)
class ShowPlatformSoftwareBridgeDomainMacTableParser(
    BaseParser[
        ShowPlatformSoftwareBridgeDomainMacTableResult,
        "ShowPlatformSoftwareBridgeDomainMacTableResultWithNulls",
    ]
):
    """Read bridge domain MAC tables."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.MAC, ParserTag.SWITCHING}
    )

    @classmethod
    def parse(cls, output: str) -> ShowPlatformSoftwareBridgeDomainMacTableResult:
        """Parse bridge domain MAC tables."""
        lines = Lines(
            output,
            r"show platform software bridge-domain fp active \d+ mac-table",
        )
        lines.expect("Forwarding manager table for MAC entries in one BD")
        lines.expect("'EVPN' - EVPN Encap OCE; 'OTV' - OTV Encap OCE")
        lines.expect("'VXLAN' - VXLAN Encap OCE; 'VXCP' - VXLAN CP Encap OCE")
        heading = lines.expect(
            r"(MAC)\s+(BD)\s+(Nhop Type)\s+(Nhop Name/Idx)\s+(Flags)"
        )
        starts = [heading.start(i) for i in range(1, 6)]
        gaps = tuple(start - 1 for start in starts[1:])
        pattern = re.compile(rf"({MAC_ADDRESS})\s+(\d+)\s+({CELL})\s+({CELL})\s+(.+)")
        lines.expect("-+")
        domains: dict[str, BridgeDomain] = {}
        while lines.rows:
            line = lines.rows.popleft()
            row = match_columns(pattern, sparse_row(line, gaps), starts)
            domain = domains.setdefault(row[2], BridgeDomain(mac_addresses={}))
            add(domain["mac_addresses"], row[1], _entry(row), line)
        if not domains:
            raise ValueError("Missing bridge domain MAC entries")
        return ShowPlatformSoftwareBridgeDomainMacTableResult(bridge_domains=domains)
