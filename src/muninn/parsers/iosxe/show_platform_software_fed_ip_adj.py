"""Parse IOS-XE FED IPv4 adjacencies."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._cli import NUMBER, PLACEHOLDER
from ._fed_access import HEX, fed_lines
from ._fed_ifm import entry
from ._fed_punt import column_row
from ._fed_route import Adjacency, adjacency
from ._fields import CELL, add

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_fed_ip_adj import (
        ShowFedIpAdjResultWithNulls,
    )


AdjacencyId = Annotated[str, SchemaDoc("IPv4 adjacency ID.")]


class AdjEntry(TypedDict):
    """Adjacency table row and optional hardware details."""

    ip_address: NotRequired[str]
    dest_mac_addr: NotRequired[str]
    nexthop_type: NotRequired[str]
    interface: NotRequired[str]
    hardware: NotRequired[Adjacency]


class ShowFedIpAdjResult(TypedDict):
    """IPv4 adjacencies by ID."""

    number_of_entries: NotRequired[int]
    adjacencies: dict[AdjacencyId, AdjEntry]


@register(
    OS.CISCO_IOSXE,
    r"show platform software fed switch (?P<switch>[^\s|]+) ip adj",
    doc_template="show platform software fed switch <switch> ip adj",
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software fed switch (?P<switch>[^\s|]+) ip adj "
    r"(?P<ip_addr>[^\s|]+)",
    doc_template="show platform software fed switch <switch> ip adj <ip-addr>",
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software fed switch (?P<switch>[^\s|]+) ip adj "
    r"(?P<ip_addr>[^\s|]+) detail",
    doc_template="show platform software fed switch <switch> ip adj <ip-addr> detail",
)
class ShowFedIpAdjParser(BaseParser[ShowFedIpAdjResult, "ShowFedIpAdjResultWithNulls"]):
    """Parse FED IPv4 adjacencies."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.ROUTING}
    )

    @classmethod
    def parse(cls, output: str) -> ShowFedIpAdjResult:
        """Read IPv4 adjacencies."""
        lines = fed_lines(output)
        count = lines.expect(rf"Number of IPv4 Adjacency entries:\s*({NUMBER})")
        header = lines.expect(
            r"Adjacency ID\s+Adjacency IPAddress\s+Dest "
            r"MacAddr\s+Nexthop Type\s+Interface"
        )
        starts = tuple(
            header[0].index(label)
            for label in (
                "Adjacency IPAddress",
                "Dest MacAddr",
                "Nexthop Type",
                "Interface",
            )
        )
        result = ShowFedIpAdjResult(adjacencies={})
        if count[1].isdecimal():
            result["number_of_entries"] = int(count[1])
        while lines.rows:
            row = column_row(
                lines,
                rf"({HEX})\s+({IPV4_ADDRESS}|{PLACEHOLDER})\s+"
                rf"({CELL})\s+({CELL})\s+({CELL})",
                starts,
            )
            adj = entry(
                AdjEntry,
                "ip_address dest_mac_addr nexthop_type interface",
                list(row.groups()[1:]),
                row[0],
            )
            if lines.take("ADJ Hardware Details:"):
                adj["hardware"] = adjacency(lines)
            add(result["adjacencies"], row[1], adj, row[0])
        if not result["adjacencies"] and result.get("number_of_entries") != 0:
            raise ValueError("Missing IPv4 adjacencies")
        return result
