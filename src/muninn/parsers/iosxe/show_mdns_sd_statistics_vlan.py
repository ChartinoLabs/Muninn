"""Parse IOS-XE show mdns-sd statistics vlan output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import add, cli_lines, named_blocks
from muninn.parsers.iosxe._mdns_sd import counter_fields, keyed_counts
from muninn.registry import register
from muninn.schema import AddressFamily, InterfaceName, SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_mdns_sd_statistics_vlan import (
        ShowMdnsSdStatisticsVlanResultWithNulls,
    )


QueryType = Annotated[str, SchemaDoc("DNS query type.")]
PtrName = Annotated[str, SchemaDoc("PTR name.")]


class FamilyCounts(TypedDict, total=False):
    """Packet counts for one IP address family."""

    sent: int
    advertisements_sent: int
    queries_sent: int
    received: int
    advertisements_received: int
    queries_received: int


class PtrCounts(TypedDict, total=False):
    """Columns of the per-PTR table."""

    advertisement: int
    query: int


class InterfaceStatistics(TypedDict, total=False):
    """mDNS packet counters and query tables for a VLAN interface."""

    packets_sent: int
    packets_rate_limited: int
    packets_received: int
    advertisements_received: int
    queries_received: int
    packets_dropped: int
    address_families: dict[AddressFamily, FamilyCounts]
    query_types: dict[QueryType, int]
    ptr_names: dict[PtrName, PtrCounts]


class ShowMdnsSdStatisticsVlanResult(TypedDict):
    """Packet statistics by interface name."""

    interfaces: dict[InterfaceName, InterfaceStatistics]


_TOTALS = {
    "mDNS packets sent": "packets_sent",
    "mDNS packets rate limited": "packets_rate_limited",
    "mDNS packets received": "packets_received",
    "advertisements received": "advertisements_received",
    "queries received": "queries_received",
    "mDNS packets dropped": "packets_dropped",
}
_FAMILY = {
    "sent": "sent",
    "advertisements sent": "advertisements_sent",
    "queries sent": "queries_sent",
    "received": "received",
    "advertisements received": "advertisements_received",
    "queries received": "queries_received",
}


def _packets(lines: list[str]) -> InterfaceStatistics:
    totals: list[str] = []
    families: dict[str, list[str]] = {}
    for line in lines:
        if match := re.fullmatch(r"(IPv\d+)\s+(.+)", line):
            families.setdefault(match[1], []).append(line)
        else:
            totals.append(line)
    stats = (
        cast(InterfaceStatistics, counter_fields(totals, _TOTALS))
        if totals
        else InterfaceStatistics()
    )
    if families:
        stats["address_families"] = {}
        for name, rows in families.items():
            labels = {f"{name} {label}": key for label, key in _FAMILY.items()}
            stats["address_families"][name] = cast(
                FamilyCounts, counter_fields(rows, labels)
            )
    return stats


def _statistics(lines: list[str]) -> InterfaceStatistics:
    # Both captures end at this heading. No data rows are documented.
    has_ptr = False
    for index, line in enumerate(lines):
        if " ".join(line.split()) == "PTR Name Advertisement Query":
            if index + 1 < len(lines):
                raise ValueError(f"Unexpected PTR name row: {lines[index + 1]}")
            has_ptr = True
            lines = lines[:index]
            break
    start = next(
        (
            i
            for i, line in enumerate(lines)
            if re.fullmatch(r"Query Type\s*:\s*Count", line)
        ),
        len(lines),
    )
    stats = _packets(lines[:start])
    if has_ptr:
        stats["ptr_names"] = {}
    if start < len(lines):
        stats["query_types"] = keyed_counts(lines[start + 1 :], r"[^\s:]+")
    if not stats:
        raise ValueError("Missing mDNS interface statistics")
    return stats


@register(
    OS.CISCO_IOSXE,
    r"show mdns-sd statistics interface vlan (?P<vlan>\d+)",
    doc_template="show mdns-sd statistics interface vlan <vlan>",
)
@register(
    OS.CISCO_IOSXE,
    r"show mdns-sd statistics vlan (?P<vlan>\d+)",
    doc_template="show mdns-sd statistics vlan <vlan>",
)
class ShowMdnsSdStatisticsVlanParser(
    BaseParser[
        ShowMdnsSdStatisticsVlanResult, "ShowMdnsSdStatisticsVlanResultWithNulls"
    ]
):
    """Parse show mdns-sd statistics vlan."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.MULTICAST})

    @classmethod
    def parse(cls, output: str) -> ShowMdnsSdStatisticsVlanResult:
        """Read the VLAN interface heading shared by both command forms."""
        lines = [line for line in cli_lines(output) if not re.fullmatch("=+", line)]
        if not lines or lines[0] != "mDNS Statistics":
            raise ValueError(f"Invalid statistics heading: {lines[:1]}")
        interfaces: dict[str, InterfaceStatistics] = {}
        for name, body in named_blocks(lines[1:], re.compile(r"(Vl\d+):")).items():
            interface = canonical_interface_name(name, os=OS.CISCO_IOSXE)
            add(interfaces, interface, _statistics(body), name)
        return {"interfaces": interfaces}
