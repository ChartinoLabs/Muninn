"""Parse IOS-XE show mdns-sd statistics cache output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import blocks, cli_lines
from muninn.parsers.iosxe._mdns_sd import keyed_counts
from muninn.parsers.iosxe._multicast import table_rows
from muninn.patterns import MAC_ADDRESS
from muninn.registry import register
from muninn.schema import SchemaDoc, VlanId
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_mdns_sd_statistics_cache import (
        ShowMdnsSdStatisticsCacheResultWithNulls,
    )


RecordType = Annotated[str, SchemaDoc("DNS record type.")]
ServiceType = Annotated[str, SchemaDoc("Service type name.")]
Advertiser = Annotated[str, SchemaDoc("Advertiser MAC address.")]


class CacheStatistics(TypedDict, total=False):
    """Service and record totals, service instances, and advertiser counts."""

    number_of_service_types: int
    records_by_type: dict[RecordType, int]
    top_service_types_by_instances: dict[ServiceType, int]
    top_advertisers_by_records: dict[Advertiser, int]


class ShowMdnsSdStatisticsCacheResult(TypedDict, total=False):
    """Cache statistics for all VLANs or individual VLANs."""

    all_vlans: CacheStatistics
    vlans: dict[VlanId, CacheStatistics]


def _totals(lines: list[str]) -> CacheStatistics:
    result = CacheStatistics()
    counts = keyed_counts(lines, r"Number of (?:service types|records of type [^\s:]+)")
    for label, count in counts.items():
        if label == "Number of service types":
            result["number_of_service_types"] = count
        else:
            record = label.removeprefix("Number of records of type ")
            result.setdefault("records_by_type", {})[record] = count
    return result


def _cache(lines: list[str]) -> CacheStatistics:
    start = next(
        (i for i, line in enumerate(lines) if line.startswith("Top ")), len(lines)
    )
    stats = _totals(lines[:start])
    pattern = r"Top (service types by instances|advertisers of record)\s*:"
    for header, rows in blocks(lines[start:], pattern):
        if header[1] == "service types by instances":
            if "top_service_types_by_instances" in stats:
                raise ValueError(f"Repeated service ranking: {header[0]}")
            table = table_rows(rows, "Service type : (count of service instances)")
            stats["top_service_types_by_instances"] = keyed_counts(table, r"[^\s:]+")
        else:
            if "top_advertisers_by_records" in stats:
                raise ValueError(f"Repeated advertiser ranking: {header[0]}")
            table = table_rows(rows, "MAC Address : (count of records)")
            stats["top_advertisers_by_records"] = keyed_counts(table, MAC_ADDRESS)
    if not stats:
        raise ValueError("Missing mDNS cache statistics")
    return stats


@register(
    OS.CISCO_IOSXE,
    r"show mdns-sd statistics cache vlan (?P<vlan>\d+)",
    doc_template="show mdns-sd statistics cache vlan <vlan>",
)
@register(OS.CISCO_IOSXE, "show mdns-sd statistics cache all")
class ShowMdnsSdStatisticsCacheParser(
    BaseParser[
        ShowMdnsSdStatisticsCacheResult, "ShowMdnsSdStatisticsCacheResultWithNulls"
    ]
):
    """Parse show mdns-sd statistics cache."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.MULTICAST})

    @classmethod
    def parse(cls, output: str) -> ShowMdnsSdStatisticsCacheResult:
        """Use the scope in the cache heading for both command forms."""
        lines = cli_lines(output)
        header = lines.pop(0) if lines else ""
        match = re.fullmatch(r"mDNS cache statistics(?: Vlan (\d+))?\s*:", header)
        if not match:
            raise ValueError(f"Invalid cache heading: {header}")
        stats = _cache(lines)
        if match[1]:
            return {"vlans": {match[1]: stats}}
        return {"all_vlans": stats}
