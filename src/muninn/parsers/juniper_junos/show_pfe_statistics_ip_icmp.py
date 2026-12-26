"""Parser for 'show pfe statistics ip icmp' on Juniper Junos."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated
from muninn.parsers.juniper_junos._route_output import (
    blocks,
    insert_unique,
    output_lines,
)
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.juniper_junos.show_pfe_statistics_ip_icmp import (
        ShowPfeStatisticsIpIcmpResultWithNulls,
    )


class IcmpStatistics(TypedDict, total=False):
    """Forwarding engine ICMP requests and responses."""

    requests: int
    network_unreachables: int
    ttl_expired: int
    ttl_captured: int
    redirects: int
    mtu_exceeded: int
    icmp_option_handoffs: int


class IcmpErrors(TypedDict, total=False):
    """ICMP processing errors."""

    unknown_unreachables: int
    unsupported_icmp_type: int
    unprocessed_redirects: int
    invalid_icmp_type: int
    invalid_protocol: int
    bad_input_interface: int
    throttled_icmps: int
    runts: int


class IcmpDiscards(TypedDict, total=False):
    """Discarded ICMP traffic."""

    multicasts: int
    bad_source_addresses: int
    bad_dest_addresses: int
    ip_fragments: int
    icmp_errors: int


class ShowPfeStatisticsIpIcmpResult(TypedDict, total=False):
    """ICMP counters by section."""

    statistics: IcmpStatistics
    errors: IcmpErrors
    discards: IcmpDiscards


_SECTION = re.compile(r"ICMP (Statistics|Errors|Discards):")


def _counters(lines: list[str], fields: frozenset[str]) -> dict[str, int]:
    counts: dict[str, int] = {}
    for line in lines:
        number, _, label = line.partition(" ")
        key = "_".join(label.lower().replace("/", " ").split())
        if key not in fields or (populated(number) and not number.isdecimal()):
            raise ValueError(f"Invalid ICMP counter: {line}")
        if populated(number):
            insert_unique(counts, key, int(number), line)
    if not lines:
        raise ValueError("Missing ICMP counters")
    return counts


@register(OS.JUNIPER_JUNOS, "show pfe statistics ip icmp")
class ShowPfeStatisticsIpIcmpParser(
    BaseParser[ShowPfeStatisticsIpIcmpResult, "ShowPfeStatisticsIpIcmpResultWithNulls"]
):
    """Parse Junos PFE ICMP statistics output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.PLATFORM})

    @classmethod
    def parse(cls, output: str) -> ShowPfeStatisticsIpIcmpResult:
        """Read the statistics, error, and discard sections."""
        sections: dict[str, dict[str, int]] = {}
        for match, rows in blocks(output_lines(output), _SECTION):
            key = match[1].lower()
            schema = ShowPfeStatisticsIpIcmpResult.__annotations__[key]
            insert_unique(
                sections, key, _counters(rows, schema.__optional_keys__), match[0]
            )
        return cast(ShowPfeStatisticsIpIcmpResult, sections)
