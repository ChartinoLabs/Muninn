"""Parse IOS-XE IPv6 MFIB multicast statistics."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._ipv6_multicast import (
    ADDRESS,
    add_fields,
    rows,
)
from muninn.parsers.iosxe._multicast import CELL, counter
from muninn.parsers.iosxe.show_ip_mfib import GroupRange
from muninn.parsers.iosxe.show_ip_mfib_count import GroupTotals, read_group_totals
from muninn.parsers.iosxe.show_ip_mroute_count import ForwardingCounts
from muninn.parsers.iosxe.show_ipv6_mfib import forwarding_counts
from muninn.registry import register
from muninn.schema import SourceAddress
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ipv6_mfib_count import ShowIpv6MfibCountResultWithNulls


class Group(TypedDict, total=False):
    """Forwarding counts and totals shown for one group or prefix."""

    rp_tree: ForwardingCounts
    sources: dict[SourceAddress, ForwardingCounts]
    source_count: int
    packet_count: int


class ShowIpv6MfibCountResult(GroupTotals):
    """Multicast statistics and forwarding counters by group."""

    routes: NotRequired[int]
    groups: dict[GroupRange, Group]


_LEGENDS = (
    "Forwarding Counts: Pkt Count/Pkts per second/Avg Pkt Size/Kilobits per second",
    "Other counts: Total/RPF failed/Other drops(OIF-null, rate-limit etc)",
)
_SUMMARY = re.compile(
    rf"({CELL}) routes, ({CELL}) groups, ({CELL}) average sources per group"
)
_COUNTERS = re.compile(rf"(?:RP-tree:|Source: ({ADDRESS}),) Forwarding: (.+)")
_TOTALS = (
    re.compile(
        r"Tot\. shown: Source count: (?P<source_count>\S+), "
        r"pkt count: (?P<packet_count>\S+)"
    ),
)


def _summary(line: str) -> ShowIpv6MfibCountResult:
    match = _SUMMARY.fullmatch(line)
    if not match:
        raise ValueError(f"Invalid MFIB statistics: {line}")
    result = ShowIpv6MfibCountResult(groups={})
    read_group_totals(result, match[2], match[3], line)
    if (routes := counter(match[1], line)) is not None:
        result["routes"] = routes
    return result


def _counts(group: Group, line: str) -> None:
    match = _COUNTERS.fullmatch(line)
    if not match:
        add_fields(
            cast(dict[str, object], group),
            line,
            _TOTALS,
            "source_count",
            "packet_count",
        )
        return
    counts = forwarding_counts(match[2], line)
    if source := match[1]:
        sources = group.setdefault("sources", {})
        if source in sources:
            raise ValueError(f"Duplicate MFIB source: {line}")
        sources[source] = counts
    elif "rp_tree" in group:
        raise ValueError(f"Duplicate MFIB RP-tree: {line}")
    else:
        group["rp_tree"] = counts


@register(OS.CISCO_IOSXE, "show ipv6 mfib count")
class ShowIpv6MfibCountParser(
    BaseParser[ShowIpv6MfibCountResult, "ShowIpv6MfibCountResultWithNulls"]
):
    """Parse show ipv6 mfib count."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.MULTICAST})

    @classmethod
    def parse(cls, output: str) -> ShowIpv6MfibCountResult:
        """Keep the reported statistics even when only some groups are listed."""
        lines = rows(output, "IP Multicast Statistics")
        result = _summary(lines[0])
        groups = result["groups"]
        group = None
        for line in lines[1:]:
            if match := re.fullmatch(rf"Group: ({ADDRESS}(?:/\d+)?)", line):
                if match[1] in groups:
                    raise ValueError(f"Duplicate MFIB group: {line}")
                group = groups[match[1]] = Group()
            elif group is not None:
                _counts(group, line)
            elif line not in _LEGENDS:
                raise ValueError(f"Expected MFIB group: {line}")
        if (not groups and result.get("group_count") != 0) or not all(groups.values()):
            raise ValueError("Missing MFIB group counters")
        return result
