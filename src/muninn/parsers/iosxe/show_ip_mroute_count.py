"""Parse IOS-XE show ip mroute count."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._multicast import missing
from muninn.patterns import IPV4_ADDRESS, IPV4_PREFIX
from muninn.registry import register
from muninn.schema import Prefix, SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ip_mroute_count import ShowIpMrouteCountResultWithNulls

GroupAddress = Annotated[str, SchemaDoc("Multicast group address.")]


class ForwardingCounts(TypedDict, total=False):
    """Forwarding and drop counters in CLI order."""

    packets: int
    packets_per_second: int
    average_packet_size: int
    kilobits_per_second: int
    total: int
    rpf_failed: int
    other_drops: int


def parse_counts(text: str) -> ForwardingCounts:
    """Decode the counts common to mroute and MFIB."""
    forwarding, other = text.split(", Other: ")
    packets, rate, size, kbps = forwarding.split("/")
    total, failed, drops = other.split("/")
    counts = ForwardingCounts()
    if not missing(packets):
        counts["packets"] = int(packets)
    if not missing(rate):
        counts["packets_per_second"] = int(rate)
    if not missing(size):
        counts["average_packet_size"] = int(size)
    if not missing(kbps):
        counts["kilobits_per_second"] = int(kbps)
    if not missing(total):
        counts["total"] = int(total)
    if not missing(failed):
        counts["rpf_failed"] = int(failed)
    if not missing(drops):
        counts["other_drops"] = int(drops)
    return counts


class Group(TypedDict):
    """Group totals with RP-tree and source statistics."""

    source_count: int
    packets_forwarded: int
    packets_received: int
    rp_tree: NotRequired[ForwardingCounts]
    sources: NotRequired[dict[Prefix, ForwardingCounts]]


class ShowIpMrouteCountResult(TypedDict):
    """Multicast route statistics."""

    routes: int
    memory_bytes: int
    group_count: int
    average_sources_per_group: float
    groups: NotRequired[dict[GroupAddress, Group]]


def _group(line: str) -> tuple[str, Group]:
    match = re.fullmatch(
        rf"Group: ({IPV4_ADDRESS}), Source count: (\d+), "
        r"Packets forwarded: (\d+), Packets received: (\d+)",
        line,
    )
    if not match:
        raise ValueError(f"Invalid multicast group: {line}")
    group = Group(
        source_count=int(match[2]),
        packets_forwarded=int(match[3]),
        packets_received=int(match[4]),
    )
    if group["source_count"] == 0:
        group["sources"] = {}
    return match[1], group


@register(OS.CISCO_IOSXE, "show ip mroute count")
class ShowIpMrouteCountParser(
    BaseParser[ShowIpMrouteCountResult, "ShowIpMrouteCountResultWithNulls"]
):
    """Parse show ip mroute count."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.MULTICAST})

    @classmethod
    def parse(cls, output: str) -> ShowIpMrouteCountResult:
        """Extract show ip mroute count data."""
        routes = summary = None
        groups: dict[str, Group] = {}
        group = None
        for raw in output.splitlines():
            line = raw.strip()
            if match := re.fullmatch(r"(\d+) routes using (\d+) bytes of memory", line):
                routes = match
            elif match := re.fullmatch(
                r"(\d+) groups, ([\d.]+) average sources per group", line
            ):
                summary = match
            elif line.startswith("Group:"):
                address, group = _group(line)
                groups[address] = group
            elif line.startswith(("RP-tree:", "Source:")):
                match = re.fullmatch(
                    rf"(?:RP-tree:|Source: ({IPV4_PREFIX}),) Forwarding: (.+)", line
                )
                if group is None or not match:
                    raise ValueError(f"Invalid multicast counts: {line}")
                if match[1]:
                    group.setdefault("sources", {})[match[1]] = parse_counts(match[2])
                else:
                    group["rp_tree"] = parse_counts(match[2])
        if not routes or not summary:
            raise ValueError("Missing multicast statistics")
        result = ShowIpMrouteCountResult(
            routes=int(routes[1]),
            memory_bytes=int(routes[2]),
            group_count=int(summary[1]),
            average_sources_per_group=float(summary[2]),
        )
        if groups or result["group_count"] == 0:
            result["groups"] = groups
        return result
