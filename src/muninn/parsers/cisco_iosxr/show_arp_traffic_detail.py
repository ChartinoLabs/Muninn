"""Parse IOS-XR `show arp traffic detail`."""

import re
from collections.abc import Iterator
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_arp_traffic_detail import (
        ShowArpTrafficDetailResultWithNulls,
    )

NodeLocation = Annotated[str, SchemaDoc("Node location.")]


class Statistics(TypedDict, total=False):
    """Per-node ARP statistics and cache counts."""

    requests_received: int
    replies_received: int
    requests_sent: int
    replies_sent: int
    proxy: int
    local_proxy: int
    gratuitous: int
    subscriber_requests_received: int
    subscriber_replies_sent: int
    subscriber_gratuitous_replies_sent: int
    resolve_requests_received: int
    resolve_requests_dropped: int
    out_of_memory: int
    no_buffers: int
    out_of_subnet: int
    total_entries: int
    dynamic: int
    interface: int
    standby: int
    alias: int
    static: int
    dhcp: int
    ip_packet_drops: int
    total_arp_idb: int


class ShowArpTrafficDetailResult(TypedDict):
    """ARP statistics by location."""

    nodes: dict[NodeLocation, Statistics]


_CACHE = {"Dynamic", "Alias", "Interface", "Standby", "Static", "DHCP"}
_TOTALS = {
    "Resolve requests rcvd": "resolve_requests_received",
    "Resolve requests dropped": "resolve_requests_dropped",
    "Total ARP entries in cache": "total_entries",
    "Total ARP-IDB": "total_arp_idb",
}
_COUNTERS = {
    "Recv": {"requests": "requests_received", "replies": "replies_received"},
    "Sent": {
        "requests": "requests_sent",
        "replies": "replies_sent",
        "proxy": "proxy",
        "local proxy": "local_proxy",
        "gratuitous": "gratuitous",
    },
    "Subscriber Interface": {
        "requests recv": "subscriber_requests_received",
        "replies sent": "subscriber_replies_sent",
        "gratuitous replies sent": "subscriber_gratuitous_replies_sent",
    },
    "Errors": {
        "out of memory": "out_of_memory",
        "no buffers": "no_buffers",
        "out of subnet": "out_of_subnet",
    },
}


def _lines(output: str) -> Iterator[str]:
    """Collect comma-separated statistics across physical lines."""
    pending = ""
    for raw in output.splitlines():
        line = raw.strip()
        if not line:
            continue
        if pending and (pending.endswith(",") or line.startswith("(")):
            pending += " " + line
        else:
            if pending:
                yield pending
            pending = line
    if pending:
        yield pending


def _read_counters(line: str, node: str, stats: dict[str, int]) -> None:
    label, _, values = line.partition(":")
    if label in _CACHE:
        for part in line.split(","):
            key, _, value = part.strip().partition(":")
            if key in _CACHE and value.strip():
                stats[key.lower()] = int(value)
        return
    if label.startswith("IP Packet drop count for node ") and values.strip():
        if label.split()[-1] != node:
            raise ValueError("Mismatched ARP node")
        stats["ip_packet_drops"] = int(values)
        return
    if re.match(r"^\d+ requests recv,", line):
        label, values = "Subscriber Interface", line
    if label in _TOTALS and values.strip():
        stats[_TOTALS[label]] = int(values)
    elif label in _COUNTERS and values.strip():
        _named_counts(label, values, stats)


def _named_counts(label: str, values: str, stats: dict[str, int]) -> None:
    for part in re.split(r"[,()]", values):
        if not part.strip():
            continue
        count, _, name = part.strip().partition(" ")
        if key := _COUNTERS[label].get(name.strip()):
            stats[key] = int(count)


@register(OS.CISCO_IOSXR, "show arp traffic detail")
class ShowArpTrafficDetailParser(
    BaseParser[ShowArpTrafficDetailResult, "ShowArpTrafficDetailResultWithNulls"]
):
    """Parse show arp traffic detail."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ARP})

    @classmethod
    def parse(cls, output: str) -> ShowArpTrafficDetailResult:
        """Extract arp traffic detail data."""
        nodes: dict[str, dict[str, int]] = {}
        node = ""
        for line in _lines(output):
            if re.fullmatch(r"\d+/\w+/CPU\d+", line):
                node = line
                if node in nodes:
                    raise ValueError(f"Duplicate ARP node: {node}")
                nodes[node] = {}
            elif node:
                _read_counters(line, node, nodes[node])
        if not nodes or not all(nodes.values()):
            raise ValueError("Missing ARP counters")
        return {"nodes": cast(dict[str, Statistics], nodes)}
