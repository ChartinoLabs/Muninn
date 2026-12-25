"""Parse IOS-XE 'show ipv6 traffic' output."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._routing import NUMBER, add, blocks, lines, present
from muninn.parsers.iosxe.show_ip_traffic import CounterGroup, CounterName, ProtocolName
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ipv6_traffic import ShowIpv6TrafficResultWithNulls

# Some ICMP counters occur twice within the same group.
Counters = dict[CounterName, list[int]]


class TrafficGroup(TypedDict):
    """A direction and its optional ICMP counter groups."""

    counters: Counters
    unreach: NotRequired[Counters]
    parameter: NotRequired[Counters]


class TrafficStats(TypedDict):
    """Protocol counters by direction and ICMP category."""

    groups: dict[CounterGroup, TrafficGroup]


class ShowIpv6TrafficResult(TypedDict):
    """Traffic statistics by protocol."""

    protocols: dict[ProtocolName, TrafficStats]


def _counters(group: Counters, line: str) -> None:
    for part in re.split(r",\s*|\s+into\s+", line):
        match = re.fullmatch(rf"({NUMBER})\s+([a-zA-Z][\w -]*)", part)
        if not match:
            raise ValueError(f"Invalid traffic counters: {line}")
        name = re.sub(r"[ -]+", "_", match[2].lower())
        if present(match[1]):
            group.setdefault(name, []).append(int(match[1]))


def _groups(rows: list[str]) -> TrafficStats:
    groups: dict[str, TrafficGroup] = {}
    group = None
    sub_indent = 0
    for raw in rows:
        line = raw.strip()
        if match := re.fullmatch(r"(Rcvd|Sent|Mcast):\s+(.+)", line):
            group = TrafficGroup(counters={})
            add(groups, match[1].lower(), group, line)
            current = group["counters"]
            line = match[2]
            sub_indent = 0
        elif group is None:
            raise ValueError(f"Missing traffic counter heading: {line}")
        elif match := re.fullmatch(r"(unreach|parameter):\s+(.+)", line):
            if match[1] in group:
                raise ValueError(f"Duplicate ICMP counter group: {line}")
            current = {}
            if match[1] == "unreach":
                group["unreach"] = current
            else:
                group["parameter"] = current
            sub_indent = len(raw) - len(line)
            line = match[2]
        elif len(raw) - len(line) <= sub_indent:
            # Wrapped subcounts align under the first value after the colon.
            current = group["counters"]
            sub_indent = 0
        _counters(current, line)
    if not groups:
        raise ValueError("Missing traffic counters")
    return {"groups": groups}


@register(OS.CISCO_IOSXE, "show ipv6 traffic")
class ShowIpv6TrafficParser(
    BaseParser[ShowIpv6TrafficResult, "ShowIpv6TrafficResultWithNulls"]
):
    """Parse 'show ipv6 traffic' on IOS-XE."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> ShowIpv6TrafficResult:
        """Read each statistics section, including wrapped ICMP subgroups."""
        protocols: dict[str, TrafficStats] = {}
        heading = re.compile(r"\s*(\S+) statistics:")
        for header, body in blocks(lines(output.expandtabs(), aligned=True), heading):
            add(protocols, header[1], _groups(body), header[0])
        return {"protocols": protocols}
