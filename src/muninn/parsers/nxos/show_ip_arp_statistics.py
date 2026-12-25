"""Parse NX-OS 'show ip arp statistics' output."""

import re
from collections.abc import Iterator
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc, VrfName
from muninn.tags import ParserTag

from ._tables import NUMBER, blocks, insert, lines, present

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_ip_arp_statistics import (
        ShowIpArpStatisticsResultWithNulls,
    )


CounterName = Annotated[
    str, SchemaDoc("Packet counter, drop reason, or adjacency counter as printed.")
]


class ArpStatistics(TypedDict, total=False):
    """ARP counters grouped under their CLI headings."""

    sent: dict[CounterName, int]
    send_packet_drops: dict[CounterName, int]
    received: dict[CounterName, int]
    received_packet_drops: dict[CounterName, int]
    adjacency: dict[CounterName, int]


class ShowIpArpStatisticsResult(TypedDict, total=False):
    """Separate per-context counters from the aggregate."""

    vrfs: dict[VrfName, ArpStatistics]
    all_contexts: ArpStatistics


_SECTIONS = {
    "Sent:": "sent",
    "Send packet drops details:": "send_packet_drops",
    "Received:": "received",
    "Received packet drops details:": "received_packet_drops",
    "ARP adjacency statistics": "adjacency",
}


def _rows(rows: list[str]) -> Iterator[str]:
    """Join wrapped reasons and the split Fastpath counter."""
    pending = ""
    for line in rows:
        if pending and (
            line.startswith(": ")
            or pending.endswith("Fastpath")
            and line[0].isdecimal()
        ):
            pending += " " + line
        else:
            if pending:
                yield pending
            pending = line
    if pending:
        yield pending


def _counters(table: dict[str, int], line: str, *, drops: bool) -> None:
    if match := re.fullmatch(rf"([^:]+?) *: ({NUMBER})", line):
        if present(match[2]):
            insert(table, match[1], int(match[2]))
        return
    if drops:
        raise ValueError(f"Invalid ARP drop counter: {line}")
    # Some releases omit the comma before the server port counter.
    line = re.sub(r"(\d) on Server Port ", r"\1, on Server Port ", line)
    for pair in line.rstrip(",").split(", "):
        if not (m := re.fullmatch(rf"([A-Za-z][^,:]*?) ({NUMBER})", pair)):
            raise ValueError(f"Invalid ARP counters: {line}")
        if present(m[2]):
            insert(table, m[1], int(m[2]))


def _statistics(rows: list[str]) -> ArpStatistics:
    stats: dict[str, dict[str, int]] = {}
    section = ""
    for row in _rows(rows):
        if row in _SECTIONS:
            section = _SECTIONS[row]
            insert(stats, section, {})
        elif section:
            _counters(stats[section], row, drops=section.endswith("_drops"))
        else:
            raise ValueError(f"Missing counter heading: {row}")
    if not any(stats.values()):
        raise ValueError("No ARP statistics")
    return cast(ArpStatistics, stats)


@register(
    OS.CISCO_NXOS,
    r"show ip arp statistics(?: vrf (?P<vrf>[^\s|]+))?",
    doc_template="show ip arp statistics [vrf <vrf>]",
)
class ShowIpArpStatisticsParser(
    BaseParser[ShowIpArpStatisticsResult, "ShowIpArpStatisticsResultWithNulls"]
):
    """Parse show ip arp statistics on NX-OS."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ARP})

    @classmethod
    def parse(cls, output: str) -> ShowIpArpStatisticsResult:
        """Parse the CLI output."""
        result = ShowIpArpStatisticsResult()
        rows = (r for r in lines(output) if r != "ARP State Machine Stats")
        for header, body in blocks(
            rows, r"ARP packet statistics for (?:context (\S+)|all contexts)"
        ):
            if header[1]:
                insert(result.setdefault("vrfs", {}), header[1], _statistics(body))
            elif "all_contexts" in result:
                raise ValueError(f"Duplicate heading: {header[0]}")
            else:
                result["all_contexts"] = _statistics(body)
        return result
