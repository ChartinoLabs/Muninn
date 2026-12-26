"""Parse IOS-XE dot1q statistics by inner VLAN or interface."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import INTERFACE_ARGUMENT, INTERFACE_NAME
from muninn.registry import register
from muninn.schema import InterfaceName, VlanId
from muninn.tags import ParserTag

from ._columns import NUMBER
from ._switching import data_lines
from ._timing import add, blocks, interface, present

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_vlans_dot1q import ShowVlansDot1qResultWithNulls


class TrafficCounters(TypedDict, total=False):
    """Packet and byte totals in each direction."""

    packets_input: int
    bytes_input: int
    packets_output: int
    bytes_output: int
    oversubscription_drops: int


class VlanStatistics(TypedDict, total=False):
    """Breakdown by second tag or trunk interface."""

    inner_vlans: dict[VlanId, TrafficCounters]
    interfaces: dict[InterfaceName, TrafficCounters]


class ShowVlansDot1qResult(TypedDict):
    """Traffic statistics by outer VLAN ID."""

    vlans: dict[VlanId, VlanStatistics]


_HEADER = (
    r"Total statistics for (?:Outer/Inner VLAN (\d+)/(\d+)"
    rf"|802\.1Q VLAN (\d+) on ({INTERFACE_NAME})):"
)


def _counters(rows: list[str]) -> TrafficCounters:
    counters: dict[str, object] = {}
    for line in rows:
        if pair := re.fullmatch(
            rf"({NUMBER}) packets, ({NUMBER}) bytes (input|output)", line
        ):
            for label, value in (("packets", pair[1]), ("bytes", pair[2])):
                if present(value):
                    add(counters, f"{label}_{pair[3]}", int(value), line)
        elif drops := re.fullmatch(rf"({NUMBER}) oversubscription packet drops", line):
            if present(drops[1]):
                add(counters, "oversubscription_drops", int(drops[1]), line)
        else:
            raise ValueError(f"Invalid VLAN statistics: {line}")
    if not counters:
        raise ValueError("Missing VLAN counters")
    return cast(TrafficCounters, counters)


@register(
    OS.CISCO_IOSXE,
    r"show vlans dot1q (?P<vlan>\d+) second-dot1q (?P<inner_vlan>\d+)",
    doc_template="show vlans dot1q <vlan> second-dot1q <inner-vlan>",
)
@register(
    OS.CISCO_IOSXE,
    r"show vlans dot1q (?P<vlan>\d+) "
    rf"(?P<interface>(?!second-dot1q\b|.*\|){INTERFACE_ARGUMENT})",
    doc_template="show vlans dot1q <vlan> <interface>",
)
class ShowVlansDot1qParser(
    BaseParser[ShowVlansDot1qResult, "ShowVlansDot1qResultWithNulls"]
):
    """Parse dot1q statistics by inner VLAN or interface."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.SWITCHING, ParserTag.VLAN}
    )

    @classmethod
    def parse(cls, output: str) -> ShowVlansDot1qResult:
        """Read the CLI output."""
        vlans: dict[str, VlanStatistics] = {}
        for header, body in blocks(data_lines(output), _HEADER):
            outer, inner, vlan, port = header.groups()
            entry = vlans.setdefault(outer or vlan, VlanStatistics())
            counters = _counters(body)
            if inner:
                add(entry.setdefault("inner_vlans", {}), inner, counters, header[0])
            else:
                ports = entry.setdefault("interfaces", {})
                add(ports, interface(port), counters, header[0])
        if not vlans:
            raise ValueError("Missing VLAN statistics")
        return {"vlans": vlans}
