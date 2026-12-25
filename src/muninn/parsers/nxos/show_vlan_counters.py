"""Parse NX-OS 'show vlan counters' output."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.nxos._cli import insert, lines, placeholder
from muninn.registry import register
from muninn.schema import VlanId
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_vlan_counters import ShowVlanCountersResultWithNulls


class VlanCounters(TypedDict, total=False):
    """Packet and octet counts for one VLAN."""

    unicast_octets_in: int
    unicast_packets_in: int
    multicast_octets_in: int
    multicast_packets_in: int
    broadcast_octets_in: int
    broadcast_packets_in: int
    unicast_octets_out: int
    unicast_packets_out: int
    l3_unicast_octets_in: int
    l3_unicast_packets_in: int


class ShowVlanCountersResult(TypedDict):
    """Counter blocks keyed by VLAN ID."""

    vlans: dict[VlanId, VlanCounters]


@register(
    OS.CISCO_NXOS,
    r"show vlan id (?P<vlan_id>\d+) counters",
    doc_template="show vlan id <vlan-id> counters",
)
@register(OS.CISCO_NXOS, "show vlan counters")
class ShowVlanCountersParser(
    BaseParser[ShowVlanCountersResult, "ShowVlanCountersResultWithNulls"]
):
    """Parse 'show vlan counters'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.SWITCHING, ParserTag.VLAN}
    )

    @classmethod
    def parse(cls, output: str) -> ShowVlanCountersResult:
        """Read the CLI output."""
        vlans: dict[str, VlanCounters] = {}
        current: VlanCounters | None = None
        for line in lines(output, r"show vlan(?: id \d+)? counters"):
            if header := re.fullmatch(r"Vlan Id\s*:\s*(\d+)", line):
                current = {}
                insert(vlans, header[1], current, line)
                continue
            label, separator, value = line.partition(":")
            field = "_".join(label.lower().split())
            if (
                not separator
                or current is None
                or field not in VlanCounters.__annotations__
            ):
                raise ValueError(f"Unexpected VLAN counter: {line}")
            if not placeholder(value.strip()):
                if not value.strip().isdecimal():
                    raise ValueError(f"Invalid VLAN counter: {line}")
                insert(cast(dict[str, int], current), field, int(value), line)
        if not vlans or not all(vlans.values()):
            raise ValueError("Missing VLAN counters")
        return {"vlans": vlans}
