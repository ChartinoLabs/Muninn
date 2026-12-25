"""Parser for 'show ipv6 eigrp neighbors' command on IOS-XE."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._eigrp import AsNumber, neighbor_lines, unwrap_neighbors
from muninn.registry import register
from muninn.schema import LocalInterface, NeighborAddress, VrfName
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ipv6_eigrp_neighbors import (
        ShowIpv6EigrpNeighborsResultWithNulls,
    )


class Ipv6EigrpNeighborEntry(TypedDict):
    """Schema for a single IPv6 EIGRP neighbor entry."""

    handle: NotRequired[int]
    hold_time: int
    uptime: str
    srtt: int
    rto: int
    queue_count: int
    sequence_number: int


class NeighborTable(TypedDict):
    """Neighbors under one autonomous system heading."""

    neighbors: dict[LocalInterface, dict[NeighborAddress, Ipv6EigrpNeighborEntry]]


class VrfEntry(TypedDict):
    """Autonomous systems in one VRF."""

    autonomous_systems: dict[AsNumber, NeighborTable]


class ShowIpv6EigrpNeighborsResult(TypedDict):
    """Schema for 'show ipv6 eigrp neighbors' parsed output."""

    autonomous_systems: NotRequired[dict[AsNumber, NeighborTable]]
    vrfs: NotRequired[dict[VrfName, VrfEntry]]
    neighbors: NotRequired[
        dict[LocalInterface, dict[NeighborAddress, Ipv6EigrpNeighborEntry]]
    ]


@register(OS.CISCO_IOSXE, "show ipv6 eigrp neighbors")
class ShowIpv6EigrpNeighborsParser(
    BaseParser[ShowIpv6EigrpNeighborsResult, "ShowIpv6EigrpNeighborsResultWithNulls"]
):
    """Parser for 'show ipv6 eigrp neighbors' command.

    Example output::

        EIGRP-IPv6 Neighbors for AS(1)
        H   Address              Interface   Hold Uptime  SRTT  RTO Q Seq
                                             (sec)        (ms)     Cnt Num
        0   FE80::A8BB:CCFF:FE00:200 Gi0/0   12 00:00:21  10  100 0  3
    """

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {
            ParserTag.EIGRP,
            ParserTag.ROUTING,
        }
    )

    _ROW_PATTERN = re.compile(
        r"^(?:(?P<handle>\d+)\s+)?"
        r"(?P<address>[0-9A-Fa-f:]+(?:%\S+)?)\s+"
        r"(?P<interface>\S+)\s+"
        r"(?P<hold>\d+)\s+"
        r"(?P<uptime>\S+)\s+"
        r"(?P<srtt>\d+)\s+"
        r"(?P<rto>\d+)\s+"
        r"(?P<q_count>\d+)\s+"
        r"(?P<seq_num>\d+)\s*$"
    )

    @classmethod
    def parse(cls, output: str) -> ShowIpv6EigrpNeighborsResult:
        """Parse neighbors by printed VRF and AS, then interface and address."""
        result: dict = {}
        found = False

        for table, line in neighbor_lines(unwrap_neighbors(output), result):
            match = cls._ROW_PATTERN.match(line)
            if not match:
                raise ValueError(f"Invalid EIGRP neighbor row: {line}")

            interface = canonical_interface_name(
                match.group("interface"), os=OS.CISCO_IOSXE
            )
            address = match.group("address")

            peers = table.setdefault("neighbors", {}).setdefault(interface, {})
            if address in peers:
                raise ValueError(f"Duplicate EIGRP neighbor: {line}")
            found = True
            entry = Ipv6EigrpNeighborEntry(
                hold_time=int(match.group("hold")),
                uptime=match.group("uptime"),
                srtt=int(match.group("srtt")),
                rto=int(match.group("rto")),
                queue_count=int(match.group("q_count")),
                sequence_number=int(match.group("seq_num")),
            )

            if match.group("handle") is not None:
                entry["handle"] = int(match.group("handle"))
            peers[address] = entry

        if not found:
            msg = "No EIGRP IPv6 neighbors found in output"
            raise ValueError(msg)

        return cast(ShowIpv6EigrpNeighborsResult, result)
