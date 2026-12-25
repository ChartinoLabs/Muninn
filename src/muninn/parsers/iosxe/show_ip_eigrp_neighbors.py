"""Parser for 'show ip eigrp neighbors' command on IOS-XE."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._eigrp import AsNumber, neighbor_lines
from muninn.patterns import (
    INTERFACE_ARGUMENT,
    IPV4_ADDRESS,
)
from muninn.registry import register
from muninn.schema import LocalInterface, NeighborAddress, VrfName
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ip_eigrp_neighbors import (
        ShowIpEigrpNeighborsResultWithNulls,
    )


class EigrpNeighborEntry(TypedDict):
    """Schema for a single EIGRP neighbor entry."""

    handle: int
    hold_time: int
    uptime: str
    srtt: int
    rto: int
    queue_count: int
    sequence_number: int


class NeighborTable(TypedDict):
    """Neighbors under one autonomous system heading."""

    neighbors: dict[LocalInterface, dict[NeighborAddress, EigrpNeighborEntry]]


class VrfEntry(TypedDict):
    """Autonomous systems in one VRF."""

    autonomous_systems: dict[AsNumber, NeighborTable]


class ShowIpEigrpNeighborsResult(TypedDict):
    """Schema for 'show ip eigrp neighbors' parsed output."""

    autonomous_systems: NotRequired[dict[AsNumber, NeighborTable]]
    vrfs: NotRequired[dict[VrfName, VrfEntry]]
    neighbors: NotRequired[
        dict[LocalInterface, dict[NeighborAddress, EigrpNeighborEntry]]
    ]


@register(OS.CISCO_IOS, r"show ip eigrp vrf (?P<vrf>[^\s*]+) neighbors")
@register(OS.CISCO_IOS, rf"show ip eigrp neighbors (?P<interface>{INTERFACE_ARGUMENT})")
@register(OS.CISCO_IOSXE, r"show ip eigrp vrf (?P<vrf>[^\s*]+) neighbors")
@register(
    OS.CISCO_IOSXE, rf"show ip eigrp neighbors (?P<interface>{INTERFACE_ARGUMENT})"
)
@register(OS.CISCO_IOSXE, "show ip eigrp neighbors")
@register(OS.CISCO_IOS, "show ip eigrp neighbors")
class ShowIpEigrpNeighborsParser(
    BaseParser[ShowIpEigrpNeighborsResult, "ShowIpEigrpNeighborsResultWithNulls"]
):
    """Parser for 'show ip eigrp neighbors' command.

    Example output:
        H   Address      Interface  Hold  Uptime    SRTT   RTO    Q   Seq
                                    (sec)           (ms)          Cnt Num
        0   10.1.1.2     Gi0/0      13    00:00:03  1996   5000   0   5
    """

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {
            ParserTag.EIGRP,
            ParserTag.ROUTING,
        }
    )

    _ROW_PATTERN = re.compile(
        r"^(?P<handle>\d+)\s+"
        rf"(?P<address>{IPV4_ADDRESS})\s+"
        r"(?P<interface>\S+)\s+"
        r"(?P<hold>\d+)\s+"
        r"(?P<uptime>\S+)\s+"
        r"(?P<srtt>\d+)\s+"
        r"(?P<rto>\d+)\s+"
        r"(?P<q_count>\d+)\s+"
        r"(?P<seq_num>\d+)\s*$"
    )

    @classmethod
    def parse(cls, output: str) -> ShowIpEigrpNeighborsResult:
        """Parse neighbors by printed VRF and AS, then interface and address."""
        result: dict = {}
        found = False

        for table, line in neighbor_lines(output, result):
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
            peers[address] = EigrpNeighborEntry(
                handle=int(match.group("handle")),
                hold_time=int(match.group("hold")),
                uptime=match.group("uptime"),
                srtt=int(match.group("srtt")),
                rto=int(match.group("rto")),
                queue_count=int(match.group("q_count")),
                sequence_number=int(match.group("seq_num")),
            )

        if not found:
            msg = "No EIGRP neighbors found in output"
            raise ValueError(msg)

        return cast(ShowIpEigrpNeighborsResult, result)
