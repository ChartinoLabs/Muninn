"""Parser for 'show ipv6 ospf neighbor detail' command on IOS-XE."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.ios.show_ip_ospf_neighbor_detail import (
    RetransmissionStats,
    _parse_core_fields,
    _parse_options,
    _parse_timers_and_retransmission,
)
from muninn.patterns import IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import LocalInterface, SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ipv6_ospf_neighbor_detail import (
        ShowIpv6OspfNeighborDetailResultWithNulls,
    )


NeighborId = Annotated[str, SchemaDoc("Neighbor's OSPF router ID.")]


class Ospfv3NeighborDetailEntry(TypedDict):
    """Schema for a neighbor on a specific interface."""

    area: NotRequired[str]
    interface: NotRequired[str]
    interface_id: NotRequired[int]
    address: NotRequired[str]
    priority: NotRequired[int]
    state: NotRequired[str]
    state_changes: NotRequired[int]
    dr: NotRequired[str]
    bdr: NotRequired[str]
    hello_options: NotRequired[str]
    dbd_options: NotRequired[str]
    dead_timer: NotRequired[str]
    uptime: NotRequired[str]
    link_state_retransmission_due_msec: NotRequired[int]
    index: NotRequired[str]
    retransmission_first: NotRequired[str]
    retransmission_next: NotRequired[str]
    retransmission_queue_length: NotRequired[int]
    retransmission_count: NotRequired[int]
    retransmission_stats: NotRequired[RetransmissionStats]


class ShowIpv6OspfNeighborDetailResult(TypedDict):
    """Schema for 'show ipv6 ospf neighbor detail' parsed output."""

    router_id: NotRequired[str]
    process_id: NotRequired[int]
    neighbors: dict[NeighborId, dict[LocalInterface, Ospfv3NeighborDetailEntry]]


_PROCESS_RE = re.compile(r"^\s*OSPFv3 Router with ID \(")
_PROCESS_HEADER = re.compile(
    rf"^\s*OSPFv3 Router with ID \(({IPV4_ADDRESS})\) \(Process ID (\d+)\)\s*$",
    re.MULTILINE,
)
_RETRANSMISSION_DUE = re.compile(r"^\s*Link State retransmission due in (\d+) msec\s*$")
_NEIGHBOR_RE = re.compile(rf"^\s*Neighbor ({IPV4_ADDRESS})\s*$")
_ADDRESS_RE = re.compile(
    r"^\s*Neighbor: interface-id (\d+|unknown), "
    r"(?:link-local|IPv6) address (\S+)\s*$"
)


def _split_blocks(output: str) -> list[tuple[str, list[str]]]:
    """Split output into (neighbor ID, lines) blocks."""
    blocks: list[tuple[str, list[str]]] = []
    for line in output.splitlines():
        m = _NEIGHBOR_RE.match(line)
        if m:
            blocks.append((m.group(1), []))
        elif blocks:
            blocks[-1][1].append(line)
    return blocks


def _parse_address(lines: list[str], entry: dict) -> None:
    """Parse the neighbor's interface ID and address."""
    for line in lines:
        m = _ADDRESS_RE.match(line)
        if m:
            if m.group(1) != "unknown":
                entry["interface_id"] = int(m.group(1))
            entry["address"] = m.group(2)


@register(OS.CISCO_IOSXE, "show ipv6 ospf neighbor detail")
class ShowIpv6OspfNeighborDetailParser(
    BaseParser[
        ShowIpv6OspfNeighborDetailResult, "ShowIpv6OspfNeighborDetailResultWithNulls"
    ]
):
    """Parser for 'show ipv6 ospf neighbor detail' command on IOS-XE.

    Example output:
         Neighbor 192.0.2.2
            In the area 0 via interface Ethernet0/1
            Neighbor: interface-id 2, link-local address FE80::2
            Neighbor priority is 1, State is FULL, 6 state changes
    """

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.OSPF, ParserTag.ROUTING}
    )

    @classmethod
    def parse(cls, output: str) -> ShowIpv6OspfNeighborDetailResult:
        """Parse 'show ipv6 ospf neighbor detail' output.

        Args:
            output: Raw CLI output from 'show ipv6 ospf neighbor detail' command.

        Returns:
            Neighbors keyed by neighbor router ID, then interface. Empty when
            OSPFv3 runs without neighbors.

        Raises:
            ValueError: If the output is not from this command.
        """
        neighbors: dict[str, dict[str, Ospfv3NeighborDetailEntry]] = {}
        for neighbor_id, lines in _split_blocks(output):
            entry: dict = {}
            interface = _parse_core_fields(lines, entry)
            _parse_address(lines, entry)
            _parse_options(lines, entry)
            _parse_timers_and_retransmission(lines, entry)
            for line in lines:
                if due := _RETRANSMISSION_DUE.match(line):
                    entry["link_state_retransmission_due_msec"] = int(due[1])
            neighbors.setdefault(neighbor_id, {})[interface] = cast(
                Ospfv3NeighborDetailEntry, entry
            )

        if not neighbors and not any(map(_PROCESS_RE.match, output.splitlines())):
            msg = "No OSPFv3 neighbor details found in output"
            raise ValueError(msg)

        result: ShowIpv6OspfNeighborDetailResult = {"neighbors": neighbors}
        if header := _PROCESS_HEADER.search(output):
            result["router_id"] = header[1]
            result["process_id"] = int(header[2])
        return result
