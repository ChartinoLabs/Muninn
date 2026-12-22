"""Parser for 'show ipv6 ospf neighbor' command on IOS-XE."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import LocalInterface, SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ipv6_ospf_neighbor import (
        ShowIpv6OspfNeighborResultWithNulls,
    )


NeighborId = Annotated[str, SchemaDoc("Neighbor's OSPF router ID.")]


class Ospfv3NeighborEntry(TypedDict):
    """Schema for a single OSPFv3 neighbor."""

    priority: int
    state: str
    role: NotRequired[str]
    dead_time: NotRequired[str]
    interface_id: int


class ShowIpv6OspfNeighborResult(TypedDict):
    """Schema for 'show ipv6 ospf neighbor' parsed output."""

    neighbors: dict[LocalInterface, dict[NeighborId, Ospfv3NeighborEntry]]


_PROCESS_RE = re.compile(r"^\s*OSPFv3 Router with ID \(", re.MULTILINE)

_NEIGHBOR_RE = re.compile(
    rf"^\s*(?P<neighbor_id>{IPV4_ADDRESS})\s+"
    r"(?P<priority>\d+)\s+"
    r"(?P<state>\w+)/\s*(?P<role>DR|BDR|DROTHER|-)\s+"
    r"(?P<dead_time>\d+:\d{2}:\d{2}|-)\s+"
    r"(?P<interface_id>\d+)\s+"
    r"(?P<interface>\S+)\s*$"
)


@register(OS.CISCO_IOSXE, "show ipv6 ospf neighbor")
class ShowIpv6OspfNeighborParser(
    BaseParser[ShowIpv6OspfNeighborResult, "ShowIpv6OspfNeighborResultWithNulls"]
):
    """Parser for 'show ipv6 ospf neighbor' command on IOS-XE.

    Example output:
                    OSPFv3 Router with ID (192.0.2.1) (Process ID 1)

        Neighbor ID     Pri   State           Dead Time   Interface ID    Interface
        192.0.2.2         1   FULL/DR         00:00:37    2               Ethernet0/1
    """

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.OSPF, ParserTag.ROUTING}
    )

    @classmethod
    def parse(cls, output: str) -> ShowIpv6OspfNeighborResult:
        """Parse 'show ipv6 ospf neighbor' output.

        Args:
            output: Raw CLI output from 'show ipv6 ospf neighbor' command.

        Returns:
            Neighbors keyed by interface, then neighbor router ID. Empty when
            OSPFv3 runs without neighbors.

        Raises:
            ValueError: If the output is not from this command.
        """
        neighbors: dict[str, dict[str, Ospfv3NeighborEntry]] = {}
        for line in output.splitlines():
            m = _NEIGHBOR_RE.match(line)
            if not m:
                continue
            entry: Ospfv3NeighborEntry = {
                "priority": int(m.group("priority")),
                "state": m.group("state"),
                "interface_id": int(m.group("interface_id")),
            }
            # Point-to-point neighbors have no role, and demand circuits
            # suppress hellos, so they have no dead time.
            if m.group("role") != "-":
                entry["role"] = m.group("role")
            if m.group("dead_time") != "-":
                entry["dead_time"] = m.group("dead_time")
            interface = canonical_interface_name(
                m.group("interface"), os=OS.CISCO_IOSXE
            )
            neighbors.setdefault(interface, {})[m.group("neighbor_id")] = entry

        if not neighbors and not _PROCESS_RE.search(output):
            msg = "No OSPFv3 neighbor table found in output"
            raise ValueError(msg)

        return {"neighbors": neighbors}
