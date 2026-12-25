"""Parser for 'show ip eigrp neighbors detail' command on IOS-XE."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._eigrp import AsNumber, neighbor_lines
from muninn.patterns import IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import LocalInterface, NeighborAddress, VrfName
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ip_eigrp_neighbors_detail import (
        ShowIpEigrpNeighborsDetailResultWithNulls,
    )


class EigrpDetailNeighborEntry(TypedDict):
    """Schema for a single EIGRP neighbor detail entry."""

    handle: int
    hold_time: int
    uptime: str
    srtt: int
    rto: int
    queue_count: int
    sequence_number: int
    software_version: NotRequired[str]
    retransmit_count: NotRequired[int]
    retry_count: NotRequired[int]
    prefixes: NotRequired[int]
    topology_ids_from_peer: NotRequired[int]
    topology_advert_to_peer: NotRequired[str]


class NeighborTable(TypedDict):
    """Neighbors under one autonomous system heading."""

    neighbors: dict[LocalInterface, dict[NeighborAddress, EigrpDetailNeighborEntry]]


class VrfEntry(TypedDict):
    """Autonomous systems in one VRF."""

    autonomous_systems: dict[AsNumber, NeighborTable]


class ShowIpEigrpNeighborsDetailResult(TypedDict):
    """Schema for 'show ip eigrp neighbors detail' parsed output."""

    autonomous_systems: NotRequired[dict[AsNumber, NeighborTable]]
    vrfs: NotRequired[dict[VrfName, VrfEntry]]
    neighbors: NotRequired[
        dict[LocalInterface, dict[NeighborAddress, EigrpDetailNeighborEntry]]
    ]


_ROW_RE = re.compile(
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

_VERSION_RE = re.compile(
    r"Version\s+(?P<version>\d+\.\d+/\d+\.\d+),\s+"
    r"Retrans:\s*(?P<retrans>\d+),\s+"
    r"Retries:\s*(?P<retries>\d+)"
    r"(?:,\s*Prefixes:\s*(?P<prefixes>\d+))?"
)

_TOPOLOGY_IDS_RE = re.compile(r"Topology-ids\s+from\s+peer\s+-\s+(?P<topo_ids>\d+)")

_TOPOLOGY_ADVERT_RE = re.compile(
    r"Topologies\s+advertised\s+to\s+peer:\s*(?P<topo_advert>\S+)"
)


def _apply_detail_fields(entry: EigrpDetailNeighborEntry, line: str) -> None:
    """Try to extract detail fields from a line into the entry."""
    m = _VERSION_RE.search(line)
    if m:
        entry["software_version"] = m.group("version")
        entry["retransmit_count"] = int(m.group("retrans"))
        entry["retry_count"] = int(m.group("retries"))
        if m.group("prefixes") is not None:
            entry["prefixes"] = int(m.group("prefixes"))
        return

    m = _TOPOLOGY_IDS_RE.search(line)
    if m:
        entry["topology_ids_from_peer"] = int(m.group("topo_ids"))
        return

    m = _TOPOLOGY_ADVERT_RE.search(line)
    if m:
        entry["topology_advert_to_peer"] = m.group("topo_advert")
        return

    if not re.fullmatch(
        r"Max Nbrs: \d+, Current Nbrs: \d+|Time since Restart \S+", line
    ):
        raise ValueError(f"Invalid EIGRP neighbor detail: {line}")


@register(OS.CISCO_IOS, r"show ip eigrp vrf (?P<vrf>[^\s*]+) neighbors detail")
@register(OS.CISCO_IOSXE, r"show ip eigrp vrf (?P<vrf>[^\s*]+) neighbors detail")
@register(OS.CISCO_IOSXE, "show ip eigrp neighbors detail")
@register(OS.CISCO_IOS, "show ip eigrp neighbors detail")
class ShowIpEigrpNeighborsDetailParser(
    BaseParser[
        ShowIpEigrpNeighborsDetailResult, "ShowIpEigrpNeighborsDetailResultWithNulls"
    ],
):
    """Parser for 'show ip eigrp neighbors detail' command.

    Example output:
        EIGRP-IPv4 Neighbors for AS(215)
        H   Address         Interface      Hold Uptime   SRTT   RTO  Q  Seq
        1   81.211.127.255  Tu5              13 18:52:46   55   330  0  1042408760
           Version 25.0/2.0, Retrans: 1, Retries: 0, Prefixes: 952
           Topology-ids from peer - 0
    """

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {
            ParserTag.EIGRP,
            ParserTag.ROUTING,
        }
    )

    @classmethod
    def parse(cls, output: str) -> ShowIpEigrpNeighborsDetailResult:
        """Parse neighbors by printed VRF and AS, then interface and address."""
        result: dict = {}
        found = False
        current_entry: EigrpDetailNeighborEntry | None = None
        previous = None

        for table, line in neighbor_lines(output, result):
            if previous is not table:
                current_entry = None
                previous = table
            match = _ROW_RE.match(line)
            if match:
                current_entry = _build_entry(match)
                interface = canonical_interface_name(
                    match.group("interface"), os=OS.CISCO_IOSXE
                )
                address = match.group("address")
                peers = table.setdefault("neighbors", {}).setdefault(interface, {})
                if address in peers:
                    raise ValueError(f"Duplicate EIGRP neighbor: {line}")
                found = True
                peers[address] = current_entry
                continue

            if current_entry is not None:
                _apply_detail_fields(current_entry, line)
            else:
                raise ValueError(f"Invalid EIGRP neighbor row: {line}")

        if not found:
            msg = "No EIGRP neighbors found in output"
            raise ValueError(msg)

        return cast(ShowIpEigrpNeighborsDetailResult, result)


def _build_entry(match: re.Match[str]) -> EigrpDetailNeighborEntry:
    """Build an initial entry from a row pattern match."""
    return EigrpDetailNeighborEntry(
        handle=int(match.group("handle")),
        hold_time=int(match.group("hold")),
        uptime=match.group("uptime"),
        srtt=int(match.group("srtt")),
        rto=int(match.group("rto")),
        queue_count=int(match.group("q_count")),
        sequence_number=int(match.group("seq_num")),
    )
