"""Parser for 'show ip ospf neighbor' command on IOS, IOS-XE, and ASA."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.cisco_asa._cli import cli_lines
from muninn.parsers.iosxe._columns import MISSING, NUMBER, is_unset
from muninn.parsers.iosxe._fields import sparse_row
from muninn.patterns import INTERFACE_ARGUMENT, IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import LocalInterface, NeighborRouterId
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ip_ospf_neighbor import (
        ShowIpOspfNeighborResultWithNulls,
        ShowOspfNeighborResultWithNulls,
    )


class OspfNeighborEntry(TypedDict):
    """Schema for a single OSPF neighbor entry."""

    priority: int
    state: str
    dead_time: NotRequired[str]
    address: str
    role: NotRequired[str]


class ShowIpOspfNeighborResult(TypedDict):
    """Schema for 'show ip ospf neighbor' parsed output."""

    neighbors: dict[LocalInterface, dict[NeighborRouterId, OspfNeighborEntry]]


@register(OS.CISCO_IOS, rf"show ip ospf neighbor (?P<interface>{INTERFACE_ARGUMENT})")
@register(OS.CISCO_IOS, r"show ip ospf (?P<process_id>\d+) neighbor")
@register(OS.CISCO_IOSXE, rf"show ip ospf neighbor (?P<interface>{INTERFACE_ARGUMENT})")
@register(OS.CISCO_IOSXE, r"show ip ospf (?P<process_id>\d+) neighbor")
@register(OS.CISCO_IOS, "show ip ospf neighbor")
@register(OS.CISCO_IOSXE, "show ip ospf neighbor")
class ShowIpOspfNeighborParser(
    BaseParser[ShowIpOspfNeighborResult, "ShowIpOspfNeighborResultWithNulls"]
):
    """Parser for 'show ip ospf neighbor' command.

    Parses OSPF neighbor adjacency information.
    """

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.OSPF, ParserTag.ROUTING}
    )

    # Pattern for neighbor entries
    # Neighbor ID     Pri   State           Dead Time   Address         Interface
    # 172.18.197.242    1   FULL/BDR        00:00:32    172.19.197.93
    #                                                GigabitEthernet0/0/0
    # 10.16.2.2         0   FULL/  -        00:00:32    10.169.197.97   GigabitEthernet4
    _NEIGHBOR_PATTERN = re.compile(
        rf"^(?P<neighbor_id>{IPV4_ADDRESS})\s+"
        r"(?P<priority>\d+)\s+"
        r"(?P<state>\w+)/\s*(?P<role>DR|BDR|DROTHER|-)\s+"
        r"(?P<dead_time>\d{2}:\d{2}:\d{2}|-)\s+"
        rf"(?P<address>{IPV4_ADDRESS})\s+"
        r"(?P<interface>\S+)$"
    )

    @classmethod
    def parse(cls, output: str) -> ShowIpOspfNeighborResult:
        """Parse 'show ip ospf neighbor' output.

        Args:
            output: Raw CLI output from command.

        Returns:
            Parsed neighbor data keyed by interface then neighbor ID.

        Raises:
            ValueError: If no neighbors found.
        """
        return ShowIpOspfNeighborResult(neighbors=_neighbors(output, cls.os))


class AsaNeighbor(TypedDict, total=False):
    """ASA adjacency with optional priority, state, role, and timers."""

    priority: int
    state: str
    role: str
    dead_time: str
    address: str


class ShowOspfNeighborResult(TypedDict):
    """ASA neighbors by local interface and router ID."""

    neighbors: dict[LocalInterface, dict[NeighborRouterId, AsaNeighbor]]


_ASA_ROW = re.compile(
    rf"({IPV4_ADDRESS})\s+({NUMBER})\s+([^\s/]+)(?:/\s*(\S+))?\s+"
    rf"(\S+)\s+({IPV4_ADDRESS}|{MISSING})\s+(\S+)"
)


def _asa_row(line: str) -> re.Match[str] | None:
    # The address and interface start one space before their headings.
    # Close the gap between a state and its role before filling blank cells.
    row = re.sub(r"/( +)(\S+)", r"/\2\1", line, count=1)
    return _ASA_ROW.fullmatch(sparse_row(row, (15, 21, 37, 48, 64)))


def _neighbors(output: str, os: OS) -> dict:
    asa = os is OS.CISCO_ASA
    match = _asa_row if asa else ShowIpOspfNeighborParser._NEIGHBOR_PATTERN.fullmatch
    neighbors: dict = {}
    for raw in cli_lines(output) if asa else output.splitlines():
        line = raw.strip()
        if (
            asa
            and line.split()
            == "Neighbor ID Pri State Dead Time Address Interface".split()
        ):
            continue
        if not (m := match(line)) or (asa and is_unset(m[7])):
            if asa:
                raise ValueError(f"Invalid OSPF neighbor: {line}")
            continue
        interface = canonical_interface_name(m[7], os=os)
        peers = neighbors.setdefault(interface, {})
        if asa and m[1] in peers:
            raise ValueError(f"Repeated OSPF neighbor: {line}")
        entry = peers[m[1]] = {}
        for key, value in zip(
            ("priority", "state", "role", "dead_time", "address"),
            m.groups()[1:6],
            strict=True,
        ):
            if value and not is_unset(value):
                entry[key] = int(value) if key == "priority" else value
        if not asa:
            entry["state"] = m[3].upper()
    if not neighbors:
        raise ValueError("No OSPF neighbors found in output")
    return neighbors


@register(OS.CISCO_ASA, "show ospf neighbor")
class ShowOspfNeighborParser(
    BaseParser[ShowOspfNeighborResult, "ShowOspfNeighborResultWithNulls"]
):
    """ASA neighbor table with single-digit timer hours."""

    tags = ShowIpOspfNeighborParser.tags

    @classmethod
    def parse(cls, output: str) -> ShowOspfNeighborResult:
        """Preserve ASA states and reject malformed table rows."""
        return {"neighbors": _neighbors(output, cls.os)}
