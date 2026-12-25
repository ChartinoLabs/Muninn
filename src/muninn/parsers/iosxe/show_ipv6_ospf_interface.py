"""Parser for 'show ipv6 ospf interface' command on IOS-XE.

Timers, state, flooding and neighbor lines match 'show ip ospf interface', so
that parser reads them. Addressing, area, DR and IPsec lines are OSPFv3's own.
"""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.ios.show_ip_ospf_interface import (
    FloodStatsEntry,
    NeighborEntry,
    _normalize_area,
    _parse_block,
    _split_blocks,
)
from muninn.patterns import INTERFACE_ARGUMENT
from muninn.registry import register
from muninn.schema import InterfaceName, NeighborRouterId
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ipv6_ospf_interface import (
        ShowIpv6OspfInterfaceResultWithNulls,
    )


class IpsecEntry(TypedDict):
    """Schema for OSPFv3 IPsec authentication or encryption."""

    authentication: str
    encryption: NotRequired[str]
    spi: int
    is_area_level: bool
    secure_socket_state: str
    secure_socket_errors: int


class Ospfv3InterfaceEntry(TypedDict):
    """Schema for a single OSPFv3 interface."""

    status: str
    line_protocol: str
    link_local_address: NotRequired[str]
    interface_id: int
    area: str
    process_id: int
    instance_id: int
    router_id: str
    network_type: str
    cost: int
    transmit_delay: NotRequired[int]
    state: NotRequired[str]
    priority: NotRequired[int]
    dr_router_id: NotRequired[str]
    dr_address: NotRequired[str]
    bdr_router_id: NotRequired[str]
    bdr_address: NotRequired[str]
    hello_interval: NotRequired[int]
    dead_interval: NotRequired[int]
    wait_interval: NotRequired[int]
    retransmit_interval: NotRequired[int]
    hello_due_in: NotRequired[str]
    passive: NotRequired[bool]
    graceful_restart_helper: NotRequired[bool]
    ipsec: NotRequired[IpsecEntry]
    demand_circuit: NotRequired[bool]
    flood_reduction: NotRequired[bool]
    stub_host: NotRequired[bool]
    bfd_enabled: NotRequired[bool]
    donotage_lsa_allowed: NotRequired[bool]
    flood_stats: NotRequired[FloodStatsEntry]
    neighbor_count: NotRequired[int]
    adjacent_neighbor_count: NotRequired[int]
    suppress_hello_count: NotRequired[int]
    neighbors: NotRequired[dict[NeighborRouterId, NeighborEntry]]


class ShowIpv6OspfInterfaceResult(TypedDict):
    """Schema for 'show ipv6 ospf interface' parsed output."""

    interfaces: dict[InterfaceName, Ospfv3InterfaceEntry]


# Each named group is the result field it fills.
_FIELD_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(
        r"^\s*(?:Link Local Address (?P<link_local_address>\S+), )?"
        r"Interface ID (?P<interface_id>\d+)"
    ),
    re.compile(
        r"^\s*Area (?P<area>\S+), Process ID (?P<process_id>\d+), "
        r"Instance ID (?P<instance_id>\d+), Router ID (?P<router_id>\S+)"
    ),
    re.compile(r"^\s*Network Type (?P<network_type>\S+), Cost: (?P<cost>\d+)"),
    re.compile(
        r"^\s*Designated Router \(ID\) (?P<dr_router_id>\S+), "
        r"local address (?P<dr_address>\S+)"
    ),
    re.compile(
        r"^\s*Backup Designated router \(ID\) (?P<bdr_router_id>\S+), "
        r"local address (?P<bdr_address>\S+)"
    ),
)
_INTEGER_FIELDS = frozenset({"interface_id", "process_id", "instance_id", "cost"})

_FLAG_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"^\s*Reduce LSA flooding"), "flood_reduction"),
    (
        re.compile(r"^\s*Graceful restart helper support enabled"),
        "graceful_restart_helper",
    ),
)

_IPSEC_RE = re.compile(
    r"^\s*(?:(?P<encryption>\S+) encryption )?(?P<authentication>\S+) "
    r"auth(?:entication)? (?P<area>\(Area\) )?SPI (?P<spi>\d+), "
    r"secure socket (?P<state>\S+) \(errors: (?P<errors>\d+)\)"
)


def _parse_fields(line: str, entry: dict) -> None:
    """Fill the addressing, area, cost and DR fields found on the line."""
    for pattern in _FIELD_PATTERNS:
        m = pattern.match(line)
        if m:
            for field, value in m.groupdict().items():
                if value is not None:
                    entry[field] = int(value) if field in _INTEGER_FIELDS else value
            return


def _parse_ipsec(m: re.Match[str]) -> IpsecEntry:
    """Build the IPsec entry from its line."""
    ipsec: IpsecEntry = {
        "authentication": m.group("authentication"),
        "spi": int(m.group("spi")),
        "is_area_level": m.group("area") is not None,
        "secure_socket_state": m.group("state"),
        "secure_socket_errors": int(m.group("errors")),
    }
    if m.group("encryption"):
        ipsec["encryption"] = m.group("encryption")
    return ipsec


def _parse_interface(lines: list[str]) -> Ospfv3InterfaceEntry:
    """Parse one interface block."""
    entry = cast(dict, _parse_block(lines))
    for line in lines[1:]:
        _parse_fields(line, entry)
        for pattern, field in _FLAG_PATTERNS:
            if pattern.match(line):
                entry[field] = True
        m = _IPSEC_RE.match(line)
        if m:
            entry["ipsec"] = _parse_ipsec(m)
    if "area" in entry:
        entry["area"] = _normalize_area(entry["area"])
    return cast(Ospfv3InterfaceEntry, entry)


@register(
    OS.CISCO_IOSXE,
    rf"show ipv6 ospf interface (?P<interface>{INTERFACE_ARGUMENT})",
    doc_template="show ipv6 ospf interface <interface>",
)
@register(OS.CISCO_IOSXE, "show ipv6 ospf interface")
class ShowIpv6OspfInterfaceParser(
    BaseParser[ShowIpv6OspfInterfaceResult, "ShowIpv6OspfInterfaceResultWithNulls"]
):
    """Parser for 'show ipv6 ospf interface' command on IOS-XE.

    Example output:
        Ethernet0/1 is up, line protocol is up
          Link Local Address FE80::1, Interface ID 2 (snmp-if-index)
          Area 0, Process ID 1, Instance ID 0, Router ID 192.0.2.1
          Network Type BROADCAST, Cost: 10
    """

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.OSPF, ParserTag.ROUTING}
    )

    @classmethod
    def parse(cls, output: str) -> ShowIpv6OspfInterfaceResult:
        """Parse 'show ipv6 ospf interface' output.

        Args:
            output: Raw CLI output from 'show ipv6 ospf interface' command.

        Returns:
            OSPFv3 settings and state keyed by interface.
        """
        return {
            "interfaces": {
                canonical_interface_name(name, os=OS.CISCO_IOSXE): _parse_interface(
                    lines
                )
                for name, lines in _split_blocks(output)
            }
        }
