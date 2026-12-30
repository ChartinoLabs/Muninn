"""Parse 'show ipv6 pim interface' on NX-OS."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.nxos._multicast import fields, insert, vrf_blocks
from muninn.parsers.nxos._multicast_interface import (
    InterfaceStatus,
    Ipv6Addresses,
    Statistics,
    interfaces,
    ipv6_address,
    statistics,
)
from muninn.patterns import INTERFACE_ARGUMENT
from muninn.registry import register
from muninn.schema import InterfaceName, VrfName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_ipv6_pim_interface import (
        ShowIpv6PimInterfaceResultWithNulls,
    )


class PimInterface(InterfaceStatus, Ipv6Addresses, total=False):
    """PIM6 election, hello, policy, and traffic information."""

    dr: str
    dr_priority: int
    neighbor_count: int
    hello_interval_seconds: int
    configured_hello_interval_ms: int
    next_hello_sent_in: str
    neighbor_holdtime_seconds: int
    configured_dr_priority: int
    configured_dr_delay_seconds: int
    border_interface: str
    border_router_interface: str
    gen_id: str
    hello_md5_ah_authentication: str
    neighbor_policy: str
    join_prune_inbound_policy: str
    join_prune_outbound_policy: str
    join_prune_interval_minutes: int
    join_prune_next_sending_minutes: int
    vpc_svi: str
    passive_interface: str
    auto_enabled: str
    bfd_enabled: str
    statistics_last_reset: str
    statistics: Statistics


class PimVrf(TypedDict):
    """PIM6 interfaces in one VRF."""

    interfaces: dict[InterfaceName, PimInterface]


class ShowIpv6PimInterfaceResult(TypedDict):
    """PIM6 interface status by VRF."""

    vrfs: dict[VrfName, PimVrf]


_DETAILS = (
    re.compile(r"PIM6? DR: (?P<dr>\S+), DR's priority: (?P<dr_priority>\S+)"),
    re.compile(r"PIM6? neighbor count: (?P<neighbor_count>\S+)"),
    re.compile(
        r"PIM6? hello interval: (?P<hello_interval_seconds>\S+) secs"
        r"(?: \(configured (?P<configured_hello_interval_ms>\S+) ms\))?, "
        r"next hello sent in: (?P<next_hello_sent_in>\S+)"
    ),
    re.compile(r"PIM6? neighbor holdtime: (?P<neighbor_holdtime_seconds>\S+) secs"),
    re.compile(r"PIM6? configured DR priority: (?P<configured_dr_priority>\S+)"),
    re.compile(r"PIM6? configured DR delay: (?P<configured_dr_delay_seconds>\S+) secs"),
    re.compile(r"PIM6? border-router interface: (?P<border_router_interface>\S+)"),
    re.compile(
        r"PIM6? Join-Prune interval: (?P<join_prune_interval_minutes>\S+) minutes"
    ),
    re.compile(
        r"PIM6? Join-Prune next sending: "
        r"(?P<join_prune_next_sending_minutes>\S+) minutes"
    ),
    re.compile(r"PIM6? VPC SVI: (?P<vpc_svi>\S+)"),
    re.compile(r"PIM6? border interface: (?P<border_interface>\S+)"),
    re.compile(r"PIM6? GenID sent in Hellos: (?P<gen_id>\S+)"),
    re.compile(
        r"PIM6? Hello MD5-AH Authentication: (?P<hello_md5_ah_authentication>.+)"
    ),
    re.compile(r"PIM6? Neighbor policy: (?P<neighbor_policy>.+)"),
    re.compile(r"PIM6? Join-Prune inbound policy: (?P<join_prune_inbound_policy>.+)"),
    re.compile(r"PIM6? Join-Prune outbound policy: (?P<join_prune_outbound_policy>.+)"),
    re.compile(r"PIM6? passive interface: (?P<passive_interface>\S+)"),
    re.compile(r"PIM6? Auto Enabled: (?P<auto_enabled>\S+)"),
    re.compile(r"PIM6? BFD enabled: (?P<bfd_enabled>\S+)"),
    re.compile(
        r"PIM6? Interface Statistics, last reset: (?P<statistics_last_reset>.+)"
    ),
)
_NUMBERS = {name for name, hint in PimInterface.__annotations__.items() if hint is int}


def _details(entry: dict[str, object], rows: list[str]) -> PimInterface:
    stats: Statistics = {}
    for line in rows:
        if ipv6_address(entry, line) or fields(entry, line, _DETAILS, _NUMBERS):
            continue
        if not statistics(stats, line):
            raise ValueError(f"Invalid PIM6 interface detail: {line}")
    if stats:
        entry["statistics"] = stats
    return cast(PimInterface, entry)


@register(
    OS.CISCO_NXOS,
    rf"show ipv6 pim interface(?: (?P<interface>(?!.*\|){INTERFACE_ARGUMENT}))?"
    r"(?: vrf (?P<vrf>[^\s|]+))?",
    doc_template="show ipv6 pim interface [<interface>] [vrf <vrf>]",
)
class ShowIpv6PimInterfaceParser(
    BaseParser[ShowIpv6PimInterfaceResult, "ShowIpv6PimInterfaceResultWithNulls"]
):
    """Parse 'show ipv6 pim interface' on NX-OS."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.MULTICAST, ParserTag.INTERFACES}
    )

    @classmethod
    def parse(cls, output: str) -> ShowIpv6PimInterfaceResult:
        """Parse 'show ipv6 pim interface' output."""
        vrfs: dict[str, PimVrf] = {}
        for vrf, rows in vrf_blocks(output, "PIM6? Interface Status"):
            items: dict[str, PimInterface] = {}
            insert(vrfs, vrf, PimVrf(interfaces=items), vrf)
            for name, entry, body in interfaces(rows):
                insert(items, name, _details(entry, body), name)
        if not any(v["interfaces"] for v in vrfs.values()):
            raise ValueError("No PIM6 interfaces")
        return {"vrfs": vrfs}
