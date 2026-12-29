"""Parse Fortinet FortiOS 'get router info bgp neighbors' output."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated
from muninn.parsers.fortinet_fortios._fortios_fields import (
    insert,
    lines,
    match_row,
    read_row,
)
from muninn.registry import register
from muninn.schema import AddressFamily, NeighborAddress, VrfName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.fortinet_fortios.get_router_info_bgp_neighbors import (
        GetRouterInfoBgpNeighborsResultWithNulls,
    )


class Family(TypedDict, total=False):
    """Address family capabilities, policy and counters."""

    capability: str
    table_version: int
    neighbor_version: int
    index: int
    offset: int
    mask: str
    additional_path_send_mode: str
    additional_path_receive_mode: str
    next_hop: str
    community_attribute_sent: str
    inbound_path_policy: str
    incoming_route_map: str
    accepted_prefixes: int
    prefixes_in_rib: int
    announced_prefixes: int


class Neighbor(TypedDict, total=False):
    """BGP session, negotiated capabilities and connection details."""

    remote_as: str
    local_as: str
    link: str
    version: int
    remote_router_id: str
    state: str
    up_for: str
    last_read: str
    hold_time_seconds: int
    keepalive_interval_seconds: int
    configured_hold_time_seconds: int
    configured_keepalive_interval_seconds: int
    route_refresh: str
    messages_received: int
    notifications_received: int
    in_queue: int
    messages_sent: int
    notifications_sent: int
    out_queue: int
    route_refresh_received: int
    route_refresh_sent: int
    minimum_advertisement_interval_seconds: int
    address_families: dict[AddressFamily, Family]
    connections_established: int
    connections_dropped: int
    local_host: str
    local_port: int
    foreign_host: str
    foreign_port: int
    nexthop: str
    nexthop_interface: str
    nexthop_global: str
    nexthop_local: str
    connection: str
    last_reset: str
    reset_reason: str
    notification_error_message: str


class GetRouterInfoBgpNeighborsResult(TypedDict):
    """BGP neighbors by VRF and peer address."""

    vrfs: dict[VrfName, dict[NeighborAddress, Neighbor]]


_PEER = r"BGP neighbor is (\S+), remote AS (\S+), local AS (\S+), (.+) link"
_TIMERS = r"hold time is (\S+), keepalive interval is (\S+) seconds"
_COUNTS = r"(\S+) messages, (\S+) notifications, (\S+) in queue"
_SESSION = {
    r"BGP version (\S+), remote router ID (\S+)": ("version", "remote_router_id"),
    r"BGP state = (.+?)(?:, up for (.+))?": ("state", "up_for"),
    r"Last read (\S+), " + _TIMERS: (
        "last_read",
        "hold_time_seconds",
        "keepalive_interval_seconds",
    ),
    "Configured " + _TIMERS: (
        "configured_hold_time_seconds",
        "configured_keepalive_interval_seconds",
    ),
    r"Route refresh: (.+)": ("route_refresh",),
    "Received " + _COUNTS: ("messages_received", "notifications_received", "in_queue"),
    "Sent " + _COUNTS: ("messages_sent", "notifications_sent", "out_queue"),
    r"Route refresh request: received (\S+), sent (\S+)": (
        "route_refresh_received",
        "route_refresh_sent",
    ),
    r"Minimum time between advertisement runs is (\S+) seconds": (
        "minimum_advertisement_interval_seconds",
    ),
    r"Connections established (\S+); dropped (\S+)": (
        "connections_established",
        "connections_dropped",
    ),
    r"Local host: (\S+), Local port: (\S+)": ("local_host", "local_port"),
    r"Foreign host: (\S+), Foreign port: (\S+)": ("foreign_host", "foreign_port"),
    r"Nexthop: (\S+)": ("nexthop",),
    r"Nexthop interface: (.+)": ("nexthop_interface",),
    r"Nexthop global: (\S+)": ("nexthop_global",),
    r"Nexthop local: (\S+)": ("nexthop_local",),
    r"BGP connection: (.+)": ("connection",),
    r"Last Reset: (.+?)(?:, due to (.+))?": ("last_reset", "reset_reason"),
    r"Notification Error Message: \((.+)\)": ("notification_error_message",),
}
_FAMILY = {
    r"BGP table version (\S+), neighbor version (\S+)": (
        "table_version",
        "neighbor_version",
    ),
    r"Index (\S+), Offset (\S+), Mask (\S+)": ("index", "offset", "mask"),
    r"Send-mode: (.+)": ("additional_path_send_mode",),
    r"Receive-mode: (.+)": ("additional_path_receive_mode",),
    r"NEXT_HOP is (.+)": ("next_hop",),
    r"Community attribute sent to this neighbor \((.+)\)": (
        "community_attribute_sent",
    ),
    r"Inbound path policy (.+)": ("inbound_path_policy",),
    r"Route map for incoming advertisements is (.+)": ("incoming_route_map",),
    r"(\S+) accepted prefixes, (\S+) prefixes in rib": (
        "accepted_prefixes",
        "prefixes_in_rib",
    ),
    r"(\S+) announced prefixes": ("announced_prefixes",),
}


def _details(peer: Neighbor, rows: list[str]) -> None:
    family = None
    seen: set[str] = set()
    for row in rows:
        if row == "Neighbor capabilities:" or (
            family is not None and row == "Additional Path:"
        ):
            continue
        if capability := re.fullmatch(r"Address family (.+): (.+)", row):
            if not populated(capability[2]):
                continue
            entry = peer.setdefault("address_families", {}).setdefault(
                capability[1], {}
            )
            insert(cast(dict, entry), "capability", capability[2], row)
        elif heading := re.fullmatch(r"For address family: (.+)", row):
            if heading[1] in seen:
                raise ValueError(f"Repeated family: {row}")
            seen.add(heading[1])
            family = peer.setdefault("address_families", {}).setdefault(heading[1], {})
        elif read_row(cast(dict, peer), Neighbor, _SESSION, row):
            family = None
        elif family is None or not read_row(cast(dict, family), Family, _FAMILY, row):
            raise ValueError(f"Unexpected BGP detail: {row}")


@register(OS.FORTINET_FORTIOS, "get router info bgp neighbors")
class GetRouterInfoBgpNeighborsParser(
    BaseParser[
        GetRouterInfoBgpNeighborsResult, "GetRouterInfoBgpNeighborsResultWithNulls"
    ]
):
    """Parse 'get router info bgp neighbors'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.BGP, ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> GetRouterInfoBgpNeighborsResult:
        """Read each peer and its optional address family sections."""
        result = GetRouterInfoBgpNeighborsResult(vrfs={})
        peers = None
        rows = lines(output)
        i = 0
        while i < len(rows):
            row = rows[i]
            i += 1
            if heading := re.fullmatch(r"VRF (\S+) neighbor table:", row):
                peers = {}
                insert(result["vrfs"], heading[1], peers, row)
            elif peers is not None:
                address, remote, local, link = match_row(_PEER, row).groups()
                peer = Neighbor()
                for key, value in (
                    ("remote_as", remote),
                    ("local_as", local),
                    ("link", link),
                ):
                    if populated(value):
                        cast(dict, peer)[key] = value
                insert(peers, address, peer, row)
                start = i
                while i < len(rows) and not rows[i].startswith(
                    ("VRF ", "BGP neighbor is ")
                ):
                    i += 1
                _details(peer, rows[start:i])
            else:
                raise ValueError(f"Missing BGP VRF before {row}")
        if not result["vrfs"] or not all(result["vrfs"].values()):
            raise ValueError("No BGP neighbors")
        return result
