"""Parse Huawei VRP 'display bgp peer verbose' output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated
from muninn.parsers.huawei_vrp._vrp_fields import blocks, count, insert, lines
from muninn.registry import register
from muninn.schema import AddressFamily, NeighborAddress, SchemaDoc, VrfName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.huawei_vrp.display_bgp_peer_verbose import (
        DisplayBgpPeerVerboseResultWithNulls,
    )


TimerSource = Annotated[str, SchemaDoc("Configured, received or negotiated timers.")]
Capability = Annotated[str, SchemaDoc("Local BGP capability or option.")]
PolicyKind = Annotated[str, SchemaDoc("Import or export policy or filter type.")]


class Timers(TypedDict, total=False):
    """Timer values in seconds."""

    connect_retry_seconds: int
    min_hold_seconds: int
    active_hold_seconds: int
    keepalive_seconds: int


class Messages(TypedDict, total=False):
    """Message counts for a single direction."""

    total: int
    update: int
    open: int
    keepalive: int
    notification: int
    refresh: int


class Peer(TypedDict, total=False):
    """Session, traffic, capabilities and policy for a remote peer."""

    remote_as: str
    type: str
    description: str
    version: int
    remote_router_id: str
    update_group_id: str
    current_state: str
    up_for: str
    current_event: str
    last_state: str
    peer_up_count: int
    received_total_routes: int
    received_active_routes_total: int
    advertised_total_routes: int
    local_port: int
    remote_port: int
    timers: dict[TimerSource, Timers]
    peer_capabilities: list[str]
    address_families: dict[AddressFamily, str]
    received: Messages
    sent: Messages
    authentication_type: str
    last_keepalive_received: str
    last_keepalive_sent: str
    last_update_received: str
    last_update_sent: str
    no_messages_since_configuration: list[str]
    minimum_route_advertisement_interval_seconds: int
    optional_capabilities: dict[Capability, str]
    preferred_value: int
    memory_priority: str
    routing_policy: dict[PolicyKind, str]
    unconfigured_policies: list[str]
    tracking: str
    tracking_delay_seconds: int


class DisplayBgpPeerVerboseResult(TypedDict, total=False):
    """Peer details, with family and VPN scope only where printed."""

    peers: dict[NeighborAddress, Peer]
    address_families: dict[AddressFamily, dict[VrfName, dict[NeighborAddress, Peer]]]


_PEER = re.compile(r"BGP Peer is (\S+),\s+remote AS (\S+)")
_VPN = re.compile(r"(\S+-family) for VPN instance:\s*(\S+)")
_FIELDS = (
    re.compile(r"Type:\s*(?P<type>.+)"),
    re.compile(r'Peer\'s description:\s*"(?P<description>.*)"'),
    re.compile(
        r"BGP version (?P<version>\S+), Remote router ID (?P<remote_router_id>\S+)"
    ),
    re.compile(r"Update-group ID:\s*(?P<update_group_id>\S+)"),
    re.compile(
        r"BGP current state:\s*(?P<current_state>.+?)(?:, Up for (?P<up_for>\S+))?"
    ),
    re.compile(r"BGP current event:\s*(?P<current_event>.+)"),
    re.compile(r"BGP last state:\s*(?P<last_state>.+)"),
    re.compile(r"BGP Peer Up count:\s*(?P<peer_up_count>\S+)"),
    re.compile(r"Received total routes:\s*(?P<received_total_routes>\S+)"),
    re.compile(
        r"Received active routes total:\s*(?P<received_active_routes_total>\S+)"
    ),
    re.compile(r"Advertised total routes:\s*(?P<advertised_total_routes>\S+)"),
    re.compile(r"Port: Local - (?P<local_port>\S+)\s+Remote - (?P<remote_port>\S+)"),
    re.compile(r"Authentication type configured:\s*(?P<authentication_type>.+)"),
    re.compile(
        r"Minimum route advertisement interval is "
        r"(?P<minimum_route_advertisement_interval_seconds>\S+) seconds"
    ),
    re.compile(r"Peer Preferred Value:\s*(?P<preferred_value>\S+)"),
    re.compile(r"Memory Priority:\s*(?P<memory_priority>.+)"),
    re.compile(
        r"Tracking has been (?P<tracking>.+), and the delay is "
        r"(?P<tracking_delay_seconds>\S+)s"
    ),
)
_NUMBERS = {
    "version",
    "peer_up_count",
    "received_total_routes",
    "received_active_routes_total",
    "advertised_total_routes",
    "local_port",
    "remote_port",
    "preferred_value",
}
_TIMERS = re.compile(
    r"(Configured|Received|Negotiated)\s*:\s*(Connect-retry|Min Hold|Active Hold)"
    r" Time:\s*(\S+) sec(?:\s+Keepalive Time:\s*(\S+) sec)?"
)
_POLICY = (
    r"(?:[Ii]mport|[Ee]xport) (?:update filter list|prefix list|"
    r"route policy|distribute policy|route filter)"
)


def _setting(entry: Peer, row: str) -> bool:
    for pattern in _FIELDS:
        if match := pattern.fullmatch(row):
            for key, value in match.groupdict().items():
                if not populated(value):
                    continue
                if key in _NUMBERS or key.endswith("_seconds"):
                    insert(cast(dict, entry), key, count(value, row), row)
                else:
                    insert(cast(dict, entry), key, value, row)
            return True
    return False


def _timers(entry: Peer, match: re.Match[str]) -> None:
    source, kind, value, keepalive = match.groups()
    timer = entry.setdefault("timers", {}).setdefault(source, {})
    key = kind.lower().replace("-", "_").replace(" ", "_") + "_seconds"
    if (number := count(value, match[0])) is not None:
        insert(cast(dict, timer), key, number, match[0])
    if populated(keepalive):
        insert(
            cast(dict, timer), "keepalive_seconds", count(keepalive, match[0]), match[0]
        )


def _append(values: list[str], value: str, line: str) -> None:
    if value in values:
        raise ValueError(f"Repeated BGP field: {line}")
    values.append(value)


def _options(entry: Peer, row: str) -> bool:
    if row in (
        "Peer optional capabilities:",
        "Optional capabilities:",
        "Routing policy configured:",
    ):
        return True
    if match := re.fullmatch(r"Peer supports bgp (.+)", row):
        _append(entry.setdefault("peer_capabilities", []), match[1], row)
    elif match := re.fullmatch(r"Address family (.+?): (.+)", row):
        if populated(match[2]):
            insert(entry.setdefault("address_families", {}), match[1], match[2], row)
    elif match := re.fullmatch(r"(.+) has been (\S+)", row):
        if populated(match[2]):
            insert(
                entry.setdefault("optional_capabilities", {}), match[1], match[2], row
            )
    elif match := re.fullmatch(rf"No ({_POLICY})", row):
        _append(entry.setdefault("unconfigured_policies", []), match[1], row)
    elif match := re.fullmatch(rf"({_POLICY}) is:\s*(.+)", row):
        if populated(match[2]):
            insert(entry.setdefault("routing_policy", {}), match[1], match[2], row)
    else:
        return False
    return True


def _history(entry: Peer, row: str) -> bool:
    if match := re.fullmatch(
        r"Last (keepalive|update)\s+(received|sent)\s*:\s*(.+)", row
    ):
        if populated(match[3]):
            insert(cast(dict, entry), f"last_{match[1]}_{match[2]}", match[3], row)
    elif match := re.fullmatch(
        r"No ((?:keepalive|update|refresh) (?:received|sent)) "
        r"since peer has been configured",
        row,
    ):
        _append(entry.setdefault("no_messages_since_configuration", []), match[1], row)
    else:
        return False
    return True


def _peer(remote_as: str, rows: list[str]) -> Peer:
    entry = Peer()
    if populated(remote_as):
        entry["remote_as"] = remote_as
    messages = None
    for row in rows:
        if match := re.fullmatch(r"(Received|Sent): Total (\S+) messages", row):
            messages = Messages()
            insert(cast(dict, entry), match[1].lower(), messages, row)
            if (number := count(match[2], row)) is not None:
                messages["total"] = number
        elif messages is not None and (
            match := re.fullmatch(
                r"(Update|Open|KeepAlive|Notification|Refresh) messages\s+(\S+)", row
            )
        ):
            if (number := count(match[2], row)) is not None:
                insert(cast(dict, messages), match[1].lower(), number, row)
        elif timer := _TIMERS.fullmatch(row):
            _timers(entry, timer)
        elif not (_setting(entry, row) or _history(entry, row) or _options(entry, row)):
            raise ValueError(f"Unexpected BGP peer row: {row}")
    return entry


@register(
    OS.HUAWEI_VRP,
    r"display bgp (?P<address_family>[^\s|]+) (?P<vrf_type>[^\s|]+) "
    r"peer (?P<peer_address>[\da-fA-F.:]+) verbose",
    doc_template="display bgp <address-family> <vrf-type> peer <peer-address> verbose",
)
@register(
    OS.HUAWEI_VRP,
    r"display bgp (?P<address_family>[^\s|]+) (?P<vrf_type>[^\s|]+) peer verbose",
    doc_template="display bgp <address-family> <vrf-type> peer verbose",
)
@register(
    OS.HUAWEI_VRP,
    r"display bgp (?P<address_family>[^\s|]+) vpn-instance (?P<vrf>[^\s|]+) "
    r"peer (?P<peer_address>[\da-fA-F.:]+) verbose",
    doc_template="display bgp <address-family> vpn-instance <vrf> "
    "peer <peer-address> verbose",
)
@register(
    OS.HUAWEI_VRP,
    r"display bgp (?P<address_family>[^\s|]+) vpn-instance (?P<vrf>[^\s|]+) "
    r"peer verbose",
    doc_template="display bgp <address-family> vpn-instance <vrf> peer verbose",
)
@register(
    OS.HUAWEI_VRP,
    r"display bgp (?P<address_family>[^\s|]+) "
    r"peer (?P<peer_address>[\da-fA-F.:]+) verbose",
    doc_template="display bgp <address-family> peer <peer-address> verbose",
)
@register(
    OS.HUAWEI_VRP,
    r"display bgp (?P<address_family>[^\s|]+) peer verbose",
    doc_template="display bgp <address-family> peer verbose",
)
@register(
    OS.HUAWEI_VRP,
    r"display bgp peer (?P<peer_address>[\da-fA-F.:]+) verbose",
    doc_template="display bgp peer <peer-address> verbose",
)
@register(OS.HUAWEI_VRP, "display bgp peer verbose")
class DisplayBgpPeerVerboseParser(
    BaseParser[DisplayBgpPeerVerboseResult, "DisplayBgpPeerVerboseResultWithNulls"]
):
    """Parse 'display bgp peer verbose'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.BGP, ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> DisplayBgpPeerVerboseResult:
        """Parse the output of 'display bgp peer verbose'."""
        result = DisplayBgpPeerVerboseResult()
        peers = None
        header = re.compile(rf"{_PEER.pattern}|{_VPN.pattern}")
        for match, data in blocks(lines(output), header):
            if vpn := _VPN.fullmatch(match[0]):
                if data:
                    raise ValueError(f"Expected a VPN peer: {data[0]}")
                instances = result.setdefault("address_families", {}).setdefault(
                    vpn[1], {}
                )
                peers = {}
                insert(instances, vpn[2], peers, match[0])
            else:
                if peers is None:
                    peers = result.setdefault("peers", {})
                insert(peers, match[1], _peer(match[2], data), match[0])
        if peers is None or not peers:
            raise ValueError("Missing BGP peer details")
        return result
