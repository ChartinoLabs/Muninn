"""Parser for 'show ip bgp neighbors' command on IOS-XE."""

import logging
import re
from collections import deque
from itertools import pairwise
from typing import (
    TYPE_CHECKING,
    Annotated,
    ClassVar,
    NotRequired,
    TypedDict,
    TypeVar,
    cast,
)

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._bgp import IP
from muninn.registry import register
from muninn.schema import AddressFamily, NeighborAddress, SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ip_bgp_neighbors import (
        ShowIpBgpNeighborsResultWithNulls,
    )


class MessageStats(TypedDict, total=False):
    """Schema for BGP message statistics."""

    state: str
    inq_depth: int
    outq_depth: int
    opens_sent: int
    opens_rcvd: int
    notifications_sent: int
    notifications_rcvd: int
    updates_sent: int
    updates_rcvd: int
    keepalives_sent: int
    keepalives_rcvd: int
    route_refresh_sent: int
    route_refresh_rcvd: int
    total_sent: int
    total_rcvd: int


class PrefixActivity(TypedDict, total=False):
    """Schema for per-AF prefix activity."""

    prefixes_current_sent: int
    prefixes_current_rcvd: int
    prefixes_total_sent: int
    prefixes_total_rcvd: int
    implicit_withdraw_sent: int
    implicit_withdraw_rcvd: int
    explicit_withdraw_sent: int
    explicit_withdraw_rcvd: int
    used_as_bestpath: int
    used_as_multipath: int
    used_as_secondary: int
    prefixes_current_bytes: int
    saved_soft_reconfig: int
    saved_soft_reconfig_bytes: int


class RefreshActivity(TypedDict, total=False):
    """Refresh messages by direction."""

    start_of_rib_sent: int
    start_of_rib_rcvd: int
    end_of_rib_sent: int
    end_of_rib_rcvd: int


class PolicyDenials(TypedDict, total=False):
    """Prefix counts for one local policy denial reason."""

    outbound: int
    inbound: int


class NetworkCount(TypedDict):
    """A network count peak and when it occurred."""

    entries: NotRequired[int]
    timestamp: str
    ago: str


PolicyReason = Annotated[str, SchemaDoc("Local policy denial reason or Total.")]


class AddressFamilyInfo(TypedDict, total=False):
    """Schema for per-address-family information."""

    diverse_paths_computation: str
    policy_template: str
    prefers: str
    translates_address_family: str
    translates_for_vrf: str
    session: str
    session_role: str
    table_version: int
    neighbor_version: int
    neighbor_version_suffix: int
    output_queue_size: int
    index: int
    advertise_bit: int
    offset: int
    mask: str
    update_group: int
    session_member: str
    peer_group: str
    route_reflector_client: bool
    inbound_soft_reconfig: bool
    community_attr_sent: bool
    extended_community_attr_sent: bool
    suppress_ldp_signaling: bool
    override_neighbor_as: bool
    next_hop_self_ebgp: bool
    my_as_allowed_times: int
    default_weight: int
    inbound_path_policy_configured: bool
    outbound_path_policy_configured: bool
    incoming_route_map: str
    outgoing_route_map: str
    slow_peer_detection: str
    slow_peer_split_update_group_dynamic: str
    interface_associated: str
    prefix_activity: PrefixActivity
    local_policy_denied_prefixes: dict[PolicyReason, PolicyDenials]
    max_nlris_in_update_sent: int
    min_nlris_in_update_sent: int
    current_session_network_count_peak: NetworkCount
    highest_network_count: NetworkCount
    last_detected_as_dynamic_slow_peer: str
    dynamic_slow_peer_recovered: str
    minimum_advertisement_interval_seconds: int
    refresh_epoch: int
    last_sent_refresh_start_of_rib: str
    last_sent_refresh_end_of_rib: str
    last_received_refresh_start_of_rib: str
    last_received_refresh_end_of_rib: str
    refresh_out_seconds: int
    refresh_in_seconds: int
    refresh_activity: RefreshActivity


class NeighborCapabilities(TypedDict, total=False):
    """Negotiation status and restart information reported by the peer."""

    route_refresh: str
    four_octets_asn: str
    new_asn: str
    address_families: dict[AddressFamily, str]
    graceful_restart: str
    remote_restart_timer_seconds: int
    address_families_advertised_by_peer: dict[AddressFamily, str]
    address_families_before_restart: list[str]
    enhanced_refresh: str
    multisession: str


class EventTimer(TypedDict, total=False):
    """One TCP event timer."""

    starts: int
    wakeups: int
    next: str


class Datagrams(TypedDict, total=False):
    """TCP datagram and packet processing statistics."""

    max_data_segment_bytes: int
    peer_mss: int
    rcvd: int
    out_of_order: int
    rcvd_with_data: int
    rcvd_total_data_bytes: int
    sent: int
    retransmit: int
    fast_retransmit: int
    partial_ack: int
    second_congestion: int
    sent_with_data: int
    sent_total_data_bytes: int
    packets_received_in_fast_path: int
    fast_processed: int
    slow_path: int
    fast_lock_acquisition_failures: int
    slow_path_lock_acquisition_failures: int


TimerName = Annotated[str, SchemaDoc("TCP event timer name.")]


class TcpInfo(TypedDict, total=False):
    """TCP connection details, queues, timers, and traffic statistics."""

    connection_state: str
    io_status: int
    unread_input_bytes: int
    ecn: str
    minimum_incoming_ttl: int
    outgoing_ttl: int
    connection_table_id: int
    maximum_output_segment_queue_size: int
    enqueued_for_retransmit: int
    enqueued_input: int
    mis_ordered: int
    mis_ordered_bytes: int
    current_time: str
    event_timers: dict[TimerName, EventTimer]
    iss: int
    snduna: int
    sndnxt: int
    irs: int
    rcvnxt: int
    sndwnd: int
    sndwnd_scale: int
    maxrcvwnd: int
    rcvwnd: int
    rcvwnd_scale: int
    delrcvwnd: int
    srtt_ms: int
    rtto_ms: int
    rtv_ms: int
    krtt_ms: int
    min_rtt_ms: int
    max_rtt_ms: int
    ack_hold_ms: int
    uptime_ms: int
    sent_idletime_ms: int
    receive_idletime_ms: int
    status_flags: list[str]
    option_flags: list[str]
    ip_precedence: int
    window_update_optimisation: str
    ack_optimisation: str
    datagrams: Datagrams
    semaphore: str
    semaphore_state: str


SessionRole = Annotated[str, SchemaDoc("Session role, such as active or passive.")]


class NeighborSession(TypedDict):
    """Schema for a BGP neighbor without its VRF."""

    remote_as: str
    local_as: NotRequired[str]
    local_as_options: NotRequired[list[str]]
    link_type: str
    description: NotRequired[str]
    peer_group: NotRequired[str]
    administratively_shut_down: NotRequired[bool]
    fall_over_configured_for: NotRequired[str]
    bfd_configured: NotRequired[bool]
    bfd_state: NotRequired[str]
    bfd_fast_fallover: NotRequired[str]
    bfd_c_bit: NotRequired[str]
    session_template: NotRequired[str]
    bgp_version: NotRequired[int]
    router_id: NotRequired[str]
    bgp_state: NotRequired[str]
    state_direction: NotRequired[str]
    state_duration: NotRequired[str]
    session_state: NotRequired[str]
    hold_time: NotRequired[int]
    keepalive_interval: NotRequired[int]
    configured_hold_time_seconds: NotRequired[int]
    configured_keepalive_interval_seconds: NotRequired[int]
    minimum_holdtime_from_neighbor_seconds: NotRequired[int]
    last_read: NotRequired[str]
    last_write: NotRequired[str]
    last_update_received: NotRequired[str]
    bgp_multisession_sessions: NotRequired[int]
    active_sessions: NotRequired[int]
    multisession_capable: NotRequired[bool]
    multisession_state: NotRequired[str]
    neighbor_capabilities: NotRequired[NeighborCapabilities]
    stateful_switchover_support_enabled: NotRequired[str]
    stateful_switchover_sessions: NotRequired[list[str]]
    message_stats: NotRequired[MessageStats]
    message_stats_by_session: NotRequired[dict[SessionRole, MessageStats]]
    log_neighbor_state_changes: NotRequired[bool]
    log_neighbor_state_changes_via: NotRequired[str]
    default_minimum_advertisement_interval_seconds: NotRequired[int]
    address_families: NotRequired[dict[AddressFamily, AddressFamilyInfo]]
    address_tracking: NotRequired[str]
    rib_has_route: NotRequired[bool]
    rib_route_to: NotRequired[str]
    reachability_up: NotRequired[int]
    reachability_down: NotRequired[int]
    last_notification: NotRequired[str]
    connections_established: NotRequired[int]
    connections_dropped: NotRequired[int]
    last_reset: NotRequired[str]
    directly_connected: NotRequired[bool]
    max_hops_away: NotRequired[int]
    connected_checks_configured: NotRequired[bool]
    connected_checks: NotRequired[str]
    interface_associated: NotRequired[str]
    peering_address_in_same_link: NotRequired[bool]
    tcp_path_mtu_discovery: NotRequired[str]
    graceful_restart: NotRequired[str]
    restart_time_seconds: NotRequired[int]
    stalepath_time_seconds: NotRequired[int]
    sso: NotRequired[str]
    active_tcp_connection: NotRequired[bool]
    local_host: NotRequired[str]
    local_port: NotRequired[int]
    foreign_host: NotRequired[str]
    foreign_port: NotRequired[int]
    tcp: NotRequired[TcpInfo]


class NeighborEntry(NeighborSession):
    """Schema for a single BGP neighbor."""

    vrf: NotRequired[str]


class ShowIpBgpNeighborsResult(TypedDict):
    """Schema for 'show ip bgp neighbors' parsed output on IOS-XE."""

    neighbors: dict[NeighborAddress, NeighborEntry]


_NEIGHBOR_HEADER_RE = re.compile(
    r"BGP neighbor is (?P<neighbor>[^,\s]+),\s+"
    r"(?:vrf (?P<vrf>\S+),\s+)?"
    r"remote AS (?P<remote_as>\d+(?:\.\d+)?),\s+"
    r"(?:local AS (?P<local_as>\d+(?:\.\d+)?)(?:\s+(?P<options>[^,]+))?,\s+)?"
    r"(?P<link_type>\S+) link"
)
_AF_HEADER_RE = re.compile(r"For address family:\s+(.+)")


def _outer_heading(lines: deque[str], depth: int, indent: int) -> bool:
    """Flat output can put a peer's family at the same depth as its header."""
    if depth > indent:
        return False
    following = lines[0].strip() if lines else ""
    return not any(p.fullmatch(following) for p in (*_AF_NUMBERS, *_AF_STRINGS))


def _split_neighbor_blocks(output: str) -> dict[str | None, list[list[str]]]:
    """Group blocks by outer heading, including headings with no neighbors."""
    groups: dict[str | None, list[list[str]]] = {}
    family = None
    indent = 0
    lines = deque(
        raw.expandtabs().rstrip() for raw in output.splitlines() if raw.strip()
    )
    while lines and re.fullmatch(r"\S+[#>]", lines[-1].strip()):
        lines.pop()
    while lines:
        raw = lines.popleft()
        line = raw.lstrip()
        depth = len(raw) - len(line)
        if line.startswith("BGP neighbor is "):
            indent = depth
            groups.setdefault(family, []).append([line])
        elif (m := _AF_HEADER_RE.fullmatch(line)) and (
            not groups.get(family) or _outer_heading(lines, depth, indent)
        ):
            family = m[1]
            if family in groups:
                raise ValueError(f"Duplicate address family: {line}")
            groups[family] = []
        elif groups:
            if not groups[family]:
                raise ValueError(f"Expected BGP neighbor: {line}")
            groups[family][-1].append(raw)
    if not any(groups.values()):
        raise ValueError("No BGP neighbor header found")
    return groups


T = TypeVar("T")


def _insert(table: dict[str, T], key: str, value: T, line: str) -> None:
    """Reject duplicate rows instead of replacing a printed value."""
    if key in table:
        raise ValueError(f"Duplicate BGP field or row: {line}")
    table[key] = value


def _missing(value: str) -> bool:
    return not value.strip("-") or value.lower() in {
        "n/a",
        "none",
        "(none)",
        "unknown",
        "not set",
    }


def _read_fields(
    line: str,
    fields: dict[str, object],
    *,
    numbers: tuple[re.Pattern[str], ...] = (),
    strings: tuple[re.Pattern[str], ...] = (),
) -> bool:
    """Use the capture names for lines with one or more fields of the same type."""
    for pattern in numbers:
        if m := pattern.fullmatch(line):
            for key, value in m.groupdict().items():
                if value:
                    _counter(fields, key, value, line)
            return True
    for pattern in strings:
        if m := pattern.fullmatch(line):
            for key, value in m.groupdict().items():
                if value and not _missing(value):
                    _insert(fields, key, value, line)
            return True
    return False


_MESSAGE_HEADER = re.compile(r"Message statistics(?: for (\S+) (\S+)|, state (.+))?:")
_MESSAGE_LABELS = {
    "Opens": "opens",
    "Notifications": "notifications",
    "Updates": "updates",
    "Keepalives": "keepalives",
    "Route Refresh": "route_refresh",
    "Total": "total",
}
_PREFIX_LABELS = {
    "Prefixes Current": "prefixes_current",
    "Prefixes Total": "prefixes_total",
    "Implicit Withdraw": "implicit_withdraw",
    "Explicit Withdraw": "explicit_withdraw",
    "Used as bestpath": "used_as_bestpath",
    "Used as multipath": "used_as_multipath",
    "Used as secondary": "used_as_secondary",
    "Saved (soft-reconfig)": "saved_soft_reconfig",
}
_REFRESH_LABELS = {
    "Refresh Start-of-RIB": "start_of_rib",
    "Refresh End-of-RIB": "end_of_rib",
}
_COUNTER_ROW = re.compile(
    r"\s*(Refresh (?:Start|End)-of-RIB|[^:]+(?=:)):?\s+(\S+)(?:\s+(\S+))?"
    r"(?:\s+\(Consumes (\S+) bytes\))?"
)


def _counter(
    counters: dict[str, int] | dict[str, object], key: str, raw: str, line: str
) -> None:
    if _missing(raw) or raw.lower() == "never":
        return
    digits = raw.removeprefix("-") if key == "uptime_ms" else raw
    if not digits.isdecimal():
        raise ValueError(f"Invalid BGP counter: {line}")
    _insert(cast(dict[str, object], counters), key, int(raw), line)


def _columns(row: re.Match[str], heading: str) -> tuple[str, str]:
    """A lone counter belongs to the nearest right-aligned column."""
    if row[3]:
        return row[2], row[3]
    if not heading:
        raise ValueError(f"Ambiguous BGP counter: {row[0]}")
    first = heading.rsplit(maxsplit=1)[0]
    if row.end(2) > (len(first) + len(heading)) / 2:
        return "", row[2]
    return row[2], ""


def _read_counters(
    lines: deque[str], labels: dict[str, str], heading: str
) -> dict[str, int]:
    """Read just the consecutive rows of one Sent/Rcvd table."""
    counters: dict[str, int] = {}
    seen: set[str] = set()
    while lines and (m := _COUNTER_ROW.fullmatch(lines[0])):
        if not (key := labels.get(m[1])):
            break
        line = lines.popleft()
        if key in seen:
            raise ValueError(f"Duplicate BGP counter: {line}")
        seen.add(key)
        sent, rcvd = _columns(m, heading)
        if key.startswith(("used_as_", "saved_")):
            if not _missing(sent):
                raise ValueError(f"Unexpected sent count: {line}")
            _counter(counters, key, rcvd, line)
        else:
            _counter(counters, key + "_sent", sent, line)
            _counter(counters, key + "_rcvd", rcvd, line)
        if m[4]:
            if key not in {"prefixes_current", "saved_soft_reconfig"}:
                raise ValueError(f"Unexpected memory count: {line}")
            _counter(counters, key + "_bytes", m[4], line)
    return counters


def _read_messages(
    lines: deque[str], header: re.Match[str], address: str, entry: NeighborEntry
) -> None:
    stats: dict[str, int] = {}
    while lines and (m := re.fullmatch(r"(InQ|OutQ) depth is (\S+)", lines[0].strip())):
        _counter(stats, m[1].lower() + "_depth", m[2], lines.popleft())
    heading = lines.popleft() if lines and lines[0].split() == ["Sent", "Rcvd"] else ""
    stats.update(_read_counters(lines, _MESSAGE_LABELS, heading))
    if header[1] and header[1] != address:
        raise ValueError(f"Unexpected message statistics address: {header[0]}")
    messages = cast(MessageStats, stats)
    if header[3] and not _missing(header[3]):
        messages["state"] = header[3]
    if not messages:
        return
    if role := header[2]:
        sessions = entry.setdefault("message_stats_by_session", {})
        _insert(sessions, role, messages, header[0])
    elif "message_stats" in entry:
        raise ValueError(f"Duplicate message statistics: {header[0]}")
    else:
        entry["message_stats"] = messages


def _read_denials(lines: deque[str], heading: str) -> dict[str, PolicyDenials]:
    denials: dict[str, PolicyDenials] = {}
    while lines and (m := re.fullmatch(r"\s*([^:]+):\s+(\S+)(?:\s+(\S+))?", lines[0])):
        if any(
            p.fullmatch(lines[0].strip())
            for p in (_AF_HEADER_RE, *_AF_STRINGS, *_AF_NUMBERS)
        ):
            break
        line = lines.popleft()
        counts: dict[str, int] = {}
        outbound, inbound = _columns(m, heading)
        _counter(counts, "outbound", outbound, line)
        _counter(counts, "inbound", inbound, line)
        _insert(denials, m[1], cast(PolicyDenials, counts), line)
        if m[1] == "Total":
            break
    return denials


_AF_NUMBERS = (
    re.compile(
        r"BGP table version (?P<table_version>\S+),\s+"
        r"neighbor version (?P<neighbor_version>(?i:n/a)|[^/\s]+)"
        r"(?:/(?P<neighbor_version_suffix>\S+))?"
    ),
    re.compile(r"Output queue size\s*:\s*(?P<output_queue_size>\S+)"),
    re.compile(r"Index (?P<index>\S+), Advertise bit (?P<advertise_bit>\S+)"),
    re.compile(r"(?P<update_group>\S+) update-group member"),
    re.compile(
        r"My AS number is allowed for (?P<my_as_allowed_times>\S+) number of times"
    ),
    re.compile(r"Default weight (?P<default_weight>\S+)"),
    re.compile(
        r"Number of NLRIs in the update sent: max (?P<max_nlris_in_update_sent>\S+), "
        r"min (?P<min_nlris_in_update_sent>\S+)"
    ),
    re.compile(
        r"Minimum time between advertisement runs is "
        r"(?P<minimum_advertisement_interval_seconds>\S+) seconds"
    ),
    re.compile(r"Refresh Epoch: (?P<refresh_epoch>\S+)"),
    re.compile(r"Refresh-Out took (?P<refresh_out_seconds>\S+) seconds"),
    re.compile(r"Refresh-In took (?P<refresh_in_seconds>\S+) seconds"),
)
_AF_STRINGS = (
    re.compile(r"BGP diverse-paths computation is (?P<diverse_paths_computation>.+)"),
    re.compile(r"Inherits from template (?P<policy_template>\S+)"),
    re.compile(r"Prefers (?P<prefers>.+)"),
    re.compile(
        r"Translates address family (?P<translates_address_family>.+) "
        r"for VRF (?P<translates_for_vrf>\S+)"
    ),
    re.compile(r"Session: (?P<session>\S+)(?: (?P<session_role>\S+))?"),
    re.compile(r"session (?P<session_member>\S+) member"),
    re.compile(r"(?P<peer_group>\S+) peer-group member"),
    re.compile(r"Route map for incoming advertisements is (?P<incoming_route_map>\S+)"),
    re.compile(r"Route map for outgoing advertisements is (?P<outgoing_route_map>\S+)"),
    re.compile(r"Slow-peer detection is (?P<slow_peer_detection>.+)"),
    re.compile(
        r"Slow-peer split-update-group dynamic is "
        r"(?P<slow_peer_split_update_group_dynamic>.+)"
    ),
    re.compile(
        r"Last detected as dynamic slow peer: "
        r"(?P<last_detected_as_dynamic_slow_peer>.+)"
    ),
    re.compile(r"Dynamic slow peer recovered: (?P<dynamic_slow_peer_recovered>.+)"),
    re.compile(
        r"Last Sent Refresh Start-of-rib: (?P<last_sent_refresh_start_of_rib>.+)"
    ),
    re.compile(r"Last Sent Refresh End-of-rib: (?P<last_sent_refresh_end_of_rib>.+)"),
    re.compile(
        r"Last Received Refresh Start-of-rib: "
        r"(?P<last_received_refresh_start_of_rib>.+)"
    ),
    re.compile(
        r"Last Received Refresh End-of-rib: (?P<last_received_refresh_end_of_rib>.+)"
    ),
)
_AF_FLAGS = {
    "Route-Reflector Client": "route_reflector_client",
    "Inbound soft reconfiguration allowed": "inbound_soft_reconfig",
    "Community attribute sent to this neighbor": "community_attr_sent",
    "Extended-community attribute sent to this neighbor": (
        "extended_community_attr_sent"
    ),
    "Suppress LDP signaling protocol": "suppress_ldp_signaling",
    "Overrides the neighbor AS with my AS before sending updates": (
        "override_neighbor_as"
    ),
    "NEXT_HOP is always this router for eBGP paths": "next_hop_self_ebgp",
    "Inbound path policy configured": "inbound_path_policy_configured",
    "Outbound path policy configured": "outbound_path_policy_configured",
}
_NETWORK_COUNT = re.compile(
    r"(Current session network count peaked|Highest network count observed) "
    r"at (\S+) entries at (.+) \((\S+) ago\)"
)


def _read_af_table(raw: str, lines: deque[str], fields: dict[str, object]) -> bool:
    line = raw.strip()
    if line.split() in (["Sent", "Rcvd"], ["Outbound", "Inbound"]):
        return True
    if re.fullmatch(r"Prefix activity:\s+-+\s+-+", line):
        _insert(
            fields, "prefix_activity", _read_counters(lines, _PREFIX_LABELS, raw), line
        )
    elif re.fullmatch(r"Refresh activity:\s+-+\s+-+", line):
        _insert(
            fields,
            "refresh_activity",
            _read_counters(lines, _REFRESH_LABELS, raw),
            line,
        )
    elif re.fullmatch(r"Local Policy Denied Prefixes:\s+-+\s+-+", line):
        _insert(fields, "local_policy_denied_prefixes", _read_denials(lines, raw), line)
    else:
        return False
    return True


def _read_af_line(raw: str, lines: deque[str], fields: dict[str, object]) -> bool:
    line = raw.strip()
    if flag := _AF_FLAGS.get(line):
        _insert(fields, flag, True, line)
    elif m := _NETWORK_COUNT.fullmatch(line):
        key = (
            "current_session_network_count_peak"
            if m[1].startswith("Current")
            else "highest_network_count"
        )
        peak = NetworkCount(timestamp=m[3], ago=m[4])
        _counter(cast(dict[str, object], peak), "entries", m[2], line)
        _insert(fields, key, peak, line)
    elif m := re.fullmatch(r"Index (\S+), Offset (\S+), Mask (\S+)", line):
        _counter(fields, "index", m[1], line)
        _counter(fields, "offset", m[2], line)
        if not _missing(m[3]):
            _insert(fields, "mask", m[3], line)
    elif m := re.fullmatch(r"Interface associated: (\S+)", line):
        if not _missing(m[1]):
            name = canonical_interface_name(m[1], os=OS.CISCO_IOSXE)
            _insert(fields, "interface_associated", name, line)
    else:
        return _read_af_table(raw, lines, fields) or _read_fields(
            line, fields, numbers=_AF_NUMBERS, strings=_AF_STRINGS
        )
    return True


_TCP_NUMBERS = (
    re.compile(r"Connection tableid \(VRF\): (?P<connection_table_id>\S+)"),
    re.compile(
        r"Maximum output segment queue size: (?P<maximum_output_segment_queue_size>\S+)"
    ),
    re.compile(
        r"Enqueued packets for retransmit: (?P<enqueued_for_retransmit>\S+), "
        r"input: (?P<enqueued_input>\S+)\s+mis-ordered: (?P<mis_ordered>\S+) "
        r"\((?P<mis_ordered_bytes>\S+) bytes\)"
    ),
    # Older IOS prints the windows on the sequence number lines.
    re.compile(
        r"iss:\s+(?P<iss>\S+)\s+snduna:\s+(?P<snduna>\S+)\s+sndnxt:\s+(?P<sndnxt>\S+)"
        r"(?:\s+sndwnd:\s+(?P<sndwnd>\S+))?"
    ),
    re.compile(
        r"irs:\s+(?P<irs>\S+)\s+rcvnxt:\s+(?P<rcvnxt>\S+)"
        r"(?:\s+rcvwnd:\s+(?P<rcvwnd>\S+)\s+delrcvwnd:\s+(?P<delrcvwnd>\S+))?"
    ),
    re.compile(
        r"sndwnd:\s+(?P<sndwnd>\S+)\s+scale:\s+(?P<sndwnd_scale>\S+)"
        r"\s+maxrcvwnd:\s+(?P<maxrcvwnd>\S+)"
    ),
    re.compile(
        r"rcvwnd:\s+(?P<rcvwnd>\S+)\s+scale:\s+(?P<rcvwnd_scale>\S+)"
        r"\s+delrcvwnd:\s+(?P<delrcvwnd>\S+)"
    ),
    re.compile(
        r"SRTT: (?P<srtt_ms>\S+) ms, RTTO: (?P<rtto_ms>\S+) ms, "
        r"RTV: (?P<rtv_ms>\S+) ms, KRTT: (?P<krtt_ms>\S+) ms"
    ),
    re.compile(
        r"minRTT: (?P<min_rtt_ms>\S+) ms, maxRTT: (?P<max_rtt_ms>\S+) ms, "
        r"ACK hold: (?P<ack_hold_ms>\S+) ms"
    ),
    re.compile(
        r"uptime: (?P<uptime_ms>\S+) ms, "
        r"Sent idletime: (?P<sent_idletime_ms>\S+) ms, "
        r"Receive idletime: (?P<receive_idletime_ms>\S+) ms"
    ),
    re.compile(r"IP Precedence value\s*:\s*(?P<ip_precedence>\S+)"),
)
_TCP_STRINGS = (
    re.compile(r"Window update Optimisation\s*:\s*(?P<window_update_optimisation>.+)"),
    re.compile(r"ACK Optimisation\s*:\s*(?P<ack_optimisation>.+)"),
    re.compile(r"TCP Semaphore\s+(?P<semaphore>\S+)\s+(?P<semaphore_state>.+)"),
)
_DATAGRAM_NUMBERS = (
    re.compile(r"Peer MSS:\s+(?P<peer_mss>\S+)"),
    re.compile(
        r"Rcvd: (?P<rcvd>\S+) \(out of order: (?P<out_of_order>\S+)\), "
        r"with data: (?P<rcvd_with_data>\S+), "
        r"total data bytes:\s*(?P<rcvd_total_data_bytes>\S+)"
    ),
    re.compile(
        r"Sent: (?P<sent>\S+) \(retransmit: (?P<retransmit>\S+), "
        r"fastretransmit: (?P<fast_retransmit>\S+), partialack: (?P<partial_ack>\S+), "
        r"Second Congestion: (?P<second_congestion>\S+)\), "
        r"with data: (?P<sent_with_data>\S+), "
        r"total data bytes:\s*(?P<sent_total_data_bytes>\S+)"
    ),
    re.compile(
        r"Packets received in fast path: (?P<packets_received_in_fast_path>\S+), "
        r"fast processed: (?P<fast_processed>\S+), slow path: (?P<slow_path>\S+)"
    ),
    re.compile(
        r"fast lock acquisition failures: (?P<fast_lock_acquisition_failures>\S+), "
        r"slow path: (?P<slow_path_lock_acquisition_failures>\S+)"
    ),
)
_TIMER_ROW = re.compile(r"([^\s:]+)\s+(\S+)\s+(?:(\S+)\s+)?(\S+)")


def _read_timers(lines: deque[str], heading: str) -> dict[str, EventTimer]:
    timers: dict[str, EventTimer] = {}
    counts = heading.rsplit(maxsplit=1)[0]
    while lines and (m := _TIMER_ROW.fullmatch(lines[0].strip())):
        line = lines.popleft()
        timer: dict[str, object] = {}
        if not m[3] and m.end(4) <= len(counts):
            starts, wakeups = m[2], m[4]
        else:
            starts, wakeups = _columns(m, counts)
            if re.fullmatch(r"0x[\da-fA-F]+", m[4]):
                timer["next"] = m[4]
            elif not _missing(m[4]):
                raise ValueError(f"Invalid BGP event timer: {line}")
        _counter(timer, "starts", starts, line)
        _counter(timer, "wakeups", wakeups, line)
        _insert(timers, m[1], cast(EventTimer, timer), line)
    return timers


def _read_tcp_line(line: str, lines: deque[str], tcp: dict[str, object]) -> bool:
    if m := re.fullmatch(
        r"Connection state is (.+), I/O status: (\S+), unread input bytes: (\S+)", line
    ):
        _insert(tcp, "connection_state", m[1], line)
        _counter(tcp, "io_status", m[2], line)
        _counter(tcp, "unread_input_bytes", m[3], line)
    elif m := re.fullmatch(
        r"Connection is ECN (.+), Mininum incoming TTL (\S+), Outgoing TTL (\S+)", line
    ):
        _insert(tcp, "ecn", m[1], line)
        _counter(tcp, "minimum_incoming_ttl", m[2], line)
        _counter(tcp, "outgoing_ttl", m[3], line)
    elif m := re.fullmatch(r"Event Timers \(current time is (\S+)\):", line):
        _insert(tcp, "current_time", m[1], line)
    elif line.split() == ["Timer", "Starts", "Wakeups", "Next"]:
        _insert(tcp, "event_timers", _read_timers(lines, line), line)
    elif m := re.fullmatch(r"(Status|Option) Flags: (.+)", line):
        flags = m[2].split(", ")
        if m[1] == "Option" and lines and lines[0].strip() == "win-scale":
            flags.append(lines.popleft().strip())
        _insert(tcp, m[1].lower() + "_flags", flags, line)
    elif m := re.fullmatch(r"Datagrams \(max data segment is (\S+) bytes\):", line):
        datagrams: dict[str, object] = {}
        _counter(datagrams, "max_data_segment_bytes", m[1], line)
        while lines and _read_fields(
            lines[0].strip(), datagrams, numbers=_DATAGRAM_NUMBERS
        ):
            lines.popleft()
        _insert(tcp, "datagrams", datagrams, line)
    else:
        return _read_fields(line, tcp, numbers=_TCP_NUMBERS, strings=_TCP_STRINGS)
    return True


_CAPABILITY_STRINGS = (
    re.compile(r"Route refresh: (?P<route_refresh>.+)"),
    re.compile(r"New ASN Capability: (?P<new_asn>.+)"),
    re.compile(r"Four-octets ASN Capability: (?P<four_octets_asn>.+)"),
    re.compile(r"Graceful Restart Capability: (?P<graceful_restart>.+)"),
    re.compile(r"Enhanced Refresh Capability: (?P<enhanced_refresh>.+)"),
    re.compile(r"Multisession Capability:(?: (?P<multisession>.+))?"),
)


def _advertised_families(line: str) -> dict[str, str]:
    """Some releases omit the closing parenthesis after 'was not preserved'."""
    families: dict[str, str] = {}
    for item in line.split(", "):
        name, separator, status = item.partition(" (")
        if not separator or not status:
            raise ValueError(f"Invalid advertised address family: {line}")
        _insert(families, name, status.removesuffix(")"), line)
    return families


def _read_capability(
    line: str, lines: deque[str], capabilities: NeighborCapabilities
) -> bool:
    fields = cast(dict[str, object], capabilities)
    if m := re.fullmatch(r"Address family (.+): (.+)", line):
        if not _missing(m[2]):
            families = capabilities.setdefault("address_families", {})
            _insert(families, m[1], m[2], line)
    elif m := re.fullmatch(r"Remote Restart timer is (\S+) seconds", line):
        _counter(fields, "remote_restart_timer_seconds", m[1], line)
    elif line in {
        "Address families advertised by peer:",
        "Address families advertised by peer before restart:",
    }:
        # An empty list can be followed immediately by another capability.
        if not lines or ":" in lines[0]:
            return True
        row = lines.popleft().strip()
        if line.endswith("before restart:"):
            _insert(fields, "address_families_before_restart", row.split(", "), line)
        else:
            advertised = _advertised_families(row)
            _insert(fields, "address_families_advertised_by_peer", advertised, line)
    else:
        return _read_fields(line, fields, strings=_CAPABILITY_STRINGS)
    return True


_SESSION_NUMBERS = (
    re.compile(
        r"Configured hold time is (?P<configured_hold_time_seconds>\S+), "
        r"keepalive interval is (?P<configured_keepalive_interval_seconds>\S+) seconds"
    ),
    re.compile(
        r"Minimum holdtime from neighbor is "
        r"(?P<minimum_holdtime_from_neighbor_seconds>\S+) seconds"
    ),
    re.compile(r"BGP multisession with (?P<bgp_multisession_sessions>\S+) sessions"),
    re.compile(
        r"Default minimum time between advertisement runs is "
        r"(?P<default_minimum_advertisement_interval_seconds>\S+) seconds"
    ),
    re.compile(
        r"Route to peer address reachability Up: (?P<reachability_up>\S+); "
        r"Down: (?P<reachability_down>\S+)"
    ),
    re.compile(
        r"Connections established (?P<connections_established>\S+);\s+"
        r"dropped (?P<connections_dropped>\S+)"
    ),
    re.compile(
        r"External BGP neighbor may be up to (?P<max_hops_away>\S+) hops away\."
    ),
)
_SESSION_STRINGS = (
    re.compile(
        r"Inherits from template (?P<session_template>\S+) for session parameters"
    ),
    re.compile(r"Description:\s+(?P<description>.+)"),
    re.compile(r"Member of peer-group (?P<peer_group>\S+) for session parameters"),
    re.compile(r"Fall over configured for (?P<fall_over_configured_for>.+)"),
    re.compile(
        r"BGP state = (?P<bgp_state>[^,]+)"
        r"(?:,\s+(?P<state_direction>\S+) for (?P<state_duration>\S+))?"
    ),
    re.compile(r"Session state = (?P<session_state>.+)"),
    re.compile(r"Last update received: (?P<last_update_received>\S+)"),
    re.compile(r"Last notification (?P<last_notification>.+)"),
    re.compile(r"Last reset (?P<last_reset>.+)"),
    re.compile(
        r"Transport\(tcp\) path-mtu-discovery is (?P<tcp_path_mtu_discovery>.+)"
    ),
    re.compile(r"SSO is (?P<sso>.+)"),
)
_SESSION_FLAGS = {
    "Administratively shut down": ("administratively_shut_down", True),
    "External BGP neighbor not directly connected.": ("directly_connected", False),
    "No active TCP connection": ("active_tcp_connection", False),
}


def _read_session(line: str, fields: dict[str, object]) -> bool:
    if flag := _SESSION_FLAGS.get(line):
        _insert(fields, flag[0], flag[1], line)
    elif m := re.fullmatch(r"BGP version (\S+),\s+remote router ID (\S+)", line):
        _counter(fields, "bgp_version", m[1], line)
        if not _missing(m[2]):
            _insert(fields, "router_id", m[2], line)
    elif m := re.fullmatch(
        r"Last read (\S+),\s+last write (\S+),\s+hold time is (\S+),\s+"
        r"keepalive interval is (\S+) seconds",
        line,
    ):
        _counter(fields, "hold_time", m[3], line)
        _counter(fields, "keepalive_interval", m[4], line)
        if not _missing(m[1]):
            _insert(fields, "last_read", m[1], line)
        if not _missing(m[2]):
            _insert(fields, "last_write", m[2], line)
    else:
        return _read_fields(
            line, fields, numbers=_SESSION_NUMBERS, strings=_SESSION_STRINGS
        )
    return True


_MULTISESSION = re.compile(r"(\S+) active, is (not )?multisession capable")


def _read_session_settings(
    line: str, fields: dict[str, object], *, short_session: bool
) -> bool:
    if m := re.fullmatch(_MULTISESSION.pattern + r"(?: \((.+)\))?", line):
        if not m[3] and not short_session:
            return False
        _counter(fields, "active_sessions", m[1], line)
        _insert(fields, "multisession_capable", not m[2], line)
        if m[3]:
            fields["multisession_state"] = m[3]
    elif m := re.fullmatch(
        r"Stateful switchover support enabled: (\S+)(?: for session (.+))?", line
    ):
        _insert(fields, "stateful_switchover_support_enabled", m[1], line)
        if m[2]:
            fields["stateful_switchover_sessions"] = m[2].split(", ")
    elif m := re.fullmatch(r"Do log neighbor state changes \(via (.+)\)", line):
        _insert(fields, "log_neighbor_state_changes", True, line)
        fields["log_neighbor_state_changes_via"] = m[1]
    else:
        return False
    return True


def _read_bfd(line: str, fields: dict[str, object]) -> bool:
    if m := re.fullmatch(
        r"BFD is configured\. BFD peer is (.+)\. "
        r"Using BFD to detect fast fallover \((.+)\)(?: with c-bit (.+))?\.",
        line,
    ):
        _insert(fields, "bfd_configured", True, line)
        if not m[3]:
            fields.update(bfd_state=m[1], bfd_fast_fallover=m[2])
            return True
        for key, value in zip(
            ("bfd_state", "bfd_fast_fallover", "bfd_c_bit"), m.groups(), strict=True
        ):
            if not _missing(value):
                fields[key] = value
        return True
    return False


def _read_transport(line: str, fields: dict[str, object]) -> bool:
    if m := re.fullmatch(
        r"Address tracking is (.+), the RIB does (not )?have a route to (\S+)", line
    ):
        _insert(fields, "address_tracking", m[1], line)
        fields.update(rib_has_route=not m[2], rib_route_to=m[3])
    elif m := re.fullmatch(
        r"External BGP neighbor (NOT )?configured for connected checks \((.+)\)", line
    ):
        _insert(fields, "connected_checks_configured", not m[1], line)
        fields["connected_checks"] = m[2]
    elif m := re.fullmatch(
        r"Interface associated: (\S+) \(peering address (NOT )?in same link\)", line
    ):
        _insert(fields, "peering_address_in_same_link", not m[2], line)
        if not _missing(m[1]):
            fields["interface_associated"] = canonical_interface_name(
                m[1], os=OS.CISCO_IOSXE
            )
    elif m := re.fullmatch(
        r"Graceful-Restart is ([^,]+)(?:, restart-time (\S+) seconds, "
        r"stalepath-time (\S+) seconds)?",
        line,
    ):
        _insert(fields, "graceful_restart", m[1], line)
        if m[2]:
            _counter(fields, "restart_time_seconds", m[2], line)
            _counter(fields, "stalepath_time_seconds", m[3], line)
    elif m := re.fullmatch(r"(Local|Foreign) host:\s+(\S+),\s+\1 port:\s*(\S*)", line):
        side = m[1].lower()
        if not _missing(m[2]):
            _insert(fields, side + "_host", m[2], line)
        _counter(fields, side + "_port", m[3], line)
    else:
        return False
    return True


def _read_sections(
    address: str, raw: str, lines: deque[str], entry: NeighborEntry
) -> bool:
    line = raw.strip()
    if m := _AF_HEADER_RE.fullmatch(line):
        families = entry.setdefault("address_families", {})
        _insert(families, m[1], AddressFamilyInfo(), line)
    elif line == "Neighbor capabilities:":
        if "neighbor_capabilities" in entry:
            raise ValueError(f"Duplicate BGP section: {line}")
        entry["neighbor_capabilities"] = {}
    elif m := _MESSAGE_HEADER.fullmatch(line):
        _read_messages(lines, m, address, entry)
    elif families := entry.get("address_families"):
        fields = cast(dict[str, object], families[next(reversed(families))])
        return _read_af_line(raw, lines, fields)
    elif "neighbor_capabilities" in entry:
        return _read_capability(line, lines, entry["neighbor_capabilities"])
    else:
        return line == "Neighbor sessions:"
    return True


def _unrecognized(line: str, previous: str) -> None:
    """Keep the released parser tolerant of extra detail outside tables."""
    if (
        previous.startswith(
            (
                "Message statistics",
                "Prefix activity:",
                "Refresh activity:",
                "Local Policy Denied Prefixes:",
                "Event Timers (",
                "Timer ",
                "Datagrams (",
            )
        )
        or previous.split() in (["Sent", "Rcvd"], ["Outbound", "Inbound"])
        or (
            previous.startswith(
                ("Neighbor sessions:", "Neighbor capabilities:", "For address family:")
            )
            and ":" not in line
        )
        or line.startswith(("SRTT:", "minRTT:", "uptime:"))
    ):
        raise ValueError(f"Unrecognized BGP neighbor row: {line}")
    logging.getLogger(__name__).warning("Unrecognized BGP neighbor line: %s", line)


def _neighbor_header(line: str, lines: deque[str]) -> re.Match[str]:
    """A long neighbor or VRF can push the AS and link to the next line."""
    header = _NEIGHBOR_HEADER_RE.match(line)
    if not header and lines:
        following = lines[0].strip()
        for joiner in (" ", ""):
            header = _NEIGHBOR_HEADER_RE.match(line + joiner + following)
            if header:
                lines.popleft()
                break
    if not header:
        raise ValueError(f"Invalid neighbor header: {line}")
    if header.end() < len(header.string):
        _unrecognized(header.string[header.end() :], "")
    return header


def _template_line(raw: str, lines: deque[str]) -> str:
    """Rejoin a long name or the session suffix across a terminal wrap."""
    if not lines or not raw.lstrip().startswith("Inherits from template"):
        return raw
    following = lines[0].strip()
    for joiner in (" ", ""):
        joined = raw + joiner + following
        if re.fullmatch(
            r"\s*Inherits from template \S+ for session parameters", joined
        ):
            lines.popleft()
            return joined
    if len(following.split()) == 1:
        if raw.strip() == "Inherits from template":
            return raw + " " + lines.popleft().strip()
        if raw.endswith("-") or following.startswith("-"):
            return raw + lines.popleft().strip()
    return raw


def _parse_neighbor_block(block: list[str]) -> tuple[str, NeighborEntry]:
    """Parse session lines independently of the optional nested family sections."""
    lines = deque(block[1:])
    header = _neighbor_header(block[0], lines)
    address = header["neighbor"]
    entry: NeighborEntry = {
        "remote_as": header["remote_as"],
        "link_type": header["link_type"],
    }
    if header["vrf"]:
        entry["vrf"] = header["vrf"]
    if header["local_as"]:
        entry["local_as"] = header["local_as"]
    if header["options"]:
        entry["local_as_options"] = header["options"].split()

    previous = ""
    tcp: dict[str, object] = {}
    fields = cast(dict[str, object], entry)
    # The released parser ignored a bare count outside Neighbor sessions.
    short_session = any(
        heading.strip() == "Neighbor sessions:" and _MULTISESSION.fullmatch(row.strip())
        for heading, row in pairwise(lines)
    )
    while lines:
        raw = _template_line(lines.popleft(), lines)
        line = raw.strip()
        if not (
            _read_sections(address, raw, lines, entry)
            or _read_session(line, fields)
            or _read_session_settings(line, fields, short_session=short_session)
            or _read_bfd(line, fields)
            or _read_transport(line, fields)
            or _read_tcp_line(line, lines, tcp)
        ):
            if short_session:
                raise ValueError(f"Unrecognized BGP neighbor row: {line}")
            _unrecognized(line, previous)
        # A printed Total ends the table even if more session details follow.
        last = block[len(block) - len(lines) - 1].strip()
        previous = last if last.startswith("Total:") else line
    if not entry.get("neighbor_capabilities"):
        entry.pop("neighbor_capabilities", None)
    if tcp:
        entry["tcp"] = cast(TcpInfo, tcp)
    return address, entry


@register(OS.CISCO_IOS, "show ip bgp link-state link-state neighbors")
@register(OS.CISCO_IOSXE, "show ip bgp link-state link-state neighbors")
@register(
    OS.CISCO_IOS,
    rf"show ip bgp l2vpn evpn neighbors (?P<neighbor>{IP})",
    doc_template="show ip bgp l2vpn evpn neighbors <neighbor>",
)
@register(
    OS.CISCO_IOSXE,
    rf"show ip bgp l2vpn evpn neighbors (?P<neighbor>{IP})",
    doc_template="show ip bgp l2vpn evpn neighbors <neighbor>",
)
@register(OS.CISCO_IOS, r"show ip bgp neighbors (?P<neighbor>[\dA-Fa-f:.]+)")
@register(OS.CISCO_IOS, r"show ip bgp ipv4 unicast neighbors")
@register(
    OS.CISCO_IOS, r"show ip bgp ipv4 unicast neighbors (?P<neighbor>[\dA-Fa-f:.]+)"
)
@register(OS.CISCO_IOS, r"show ip bgp vpnv4 vrf (?P<vrf>[^\s*]+) neighbors")
@register(
    OS.CISCO_IOS,
    r"show ip bgp vpnv4 vrf (?P<vrf>[^\s*]+) neighbors (?P<neighbor>[\dA-Fa-f:.]+)",
)
@register(OS.CISCO_IOSXE, r"show ip bgp neighbors (?P<neighbor>[\dA-Fa-f:.]+)")
@register(OS.CISCO_IOSXE, r"show ip bgp ipv4 unicast neighbors")
@register(
    OS.CISCO_IOSXE, r"show ip bgp ipv4 unicast neighbors (?P<neighbor>[\dA-Fa-f:.]+)"
)
@register(OS.CISCO_IOSXE, r"show ip bgp vpnv4 vrf (?P<vrf>[^\s*]+) neighbors")
@register(
    OS.CISCO_IOSXE,
    r"show ip bgp vpnv4 vrf (?P<vrf>[^\s*]+) neighbors (?P<neighbor>[\dA-Fa-f:.]+)",
)
@register(OS.CISCO_IOSXE, r"show bgp neighbors (?P<neighbor>[\dA-Fa-f:.]+)")
@register(OS.CISCO_IOSXE, r"show bgp ipv4 unicast neighbors")
@register(
    OS.CISCO_IOSXE, r"show bgp ipv4 unicast neighbors (?P<neighbor>[\dA-Fa-f:.]+)"
)
@register(OS.CISCO_IOSXE, r"show bgp vpnv4 unicast vrf (?P<vrf>[^\s*]+) neighbors")
@register(
    OS.CISCO_IOSXE,
    r"show bgp vpnv4 unicast vrf (?P<vrf>[^\s*]+) neighbors "
    r"(?P<neighbor>[\dA-Fa-f:.]+)",
)
@register(OS.CISCO_IOSXE, "show ip bgp neighbors")
@register(OS.CISCO_IOSXE, "show bgp neighbors")
@register(OS.CISCO_IOSXE, "show bgp ipv6 unicast neighbors")
@register(OS.CISCO_IOS, "show ip bgp neighbors")
class ShowIpBgpNeighborsParser(
    BaseParser["ShowIpBgpNeighborsResult", "ShowIpBgpNeighborsResultWithNulls"]
):
    """Parser for 'show ip bgp neighbors' on IOS-XE.

    Example output:
        BGP neighbor is 20.30.255.14,  remote AS 1255, internal link
         Member of peer-group RR_SERVERS for session parameters
          BGP version 4, remote router ID 20.40.1.1
          BGP state = Established, up for 7w3d
    """

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.BGP, ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> ShowIpBgpNeighborsResult:
        """Parse 'show ip bgp neighbors' output.

        Args:
            output: Raw CLI output from 'show ip bgp neighbors' command.

        Returns:
            Parsed data.

        Raises:
            ValueError: If the output cannot be parsed.
        """
        neighbors: dict[str, NeighborEntry] = {}
        for blocks in _split_neighbor_blocks(output).values():
            # A peer can recur under a different outer family. Keep the last
            # session, but reject a repeated key within the same family.
            group: dict[str, NeighborEntry] = {}
            for block in blocks:
                address, entry = _parse_neighbor_block(block)
                _insert(group, address, entry, block[0])
            neighbors.update(group)
        return {"neighbors": neighbors}
