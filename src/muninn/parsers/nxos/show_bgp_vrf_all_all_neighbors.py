"""Parser for 'show bgp vrf all all neighbors' command on NX-OS."""

from __future__ import annotations

import re
from typing import (
    TYPE_CHECKING,
    Annotated,
    ClassVar,
    NotRequired,
    TypedDict,
    cast,
    get_type_hints,
)

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.nxos._bgp import NEIGHBOR, VRF_FAMILY
from muninn.parsers.nxos._cli import counts, insert, placeholder
from muninn.registry import register
from muninn.schema import AddressFamily, NeighborAddress, SchemaDoc, VrfName
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_bgp_vrf_all_all_neighbors import (
        ShowBgpVrfAllAllNeighborsResultWithNulls,
    )

# ---------------------------------------------------------------------------
# TypedDict schemas
# ---------------------------------------------------------------------------


Preference = Annotated[str, SchemaDoc("Inherited policy template preference.")]


class MessageStats(TypedDict, total=False):
    """Schema for BGP message statistics."""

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
    capability_sent: int
    capability_rcvd: int
    total_sent: int
    total_rcvd: int
    total_bytes_sent: int
    total_bytes_rcvd: int
    bytes_in_queue_sent: int
    bytes_in_queue_rcvd: int


class AddressFamilyInfo(TypedDict):
    """Schema for per-address-family information."""

    table_version: NotRequired[int]
    neighbor_version: NotRequired[int]
    accepted_paths: NotRequired[int]
    accepted_paths_memory: NotRequired[int]
    sent_paths: NotRequired[int]
    inbound_route_map: NotRequired[str]
    outbound_route_map: NotRequired[str]
    inbound_soft_reconfig: NotRequired[bool]
    community_attr_sent: NotRequired[bool]
    extended_community_attr_sent: NotRequired[bool]
    max_prefixes: NotRequired[int]
    max_prefix_warning_threshold: NotRequired[int]
    route_reflector_client: NotRequired[bool]
    accepted_prefixes: NotRequired[int]
    sent_prefixes: NotRequired[int]
    received_prefixes_treated_as_withdrawn: NotRequired[int]
    paths_flushed: NotRequired[int]
    last_end_of_rib_received: NotRequired[str]
    last_end_of_rib_sent: NotRequired[str]
    first_convergence: NotRequired[str]
    first_convergence_routes_sent: NotRequired[int]
    allow_my_asn_times: NotRequired[int]
    asn_override: NotRequired[str]
    inbound_soft_reconfig_mode: NotRequired[str]
    default_information_originate: NotRequired[bool]
    default_route_map: NotRequired[str]
    default_sent: NotRequired[bool]
    soo_extcommunity: NotRequired[str]
    policy_templates: NotRequired[dict[Preference, str]]


class NeighborEntry(TypedDict):
    """Schema for a single BGP neighbor."""

    remote_as: NotRequired[int | str]
    link_type: str
    peer_index: NotRequired[int]
    description: NotRequired[str]
    peer_template: NotRequired[str]
    bgp_version: NotRequired[int]
    router_id: NotRequired[str]
    bgp_state: NotRequired[str]
    state_reason: NotRequired[str]
    state_duration: NotRequired[str]
    update_source: NotRequired[str]
    attached_interface: NotRequired[str]
    local_as: NotRequired[int | str]
    bfd_enabled: NotRequired[bool]
    bfd_state: NotRequired[str]
    hold_time: NotRequired[int]
    keepalive_interval: NotRequired[int]
    last_read: NotRequired[str]
    last_written: NotRequired[str]
    msgs_sent: NotRequired[int]
    msgs_rcvd: NotRequired[int]
    notifications_sent: NotRequired[int]
    notifications_rcvd: NotRequired[int]
    bytes_in_queue_sent: NotRequired[int]
    bytes_in_queue_rcvd: NotRequired[int]
    connections_established: NotRequired[int]
    connections_dropped: NotRequired[int]
    connection_attempts: NotRequired[int]
    last_reset_by_us: NotRequired[str]
    last_reset_by_us_reason: NotRequired[str]
    last_reset_by_peer: NotRequired[str]
    last_reset_by_peer_reason: NotRequired[str]
    message_stats: NotRequired[MessageStats]
    address_families: NotRequired[dict[AddressFamily, AddressFamilyInfo]]
    local_host: NotRequired[str]
    local_port: NotRequired[int]
    foreign_host: NotRequired[str]
    foreign_port: NotRequired[int]
    fd: NotRequired[int]
    link_attribute: NotRequired[str]
    previous_state: NotRequired[str]
    extended_next_hop_encoding: NotRequired[str]
    retry_in: NotRequired[str]
    last_update_rcvd: NotRequired[str]
    last_update_sent: NotRequired[str]
    logging_neighbor_events: NotRequired[bool]
    bytes_in_queue_sent_parenthetical: NotRequired[
        Annotated[
            int,
            SchemaDoc("Second value printed in parentheses after sent queue bytes."),
        ]
    ]
    enhanced_error_processing: NotRequired[str]
    discarded_attributes: NotRequired[int]
    last_error_length_sent: NotRequired[int]
    last_error_length_rcvd: NotRequired[int]
    reset_error_value_sent: NotRequired[int]
    reset_error_value_rcvd: NotRequired[int]
    reset_error_major_sent: NotRequired[int]
    reset_error_minor_sent: NotRequired[int]
    reset_error_major_rcvd: NotRequired[int]
    reset_error_minor_rcvd: NotRequired[int]
    receive_ipv6_next_hop_encoding: NotRequired[list[str]]


class ShowBgpVrfAllAllNeighborsResult(TypedDict, total=False):
    """Neighbors scoped by VRF when the CLI identifies one."""

    vrfs: dict[VrfName, dict[NeighborAddress, NeighborEntry]]
    neighbors: dict[NeighborAddress, NeighborEntry]


# ---------------------------------------------------------------------------
# Compiled regex patterns
# ---------------------------------------------------------------------------

_VRF_HEADER_RE = re.compile(
    rf"^\s*(?:\S*#\s*)?{VRF_FAMILY} neighbors(?: \S+)?\s*$", re.IGNORECASE
)

_NEIGHBOR_HEADER_RE = re.compile(
    r"^BGP neighbor is (?P<neighbor>\S+),\s+"
    r"remote AS (?P<remote_as>[^,\s]+)"
    r"(?:,\s+local AS (?P<local_as>[^,\s]+))?"
    r",\s+(?P<link_type>\S+(?: \S+)*?)\s+link"
    r"(?:,\s+(?P<extra>.+?))?"
    r",\s+Peer index (?P<peer_index>[^,\s]+)"
)

_PEER_TEMPLATE_RE = re.compile(
    r"^\s+Inherits (?:session|peer) configuration from "
    r"(?:session-template |peer-template )?(?P<template>\S+)"
)

_DESCRIPTION_RE = re.compile(r"^\s+Description:\s+(?P<desc>.+)$")

_BGP_STATE_UP_RE = re.compile(
    r"^\s+BGP state = (?P<state>\S+),\s+up for (?P<duration>\S+)"
)

_BGP_STATE_DOWN_RE = re.compile(
    r"^\s+BGP state = (?P<state>\S+)"
    r"(?: \((?P<reason>[^)]+)\))?"
    r",\s+down for (?P<duration>[^,\s]+)"
)

_BGP_STATE_SIMPLE_RE = re.compile(
    r"^\s+BGP state = (?P<state>\S+)"
    r"(?: \((?P<reason>[^)]+)\))?"
)

_UPDATE_SOURCE_RE = re.compile(r"^\s+Using (?P<source>\S+) as update source")

_ATTACHED_INTF_RE = re.compile(
    r"^\s+Peer is directly attached, interface (?P<intf>\S+)"
)

_BFD_CONFIGURED_RE = re.compile(r"^\s+BFD live-detection is configured\s*$")

_BFD_CONFIGURED_STATE_RE = re.compile(
    r"^\s+BFD live-detection is configured and "
    r"(?P<admin>\w+),\s+state is (?P<state>\S+)"
)

_LAST_WRITTEN_RE = re.compile(r"^\s+Last written (?P<last_written>\S+),")

_LAST_RESET_US_RE = re.compile(
    r"^\s+Last reset by us (?P<time>\S+),\s+"
    r"due to (?P<reason>.+)$"
)

_LAST_RESET_PEER_RE = re.compile(
    r"^\s+Last reset by peer (?P<time>\S+),\s+"
    r"due to (?P<reason>.+)$"
)

# Message statistics table row
_MSG_STAT_RE = re.compile(r"^\s+(?P<label>[\w ]+?):\s+(?P<sent>\S+)\s+(?P<rcvd>\S+)")

# Address family patterns
_AF_HEADER_RE = re.compile(r"^\s+For address family:\s+(?P<af>.+?)\s*$")

_AF_ACCEPTED_PATHS_RE = re.compile(
    r"^\s+(?P<count>\d+) accepted (?:paths|prefixes)"
    r"(?: \(\d+ paths\))?"
    r" consume (?P<memory>\d+) bytes"
)

_AF_SENT_PATHS_RE = re.compile(r"^\s+(?P<count>\d+) sent (?:paths|prefixes)")

_AF_INBOUND_RM_RE = re.compile(r"^\s+Inbound route-map configured is (?P<name>\S+),")

_AF_OUTBOUND_RM_RE = re.compile(r"^\s+Outbound route-map configured is (?P<name>\S+),")

_AF_INBOUND_SOFT_RE = re.compile(r"^\s+Inbound soft reconfiguration allowed")

_AF_COMMUNITY_RE = re.compile(r"^\s+Community attribute sent to this neighbor")

_AF_EXT_COMMUNITY_RE = re.compile(r"^\s+Extended community attribute sent")

_AF_MAX_PREFIX_RE = re.compile(r"^\s+Maximum prefixes allowed (?P<max>\d+)")

_AF_MAX_PREFIX_WARN_RE = re.compile(r"^\s+Threshold for warning messages (?P<pct>\d+)%")

_AF_ROUTE_REFLECTOR_RE = re.compile(r"^\s+Route reflector client\s*$")

# Local/Foreign host
_LOCAL_HOST_RE = re.compile(
    r"^\s+Local host:\s+(?P<host>\S+),\s+"
    r"Local port:\s+(?P<port>\d+)"
)

_FOREIGN_HOST_RE = re.compile(
    r"^\s+Foreign host:\s+(?P<host>\S+),\s+"
    r"Foreign port:\s+(?P<port>\d+)"
)

_FD_RE = re.compile(r"^\s+fd = (?P<fd>\d+)")


# ---------------------------------------------------------------------------
# Helper parsers
# ---------------------------------------------------------------------------


_MESSAGE_LABELS = {
    "Opens": "opens",
    "Notifications": "notifications",
    "Updates": "updates",
    "Keepalives": "keepalives",
    "Route Refresh": "route_refresh",
    "Capability": "capability",
    "Total": "total",
    "Total bytes": "total_bytes",
    "Bytes in queue": "bytes_in_queue",
}


def _parse_message_stats(lines: list[str], start_idx: int) -> MessageStats:
    """Parse the rows printed in the message statistics table."""
    stats: dict[str, int] = {}
    idx = start_idx

    # Skip to the "Sent  Rcvd" header line
    while idx < len(lines):
        stripped = lines[idx].strip()
        if stripped.startswith("Sent") and "Rcvd" in stripped:
            idx += 1
            break
        idx += 1

    # Parse stat rows
    while idx < len(lines):
        m = _MSG_STAT_RE.match(lines[idx])
        if not m:
            break
        if field := _MESSAGE_LABELS.get(m.group("label").strip()):
            for key, value in counts(
                (f"{field}_sent", f"{field}_rcvd"), [m["sent"], m["rcvd"]], lines[idx]
            ).items():
                insert(stats, key, value, lines[idx])
        idx += 1

    return cast(MessageStats, stats)


_VRF = re.compile(r"Neighbor vrf: (\S+), retry in (\S+)")
_POLICY = re.compile(r"(\d+)\s+(\S+)")

# Each group names its destination field. Use the declared counter types so
# that numeric-looking AS numbers, names, and durations remain strings.
_INTEGERS = {
    name
    for schema in (NeighborEntry, AddressFamilyInfo)
    for name, hint in get_type_hints(schema).items()
    if hint is int
}
_PEER_FIELDS = (
    re.compile(
        r"BGP version (?P<bgp_version>\S+), remote router ID (?P<router_id>\S+)"
    ),
    re.compile(
        r"Extended Next Hop Encoding Capability: (?P<extended_next_hop_encoding>.+)"
    ),
    re.compile(r"Neighbor previous state = (?P<previous_state>.+)"),
    re.compile(
        r"Last read (?P<last_read>\S+), hold time = (?P<hold_time>\S+), "
        r"keepalive interval is (?P<keepalive_interval>\S+) seconds"
    ),
    re.compile(
        r"Received (?P<msgs_rcvd>\S+) messages, "
        r"(?P<notifications_rcvd>\S+) notifications, "
        r"(?P<bytes_in_queue_rcvd>[^(\s]+)(?:\(\d+\))? bytes in queue"
    ),
    re.compile(
        r"Sent (?P<msgs_sent>\S+) messages, (?P<notifications_sent>\S+) notifications, "
        r"(?P<bytes_in_queue_sent>[^(\s]+)"
        r"(?:\((?P<bytes_in_queue_sent_parenthetical>\S+)\))? "
        r"bytes in queue"
    ),
    re.compile(
        r"Connections established (?P<connections_established>\S+), "
        r"dropped (?P<connections_dropped>\S+)"
    ),
    re.compile(r"Connection attempts (?P<connection_attempts>\S+)"),
    re.compile(
        r"Last update recd (?P<last_update_rcvd>\S+), "
        r"Last update sent\s+= (?P<last_update_sent>\S+)"
    ),
    re.compile(r"Enhanced error processing: (?P<enhanced_error_processing>\S+)"),
    re.compile(r"(?P<discarded_attributes>\S+) discarded attributes"),
    re.compile(r"Last error length sent: (?P<last_error_length_sent>\S+)"),
    re.compile(r"Last error length received: (?P<last_error_length_rcvd>\S+)"),
    re.compile(r"Reset error value sent: (?P<reset_error_value_sent>\S+)"),
    re.compile(r"Reset error value received:? (?P<reset_error_value_rcvd>\S+)"),
    re.compile(
        r"Reset error sent major: (?P<reset_error_major_sent>\S+) "
        r"minor: (?P<reset_error_minor_sent>\S+)"
    ),
    re.compile(
        r"Reset error received major: (?P<reset_error_major_rcvd>\S+) "
        r"minor: (?P<reset_error_minor_rcvd>\S+)"
    ),
)
_AF_FIELDS = (
    re.compile(
        r"BGP table version (?P<table_version>\S+),\s+"
        r"neighbor version (?P<neighbor_version>\S+)"
    ),
    re.compile(
        r"(?P<accepted_paths>\S+) accepted paths consume "
        r"(?P<accepted_paths_memory>\S+) bytes"
    ),
    re.compile(
        r"(?P<accepted_prefixes>\S+) accepted "
        r"prefixes \((?P<accepted_paths>\S+) paths\), "
        r"consuming (?P<accepted_paths_memory>\S+) bytes of memory"
    ),
    re.compile(
        r"(?P<received_prefixes_treated_as_withdrawn>\S+) "
        r"received prefixes treated as withdrawn"
    ),
    re.compile(r"(?P<sent_paths>\S+) sent paths"),
    re.compile(r"(?P<sent_prefixes>\S+) sent prefixes \((?P<sent_paths>\S+) paths\)"),
    re.compile(r"(?P<paths_flushed>\S+) paths flushed from peer"),
    re.compile(
        r"Last End-of-RIB received "
        r"(?P<last_end_of_rib_received>\S+) after session start"
    ),
    re.compile(
        r"Last End-of-RIB sent (?P<last_end_of_rib_sent>\S+) after session start"
    ),
    re.compile(
        r"First convergence (?P<first_convergence>\S+) after session start with "
        r"(?P<first_convergence_routes_sent>\S+) routes sent"
    ),
    re.compile(r"Allow my ASN (?P<allow_my_asn_times>\S+) times"),
    re.compile(r"ASN override is (?P<asn_override>\S+)"),
    re.compile(r"SOO Extcommunity: (?P<soo_extcommunity>\S+)"),
)


def _assign(target: object, match: re.Match[str]) -> None:
    for key, value in match.groupdict().items():
        if value is None or placeholder(value):
            continue
        if key in _INTEGERS and not value.isdecimal():
            raise ValueError(f"Invalid counter: {match[0]}")
        insert(
            cast(dict[str, object], target),
            key,
            int(value) if key in _INTEGERS else value,
            match[0],
        )


def _fields(target: object, line: str, patterns: tuple[re.Pattern[str], ...]) -> bool:
    for pattern in patterns:
        if match := pattern.match(line):
            _assign(target, match)
            return True
    return False


def _family_line(af: AddressFamilyInfo, line: str) -> bool:
    if match := re.fullmatch(r"Inbound soft reconfiguration allowed\((.+)\)", line):
        af["inbound_soft_reconfig"] = True
        af["inbound_soft_reconfig_mode"] = match[1]
    elif match := re.fullmatch(
        r"Default information originate,(?: route-map (\S+),)? default (not )?sent",
        line,
    ):
        insert(cast(dict[str, object], af), "default_information_originate", True, line)
        af["default_sent"] = not match[2]
        if match[1] and not placeholder(match[1]):
            af["default_route_map"] = match[1]
    elif line == "Inherited policy-templates:":
        insert(cast(dict[str, object], af), "policy_templates", {}, line)
    else:
        return _fields(af, line, _AF_FIELDS)
    return True


def _apply_af_version_paths(entry: AddressFamilyInfo, line: str) -> bool:
    """Try to match AF version/path lines. Return True if matched."""
    m = _AF_ACCEPTED_PATHS_RE.match(line)
    if m:
        entry["accepted_paths"] = int(m.group("count"))
        entry["accepted_paths_memory"] = int(m.group("memory"))
        return True

    m = _AF_SENT_PATHS_RE.match(line)
    if m:
        entry["sent_paths"] = int(m.group("count"))
        return True

    return False


def _apply_af_policy_attrs(entry: AddressFamilyInfo, line: str) -> bool:
    """Try to match AF policy/attribute lines. Return True if matched."""
    m = _AF_INBOUND_RM_RE.match(line)
    if m:
        entry["inbound_route_map"] = m.group("name")
        return True

    m = _AF_OUTBOUND_RM_RE.match(line)
    if m:
        entry["outbound_route_map"] = m.group("name")
        return True

    if _AF_INBOUND_SOFT_RE.match(line):
        entry["inbound_soft_reconfig"] = True
        return True

    if _AF_COMMUNITY_RE.match(line):
        entry["community_attr_sent"] = True
        return True

    if _AF_EXT_COMMUNITY_RE.match(line):
        entry["extended_community_attr_sent"] = True
        return True

    m = _AF_MAX_PREFIX_RE.match(line)
    if m:
        entry["max_prefixes"] = int(m.group("max"))
        return True

    m = _AF_MAX_PREFIX_WARN_RE.match(line)
    if m:
        entry["max_prefix_warning_threshold"] = int(m.group("pct"))
        return True

    if _AF_ROUTE_REFLECTOR_RE.match(line):
        entry["route_reflector_client"] = True
        return True

    return False


def _parse_address_families(
    lines: list[str], start_idx: int
) -> dict[str, AddressFamilyInfo]:
    """Parse all address family sections from neighbor lines."""
    afs: dict[str, AddressFamilyInfo] = {}
    current_entry: AddressFamilyInfo | None = None

    for idx in range(start_idx, len(lines)):
        line = lines[idx]

        m = _AF_HEADER_RE.match(line)
        if m:
            current_entry = {}
            insert(afs, m["af"], current_entry, line)
            continue

        if current_entry is None:
            continue
        if "policy_templates" in current_entry and line.expandtabs().startswith("    "):
            if " ".join(line.split()) != "Preference Name":
                if not (policy := _POLICY.fullmatch(line.strip())):
                    raise ValueError(f"Invalid inherited policy: {line}")
                insert(current_entry["policy_templates"], policy[1], policy[2], line)
            continue
        if not _family_line(current_entry, line.strip()):
            if not _apply_af_version_paths(current_entry, line):
                _apply_af_policy_attrs(current_entry, line)

    return afs


def _try_parse_header_fields(line: str, entry: NeighborEntry) -> bool:
    """Try to match identity/state lines. Return True if matched."""
    m = _PEER_TEMPLATE_RE.match(line)
    if m:
        entry["peer_template"] = m.group("template")
        return True

    m = _DESCRIPTION_RE.match(line)
    if m:
        entry["description"] = m.group("desc")
        return True

    m = _BGP_STATE_UP_RE.match(line)
    if m:
        entry["bgp_state"] = m.group("state")
        entry["state_duration"] = m.group("duration")
        return True

    m = _BGP_STATE_DOWN_RE.match(line)
    if m:
        entry["bgp_state"] = m.group("state")
        entry["state_duration"] = m.group("duration")
        if m.group("reason"):
            entry["state_reason"] = m.group("reason")
        return True

    m = _BGP_STATE_SIMPLE_RE.match(line)
    if m and "bgp_state" not in entry:
        entry["bgp_state"] = m.group("state")
        if m.group("reason"):
            entry["state_reason"] = m.group("reason")
        return True

    return False


def _try_parse_transport_fields(line: str, entry: NeighborEntry) -> bool:
    """Try to match transport/interface lines. Return True if matched."""
    m = _UPDATE_SOURCE_RE.match(line)
    if m:
        entry["update_source"] = canonical_interface_name(
            m.group("source"),
            os=OS.CISCO_NXOS,
        )
        return True

    m = _ATTACHED_INTF_RE.match(line)
    if m:
        entry["attached_interface"] = canonical_interface_name(
            m.group("intf"),
            os=OS.CISCO_NXOS,
        )
        return True

    m = _BFD_CONFIGURED_STATE_RE.match(line)
    if m:
        admin = m.group("admin").lower()
        if admin in ("enabled", "disabled"):
            entry["bfd_enabled"] = admin == "enabled"
        entry["bfd_state"] = m.group("state")
        return True

    if _BFD_CONFIGURED_RE.match(line):
        entry["bfd_enabled"] = True
        return True

    return False


def _try_parse_timer_msg_fields(line: str, entry: NeighborEntry) -> bool:
    """Try to match timer/message/connection lines. Return True if matched."""
    m = _LAST_WRITTEN_RE.match(line)
    if m:
        entry["last_written"] = m.group("last_written")
        return True

    return _try_parse_reset_fields(line, entry)


def _try_parse_reset_fields(line: str, entry: NeighborEntry) -> bool:
    """Try to match reset-related lines. Return True if matched."""
    m = _LAST_RESET_US_RE.match(line)
    if m:
        entry["last_reset_by_us"] = m.group("time")
        entry["last_reset_by_us_reason"] = m.group("reason")
        return True

    m = _LAST_RESET_PEER_RE.match(line)
    if m:
        entry["last_reset_by_peer"] = m.group("time")
        entry["last_reset_by_peer_reason"] = m.group("reason")
        return True

    return False


def _parse_connection_info(
    lines: list[str], start_idx: int, entry: NeighborEntry
) -> None:
    """Parse local/foreign host and fd from lines after AF sections."""
    for line in lines[start_idx:]:
        m = _LOCAL_HOST_RE.match(line)
        if m:
            entry["local_host"] = m.group("host")
            entry["local_port"] = int(m.group("port"))
            continue

        m = _FOREIGN_HOST_RE.match(line)
        if m:
            entry["foreign_host"] = m.group("host")
            entry["foreign_port"] = int(m.group("port"))
            continue

        m = _FD_RE.match(line)
        if m:
            entry["fd"] = int(m.group("fd"))


def _build_initial_entry(header_m: re.Match[str]) -> NeighborEntry:
    """Preserve integer AS values for existing callers and retain dotted notation."""
    entry = NeighborEntry(link_type=header_m["link_type"])
    for key in ("remote_as", "local_as"):
        value = header_m[key]
        if value and not placeholder(value):
            cast(dict[str, object], entry)[key] = (
                int(value) if value.isdecimal() else value
            )
    if not placeholder(header_m["peer_index"]):
        entry["peer_index"] = counts(
            ("peer_index",), [header_m["peer_index"]], header_m[0]
        )["peer_index"]
    if header_m["extra"] and not placeholder(header_m["extra"]):
        entry["link_attribute"] = header_m["extra"]
    return entry


def _peer_line(entry: NeighborEntry, line: str) -> bool:
    if line == "Enable logging neighbor events":
        entry["logging_neighbor_events"] = True
    elif line == "No address family configured":
        entry["address_families"] = {}
    else:
        return _fields(entry, " ".join(line.split()), _PEER_FIELDS)
    return True


def _scan_neighbor_lines(
    lines: list[str], entry: NeighborEntry
) -> tuple[int | None, int | None]:
    """Scan neighbor lines for field values and section boundaries.

    Returns (msg_stats_start, af_start) indices.
    """
    msg_stats_start: int | None = None
    af_start: int | None = None

    for idx, line in enumerate(lines[1:], start=1):
        if "Message statistics:" in line:
            msg_stats_start = idx
            continue

        if _AF_HEADER_RE.match(line):
            af_start = idx
            break

        if _peer_line(entry, line.strip()):
            continue
        _try_parse_header_fields(line, entry)
        _try_parse_transport_fields(line, entry)
        _try_parse_timer_msg_fields(line, entry)

    return msg_stats_start, af_start


def _parse_neighbor_block(lines: list[str]) -> tuple[str, NeighborEntry]:
    """Parse a single neighbor block into a NeighborEntry."""
    header_m = _NEIGHBOR_HEADER_RE.match(lines[0])
    if not header_m:
        msg = f"Invalid neighbor header: {lines[0]}"
        raise ValueError(msg)

    entry = _build_initial_entry(header_m)
    msg_stats_start, af_start = _scan_neighbor_lines(lines, entry)

    if msg_stats_start is not None:
        stats = _parse_message_stats(lines, msg_stats_start)
        if stats:
            entry["message_stats"] = stats

    if af_start is not None:
        entry["address_families"] = _parse_address_families(lines, af_start)
    _parse_connection_info(lines, af_start or 1, entry)

    return header_m["neighbor"], entry


def _save(
    result: ShowBgpVrfAllAllNeighborsResult, vrf: str | None, block: list[str]
) -> None:
    address, peer = _parse_neighbor_block(block)
    for index, raw in enumerate(block):
        line = raw.strip()
        if match := _VRF.fullmatch(line):
            vrf = match[1]
            if not placeholder(match[2]):
                insert(cast(dict[str, object], peer), "retry_in", match[2], line)
        if line == "Receive IPv6 next hop encoding Capability for AF:":
            families: list[str] = []
            insert(
                cast(dict[str, object], peer),
                "receive_ipv6_next_hop_encoding",
                families,
                line,
            )
            for row in block[index + 1 :]:
                if not row.startswith("    "):
                    break
                families.extend(re.split(r"\s{2,}", row.strip()))
    if vrf and vrf.lower() != "all":
        neighbors = result.setdefault("vrfs", {}).setdefault(vrf, {})
    else:
        neighbors = result.setdefault("neighbors", {})
    insert(neighbors, address, peer, block[0])


@register(
    OS.CISCO_NXOS,
    NEIGHBOR,
    doc_template="show bgp vrf <vrf> <address-family> neighbors <neighbor>",
)
@register(
    OS.CISCO_NXOS,
    rf"{VRF_FAMILY} neighbors",
    doc_template="show bgp vrf <vrf> <address-family> neighbors",
)
@register(OS.CISCO_NXOS, "show bgp vrf all all neighbors")
class ShowBgpVrfAllAllNeighborsParser(
    BaseParser[
        "ShowBgpVrfAllAllNeighborsResult", "ShowBgpVrfAllAllNeighborsResultWithNulls"
    ]
):
    """Parse BGP neighbor details with or without a VRF heading."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.BGP, ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> ShowBgpVrfAllAllNeighborsResult:
        """Flush each neighbor before switching VRFs or peers."""
        result = ShowBgpVrfAllAllNeighborsResult()
        vrf = None
        block: list[str] = []
        rows = output.strip().splitlines()
        for index, raw in enumerate(rows):
            line = raw.strip()
            if not line or (index == len(rows) - 1 and re.fullmatch(r"\S+#", line)):
                continue
            echo = _VRF_HEADER_RE.fullmatch(line)
            if echo or _NEIGHBOR_HEADER_RE.match(line):
                if block:
                    _save(result, vrf, block)
                block = [] if echo else [line]
                if echo:
                    vrf = echo["vrf"]
            elif block:
                block.append(raw)

        if block:
            _save(result, vrf, block)
        return result
