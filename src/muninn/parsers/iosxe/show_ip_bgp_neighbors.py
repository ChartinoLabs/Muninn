"""Parser for 'show ip bgp neighbors' command on IOS-XE."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import AddressFamily, NeighborAddress
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ip_bgp_neighbors import (
        ShowIpBgpNeighborsResultWithNulls,
    )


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


class AddressFamilyInfo(TypedDict):
    """Schema for per-address-family information."""

    table_version: NotRequired[int]
    neighbor_version: NotRequired[int]
    peer_group: NotRequired[str]
    inbound_soft_reconfig: NotRequired[bool]
    community_attr_sent: NotRequired[bool]
    prefix_activity: NotRequired[PrefixActivity]


class NeighborSession(TypedDict):
    """Schema for a BGP neighbor without its VRF."""

    remote_as: str
    local_as: NotRequired[str]
    link_type: str
    description: NotRequired[str]
    peer_group: NotRequired[str]
    bgp_version: NotRequired[int]
    router_id: NotRequired[str]
    bgp_state: NotRequired[str]
    state_duration: NotRequired[str]
    hold_time: NotRequired[int]
    keepalive_interval: NotRequired[int]
    last_read: NotRequired[str]
    last_write: NotRequired[str]
    message_stats: NotRequired[MessageStats]
    connections_established: NotRequired[int]
    connections_dropped: NotRequired[int]
    last_reset: NotRequired[str]
    address_families: NotRequired[dict[AddressFamily, AddressFamilyInfo]]
    local_host: NotRequired[str]
    local_port: NotRequired[int]
    foreign_host: NotRequired[str]
    foreign_port: NotRequired[int]


class NeighborEntry(NeighborSession):
    """Schema for a single BGP neighbor."""

    vrf: NotRequired[str]


class ShowIpBgpNeighborsResult(TypedDict):
    """Schema for 'show ip bgp neighbors' parsed output on IOS-XE."""

    neighbors: dict[NeighborAddress, NeighborEntry]


# --- Compiled regex patterns ---

# Looser than the full header, so a header we can't read raises an error instead
# of adding its lines to the previous neighbor.
_NEIGHBOR_START_RE = re.compile(r"^BGP neighbor is (?P<neighbor>[^\s,]+)")

_NEIGHBOR_HEADER_RE = re.compile(
    r"^BGP neighbor is (?P<neighbor>\S+),\s+"
    r"(?:vrf (?P<vrf>\S+),\s+)?"
    r"remote AS (?P<remote_as>\d+(?:\.\d+)?),\s+"
    r"(?:local AS (?P<local_as>\d+(?:\.\d+)?)(?:\s+[^,]+)?,\s+)?"
    r"(?P<link_type>\S+) link"
)

_PEER_GROUP_RE = re.compile(
    r"^\s*Member of peer-group (?P<group>\S+) for session parameters"
)

_DESCRIPTION_RE = re.compile(r"^\s*Description:\s+(?P<desc>.+)$")

_BGP_VERSION_RE = re.compile(
    r"^\s+BGP version (?P<version>\d+),\s+"
    r"remote router ID (?P<router_id>\S+)"
)

_BGP_STATE_UP_RE = re.compile(
    r"^\s+BGP state = (?P<state>\S+),\s+up for (?P<duration>\S+)"
)

_BGP_STATE_DOWN_RE = re.compile(
    r"^\s+BGP state = (?P<state>\S+),"
    r"\s+down for (?P<duration>\S+)"
)

_BGP_STATE_SIMPLE_RE = re.compile(r"^\s+BGP state = (?P<state>\S+)")

_LAST_READ_RE = re.compile(
    r"^\s+Last read (?P<last_read>\S+),\s+"
    r"last write (?P<last_write>\S+),\s+"
    r"hold time is (?P<hold_time>\d+),\s+"
    r"keepalive interval is (?P<keepalive>\d+) seconds"
)

_CONNECTIONS_RE = re.compile(
    r"^\s+Connections established (?P<established>\d+);\s+"
    r"dropped (?P<dropped>\d+)"
)

_LAST_RESET_RE = re.compile(r"^\s+Last reset (?P<reset>.+)$")

_MSG_STAT_RE = re.compile(r"^\s+(?P<label>[\w ]+?):\s+(?P<sent>\d+)\s+(?P<rcvd>\d+)")

# Indented within a neighbor. Unindented, it is a heading for the neighbors below.
_AF_HEADER_RE = re.compile(r"^\s+For address family:\s+(?P<af>.+?)\s*$")

_AF_TABLE_VERSION_RE = re.compile(
    r"^\s+BGP table version (?P<table_ver>\d+),\s+"
    r"neighbor version (?P<nbr_ver>\d+)"
)

_AF_PEER_GROUP_RE = re.compile(r"^\s+(?P<group>\S+) peer-group member")

_AF_INBOUND_SOFT_RE = re.compile(r"^\s+Inbound soft reconfiguration allowed")

_AF_COMMUNITY_RE = re.compile(r"^\s+Community attribute sent to this neighbor")

_PREFIX_ROW_RE = re.compile(r"^\s+(?P<label>[\w ]+?):\s+(?P<sent>\S+)\s+(?P<rcvd>\S+)")

_LOCAL_HOST_RE = re.compile(
    r"^Local host:\s+(?P<host>\S+),\s+Local port:\s+(?P<port>\d+)"
)

_FOREIGN_HOST_RE = re.compile(
    r"^Foreign host:\s+(?P<host>\S+),\s+Foreign port:\s+(?P<port>\d+)"
)


def _split_neighbor_blocks(
    output: str,
) -> list[tuple[str, list[str]]]:
    """Split output into per-neighbor blocks.

    Returns list of (neighbor_ip, lines) tuples.
    """
    blocks: list[tuple[str, list[str]]] = []
    current_ip: str | None = None
    current_lines: list[str] = []

    for line in output.splitlines():
        m = _NEIGHBOR_START_RE.match(line)
        if m:
            if current_ip is not None:
                blocks.append((current_ip, current_lines))
            current_ip = m.group("neighbor")
            current_lines = [line]
        else:
            current_lines.append(line)

    if current_ip is not None:
        blocks.append((current_ip, current_lines))

    return blocks


_MESSAGE_LABELS = {
    "Opens": "opens",
    "Notifications": "notifications",
    "Updates": "updates",
    "Keepalives": "keepalives",
    "Route Refresh": "route_refresh",
    "Total": "total",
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
            stats[f"{field}_sent"] = int(m.group("sent"))
            stats[f"{field}_rcvd"] = int(m.group("rcvd"))
        idx += 1

    return cast(MessageStats, stats)


# Sent and received fields of each row. The last two only count received prefixes.
_PREFIX_LABELS = {
    "Prefixes Current": ("prefixes_current_sent", "prefixes_current_rcvd"),
    "Prefixes Total": ("prefixes_total_sent", "prefixes_total_rcvd"),
    "Implicit Withdraw": ("implicit_withdraw_sent", "implicit_withdraw_rcvd"),
    "Explicit Withdraw": ("explicit_withdraw_sent", "explicit_withdraw_rcvd"),
    "Used as bestpath": (None, "used_as_bestpath"),
    "Used as multipath": (None, "used_as_multipath"),
}


def _parse_prefix_activity(
    lines: list[str], start_idx: int
) -> tuple[PrefixActivity | None, int]:
    """Parse prefix activity table. Returns (activity, next_idx)."""
    idx = start_idx
    activity: dict[str, int] = {}

    # Find "Sent  Rcvd" header
    while idx < len(lines):
        stripped = lines[idx].strip()
        if stripped.startswith("Prefix activity:"):
            idx += 1
            break
        # Stop if we hit something that isn't part of prefix section
        if _AF_HEADER_RE.match(lines[idx]) or _NEIGHBOR_HEADER_RE.match(lines[idx]):
            return None, idx
        idx += 1
    else:
        return None, idx

    # Parse rows
    while idx < len(lines):
        m = _PREFIX_ROW_RE.match(lines[idx])
        if not m:
            break
        sent, rcvd = _PREFIX_LABELS.get(m.group("label").strip(), (None, None))
        # Unused columns hold "----" or "n/a".
        if sent and m.group("sent").isdigit():
            activity[sent] = int(m.group("sent"))
        if rcvd and m.group("rcvd").isdigit():
            activity[rcvd] = int(m.group("rcvd"))
        idx += 1

    return (cast(PrefixActivity, activity) if activity else None), idx


def _apply_af_line(entry: AddressFamilyInfo, line: str) -> bool:
    """Try to match an AF-level line. Return True if matched."""
    m = _AF_TABLE_VERSION_RE.match(line)
    if m:
        entry["table_version"] = int(m.group("table_ver"))
        entry["neighbor_version"] = int(m.group("nbr_ver").split("/")[0])
        return True

    m = _AF_PEER_GROUP_RE.match(line)
    if m:
        entry["peer_group"] = m.group("group")
        return True

    if _AF_INBOUND_SOFT_RE.match(line):
        entry["inbound_soft_reconfig"] = True
        return True

    if _AF_COMMUNITY_RE.match(line):
        entry["community_attr_sent"] = True
        return True

    return False


def _is_prefix_header(line: str) -> bool:
    """Check if a line is the Sent/Rcvd header before prefix activity."""
    stripped = line.strip()
    return stripped.startswith("Sent") and "Rcvd" in stripped


def _process_af_line(
    current_entry: AddressFamilyInfo | None,
    lines: list[str],
    idx: int,
) -> int:
    """Process a single AF line. Returns next index to process."""
    if current_entry is None:
        return idx + 1

    line = lines[idx]
    if _apply_af_line(current_entry, line):
        return idx + 1

    if _is_prefix_header(line):
        activity, next_idx = _parse_prefix_activity(lines, idx - 1)
        if activity is not None:
            current_entry["prefix_activity"] = activity
        return next_idx

    return idx + 1


def _parse_address_families(
    lines: list[str], start_idx: int
) -> dict[str, AddressFamilyInfo]:
    """Parse all address family sections from neighbor lines."""
    afs: dict[str, AddressFamilyInfo] = {}
    current_af: str | None = None
    current_entry: AddressFamilyInfo | None = None
    idx = start_idx

    while idx < len(lines):
        m = _AF_HEADER_RE.match(lines[idx])
        if m:
            if current_af is not None and current_entry is not None:
                afs[current_af] = current_entry
            current_af = m.group("af")
            current_entry = {}
            idx += 1
        else:
            idx = _process_af_line(current_entry, lines, idx)

    # Flush last AF
    if current_af is not None and current_entry is not None:
        afs[current_af] = current_entry

    return afs


def _try_parse_header_fields(line: str, entry: NeighborEntry) -> bool:
    """Try to match identity/state lines. Return True if matched."""
    m = _PEER_GROUP_RE.match(line)
    if m:
        entry["peer_group"] = m.group("group")
        return True

    m = _DESCRIPTION_RE.match(line)
    if m:
        entry["description"] = m.group("desc")
        return True

    m = _BGP_VERSION_RE.match(line)
    if m:
        entry["bgp_version"] = int(m.group("version"))
        entry["router_id"] = m.group("router_id")
        return True

    return _try_parse_state_line(line, entry)


def _try_parse_state_line(line: str, entry: NeighborEntry) -> bool:
    """Try to match BGP state lines. Return True if matched."""
    m = _BGP_STATE_UP_RE.match(line)
    if m:
        entry["bgp_state"] = m.group("state")
        entry["state_duration"] = m.group("duration")
        return True

    m = _BGP_STATE_DOWN_RE.match(line)
    if m:
        entry["bgp_state"] = m.group("state")
        entry["state_duration"] = m.group("duration")
        return True

    m = _BGP_STATE_SIMPLE_RE.match(line)
    if m and "bgp_state" not in entry:
        entry["bgp_state"] = m.group("state")
        return True

    return False


def _try_parse_timer_fields(line: str, entry: NeighborEntry) -> bool:
    """Try to match timer/connection lines. Return True if matched."""
    m = _LAST_READ_RE.match(line)
    if m:
        entry["last_read"] = m.group("last_read")
        entry["last_write"] = m.group("last_write")
        entry["hold_time"] = int(m.group("hold_time"))
        entry["keepalive_interval"] = int(m.group("keepalive"))
        return True

    m = _CONNECTIONS_RE.match(line)
    if m:
        entry["connections_established"] = int(m.group("established"))
        entry["connections_dropped"] = int(m.group("dropped"))
        return True

    m = _LAST_RESET_RE.match(line)
    if m:
        reset_val = m.group("reset").strip()
        if reset_val != "never":
            entry["last_reset"] = reset_val
        return True

    return False


def _try_parse_connection_line(line: str, entry: NeighborEntry) -> bool:
    """Try to match local/foreign host lines. Return True if matched."""
    m = _LOCAL_HOST_RE.match(line)
    if m:
        entry["local_host"] = m.group("host")
        entry["local_port"] = int(m.group("port"))
        return True

    m = _FOREIGN_HOST_RE.match(line)
    if m:
        entry["foreign_host"] = m.group("host")
        entry["foreign_port"] = int(m.group("port"))
        return True

    return False


def _build_initial_entry(header_m: re.Match[str]) -> NeighborEntry:
    """Build an initial NeighborEntry from a parsed header match."""
    entry: NeighborEntry = {
        "remote_as": header_m.group("remote_as"),
        "link_type": header_m.group("link_type"),
    }
    vrf = header_m.group("vrf")
    if vrf:
        entry["vrf"] = vrf
    local_as = header_m.group("local_as")
    if local_as:
        entry["local_as"] = local_as
    return entry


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

        _try_parse_header_fields(line, entry)
        _try_parse_timer_fields(line, entry)

    return msg_stats_start, af_start


def _parse_post_af_lines(lines: list[str], af_start: int, entry: NeighborEntry) -> None:
    """Parse connection info and other post-AF-section lines."""
    for line in lines[af_start:]:
        _try_parse_timer_fields(line, entry)
        _try_parse_connection_line(line, entry)


def _parse_neighbor_block(lines: list[str]) -> NeighborEntry:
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
        _parse_post_af_lines(lines, af_start, entry)

    return entry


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
        blocks = _split_neighbor_blocks(output)
        neighbors: dict[str, NeighborEntry] = {}

        for neighbor_ip, block_lines in blocks:
            neighbors[neighbor_ip] = _parse_neighbor_block(block_lines)

        return {"neighbors": neighbors}
