"""Parser for 'show track' command on IOS-XE."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._routing import NUMBER, add, blocks, interface, lines, present
from muninn.patterns import INTERFACE_NAME_RE
from muninn.registry import register
from muninn.schema import InterfaceName, SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_track import ShowTrackResultWithNulls

ProtocolName = Annotated[str, SchemaDoc("Tracking protocol, such as `HSRP` or `VRRP`.")]
GroupNumber = Annotated[
    str, SchemaDoc("Group number of the protocol tracking the object.")
]
TrackId = Annotated[str, SchemaDoc("Tracked object number.")]


class DelayedInfo(TypedDict):
    """Schema for delayed state information."""

    delayed_state: str
    secs_remaining: NotRequired[int]
    connection_state: NotRequired[str]


class TrackedByEntry(TypedDict):
    """Schema for a single tracked-by entry."""

    name: str
    interface: NotRequired[str]
    group_id: NotRequired[int]


class TrackEntry(TypedDict):
    """Schema for a single track entry."""

    track_type: NotRequired[str]
    state: NotRequired[str]
    change_count: NotRequired[int]
    last_change: NotRequired[str]
    object_name: NotRequired[str]
    address: NotRequired[str]
    mask: NotRequired[str]
    parameter: NotRequired[str]
    state_description: NotRequired[str]
    delayed: NotRequired[DelayedInfo]
    delay_up_secs: NotRequired[int]
    delay_down_secs: NotRequired[int]
    vrf: NotRequired[str]
    first_hop_interface: NotRequired[str]
    tracked_by_route_maps: NotRequired[list[str]]
    first_hop_interface_state: NotRequired[str]
    prev_first_hop_interface: NotRequired[str]
    threshold_down: NotRequired[int]
    threshold_up: NotRequired[int]
    latest_op_return_code: NotRequired[str]
    latest_rtt_ms: NotRequired[int]
    tracked_by: NotRequired[
        dict[ProtocolName, dict[GroupNumber, dict[InterfaceName, TrackedByEntry]]]
    ]


class ShowTrackResult(TypedDict):
    """Schema for 'show track' parsed output."""

    tracks: dict[TrackId, TrackEntry]


# --- Compiled regex patterns ---

_TRACK_HEADER = re.compile(r"^Track\s+(?P<track_id>\d+)\s*$")

_INTERFACE_LINE = re.compile(r"^Interface\s+(?P<name>\S+)\s+(?P<parameter>.+)$")

_IP_ROUTE_LINE = re.compile(
    r"^IP\s+route\s+(?P<address>[\d.]+)\s+(?P<mask>[\d.]+)\s+(?P<parameter>.+)$"
)

_IPV6_ROUTE_LINE = re.compile(
    r"IPv6 route (?P<address>[\da-fA-F:]+/\d+) (?P<parameter>.+)"
)

_IP_SLA_LINE = re.compile(r"^IP\s+SLA\s+(?P<sla_id>\d+)\s+(?P<parameter>.+)$")

_STATE_LINE = re.compile(
    r"^(?P<parameter>[\w ]+?)\s+is\s+(?P<state>Up|Down)"
    r"(?:\s+\((?P<state_description>[^)]+)\)"
    r"(?:,\s*delayed\s+(?P<delayed_state>Up|Down)"
    r"\s+\((?P<secs_remaining>\d+)\s+sec\s+remaining\)"
    r"(?:\s+\((?P<connection_state>\w+)\))?)?)?"
)

_ROUTE_STATE_LINE = re.compile(
    r"^(?P<parameter>[\w ]+?)\s+is\s+(?P<state>[^,(]+?)"
    r"(?:\s+\((?P<state_description>[^)]+)\)"
    r"(?:,\s*delayed\s+(?P<delayed_state>\S+)"
    r"\s+\((?P<secs_remaining>\d+)\s+sec\s+remaining\)"
    r"(?:\s+\((?P<connection_state>\w+)\))?)?)?"
)

_CHANGE_LINE = re.compile(
    rf"^(?P<change_count>{NUMBER})\s+changes?,\s+last\s+change\s+(?P<last_change>\S+)$"
)

_DELAY_LINE = re.compile(
    r"^Delay\s+up\s+(?P<delay_up>\d+)\s+secs?,\s*down\s+(?P<delay_down>\d+)\s+secs?$"
)

_VRF_LINE = re.compile(r'VPN Routing/Forwarding table "([^"]+)"')

_FIRST_HOP_LINE = re.compile(
    r"^First-hop\s+interface\s+is\s+(?P<state>\S+)"
    r"(?:\s+\(was\s+(?P<prev_interface>\S+)\))?$"
)

_THRESHOLD_LINE = re.compile(
    rf"^Metric\s+threshold\s+down\s+(?P<down>{NUMBER})\s+up\s+(?P<up>{NUMBER})$"
)

_TRACKED_BY_ENTRY = re.compile(
    r"^(?P<name>[A-Za-z]{3,4})\s+(?P<interface>\S+)\s+(?P<group_id>\d+)$"
)

_RETURN_CODE_LINE = re.compile(r"^Latest\s+operation\s+return\s+code:\s+(?P<code>\w+)$")

_RTT_LINE = re.compile(r"^Latest\s+RTT\s+\(?millisecs\)?\s+(?P<rtt>\d+)$")


def _parse_type_line(line: str, entry: TrackEntry) -> bool:
    """Parse a track type line (Interface, IP route, IP SLA).

    Returns True if the line matched a type pattern.
    """
    match = _INTERFACE_LINE.match(line)
    if match:
        entry["track_type"] = "Interface"
        entry["object_name"] = canonical_interface_name(
            match.group("name"), os=OS.CISCO_IOSXE
        )
        entry["parameter"] = match.group("parameter")
        return True

    match = _IP_ROUTE_LINE.match(line)
    if match:
        entry["track_type"] = "IP route"
        entry["address"] = match.group("address")
        entry["mask"] = match.group("mask")
        entry["parameter"] = match.group("parameter")
        return True

    match = _IP_SLA_LINE.match(line)
    if match:
        entry["track_type"] = "IP SLA"
        entry["object_name"] = match.group("sla_id")
        entry["parameter"] = match.group("parameter")
        return True

    return False


def _parse_state_line(line: str, entry: TrackEntry, *, route: bool = False) -> bool:
    """Parse a state line. Returns True if the line matched."""
    match = _ROUTE_STATE_LINE.fullmatch(line) if route else _STATE_LINE.match(line)
    if not match:
        return False

    if present(match["state"]):
        entry["state"] = match["state"]

    if match["state_description"] and (
        not route or present(match["state_description"])
    ):
        entry["state_description"] = match.group("state_description")

    if match.group("delayed_state"):
        delayed: DelayedInfo = {"delayed_state": match.group("delayed_state")}
        if match.group("secs_remaining"):
            delayed["secs_remaining"] = int(match.group("secs_remaining"))
        if match.group("connection_state"):
            delayed["connection_state"] = match.group("connection_state")
        entry["delayed"] = delayed

    return True


def _first_hop(match: re.Match[str], entry: TrackEntry, *, route: bool) -> None:
    if route and INTERFACE_NAME_RE.fullmatch(match["state"]):
        entry["first_hop_interface"] = interface(match["state"])
    elif not route or match["state"] == "unknown" or present(match["state"]):
        # "unknown" is an explicit resolution state in show track.
        entry["first_hop_interface_state"] = match["state"]
    if match.group("prev_interface"):
        entry["prev_first_hop_interface"] = canonical_interface_name(
            match.group("prev_interface"), os=OS.CISCO_IOSXE
        )


def _threshold(match: re.Match[str], entry: TrackEntry) -> None:
    if present(match["down"]):
        entry["threshold_down"] = int(match["down"])
    if present(match["up"]):
        entry["threshold_up"] = int(match["up"])


def _parse_detail_line(line: str, entry: TrackEntry, *, route: bool = False) -> bool:
    """Parse detail lines (change, delay, threshold, etc.).

    Returns True if the line matched a known detail pattern.
    """
    match = _CHANGE_LINE.match(line)
    if match and (route or match["change_count"].isdecimal()):
        if present(match["change_count"]):
            entry["change_count"] = int(match["change_count"])
        if not route or present(match["last_change"]):
            entry["last_change"] = match["last_change"]
        return True

    match = _DELAY_LINE.match(line)
    if match:
        entry["delay_up_secs"] = int(match.group("delay_up"))
        entry["delay_down_secs"] = int(match.group("delay_down"))
        return True

    if (match := _FIRST_HOP_LINE.match(line)) and (
        route or re.fullmatch(r"\w+", match["state"])
    ):
        _first_hop(match, entry, route=route)
        return True

    if (match := _THRESHOLD_LINE.match(line)) and (
        route or (match["down"].isdecimal() and match["up"].isdecimal())
    ):
        _threshold(match, entry)
        return True

    match = _RETURN_CODE_LINE.match(line)
    if match:
        entry["latest_op_return_code"] = match.group("code")
        return True

    match = _RTT_LINE.match(line)
    if match:
        entry["latest_rtt_ms"] = int(match.group("rtt"))
        return True

    return False


def _parse_tracked_by_line(
    line: str, entry: TrackEntry, *, route: bool = False
) -> bool:
    """Parse a tracked-by entry line. Returns True if matched."""
    if match := re.fullmatch(r"Route Map (\S+)", line):
        if route or present(match[1]):
            entry.setdefault("tracked_by_route_maps", []).append(match[1])
        return True
    match = _TRACKED_BY_ENTRY.match(line)
    if not match:
        return False

    name = match.group("name")
    interface = canonical_interface_name(match.group("interface"), os=OS.CISCO_IOSXE)
    group_id = int(match.group("group_id"))
    tracked_entry: TrackedByEntry = {
        "name": name,
        "interface": interface,
        "group_id": group_id,
    }

    tracked_by = entry.setdefault("tracked_by", {})
    by_group = tracked_by.setdefault(name, {})
    by_intf = by_group.setdefault(str(group_id), {})
    if route:
        add(by_intf, interface, tracked_entry, line)
    else:
        by_intf[interface] = tracked_entry
    return True


def _route_entry_line(line: str, entry: TrackEntry, in_tracked_by: bool) -> bool:
    """Dispatch a single line to the appropriate entry-level parser.

    Returns the updated ``in_tracked_by`` flag.
    """
    if line == "Tracked by:":
        return True

    if in_tracked_by and _parse_tracked_by_line(line, entry, route=True):
        return True

    fields = TrackEntry()
    if match := _VRF_LINE.fullmatch(line):
        fields["vrf"] = match[1]
    elif match := _IPV6_ROUTE_LINE.fullmatch(line):
        fields["track_type"] = "IPv6 route"
        fields["address"] = match["address"]
        fields["parameter"] = match["parameter"]
    elif not (
        _parse_type_line(line, fields)
        or _parse_detail_line(line, fields, route=True)
        or _parse_state_line(line, fields, route=True)
    ):
        raise ValueError(f"Invalid track detail: {line}")
    if fields.keys() & entry.keys():
        raise ValueError(f"Duplicate track detail: {line}")
    entry.update(fields)
    return False


@register(
    OS.CISCO_IOSXE,
    r"show track (?P<address_family>ip|ipv6) route",
    doc_template="show track <address-family> route",
)
class ShowTrackRouteParser(BaseParser[ShowTrackResult, "ShowTrackResultWithNulls"]):
    """Validate route-only reports without tightening unfiltered show track."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.TRACKING})

    @classmethod
    def parse(cls, output: str) -> ShowTrackResult:
        """Use the show track fields with strict route block boundaries."""
        tracks: dict[str, TrackEntry] = {}
        for header, rows in blocks(lines(output), _TRACK_HEADER):
            entry = TrackEntry()
            tracked_by = False
            for row in rows:
                tracked_by = _route_entry_line(row, entry, tracked_by)
            if entry.get("track_type") not in {"IP route", "IPv6 route"}:
                raise ValueError(f"Missing route under {header[0]}: {rows}")
            add(tracks, header[1], entry, header[0])
        return {"tracks": tracks}


def _dynamic_maps(entry: TrackEntry, rows: list[str]) -> None:
    """Only route map names follow the dynamic tracking client heading."""
    for line in rows:
        match = re.fullmatch(r"Route Map ((?i:not set)|\S+)", line)
        if not match or match[1] in entry.get("tracked_by_route_maps", []):
            raise ValueError(f"Invalid or duplicate route map: {line}")
        if present(match[1]):
            entry.setdefault("tracked_by_route_maps", []).append(match[1])


def _dynamic_details(entry: TrackEntry, rows: list[str]) -> None:
    """Detect repeated details even when one occurrence contains placeholders."""
    seen: set[str] = set()
    for index, line in enumerate(rows):
        if line == "Tracked by:":
            _dynamic_maps(entry, rows[index + 1 :])
            return
        if re.match(r"State\s+is\s+", line):
            field = "state"
            detail = line
        else:
            # The shared change reader expects a single token for the time.
            detail = re.sub(r"(?i)(?<=last change )not set$", "-", line)
            if not _CHANGE_LINE.fullmatch(detail):
                raise ValueError(f"Invalid dynamic track detail: {line}")
            field = "changes"
        if field in seen:
            raise ValueError(f"Duplicate dynamic track detail: {line}")
        seen.add(field)
        _route_entry_line(detail, entry, in_tracked_by=False)


@register(OS.CISCO_IOSXE, "show track dynamic")
class ShowTrackDynamicParser(BaseParser[ShowTrackResult, "ShowTrackResultWithNulls"]):
    """Parse dynamic objects with a standalone track type."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.TRACKING})

    @classmethod
    def parse(cls, output: str) -> ShowTrackResult:
        """Read the type and optional state, changes, and route map references."""
        tracks: dict[str, TrackEntry] = {}
        for header, rows in blocks(lines(output), _TRACK_HEADER):
            if not rows:
                raise ValueError(f"Missing dynamic details under {header[0]}")
            entry = TrackEntry()
            if re.fullmatch(r"(?i:not set)|\S+", rows[0]):
                track_type = rows.pop(0)
                if present(track_type):
                    entry["track_type"] = track_type
            _dynamic_details(entry, rows)
            add(tracks, header[1], entry, header[0])
        return {"tracks": tracks}


def _parse_entry_line(line: str, entry: TrackEntry, in_tracked_by: bool) -> bool:
    """Dispatch a single line to the appropriate entry-level parser.

    Returns the updated ``in_tracked_by`` flag.
    """
    if line == "Tracked by:":
        return True

    if in_tracked_by:
        if _parse_tracked_by_line(line, entry):
            return True
        # Fall through — line doesn't belong to tracked-by section

    if (match := _VRF_LINE.fullmatch(line)) and present(match[1]):
        entry["vrf"] = match[1]
        return False

    if _parse_type_line(line, entry):
        return False

    if _parse_state_line(line, entry):
        return False

    _parse_detail_line(line, entry)
    return False


@register(
    OS.CISCO_IOSXE,
    r"show track (?P<track_id>\d+)",
    doc_template="show track <track-id>",
)
@register(OS.CISCO_IOSXE, "show track")
class ShowTrackParser(BaseParser[ShowTrackResult, "ShowTrackResultWithNulls"]):
    """Parser for 'show track' command.

    Example output:
        Track 1
          Interface GigabitEthernet3.420 line-protocol
          Line protocol is Up
            1 change, last change 00:00:27
    """

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.TRACKING})

    @classmethod
    def parse(cls, output: str) -> ShowTrackResult:
        """Parse 'show track' output.

        Args:
            output: Raw CLI output from 'show track' command.

        Returns:
            Parsed data.

        Raises:
            ValueError: If the output cannot be parsed.
        """
        tracks: dict[str, TrackEntry] = {}
        current_entry: TrackEntry | None = None
        in_tracked_by = False

        for line in output.splitlines():
            line = line.strip()
            if not line:
                continue

            # Check for new track header
            match = _TRACK_HEADER.match(line)
            if match:
                track_id = match.group("track_id")
                current_entry = TrackEntry()
                tracks[track_id] = current_entry
                in_tracked_by = False
                continue

            if current_entry is None:
                continue

            in_tracked_by = _parse_entry_line(line, current_entry, in_tracked_by)

        if not tracks:
            msg = "No track entries found in output"
            raise ValueError(msg)

        return ShowTrackResult(tracks=tracks)
