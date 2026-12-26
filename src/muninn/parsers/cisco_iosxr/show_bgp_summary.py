"""Parser for 'show bgp summary' command on Cisco IOS-XR.

IOS-XR ``show bgp summary`` displays BGP process information followed by a
neighbor table.  The output may be preceded by an optional timestamp line and
may contain one or more Address Family sections within a BGP instance.

Printed address family headings take precedence over the command family.
"""

import re
from collections.abc import Callable
from typing import TYPE_CHECKING, Annotated, Any, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.cisco_iosxr._cli_lines import placeholder
from muninn.patterns import SEPARATOR_DASH_RE
from muninn.registry import register
from muninn.schema import AddressFamily, NeighborAddress, SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_bgp_summary import ShowBgpSummaryResultWithNulls


class NeighborEntry(TypedDict):
    """Schema for a single BGP neighbor in the summary table."""

    spk: NotRequired[int]
    remote_as: str
    msg_rcvd: NotRequired[int]
    msg_sent: NotRequired[int]
    tbl_ver: NotRequired[int]
    in_queue: NotRequired[int]
    out_queue: NotRequired[int]
    up_down: str
    state_pfxrcd: Annotated[
        str, SchemaDoc("BGP session state or number of prefixes received.")
    ]


class ProcessEntry(TypedDict):
    """Schema for a BGP speaker process row."""

    rcv_tbl_ver: int
    brib_rib: int
    label_ver: int
    import_ver: int
    send_tbl_ver: int
    standby_ver: int


class AddressFamilyEntry(TypedDict):
    """Schema for a single address-family section."""

    router_id: str
    local_as: str
    generic_scan_interval: NotRequired[int]
    nsr_enabled: NotRequired[bool]
    table_state: NotRequired[str]
    table_id: NotRequired[str]
    rd_version: NotRequired[int]
    nexthop_route_policy: NotRequired[str]
    dampening: NotRequired[str]
    main_routing_table_version: int
    nsr_initial_initsync_version: NotRequired[str]
    nsr_issu_sync_group_versions: NotRequired[str]
    scan_interval: NotRequired[int]
    operation_mode: NotRequired[str]
    process: NotRequired[ProcessEntry]
    neighbors: NotRequired[dict[NeighborAddress, NeighborEntry]]


class ShowBgpSummaryResult(TypedDict):
    """Schema for 'show bgp summary' parsed output on IOS-XR."""

    address_families: dict[AddressFamily, AddressFamilyEntry]


# ---------------------------------------------------------------------------
# Regex patterns as class attributes (convention: _UPPER_SNAKE)
# ---------------------------------------------------------------------------

# Timestamp line at the top of the output (e.g. "Wed Jul 27 17:18:35.642 CST")
_TIMESTAMP_RE = re.compile(
    r"^(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun)\s+\w+\s+\d+\s+\d+:\d+:\d+", re.I
)

# BGP instance header: "BGP instance 0: 'default'"
_INSTANCE_HEADER_RE = re.compile(r"^BGP instance \d+:\s*'(\S+)'")

# Address Family section header: "Address Family: VPNv4 Unicast"
_ADDRESS_FAMILY_RE = re.compile(r"^Address Family:\s*(.+?)\s*$")

# Router identifier and local AS
_ROUTER_ID_RE = re.compile(r"^BGP router identifier (\S+),\s*local AS number (\S+)")

# Generic scan interval
_GENERIC_SCAN_INTERVAL_RE = re.compile(r"^BGP generic scan interval (\d+) secs")

# Non-stop routing
_NSR_RE = re.compile(r"^Non-stop routing is (enabled|disabled)", re.I)

# Table state
_TABLE_STATE_RE = re.compile(r"^BGP table state:\s*(\S+)")

# Table ID and optional RD version
_TABLE_ID_RE = re.compile(r"^Table ID:\s*(\S+)(?:\s+RD version:\s*(\d+))?")

# Main routing table version
_MAIN_RT_VERSION_RE = re.compile(r"^BGP main routing table version\s+(\d+)")

# NSR Initial initsync version
_NSR_INITSYNC_RE = re.compile(r"^BGP NSR Initial initsync version\s+(.+?)\s*$")

# NSR/ISSU Sync-Group versions
_NSR_ISSU_RE = re.compile(r"^BGP NSR/ISSU Sync-Group versions\s+(.+?)\s*$")

# BGP scan interval
_SCAN_INTERVAL_RE = re.compile(r"^BGP scan interval (\d+) secs")

# Operation mode
_OPERATION_MODE_RE = re.compile(r"^BGP is operating in (\S+) mode", re.I)

# Process/Speaker header line
_PROCESS_HEADER_RE = re.compile(r"^Process\s+RcvTblVer")

# Speaker data line
_SPEAKER_RE = re.compile(r"^Speaker\s+(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s+(\d+)")

# Minimum tokens after the address, including the state or prefix count.
_NEIGHBOR_COLUMNS = 9
_PEER_START_RE = re.compile(r"^(?:\d+\.\d+\.|[\da-fA-F]*:[\da-fA-F]*:)")

# Neighbor table header
_NEIGHBOR_HEADER_RE = re.compile(r"^Neighbor\s+Spk\s+AS\s+MsgRcvd")

# VRF header (for VRF-specific output)
_VRF_HEADER_RE = re.compile(r"^VRF:\s*(\S+)")

# Warning banner lines we want to skip
_WARNING_PREFIX = "Some configured"
_WARNING_CONTINUATION_PREFIXES = (
    "do not have",
    "address family",
    "receiving no routes",
    "Use the ",
)


def _is_noise_line(stripped: str) -> bool:
    """Return True if a stripped line is noise (timestamp, prompt, etc.)."""
    if not stripped:
        return True
    if _TIMESTAMP_RE.match(stripped):
        return True
    if SEPARATOR_DASH_RE.match(stripped):
        return True
    if stripped.endswith("#") or "#show " in stripped.lower():
        return True
    return stripped.startswith("Load for ") or stripped.startswith("Time source ")


def _is_warning_line(stripped: str) -> bool:
    """Return True if a line is part of the eBGP warning banner."""
    if stripped.startswith(_WARNING_PREFIX):
        return True
    return any(stripped.startswith(p) for p in _WARNING_CONTINUATION_PREFIXES)


def _parse_process_line(line: str) -> ProcessEntry | None:
    """Parse a Speaker process data line."""
    m = _SPEAKER_RE.match(line)
    if not m:
        return None
    return {
        "rcv_tbl_ver": int(m.group(1)),
        "brib_rib": int(m.group(2)),
        "label_ver": int(m.group(3)),
        "import_ver": int(m.group(4)),
        "send_tbl_ver": int(m.group(5)),
        "standby_ver": int(m.group(6)),
    }


def _complete_neighbor(
    neighbors: dict[str, NeighborEntry],
    address: str,
    tokens: list[str],
) -> None:
    """Build a NeighborEntry from collected tokens and add to neighbors dict.

    Expected token order (after address):
        Spk, AS, MsgRcvd, MsgSent, TblVer, InQ, OutQ, Up/Down, St/PfxRcd...
    """
    if len(tokens) < _NEIGHBOR_COLUMNS or address in neighbors:
        raise ValueError(" ".join([address, *tokens]))
    entry: NeighborEntry = {
        "remote_as": tokens[1],
        "up_down": tokens[7],
        "state_pfxrcd": " ".join(tokens[8:]),
    }
    # Inactive neighbors can have "--" in place of numeric counters.
    for key, index in (
        ("spk", 0),
        ("msg_rcvd", 2),
        ("msg_sent", 3),
        ("tbl_ver", 4),
        ("in_queue", 5),
        ("out_queue", 6),
    ):
        value = tokens[index]
        if value.isdecimal():
            entry[key] = int(value)
        elif not placeholder(value):
            raise ValueError(" ".join([address, *tokens]))
    neighbors[address] = entry


def _flush_neighbor(
    neighbors: dict[str, NeighborEntry],
    addr: str | None,
    tokens: list[str],
) -> None:
    """Flush a pending neighbor entry if complete."""
    if addr:
        _complete_neighbor(neighbors, addr, tokens)


def _is_section_boundary(stripped: str) -> bool:
    """Return True if a stripped line marks the start of a non-neighbor section."""
    return bool(
        _ADDRESS_FAMILY_RE.match(stripped)
        or _INSTANCE_HEADER_RE.match(stripped)
        or _VRF_HEADER_RE.match(stripped)
        or _PROCESS_HEADER_RE.match(stripped)
    )


def _extract_neighbor_lines(lines: list[str]) -> list[str] | None:
    """Extract only the raw lines belonging to the neighbor table."""
    result: list[str] = []
    in_section = False
    for line in lines:
        stripped = line.strip()
        if _NEIGHBOR_HEADER_RE.match(stripped):
            in_section = True
            continue
        if not in_section:
            continue
        if _is_section_boundary(stripped):
            break
        result.append(line)
    return result if in_section else None


def parse_summary_neighbors(lines: list[str]) -> dict[str, NeighborEntry] | None:
    """Parse neighbor table lines.

    Handles IOS-XR wrapping patterns:
    - Full line: all fields on one line (wide terminal / short addresses)
    - Address wrap: long IPv6 address alone on one line, data on next line(s)

    On wide terminals (``terminal width 0``), IPv6 addresses that would
    normally appear alone on a line are followed by all data fields on the
    same line.  The parser handles both formats uniformly.
    """
    neighbors: dict[str, NeighborEntry] = {}
    current_addr: str | None = None
    current_tokens: list[str] = []

    rows = _extract_neighbor_lines(lines)
    if rows is None:
        return None
    for line in rows:
        stripped = line.strip()
        if not stripped or len(current_tokens) >= _NEIGHBOR_COLUMNS:
            _flush_neighbor(neighbors, current_addr, current_tokens)
            current_addr = None
            current_tokens = []
        if not stripped:
            continue
        # After a complete row, a footer or a new heading is not peer data.
        if neighbors and current_addr is None and not _PEER_START_RE.match(stripped):
            continue

        # Detect if this is a non-indented line (new neighbor) or continuation.
        # Use lstrip("\r") to handle raw SSH captures that may include
        # carriage-return characters before the indentation whitespace.
        leading = line.lstrip("\r")
        if not leading or leading[0] not in (" ", "\t"):
            _flush_neighbor(neighbors, current_addr, current_tokens)
            tokens = stripped.split()
            current_addr = tokens[0]
            current_tokens = tokens[1:]
        else:
            if current_addr is None:
                raise ValueError(stripped)
            current_tokens.extend(stripped.split())

    _flush_neighbor(neighbors, current_addr, current_tokens)
    return neighbors


def _match_router_id(m: re.Match[str], fields: dict[str, Any]) -> None:
    """Store router identifier and local AS from a match."""
    fields["router_id"] = m.group(1)
    fields["local_as"] = m.group(2)


def _match_table_id(m: re.Match[str], fields: dict[str, Any]) -> None:
    """Store table ID and optional RD version from a match."""
    fields["table_id"] = m.group(1)
    if m.group(2) is not None:
        fields["rd_version"] = int(m.group(2))


def _match_nsr(m: re.Match[str], fields: dict[str, Any]) -> None:
    """Store NSR enabled/disabled flag from a match."""
    fields["nsr_enabled"] = m.group(1).lower() == "enabled"


# Table mapping regex patterns to (field_key, value_transform) or a custom handler.
# Each entry is (pattern, handler_or_key, group_index, transform).
# When handler_or_key is callable, it is called with (match, fields).
# Otherwise it is a field name; the captured group is optionally transformed.
_SIMPLE_MATCHERS: list[tuple[re.Pattern[str], str, int, type]] = [
    (
        re.compile(r"BGP table nexthop route policy:\s*(.+)"),
        "nexthop_route_policy",
        1,
        str,
    ),
    (re.compile(r"Dampening (.+)"), "dampening", 1, str),
    (_GENERIC_SCAN_INTERVAL_RE, "generic_scan_interval", 1, int),
    (_TABLE_STATE_RE, "table_state", 1, str),
    (_MAIN_RT_VERSION_RE, "main_routing_table_version", 1, int),
    (_NSR_INITSYNC_RE, "nsr_initial_initsync_version", 1, str),
    (_NSR_ISSU_RE, "nsr_issu_sync_group_versions", 1, str),
    (_SCAN_INTERVAL_RE, "scan_interval", 1, int),
    (_OPERATION_MODE_RE, "operation_mode", 1, str),
]

_CustomHandler = Callable[[re.Match[str], dict[str, Any]], None]

_CUSTOM_MATCHERS: list[tuple[re.Pattern[str], _CustomHandler]] = [
    (_ROUTER_ID_RE, _match_router_id),
    (_TABLE_ID_RE, _match_table_id),
    (_NSR_RE, _match_nsr),
]


def _match_header_line(stripped: str, fields: dict[str, Any]) -> bool:
    """Try to match a single header/metadata line and store results in *fields*.

    Returns True if the line was consumed by a pattern.
    """
    for pattern, handler in _CUSTOM_MATCHERS:
        if m := pattern.match(stripped):
            handler(m, fields)
            return True

    for pattern, key, group, transform in _SIMPLE_MATCHERS:
        if m := pattern.match(stripped):
            if key not in {"nexthop_route_policy", "dampening"} or not placeholder(
                m[group]
            ):
                fields[key] = transform(m.group(group))
            return True

    if _SPEAKER_RE.match(stripped):
        fields["process"] = _parse_process_line(stripped)
        return True

    return False


def _extract_header_fields(lines: list[str]) -> dict[str, Any]:
    """Extract all header/metadata fields from a block of lines."""
    fields: dict[str, Any] = {}
    in_process = False
    for line_raw in lines:
        stripped = line_raw.strip()
        if not stripped or _is_noise_line(stripped) or _is_warning_line(stripped):
            continue
        if _NEIGHBOR_HEADER_RE.match(stripped):
            break
        if _PROCESS_HEADER_RE.match(stripped):
            in_process = True
        elif in_process and (
            "process" in fields or not _SPEAKER_RE.fullmatch(stripped)
        ):
            raise ValueError(stripped)
        else:
            _match_header_line(stripped, fields)
    return fields


def _parse_af_block(lines: list[str]) -> AddressFamilyEntry:
    """Parse a block of lines belonging to a single address-family section.

    Returns a populated AddressFamilyEntry.  Raises ValueError if the
    required router-id / local-AS line is missing.
    """
    fields = _extract_header_fields(lines)

    router_id = fields.get("router_id")
    local_as = fields.get("local_as")
    if router_id is None or local_as is None:
        msg = "Missing BGP router identifier or local AS number"
        raise ValueError(msg)

    main_rt_version = fields.get("main_routing_table_version")
    if main_rt_version is None:
        msg = "Missing BGP main routing table version"
        raise ValueError(msg)

    neighbors = parse_summary_neighbors(lines)

    result: AddressFamilyEntry = {
        "router_id": str(router_id),
        "local_as": str(local_as),
        "main_routing_table_version": int(str(main_rt_version)),
    }
    if neighbors is not None:
        result["neighbors"] = neighbors

    # Add optional fields
    optional_keys = (
        "generic_scan_interval",
        "nsr_enabled",
        "table_state",
        "table_id",
        "rd_version",
        "nexthop_route_policy",
        "dampening",
        "nsr_initial_initsync_version",
        "nsr_issu_sync_group_versions",
        "scan_interval",
        "operation_mode",
        "process",
    )
    for key in optional_keys:
        if key in fields:
            result[key] = fields[key]

    return result


def split_af_sections(
    lines: list[str],
    command_family: str,
) -> list[tuple[str, list[str]]]:
    """Use the command family only when the output has no family headings."""
    sections: list[tuple[str, list[str]]] = []
    current_af: str | None = None
    current_lines: list[str] = []
    has_af_header = False

    for line in lines:
        stripped = line.strip()
        m = _ADDRESS_FAMILY_RE.match(stripped)
        if m:
            has_af_header = True
            if current_af is not None:
                sections.append((current_af, current_lines))
            current_af = m.group(1)
            current_lines = []
        else:
            current_lines.append(line)

    if has_af_header and current_af is not None:
        sections.append((current_af, current_lines))
    elif not has_af_header:
        sections.append((command_family, lines))

    return sections


class BgpSummaryMixin:
    """Parse IOS-XR summary tables with or without address family headings."""

    command_family: ClassVar[str]
    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.BGP, ParserTag.ROUTING})

    # Compiled regex patterns as class attributes
    _ROUTER_ID_RE = _ROUTER_ID_RE
    _NEIGHBOR_HEADER_RE = _NEIGHBOR_HEADER_RE
    _ADDRESS_FAMILY_RE = _ADDRESS_FAMILY_RE
    _INSTANCE_HEADER_RE = _INSTANCE_HEADER_RE

    @classmethod
    def parse(cls, output: str) -> ShowBgpSummaryResult:
        """Parse 'show bgp summary' output on Cisco IOS-XR.

        Args:
            output: Raw CLI output from the command.

        Returns:
            Parsed BGP summary information.

        Raises:
            ValueError: If required fields cannot be parsed from the output.
        """
        raw_lines = output.splitlines()

        # Strip leading noise (timestamp, prompt, instance header, separators)
        cleaned: list[str] = []
        for line in raw_lines:
            stripped = line.strip()
            if _is_noise_line(stripped):
                # Keep blank lines as section separators
                if not stripped:
                    cleaned.append(line)
                continue
            if _INSTANCE_HEADER_RE.match(stripped):
                continue
            cleaned.append(line)

        af_sections = split_af_sections(cleaned, cls.command_family)

        if not af_sections:
            msg = "No BGP summary data found in output"
            raise ValueError(msg)

        address_families: dict[str, AddressFamilyEntry] = {}
        for af_name, section_lines in af_sections:
            if af_name in address_families:
                raise ValueError(f"Duplicate Address Family: {af_name}")
            af_entry = _parse_af_block(section_lines)
            address_families[af_name] = af_entry

        return {"address_families": address_families}


@register(OS.CISCO_IOSXR, "show ip bgp summary")
@register(OS.CISCO_IOSXR, "show bgp ipv4 unicast summary")
@register(OS.CISCO_IOSXR, "show bgp summary")
class ShowBgpSummaryParser(
    BgpSummaryMixin, BaseParser["ShowBgpSummaryResult", "ShowBgpSummaryResultWithNulls"]
):
    """Parse 'show bgp summary' on Cisco IOS-XR."""

    command_family = "IPv4 Unicast"


@register(OS.CISCO_IOSXR, "show bgp ipv4 labeled-unicast summary")
class ShowBgpIpv4LabeledUnicastSummaryParser(
    BgpSummaryMixin, BaseParser["ShowBgpSummaryResult", "ShowBgpSummaryResultWithNulls"]
):
    """Parse 'show bgp ipv4 labeled-unicast summary' on Cisco IOS-XR."""

    command_family = "IPv4 Labeled-unicast"


@register(OS.CISCO_IOSXR, "show bgp l2vpn vpws summary")
class ShowBgpL2vpnVpwsSummaryParser(
    BgpSummaryMixin, BaseParser["ShowBgpSummaryResult", "ShowBgpSummaryResultWithNulls"]
):
    """Parse 'show bgp l2vpn vpws summary' on Cisco IOS-XR."""

    command_family = "L2VPN VPWS"


@register(OS.CISCO_IOSXR, "show bgp l2vpn vpls summary")
class ShowBgpL2vpnVplsSummaryParser(
    BgpSummaryMixin, BaseParser["ShowBgpSummaryResult", "ShowBgpSummaryResultWithNulls"]
):
    """Parse 'show bgp l2vpn vpls summary' on Cisco IOS-XR."""

    command_family = "L2VPN VPLS"
