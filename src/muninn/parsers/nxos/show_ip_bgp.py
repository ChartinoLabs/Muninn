"""Parser for 'show ip bgp' and 'show bgp vrf all all' on NX-OS."""

import re
from collections.abc import Iterator
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.nxos._bgp import TABLE_VERSION, VRF_FAMILY, table_header
from muninn.parsers.nxos._cli import insert, placeholder
from muninn.registry import register
from muninn.schema import AddressFamily, SchemaDoc, VrfName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_ip_bgp import ShowIpBgpResultWithNulls

RouteDistinguisher = Annotated[str, SchemaDoc("BGP route distinguisher.")]


class PathEntry(TypedDict):
    """Schema for a single BGP path."""

    status_codes: NotRequired[str]
    path_type: NotRequired[str]
    next_hop: str
    metric: NotRequired[int]
    locprf: NotRequired[int]
    weight: NotRequired[int]
    as_path: NotRequired[str]
    origin: NotRequired[str]


class RouteEntry(TypedDict):
    """Schema for a single BGP route (network prefix)."""

    paths: list[PathEntry]


Network = Annotated[str, SchemaDoc("IPv4, IPv6, EVPN, or Link-State prefix.")]


class RouteDistinguisherEntry(TypedDict):
    """Schema for a Route Distinguisher group."""

    rd_vrf: NotRequired[str]
    l2vni: NotRequired[int]
    routes: dict[Network, RouteEntry]


class AddressFamilyEntry(TypedDict):
    """Schema for a single address family."""

    table_version: NotRequired[int]
    router_id: NotRequired[str]
    routes: NotRequired[dict[Network, RouteEntry]]
    route_distinguishers: NotRequired[dict[RouteDistinguisher, RouteDistinguisherEntry]]


class VrfEntry(TypedDict):
    """Schema for a single VRF."""

    address_families: dict[AddressFamily, AddressFamilyEntry]


class ShowIpBgpResult(TypedDict):
    """Schema for 'show ip bgp' parsed output on NX-OS."""

    vrfs: dict[VrfName, VrfEntry]


# --- Section and header patterns ---
_VRF_AF_RE = re.compile(
    r"^BGP routing table information for VRF (\S+),\s*address family (.+?)\s*$"
)
_COLUMN_HEADER_RE = re.compile(
    r"^\s*Network\s+Next\s+Hop\s+Metric\s+LocPrf\s+Weight\s+Path"
)
_RD_RE = re.compile(
    r"^Route Distinguisher:\s*(\S+)(?:\s+\((?:VRF\s+(\S+)|L2VNI\s+(\d+))\))?\s*$"
)

# Valid characters for route line detection
_STATUS_CHARS = frozenset("*sxSdh ")
_PATH_TYPE_CHARS = frozenset("ieclraI ")


def _is_noise_line(stripped: str) -> bool:
    """Return True if a stripped line is a prompt/noise line."""
    if not stripped:
        return True
    if stripped.endswith("#") or "#show " in stripped.lower():
        return True
    return stripped.startswith("Load for ") or stripped.startswith("Time source ")


def _strip_noise(lines: list[str]) -> list[str]:
    """Strip leading and trailing prompt/noise lines."""
    result: list[str] = []
    started = False
    for line in lines:
        if not started:
            if _is_noise_line(line.strip()):
                continue
            started = True
        result.append(line)
    while result and _is_noise_line(result[-1].strip()):
        result.pop()
    return result


def _split_sections(
    lines: list[str],
) -> list[tuple[str, str, list[str]]]:
    """Split output into (vrf, af, lines) sections."""
    sections: list[tuple[str, str, list[str]]] = []
    for line in lines:
        if m := _VRF_AF_RE.match(line):
            sections.append((m.group(1), m.group(2), []))
        elif sections:
            sections[-1][2].append(line)
        elif _looks_like_route(line):
            msg = f"BGP route before VRF heading: {line}"
            raise ValueError(msg)
    return sections


_Columns = tuple[int, int, int]


def _column_edges(lines: list[str]) -> _Columns | None:
    """Locate the right edges of Metric, LocPrf and Weight."""
    for line in lines:
        if _COLUMN_HEADER_RE.match(line):
            return (
                line.index("Metric") + len("Metric"),
                line.index("LocPrf") + len("LocPrf"),
                line.index("Weight") + len("Weight"),
            )
    return None


def _is_route_line(line: str) -> bool:
    """Check if a line is a BGP route entry (starts with status chars)."""
    if len(line) < 3:
        return False
    return line[0] in _STATUS_CHARS and line[2] in _PATH_TYPE_CHARS


def _looks_like_route(line: str) -> bool:
    """Exclude legends and headings that also match the status columns."""
    if _is_route_line(line) and line[:3].strip() and not line[1:3].isalpha():
        return True
    # Also catch prefixes with unreadable flags and indented next hops.
    return bool(re.match(r"^(?:.{3}\S+/\d+|\s+[0-9a-fA-F]*[.:])", line))


_TOKEN = re.compile(r"\S+")


def _column_shift(tokens: list[re.Match[str]], cols: _Columns) -> int:
    """Account for numeric columns shifted together after a long address."""
    _, locprf, weight = cols
    # A substituted address can shift all three numbers by more than half
    # a column. The spacing between their right edges survives the edit.
    for left, right in zip(tokens[:2], tokens[1:3], strict=False):
        if (
            left.end() < weight < right.end()
            and right.end() - left.end() == weight - locprf
            and right.start() > left.end() + 1
            and (right.group().isdigit() or placeholder(right.group()))
        ):
            return right.end() - weight
    return 0


def _build_path_entry(
    next_hop: str, tokens: list[re.Match[str]], cols: _Columns
) -> PathEntry | None:
    """Assign whole tokens to right-aligned columns until Weight."""
    metric, locprf, weight = cols
    shift = _column_shift(tokens, cols)
    entry = PathEntry(next_hop=next_hop)
    seen: set[int] = set()
    for index, token in enumerate(tokens):
        edge = min(cols, key=lambda col: abs(col + shift - token.end()))
        if edge in seen:
            return None
        seen.add(edge)
        if not placeholder(token[0]):
            if not token[0].isdecimal():
                return None
            if edge == metric:
                entry["metric"] = int(token[0])
            elif edge == locprf:
                entry["locprf"] = int(token[0])
            else:
                entry["weight"] = int(token[0])
        if edge == weight:
            _path_attributes(entry, tokens[index + 1 :])
            return entry
    return None


def _path_attributes(entry: PathEntry, path: list[re.Match[str]]) -> None:
    if path and not placeholder(path[-1][0]):
        entry["origin"] = path[-1][0]
    if len(path) > 1:
        as_path = " ".join(t[0] for t in path[:-1])
        if not placeholder(as_path):
            entry["as_path"] = as_path


def _parse_route_line(
    line: str,
    cols: _Columns,
    rows: Iterator[str],
) -> tuple[str, str, str, PathEntry | None]:
    """Read the three flag positions, then a prefix and/or path tokens."""
    status_codes = line[:2].rstrip()
    path_type = line[2].strip()
    tokens = list(_TOKEN.finditer(line, 3))
    network = ""
    if tokens and re.fullmatch(r"\S+/\d+", tokens[0].group()):
        network = tokens.pop(0).group()
    if not tokens or not re.search(r"[.:]", tokens[0].group()):
        return status_codes, path_type, network, None

    next_hop = tokens.pop(0).group()
    # On wrapped VPNv6 rows the counters retain their column positions
    # on the next line, independent of the width of the mapped next hop.
    continuation = ""
    if not tokens:
        continuation = next(rows, "")
        tokens = list(_TOKEN.finditer(continuation))
        if not continuation.startswith(" ") or not tokens:
            raise ValueError(f"Unreadable BGP route row: {line} {continuation}")
    entry = _build_path_entry(next_hop, tokens, cols)
    if continuation and not entry:
        raise ValueError(f"Unreadable BGP route row: {line} {continuation}")
    if entry and status_codes:
        entry["status_codes"] = status_codes
    if entry and path_type:
        entry["path_type"] = path_type
    return status_codes, path_type, network, entry


def _add_path_to_routes(
    routes: dict[str, RouteEntry],
    network: str,
    path_entry: PathEntry,
) -> None:
    """Add a path entry to the routes dict under the given network."""
    if network not in routes:
        routes[network] = {"paths": []}
    routes[network]["paths"].append(path_entry)


def _handle_rd_line(
    m: re.Match[str],
    rd_entries: dict[str, RouteDistinguisherEntry],
) -> str:
    """Process a Route Distinguisher line, return the RD key."""
    rd = m.group(1)
    rd_vrf = m.group(2)
    if rd not in rd_entries:
        entry: RouteDistinguisherEntry = {"routes": {}}
        if rd_vrf:
            entry["rd_vrf"] = rd_vrf
        if m.group(3):
            entry["l2vni"] = int(m.group(3))
        rd_entries[rd] = entry
    return rd


class _RouteState:
    """Mutable state for route parsing."""

    __slots__ = (
        "current_network",
        "pending_status",
        "pending_path_type",
        "awaiting_data",
    )

    def __init__(self) -> None:
        self.current_network: str | None = None
        self.pending_status: str = ""
        self.pending_path_type: str = ""
        self.awaiting_data: bool = False


def _apply_pending_state(path_entry: PathEntry, state: _RouteState) -> None:
    """Apply pending status/path_type from a wrapped network line."""
    if state.pending_status:
        path_entry["status_codes"] = state.pending_status
    else:
        path_entry.pop("status_codes", None)
    if state.pending_path_type:
        path_entry["path_type"] = state.pending_path_type
    else:
        path_entry.pop("path_type", None)
    state.awaiting_data = False


def _handle_route_line(
    line: str,
    cols: _Columns,
    target: dict[str, RouteEntry],
    state: _RouteState,
    rows: Iterator[str],
) -> None:
    """Process a single BGP route line, updating state and target."""
    status, ptype, network, path_entry = _parse_route_line(line, cols, rows)

    if (
        (state.awaiting_data and network)
        or (path_entry is None and not re.fullmatch(r"\S+/\d+", line[3:].strip()))
        or (not network and not state.current_network)
    ):
        msg = f"Unreadable BGP route row: {line}"
        raise ValueError(msg)

    if network:
        state.current_network = network
        state.pending_status = status
        state.pending_path_type = ptype
        state.awaiting_data = False

    # Wrapped line (network only, no data yet)
    if path_entry is None:
        if network and "/" in network:
            state.awaiting_data = True
        return

    if state.awaiting_data and not network:
        _apply_pending_state(path_entry, state)

    if state.current_network:
        _add_path_to_routes(target, state.current_network, path_entry)


def _check_complete(state: _RouteState) -> None:
    if state.awaiting_data:
        msg = f"Unreadable BGP route without path: {state.current_network}"
        raise ValueError(msg)


def _parse_routes(
    lines: list[str],
    cols: _Columns,
    *,
    peer_table: bool = False,
) -> tuple[dict[str, RouteEntry], dict[str, RouteDistinguisherEntry]]:
    """Parse all route entries from section lines.

    Returns (routes, route_distinguishers).
    """
    direct_routes: dict[str, RouteEntry] = {}
    rd_entries: dict[str, RouteDistinguisherEntry] = {}
    target = direct_routes
    state = _RouteState()

    rows = iter(lines)
    for line in rows:
        if m := _RD_RE.match(line):
            if peer_table and m[1] in rd_entries:
                raise ValueError(f"Duplicate route distinguisher: {line}")
            _check_complete(state)
            state = _RouteState()
            rd = _handle_rd_line(m, rd_entries)
            target = rd_entries[rd]["routes"]
        elif peer_table or _looks_like_route(line):
            if not _is_route_line(line):
                msg = f"Unreadable BGP route row: {line}"
                raise ValueError(msg)
            _handle_route_line(line, cols, target, state, rows)

    _check_complete(state)
    return (direct_routes, rd_entries)


def _parse_section_header(lines: list[str]) -> AddressFamilyEntry | None:
    """Extract reported table fields, tolerating a missing version or ID."""
    for line in lines:
        if match := TABLE_VERSION.fullmatch(line):
            entry = AddressFamilyEntry()
            if match[1].isdecimal():
                entry["table_version"] = int(match[1])
            elif not placeholder(match[1]):
                continue
            if not placeholder(match[2]):
                entry["router_id"] = match[2]
            return entry
    return None


def _parse_section(lines: list[str]) -> AddressFamilyEntry | None:
    """Parse a single VRF/AF section."""
    header = _parse_section_header(lines)
    cols = _column_edges(lines)
    if header is None or cols is None:
        if any(map(_looks_like_route, lines)):
            msg = "Unreadable BGP route table header"
            raise ValueError(msg)
        return None

    return _populate(header, lines, cols, peer_table=False)


def parse_peer_table(lines: list[str]) -> AddressFamilyEntry:
    """Peer headings can be empty. Validate every row of a reported table."""
    if not lines:
        return {}
    version, router, index = table_header(lines, _COLUMN_HEADER_RE)
    cols = _column_edges([lines[index]])
    if cols is None:
        raise ValueError(f"Invalid BGP table heading: {lines[index]}")
    entry = AddressFamilyEntry()
    if version is not None:
        entry["table_version"] = version
    if router is not None:
        entry["router_id"] = router
    return _populate(entry, lines[index + 1 :], cols, peer_table=True)


def _populate(
    entry: AddressFamilyEntry, lines: list[str], cols: _Columns, *, peer_table: bool
) -> AddressFamilyEntry:
    direct_routes, rd_entries = _parse_routes(lines, cols, peer_table=peer_table)

    if rd_entries:
        entry["route_distinguishers"] = rd_entries
    if direct_routes or (peer_table and not rd_entries):
        entry["routes"] = direct_routes

    return entry


def _parse_table(output: str) -> ShowIpBgpResult:
    raw_lines = output.expandtabs().splitlines()
    lines = _strip_noise(raw_lines)

    sections = _split_sections(lines)
    vrfs: dict[str, VrfEntry] = {}

    for vrf_name, af_name, section_lines in sections:
        parsed = _parse_section(section_lines)
        if parsed is None:
            continue

        if vrf_name not in vrfs:
            vrfs[vrf_name] = {"address_families": {}}
        insert(
            vrfs[vrf_name]["address_families"], af_name, parsed, f"{vrf_name} {af_name}"
        )

    return {"vrfs": vrfs}


@register(OS.CISCO_NXOS, VRF_FAMILY, doc_template="show bgp vrf <vrf> <address-family>")
@register(OS.CISCO_NXOS, "show bgp vrf all all")
@register(OS.CISCO_NXOS, "show ip bgp")
class ShowIpBgpParser(BaseParser["ShowIpBgpResult", "ShowIpBgpResultWithNulls"]):
    """Parser for 'show ip bgp' and 'show bgp vrf all all' on NX-OS."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.BGP, ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> ShowIpBgpResult:
        """Parse NX-OS BGP routing tables."""
        return _parse_table(output)
