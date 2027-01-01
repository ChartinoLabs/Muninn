"""Parser for 'show ip bgp summary' and 'show bgp l2vpn evpn summary' commands on NX-OS.

Both commands produce the same "BGP summary information for VRF..." output
format, so a single parser handles both.
"""

import re
from collections.abc import Iterator
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.nxos._bgp import VRF_FAMILY
from muninn.parsers.nxos._cli import counts, insert, placeholder
from muninn.patterns import IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import AddressFamily, NeighborAddress, SchemaDoc, VrfName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_ip_bgp_summary import ShowIpBgpSummaryResultWithNulls


class BracketEntries(TypedDict):
    """Schema for bracket-notation memory entries [count/bytes]."""

    count: int
    bytes: int


class MemoryInfo(TypedDict, total=False):
    """Schema for NX-OS BGP memory statistics."""

    network_entries: int
    paths: int
    bytes_used: int
    attribute_entries: BracketEntries
    as_path_entries: BracketEntries
    community_entries: BracketEntries
    clusterlist_entries: BracketEntries


class DampeningInfo(TypedDict):
    """Schema for BGP dampening statistics."""

    history_paths: int
    dampened_paths: int


RouteType = Annotated[str, SchemaDoc("EVPN route type as printed, such as Type-12.")]


class NeighborEntry(TypedDict, total=False):
    """Schema for a single BGP neighbor."""

    neighbor_type: Annotated[str, SchemaDoc("T column in the EVPN route type table.")]
    route_types: dict[RouteType, int]
    version: int
    remote_as: str
    msg_rcvd: int
    msg_sent: int
    tbl_ver: int
    in_queue: int
    out_queue: int
    up_down: str
    state_pfxrcd: Annotated[
        str, SchemaDoc("BGP session state or number of prefixes received.")
    ]


class AddressFamilyEntry(TypedDict):
    """Schema for a single address family section within a VRF."""

    router_id: str
    local_as: str
    table_version: NotRequired[int]
    config_peers: NotRequired[int]
    capable_peers: NotRequired[int]
    memory: NotRequired[MemoryInfo]
    dampening: NotRequired[DampeningInfo]
    received_paths: NotRequired[int]
    neighbors: NotRequired[dict[NeighborAddress, NeighborEntry]]


class VrfEntry(TypedDict):
    """Schema for a single VRF."""

    address_families: dict[AddressFamily, AddressFamilyEntry]
    address_families_without_summary: NotRequired[list[str]]


class ShowIpBgpSummaryResult(TypedDict):
    """Schema for 'show ip bgp summary' parsed output on NX-OS."""

    vrfs: dict[VrfName, VrfEntry]


# --- Section header ---
_VRF_AF_HEADER_RE = re.compile(
    r"^BGP summary information for VRF (\S+),\s*address family (.+?)\s*$"
)

# --- Header patterns ---
_ROUTER_ID_RE = re.compile(r"^BGP router identifier (\S+),\s*local AS number (\S+)\s*$")
_TABLE_VERSION_RE = re.compile(
    r"^BGP table version is (\S+),\s*.+?config peers (\S+),\s*capable peers (\S+)\s*$"
)

# --- Memory patterns ---
_COMPACT_MEMORY_RE = re.compile(
    r"^(\d+) network entries? and (\d+) paths? using (\d+) bytes of memory\s*$"
)
_BRACKET_LINE1_RE = re.compile(
    r"^BGP attribute entries \[(\d+)/(\d+)\],\s*"
    r"BGP AS path entries \[(\d+)/(\d+)\]\s*$"
)
_BRACKET_LINE2_RE = re.compile(
    r"^BGP community entries \[(\d+)/(\d+)\],\s*"
    r"BGP clusterlist entries \[(\d+)/(\d+)\]\s*$"
)

# --- Optional lines ---
_DAMPENING_RE = re.compile(
    r"^Dampening configured,\s*(\d+) history paths?,\s*(\d+) dampened paths?\s*$"
)
_RECEIVED_PATHS_RE = re.compile(
    r"^(\d+) received paths for inbound soft reconfiguration\s*$"
)

# --- Neighbor tables ---
_NEIGHBOR_HEADER_RE = re.compile(r"^\s*Neighbor\s+V\s+AS\s+MsgRcvd")
_TYPE_HEADER_RE = re.compile(r"^\s*Neighbor\s+T\s+AS\b")
_PEER_RE = re.compile(rf"^(?:{IPV4_ADDRESS}|[\da-fA-F]*:[\da-fA-F:.]+)(?:\s|$)")


def _is_noise_line(stripped: str) -> bool:
    """Return True if a stripped line is a leading prompt/noise line."""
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

    # Strip trailing noise
    while result and _is_noise_line(result[-1].strip()):
        result.pop()

    return result


def _split_sections(
    lines: list[str],
) -> list[tuple[str, str, list[str]]]:
    """Split output into (vrf, af, lines) sections based on VRF/AF headers."""
    sections: list[tuple[str, str, list[str]]] = []
    current_vrf: str | None = None
    current_af: str | None = None
    current_lines: list[str] = []

    for line in lines:
        m = _VRF_AF_HEADER_RE.match(line)
        if m:
            if current_vrf is not None:
                sections.append((current_vrf, current_af or "", current_lines))
            current_vrf = m.group(1)
            current_af = m.group(2)
            current_lines = []
        else:
            current_lines.append(line)

    # Final section
    if current_vrf is not None:
        sections.append((current_vrf, current_af or "", current_lines))

    return sections


def _parse_memory(lines: list[str]) -> MemoryInfo:
    """Parse memory statistics from section lines."""
    memory: MemoryInfo = {}
    for line in lines:
        if m := _COMPACT_MEMORY_RE.match(line):
            memory["network_entries"] = int(m.group(1))
            memory["paths"] = int(m.group(2))
            memory["bytes_used"] = int(m.group(3))
            continue

        if m := _BRACKET_LINE1_RE.match(line):
            memory["attribute_entries"] = {
                "count": int(m.group(1)),
                "bytes": int(m.group(2)),
            }
            memory["as_path_entries"] = {
                "count": int(m.group(3)),
                "bytes": int(m.group(4)),
            }
            continue

        if m := _BRACKET_LINE2_RE.match(line):
            memory["community_entries"] = {
                "count": int(m.group(1)),
                "bytes": int(m.group(2)),
            }
            memory["clusterlist_entries"] = {
                "count": int(m.group(3)),
                "bytes": int(m.group(4)),
            }
            continue

    return memory


def _parse_dampening(lines: list[str]) -> DampeningInfo | None:
    """Parse optional dampening line."""
    for line in lines:
        if m := _DAMPENING_RE.match(line):
            return {
                "history_paths": int(m.group(1)),
                "dampened_paths": int(m.group(2)),
            }
    return None


def _parse_received_paths(lines: list[str]) -> int | None:
    """Parse optional received paths count."""
    for line in lines:
        if m := _RECEIVED_PATHS_RE.match(line):
            return int(m.group(1))
    return None


_COUNTERS = ("msg_rcvd", "msg_sent", "tbl_ver", "in_queue", "out_queue")


def _row_tokens(line: str, edges: list[int], start: int = 0) -> list[str]:
    """Recover a blank cell on a single line or the last line of a wrapped row."""
    cells = list(re.finditer(r"\S+", line.expandtabs()))
    tokens = [cell[0] for cell in cells]
    if len(edges) != 10 or start > 3 or len(cells) + start < 9:
        return tokens
    # A blank shifts the state to token 8. Anchor on its left edge, as a
    # long neighbor can also shift all columns together.
    queue, last = cells[7 - start], cells[8 - start]
    if queue[0].isdecimal() or placeholder(queue[0]):
        uptime_width = edges[9] - edges[7]
        if len(cells) + start > 9 or last.start() - queue.end() < uptime_width:
            return tokens
    shift = last.start() - edges[9]
    for index in range(max(1, start), 9):
        if cells[index - start].end() > edges[index] + shift + 2:
            tokens.insert(index - start, "")
            break
    return tokens


def _complete_neighbor(
    neighbors: dict[str, NeighborEntry],
    address: str,
    tokens: list[str],
) -> None:
    """Build a NeighborEntry from collected tokens and add to neighbors dict."""
    row = " ".join([address, *tokens])
    if len(tokens) < 7:
        raise ValueError(f"Incomplete BGP neighbor row: {row}")
    entry = cast(
        NeighborEntry, counts(("version", *_COUNTERS), [tokens[0], *tokens[2:7]], row)
    )
    if not placeholder(tokens[1]):
        entry["remote_as"] = tokens[1]
    if len(tokens) > 7 and not placeholder(tokens[7]):
        entry["up_down"] = tokens[7]
    state = " ".join(tokens[8:])
    if not placeholder(state):
        entry["state_pfxrcd"] = state
    insert(neighbors, address, entry, row)


def _route_type_rows(lines: list[str]) -> Iterator[str]:
    """An overlong peer or AS can put the remaining columns on the next line."""
    pending = ""
    for line in lines:
        if pending and re.match(r"^\s+(?:\S+\s+[\d.]+|\d+)\s+", line):
            line = f"{pending} {line.lstrip()}"
            pending = ""
        elif not (_PEER_RE.match(line.lstrip()) or _is_neighbor_row(line)):
            continue
        elif pending:
            raise ValueError(f"Incomplete EVPN neighbor: {pending}")
        if len(line.split()) in (1, 3):
            pending = line.rstrip()
        else:
            yield line
    if pending:
        raise ValueError(f"Incomplete EVPN neighbor: {pending}")


def _route_type_cells(line: str, positions: tuple[int, ...]) -> list[str]:
    """Recover blanks in the T, AS, and left-aligned count columns."""
    cells = list(re.finditer(r"\S+", line.expandtabs()))
    if len(cells) == 1 + len(positions):
        return [cell[0] for cell in cells]
    values: dict[int, str] = {}
    for cell in cells[1:]:
        # The AS is right-aligned between T and the first route type.
        pos = positions[1] if cell.end() == positions[1] + 1 else cell.start()
        if pos not in positions or pos in values:
            raise ValueError(f"Invalid EVPN route counts: {line}")
        values[pos] = cell[0]
    return [cells[0][0], *(values.get(p, "") for p in positions)]


def _add_route_types(
    neighbors: dict[str, NeighborEntry], header: str, lines: list[str]
) -> None:
    """Join EVPN counters to the session row for the same neighbor."""
    columns = tuple(header.split()[3:])
    if (
        not columns
        or len(set(columns)) != len(columns)
        or not all(re.fullmatch(r"Type-\d+", column) for column in columns)
    ):
        raise ValueError(f"Invalid EVPN route types: {header}")
    labels = list(re.finditer(r"\S+", header.expandtabs()))
    positions = (
        labels[1].start(),
        labels[2].end() - 1,
        *(m.start() for m in labels[3:]),
    )
    for line in _route_type_rows(lines):
        address, kind, remote_as, *values = _route_type_cells(line, positions)
        peer = neighbors.get(address)
        if peer is None or "route_types" in peer:
            raise ValueError(f"Unmatched or duplicate EVPN neighbor: {line}")
        if (
            not placeholder(remote_as)
            and peer.setdefault("remote_as", remote_as) != remote_as
        ):
            raise ValueError(f"Conflicting EVPN neighbor AS: {line}")
        if not placeholder(kind):
            peer["neighbor_type"] = kind
        peer["route_types"] = counts(columns, values, line)


def _flush_neighbor(
    neighbors: dict[str, NeighborEntry],
    addr: str | None,
    tokens: list[str],
) -> None:
    """Flush a pending neighbor entry if complete."""
    if addr:
        _complete_neighbor(neighbors, addr, tokens)


def _is_neighbor_row(line: str) -> bool:
    """Look for a peer address or the T/V, AS, and counter columns."""
    if _PEER_RE.match(line.lstrip()):
        cells = line.split()
        return (
            len(cells) == 1
            or len(cells[1]) == 1
            or placeholder(cells[1])
            or len(cells) >= 8
        )
    return bool(re.match(r"\S+\s+\S\s+[\d.]+(?:\s+\d+){3}", line))


def _is_continuation(line: str) -> bool:
    """Wrapped rows resume with the version or a message counter."""
    cells = line.split()
    return bool(
        line[:1].isspace() and cells and (cells[0].isdecimal() or placeholder(cells[0]))
    )


def _parse_neighbors(header: str, lines: list[str]) -> dict[str, NeighborEntry]:
    """Parse the neighbor table from lines after the header.

    Handles NX-OS wrapping patterns:
    - Full line: all fields on one line
    - Address wrap: address alone, data on next line(s)
    - AS wrap: address + V + AS on one line, remaining fields on next line
    - Triple wrap: address alone, then V + AS, then remaining fields
    """
    neighbors: dict[str, NeighborEntry] = {}
    current_addr: str | None = None
    current_tokens: list[str] = []

    columns = list(re.finditer(r"\S+", header.expandtabs()))
    edges = [cell.end() for cell in columns[:-1]] + [columns[-1].start()]
    for index, line in enumerate(lines):
        if _TYPE_HEADER_RE.match(line):
            _flush_neighbor(neighbors, current_addr, current_tokens)
            _add_route_types(neighbors, line, lines[index + 1 :])
            return neighbors
        if _is_neighbor_row(line):
            _flush_neighbor(neighbors, current_addr, current_tokens)
            current_addr, *current_tokens = _row_tokens(line, edges)
        elif current_addr and len(current_tokens) < 8 and _is_continuation(line):
            current_tokens.extend(_row_tokens(line, edges, len(current_tokens) + 1))

    _flush_neighbor(neighbors, current_addr, current_tokens)
    return neighbors


def _parse_section_header(lines: list[str]) -> AddressFamilyEntry | None:
    """Extract router ID, local AS, and reported table counters."""
    router = table = None
    for line in lines:
        if match := _ROUTER_ID_RE.match(line):
            router = match
        elif match := _TABLE_VERSION_RE.match(line):
            table = match
    if not router:
        return None
    if not table:
        return {"router_id": router[1], "local_as": router[2]}
    fields = counts(
        ("table_version", "config_peers", "capable_peers"),
        list(table.groups()),
        table[0],
    )
    return {"router_id": router[1], "local_as": router[2], **fields}


def _parse_section(lines: list[str]) -> AddressFamilyEntry | None:
    """Parse a single VRF/AF section."""
    entry = _parse_section_header(lines)
    if entry is None:
        return None

    if memory := _parse_memory(lines):
        entry["memory"] = memory
    for index, line in enumerate(lines):
        if _NEIGHBOR_HEADER_RE.match(line):
            entry["neighbors"] = _parse_neighbors(line, lines[index + 1 :])
            break

    if (dampening := _parse_dampening(lines)) is not None:
        entry["dampening"] = dampening
    if (received_paths := _parse_received_paths(lines)) is not None:
        entry["received_paths"] = received_paths

    return entry


@register(
    OS.CISCO_NXOS,
    rf"{VRF_FAMILY} summary",
    doc_template="show bgp vrf <vrf> <address-family> summary",
)
@register(OS.CISCO_NXOS, "show ip bgp summary")
@register(OS.CISCO_NXOS, "show bgp l2vpn evpn summary")
class ShowIpBgpSummaryParser(
    BaseParser["ShowIpBgpSummaryResult", "ShowIpBgpSummaryResultWithNulls"]
):
    """Parser for 'show ip bgp summary' on NX-OS."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.BGP, ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> ShowIpBgpSummaryResult:
        """Parse 'show ip bgp summary' output."""
        raw_lines = output.splitlines()
        lines = _strip_noise(raw_lines)

        sections = _split_sections(lines)
        vrfs: dict[str, VrfEntry] = {}

        for vrf_name, af_name, section_lines in sections:
            vrf = vrfs.setdefault(vrf_name, {"address_families": {}})
            parsed = _parse_section(section_lines)
            if parsed is None:
                # A bare heading has neither of the required router ID and AS fields.
                vrf.setdefault("address_families_without_summary", []).append(af_name)
                continue

            insert(
                vrf["address_families"],
                af_name,
                parsed,
                f"{vrf_name} {af_name}",
            )

        return {"vrfs": vrfs}
