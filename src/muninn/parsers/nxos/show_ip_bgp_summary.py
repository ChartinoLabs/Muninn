"""Parser for 'show ip bgp summary' and 'show bgp l2vpn evpn summary' commands on NX-OS.

Both commands produce the same "BGP summary information for VRF..." output
format, so a single parser handles both.
"""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.nxos._bgp import VRF_FAMILY
from muninn.parsers.nxos._cli import counts, insert, placeholder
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


class NeighborEntry(TypedDict, total=False):
    """Schema for a single BGP neighbor."""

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

# --- Neighbor table ---
_NEIGHBOR_HEADER_RE = re.compile(r"^Neighbor\s+V\s+AS\s+MsgRcvd")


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
    if len(tokens) < 8:
        return
    row = " ".join([address, *tokens])
    entry = cast(
        NeighborEntry, counts(("version", *_COUNTERS), [tokens[0], *tokens[2:7]], row)
    )
    if not placeholder(tokens[1]):
        entry["remote_as"] = tokens[1]
    if not placeholder(tokens[7]):
        entry["up_down"] = tokens[7]
    state = " ".join(tokens[8:])
    if not placeholder(state):
        entry["state_pfxrcd"] = state
    insert(neighbors, address, entry, row)


def _extract_neighbor_lines(lines: list[str]) -> list[str]:
    """Extract only the neighbor table lines (after the header)."""
    result: list[str] = []
    in_section = False
    for line in lines:
        if _NEIGHBOR_HEADER_RE.match(line):
            in_section = True
            continue
        if in_section:
            result.append(line)
    return result


def _flush_neighbor(
    neighbors: dict[str, NeighborEntry],
    addr: str | None,
    tokens: list[str],
) -> None:
    """Flush a pending neighbor entry if complete."""
    if addr and tokens:
        _complete_neighbor(neighbors, addr, tokens)


def _parse_neighbors(lines: list[str]) -> dict[str, NeighborEntry]:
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

    header = next(line for line in lines if _NEIGHBOR_HEADER_RE.match(line))
    columns = list(re.finditer(r"\S+", header.expandtabs()))
    edges = [cell.end() for cell in columns[:-1]] + [columns[-1].start()]
    for line in _extract_neighbor_lines(lines):
        stripped = line.strip()
        if not stripped:
            _flush_neighbor(neighbors, current_addr, current_tokens)
            current_addr = None
            current_tokens = []
            continue

        if line[0] not in (" ", "\t"):
            # New non-indented line - flush previous, start new neighbor
            _flush_neighbor(neighbors, current_addr, current_tokens)
            tokens = _row_tokens(line, edges)
            current_addr = tokens[0]
            current_tokens = tokens[1:]
        else:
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
    if not router or not table:
        return None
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
    if any(_NEIGHBOR_HEADER_RE.match(line) for line in lines):
        entry["neighbors"] = _parse_neighbors(lines)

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
            parsed = _parse_section(section_lines)
            if parsed is None:
                continue

            if vrf_name not in vrfs:
                vrfs[vrf_name] = {"address_families": {}}
            insert(
                vrfs[vrf_name]["address_families"],
                af_name,
                parsed,
                f"{vrf_name} {af_name}",
            )

        return {"vrfs": vrfs}
