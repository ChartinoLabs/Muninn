"""Parser for 'show bgp summary' command on Cisco ASA and FTD."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.cisco_asa._cli import cli_lines
from muninn.parsers.iosxe._columns import NUMBER, is_unset
from muninn.patterns import IPV4_ADDRESS_RE
from muninn.registry import register
from muninn.schema import NeighborAddress, SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.cisco_ftd.show_bgp_summary import (
        ShowAsaBgpSummaryResultWithNulls,
        ShowBgpSummaryResultWithNulls,
    )


class NeighborEntry(TypedDict):
    """Schema for a single BGP neighbor in the summary table."""

    version: int
    remote_as: int
    msg_rcvd: int
    msg_sent: int
    table_version: int
    in_queue: int
    out_queue: int
    up_down: str
    state: NotRequired[str]
    prefixes_received: NotRequired[int]


class ShowBgpSummaryResult(TypedDict):
    """Schema for 'show bgp summary' parsed output."""

    bgp_operational: NotRequired[bool]
    router_id: str
    local_as: int
    neighbors: dict[NeighborAddress, NeighborEntry]


def _parse_local_as(raw: str) -> int:
    """Parse local AS number, handling asdot notation (e.g., '304.304')."""
    if "." in raw:
        high, low = raw.split(".", 1)
        return int(high) * 65536 + int(low)
    return int(raw)


def _is_noise_line(line: str) -> bool:
    """Return True if the line is a prompt, load, or time source line."""
    if not line:
        return True
    if line.endswith("#") or line.endswith(">") or "#show " in line.lower():
        return True
    return line.startswith("Load for ") or line.startswith("Time source ")


def _parse_state_pfxrcd(value: str) -> tuple[str | None, int | None]:
    """Parse the State/PfxRcd field into state and prefix count.

    If the value is a plain integer, it represents prefixes received.
    Otherwise, it is a state string (e.g., 'Idle', 'Active', 'Connect').
    """
    try:
        return (None, int(value))
    except ValueError:
        return (value, None)


_NEIGHBOR_PATTERN = re.compile(
    r"^(?P<neighbor>\S+)\s+"
    r"(?P<version>\d+)\s+"
    r"(?P<remote_as>\S+)\s+"
    r"(?P<msg_rcvd>\d+)\s+"
    r"(?P<msg_sent>\d+)\s+"
    r"(?P<tbl_ver>\d+)\s+"
    r"(?P<in_q>\d+)\s+"
    r"(?P<out_q>\d+)\s+"
    r"(?P<up_down>\S+)\s+"
    r"(?P<state_pfxrcd>\S+)\s*$"
)

_ROUTER_ID_PATTERN = re.compile(
    r"BGP\s+router\s+identifier\s+(?P<router_id>\S+),\s+"
    r"local\s+AS\s+number\s+(?P<local_as>\S+)"
)

_HEADER_PATTERN = re.compile(r"^\s*Neighbor\s+V\s+AS\s+MsgRcvd\s+MsgSent")


_ASA_COLUMNS = (
    "Neighbor V AS MsgRcvd MsgSent TblVer InQ OutQ Up/Down State/PfxRcd".split()
)
_ASA_NEIGHBOR = re.compile(
    rf"(\S+)\s+({NUMBER})\s+(\S+)\s+({NUMBER})\s+({NUMBER})\s+"
    rf"({NUMBER})\s+({NUMBER})\s+({NUMBER})\s+(\S+)\s+(.+)"
)


def _build_neighbor_entry(match: re.Match[str], *, asa: bool) -> tuple[str, dict]:
    """FTD reports numeric AS values. ASA keeps the original AS notation."""
    fields = (
        "version",
        "remote_as",
        "msg_rcvd",
        "msg_sent",
        "table_version",
        "in_queue",
        "out_queue",
        "up_down",
    )
    entry: dict = {}
    for key, value in zip(fields, match.groups()[1:-1], strict=True):
        if asa and is_unset(value):
            continue
        if key == "remote_as":
            entry[key] = value if asa else _parse_local_as(value)
        else:
            entry[key] = value if key == "up_down" else int(value)
    state, prefixes = _parse_state_pfxrcd(match[10])
    if state is not None and not (asa and is_unset(state)):
        entry["state"] = state
    if prefixes is not None:
        entry["prefixes_received"] = prefixes
    return match[1], entry


class MemoryEntry(TypedDict):
    """BGP table occupancy."""

    entries: int
    bestpath_entries: NotRequired[int]
    memory_bytes: int


class AsaNeighborEntry(TypedDict, total=False):
    """ASA preserves AS numbers as printed and can omit unavailable counters."""

    version: int
    remote_as: str
    msg_rcvd: int
    msg_sent: int
    table_version: int
    in_queue: int
    out_queue: int
    up_down: str
    state: str
    prefixes_received: int


class ShowAsaBgpSummaryResult(TypedDict):
    """Router, table counters, and peer state."""

    router_id: str
    local_as: str
    table_version: NotRequired[int]
    main_routing_table_version: NotRequired[int]
    memory: NotRequired[
        dict[Annotated[str, SchemaDoc("Entry type in the BGP table.")], MemoryEntry]
    ]
    multipath_network_entries: NotRequired[int]
    multipath_paths: NotRequired[int]
    total_memory_bytes: NotRequired[int]
    prefixes_added: NotRequired[int]
    prefixes_removed: NotRequired[int]
    paths_added: NotRequired[int]
    paths_removed: NotRequired[int]
    scan_interval_seconds: NotRequired[int]
    neighbors: dict[NeighborAddress, AsaNeighborEntry]


_SUMMARY = (
    (
        re.compile(r"BGP table version is (\d+), main routing table version (\d+)"),
        ("table_version", "main_routing_table_version"),
    ),
    (
        re.compile(r"(\d+) multipath network entries and (\d+) multipath paths"),
        ("multipath_network_entries", "multipath_paths"),
    ),
    (re.compile(r"BGP using (\d+) total bytes of memory"), ("total_memory_bytes",)),
    (
        re.compile(
            r"BGP activity (\d+)/(\d+) prefixes, "
            r"(\d+)/(\d+) paths, scan interval (\d+) secs"
        ),
        (
            "prefixes_added",
            "prefixes_removed",
            "paths_added",
            "paths_removed",
            "scan_interval_seconds",
        ),
    ),
)
_MEMORY = re.compile(r"(\d+)(?:/(\d+))? (.+?) entries using (\d+) bytes of memory")


def _summary_line(fields: dict, line: str) -> None:
    if m := _MEMORY.fullmatch(line):
        memory = fields.setdefault("memory", {})
        if m[3] in memory:
            raise ValueError(f"Repeated memory counter: {line}")
        entry = memory[m[3]] = MemoryEntry(entries=int(m[1]), memory_bytes=int(m[4]))
        if m[2]:
            entry["bestpath_entries"] = int(m[2])
        return
    for pattern, keys in _SUMMARY:
        if m := pattern.fullmatch(line):
            if fields.keys() & set(keys):
                raise ValueError(f"Repeated BGP statistic: {line}")
            fields.update(zip(keys, map(int, m.groups()), strict=True))
            return
    raise ValueError(f"Unknown BGP statistic: {line}")


def _neighbor(neighbors: dict, line: str, *, asa: bool) -> None:
    match = (_ASA_NEIGHBOR if asa else _NEIGHBOR_PATTERN).fullmatch(line)
    if not match:
        if asa:
            raise ValueError(f"Invalid BGP neighbor: {line}")
        return
    key, entry = _build_neighbor_entry(match, asa=asa)
    if asa and key in neighbors:
        raise ValueError(f"Repeated BGP neighbor: {line}")
    neighbors[key] = entry


def _summary(output: str, *, asa: bool) -> dict:
    fields: dict = {}
    neighbors: dict = {}
    in_table = False
    rows = iter(cli_lines(output) if asa else output.splitlines())
    for raw in rows:
        line = raw.strip()
        if not asa and _is_noise_line(line):
            continue
        if _HEADER_PATTERN.match(line):
            if asa and line.split() != _ASA_COLUMNS:
                raise ValueError(f"Invalid neighbor heading: {line}")
            in_table = True
        elif in_table:
            if asa and IPV4_ADDRESS_RE.fullmatch(line):
                line += " " + next(rows, "")
            _neighbor(neighbors, line, asa=asa)
        elif asa:
            _asa_header(fields, line)
    if not asa:
        fields["router_id"], fields["local_as"] = _find_router_id(output.splitlines())
    if not fields.get("router_id") or not neighbors:
        raise ValueError("Missing BGP router identifier or neighbors")
    fields["neighbors"] = neighbors
    return fields


def _asa_header(fields: dict, line: str) -> None:
    if m := _ROUTER_ID_PATTERN.fullmatch(line):
        if "router_id" in fields:
            raise ValueError(f"Repeated BGP header: {line}")
        fields.update(router_id=m["router_id"], local_as=m["local_as"])
    else:
        _summary_line(fields, line)


def _find_router_id(
    lines: list[str],
) -> tuple[str | None, int | None]:
    """Find the first BGP router identifier line and extract ID and AS."""
    for line in lines:
        stripped = line.strip()
        if _is_noise_line(stripped):
            continue
        id_match = _ROUTER_ID_PATTERN.search(stripped)
        if id_match:
            rid = id_match.group("router_id")
            las = _parse_local_as(id_match.group("local_as"))
            return (rid, las)
    return (None, None)


@register(OS.CISCO_ASA, "show bgp summary")
class ShowAsaBgpSummaryParser(
    BaseParser[ShowAsaBgpSummaryResult, "ShowAsaBgpSummaryResultWithNulls"]
):
    """Expose the full table and original AS notation on ASA."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.BGP, ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> ShowAsaBgpSummaryResult:
        """Parse the shared ASA and FTD table."""
        return cast(ShowAsaBgpSummaryResult, _summary(output, asa=True))


@register(OS.CISCO_FTD, "show bgp summary")
class ShowBgpSummaryParser(
    BaseParser["ShowBgpSummaryResult", "ShowBgpSummaryResultWithNulls"]
):
    """Parser for 'show bgp summary' command on Cisco FTD.

    Example output::

        BGP router identifier 172.16.6.1, local AS number 65001
        BGP table version is 111, main routing table version 111

        Neighbor      V    AS MsgRcvd MsgSent TblVer InQ OutQ Up/Down State/PfxRcd
        172.16.1.1    4 65002  691200  669802    111   0    0 1w0d  5
        172.16.2.133  4 65003   93953   91053    111   0    0 1d02h 2
    """

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.BGP, ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> ShowBgpSummaryResult:
        """Parse 'show bgp summary' output.

        Args:
            output: Raw CLI output from 'show bgp summary' command.

        Returns:
            Parsed data with neighbors keyed by neighbor address.

        Raises:
            ValueError: If the output cannot be parsed.
        """
        result = cast(ShowBgpSummaryResult, _summary(output, asa=False))
        neighbors = result["neighbors"]
        if "% BGP cannot run" in output:
            result["bgp_operational"] = False
        elif any(
            "prefixes_received" in peer or peer.get("state") == "Established"
            for peer in neighbors.values()
        ):
            result["bgp_operational"] = True
        return result
