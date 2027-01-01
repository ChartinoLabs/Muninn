"""Parse IOS-XR BGP dampened paths and flap statistics."""

import re
from collections.abc import Iterator
from ipaddress import ip_address
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.cisco_iosxr._routing_fields import read_fields
from muninn.registry import register
from muninn.schema import NeighborAddress, Prefix
from muninn.tags import ParserTag

from ._cli_lines import aligned_cells, check_new, placeholder, without_prompt

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_bgp_dampened_paths import (
        FlapResultWithNulls,
        ResultWithNulls,
    )


class Path(TypedDict):
    """Dampened path and reuse time."""

    status: str
    reuse: str
    as_path: str
    origin: str


class FlapPath(TypedDict):
    """A path with flap statistics, possibly without an active reuse timer."""

    status: str
    flaps: NotRequired[int]
    duration: NotRequired[str]
    reuse: NotRequired[str]
    as_path: str
    origin: str


class _Process(TypedDict):
    """BGP process status and paths by network and peer."""

    router_id: NotRequired[str]
    local_as: NotRequired[str]
    generic_scan_interval_seconds: NotRequired[int]
    non_stop_routing: NotRequired[str]
    table_state: NotRequired[str]
    table_id: NotRequired[str]
    rd_version: NotRequired[int]
    table_version: NotRequired[int]
    initial_sync_version: NotRequired[int]
    initial_sync_status: NotRequired[str]
    sync_group_versions: NotRequired[str]
    dampening: NotRequired[str]
    scan_interval_seconds: NotRequired[int]


class Result(_Process):
    """BGP process status and dampened paths by network and peer."""

    networks: dict[Prefix, dict[NeighborAddress, Path]]


class FlapResult(_Process):
    """BGP process status and flap statistics by network and peer."""

    networks: dict[Prefix, dict[NeighborAddress, FlapPath]]


_FIELDS = {
    "BGP router identifier ": (
        r"(?P<router_id>\S+), local AS number (?P<local_as>\S+)"
    ),
    "BGP generic scan interval ": r"(?P<generic_scan_interval_seconds>\d+) secs",
    "Non-stop routing is ": r"(?P<non_stop_routing>.+)",
    "BGP table state:": r"(?P<table_state>.+)",
    "Table ID:": r"(?P<table_id>\S+)\s+RD version: (?P<rd_version>\d+)",
    "BGP main routing table version ": r"(?P<table_version>\d+)",
    "BGP NSR Initial initsync version ": (
        r"(?P<initial_sync_version>\d+) \((?P<initial_sync_status>.+)\)"
    ),
    "BGP NSR/ISSU Sync-Group versions ": r"(?P<sync_group_versions>\S+)",
    "Dampening ": r"(?P<dampening>.+)",
    "BGP scan interval ": r"(?P<scan_interval_seconds>\d+) secs",
}


def _rows(
    result: _Process, output: str, heading: str
) -> Iterator[tuple[str, str, str, str]]:
    # A long IPv6 peer can wrap before the first statistic.
    output = re.sub(
        r"(?m)([\da-fA-F]*:[\da-fA-F:]+)[ \t]*\r?\n[ \t]+(?=\d+[: \t]|-\S*\s)",
        r"\1 ",
        output,
    )
    header = prefix = status = ""
    pending = False
    for line in map(str.strip, output.splitlines()):
        if " ".join(line.split()) == heading:
            header = line
        elif not header:
            read_fields(
                result,
                line,
                _FIELDS,
                {
                    "generic_scan_interval_seconds",
                    "rd_version",
                    "table_version",
                    "initial_sync_version",
                    "scan_interval_seconds",
                },
            )
        elif m := re.fullmatch(r"(\S+)\s+([\da-fA-F.:]+/\d+)(?:\s+(.+))?", line):
            if pending:
                raise ValueError(line)
            status, prefix = m[1], m[2]
            pending = not m[3]
            if m[3]:
                yield prefix, status, m[3], header
        elif prefix and (
            m := re.fullmatch(
                r"(?:([^.:\s]+)\s+)?((?!\d+:\d+:\d+\.)[\da-fA-F]*[.:][\da-fA-F.:]+\s+.+)",
                line,
            )
        ):
            yield prefix, m[1] or status, m[2], header
            pending = False
        elif line and "Flaps" in header:
            raise ValueError(line)
    if pending or not header:
        raise ValueError(f"Missing {heading} table or incomplete path: {prefix}")


@register(OS.CISCO_IOSXR, "show bgp ipv6 unicast dampened-paths")
@register(OS.CISCO_IOSXR, "show bgp dampened-paths")
class ShowBgpDampenedPathsParser(BaseParser[Result, "ResultWithNulls"]):
    """Read show bgp dampened-paths."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING, ParserTag.BGP})

    @classmethod
    def parse(cls, output: str) -> Result:
        """Parse the command output."""
        result = Result(networks={})
        for prefix, status, line, _ in _rows(result, output, "Network From Reuse Path"):
            peer, reuse, *path, origin = line.split()
            peers = result["networks"].setdefault(prefix, {})
            if not path or peer in peers:
                raise ValueError(line)
            peers[peer] = Path(
                status=status, reuse=reuse, as_path=" ".join(path), origin=origin
            )
        return result


def _flap_columns(line: str, header: str) -> list[str]:
    starts = [
        header.index(label) - header.index("From")
        for label in ("Flaps", "Duration", "Reuse", "Path")
    ]
    cells = aligned_cells(line, *starts)
    if cells[0] == line.split()[0] and all(not line[i - 1 : i].strip() for i in starts):
        return cells
    # Compact rows and long peers can shift the statistic columns.
    return line.split(maxsplit=4)


@register(OS.CISCO_IOSXR, "show bgp ipv6 unicast flap-statistics")
class ShowBgpFlapStatisticsParser(BaseParser[FlapResult, "FlapResultWithNulls"]):
    """Read the extended table with Flaps and Duration columns."""

    tags: ClassVar[frozenset[ParserTag]] = ShowBgpDampenedPathsParser.tags

    @classmethod
    def parse(cls, output: str) -> FlapResult:
        """Keep blank statistics separate from the AS path."""
        result = FlapResult(networks={})
        heading = "Network From Flaps Duration Reuse Path"
        for prefix, status, line, header in _rows(
            result, without_prompt(output), heading
        ):
            columns = _flap_columns(line, header)
            if len(columns) != 5 or len(columns[-1].split()) < 2:
                raise ValueError(line)
            peer, count, duration, reuse, path = columns
            ip_address(peer)
            peers = result["networks"].setdefault(prefix, {})
            check_new(peers, peer, line)
            *ases, origin = path.split()
            entry = FlapPath(status=status, as_path=" ".join(ases), origin=origin)
            if count and not placeholder(count):
                if not count.isdecimal():
                    raise ValueError(line)
                entry["flaps"] = int(count)
            if duration and not placeholder(duration):
                entry["duration"] = duration
            if reuse and not placeholder(reuse):
                entry["reuse"] = reuse
            peers[peer] = entry
        return result
