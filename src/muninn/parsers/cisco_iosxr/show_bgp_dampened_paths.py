"""Parse IOS-XR show bgp dampened-paths."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.cisco_iosxr._routing_fields import read_fields
from muninn.registry import register
from muninn.schema import NeighborAddress, Prefix
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_bgp_dampened_paths import ResultWithNulls


class Path(TypedDict):
    """Dampened path and reuse time."""

    status: str
    reuse: str
    as_path: str
    origin: str


class Result(TypedDict):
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
    networks: dict[Prefix, dict[NeighborAddress, Path]]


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


def _add_path(result: Result, prefix: str, status: str, line: str) -> None:
    peer, reuse, *path, origin = line.split()
    peers = result["networks"].setdefault(prefix, {})
    if not path or peer in peers:
        raise ValueError(line)
    peers[peer] = Path(
        status=status, reuse=reuse, as_path=" ".join(path), origin=origin
    )


@register(OS.CISCO_IOSXR, "show bgp dampened-paths")
class ShowBgpDampenedPathsParser(BaseParser[Result, "ResultWithNulls"]):
    """Read show bgp dampened-paths."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING, ParserTag.BGP})

    @classmethod
    def parse(cls, output: str) -> Result:
        """Parse the command output."""
        result = Result(networks={})
        header = False
        prefix = status = ""
        pending = False
        for line in map(str.strip, output.splitlines()):
            if re.fullmatch(r"Network\s+From\s+Reuse\s+Path", line):
                header = True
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
                    _add_path(result, prefix, status, m[3])
            elif prefix and (
                m := re.fullmatch(
                    r"(?:([^.:\s]+)\s+)?((?!\d+:\d+:\d+\.)[\da-fA-F]*[.:][\da-fA-F.:]+\s+.+)",
                    line,
                )
            ):
                _add_path(result, prefix, m[1] or status, m[2])
                pending = False
        if pending:
            raise ValueError("Incomplete dampened path")
        if not header:
            raise ValueError("Missing dampened path table")
        return result
