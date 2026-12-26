"""Parse IOS-XE show sdwan appqoe aoim-statistics output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._appqoe import Optimizer, banner, flag, properties
from ._fields import CELL, add, is_placeholder
from ._isis import aligned_row
from ._security import Lines

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_sdwan_appqoe_aoim_statistics import (
        ShowSdwanAppqoeAoimStatisticsResultWithNulls,
    )

PeerId = Annotated[str, SchemaDoc("AOIM peer ID.")]


class OptimizerInfo(TypedDict):
    """Optimizer version and local registration or peer compatibility."""

    version: NotRequired[str]
    registered: NotRequired[bool]
    incompatible: NotRequired[bool]


class LocalStatistics(TypedDict):
    """Local AO count and registration table."""

    number_of_aos: NotRequired[int]
    aos: NotRequired[dict[Optimizer, OptimizerInfo]]


class Peer(TypedDict):
    """AO count and compatibility table for a peer."""

    peer_num_aos: NotRequired[int]
    aos: NotRequired[dict[Optimizer, OptimizerInfo]]


class PeerStatistics(TypedDict):
    """Peer count and reports."""

    number_of_peers: NotRequired[int]
    peers: NotRequired[dict[PeerId, Peer]]


class ShowSdwanAppqoeAoimStatisticsResult(TypedDict):
    """AOIM synchronization, local AOs, and peer AOs."""

    total_number_of_peer_syncs: NotRequired[int]
    current_number_of_peer_syncs_in_progress: NotRequired[int]
    number_of_peer_re_syncs_needed: NotRequired[int]
    total_passthrough_connections_due_to_peer_version_mismatch: NotRequired[int]
    aoim_db_size_bytes: NotRequired[int]
    local_ao_statistics: NotRequired[LocalStatistics]
    peer_statistics: NotRequired[PeerStatistics]


def _aos(lines: Lines, column: str) -> dict[str, OptimizerInfo]:
    header = lines.expect(rf"AO\s+Version\s+{column}")
    starts = [0, header[0].index("Version"), header[0].index(column)]
    aos: dict[str, OptimizerInfo] = {}
    pattern = re.compile(rf"(\S+)\s+({CELL})\s+({CELL})")
    while lines.rows and not lines.next_line.startswith(
        ("Peer ID:", "PEER Statistics")
    ):
        line = lines.rows.popleft()
        if len(line.split()) == 1:
            if len(line) < starts[1] or not lines.rows:
                raise ValueError(f"Invalid AO row: {line}")
            line += " " + lines.rows.popleft()
        row = pattern.fullmatch(line) or pattern.fullmatch(
            aligned_row(line, pattern, starts)
        )
        if not row:
            raise ValueError(f"Invalid AO row: {line}")
        info = OptimizerInfo()
        if not is_placeholder(row[2]):
            info["version"] = row[2]
        if not is_placeholder(row[3]):
            if column == "Registered":
                info["registered"] = flag(row[3], row[0])
            else:
                info["incompatible"] = flag(row[3], row[0])
        add(aos, row[1], info, row[0])
    if not aos:
        raise ValueError(f"Missing AO rows before {lines.next_line or 'end of output'}")
    return aos


def _peers(lines: Lines) -> PeerStatistics:
    lines.expect("-+")
    stats = PeerStatistics()
    if (count := lines.number(r"Number Of Peers\s*:\s*(.+)")) is not None:
        stats["number_of_peers"] = count
    while lines.rows:
        row = lines.expect(r"Peer ID:\s*(\S+)")
        peer = Peer()
        if (count := lines.number(r"Peer Num AOs\s*:\s*(.+)")) is not None:
            peer["peer_num_aos"] = count
        if lines.next_line.split()[:1] == ["AO"]:
            peer["aos"] = _aos(lines, "InCompatible")
        add(stats.setdefault("peers", {}), row[1], peer, row[0])
    if not stats:
        raise ValueError("Missing peer statistics")
    return stats


@register(OS.CISCO_IOSXE, "show sdwan appqoe aoim-statistics")
class ShowSdwanAppqoeAoimStatisticsParser(
    BaseParser[
        ShowSdwanAppqoeAoimStatisticsResult,
        "ShowSdwanAppqoeAoimStatisticsResultWithNulls",
    ]
):
    """Parse show sdwan appqoe aoim-statistics."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SDWAN})

    @classmethod
    def parse(cls, output: str) -> ShowSdwanAppqoeAoimStatisticsResult:
        """Read show sdwan appqoe aoim-statistics output."""
        lines = banner(output, cls.command, "AOIM Statistics")
        result = cast(
            ShowSdwanAppqoeAoimStatisticsResult,
            properties(lines, ShowSdwanAppqoeAoimStatisticsResult),
        )
        if lines.take("LOCAL AO Statistics"):
            lines.expect("-+")
            local = LocalStatistics()
            if (count := lines.number(r"Number Of AOs\s*:\s*(.+)")) is not None:
                local["number_of_aos"] = count
            if lines.next_line.split()[:1] == ["AO"]:
                local["aos"] = _aos(lines, "Registered")
            if not local:
                raise ValueError(f"Missing local statistics: {lines.next_line}")
            result["local_ao_statistics"] = local
        if lines.take("PEER Statistics"):
            result["peer_statistics"] = _peers(lines)
        lines.finish()
        return result
