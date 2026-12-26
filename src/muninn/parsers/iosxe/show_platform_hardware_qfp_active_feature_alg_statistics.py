"""Parse IOS-XE QFP ALG counters and chunk pools."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import add, sparse_row
from muninn.parsers.iosxe._inspect import NUMBER, Protocol, counters
from muninn.parsers.iosxe._security import Lines
from muninn.patterns import SEPARATOR_DASH
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_hardware_qfp_active_feature_alg_statistics import (  # noqa: E501
        QfpAlgStatisticsResultWithNulls,
    )


Pool = Annotated[str, SchemaDoc("Chunk pool name.")]
_COMMAND = "show platform hardware qfp active feature alg statistics"


class AlgCounters(TypedDict, total=False):
    """Control packets and parser outcomes."""

    cntrl_pkt: int
    parser_err_drop: int
    parser_no_act: int


class ChunkPool(TypedDict, total=False):
    """Entries in a chunk pool."""

    used_entries: int
    free_entries: int


class QfpAlgStatisticsResult(TypedDict):
    """ALG protocol counters and the two sets of chunk pools."""

    alg_counters: dict[Protocol, AlgCounters]
    alg_chunk_pool: NotRequired[dict[Pool, ChunkPool]]
    common_alg_chunk_pool: NotRequired[dict[Pool, ChunkPool]]


def _table_row(lines: Lines, name: str, gaps: tuple[int, ...]) -> re.Match[str] | None:
    """Read complete rows first, then aligned blanks or a wrapped long name."""
    counts = rf"({NUMBER})" + rf"\s+({NUMBER})" * (len(gaps) - 1)
    pattern = rf"({name})\s+{counts}"
    if row := lines.take(pattern):
        return row
    line = lines.next_line
    if row := re.fullmatch(pattern, sparse_row(line, gaps)):
        lines.rows.popleft()
        return row
    if (
        len(line) > gaps[0]
        and len(lines.rows) > 1
        and re.fullmatch(counts, lines.rows[1])
    ):
        if row := re.fullmatch(pattern, line + " " + lines.rows[1]):
            lines.rows.popleft()
            lines.rows.popleft()
            return row
    return None


def _pools(lines: Lines) -> dict[str, ChunkPool]:
    header = lines.expect(r"Pool-Name\s+Used-Entries\s+Free-Entries")[0]
    gaps = (header.index("Used") - 1, header.index("Free") - 1)
    lines.expect(SEPARATOR_DASH)
    pools: dict[str, ChunkPool] = {}
    while row := _table_row(lines, r".+?", gaps):
        entry = ChunkPool(**counters(used_entries=row[2], free_entries=row[3]))
        add(pools, row[1], entry, row[0])
    if not pools:
        raise ValueError(f"Missing chunk pool entries: {lines.next_line}")
    return pools


# The only LOGIN reply reports unsupported statistics. The runtime recognizes
# that whole reply before dispatch, so it needs no additional result fields.
@register(OS.CISCO_IOSXE, _COMMAND)
@register(
    OS.CISCO_IOSXE,
    "show platform hardware qfp active feature alg statistics login clear",
)
class QfpAlgStatisticsParser(
    BaseParser[QfpAlgStatisticsResult, "QfpAlgStatisticsResultWithNulls"]
):
    """Parse ALG counters and chunk pools."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.NAT}
    )

    @classmethod
    def parse(cls, output: str) -> QfpAlgStatisticsResult:
        """Read ALG counters and chunk pools from CLI output."""
        # The capture ends with a prompt followed by a timestamp from the terminal.
        output = re.sub(r"\n--- \d+:\d+:\d+ ---\s*\Z", "", output)
        lines = Lines(output, _COMMAND)
        lines.expect("ALG counters:")
        header = lines.expect(r"ALG\s+Cntrl-Pkt\s+Parser-Err&Drop\s+Parser-No-Act")[0]
        gaps = tuple(header.index(key) - 1 for key in ("Cntrl", "Parser-E", "Parser-N"))
        lines.expect(SEPARATOR_DASH)
        result = QfpAlgStatisticsResult(alg_counters={})
        while row := _table_row(lines, r"\S+", gaps):
            entry = AlgCounters(
                **counters(
                    cntrl_pkt=row[2], parser_err_drop=row[3], parser_no_act=row[4]
                )
            )
            add(result["alg_counters"], row[1], entry, row[0])
        if not result["alg_counters"]:
            raise ValueError(f"Missing ALG counters: {lines.next_line}")
        if lines.take("ALG chunk pool:"):
            result["alg_chunk_pool"] = _pools(lines)
        if lines.take("Common ALG chunk pool:"):
            result["common_alg_chunk_pool"] = _pools(lines)
        lines.finish()
        return result
