"""IOS-XR LSLIB producer sessions and NLRI statistics."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._cli_lines import aligned_cells, check_new, fields
from ._igp_lines import NUMBER, Lines, numbers

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_lslib_server_producer import ResultWithNulls

ProducerName = Annotated[str, SchemaDoc("LSLIB producer name.")]
InstanceId = Annotated[str, SchemaDoc("Producer instance identifier.")]
NlriType = Annotated[str, SchemaDoc("NLRI type or the printed Total row.")]


class Counts(TypedDict, total=False):
    """Operation counts for one NLRI type."""

    update: int
    delete: int
    error: int


class Operations(TypedDict):
    """Initial synchronization and cumulative values."""

    initial_data: Counts
    cumulative: Counts


class Statistics(TypedDict, total=False):
    """Start and end markers and per-type counts."""

    sod: int
    eod: int
    nlri: dict[NlriType, Operations]


class Producer(TypedDict, total=False):
    """Connection state of one producer instance."""

    local_identifier: str
    connected_at: str
    up_time: str
    sod_received_at: str
    eod_received_at: str
    eod_pending: str
    eod_timer_running: str
    checkpointed: str
    statistics: Statistics


class Result(TypedDict):
    """Producers keyed by name and instance."""

    producers: dict[ProducerName, dict[InstanceId, Producer]]


_FIELDS = (
    r"Local Identifier: (?P<local_identifier>\S+)",
    r"Connected at: (?P<connected_at>.+)",
    r"Up Time: (?P<up_time>.+)",
    r"SOD received at: (?P<sod_received_at>.+)",
    r"EOD received at: (?P<eod_received_at>.+)",
    r"EOD Pending: (?P<eod_pending>.+)",
    r"EOD Timer running: (?P<eod_timer_running>.+)",
    r"Checkpointed: (?P<checkpointed>.+)",
)


def _table(lines: Lines) -> dict[str, Operations]:
    header = lines.require(r"NLRI(?:\s+Update\s+Delete\s+Error){2}")
    data: dict[str, Operations] = {}
    pattern = r"(.+?)" + (rf"\s+{NUMBER}" * 6)
    starts = [m.start() for m in re.finditer(r"\S+", header[0])][1:]
    while lines.line and not lines.line.startswith("Producer:"):
        row = lines.require(".+")[0]
        m = re.fullmatch(pattern, row)
        if not m:
            cells = aligned_cells(row, *starts)
            if not any(cells[1:]):
                raise ValueError(row)
            m = re.fullmatch(pattern, " ".join(cell or "-" for cell in cells))
            if not m:
                raise ValueError(row)
        check_new(data, m[1], m[0])
        data[m[1]] = Operations(
            initial_data=cast(Counts, numbers(update=m[2], delete=m[3], error=m[4])),
            cumulative=cast(Counts, numbers(update=m[5], delete=m[6], error=m[7])),
        )
    if not data:
        raise ValueError(lines.line or "Missing NLRI counters")
    return data


def _statistics(lines: Lines) -> Statistics:
    stats: Statistics = {}
    if lines.take("Markers"):
        while fields(
            stats, lines.line, (r"SOD\s+(?P<n_sod>\S+)", r"EOD\s+(?P<n_eod>\S+)")
        ):
            lines.require(".+")
    if lines.take(r"InitialData\s+Cumulative"):
        stats["nlri"] = _table(lines)
    if not stats:
        raise ValueError(lines.line or "Missing producer statistics")
    return stats


@register(OS.CISCO_IOSXR, "show lslib server producer detail")
class ShowLslibServerProducerParser(BaseParser[Result, "ResultWithNulls"]):
    """Read LSLIB producer sessions and NLRI statistics."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> Result:
        """Parse the CLI output."""
        lines = Lines(output)
        lines.require("LSLIB Server - Producer Information")
        result = Result(producers={})
        while lines.line:
            name = lines.require(r"Producer: (\S+)")[1]
            m = lines.require(r"Instance Identifier: (\S+)")
            instances = result["producers"].setdefault(name, {})
            check_new(instances, m[1], m[0])
            entry: Producer = {}
            while fields(entry, lines.line, _FIELDS):
                lines.require(".+")
            if lines.take("Statistics:"):
                entry["statistics"] = _statistics(lines)
            instances[m[1]] = entry
        if not result["producers"]:
            raise ValueError("Missing LSLIB producers")
        return result
