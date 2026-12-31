"""Parse Huawei SmartAX display ont info summary ont output."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.huawei_smartax._smartax_fields import (
    FSP,
    WAIT,
    Location,
    OntId,
    blocks,
    columns,
    counts,
    insert,
    lines,
    match,
    port,
    present,
    table,
)
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.huawei_smartax.display_ont_info_summary_ont import (
        DisplayOntInfoSummaryOntResultWithNulls,
    )


class Ont(TypedDict, total=False):
    """ONT history, identity and readings from both summary tables."""

    run_state: str
    last_up_time: str
    last_down_time: str
    last_down_cause: str
    sn: str
    type: str
    distance_m: int
    rx_power_dbm: float
    tx_power_dbm: float
    description: str


class Port(TypedDict):
    """ONTs on one PON port and reported counts."""

    total: NotRequired[int]
    online: NotRequired[int]
    onts: dict[OntId, Ont]


class DisplayOntInfoSummaryOntResult(TypedDict):
    """Summaries by PON port."""

    ports: dict[Location, Port]


_TOTAL = rf"In port ({FSP}), the total of ONTs are:\s*(\S+), online:\s*(\S+)"
_TIME = r"(\d+[-/]\d+[-/]\d+\s+\d+:\d+:\d+|[^\s:]+)"
_HISTORY = rf"(\d+)\s+(\S+)\s+{_TIME}\s+{_TIME}(?:\s+(.+))?"
_KEYS = ("run_state", "last_up_time", "last_down_time", "last_down_cause")
_OPTICS = r"(\d+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)(?:\s+(.+))?"


def _fill_empty_times(row: str, header: str) -> str:
    # Preserve the position of a missing timestamp before a multi-word cause.
    up, down, cause = (
        header.index(label) for label in ("UpTime", "DownTime", "DownCause")
    )
    for start, end in ((up, down), (down, cause)):
        if not row[start:end].strip():
            row = row[:start].ljust(start) + "-" + row[start + 1 :]
    return row


def _history(rows: list[str]) -> dict[str, Ont]:
    onts: dict[str, Ont] = {}
    for row in table(
        rows, "ONT Run Last Last Last", "ID State UpTime DownTime DownCause"
    ):
        found = match(_HISTORY, _fill_empty_times(row, rows[1]))
        data = {
            key: value
            for key, value in zip(_KEYS, found.groups()[1:], strict=True)
            if value and present(value)
        }
        insert(onts, found[1], cast(Ont, data), row)
    return onts


def _optics(rows: list[str], onts: dict[str, Ont]) -> None:
    seen: set[str] = set()
    for row in table(
        rows, "ONT SN Type Distance Rx/Tx power Description", "ID (m) (dBm)"
    ):
        found = match(_OPTICS, row)
        index = found[1]
        if index not in onts or index in seen:
            raise ValueError(f"Unmatched or duplicate ONT: {row}")
        seen.add(index)
        power = found[5]
        if present(power):
            pair = re.fullmatch(r"(N/A|[^/]+)/(N/A|[^/]+)", power, re.I)
            if not pair:
                raise ValueError(f"Invalid Rx/Tx power: {row}")
            rx, tx = pair.groups()
        else:
            rx = tx = ""
        values = columns(
            row,
            [found[2], found[3], found[4], rx, tx],
            ("sn", "type", "distance_m", "rx_power_dbm", "tx_power_dbm"),
            distance_m=int,
            rx_power_dbm=float,
            tx_power_dbm=float,
        )
        if found[6] and present(found[6]):
            values["description"] = found[6]
        onts[index].update(cast(Ont, values))


@register(OS.HUAWEI_SMARTAX, "display ont info summary ont")
class DisplayOntInfoSummaryOntParser(
    BaseParser[
        DisplayOntInfoSummaryOntResult, "DisplayOntInfoSummaryOntResultWithNulls"
    ]
):
    """Parse display ont info summary ont."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.INTERFACES, ParserTag.INVENTORY}
    )

    @classmethod
    def parse(cls, output: str) -> DisplayOntInfoSummaryOntResult:
        """Read the reported ont info summary ont data."""
        ports: dict[str, Port] = {}
        for header, rows in blocks(lines(output, WAIT), _TOTAL):
            start = next(
                (i for i, row in enumerate(rows[1:], 1) if row.startswith("ONT ")),
                len(rows),
            )
            onts = _history(rows[:start])
            if start < len(rows):
                _optics(rows[start:], onts)
            summary = counts(header[0], total=header[2], online=header[3])
            entry = cast(Port, dict(summary, onts=onts))
            insert(ports, port(header[1]), entry, header[0])
        return {"ports": ports}
