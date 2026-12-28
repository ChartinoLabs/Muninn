"""Parse IOS-XE UTD DAQ counters by engine."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._cli import NUMBER
from muninn.parsers.iosxe._fields import add, blocks, cli_lines, counter_value
from muninn.parsers.iosxe.show_utd_engine_standard_statistics import (
    CounterName,
    EngineNumber,
)
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_utd_engine_standard_statistics_daq_all import (
        ShowUtdEngineStandardStatisticsDaqAllResultWithNulls,
    )


class DaqStatistics(TypedDict, total=False):
    """Counter labels are local to a section and can repeat in other sections."""

    daq: dict[CounterName, int]
    wcapi: dict[CounterName, int]
    vpl: dict[CounterName, int]
    cp: dict[CounterName, int]


class ShowUtdEngineStandardStatisticsDaqAllResult(TypedDict):
    """Data acquisition statistics for each reported engine."""

    engines: dict[EngineNumber, DaqStatistics]


_SECTIONS = {
    "IOS-XE DAQ Counters": "daq",
    "IOS-XE DAQ WCAPI Counters": "wcapi",
    "VPL Stats": "vpl",
    "IOS-XE DAQ CP Counters": "cp",
}
_HEADING = r"(.+?)\s*\(Engine #(\d+)\):"
# Long labels overflow the 40-character label column and abut the count.
_ROW = re.compile(rf"([A-Za-z][\w.-]*(?: [\w.-]+)*)\s+:?({NUMBER})")
_OVERFLOW = re.compile(rf"([A-Za-z][\w.-]*(?: [\w.-]+)*?[A-Za-z])({NUMBER})")


def _counters(rows: list[str]) -> dict[str, int]:
    if not rows or not re.fullmatch("-+", rows[0]):
        raise ValueError(f"Missing counter divider: {rows[:1]}")
    fields: dict[str, int | None] = {}
    for line in rows[1:]:
        if re.fullmatch(r"[\w.-]+#", line):
            # An echoed prompt can interrupt the VPL counters.
            continue
        row = _ROW.fullmatch(line) or _OVERFLOW.fullmatch(line)
        if not row or row.start(2) < 40:
            raise ValueError(f"Invalid DAQ counter: {line}")
        add(fields, row[1], counter_value(row[2], line), line)
    if not fields:
        raise ValueError("Missing DAQ counters")
    return {key: count for key, count in fields.items() if count is not None}


@register(OS.CISCO_IOSXE, "show utd engine standard statistics daq all")
class ShowUtdEngineStandardStatisticsDaqAllParser(
    BaseParser[
        ShowUtdEngineStandardStatisticsDaqAllResult,
        "ShowUtdEngineStandardStatisticsDaqAllResultWithNulls",
    ]
):
    """Read all four sections even when their labels and values run together."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SECURITY})

    @classmethod
    def parse(cls, output: str) -> ShowUtdEngineStandardStatisticsDaqAllResult:
        """Group the sections using the engine number on each heading."""
        engines: dict[str, dict[str, dict[str, int]]] = {}
        for header, rows in blocks(cli_lines(output), _HEADING):
            key = _SECTIONS.get(header[1])
            if not key:
                raise ValueError(f"Invalid DAQ section: {header[0]}")
            add(engines.setdefault(header[2], {}), key, _counters(rows), header[0])
        if not engines:
            raise ValueError("Missing UTD engines")
        return {"engines": cast(dict[str, DaqStatistics], engines)}
