"""Parse 'show stats port summary' on Cisco AireOS."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.cisco_aireos._aireos import (
    Port,
    aligned,
    assign,
    cells,
    heading,
    lines,
    put,
    table,
)
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.cisco_aireos.show_stats_port_summary import (
        ShowStatsPortSummaryResultWithNulls,
    )


class Counters(TypedDict, total=False):
    """Traffic, error, and collision counters."""

    packets_in: int
    packets_out: int
    packets_in_bcast: int
    packets_in_errors: int
    packets_out_errors: int
    collisions: int


class PortCounters(Counters, total=False):
    """Link status and counters on one port."""

    link_status: str


class ShowStatsPortSummaryResult(TypedDict):
    """Port statistics with a separate total row."""

    ports: dict[Port, PortCounters]
    total: NotRequired[Counters]


_COLUMNS = (
    ("packets_in", int),
    ("packets_out", int),
    ("packets_in_bcast", int),
    ("packets_in_errors", int),
    ("packets_out_errors", int),
    ("collisions", int),
)


@register(OS.CISCO_AIREOS, "show stats port summary")
class ShowStatsPortSummaryParser(
    BaseParser[ShowStatsPortSummaryResult, "ShowStatsPortSummaryResultWithNulls"]
):
    """Parse 'show stats port summary'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.INTERFACES})

    @classmethod
    def parse(cls, output: str) -> ShowStatsPortSummaryResult:
        """Read per-port counters and the printed totals."""
        rows = lines(output)
        if heading(rows[0]) != "Link Pkts In Pkts In Pkts Out":
            raise ValueError(rows[0])
        result = ShowStatsPortSummaryResult(ports={})
        for row in table(
            rows[1:], "Pr Status Pkts In Pkts Out Bcast Errors Errors Collisions"
        ):
            parts = row.split()
            total = parts[0] == "Total"
            if len(parts) != (7 if total else 8):
                starts = [part.start() for part in re.finditer("-+", rows[2])]
                fixed = aligned(row, starts[1:] if total else starts)
                if not fixed or len(fixed) != (7 if total else 8):
                    raise ValueError(f"Invalid port counters: {row}")
                parts = fixed
            values = cells(row, _COLUMNS, parts[-6:])
            if total:
                if "total" in result:
                    raise ValueError(f"Repeated total: {row}")
                result["total"] = cast(Counters, values)
            else:
                assign(values, "link_status", parts[1], row)
                put(result["ports"], parts[0], cast(PortCounters, values), row)
        return result
