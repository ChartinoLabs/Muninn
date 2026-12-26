"""Parse Junos 'show snmp statistics' output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated
from muninn.parsers.juniper_junos._output import (
    NUMBER,
    PLACEHOLDER,
    insert,
    output_lines,
    table_rows,
)
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.juniper_junos.show_snmp_statistics import (
        ShowSnmpStatisticsResultWithNulls,
    )


CounterName = Annotated[str, SchemaDoc("SNMP counter label.")]
Interval = Annotated[str, SchemaDoc("Dispatch interval as printed, including minutes.")]


class Performance(TypedDict):
    """SNMP response timing."""

    average_response_time_ms: NotRequired[float]


class ShowSnmpStatisticsResult(TypedDict):
    """SNMP counters by direction, performance, and dispatch intervals."""

    input: NotRequired[dict[CounterName, int]]
    v3_input: NotRequired[dict[CounterName, int]]
    output: NotRequired[dict[CounterName, int]]
    performance: NotRequired[Performance]
    requests_dispatched_to_subagents: NotRequired[dict[Interval, int]]
    responses_dispatched_to_nms: NotRequired[dict[Interval, int]]


_SECTIONS = {
    "Input:": "input",
    "V3 Input:": "v3_input",
    "Output:": "output",
    "Performance:": "performance",
    "Number of requests dispatched to subagents in last:": (
        "requests_dispatched_to_subagents"
    ),
    "Number of responses dispatched to NMS in last:": "responses_dispatched_to_nms",
}
_COUNTER = re.compile(rf"([^:,]+):\s*({NUMBER})")


def _read_counters(section: dict[str, int | float], line: str) -> None:
    for item in line.removesuffix(",").split(","):
        match = _COUNTER.fullmatch(item.strip())
        if not match:
            raise ValueError(f"Invalid counter: {line}")
        if populated(match[2]):
            insert(section, match[1], int(match[2]), line)


@register(OS.JUNIPER_JUNOS, "show snmp statistics")
class ShowSnmpStatisticsParser(
    BaseParser[ShowSnmpStatisticsResult, "ShowSnmpStatisticsResultWithNulls"]
):
    """Parse SNMP statistics and response times."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SNMP})

    @classmethod
    def parse(cls, output: str) -> ShowSnmpStatisticsResult:
        """Read each counter under its printed heading."""
        lines = output_lines(output, cls.command)
        result: dict[str, dict[str, int | float]] = {}
        section = None
        for line in table_rows(lines, "SNMP statistics:"):
            if line in _SECTIONS:
                section = {}
                name = _SECTIONS[line]
                insert(result, name, section, line)
            elif section is None:
                raise ValueError(f"Missing section: {line}")
            elif name == "performance":
                timing = re.fullmatch(
                    rf"Average response time\(ms\):\s*(\d+(?:\.\d+)?|{PLACEHOLDER})",
                    line,
                )
                if not timing:
                    raise ValueError(f"Invalid response time: {line}")
                if populated(timing[1]):
                    insert(section, "average_response_time_ms", float(timing[1]), line)
            else:
                _read_counters(section, line)
        if not any(result.values()):
            raise ValueError("Missing SNMP counters")
        return cast(ShowSnmpStatisticsResult, {k: v for k, v in result.items() if v})
