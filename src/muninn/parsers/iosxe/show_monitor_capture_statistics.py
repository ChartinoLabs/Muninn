"""Parse IOS-XE capture statistics and capture stop replies."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.tags import ParserTag

from ._cli import NUMBER, UNSET, command_body
from ._fields import cli_lines

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_monitor_capture_statistics import (
        ShowMonitorCaptureStatisticsResultWithNulls,
    )


class ShowMonitorCaptureStatisticsResult(TypedDict):
    """Software capture counters, ASIC drops, and the stopped capture point."""

    capture_duration_seconds: NotRequired[int]
    packets_received: NotRequired[int]
    packets_dropped: NotRequired[int]
    packets_oversized: NotRequired[int]
    packets_errored: NotRequired[int]
    packets_sent: NotRequired[int]
    bytes_received: NotRequired[int]
    bytes_dropped: NotRequired[int]
    bytes_oversized: NotRequired[int]
    bytes_errored: NotRequired[int]
    bytes_sent: NotRequired[int]
    bytes_dropped_in_asic: NotRequired[int]
    stopped_capture_point: NotRequired[str]


_COUNTER = re.compile(
    rf"(capture duration|bytes dropped in asic|(?:packets|bytes) "
    rf"(?:received|dropped|oversized|errored|sent))\s+-\s+({NUMBER})( seconds)?",
    re.I,
)


def _counter(match: re.Match[str], line: str) -> tuple[str, str]:
    key = match[1].lower().replace(" ", "_")
    value = match[2]
    if key == "capture_duration":
        if value.isdecimal() and not match[3]:
            raise ValueError(f"Missing duration unit: {line}")
        key += "_seconds"
    elif match[3]:
        raise ValueError(f"Invalid capture counter unit: {line}")
    return key, value


@register(
    OS.CISCO_IOSXE,
    r"monitor capture (?P<name>[^\s|]+) stop",
    doc_template="monitor capture <name> stop",
)
@register(
    OS.CISCO_IOSXE,
    r"show monitor capture (?P<name>[^\s|]+) capture-statistics",
    doc_template="show monitor capture <name> capture-statistics",
)
class ShowMonitorCaptureStatisticsParser(
    BaseParser[
        ShowMonitorCaptureStatisticsResult,
        "ShowMonitorCaptureStatisticsResultWithNulls",
    ]
):
    """Parse IOS-XE capture statistics and capture stop replies."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> ShowMonitorCaptureStatisticsResult:
        """Keep the smaller set of counters printed on stop."""
        lines = cli_lines(command_body(output, r"monitor capture \S+ stop"))
        if not lines or lines[0].lower() != "capture statistics collected at software:":
            raise ValueError(f"Invalid capture statistics heading: {lines[:1]}")
        fields: dict[str, object] = {}
        seen: set[str] = set()
        for line in lines[1:]:
            if match := _COUNTER.fullmatch(line):
                key, value = _counter(match, line)
            elif match := re.fullmatch(r"Stopped capture point\s*:\s*(\S+)", line):
                key, value = "stopped_capture_point", match[1]
            else:
                raise ValueError(f"Invalid capture statistic: {line}")
            if key in seen:
                raise ValueError(f"Duplicate capture statistic: {line}")
            seen.add(key)
            if value.casefold() not in UNSET:
                fields[key] = value if key == "stopped_capture_point" else int(value)
        if not fields:
            raise ValueError("Missing capture counters")
        return cast(ShowMonitorCaptureStatisticsResult, fields)
