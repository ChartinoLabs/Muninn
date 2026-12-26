"""Parse 'show wireless stats mobility' on IOS-XE."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._fields import add, counter_value, named_blocks, system_lines
from ._wireless_counters import wireless_counters

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_wireless_stats_mobility import (
        ShowWirelessStatsMobilityResultWithNulls,
    )

CounterName = Annotated[str, SchemaDoc("Mobility event counter label.")]
Response = Annotated[str, SchemaDoc("Export anchor response status.")]


class ExportAnchor(TypedDict):
    """Export anchor requests and responses in each direction."""

    request_sent: NotRequired[int]
    response_received: NotRequired[dict[Response, int]]
    request_received: NotRequired[int]
    response_sent: NotRequired[dict[Response, int]]


class MobilityEvents(TypedDict, total=False):
    """Mobility counters grouped by event."""

    joined_as: dict[CounterName, int]
    delete: dict[CounterName, int]
    role_changes: dict[CounterName, int]
    roam_stats: dict[CounterName, int]
    anchor_request: dict[CounterName, int]
    handoff_status_received: dict[CounterName, int]
    handoff_status_sent: dict[CounterName, int]
    export_anchor: ExportAnchor


class MmifEvents(TypedDict):
    """MMIF counters and the breakdown of internal errors."""

    counters: NotRequired[dict[CounterName, int]]
    mmif_internal_errors: NotRequired[dict[CounterName, int]]


class ShowWirelessStatsMobilityResult(TypedDict):
    """Mobility, MM, and MMIF event statistics."""

    mobility_event_statistics: NotRequired[MobilityEvents]
    mm_mobility_event_statistics: NotRequired[dict[CounterName, int]]
    mmif_mobility_event_statistics: NotRequired[MmifEvents]


_SECTION = re.compile(
    r"(Mobility event statistics|MM(?:IF)? mobility event statistics):"
)
_EVENT = re.compile(
    r"(Joined as|Delete|Role changes|Roam stats|Anchor Request|"
    r"Handoff Status Received|Handoff Status Sent|Export Anchor)"
)
_EXPORT = re.compile(
    r"(Request Sent|Request Received|Response Received|Response Sent)\s*:\s*(.*)"
)


def _export_anchor(lines: list[str]) -> ExportAnchor:
    result: dict = {}
    responses: dict[str, list[str]] = {}
    current = None
    for line in lines:
        if match := _EXPORT.fullmatch(line):
            key = match[1].lower().replace(" ", "_")
            if key.startswith("response_") and not match[2]:
                current = []
                add(responses, key, current, line)
            elif key.startswith("request_") and match[2]:
                current = None
                add(result, key, counter_value(match[2], line), line)
            else:
                raise ValueError(f"Invalid export anchor field: {line}")
        elif current is not None:
            current.append(line)
        else:
            raise ValueError(f"Unexpected export anchor counter: {line}")
    for key, rows in responses.items():
        result[key] = wireless_counters(rows)
    return cast(ExportAnchor, {k: v for k, v in result.items() if v is not None})


def _events(lines: list[str]) -> MobilityEvents:
    result: dict = {}
    for heading, rows in named_blocks(lines, _EVENT).items():
        if not rows:
            raise ValueError(f"Missing counters under {heading}")
        key = heading.lower().replace(" ", "_")
        if heading == "Export Anchor":
            result[key] = _export_anchor(rows)
        else:
            result[key] = wireless_counters(rows)
    return cast(MobilityEvents, result)


def _mmif(lines: list[str]) -> MmifEvents:
    result = MmifEvents()
    if "MMIF internal errors:" in lines:
        start = lines.index("MMIF internal errors:")
        result["mmif_internal_errors"] = wireless_counters(lines[start + 1 :])
        lines = lines[:start]
    if lines:
        result["counters"] = wireless_counters(lines)
    if not result:
        raise ValueError("Missing MMIF event statistics")
    return result


@register(OS.CISCO_IOSXE, "show wireless stats mobility")
class ShowWirelessStatsMobilityParser(
    BaseParser[
        ShowWirelessStatsMobilityResult, "ShowWirelessStatsMobilityResultWithNulls"
    ]
):
    """Read each mobility event statistics section."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.WIRELESS})

    @classmethod
    def parse(cls, output: str) -> ShowWirelessStatsMobilityResult:
        """Keep repeated counter labels in their respective groups."""
        result = ShowWirelessStatsMobilityResult()
        lines = system_lines(output, cls.command)
        for heading, rows in named_blocks(lines, _SECTION).items():
            if heading == "Mobility event statistics":
                result["mobility_event_statistics"] = _events(rows)
            elif heading == "MM mobility event statistics":
                result["mm_mobility_event_statistics"] = wireless_counters(rows)
            else:
                result["mmif_mobility_event_statistics"] = _mmif(rows)
        return result
