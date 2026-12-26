"""Parse IOS-XE telemetry sensor filters and data collectors."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._fields import cli_lines, is_placeholder, named_blocks, read_fields

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_telemetry_internal_sensor import (
        ShowTelemetryInternalSensorResultWithNulls,
    )


SubscriptionId = Annotated[str, SchemaDoc("Telemetry subscription ID.")]
Collector = Annotated[
    str, SchemaDoc("Data collector name and mode as printed after DC.")
]


class Sensor(TypedDict):
    """Sensor type, filter, and subfilters for each data collector."""

    sensor_type: NotRequired[str]
    filter_type: NotRequired[str]
    filter_selector: NotRequired[str]
    data_collectors: NotRequired[dict[Collector, list[str]]]


class ShowTelemetryInternalSensorResult(TypedDict):
    """Sensors keyed by subscription ID."""

    subscriptions: dict[SubscriptionId, Sensor]


_LABELS = {
    "Sensor Type": "sensor_type",
    "Filter type": "filter_type",
    "Filter selector": "filter_selector",
}


def _collectors(lines: list[str]) -> dict[str, list[str]]:
    collectors: dict[str, list[str]] = {}
    for line in lines:
        match = re.fullmatch(r"DC:\s+(.+?),\s+SubFilter:\s*(.*)", line)
        if not match:
            raise ValueError(f"Invalid collector: {line}")
        filters = collectors.setdefault(match[1], [])
        if match[2] in filters:
            raise ValueError(f"Duplicate subfilter: {line}")
        if not is_placeholder(match[2]):
            filters.append(match[2])
    return collectors


def _sensor(lines: list[str]) -> Sensor:
    start = lines.index("Data Collectors") if "Data Collectors" in lines else len(lines)
    sensor = cast(Sensor, read_fields(lines[:start], _LABELS, set(), strict=True))
    if start < len(lines):
        sensor["data_collectors"] = _collectors(lines[start + 1 :])
    if not sensor:
        raise ValueError(f"Missing sensor details: {lines}")
    return sensor


@register(
    OS.CISCO_IOSXE,
    r"show telemetry internal sensor subscription (?P<subscription_id>\d+)",
    doc_template="show telemetry internal sensor subscription <subscription-id>",
)
@register(
    OS.CISCO_IOSXE,
    r"show telemetry internal sensor stream (?P<stream_type>[^|\s]+)",
    doc_template="show telemetry internal sensor stream <stream-type>",
)
class ShowTelemetryInternalSensorParser(
    BaseParser[
        ShowTelemetryInternalSensorResult, "ShowTelemetryInternalSensorResultWithNulls"
    ]
):
    """Parse telemetry sensor filters and data collectors."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> ShowTelemetryInternalSensorResult:
        """Keep the complete selector, including XPath unions."""
        # A hard wrap can split the interface inside a quoted XPath predicate.
        output = re.sub(r'(\[name="[^"\r\n]*)\r?\n[ \t]*([^\s"]+"\])', r"\1\2", output)
        sections = named_blocks(
            cli_lines(output), re.compile(r"Subscription ID:\s+(\d+)")
        )
        return ShowTelemetryInternalSensorResult(
            subscriptions={key: _sensor(lines) for key, lines in sections.items()}
        )
