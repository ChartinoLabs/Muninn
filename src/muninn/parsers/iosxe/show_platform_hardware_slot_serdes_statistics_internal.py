"""Parse IOS-XE internal SerDes statistics."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._cli import TimedHeader, timed_header
from ._fields import add, cli_lines, is_placeholder, number_fields
from ._qfp_datapath import count_fields
from ._security import NUMBER, Lines

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_hardware_slot_serdes_statistics_internal import (  # noqa: E501
        ShowSerdesStatisticsInternalResultWithNulls,
    )

Processor = Annotated[str, SchemaDoc("Processor link name.")]
Category = Annotated[str, SchemaDoc("SerDes exception category.")]
LinkId = Annotated[str, SchemaDoc("Link number.")]
Event = Annotated[str, SchemaDoc("Exception counter name.")]


class Counts(TypedDict, total=False):
    """Traffic or error counts."""

    packets: int
    bytes: int


class Errors(TypedDict, total=False):
    """Processor errors by direction."""

    rx_process: int
    tx_process: int
    rx_schedule: int
    tx_schedule: int
    rx_statistics: int
    tx_statistics: int
    rx_parity: int


class Traffic(Counts):
    """Directional traffic with associated drops and errors."""

    processor: str
    drops: NotRequired[Counts]
    errors: NotRequired[Counts]


class Link(TypedDict, total=False):
    """Link synchronization, traffic, and error details."""

    local_tx: str
    local_rx: str
    remote_tx: str
    remote_rx: str
    from_processor: Traffic
    to_processor: Traffic
    errors: Errors


class ShowSerdesStatisticsInternalResult(TimedHeader):
    """Processor links and exception counters."""

    warning: NotRequired[str]
    links: dict[Processor, Link]
    exception_counts: dict[Category, dict[LinkId, dict[Event, int]]]


_COUNTS = rf"Packets:\s*{NUMBER}\s+Bytes:\s*{NUMBER}"


def _traffic(lines: Lines, row: re.Match[str]) -> Traffic:
    fields = count_fields(row.groups()[2:], "packets", "bytes")
    entry = cast(Traffic, {"processor": row[2], **fields})
    if drops := lines.take(rf"Drops\s+{_COUNTS}"):
        entry["drops"] = cast(Counts, number_fields(drops, "packets", "bytes"))
    if errors := lines.take(rf"Errors\s+{_COUNTS}"):
        entry["errors"] = cast(Counts, number_fields(errors, "packets", "bytes"))
    return entry


def _link(lines: Lines) -> Link:
    states = {}
    for side in ("Local", "Remote"):
        if row := lines.take(rf"{side} TX (.+?), {side} RX (.+)"):
            for key, value in (("tx", row[1]), ("rx", row[2])):
                if not is_placeholder(value):
                    states[f"{side.lower()}_{key}"] = value
    link = cast(Link, states)
    while row := lines.take(rf"(From|To) (.+?)\s+{_COUNTS}"):
        if row[1] == "From" and "from_processor" not in link:
            link["from_processor"] = _traffic(lines, row)
        elif row[1] == "To" and "to_processor" not in link:
            link["to_processor"] = _traffic(lines, row)
        else:
            raise ValueError(f"Duplicate processor direction: {row[0]}")
    if lines.take("Errors:"):
        first = lines.expect(
            rf"RX/TX process: {NUMBER}/{NUMBER}, RX/TX schedule: {NUMBER}/{NUMBER}"
        )
        second = lines.expect(
            rf"RX/TX statistics: {NUMBER}/{NUMBER}, RX parity: {NUMBER}"
        )
        link["errors"] = {
            **number_fields(
                first, "rx_process", "tx_process", "rx_schedule", "tx_schedule"
            ),
            **number_fields(second, "rx_statistics", "tx_statistics", "rx_parity"),
        }
    if not link:
        raise ValueError(f"Missing link details: {lines.next_line}")
    return link


@register(
    OS.CISCO_IOSXE,
    r"show platform hardware slot (?P<slot>\S+) serdes statistics "
    r"internal",
    doc_template="show platform hardware slot <slot> serdes statistics internal",
)
class ShowSerdesStatisticsInternalParser(
    BaseParser[
        ShowSerdesStatisticsInternalResult,
        "ShowSerdesStatisticsInternalResultWithNulls",
    ]
):
    """Parse internal SerDes statistics."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.PLATFORM})

    @classmethod
    def parse(cls, output: str) -> ShowSerdesStatisticsInternalResult:
        """Read internal SerDes statistics."""
        lines = Lines.from_rows(cli_lines(output))
        result = ShowSerdesStatisticsInternalResult(
            links={}, exception_counts={}, **timed_header(lines)
        )
        if warning := lines.value("Warning: (.+)"):
            result["warning"] = warning
        while header := lines.take(r"(.+) Link:"):
            add(result["links"], header[1], _link(lines), header[0])
        lines.expect("Serdes Exception Counts:")
        while lines.rows:
            header = lines.expect(r"([^:]+):")
            group: dict[str, dict[str, int]] = {}
            add(result["exception_counts"], header[1], group, header[0])
            while row := lines.take(rf"link (\d+): (\S+):\s*{NUMBER}"):
                if row[3]:
                    add(group.setdefault(row[1], {}), row[2], int(row[3]), row[0])
        if not result["links"]:
            raise ValueError("Missing processor links")
        return result
