"""Parse IOS-XE SerDes slot counters."""

from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._cli import TimedHeader, timed_header
from ._fields import cli_lines, number_fields
from ._security import NUMBER, Lines

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_hardware_slot_serdes_statistics import (
        ShowSerdesStatisticsResultWithNulls,
    )

Slot = Annotated[str, SchemaDoc("Slot identifier.")]
Link = Annotated[str, SchemaDoc("Link identifier.")]


class Received(TypedDict, total=False):
    """Traffic received from a slot."""

    packets_high: int
    packets_low: int
    packets_bad: int
    packets_dropped: int
    bytes_high: int
    bytes_low: int
    bytes_bad: int
    bytes_dropped: int
    packets_looped: int
    packets_error: int
    bytes_looped: int
    qstat_count: int
    flow_ctrl_count: int


class Sent(TypedDict, total=False):
    """Traffic sent to a slot."""

    packets_high: int
    packets_low: int


class LinkCounts(TypedDict, total=False):
    """Reported directions of traffic for one link."""

    from_slot: Received
    to_slot: Sent


class ShowSerdesStatisticsResult(TimedHeader):
    """Directional counters by slot and link."""

    slots: dict[Slot, dict[Link, LinkCounts]]


_PRIORITY = rf"High:\s*{NUMBER}\s+Low:\s*{NUMBER}"
_TOTALS = _PRIORITY + rf"\s+Bad:\s*{NUMBER}\s+Dropped:\s*{NUMBER}"


def _received(lines: Lines) -> Received:
    fields: dict[str, int] = {}
    for label, key in (("Pkts", "packets"), ("Bytes", "bytes")):
        if row := lines.take(rf"{label}\s+{_TOTALS}"):
            fields.update(
                number_fields(
                    row, f"{key}_high", f"{key}_low", f"{key}_bad", f"{key}_dropped"
                )
            )
    if row := lines.take(rf"Pkts\s+Looped:\s*{NUMBER}\s+Error:\s*{NUMBER}"):
        fields.update(number_fields(row, "packets_looped", "packets_error"))
    if row := lines.take(rf"Bytes Looped\s+{NUMBER}"):
        fields.update(number_fields(row, "bytes_looped"))
    if row := lines.take(rf"Qstat count:\s*{NUMBER}\s+Flow ctrl count:\s*{NUMBER}"):
        fields.update(number_fields(row, "qstat_count", "flow_ctrl_count"))
    if not fields:
        raise ValueError(f"Missing SerDes counters: {lines.next_line}")
    return cast(Received, fields)


@register(
    OS.CISCO_IOSXE,
    r"show platform hardware slot (?P<slot>\S+) serdes statistics",
    doc_template="show platform hardware slot <slot> serdes statistics",
)
class ShowSerdesStatisticsParser(
    BaseParser[ShowSerdesStatisticsResult, "ShowSerdesStatisticsResultWithNulls"]
):
    """Parse SerDes slot counters."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.PLATFORM})

    @classmethod
    def parse(cls, output: str) -> ShowSerdesStatisticsResult:
        """Read SerDes slot counters."""
        lines = Lines.from_rows(cli_lines(output))
        result = ShowSerdesStatisticsResult(slots={}, **timed_header(lines))
        while lines.rows:
            row = lines.expect(r"(From|To) Slot (\S+)-Link (\S+)")
            link = (
                result["slots"].setdefault(row[2], {}).setdefault(row[3], LinkCounts())
            )
            if row[1] == "From" and "from_slot" not in link:
                link["from_slot"] = _received(lines)
            elif row[1] == "To" and "to_slot" not in link:
                packets = lines.expect(rf"Pkts\s+{_PRIORITY}")
                link["to_slot"] = cast(
                    Sent, number_fields(packets, "packets_high", "packets_low")
                )
            else:
                raise ValueError(f"Duplicate link: {row[0]}")
        if not result["slots"]:
            raise ValueError("Missing SerDes slots")
        return result
