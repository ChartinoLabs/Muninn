"""Parse IOS-XE BQS channel statistics."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._fields import ReportHeader, add, cli_lines, report_header
from ._security import PLACEHOLDER, Lines, has_value, table_fields
from .show_platform_hardware_qfp_bqs_mapping import Channel

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_hardware_qfp_bqs_statistics_channel_all import (  # noqa: E501
        ShowQfpBqsStatisticsChannelAllResultWithNulls,
    )


ChannelRange = Annotated[str, SchemaDoc("Channel number or range in the legend.")]


class ChannelStats(TypedDict, total=False):
    """Packet and byte counters printed in hexadecimal."""

    good_packets: int
    good_bytes: int
    bad_packets: int
    bad_bytes: int


class ShowQfpBqsStatisticsChannelAllResult(ReportHeader):
    """Channel counters and reported channel ranges."""

    io_type: str
    channels: dict[Channel, ChannelStats]
    channel_ranges: NotRequired[dict[ChannelRange, str]]


_HEX = rf"(?:[0-9A-Fa-f]+|{PLACEHOLDER})"
_COUNTERS = ("good_packets", "good_bytes", "bad_packets", "bad_bytes")


@register(
    OS.CISCO_IOSXE,
    r"show platform hardware qfp (?P<status>\w+) bqs (?P<slot>\d+) "
    r"(?P<io_type>\w+) statistics channel all",
    doc_template=(
        "show platform hardware qfp <status> bqs <slot> <io-type> "
        "statistics channel all"
    ),
)
class ShowQfpBqsStatisticsChannelAllParser(
    BaseParser[
        ShowQfpBqsStatisticsChannelAllResult,
        "ShowQfpBqsStatisticsChannelAllResultWithNulls",
    ]
):
    """Parse BQS channel statistics."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.QOS}
    )

    @classmethod
    def parse(cls, output: str) -> ShowQfpBqsStatisticsChannelAllResult:
        """Read BQS channel statistics."""
        rows = cli_lines(output)
        header = report_header(rows)
        lines = Lines.from_rows(rows)
        title = lines.expect(r"BQS (\S+) Channel Statistics")
        heading = lines.expect(r"Chan\s+GoodPkts\s+GoodBytes\s+BadPkts\s+BadBytes")
        result = ShowQfpBqsStatisticsChannelAllResult(
            **header, io_type=title[1], channels={}
        )
        while row := lines.take(rf"(\d+)\s+-(?:\s+{_HEX}){{1,4}}"):
            # Remove only the separator, preserving sparse counter positions.
            cells = table_fields(row[0].replace("-", " ", 1), heading[0])
            entry = cast(
                ChannelStats,
                {
                    key: int(value, 16)
                    for key, value in zip(_COUNTERS, cells[1:], strict=True)
                    if has_value(value)
                },
            )
            add(result["channels"], row[1], entry, row[0])
        while lines.rows:
            row = lines.expect(r"(\d+(?:-\d+)?):\s+(.+)")
            add(result.setdefault("channel_ranges", {}), row[1], row[2], row[0])
        if not result["channels"]:
            raise ValueError("Missing BQS channel statistics")
        return result
