"""Parse IOS-XE global QFP packet and octet drops."""

from typing import TYPE_CHECKING, ClassVar, NotRequired

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.tags import ParserTag

from ._cli import TimedHeader, timed_header
from ._fields import cli_lines
from ._security import Lines
from .show_drops_history_qfp import DropReason
from .show_platform_hardware_qfp_interface_if_name_statistics import (
    TrafficCounts,
    traffic_counts,
)

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_hardware_qfp_statistics_drop_clear import (
        ShowQfpStatisticsDropClearResultWithNulls,
    )


class ShowQfpStatisticsDropClearResult(TimedHeader):
    """Drop counts and last clearing time."""

    last_clearing: NotRequired[str]
    global_drop_stats: dict[DropReason, TrafficCounts]


@register(
    OS.CISCO_IOSXE,
    r"show platform hardware qfp (?P<status>\w+) statistics drop",
    doc_template="show platform hardware qfp <status> statistics drop",
)
@register(
    OS.CISCO_IOSXE,
    r"show platform hardware qfp (?P<status>\w+) statistics drop clear",
    doc_template="show platform hardware qfp <status> statistics drop clear",
)
class ShowQfpStatisticsDropClearParser(
    BaseParser[
        ShowQfpStatisticsDropClearResult, "ShowQfpStatisticsDropClearResultWithNulls"
    ]
):
    """Parse global QFP packet and octet drops."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.PLATFORM})

    @classmethod
    def parse(cls, output: str) -> ShowQfpStatisticsDropClearResult:
        """Read global QFP packet and octet drops."""
        lines = Lines.from_rows(cli_lines(output))
        result = ShowQfpStatisticsDropClearResult(
            global_drop_stats={}, **timed_header(lines)
        )
        if clearing := lines.value(r"Last clearing of QFP drops statistics\s*:\s*(.+)"):
            result["last_clearing"] = clearing
        lines.expect(r"-+")
        heading = lines.expect(r"Global Drop Stats\s+(Packets)\s+(Octets)")
        result["global_drop_stats"] = traffic_counts(lines, heading)
        lines.finish()
        return result
