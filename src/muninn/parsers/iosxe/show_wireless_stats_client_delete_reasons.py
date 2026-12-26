"""Parse show wireless stats client delete reasons on IOS-XE."""

from typing import TYPE_CHECKING, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._security import Lines
from muninn.parsers.iosxe._wireless_stats import DeleteReasons, delete_reasons
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_wireless_stats_client_delete_reasons import (
        ShowWirelessStatsClientDeleteReasonsResultWithNulls,
    )


class ShowWirelessStatsClientDeleteReasonsResult(TypedDict):
    """Client delete counters by section and reason."""

    total_client_delete_reasons: DeleteReasons


@register(OS.CISCO_IOSXE, "show wireless stats client delete reasons")
class ShowWirelessStatsClientDeleteReasonsParser(
    BaseParser[
        ShowWirelessStatsClientDeleteReasonsResult,
        "ShowWirelessStatsClientDeleteReasonsResultWithNulls",
    ]
):
    """Parse show wireless stats client delete reasons."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.WIRELESS})

    @classmethod
    def parse(cls, output: str) -> ShowWirelessStatsClientDeleteReasonsResult:
        """Read the CLI output."""
        return ShowWirelessStatsClientDeleteReasonsResult(
            total_client_delete_reasons=delete_reasons(Lines(output, cls.command))
        )
