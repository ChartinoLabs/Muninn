"""Parse IOS-XE show sdwan appqoe nat-statistics output."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.tags import ParserTag

from ._appqoe import banner, counters

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_sdwan_appqoe_nat_statistics import (
        ShowSdwanAppqoeNatStatisticsResultWithNulls,
    )


class ShowSdwanAppqoeNatStatisticsResult(TypedDict):
    """NAT entry and port counters."""

    insert_success: NotRequired[int]
    delete_success: NotRequired[int]
    duplicate_entries: NotRequired[int]
    allocation_failures: NotRequired[int]
    port_alloc_success: NotRequired[int]
    port_alloc_failures: NotRequired[int]
    port_free_success: NotRequired[int]
    port_free_failures: NotRequired[int]


@register(OS.CISCO_IOSXE, "show sdwan appqoe nat-statistics")
class ShowSdwanAppqoeNatStatisticsParser(
    BaseParser[
        ShowSdwanAppqoeNatStatisticsResult,
        "ShowSdwanAppqoeNatStatisticsResultWithNulls",
    ]
):
    """Parse show sdwan appqoe nat-statistics."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SDWAN, ParserTag.NAT})

    @classmethod
    def parse(cls, output: str) -> ShowSdwanAppqoeNatStatisticsResult:
        """Read show sdwan appqoe nat-statistics output."""
        lines = banner(output, cls.command, "NAT Statistics")
        return cast(
            ShowSdwanAppqoeNatStatisticsResult,
            counters(lines.rows, ShowSdwanAppqoeNatStatisticsResult),
        )
