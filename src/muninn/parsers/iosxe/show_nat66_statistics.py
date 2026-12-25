"""Parser for 'show nat66 statistics' on IOS-XE."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._nat64 import (
    NUMBER,
    continuation,
    match_row,
    numbers,
    table_lines,
)
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_nat66_statistics import (
        ShowNat66StatisticsResultWithNulls,
    )


class GlobalStats(TypedDict):
    """Global NAT66 counters."""

    enable_count: NotRequired[int]
    packets_translated_in_to_out: NotRequired[int]
    packets_translated_out_to_in: NotRequired[int]


class ShowNat66StatisticsResult(TypedDict):
    """NAT66 statistics."""

    global_stats: GlobalStats


_GLOBAL = re.compile(rf"Global Stats:(?:\s+enable count\s+({NUMBER}))?")
_IN = re.compile(r"Packets translated \(In -> Out\)")
_OUT = re.compile(r"Packets translated \(Out -> In\)")
_COUNT = re.compile(rf":\s*({NUMBER})")


@register(OS.CISCO_IOSXE, "show nat66 statistics")
class ShowNat66StatisticsParser(
    BaseParser[ShowNat66StatisticsResult, "ShowNat66StatisticsResultWithNulls"]
):
    """Parse 'show nat66 statistics' output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.NAT})

    @classmethod
    def parse(cls, output: str) -> ShowNat66StatisticsResult:
        """Read both translation directions and the optional enable count."""
        lines = table_lines(output, "NAT66 Statistics")
        header = match_row(_GLOBAL, next(lines, ""))
        inbound = continuation(lines, header[0], _IN)
        in_count = continuation(lines, inbound[0], _COUNT)
        outbound = continuation(lines, in_count[0], _OUT)
        out_count = continuation(lines, outbound[0], _COUNT)
        if extra := next(lines, None):
            raise ValueError(f"Unexpected NAT66 statistics row: {extra}")
        stats = GlobalStats(
            **numbers(
                packets_translated_in_to_out=in_count[1],
                packets_translated_out_to_in=out_count[1],
                enable_count=header[1],
            )
        )
        return ShowNat66StatisticsResult(global_stats=stats)
