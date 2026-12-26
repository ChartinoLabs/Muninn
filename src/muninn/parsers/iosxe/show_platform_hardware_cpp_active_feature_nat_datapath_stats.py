"""Parse IOS-XE CPP NAT datapath counters."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._cli import NUMBER
from muninn.parsers.iosxe._fields import (
    add,
    cli_lines,
    counter_value,
)
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_hardware_cpp_active_feature_nat_datapath_stats import (  # noqa: E501
        ShowPlatformHardwareCppActiveFeatureNatDatapathStatsResultWithNulls,
    )

CounterName = Annotated[str, SchemaDoc("NAT counter label.")]
Protocol = Annotated[str, SchemaDoc("Session protocol.")]


class ShowPlatformHardwareCppActiveFeatureNatDatapathStatsResult(TypedDict):
    """NAT counters, proxy counters, and the printed session breakdown."""

    counters: dict[CounterName, int]
    proxy_stats: NotRequired[dict[CounterName, int]]
    number_of_sessions: NotRequired[int]
    sessions: NotRequired[dict[Protocol, int]]


_PAIR = re.compile(rf"(static net|\S+)\s+({NUMBER})(?:\s+|$)")


def _counters(line: str, target: dict[str, int]) -> None:
    pos = 0
    while pos < len(line):
        if not (match := _PAIR.match(line, pos)):
            raise ValueError(f"Invalid NAT counters: {line}")
        if (count := counter_value(match[2], line)) is not None:
            add(target, match[1], count, line)
        pos = match.end()


@register(
    OS.CISCO_IOSXE, "show platform hardware cpp active feature nat datapath stats"
)
class ShowPlatformHardwareCppActiveFeatureNatDatapathStatsParser(
    BaseParser[
        ShowPlatformHardwareCppActiveFeatureNatDatapathStatsResult,
        "ShowPlatformHardwareCppActiveFeatureNatDatapathStatsResultWithNulls",
    ]
):
    """Parse CPP NAT datapath counters."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.NAT}
    )

    @classmethod
    def parse(
        cls, output: str
    ) -> ShowPlatformHardwareCppActiveFeatureNatDatapathStatsResult:
        """Read CPP NAT datapath counters."""
        result = ShowPlatformHardwareCppActiveFeatureNatDatapathStatsResult(counters={})
        current = result["counters"]
        seen_total = False
        for line in cli_lines(output):
            if seen_total:
                raise ValueError(f"Unexpected row after session totals: {line}")
            if line == "Proxy stats:":
                if "proxy_stats" in result:
                    raise ValueError(f"Duplicate heading: {line}")
                current = result["proxy_stats"] = {}
            elif match := re.fullmatch(rf"Number of sess ({NUMBER})(?: (.+))?", line):
                seen_total = True
                if (total := counter_value(match[1], line)) is not None:
                    result["number_of_sessions"] = total
                if match[2]:
                    result["sessions"] = {}
                    _counters(match[2], result["sessions"])
            else:
                _counters(line, current)
        if not result["counters"].keys() & {
            "non_extended",
            "nat_rx_pkts",
            "nat_tx_pkts",
        }:
            raise ValueError("Missing NAT datapath counters")
        return result
