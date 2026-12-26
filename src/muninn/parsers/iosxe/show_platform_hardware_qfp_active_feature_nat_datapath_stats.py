"""Parse IOS-XE QFP NAT data and datapath counters."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import add, cli_lines, counter_value
from muninn.patterns import SEPARATOR_DASH_RE
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_hardware_qfp_active_feature_nat_datapath_stats import (  # noqa: E501
        ShowPlatformHardwareQfpActiveFeatureNatDatapathStatsResultWithNulls,
    )


CounterName = Annotated[str, SchemaDoc("Counter name as printed in the NAT table.")]


class ShowPlatformHardwareQfpActiveFeatureNatDatapathStatsResult(TypedDict):
    """NAT counters keyed by name."""

    counters: dict[CounterName, int]


@register(OS.CISCO_IOSXE, "show platform hardware qfp active feature nat data stats")
@register(
    OS.CISCO_IOSXE, "show platform hardware qfp active feature nat datapath stats"
)
class ShowPlatformHardwareQfpActiveFeatureNatDatapathStatsParser(
    BaseParser[
        ShowPlatformHardwareQfpActiveFeatureNatDatapathStatsResult,
        "ShowPlatformHardwareQfpActiveFeatureNatDatapathStatsResultWithNulls",
    ]
):
    """Parse QFP NAT data and datapath counters."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.NAT}
    )

    @classmethod
    def parse(
        cls, output: str
    ) -> ShowPlatformHardwareQfpActiveFeatureNatDatapathStatsResult:
        """Read both forms of the Counter and Value table."""
        counters: dict[str, int] = {}
        lines = cli_lines(output)
        if not lines or lines[0].split() != ["Counter", "Value"]:
            raise ValueError(f"Expected NAT counter heading: {lines[:1]}")
        for line in lines[1:]:
            if SEPARATOR_DASH_RE.fullmatch(line):
                continue
            if not (match := re.fullmatch(r"(\S+)\s+(.+)", line)):
                raise ValueError(f"Invalid NAT counter row: {line}")
            if (value := counter_value(match[2], line)) is not None:
                add(counters, match[1], value, line)
        if not counters:
            raise ValueError("Missing NAT counters")
        return ShowPlatformHardwareQfpActiveFeatureNatDatapathStatsResult(
            counters=counters
        )
