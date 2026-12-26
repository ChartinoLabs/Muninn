"""Parse IOS-XE QFP global NAT ESP statistics."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import cli_lines
from muninn.parsers.iosxe._nat64 import NUMBER, match_row, numbers
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_hardware_qfp_active_feature_nat_datapath_esp import (  # noqa: E501
        ShowPlatformHardwareQfpActiveFeatureNatDatapathEspResultWithNulls,
    )


class ShowPlatformHardwareQfpActiveFeatureNatDatapathEspResult(TypedDict):
    """ESP count and limit failures."""

    esp_count: NotRequired[int]
    esp_limit_fail_count: NotRequired[int]


_STATS = re.compile(
    rf"ESP global stats:\s+esp_count\s+(?P<esp_count>{NUMBER})\s+"
    rf"esp_limit_fail_count\s+(?P<esp_limit_fail_count>{NUMBER})"
)


@register(OS.CISCO_IOSXE, "show platform hardware qfp active feature nat datapath esp")
class ShowPlatformHardwareQfpActiveFeatureNatDatapathEspParser(
    BaseParser[
        ShowPlatformHardwareQfpActiveFeatureNatDatapathEspResult,
        "ShowPlatformHardwareQfpActiveFeatureNatDatapathEspResultWithNulls",
    ]
):
    """Parse QFP global NAT ESP statistics."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.NAT}
    )

    @classmethod
    def parse(
        cls, output: str
    ) -> ShowPlatformHardwareQfpActiveFeatureNatDatapathEspResult:
        """Read the global ESP counter pair."""
        lines = cli_lines(output)
        if len(lines) != 1:
            raise ValueError(f"Expected one ESP statistics row: {lines}")
        row = match_row(_STATS, lines[0])
        return ShowPlatformHardwareQfpActiveFeatureNatDatapathEspResult(
            **numbers(**row.groupdict())
        )
