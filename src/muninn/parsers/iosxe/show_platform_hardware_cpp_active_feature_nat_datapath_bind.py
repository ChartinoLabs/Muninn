"""Parse IOS-XE show platform hardware cpp active feature nat datapath bind output."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.tags import ParserTag

from ._cli import NUMBER, PLACEHOLDER
from ._fields import cli_lines, counter_value, is_placeholder

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_hardware_cpp_active_feature_nat_datapath_bind import (  # noqa: E501
        ShowPlatformHardwareCppActiveFeatureNatDatapathBindResultWithNulls,
    )


class ShowPlatformHardwareCppActiveFeatureNatDatapathBindResult(TypedDict, total=False):
    """NAT bind hash statistics."""

    longest_chain: int
    avg_non_zero_bucket_len: float
    non_zero_buckets: int


_BIND = re.compile(
    rf"Bind longest chain ({NUMBER}) avg non-zero "
    rf"bucket len (\d+(?:\.\d+)?|{PLACEHOLDER}) "
    rf"non-zero bkts ({NUMBER})"
)


@register(OS.CISCO_IOSXE, "show platform hardware cpp active feature nat datapath bind")
class ShowPlatformHardwareCppActiveFeatureNatDatapathBindParser(
    BaseParser[
        ShowPlatformHardwareCppActiveFeatureNatDatapathBindResult,
        "ShowPlatformHardwareCppActiveFeatureNatDatapathBindResultWithNulls",
    ]
):
    """Parse show platform hardware cpp active feature nat datapath bind."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.NAT}
    )

    @classmethod
    def parse(
        cls, output: str
    ) -> ShowPlatformHardwareCppActiveFeatureNatDatapathBindResult:
        """Extract the reported values."""
        line = " ".join(cli_lines(output))
        match = _BIND.fullmatch(line)
        if not match:
            raise ValueError(f"Invalid bind statistics: {line}")
        result = ShowPlatformHardwareCppActiveFeatureNatDatapathBindResult()
        if (chain := counter_value(match[1], line)) is not None:
            result["longest_chain"] = chain
        if not is_placeholder(match[2]):
            result["avg_non_zero_bucket_len"] = float(match[2])
        if (count := counter_value(match[3], line)) is not None:
            result["non_zero_buckets"] = count
        if not result:
            raise ValueError(f"Missing bind statistics: {line}")
        return result
