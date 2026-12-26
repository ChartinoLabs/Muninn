"""Parse IOS-XE QFP L2BD system information."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import cli_lines, read_fields
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_hardware_qfp_active_feature_l2bd_datapath_system import (  # noqa: E501
        ShowPlatformHardwareQfpActiveFeatureL2bdDatapathSystemResultWithNulls,
    )


class ShowPlatformHardwareQfpActiveFeatureL2bdDatapathSystemResult(TypedDict):
    """System learning limits, MAC entry counts, and flush state."""

    system_mac_addr_learning_limit: NotRequired[int]
    unknown_mac_when_reaching_learning_limit: NotRequired[str]
    total_mac_entries: NotRequired[int]
    bdi_mac_entries: NotRequired[int]
    free_entries: NotRequired[int]
    mac_flush_in_progress: NotRequired[int | str]


_LABELS = {
    "System MAC addr learning limit": "system_mac_addr_learning_limit",
    "Unknown mac when reaching learning limit": (
        "unknown_mac_when_reaching_learning_limit"
    ),
    "Total mac entries": "total_mac_entries",
    "BDI mac entries": "bdi_mac_entries",
    "Free entries": "free_entries",
    "MAC flush in progress": "mac_flush_in_progress",
}
_COUNTS = set(_LABELS.values()) - {
    "unknown_mac_when_reaching_learning_limit",
    "mac_flush_in_progress",
}


@register(
    OS.CISCO_IOSXE, "show platform hardware qfp active feature l2bd datapath system"
)
class ShowPlatformHardwareQfpActiveFeatureL2bdDatapathSystemParser(
    BaseParser[
        ShowPlatformHardwareQfpActiveFeatureL2bdDatapathSystemResult,
        "ShowPlatformHardwareQfpActiveFeatureL2bdDatapathSystemResultWithNulls",
    ]
):
    """Parse QFP L2BD system information."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.SWITCHING, ParserTag.MAC}
    )

    @classmethod
    def parse(
        cls, output: str
    ) -> ShowPlatformHardwareQfpActiveFeatureL2bdDatapathSystemResult:
        """Split the semicolon-separated fields, including both MAC totals."""
        fields = [
            field.strip()
            for line in cli_lines(output)
            if line != "QFP L2BD data path information:"
            for field in line.split(";")
            if field.strip()
        ]
        result = read_fields(fields, _LABELS, _COUNTS, strict=True)
        if not result:
            raise ValueError("Missing L2BD system information")
        flush = result.get("mac_flush_in_progress")
        if isinstance(flush, str) and flush.isdecimal():
            result["mac_flush_in_progress"] = int(flush)
        return cast(
            ShowPlatformHardwareQfpActiveFeatureL2bdDatapathSystemResult, result
        )
