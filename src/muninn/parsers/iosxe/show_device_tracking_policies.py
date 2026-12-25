"""Parse IOS-XE show device-tracking policies output."""

from typing import TYPE_CHECKING, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fhs import report_lines
from muninn.parsers.iosxe._fhs_policy import Targets, targets
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_device_tracking_policies import (
        ShowDeviceTrackingPoliciesResultWithNulls,
    )


class ShowDeviceTrackingPoliciesResult(TypedDict):
    """Policy applications by target."""

    targets: Targets


@register(OS.CISCO_IOSXE, "show device-tracking policies")
class ShowDeviceTrackingPoliciesParser(
    BaseParser[
        ShowDeviceTrackingPoliciesResult, "ShowDeviceTrackingPoliciesResultWithNulls"
    ]
):
    """Parse show device-tracking policies."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SECURITY})

    @classmethod
    def parse(cls, output: str) -> ShowDeviceTrackingPoliciesResult:
        """Read the CLI output."""
        lines = report_lines(output, cls.command)
        result = targets(lines)
        if not result:
            raise ValueError("No policy targets")
        return ShowDeviceTrackingPoliciesResult(targets=result)
