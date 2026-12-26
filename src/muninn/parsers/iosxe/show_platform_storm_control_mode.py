"""Parse IOS-XE 'show platform storm-control mode' output."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.tags import ParserTag

from ._fields import counter_fields
from ._security import Lines

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_storm_control_mode import (
        ShowPlatformStormControlModeResultWithNulls,
    )


class EntryCounts(TypedDict, total=False):
    """Entry counts by rate mode."""

    percentage: int
    bps: int
    pps: int


class ShowPlatformStormControlModeResult(TypedDict):
    """Configured and tracked modes, counts, and consistency check."""

    configured_rate_mode: NotRequired[str]
    tracked_rate_mode: NotRequired[str]
    tracked_entry_counts: NotRequired[EntryCounts]
    observed_entry_counts: NotRequired[EntryCounts]
    counter_consistency: NotRequired[str]


def _counts(lines: Lines, heading: str) -> EntryCounts:
    labels = {"Percentage": "percentage", "BPS": "bps", "PPS": "pps"}
    rows = []
    while row := lines.take(r"(?:Percentage|BPS|PPS)\s*:\s*.+"):
        rows.append(row[0])
    if not rows:
        raise ValueError(f"Missing {heading} counts before: {lines.next_line}")
    return cast(EntryCounts, counter_fields(rows, labels))


@register(OS.CISCO_IOSXE, "show platform storm-control mode")
class ShowPlatformStormControlModeParser(
    BaseParser[
        ShowPlatformStormControlModeResult,
        "ShowPlatformStormControlModeResultWithNulls",
    ]
):
    """Parse 'show platform storm-control mode' on IOS-XE."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.SWITCHING}
    )

    @classmethod
    def parse(cls, output: str) -> ShowPlatformStormControlModeResult:
        """Keep observed and tracked counts independent."""
        lines = Lines(output, "show platform storm-control mode")
        result = ShowPlatformStormControlModeResult()
        configured = lines.value(r"Configured rate mode\s*:\s*(.*)")
        tracked = lines.value(r"Tracked rate mode\s*:\s*(.*)")
        if lines.take("Tracked entry counts:"):
            result["tracked_entry_counts"] = _counts(lines, "Tracked")
        if lines.take("Observed entry counts:"):
            result["observed_entry_counts"] = _counts(lines, "Observed")
        if configured:
            result["configured_rate_mode"] = configured
        if tracked:
            result["tracked_rate_mode"] = tracked
        if consistency := lines.value(r"Counter consistency\s*:\s*(.+)"):
            result["counter_consistency"] = consistency
        lines.finish()
        if not result:
            raise ValueError("Missing storm-control data")
        return result
