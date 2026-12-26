"""Parse show ap dot11 5ghz summary on IOS-XE."""

from typing import TYPE_CHECKING, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._security import Lines
from muninn.parsers.iosxe._wireless import ApName, Radio, Slot, radios
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ap_dot11_5ghz_summary import (
        ShowApDot115GhzSummaryResultWithNulls,
    )


class ShowApDot115GhzSummaryResult(TypedDict):
    """AP radios by name and slot."""

    aps: dict[ApName, dict[Slot, Radio]]


@register(OS.CISCO_IOSXE, "show ap dot11 5ghz summary")
class ShowApDot115GhzSummaryParser(
    BaseParser[ShowApDot115GhzSummaryResult, "ShowApDot115GhzSummaryResultWithNulls"]
):
    """Parse show ap dot11 5ghz summary."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.WIRELESS})

    @classmethod
    def parse(cls, output: str) -> ShowApDot115GhzSummaryResult:
        """Read the CLI output."""
        return ShowApDot115GhzSummaryResult(
            aps=radios(Lines(output, cls.command), dual_band=False)
        )
