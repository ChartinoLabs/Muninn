"""Parse show ap dot11 dual-band summary on IOS-XE."""

from typing import TYPE_CHECKING, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._security import Lines
from muninn.parsers.iosxe._wireless import ApName, Radio, Slot, radios
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ap_dot11_dual_band_summary import (
        ShowApDot11DualBandSummaryResultWithNulls,
    )


class ShowApDot11DualBandSummaryResult(TypedDict):
    """AP radios by name and slot."""

    aps: dict[ApName, dict[Slot, Radio]]


@register(OS.CISCO_IOSXE, "show ap dot11 dual-band summary")
class ShowApDot11DualBandSummaryParser(
    BaseParser[
        ShowApDot11DualBandSummaryResult, "ShowApDot11DualBandSummaryResultWithNulls"
    ]
):
    """Parse show ap dot11 dual-band summary."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.WIRELESS})

    @classmethod
    def parse(cls, output: str) -> ShowApDot11DualBandSummaryResult:
        """Read the CLI output."""
        return ShowApDot11DualBandSummaryResult(
            aps=radios(Lines(output, cls.command), dual_band=True)
        )
