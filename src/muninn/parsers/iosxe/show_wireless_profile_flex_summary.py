"""Parse 'show wireless profile flex summary' on IOS-XE."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._wireless_summary import WirelessSummaryEntry, wireless_summary

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_wireless_profile_flex_summary import (
        ShowWirelessProfileFlexSummaryResultWithNulls,
    )

FlexProfileName = Annotated[str, SchemaDoc("Flex Profile name.")]


class ShowWirelessProfileFlexSummaryResult(TypedDict):
    """Flex Profiles keyed by name and their reported count."""

    number_of_flex_profiles: NotRequired[int]
    flex_profiles: dict[FlexProfileName, WirelessSummaryEntry]


@register(OS.CISCO_IOSXE, "show wireless profile flex summary")
class ShowWirelessProfileFlexSummaryParser(
    BaseParser[
        ShowWirelessProfileFlexSummaryResult,
        "ShowWirelessProfileFlexSummaryResultWithNulls",
    ]
):
    """Parse the Flex Profile summary."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.WIRELESS})

    @classmethod
    def parse(cls, output: str) -> ShowWirelessProfileFlexSummaryResult:
        """Keep names with or without descriptions."""
        count, entries = wireless_summary(output, cls.command, "Flex Profile")
        result = ShowWirelessProfileFlexSummaryResult(flex_profiles=entries)
        if count is not None:
            result["number_of_flex_profiles"] = count
        return result
