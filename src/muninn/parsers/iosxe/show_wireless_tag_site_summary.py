"""Parse 'show wireless tag site summary' on IOS-XE."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._wireless_summary import WirelessSummaryEntry, wireless_summary

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_wireless_tag_site_summary import (
        ShowWirelessTagSiteSummaryResultWithNulls,
    )

SiteTagName = Annotated[str, SchemaDoc("Site Tag name.")]


class ShowWirelessTagSiteSummaryResult(TypedDict):
    """Site Tags keyed by name and their reported count."""

    number_of_site_tags: NotRequired[int]
    site_tags: dict[SiteTagName, WirelessSummaryEntry]


@register(OS.CISCO_IOSXE, "show wireless tag site summary")
class ShowWirelessTagSiteSummaryParser(
    BaseParser[
        ShowWirelessTagSiteSummaryResult, "ShowWirelessTagSiteSummaryResultWithNulls"
    ]
):
    """Parse the Site Tag summary."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.WIRELESS})

    @classmethod
    def parse(cls, output: str) -> ShowWirelessTagSiteSummaryResult:
        """Keep names with or without descriptions."""
        count, entries = wireless_summary(output, cls.command, "Site Tag")
        result = ShowWirelessTagSiteSummaryResult(site_tags=entries)
        if count is not None:
            result["number_of_site_tags"] = count
        return result
