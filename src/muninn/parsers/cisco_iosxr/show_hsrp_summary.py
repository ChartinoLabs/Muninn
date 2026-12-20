"""IOS-XR show hsrp summary parser."""

from typing import TYPE_CHECKING, ClassVar

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.cisco_iosxr._fhrp_summary import FhrpSummary, parse_summary
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_hsrp_summary import FhrpSummaryWithNulls


@register(OS.CISCO_IOSXR, "show hsrp summary")
class ShowHsrpSummaryParser(BaseParser[FhrpSummary, "FhrpSummaryWithNulls"]):
    """Parse HSRP summary counters."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.FHRP})

    @classmethod
    def parse(cls, output: str) -> FhrpSummary:
        """Return state and tracking counters."""
        return parse_summary(output)
