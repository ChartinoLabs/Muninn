"""Parser for 'show cisp summary' command on IOS-XE."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_cisp_summary import ShowCispSummaryResultWithNulls


class CispStatus(TypedDict):
    """Schema for CISP status."""

    enabled: bool
    running: NotRequired[bool]


class ShowCispSummaryResult(TypedDict):
    """Schema for 'show cisp summary' parsed output."""

    cisp: CispStatus


@register(OS.CISCO_IOSXE, "show cisp summary")
class ShowCispSummaryParser(
    BaseParser[ShowCispSummaryResult, "ShowCispSummaryResultWithNulls"]
):
    """Parser for 'show cisp summary' command."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SECURITY})

    _NOT_ENABLED_PATTERN = re.compile(r"^CISP\s+not\s+enabled$", re.I)

    @classmethod
    def parse(cls, output: str) -> ShowCispSummaryResult:
        """Parse 'show cisp summary' output.

        Args:
            output: Raw CLI output from command.

        Returns:
            Parsed CISP summary.

        Raises:
            ValueError: If the output cannot be parsed.
        """
        for line in output.splitlines():
            line = line.strip()
            if not line:
                continue

            if cls._NOT_ENABLED_PATTERN.match(line):
                return ShowCispSummaryResult(cisp={"enabled": False})

        msg = "No CISP summary line found"
        raise ValueError(msg)
