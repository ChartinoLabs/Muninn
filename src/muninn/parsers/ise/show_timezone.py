"""Parse the ISE time zone name."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.ise.show_timezone import ShowTimezoneResultWithNulls


class ShowTimezoneResult(TypedDict):
    """Configured time zone."""

    timezone: str


@register(OS.CISCO_ISE, "show timezone")
class ShowTimezoneParser(BaseParser[ShowTimezoneResult, "ShowTimezoneResultWithNulls"]):
    """Read a single time zone, including region names."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> ShowTimezoneResult:
        """Return the time zone as configured."""
        zone = output.strip()
        if not re.fullmatch(r"[A-Za-z][\w/+.-]*", zone):
            raise ValueError("Invalid ISE time zone")
        return ShowTimezoneResult(timezone=zone)
