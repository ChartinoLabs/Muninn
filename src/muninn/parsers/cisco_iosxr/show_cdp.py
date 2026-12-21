"""Parse Cisco IOS-XR `show cdp`."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_cdp import ShowCdpResultWithNulls


class ShowCdpResult(TypedDict):
    """Global advertisement settings in seconds."""

    interval: int
    hold_time: int
    version_2: bool


@register(OS.CISCO_IOSXR, "show cdp")
class ShowCdpParser(BaseParser[ShowCdpResult, "ShowCdpResultWithNulls"]):
    """Read show cdp on IOS-XR."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.CDP})

    @classmethod
    def parse(cls, output: str) -> ShowCdpResult:
        """Extract CDP data from the command output."""
        interval = re.search(r"Sending CDP packets every (\d+) seconds", output)
        hold = re.search(r"Sending a holdtime value of (\d+) seconds", output)
        version = re.search(
            r"Sending CDPv2 advertisements is (enabled|disabled)", output
        )
        if not (interval and hold and version):
            msg = "Incomplete CDP settings"
            raise ValueError(msg)
        return {
            "interval": int(interval[1]),
            "hold_time": int(hold[1]),
            "version_2": version[1] == "enabled",
        }
