"""Parse Cisco IOS-XR `show cdp`."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.cisco_iosxr._igp_lines import NUMBER, Lines
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_cdp import ShowCdpResultWithNulls


class ShowCdpResult(TypedDict):
    """Global advertisement settings in seconds."""

    interval: NotRequired[int]
    hold_time: NotRequired[int]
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
            return _negative_settings(output)
        return {
            "interval": int(interval[1]),
            "hold_time": int(hold[1]),
            "version_2": version[1] == "enabled",
        }


def _negative_settings(output: str) -> ShowCdpResult:
    lines = Lines(output)
    lines.take("Global CDP information:")
    result = ShowCdpResult(version_2=False)
    if interval := lines.take(rf"Sending CDP packets every {NUMBER} seconds"):
        if interval[1].isdecimal():
            result["interval"] = int(interval[1])
    if hold := lines.take(rf"Sending a holdtime value of {NUMBER} seconds"):
        if hold[1].isdecimal():
            result["hold_time"] = int(hold[1])
    lines.require("Sending CDPv2 advertisements is not enabled")
    if lines.line:
        raise ValueError(lines.line)
    return result
