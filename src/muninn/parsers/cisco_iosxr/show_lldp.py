"""Parse IOS-XR `show lldp`."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_lldp import ShowLldpResultWithNulls


class ShowLldpResult(TypedDict, total=False):
    """Global LLDP settings."""

    status: str
    details: str
    advertisement_interval_seconds: int
    hold_time_seconds: int
    reinitialisation_delay_seconds: int


_TIMERS = {
    "LLDP advertisements are sent every ": "advertisement_interval_seconds",
    "LLDP hold time advertised is ": "hold_time_seconds",
    "LLDP interface reinitialisation delay is ": "reinitialisation_delay_seconds",
}


@register(OS.CISCO_IOSXR, "show lldp")
class ShowLldpParser(BaseParser[ShowLldpResult, "ShowLldpResultWithNulls"]):
    """Parse show lldp."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.LLDP})

    @classmethod
    def parse(cls, output: str) -> ShowLldpResult:
        """Extract lldp data."""
        result: ShowLldpResult = {}
        for raw in output.splitlines():
            line = raw.strip()
            if line.startswith("Status:") and (value := line[7:].strip()) not in {
                "",
                "-",
                "N/A",
                "None",
            }:
                result["status"] = value
            for prefix, key in _TIMERS.items():
                if not line.startswith(prefix):
                    continue
                setting = line.removeprefix(prefix)
                if match := re.fullmatch(r"(\d+) seconds?", setting):
                    cast(dict[str, object], result)[key] = int(match[1])
                elif setting not in {"-", "N/A", "None"}:
                    result["details"] = "\n".join(
                        filter(None, (result.get("details"), line))
                    )
        if not result:
            raise ValueError("No LLDP settings")
        return result
