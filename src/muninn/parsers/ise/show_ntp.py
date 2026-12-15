"""Parse configured NTP servers and synchronization on ISE."""

import re
from typing import ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.tags import ParserTag


class ShowNtpResult(TypedDict):
    """Configured names and synchronization independent of the chosen peer."""

    servers: list[str]
    leap_status: NotRequired[str]
    source_selected: NotRequired[bool]


@register(OS.CISCO_ISE, "show ntp")
class ShowNtpParser(BaseParser[ShowNtpResult]):
    """Read the configuration separately from the chrony source table."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> ShowNtpResult:
        """Keep both sync indicators, which can disagree during transitions."""
        result = ShowNtpResult(servers=[])
        in_servers = False
        for line in output.splitlines():
            line = line.strip()
            if not line:
                continue
            if line == "Configured NTP Servers:":
                in_servers = True
                continue
            if in_servers and re.fullmatch(r"[\w.:%-]+", line):
                result["servers"].append(line)
                continue
            in_servers = False
            if match := re.fullmatch(r"Leap status\s*:\s*(.+)", line):
                result["leap_status"] = match[1]
            elif line.startswith("MS Name/IP address"):
                result["source_selected"] = False
            elif re.match(r"^[\^=#]\*\s", line):
                result["source_selected"] = True
        if not result["servers"] and "leap_status" not in result:
            raise ValueError("Missing ISE NTP configuration and tracking status")
        return result
