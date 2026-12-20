"""Parse IOS-XR 'show l2vpn bridge-domain summary'."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_l2vpn_bridge_domain_summary import (
        SummaryWithNulls,
    )


class Counts(TypedDict):
    """Attachment circuit or pseudowire totals."""

    total: int
    up: int
    down: int


class Summary(TypedDict):
    """Bridge-domain state and member counts."""

    groups: NotRequired[int]
    bridge_domains: NotRequired[int]
    up: NotRequired[int]
    shutdown: NotRequired[int]
    acs: NotRequired[Counts]
    pws: NotRequired[Counts]


@register(OS.CISCO_IOSXR, "show l2vpn bridge-domain summary")
class ShowL2vpnBridgeDomainSummaryParser(BaseParser[Summary, "SummaryWithNulls"]):
    """Parse l2vpn bridge-domain summary output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.L2VPN})

    @classmethod
    def parse(cls, output: str) -> Summary:
        """Extract l2vpn bridge-domain summary data."""
        result: Summary = {}
        for raw in output.splitlines():
            line = raw.strip()
            if line.startswith("Number of groups:"):
                match = re.fullmatch(
                    r"Number of groups: (\d+), bridge-domains: (\d+),"
                    r" Up: (\d+), Shutdown: (\d+)",
                    line,
                )
                if not match:
                    raise ValueError(line)
                (
                    result["groups"],
                    result["bridge_domains"],
                    result["up"],
                    result["shutdown"],
                ) = map(int, match.groups())
            elif line.startswith(("Number of ACs:", "Number of PWs:")):
                match = re.fullmatch(
                    r"Number of (ACs|PWs): (\d+) Up: (\d+), Down: (\d+)", line
                )
                if not match:
                    raise ValueError(line)
                counts: Counts = {
                    "total": int(match[2]),
                    "up": int(match[3]),
                    "down": int(match[4]),
                }
                if match[1] == "ACs":
                    result["acs"] = counts
                else:
                    result["pws"] = counts
        if not result:
            raise ValueError("Missing bridge-domain counts")
        return result
