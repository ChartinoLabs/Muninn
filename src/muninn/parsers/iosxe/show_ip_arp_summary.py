"""Parse IOS-XE show ip arp summary."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.tags import ParserTag

from ._fhs import NUMBER, counts
from ._fields import cli_lines

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ip_arp_summary import ShowIpArpSummaryResultWithNulls


class ShowIpArpSummaryResult(TypedDict, total=False):
    """IP ARP table size and incomplete entry count."""

    total_entries: int
    incomplete_entries: int


@register(OS.CISCO_IOSXE, "show ip arp summary")
class ShowIpArpSummaryParser(
    BaseParser[ShowIpArpSummaryResult, "ShowIpArpSummaryResultWithNulls"]
):
    """Parse show ip arp summary."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ARP})

    @classmethod
    def parse(cls, output: str) -> ShowIpArpSummaryResult:
        """Read the single IP ARP summary line."""
        line = "\n".join(cli_lines(output))
        match = re.fullmatch(
            rf"({NUMBER}) IP ARP entries, with ({NUMBER}) of them incomplete", line
        )
        if not match:
            raise ValueError(f"Invalid IP ARP summary: {line}")
        return cast(
            ShowIpArpSummaryResult,
            counts({"total_entries": match[1], "incomplete_entries": match[2]}),
        )
