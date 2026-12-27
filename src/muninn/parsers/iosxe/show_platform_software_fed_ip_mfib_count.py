"""Parser for 'show platform software fed ip mfib count' command on IOS-XE."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_fed_ip_mfib_count import (
        ShowPlatformSoftwareFedIpMfibCountResultWithNulls,
    )


class MfibCount(TypedDict):
    """Schema for MFIB entry count."""

    number_of_entries: int


class ShowPlatformSoftwareFedIpMfibCountResult(TypedDict):
    """Schema for 'show platform software fed ip mfib count' parsed output."""

    mfib_count: MfibCount


@register(
    OS.CISCO_IOSXE,
    r"show platform software fed switch (?P<switch>[^\s|]+) "
    r"(?P<ip_type>ip|ipv6) mfib count",
    doc_template="show platform software fed switch <switch> <ip-type> mfib count",
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software fed (?P<mode>active|standby) "
    r"(?P<ip_type>ip|ipv6) mfib count",
    doc_template="show platform software fed <mode> <ip-type> mfib count",
)
@register(OS.CISCO_IOSXE, "show platform software fed ip mfib count")
class ShowPlatformSoftwareFedIpMfibCountParser(
    BaseParser[
        ShowPlatformSoftwareFedIpMfibCountResult,
        "ShowPlatformSoftwareFedIpMfibCountResultWithNulls",
    ]
):
    """Parser for 'show platform software fed ip mfib count' command."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {
            ParserTag.MULTICAST,
            ParserTag.PLATFORM,
        }
    )

    _COUNT_PATTERN = re.compile(r"^Number\s+of\s+entries\s*=\s*(?P<count>\d+)$", re.I)

    @classmethod
    def parse(cls, output: str) -> ShowPlatformSoftwareFedIpMfibCountResult:
        """Parse output.

        Args:
            output: Raw CLI output from command.

        Returns:
            Parsed MFIB count.

        Raises:
            ValueError: If the output cannot be parsed.
        """
        for line in output.splitlines():
            line = line.strip()
            if not line:
                continue

            match = cls._COUNT_PATTERN.match(line)
            if match:
                return ShowPlatformSoftwareFedIpMfibCountResult(
                    mfib_count={"number_of_entries": int(match.group("count"))}
                )

        msg = "No MFIB count found"
        raise ValueError(msg)
