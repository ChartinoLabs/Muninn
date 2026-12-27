"""Parser for 'show platform software fed ip mfib vrf count' command on IOS-XE."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_fed_ip_mfib_vrf_count import (
        ShowPlatformSoftwareFedIpMfibVrfCountResultWithNulls,
    )


class MfibVrfCount(TypedDict):
    """Schema for MFIB VRF entry count."""

    number_of_entries: int


class ShowPlatformSoftwareFedIpMfibVrfCountResult(TypedDict):
    """Schema for 'show platform software fed ip mfib vrf count' parsed output."""

    mfib_count: MfibVrfCount


@register(
    OS.CISCO_IOSXE,
    r"show platform software fed switch (?P<switch>[^\s|]+) ip mfib vrf "
    r"(?P<vrf_name>[^\s|]+) count",
    doc_template=(
        "show platform software fed switch <switch> ip mfib vrf <vrf-name> count"
    ),
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software fed (?P<mode>active|standby) ip mfib vrf "
    r"(?P<vrf_name>[^\s|]+) count",
    doc_template="show platform software fed <mode> ip mfib vrf <vrf-name> count",
)
@register(OS.CISCO_IOSXE, "show platform software fed ip mfib vrf count")
class ShowPlatformSoftwareFedIpMfibVrfCountParser(
    BaseParser[
        ShowPlatformSoftwareFedIpMfibVrfCountResult,
        "ShowPlatformSoftwareFedIpMfibVrfCountResultWithNulls",
    ]
):
    """Parser for 'show platform software fed ip mfib vrf count' command."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {
            ParserTag.MULTICAST,
            ParserTag.PLATFORM,
        }
    )

    _COUNT_PATTERN = re.compile(r"^Number\s+of\s+entries\s*=\s*(?P<count>\d+)$", re.I)

    @classmethod
    def parse(cls, output: str) -> ShowPlatformSoftwareFedIpMfibVrfCountResult:
        """Parse output.

        Args:
            output: Raw CLI output from command.

        Returns:
            Parsed MFIB VRF count.

        Raises:
            ValueError: If the output cannot be parsed.
        """
        for line in output.splitlines():
            line = line.strip()
            if not line:
                continue

            match = cls._COUNT_PATTERN.match(line)
            if match:
                return ShowPlatformSoftwareFedIpMfibVrfCountResult(
                    mfib_count={"number_of_entries": int(match.group("count"))}
                )

        msg = "No MFIB VRF count found"
        raise ValueError(msg)
