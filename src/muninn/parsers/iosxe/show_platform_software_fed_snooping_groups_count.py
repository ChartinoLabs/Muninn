"""Parse IOS-XE FED IGMP and MLD group counts."""

from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import cli_lines, counter_fields
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_fed_snooping_groups_count import (
        ShowPlatformSoftwareFedSnoopingGroupsCountResultWithNulls,
    )


class ShowPlatformSoftwareFedSnoopingGroupsCountResult(TypedDict, total=False):
    """Group and stub totals or the single entry count."""

    total_group_count: int
    total_stub_group_count: int
    total_number_of_entries: int


@register(
    OS.CISCO_IOSXE,
    r"show platform software fed switch (?P<switch>[^\s|]+) ip igmp "
    r"snooping groups count",
    doc_template=(
        "show platform software fed switch <switch> ip igmp snooping groups count"
    ),
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software fed (?P<mode>active|standby) ip igmp snooping "
    r"groups count",
    doc_template="show platform software fed <mode> ip igmp snooping groups count",
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software fed switch (?P<switch>[^\s|]+) ipv6 mld "
    r"snooping groups count",
    doc_template=(
        "show platform software fed switch <switch> ipv6 mld snooping groups count"
    ),
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software fed (?P<mode>active|standby) ipv6 mld "
    r"snooping groups count",
    doc_template="show platform software fed <mode> ipv6 mld snooping groups count",
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software fed (?P<mode>active|standby) ip igmp snooping "
    r"groups vlan (?P<vlan>\d+) count",
    doc_template=(
        "show platform software fed <mode> ip igmp snooping groups vlan <vlan> count"
    ),
)
class ShowPlatformSoftwareFedSnoopingGroupsCountParser(
    BaseParser[
        ShowPlatformSoftwareFedSnoopingGroupsCountResult,
        "ShowPlatformSoftwareFedSnoopingGroupsCountResultWithNulls",
    ]
):
    """Read FED IGMP and MLD group counts."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.MULTICAST, ParserTag.PLATFORM}
    )

    @classmethod
    def parse(cls, output: str) -> ShowPlatformSoftwareFedSnoopingGroupsCountResult:
        """Parse IGMP and MLD group counts."""
        labels = {
            "Total Group Count": "total_group_count",
            "Total Stub Group Count": "total_stub_group_count",
            "Total number of entries": "total_number_of_entries",
        }
        counts = counter_fields(cli_lines(output), labels)
        if not counts:
            raise ValueError("Missing snooping counts")
        return cast(ShowPlatformSoftwareFedSnoopingGroupsCountResult, counts)
