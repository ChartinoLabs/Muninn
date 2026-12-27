"""Parse IOS-XE FED IGMP and MLD snooping summaries."""

from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fed_mcast import Counts, summary_fields
from muninn.parsers.iosxe._fields import cli_lines, labeled_fields
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_fed_snooping_summary import (
        ShowPlatformSoftwareFedSnoopingSummaryResultWithNulls,
    )


class ShowPlatformSoftwareFedSnoopingSummaryResult(TypedDict, total=False):
    """VLAN, group, and port counts with the last used identifiers."""

    vlan: Counts
    total_vlan: Counts
    group: Counts
    snoop_group: Counts
    total_group: Counts
    port: Counts
    last_cleared_timestamp_ipv4: str
    last_cleared_timestamp_ipv6: str
    last_used_vlan_urid: str
    last_used_group_urid: str


@register(
    OS.CISCO_IOSXE,
    r"show platform software fed switch (?P<switch>[^\s|]+) ip igmp "
    r"snooping summary",
    doc_template=(
        "show platform software fed switch <switch> ip igmp snooping summary"
    ),
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software fed (?P<mode>active|standby) ip igmp snooping "
    r"summary",
    doc_template="show platform software fed <mode> ip igmp snooping summary",
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software fed switch (?P<switch>[^\s|]+) ipv6 mld "
    r"snooping summary",
    doc_template=(
        "show platform software fed switch <switch> ipv6 mld snooping summary"
    ),
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software fed (?P<mode>active|standby) ipv6 mld "
    r"snooping summary",
    doc_template="show platform software fed <mode> ipv6 mld snooping summary",
)
class ShowPlatformSoftwareFedSnoopingSummaryParser(
    BaseParser[
        ShowPlatformSoftwareFedSnoopingSummaryResult,
        "ShowPlatformSoftwareFedSnoopingSummaryResultWithNulls",
    ]
):
    """Read FED IGMP and MLD snooping summaries."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.MULTICAST, ParserTag.PLATFORM}
    )

    @classmethod
    def parse(cls, output: str) -> ShowPlatformSoftwareFedSnoopingSummaryResult:
        """Parse IGMP and MLD snooping summaries."""
        pairs = {
            f"{name} Current Count / Max Reached": name.lower().replace(" ", "_")
            for name in (
                "Vlan",
                "Total Vlan",
                "Group",
                "Snoop Group",
                "Total Group",
                "Port",
            )
        }
        fields, rest = summary_fields(cli_lines(output), pairs)
        fields.update(
            labeled_fields(
                rest,
                {
                    "Last used Vlan Urid": "last_used_vlan_urid",
                    "Last Used Group Urid": "last_used_group_urid",
                    "Last cleared timestamp for IPv4": "last_cleared_timestamp_ipv4",
                    "Last cleared timestamp for IPv6": "last_cleared_timestamp_ipv6",
                },
            )
        )
        if not fields:
            raise ValueError("Missing snooping summary")
        return cast(ShowPlatformSoftwareFedSnoopingSummaryResult, fields)
