"""Parse IOS-XE FED MFIB summaries."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fed_mcast import Counts, summary_fields
from muninn.parsers.iosxe._fields import (
    cli_lines,
    labeled_fields,
    named_blocks,
)
from muninn.registry import register
from muninn.schema import AddressFamily
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_fed_mfib_summary import (
        ShowPlatformSoftwareFedMfibSummaryResultWithNulls,
    )


class Summary(TypedDict, total=False):
    """Multicast routes, retry queues, interfaces, and last used Mlist URID."""

    multicast_vrf_current_count: int
    mroute: Counts
    star_group_current_count: int
    source_group_current_count: int
    star_group_mask_retryq_count: int
    star_group_retryq_count: int
    source_group_retryq_count: int
    oifs: Counts
    last_used_mlist_urid: str


class ShowPlatformSoftwareFedMfibSummaryResult(TypedDict):
    """All-table summaries by MFIB address family."""

    address_families: dict[AddressFamily, Summary]


def _summary(rows: list[str]) -> Summary:
    fields, rest = summary_fields(
        rows,
        {
            "Mroute Current Count / Max Reached": "mroute",
            "Oifs Current Count / Max Reached": "oifs",
        },
    )
    labels = {
        "Multicast Vrf Current Count": "multicast_vrf_current_count",
        "(*,G) Current Count": "star_group_current_count",
        "(S,G) Current Count": "source_group_current_count",
        "(*,G/m) RetryQ Count": "star_group_mask_retryq_count",
        "(*,G) RetryQ Count": "star_group_retryq_count",
        "(S,G) RetryQ Count": "source_group_retryq_count",
        "Last used Mlist Urid": "last_used_mlist_urid",
    }
    fields.update(
        labeled_fields(rest, labels, set(labels.values()) - {"last_used_mlist_urid"})
    )
    if not fields:
        raise ValueError("Missing MFIB summary")
    return cast(Summary, fields)


@register(
    OS.CISCO_IOSXE,
    r"show platform software fed switch (?P<switch>[^\s|]+) "
    r"(?P<ip_type>ip|ipv6) mfib summary",
    doc_template="show platform software fed switch <switch> <ip-type> mfib summary",
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software fed (?P<mode>active|standby) "
    r"(?P<ip_type>ip|ipv6) mfib summary",
    doc_template="show platform software fed <mode> <ip-type> mfib summary",
)
class ShowPlatformSoftwareFedMfibSummaryParser(
    BaseParser[
        ShowPlatformSoftwareFedMfibSummaryResult,
        "ShowPlatformSoftwareFedMfibSummaryResultWithNulls",
    ]
):
    """Read FED MFIB summaries."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.MULTICAST, ParserTag.PLATFORM}
    )

    @classmethod
    def parse(cls, output: str) -> ShowPlatformSoftwareFedMfibSummaryResult:
        """Parse MFIB summaries."""
        sections = named_blocks(
            cli_lines(output), re.compile(r"Mfib (\S+) All Tables summary:")
        )
        return {
            "address_families": {af: _summary(rows) for af, rows in sections.items()}
        }
