"""Parse IOS-XE show mdns-sd controller statistics output."""

from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import blocks, cli_lines
from muninn.parsers.iosxe._mdns_sd import counter_fields, labeled_fields
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_mdns_sd_controller_statistics import (
        ShowMdnsSdControllerStatisticsResultWithNulls,
    )


class Advertisements(TypedDict, total=False):
    """Controller service advertisement counters."""

    advertisements_sent: int
    withdraws_sent: int
    advertisements_filtered: int
    total_service_resynced: int


class Queries(TypedDict, total=False):
    """Controller service query counters."""

    queries_sent: int
    query_responses_received: int


class ShowMdnsSdControllerStatisticsResult(TypedDict, total=False):
    """Controller message totals and service statistics."""

    total_messages_sent: int
    total_messages_received: int
    keepalive_messages_sent: int
    keepalive_messages_received: int
    interface_withdraw_messages_sent: int
    vlan_withdraw_messages_sent: int
    clear_cache_messages_sent: int
    total_resync_state_count: int
    last_successful_resync: str
    service_advertisements: Advertisements
    service_queries: Queries


_MESSAGES = {
    "Total messages sent": "total_messages_sent",
    "Total messages received": "total_messages_received",
    "Keepalive messages sent": "keepalive_messages_sent",
    "Keepalive messages received": "keepalive_messages_received",
    "Interface WITHDRAW messages sent": "interface_withdraw_messages_sent",
    "Vlan WITHDRAW messages sent": "vlan_withdraw_messages_sent",
    "Clear cache messages sent": "clear_cache_messages_sent",
    "Total RESYNC state count": "total_resync_state_count",
}
_ADVERTISEMENTS = {
    "Advertisements sent": "advertisements_sent",
    "Withdraws sent": "withdraws_sent",
    "Advertisements Filtered": "advertisements_filtered",
    "Total service resynced": "total_service_resynced",
}
_QUERIES = {
    "Queries sent": "queries_sent",
    "Query responses received": "query_responses_received",
}


@register(OS.CISCO_IOSXE, "show mdns-sd controller statistics")
class ShowMdnsSdControllerStatisticsParser(
    BaseParser[
        ShowMdnsSdControllerStatisticsResult,
        "ShowMdnsSdControllerStatisticsResultWithNulls",
    ]
):
    """Parse show mdns-sd controller statistics."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.MULTICAST})

    @classmethod
    def parse(cls, output: str) -> ShowMdnsSdControllerStatisticsResult:
        """Separate controller counters from the two service sections."""
        lines = cli_lines(output)
        headings = {
            "Service Advertisements:": _ADVERTISEMENTS,
            "Service Queries:": _QUERIES,
        }
        start = next(
            (i for i, line in enumerate(lines) if line in headings), len(lines)
        )
        labels = {**_MESSAGES, "Last successful RESYNC": "last_successful_resync"}
        fields = labeled_fields(lines[:start], labels, set(_MESSAGES.values()))
        if fields.get("last_successful_resync") == "Not-Applicable":
            del fields["last_successful_resync"]
        result = cast(ShowMdnsSdControllerStatisticsResult, fields)
        for heading, body in blocks(
            lines[start:], r"Service (Advertisements|Queries):"
        ):
            counts = counter_fields(body, headings[heading[0]])
            if (
                heading[1] == "Advertisements"
                and "service_advertisements" not in result
            ):
                result["service_advertisements"] = cast(Advertisements, counts)
            elif heading[1] == "Queries" and "service_queries" not in result:
                result["service_queries"] = cast(Queries, counts)
            else:
                raise ValueError(f"Duplicate section: {heading[0]}")
        if not result:
            raise ValueError("No controller statistics")
        return result
