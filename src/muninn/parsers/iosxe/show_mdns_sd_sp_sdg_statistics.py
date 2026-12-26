"""Parse IOS-XE show mdns-sd sp-sdg statistics output."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import add, blocks, cli_lines
from muninn.parsers.iosxe._mdns_sd import counter_fields
from muninn.parsers.iosxe._multicast import CELL, counter
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_mdns_sd_sp_sdg_statistics import (
        ShowMdnsSdSpSdgStatisticsResultWithNulls,
    )


class AverageRate(TypedDict, total=False):
    """Packets per second over each reported interval."""

    one_minute: int
    five_minutes: int
    one_hour: int


class Received(TypedDict, total=False):
    """Messages received by type."""

    query: int
    any_query: int
    advertisements: int
    advertisement_withdraw: int
    interface_down: int
    vlan_down: int
    service_peer_cache_clear: int
    resync_response: int
    service_discovery_response: int
    keep_alive: int


class Sent(TypedDict, total=False):
    """Messages sent by type."""

    query_response: int
    any_query_response: int
    cache_sync: int
    get_service_instance: int
    service_discovery_request: int
    keep_alive_response: int


class ShowMdnsSdSpSdgStatisticsResult(TypedDict, total=False):
    """SP-SDG average rates and message counters."""

    average_input_rate_pps: AverageRate
    average_output_rate_pps: AverageRate
    messages_received: Received
    messages_sent: Sent


_RECEIVED = {
    "Query": "query",
    "ANY query": "any_query",
    "Advertisements": "advertisements",
    "Advertisement Withdraw": "advertisement_withdraw",
    "Interface down": "interface_down",
    "Vlan down": "vlan_down",
    "Service-peer cache clear": "service_peer_cache_clear",
    "Resync response": "resync_response",
    "Srvc Discovery response": "service_discovery_response",
    "Keep-Alive": "keep_alive",
}
_SENT = {
    "Query response": "query_response",
    "ANY Query response": "any_query_response",
    "Cache-sync": "cache_sync",
    "Get service-instance": "get_service_instance",
    "Srvc Discovery request": "service_discovery_request",
    "Keep-Alive Response": "keep_alive_response",
}


def _rate(line: str) -> tuple[str, AverageRate]:
    row = re.fullmatch(
        rf"Average (Input|Output) rate \(pps\)\s*:\s*({CELL}),\s*({CELL}),\s*({CELL})",
        line,
    )
    if not row:
        raise ValueError(f"Invalid average rate: {line}")
    rate = AverageRate()
    if (value := counter(row[2], line)) is not None:
        rate["one_minute"] = value
    if (value := counter(row[3], line)) is not None:
        rate["five_minutes"] = value
    if (value := counter(row[4], line)) is not None:
        rate["one_hour"] = value
    return f"average_{row[1].lower()}_rate_pps", rate


@register(OS.CISCO_IOSXE, "show mdns-sd sp-sdg statistics")
class ShowMdnsSdSpSdgStatisticsParser(
    BaseParser[
        ShowMdnsSdSpSdgStatisticsResult, "ShowMdnsSdSpSdgStatisticsResultWithNulls"
    ]
):
    """Parse show mdns-sd sp-sdg statistics."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.MULTICAST})

    @classmethod
    def parse(cls, output: str) -> ShowMdnsSdSpSdgStatisticsResult:
        """Read the rate columns in the printed order and separate message totals."""
        lines = cli_lines(output)
        if lines and lines[0] == "One min, 5 mins, 1 hour":
            lines.pop(0)
        elif not lines or not lines[0].startswith("Messages "):
            raise ValueError(f"Missing SP-SDG rate intervals: {lines[:1]}")
        fields: dict[str, object] = {}
        while lines and not lines[0].startswith("Messages "):
            line = lines.pop(0)
            key, rate = _rate(line)
            add(fields, key, rate, line)
        for header, body in blocks(lines, r"Messages (received|sent):"):
            labels = _RECEIVED if header[1] == "received" else _SENT
            add(
                fields, "messages_" + header[1], counter_fields(body, labels), header[0]
            )
        if not fields:
            raise ValueError("No SP-SDG statistics")
        return cast(ShowMdnsSdSpSdgStatisticsResult, fields)
