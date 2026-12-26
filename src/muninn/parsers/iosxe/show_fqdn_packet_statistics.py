"""Parse IOS-XE show fqdn packet statistics output."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import add, counter_fields
from muninn.parsers.iosxe._security import NUMBER, Lines
from muninn.registry import register
from muninn.schema import AddressFamily
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_fqdn_packet_statistics import (
        ShowFqdnPacketStatisticsResultWithNulls,
    )


class DnsLatency(TypedDict):
    """DNS packet latency in milliseconds."""

    min_ms: NotRequired[int]
    max_ms: NotRequired[int]
    avg_ms: NotRequired[int]


class ShowFqdnPacketStatisticsResult(TypedDict):
    """DNS packet counters, latency, and average input rates."""

    total_dns_packets_received: NotRequired[int]
    received_by_address_family: NotRequired[dict[AddressFamily, int]]
    total_for_registered_fqdns: NotRequired[int]
    total_with_induced_latency: NotRequired[int]
    dns_packet_latency: NotRequired[DnsLatency]
    total_dns_packets_injected: NotRequired[int]
    injected_by_ack: NotRequired[int]
    with_parse_error: NotRequired[int]
    with_no_answer: NotRequired[int]
    with_no_a_aaaa_record: NotRequired[int]
    with_fqdn_not_registered: NotRequired[int]
    with_fqdn_already_cached: NotRequired[int]
    total_dropped_by_nack: NotRequired[int]
    average_input_rate_1_minute_pps: NotRequired[int]
    average_input_rate_5_minutes_pps: NotRequired[int]
    average_input_rate_1_hour_pps: NotRequired[int]


_COUNTERS = {
    "Total DNS Pkts Rcvd": "total_dns_packets_received",
    "Total DNS Pkts for registered FQDNs": "total_for_registered_fqdns",
    "Total DNS Pkts with induced latency": "total_with_induced_latency",
    "Total DNS Pkts Injected": "total_dns_packets_injected",
    "DNS Pkts Injected by Ack": "injected_by_ack",
    "DNS Pkts with parse error": "with_parse_error",
    "DNS Pkts with no answer": "with_no_answer",
    "DNS Pkts with no A/AAAA Record": "with_no_a_aaaa_record",
    "DNS Pkts with FQDN not registered": "with_fqdn_not_registered",
    "DNS Pkts with FQDN already cached": "with_fqdn_already_cached",
    "Total DNS Pkts Dropped by Nack": "total_dropped_by_nack",
    "Average Input rate - 1 min": "average_input_rate_1_minute_pps",
    "Average Input rate - 5 min": "average_input_rate_5_minutes_pps",
    "Average Input rate - 1 hr": "average_input_rate_1_hour_pps",
}


def _latency(lines: Lines) -> DnsLatency:
    rows = []
    while row := lines.take(r"(?:Min|Max|Avg)\s*:\s*.+"):
        rows.append(row[0].removesuffix(" ms"))
    if not rows:
        raise ValueError(f"Missing counters: {lines.next_line}")
    fields = counter_fields(rows, {"Min": "min_ms", "Max": "max_ms", "Avg": "avg_ms"})
    return cast(DnsLatency, fields)


@register(OS.CISCO_IOSXE, "show fqdn packet statistics")
class ShowFqdnPacketStatisticsParser(
    BaseParser[
        ShowFqdnPacketStatisticsResult, "ShowFqdnPacketStatisticsResultWithNulls"
    ]
):
    """Parse show fqdn packet statistics on IOS-XE."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SECURITY})

    @classmethod
    def parse(cls, output: str) -> ShowFqdnPacketStatisticsResult:
        """Read the CLI output."""
        lines = Lines(output, "show fqdn packet statistics")
        result = ShowFqdnPacketStatisticsResult()
        counters = []
        while lines.next_line:
            if row := lines.take(rf"(IPv\d+) DNS Pkts Rcvd\s*:\s*{NUMBER}"):
                if row[2]:
                    add(
                        result.setdefault("received_by_address_family", {}),
                        row[1],
                        int(row[2]),
                        row[0],
                    )
            elif (
                lines.next_line == "DNS Packet Latency:"
                and "dns_packet_latency" not in result
            ):
                lines.expect("DNS Packet Latency:")
                result["dns_packet_latency"] = _latency(lines)
            else:
                counters.append(lines.rows.popleft().removesuffix(" pps"))
        if counters:
            result.update(
                cast(
                    ShowFqdnPacketStatisticsResult, counter_fields(counters, _COUNTERS)
                )
            )
        return result
