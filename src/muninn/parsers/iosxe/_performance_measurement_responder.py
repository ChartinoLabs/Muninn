"""IOS-XE performance measurement responder fields."""

import re
from typing import TypedDict

from muninn.parsers.iosxe._fields import add, counter_fields, reported


class Counters(TypedDict, total=False):
    """Packet and error totals shared by interface and summary output."""

    total_query_packets_received: int
    total_reply_packets_sent: int
    total_reply_packets_sent_errors: int
    total_uro_tlv_not_present_errors: int
    total_invalid_port_number_errors: int
    total_no_source_address_errors: int
    total_no_return_path_errors: int
    total_unsupported_querier_control_code_errors: int
    total_unsupported_timestamp_format_errors: int
    total_timestamp_not_available_errors: int
    total_unsupported_mandatory_tlv_errors: int
    total_invalid_packet_errors: int
    total_loss_probe_color_errors: int


_COUNTERS = {
    "Total query packets received": "total_query_packets_received",
    "Total reply packets sent": "total_reply_packets_sent",
    "Total reply packets sent errors": "total_reply_packets_sent_errors",
    "Total URO TLV not present errors": "total_uro_tlv_not_present_errors",
    "Total invalid port number errors": "total_invalid_port_number_errors",
    "Total no source address errors": "total_no_source_address_errors",
    "Total no return path errors": "total_no_return_path_errors",
    "Total unsupported querier control code errors": (
        "total_unsupported_querier_control_code_errors"
    ),
    "Total unsupported timestamp format errors": (
        "total_unsupported_timestamp_format_errors"
    ),
    "Total timestamp not available errors": "total_timestamp_not_available_errors",
    "Total unsupported mandatory TLV errors": "total_unsupported_mandatory_tlv_errors",
    "Total invalid packet errors": "total_invalid_packet_errors",
    "Total loss probe color errors": "total_loss_probe_color_errors",
}
_RATES = {
    "Current rate": "current_rate_pps",
    "Rate high water mark": "rate_high_water_mark_pps",
}


def rate(entry: dict, line: str) -> bool:
    """Parse packet rates with units."""
    match = re.fullmatch(r"(.+?)\s*:\s*(.+?)(?: pkts/sec)?", line)
    if not match or match[1] not in _RATES:
        return False
    if reported(match[2]):
        if not match[2].isdecimal() or not line.endswith(" pkts/sec"):
            raise ValueError(f"Invalid rate: {line}")
        add(entry, _RATES[match[1]], int(match[2]), line)
    return True


def counters(lines: list[str], *, summary: bool = False) -> dict:
    """Read the counter fields, including interface totals and rates in a summary."""
    if not summary:
        return counter_fields(lines, _COUNTERS)
    entry: dict = {}
    rows = [line for line in lines if not rate(entry, line)]
    entry.update(
        counter_fields(rows, {**_COUNTERS, "Total interfaces": "total_interfaces"})
    )
    return entry
