"""Parse IOS-XE show lisp platform statistics output."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._cli import NUMBER
from muninn.parsers.iosxe._fields import add
from muninn.parsers.iosxe._security import Lines
from muninn.registry import register
from muninn.schema import AddressFamily, SchemaDoc
from muninn.tags import ParserTag

from ._lisp_statistics import read_counters

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_lisp_platform_statistics import (
        ShowLispPlatformStatisticsResultWithNulls,
    )


class L2Rib(TypedDict, total=False):
    """L2 RIB request and message counts."""

    remote_update_requests: int
    local_update_requests: int
    delete_requests: int
    update_test: int
    delete_test: int
    message_sent: int
    message_received: int
    unknown_message_received: int
    send_error: int
    times_blocked_flow_control: int


L2_RIB = {
    "Remote update requests": "remote_update_requests",
    "Local update requests": "local_update_requests",
    "Delete requests": "delete_requests",
    "Update test": "update_test",
    "Delete test": "delete_test",
    "Message sent": "message_sent",
    "Message received": "message_received",
    "Unknown message received": "unknown_message_received",
    "Send Error": "send_error",
    "Number of times blocked (flow control)": "times_blocked_flow_control",
}


class UdpControl(TypedDict, total=False):
    """UDP control packet counters for one address family."""

    rcvd_total_packets: int
    rcvd_invalid_vrf: int
    rcvd_invalid_ip_header: int
    rcvd_invalid_protocol: int
    rcvd_invalid_size: int
    rcvd_invalid_port: int
    rcvd_invalid_checksum: int
    rcvd_unsupported_lisp: int
    rcvd_not_lisp_control: int
    rcvd_unknown_lisp_control: int
    sent_total_packets: int
    sent_flow_controlled: int


UDP_CONTROL = {
    "Rcvd total packets": "rcvd_total_packets",
    "Rcvd invalid vrf": "rcvd_invalid_vrf",
    "Rcvd invalid IP header": "rcvd_invalid_ip_header",
    "Rcvd invalid protocol": "rcvd_invalid_protocol",
    "Rcvd invalid size": "rcvd_invalid_size",
    "Rcvd invalid port": "rcvd_invalid_port",
    "Rcvd invalid checksum": "rcvd_invalid_checksum",
    "Rcvd unsupported LISP": "rcvd_unsupported_lisp",
    "Rcvd not LISP control": "rcvd_not_lisp_control",
    "Rcvd unknown LISP control": "rcvd_unknown_lisp_control",
    "Sent total packets": "sent_total_packets",
    "Sent flow controlled": "sent_flow_controlled",
}


class Drops(TypedDict, total=False):
    """CEF notifications and input queue drop counters."""

    dropped_notifications_from_cef: int
    total_notifications_from_cef: int
    dropped_control_packets_in_input_queue: int
    high_priority_input_queue: int
    normal_priority_input_queue: int


DROPS = {
    "Dropped notications from CEF": "dropped_notifications_from_cef",
    "Total notications from CEF": "total_notifications_from_cef",
    "Dropped control packets in input queue": "dropped_control_packets_in_input_queue",
    "High priority input queue": "high_priority_input_queue",
    "Normal priority input queue": "normal_priority_input_queue",
}


Notification = Annotated[str, SchemaDoc("FIB notification type.")]
PacketType = Annotated[str, SchemaDoc("Deferred control packet type.")]


class NotificationCounts(TypedDict, total=False):
    """FIB notifications received and processed."""

    received: int
    processed: int


class FibNotifications(NotificationCounts):
    """Reported total and counts for each type of notification."""

    types: dict[Notification, NotificationCounts]


class TransmissionCounts(TypedDict, total=False):
    """Control packets deferred and dropped."""

    deferred: int
    dropped: int


class DeferredTransmission(TransmissionCounts):
    """Reported total and counters by control packet type."""

    types: dict[PacketType, TransmissionCounts]


class ShowLispPlatformStatisticsResult(TypedDict):
    """LISP platform traffic, queues, and error counters."""

    fib_notifications: FibNotifications
    l2_rib: NotRequired[L2Rib]
    drops: NotRequired[Drops]
    deferred_packet_transmission: NotRequired[DeferredTransmission]
    invalid_ip_version_drops: NotRequired[int]
    udp_control_packets: NotRequired[dict[AddressFamily, UdpControl]]


def _notifications(lines: Lines) -> FibNotifications:
    result = FibNotifications(types={})
    read_counters(
        lines, result, {"FIB notications received/processed": ("received", "processed")}
    )
    while row := lines.take(rf"([^:]+) received/processed:\s+({NUMBER})/({NUMBER})"):
        if row[1] == "FIB notications":
            raise ValueError(f"Duplicate FIB total: {row[0]}")
        counts = NotificationCounts()
        if row[2].isdecimal():
            counts["received"] = int(row[2])
        if row[3].isdecimal():
            counts["processed"] = int(row[3])
        add(result["types"], row[1], counts, row[0])
    if not result["types"]:
        raise ValueError(f"Missing FIB notification rows: {lines.next_line}")
    return result


def _transmissions(lines: Lines) -> DeferredTransmission:
    result = DeferredTransmission(types={})
    read_counters(
        lines, result, {"Deferred packet transmission": ("deferred", "dropped")}
    )
    while row := lines.take(rf"([^:]+) deferred/dropped:\s+({NUMBER})/({NUMBER})"):
        counts = TransmissionCounts()
        if row[2].isdecimal():
            counts["deferred"] = int(row[2])
        if row[3].isdecimal():
            counts["dropped"] = int(row[3])
        add(result["types"], row[1], counts, row[0])
    if not result["types"]:
        raise ValueError(f"Missing deferred packet rows: {lines.next_line}")
    return result


@register(OS.CISCO_IOSXE, "show lisp platform statistics")
class ShowLispPlatformStatisticsParser(
    BaseParser[
        ShowLispPlatformStatisticsResult, "ShowLispPlatformStatisticsResultWithNulls"
    ]
):
    """Parse show lisp platform statistics."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> ShowLispPlatformStatisticsResult:
        """Read platform counters in CLI order."""
        lines = Lines(output, "show lisp platform statistics")
        result = ShowLispPlatformStatisticsResult(
            fib_notifications=_notifications(lines)
        )
        if lines.take("L2 RIB statistics:"):
            result["l2_rib"] = L2Rib()
            read_counters(lines, result["l2_rib"], L2_RIB)
        if lines.next_line.partition(":")[0] in DROPS:
            result["drops"] = Drops()
            read_counters(lines, result["drops"], DROPS)
        if lines.next_line.startswith("Deferred packet transmission:"):
            result["deferred_packet_transmission"] = _transmissions(lines)
        if lines.take("Errors:"):
            read_counters(
                lines, result, {"Invalid IP version drops": "invalid_ip_version_drops"}
            )
        while row := lines.take(r"(\S+) UDP control packets:"):
            counts = UdpControl()
            read_counters(lines, counts, UDP_CONTROL)
            add(result.setdefault("udp_control_packets", {}), row[1], counts, row[0])
        lines.finish()
        return result
