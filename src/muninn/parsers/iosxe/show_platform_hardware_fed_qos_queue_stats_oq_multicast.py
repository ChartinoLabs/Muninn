"""Parse IOS-XE FED QoS queue stats OQ multicast output."""

from typing import TYPE_CHECKING, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fed_qos import Traffic, interface, report, traffic
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_hardware_fed_qos_queue_stats_oq_multicast import (  # noqa: E501
        ShowPlatformHardwareFedQosQueueStatsOqMulticastResultWithNulls,
    )


class ShowPlatformHardwareFedQosQueueStatsOqMulticastResult(TypedDict):
    """Traffic counters for one multicast output queue."""

    interface: str
    oq_id: str
    enqueued: Traffic
    dropped: Traffic


@register(
    OS.CISCO_IOSXE,
    r"show platform hardware fed (?P<mode>active|standby) qos queue stats"
    r" oq multicast interface (?P<interface>[a-zA-Z][a-zA-Z-]*\s?\d[^\s|]*)"
    r" oq_id (?P<oq_id>[^\s|]+)",
    doc_template=(
        "show platform hardware fed <mode> qos queue stats oq multicast"
        " interface <interface> oq_id <oq-id>"
    ),
)
@register(
    OS.CISCO_IOSXE,
    r"show platform hardware fed switch (?P<switch>[^\s|]+) qos queue"
    r" stats oq multicast interface"
    r" (?P<interface>[a-zA-Z][a-zA-Z-]*\s?\d[^\s|]*) oq_id"
    r" (?P<oq_id>[^\s|]+)",
    doc_template=(
        "show platform hardware fed switch <switch> qos queue stats oq"
        " multicast interface <interface> oq_id <oq-id>"
    ),
)
@register(
    OS.CISCO_IOSXE,
    r"show platform hardware fed (?P<mode>active|standby) qos queue stats"
    r" oq multicast interface (?P<interface>[a-zA-Z][a-zA-Z-]*\s?\d[^\s|]*)"
    r" oq_id (?P<oq_id>[^\s|]+) clear-on-read",
    doc_template=(
        "show platform hardware fed <mode> qos queue stats oq multicast"
        " interface <interface> oq_id <oq-id> clear-on-read"
    ),
)
@register(
    OS.CISCO_IOSXE,
    r"show platform hardware fed switch (?P<switch>[^\s|]+) qos queue"
    r" stats oq multicast interface"
    r" (?P<interface>[a-zA-Z][a-zA-Z-]*\s?\d[^\s|]*) oq_id"
    r" (?P<oq_id>[^\s|]+) clear-on-read",
    doc_template=(
        "show platform hardware fed switch <switch> qos queue stats oq"
        " multicast interface <interface> oq_id <oq-id> clear-on-read"
    ),
)
class ShowPlatformHardwareFedQosQueueStatsOqMulticastParser(
    BaseParser[
        ShowPlatformHardwareFedQosQueueStatsOqMulticastResult,
        "ShowPlatformHardwareFedQosQueueStatsOqMulticastResultWithNulls",
    ]
):
    """Parse FED QoS queue stats OQ multicast output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.QOS}
    )

    @classmethod
    def parse(
        cls, output: str
    ) -> ShowPlatformHardwareFedQosQueueStatsOqMulticastResult:
        """Read the reported QoS queue stats OQ multicast data."""
        lines = report(output)
        h = lines.expect(r"Multicast OQ stats for : (\S+), oq_id:(\d+)")
        lines.expect(r"\| \| Packets \| Bytes \|")
        result = ShowPlatformHardwareFedQosQueueStatsOqMulticastResult(
            interface=interface(h[1]),
            oq_id=h[2],
            enqueued=traffic(lines, "Enqueued"),
            dropped=traffic(lines, "Dropped"),
        )
        lines.finish()
        return result
