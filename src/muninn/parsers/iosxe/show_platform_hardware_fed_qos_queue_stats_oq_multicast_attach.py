"""Parse IOS-XE FED QoS queue stats OQ multicast attach output."""

from typing import TYPE_CHECKING, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._cli import NUMBER
from muninn.parsers.iosxe._fed_qos import interface, report
from muninn.patterns import INTERFACE_NAME
from muninn.registry import register
from muninn.schema import InterfaceName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_hardware_fed_qos_queue_stats_oq_multicast_attach import (  # noqa: E501
        ShowPlatformHardwareFedQosQueueStatsOqMulticastAttachResultWithNulls,
    )


class ShowPlatformHardwareFedQosQueueStatsOqMulticastAttachResult(TypedDict):
    """Multicast output queue IDs attached to each interface."""

    interfaces: dict[InterfaceName, list[str]]


@register(
    OS.CISCO_IOSXE,
    r"show platform hardware fed (?P<mode>active|standby) qos queue stats"
    r" oq multicast attach",
    doc_template=(
        "show platform hardware fed <mode> qos queue stats oq multicast attach"
    ),
)
@register(
    OS.CISCO_IOSXE,
    r"show platform hardware fed switch (?P<switch>[^\s|]+) qos queue"
    r" stats oq multicast attach",
    doc_template=(
        "show platform hardware fed switch <switch> qos queue stats oq multicast attach"
    ),
)
class ShowPlatformHardwareFedQosQueueStatsOqMulticastAttachParser(
    BaseParser[
        ShowPlatformHardwareFedQosQueueStatsOqMulticastAttachResult,
        "ShowPlatformHardwareFedQosQueueStatsOqMulticastAttachResultWithNulls",
    ]
):
    """Parse FED QoS queue stats OQ multicast attach output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.QOS}
    )

    @classmethod
    def parse(
        cls, output: str
    ) -> ShowPlatformHardwareFedQosQueueStatsOqMulticastAttachResult:
        """Read the reported QoS queue stats OQ multicast attach data."""
        lines = report(output)
        lines.expect("Interface OQ_ID")
        interfaces: dict[str, list[str]] = {}
        while lines.rows:
            row = lines.client(rf"({INTERFACE_NAME})(?: ({NUMBER}))?")
            if not row:
                raise ValueError(f"Invalid multicast attachment: {lines.next_line}")
            queues = interfaces.setdefault(interface(row[1]), [])
            if not row[2] or not row[2].isdecimal():
                continue
            if row[2] in queues:
                raise ValueError(f"Duplicate multicast attachment: {row[0]}")
            queues.append(row[2])
        if not interfaces:
            raise ValueError("Missing multicast attachments")
        return {"interfaces": interfaces}
