"""Parse IOS-XE punt queue and replenishment counters."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.tags import ParserTag

from ._fed_punt import QueueId, report
from ._fields import labeled_fields

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_fed_punt_cpuq import (
        ShowPlatformSoftwareFedPuntCpuqResultWithNulls,
    )


class Queue(TypedDict, total=False):
    """One CPU queue and its receive counters."""

    name: str
    packets_received_from_asic: int
    send_to_iosd_total_attempts: int
    send_to_iosd_failed_count: int
    rx_suspend_count: int
    rx_unsuspend_count: int
    rx_unsuspend_send_count: int
    rx_unsuspend_send_failed_count: int
    rx_consumed_count: int
    rx_dropped_count: int
    rx_non_active_dropped_count: int
    rx_conversion_failure_dropped: int
    rx_intack_count: int
    rx_packets_dqd_after_intack: int
    active_rxq_event: int
    rx_spurious_interrupt: int
    rx_phy_idb_fetch_failed: int
    rx_table_id_fetch_failed: int
    rx_invalid_punt_cause: int


class Replenish(TypedDict, total=False):
    """Replenish statistics across all receive queues."""

    number_of_replenish: int
    number_of_replenish_suspend: int
    number_of_replenish_un_suspend: int


class ShowPlatformSoftwareFedPuntCpuqResult(TypedDict):
    """CPU queue statistics and optional global replenishment counters."""

    queues: dict[QueueId, Queue]
    replenish: NotRequired[Replenish]


_COUNTERS = {
    "Packets received from ASIC": "packets_received_from_asic",
    "Send to IOSd total attempts": "send_to_iosd_total_attempts",
    "Send to IOSd failed count": "send_to_iosd_failed_count",
    "RX suspend count": "rx_suspend_count",
    "RX unsuspend count": "rx_unsuspend_count",
    "RX unsuspend send count": "rx_unsuspend_send_count",
    "RX unsuspend send failed count": "rx_unsuspend_send_failed_count",
    "RX consumed count": "rx_consumed_count",
    "RX dropped count": "rx_dropped_count",
    "RX non-active dropped count": "rx_non_active_dropped_count",
    "RX conversion failure dropped": "rx_conversion_failure_dropped",
    "RX INTACK count": "rx_intack_count",
    "RX packets dq'd after intack": "rx_packets_dqd_after_intack",
    "Active RxQ event": "active_rxq_event",
    "RX spurious interrupt": "rx_spurious_interrupt",
    "RX phy_idb fetch failed": "rx_phy_idb_fetch_failed",
    "RX table_id fetch failed": "rx_table_id_fetch_failed",
    "RX invalid punt cause": "rx_invalid_punt_cause",
}
_REPLENISH = {
    "Number of replenish": "number_of_replenish",
    "Number of replenish suspend": "number_of_replenish_suspend",
    "Number of replenish un-suspend": "number_of_replenish_un_suspend",
}


@register(
    OS.CISCO_IOSXE,
    r"show platform software fed switch (?P<switch>[^\s|]+) punt "
    r"cpuq (?P<cpu_q_id>\d+)",
    doc_template="show platform software fed switch <switch> punt cpuq <cpu-q-id>",
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software fed (?P<mode>active|standby) punt cpuq (?P<cpu_q_id>\d+)",
    doc_template="show platform software fed <mode> punt cpuq <cpu-q-id>",
)
class ShowPlatformSoftwareFedPuntCpuqParser(
    BaseParser[
        ShowPlatformSoftwareFedPuntCpuqResult,
        "ShowPlatformSoftwareFedPuntCpuqResultWithNulls",
    ]
):
    """Parse punt queue and replenishment counters."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.PLATFORM})

    @classmethod
    def parse(cls, output: str) -> ShowPlatformSoftwareFedPuntCpuqResult:
        """Read punt queue and replenishment counters."""
        lines = report(output)
        lines.expect("Punt CPU Q Statistics")
        queue_id = lines.expect(r"CPU Q Id\s*:\s*(\d+)")[1]
        body = []
        while lines.rows and lines.next_line != "Replenish Stats for all rxq:":
            body.append(lines.rows.popleft())
        fields = labeled_fields(
            body, {"CPU Q Name": "name", **_COUNTERS}, set(_COUNTERS.values())
        )
        if not fields:
            raise ValueError(f"Missing CPU queue statistics for {queue_id}")
        result = ShowPlatformSoftwareFedPuntCpuqResult(
            queues={queue_id: cast(Queue, fields)}
        )
        if lines.take("Replenish Stats for all rxq:"):
            result["replenish"] = cast(
                Replenish,
                labeled_fields(list(lines.rows), _REPLENISH, set(_REPLENISH.values())),
            )
        return result
