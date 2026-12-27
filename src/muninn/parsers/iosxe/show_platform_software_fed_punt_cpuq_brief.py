"""Parse IOS-XE CPU queue receive and drop counters."""

from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.tags import ParserTag

from ._fed_punt import QueueId, report, table, values
from ._fields import CELL, add

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_fed_punt_cpuq_brief import (
        ShowPlatformSoftwareFedPuntCpuqBriefResultWithNulls,
    )


class Queue(TypedDict, total=False):
    """Receive and drop counters for one CPU queue."""

    name: str
    rx_prev: int
    rx_cur: int
    rx_delta: int
    drop_prev: int
    drop_cur: int
    drop_delta: int


class ShowPlatformSoftwareFedPuntCpuqBriefResult(TypedDict):
    """CPU queue receive and drop counters."""

    queues: dict[QueueId, Queue]


@register(
    OS.CISCO_IOSXE,
    r"show platform software fed switch (?P<switch>[^\s|]+) punt cpuq brief",
    doc_template="show platform software fed switch <switch> punt cpuq brief",
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software fed (?P<mode>active|standby) punt cpuq brief",
    doc_template="show platform software fed <mode> punt cpuq brief",
)
class ShowPlatformSoftwareFedPuntCpuqBriefParser(
    BaseParser[
        ShowPlatformSoftwareFedPuntCpuqBriefResult,
        "ShowPlatformSoftwareFedPuntCpuqBriefResultWithNulls",
    ]
):
    """Parse CPU queue receive and drop counters."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.PLATFORM})

    @classmethod
    def parse(cls, output: str) -> ShowPlatformSoftwareFedPuntCpuqBriefResult:
        """Read CPU queue receive and drop counters."""
        lines = report(output)
        lines.expect(r"Q\s+\|\s+Queue(?:\s+\|\s+Rx){3}(?:\s+\|\s+Drop){3}")
        lines.expect(r"no\s+\|\s+Name(?:\s+\|\s+prev\s+\|\s+cur\s+\|\s+delta){2}")
        result = ShowPlatformSoftwareFedPuntCpuqBriefResult(queues={})
        for row in table(
            lines,
            rf"(\d+)\s+(?P<name>{CELL})\s+(?P<rx_prev>{CELL})\s+(?P<rx_cur>{CELL})"
            rf"\s+(?P<rx_delta>{CELL})\s+(?P<drop_prev>{CELL})"
            rf"\s+(?P<drop_cur>{CELL})\s+(?P<drop_delta>{CELL})",
            name_end=35,
            starts=(3, 35, 44, 53, 62, 71, 80),
        ):
            entry = cast(
                Queue,
                values(
                    row,
                    "rx_prev",
                    "rx_cur",
                    "rx_delta",
                    "drop_prev",
                    "drop_cur",
                    "drop_delta",
                ),
            )
            add(result["queues"], row[1], entry, row[0])
        return result
