"""Parse IOS-XE show wrr-queue bandwidth output."""

from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._cli import command_body
from muninn.parsers.iosxe._security import Lines
from muninn.parsers.iosxe._wrr_queue import queue_values
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_wrr_queue_bandwidth import (
        ShowWrrQueueBandwidthResultWithNulls,
    )

QueueNumber = Annotated[str, SchemaDoc("WRR queue number.")]


class ShowWrrQueueBandwidthResult(TypedDict):
    """Bandwidth per WRR queue."""

    platform: str
    bandwidth: dict[QueueNumber, int]


@register(OS.CISCO_IOSXE, "show wrr-queue bandwidth")
class ShowWrrQueueBandwidthParser(
    BaseParser[ShowWrrQueueBandwidthResult, "ShowWrrQueueBandwidthResultWithNulls"]
):
    """Parse show wrr-queue bandwidth output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.QOS})

    @classmethod
    def parse(cls, output: str) -> ShowWrrQueueBandwidthResult:
        """Read the reported wrr-queue bandwidth data."""
        lines = Lines(command_body(output, cls.command))
        platform = lines.expect(r"wrr-queue bandwidth for (.+) is:")[1]
        table = queue_values(lines, "WRR Queue", "Bandwidth")
        return ShowWrrQueueBandwidthResult(platform=platform, bandwidth=table)
