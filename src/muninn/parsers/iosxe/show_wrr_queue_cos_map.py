"""Parse IOS-XE show wrr-queue cos-map output."""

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
    from muninn.nulls.iosxe.show_wrr_queue_cos_map import (
        ShowWrrQueueCosMapResultWithNulls,
    )

CosValue = Annotated[str, SchemaDoc("Class of service value.")]


class ShowWrrQueueCosMapResult(TypedDict):
    """Priority queue assignments by CoS value."""

    platform: str
    priority_queues: dict[CosValue, int]


@register(OS.CISCO_IOSXE, "show wrr-queue cos-map")
class ShowWrrQueueCosMapParser(
    BaseParser[ShowWrrQueueCosMapResult, "ShowWrrQueueCosMapResultWithNulls"]
):
    """Parse show wrr-queue cos-map output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.QOS})

    @classmethod
    def parse(cls, output: str) -> ShowWrrQueueCosMapResult:
        """Read the reported wrr-queue cos-map data."""
        lines = Lines(command_body(output, cls.command))
        platform = lines.expect(r"wrr-queue cos map for (.+) is")[1]
        table = queue_values(lines, "CoS Value", "Priority Queue")
        return ShowWrrQueueCosMapResult(platform=platform, priority_queues=table)
