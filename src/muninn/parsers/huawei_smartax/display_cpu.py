"""Parse Huawei SmartAX display cpu output."""

from typing import TYPE_CHECKING, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.huawei_smartax._smartax_fields import (
    lines,
    match,
)
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.huawei_smartax.display_cpu import (
        DisplayCpuResultWithNulls,
    )


class DisplayCpuResult(TypedDict):
    """CPU occupancy in percent."""

    cpu_occupancy_percent: int


@register(OS.HUAWEI_SMARTAX, "display cpu")
class DisplayCpuParser(BaseParser[DisplayCpuResult, "DisplayCpuResultWithNulls"]):
    """Parse display cpu."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> DisplayCpuResult:
        """Read the reported cpu data."""
        reading = match(r"CPU occupancy:\s*(\d+)%", "\n".join(lines(output)))
        return {"cpu_occupancy_percent": int(reading[1])}
