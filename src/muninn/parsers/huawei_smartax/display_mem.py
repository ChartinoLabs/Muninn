"""Parse Huawei SmartAX display mem output."""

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
    from muninn.nulls.huawei_smartax.display_mem import (
        DisplayMemResultWithNulls,
    )


class DisplayMemResult(TypedDict):
    """Memory occupancy in percent."""

    memory_occupancy_percent: int


@register(OS.HUAWEI_SMARTAX, "display mem")
class DisplayMemParser(BaseParser[DisplayMemResult, "DisplayMemResultWithNulls"]):
    """Parse display mem."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> DisplayMemResult:
        """Read the reported mem data."""
        reading = match(r"Memory occupancy:\s*(\d+)%", "\n".join(lines(output)))
        return {"memory_occupancy_percent": int(reading[1])}
