"""Parse Huawei SmartAX display sysuptime output."""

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
    from muninn.nulls.huawei_smartax.display_sysuptime import (
        DisplaySysuptimeResultWithNulls,
    )


class DisplaySysuptimeResult(TypedDict):
    """System up time as printed."""

    uptime: str


@register(OS.HUAWEI_SMARTAX, "display sysuptime")
class DisplaySysuptimeParser(
    BaseParser[DisplaySysuptimeResult, "DisplaySysuptimeResultWithNulls"]
):
    """Parse display sysuptime."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> DisplaySysuptimeResult:
        """Read the reported sysuptime data."""
        return {
            "uptime": match(
                r"System up time:\s*(\d+ day \d+ hour \d+ minute \d+ second)",
                "\n".join(lines(output)),
            )[1]
        }
