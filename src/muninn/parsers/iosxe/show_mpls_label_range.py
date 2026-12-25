"""Parse IOS-XE show mpls label range."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.tags import ParserTag

from ._mpls import NUMBER, MplsLines

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_mpls_label_range import (
        ShowMplsLabelRangeResultWithNulls,
    )


class ShowMplsLabelRangeResult(TypedDict):
    """Downstream generic label region."""

    min_label: NotRequired[int]
    max_label: NotRequired[int]


@register(OS.CISCO_IOSXE, "show mpls label range")
class ShowMplsLabelRangeParser(
    BaseParser[ShowMplsLabelRangeResult, "ShowMplsLabelRangeResultWithNulls"]
):
    """Parse downstream generic label limits."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.MPLS})

    @classmethod
    def parse(cls, output: str) -> ShowMplsLabelRangeResult:
        """Read downstream generic label limits."""
        lines = MplsLines(output)
        row = lines.take(
            rf"Downstream Generic label region:\s+Min/Max label:\s+{NUMBER}/{NUMBER}"
        )
        lines.finish()
        result = ShowMplsLabelRangeResult()
        if row[1]:
            result["min_label"] = int(row[1])
        if row[2]:
            result["max_label"] = int(row[2])
        if not result:
            raise ValueError(f"No downstream label limits: {row[0]}")
        return result
