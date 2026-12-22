"""Parse IOS-XR show mpls label range."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_mpls_label_range import LabelRangeWithNulls


class LabelRange(TypedDict):
    """Dynamic label bounds."""

    minimum: int
    maximum: int


@register(OS.CISCO_IOSXR, "show mpls label range")
class ShowMplsLabelRangeParser(BaseParser[LabelRange, "LabelRangeWithNulls"]):
    """Parse mpls label range output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.MPLS})

    @classmethod
    def parse(cls, output: str) -> LabelRange:
        """Return structured mpls label range data."""
        for raw in output.splitlines():
            if m := re.fullmatch(
                r"Range for dynamic labels:\s+Min/Max:\s+(\d+)/(\d+)", raw.strip()
            ):
                return LabelRange(minimum=int(m[1]), maximum=int(m[2]))
        raise ValueError("Missing dynamic label range")
