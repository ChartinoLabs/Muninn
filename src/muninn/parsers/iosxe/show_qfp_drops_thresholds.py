"""Parse IOS-XE show qfp drops thresholds output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import add
from muninn.parsers.iosxe._security import NUMBER
from muninn.parsers.iosxe._switching import table_rows
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_qfp_drops_thresholds import (
        ShowQfpDropsThresholdsResultWithNulls,
    )


DropId = Annotated[str, SchemaDoc("QFP drop ID or the aggregate 'total'.")]


class ShowQfpDropsThresholdsResult(TypedDict):
    """Drop thresholds by ID."""

    thresholds: dict[DropId, int]


@register(OS.CISCO_IOSXE, "show qfp drops thresholds")
class ShowQfpDropsThresholdsParser(
    BaseParser[ShowQfpDropsThresholdsResult, "ShowQfpDropsThresholdsResultWithNulls"]
):
    """Parse show qfp drops thresholds output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.PLATFORM})

    @classmethod
    def parse(cls, output: str) -> ShowQfpDropsThresholdsResult:
        """Extract the reported values."""
        values: dict[str, str | None] = {}
        for row in table_rows(
            output, ("Drop ID Threshold",), re.compile(rf"(\S+)\s+{NUMBER}")
        ):
            add(values, row[1], row[2], row[0])
        if not values:
            raise ValueError("Missing QFP thresholds")
        return {"thresholds": {k: int(v) for k, v in values.items() if v}}
