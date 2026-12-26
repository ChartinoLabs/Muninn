"""Parse show fqdn debug statistics on IOS-XE."""

from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._security import NUMBER, Lines
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_fqdn_debug_statistics import (
        ShowFqdnDebugStatisticsResultWithNulls,
    )

CounterName = Annotated[str, SchemaDoc("FQDN debug counter name.")]


class ShowFqdnDebugStatisticsResult(TypedDict):
    """Debug counters by printed name."""

    counters: dict[CounterName, int]


@register(OS.CISCO_IOSXE, "show fqdn debug statistics")
class ShowFqdnDebugStatisticsParser(
    BaseParser[ShowFqdnDebugStatisticsResult, "ShowFqdnDebugStatisticsResultWithNulls"]
):
    """Parse show fqdn debug statistics on IOS-XE."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SECURITY})

    @classmethod
    def parse(cls, output: str) -> ShowFqdnDebugStatisticsResult:
        """Read named FQDN counters."""
        lines = Lines(output, cls.command)
        counters: dict[str, int] = {}
        seen: set[str] = set()
        while lines.rows:
            row = lines.expect(r"(fqdn_\w+)\s*:\s*" + NUMBER)
            if row[1] in seen:
                raise ValueError(f"Duplicate FQDN counter: {row[0]}")
            seen.add(row[1])
            if row[2]:
                counters[row[1]] = int(row[2])
        if not counters:
            raise ValueError("Missing FQDN counters")
        return {"counters": counters}
