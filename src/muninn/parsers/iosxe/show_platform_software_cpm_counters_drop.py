"""Parse IOS-XE CPM drop counters."""

from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._cli import NUMBER
from muninn.parsers.iosxe._fields import is_placeholder
from muninn.parsers.iosxe._platform_cpm import COUNTER_ECHO
from muninn.parsers.iosxe._security import Lines
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_cpm_counters_drop import (
        ShowPlatformSoftwareCpmCountersDropResultWithNulls,
    )


CounterName = Annotated[str, SchemaDoc("Drop counter label as printed.")]


class ShowPlatformSoftwareCpmCountersDropResult(TypedDict):
    """Drop counts by counter name."""

    drop_counters: dict[CounterName, int]


@register(
    OS.CISCO_IOSXE,
    r"show platform software cpm switch (?P<switch>active|standby|\d+) "
    r"bp active counters drop",
    doc_template="show platform software cpm switch <switch> bp active counters drop",
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software cpm switch (?P<switch>\S+) b0 counters drop",
    doc_template="show platform software cpm switch <switch> b0 counters drop",
)
class ShowPlatformSoftwareCpmCountersDropParser(
    BaseParser[
        ShowPlatformSoftwareCpmCountersDropResult,
        "ShowPlatformSoftwareCpmCountersDropResultWithNulls",
    ]
):
    """Read CPM drop counters."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.PLATFORM})

    @classmethod
    def parse(cls, output: str) -> ShowPlatformSoftwareCpmCountersDropResult:
        """Parse CPM drop counters."""
        lines = Lines(output, COUNTER_ECHO + "drop")
        lines.expect(r"Drop Counters\s+Drop Count")
        lines.expect(r"=+\s+=+")
        counts: dict[str, int] = {}
        seen: set[str] = set()
        while lines.rows:
            row = lines.expect(rf"(.+?)\s+({NUMBER})")
            if row[1] in seen:
                raise ValueError(f"Duplicate drop counter: {row[0]}")
            seen.add(row[1])
            if not is_placeholder(row[2]):
                counts[row[1]] = int(row[2])
        if not seen:
            raise ValueError("Missing CPM drop counters")
        return ShowPlatformSoftwareCpmCountersDropResult(drop_counters=counts)
