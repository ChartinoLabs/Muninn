"""Parse IOS-XE ASIC cause counters by source."""

from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._fed_punt import report, table, values
from ._fields import CELL

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_fed_punt_asic_cause_brief import (
        ShowPlatformSoftwareFedPuntAsicCauseBriefResultWithNulls,
    )

Source = Annotated[str, SchemaDoc("ASIC punt source.")]
Cause = Annotated[str, SchemaDoc("Printed ASIC cause.")]


class CauseCounters(TypedDict, total=False):
    """Receive and drop counters for one ASIC cause."""

    rx_cur: int
    rx_delta: int
    drop_cur: int
    drop_delta: int


class ShowPlatformSoftwareFedPuntAsicCauseBriefResult(TypedDict):
    """ASIC cause counters by source."""

    sources: dict[Source, dict[Cause, list[CauseCounters]]]


@register(
    OS.CISCO_IOSXE,
    r"show platform software fed switch (?P<switch>[^\s|]+) punt asic-cause brief",
    doc_template="show platform software fed switch <switch> punt asic-cause brief",
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software fed (?P<mode>active|standby) punt asic-cause brief",
    doc_template="show platform software fed <mode> punt asic-cause brief",
)
class ShowPlatformSoftwareFedPuntAsicCauseBriefParser(
    BaseParser[
        ShowPlatformSoftwareFedPuntAsicCauseBriefResult,
        "ShowPlatformSoftwareFedPuntAsicCauseBriefResultWithNulls",
    ]
):
    """Parse ASIC cause counters by source."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.PLATFORM})

    @classmethod
    def parse(cls, output: str) -> ShowPlatformSoftwareFedPuntAsicCauseBriefResult:
        """Read ASIC cause counters by source."""
        lines = report(output)
        lines.take("ASIC Cause Statistics Brief")
        lines.expect(r"\|\s+Source\s+\|\s+Cause\s+\|\s+Rx\s+\|\s+Drop\s+\|")
        lines.expect(r"\|\s+\|\s+\|(?:\s+cur\s+\|\s+delta\s+\|){2}")
        result = ShowPlatformSoftwareFedPuntAsicCauseBriefResult(sources={})
        for row in table(
            lines,
            rf"(\S+)\s+(.+?)\s+(?P<rx_cur>{CELL})\s+(?P<rx_delta>{CELL})"
            rf"\s+(?P<drop_cur>{CELL})\s+(?P<drop_delta>{CELL})",
            starts=(30, 43, 56, 69),
        ):
            entry = cast(
                CauseCounters,
                values(row, "rx_cur", "rx_delta", "drop_cur", "drop_delta"),
            )
            # Truncated IPv4 and IPv6 cause labels can be identical.
            counts = result["sources"].setdefault(row[1], {}).setdefault(row[2], [])
            if entry in counts:
                raise ValueError(f"Duplicate ASIC cause: {row[0]}")
            counts.append(entry)
        return result
