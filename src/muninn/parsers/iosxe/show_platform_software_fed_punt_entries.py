"""Parse IOS-XE punt policies and counters by source and name."""

from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._fed_punt import report, table, values
from ._fields import CELL, add

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_fed_punt_entries import (
        ShowPlatformSoftwareFedPuntEntriesResultWithNulls,
    )

Source = Annotated[str, SchemaDoc("Punt source.")]
Name = Annotated[str, SchemaDoc("Punt entry name.")]
Priority = Annotated[str, SchemaDoc("Punt priority.")]


class PuntEntry(TypedDict, total=False):
    """Policy, rate limits, and packet and byte counters."""

    policy: str
    tc: int
    cir_sw: int
    cir_hw: int
    packets_a: int
    bytes_a: int
    packets_d: int
    bytes_d: int


class ShowPlatformSoftwareFedPuntEntriesResult(TypedDict):
    """Punt policies and counters by source and name."""

    sources: dict[Source, dict[Name, dict[Priority, PuntEntry]]]


@register(
    OS.CISCO_IOSXE,
    r"show platform software fed switch (?P<switch>[^\s|]+) punt entries",
    doc_template="show platform software fed switch <switch> punt entries",
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software fed (?P<mode>active|standby) punt entries",
    doc_template="show platform software fed <mode> punt entries",
)
class ShowPlatformSoftwareFedPuntEntriesParser(
    BaseParser[
        ShowPlatformSoftwareFedPuntEntriesResult,
        "ShowPlatformSoftwareFedPuntEntriesResultWithNulls",
    ]
):
    """Parse punt policies and counters by source and name."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.QOS}
    )

    @classmethod
    def parse(cls, output: str) -> ShowPlatformSoftwareFedPuntEntriesResult:
        """Read punt policies and counters by source and name."""
        lines = report(output)
        lines.take("Punject Punt Entries")
        lines.take(
            r"Source\s+Name\s+Pri\s+TC\s+Policy\s+CIR-SW\s+CIR-HW"
            r"\s+Pkts\(A\)\s+Bytes\(A\)\s+Pkts\(D\)\s+Bytes\(D\)"
        )
        result = ShowPlatformSoftwareFedPuntEntriesResult(sources={})
        for row in table(
            lines,
            rf"(\S+)\s+(.+?)\s+(\d+)\s+(?P<tc>{CELL})"
            rf"\s+(?P<policy>{CELL})\s+(?P<cir_sw>{CELL})\s+(?P<cir_hw>{CELL})"
            rf"\s+(?P<packets_a>{CELL})\s+(?P<bytes_a>{CELL})"
            rf"\s+(?P<packets_d>{CELL})\s+(?P<bytes_d>{CELL})",
            starts=(42, 47, 51, 93, 101, 110, 121, 132, 143),
        ):
            entry = cast(
                PuntEntry,
                values(
                    row,
                    "tc",
                    "cir_sw",
                    "cir_hw",
                    "packets_a",
                    "bytes_a",
                    "packets_d",
                    "bytes_d",
                ),
            )
            add(
                result["sources"].setdefault(row[1], {}).setdefault(row[2], {}),
                row[3],
                entry,
                row[0],
            )
        return result
