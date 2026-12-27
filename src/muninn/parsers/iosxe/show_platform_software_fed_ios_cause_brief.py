"""Parse IOS-XE IOS cause statistics for punt and inject traffic."""

from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._fed_punt import report, table, values
from ._fields import CELL, add

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_fed_ios_cause_brief import (
        ShowPlatformSoftwareFedIosCauseBriefResultWithNulls,
    )

CauseId = Annotated[str, SchemaDoc("IOS cause number.")]


class Cause(TypedDict, total=False):
    """Description and packet counters for one IOS cause."""

    cause_info: str
    received: int
    dropped: int


class ShowPlatformSoftwareFedIosCauseBriefResult(TypedDict):
    """IOS cause statistics for punt and inject traffic."""

    causes: dict[CauseId, Cause]


@register(
    OS.CISCO_IOSXE,
    r"show platform software fed switch (?P<switch>[^\s|]+) inject ios-cause brief",
    doc_template="show platform software fed switch <switch> inject ios-cause brief",
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software fed (?P<mode>active|standby) inject ios-cause brief",
    doc_template="show platform software fed <mode> inject ios-cause brief",
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software fed switch (?P<switch>[^\s|]+) punt ios-cause brief",
    doc_template="show platform software fed switch <switch> punt ios-cause brief",
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software fed (?P<mode>active|standby) punt ios-cause brief",
    doc_template="show platform software fed <mode> punt ios-cause brief",
)
class ShowPlatformSoftwareFedIosCauseBriefParser(
    BaseParser[
        ShowPlatformSoftwareFedIosCauseBriefResult,
        "ShowPlatformSoftwareFedIosCauseBriefResultWithNulls",
    ]
):
    """Parse IOS cause statistics for punt and inject traffic."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.PLATFORM})

    @classmethod
    def parse(cls, output: str) -> ShowPlatformSoftwareFedIosCauseBriefResult:
        """Read IOS cause statistics for punt and inject traffic."""
        lines = report(output)
        lines.expect("Statistics for all causes")
        header = lines.expect(r"Cause\s+Cause Info\s+Rcvd\s+Dropped")
        result = ShowPlatformSoftwareFedIosCauseBriefResult(causes={})
        for row in table(
            lines,
            rf"(\d+)\s+(?P<cause_info>.+?)\s+(?P<received>{CELL})\s+(?P<dropped>{CELL})",
            starts=tuple(header[0].index(label) for label in ("Rcvd", "Dropped")),
        ):
            entry = cast(Cause, values(row, "received", "dropped"))
            add(result["causes"], row[1], entry, row[0])
        return result
