"""Parse IOS-XE FED function initialization times."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._fed_punt import report
from ._security import NUMBER

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_fed_statistics_init import (
        ShowPlatformSoftwareFedStatisticsInitResultWithNulls,
    )

Function = Annotated[str, SchemaDoc("Initialization function name.")]


class ShowPlatformSoftwareFedStatisticsInitResult(TypedDict):
    """Times in CLI order for each function and the printed total."""

    initialization_time_us: dict[Function, list[int]]
    total_functions_us: NotRequired[int]


@register(
    OS.CISCO_IOSXE,
    r"show platform software fed switch (?P<switch>[^\s|]+) statistics init",
    doc_template="show platform software fed switch <switch> statistics init",
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software fed (?P<mode>active|standby) statistics init",
    doc_template="show platform software fed <mode> statistics init",
)
class ShowPlatformSoftwareFedStatisticsInitParser(
    BaseParser[
        ShowPlatformSoftwareFedStatisticsInitResult,
        "ShowPlatformSoftwareFedStatisticsInitResultWithNulls",
    ]
):
    """Parse FED function initialization times."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.PLATFORM})

    @classmethod
    def parse(cls, output: str) -> ShowPlatformSoftwareFedStatisticsInitResult:
        """Read FED function initialization times."""
        lines = report(output)
        lines.expect(r"Function_Name\s+Initilization Time\(us\)")
        result = ShowPlatformSoftwareFedStatisticsInitResult(initialization_time_us={})
        while lines.rows and not lines.next_line.startswith("Total Functions "):
            row = lines.expect(rf"(.+?)\s+{NUMBER}")
            if row[2]:
                times = result["initialization_time_us"].setdefault(row[1], [])
                if int(row[2]) in times:
                    raise ValueError(f"Duplicate initialization time: {row[0]}")
                times.append(int(row[2]))
        total = lines.take(rf"Total Functions\s+{NUMBER}")
        if total and total[1]:
            result["total_functions_us"] = int(total[1])
        lines.finish()
        if not result["initialization_time_us"] and not total:
            raise ValueError("Missing initialization statistics")
        return result
