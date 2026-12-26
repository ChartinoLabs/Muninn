"""Parse IOS-XE show drops history qfp output."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import add, cli_lines
from muninn.parsers.iosxe._security import NUMBER, Lines
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_drops_history_qfp import (
        ShowDropsHistoryQfpResultWithNulls,
    )


DropReason = Annotated[str, SchemaDoc("Global QFP drop reason.")]


class DropCounts(TypedDict, total=False):
    """Drops over the reported intervals."""

    one_minute: int
    five_minutes: int
    thirty_minutes: int
    all: int


class ShowDropsHistoryQfpResult(TypedDict):
    """Global drop history since clearing."""

    last_clearing: str
    elapsed: NotRequired[str]
    global_drop_stats: dict[DropReason, DropCounts]


@register(
    OS.CISCO_IOSXE,
    r"show platform hardware qfp (?P<status>\w+) statistics drop history",
    doc_template="show platform hardware qfp <status> statistics drop history",
)
@register(
    OS.CISCO_IOSXE,
    r"show platform hardware qfp (?P<status>\w+) statistics drop history clear",
    doc_template="show platform hardware qfp <status> statistics drop history clear",
)
@register(OS.CISCO_IOSXE, "show drops history qfp")
@register(OS.CISCO_IOSXE, "show drops history qfp clear")
class ShowDropsHistoryQfpParser(
    BaseParser[ShowDropsHistoryQfpResult, "ShowDropsHistoryQfpResultWithNulls"]
):
    """Parse show drops history qfp output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.PLATFORM})

    @classmethod
    def parse(cls, output: str) -> ShowDropsHistoryQfpResult:
        """Extract the reported values."""
        lines = Lines.from_rows(cli_lines(output))
        lines.take(
            r"-+ show platform hardware qfp active statistics "
            r"drop history(?: clear)? -+"
        )
        clearing = lines.expect(r"Last clearing of QFP drops statistics\s*:\s*(.+)")
        result = ShowDropsHistoryQfpResult(
            last_clearing=clearing[1], global_drop_stats={}
        )
        if elapsed := lines.take(r"\((.+) ago\)"):
            result["elapsed"] = elapsed[1]
        lines.expect(r"-+")
        lines.expect(r"Global Drop Stats\s+1-Min\s+5-Min\s+30-Min\s+All")
        lines.expect(r"-+")
        while lines.rows:
            row = lines.expect(r"(\S+)" + (rf"\s+{NUMBER}" * 4))
            keys = ("one_minute", "five_minutes", "thirty_minutes", "all")
            counts = cast(
                DropCounts,
                {
                    key: int(value)
                    for key, value in zip(keys, row.groups()[1:], strict=True)
                    if value
                },
            )
            add(result["global_drop_stats"], row[1], counts, row[0])
        if not result["global_drop_stats"]:
            raise ValueError("Missing QFP drop counts")
        return result
