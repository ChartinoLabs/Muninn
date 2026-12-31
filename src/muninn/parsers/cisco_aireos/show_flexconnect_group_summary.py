"""Parse 'show flexconnect group summary' on Cisco AireOS."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.cisco_aireos._aireos import assign, cells, lines, match, put, table
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.cisco_aireos.show_flexconnect_group_summary import (
        ShowFlexconnectGroupSummaryResultWithNulls,
    )


GroupName = Annotated[str, SchemaDoc("FlexConnect group name.")]


class Group(TypedDict, total=False):
    """AP membership reported for a group."""

    number_of_aps: int


class ShowFlexconnectGroupSummaryResult(TypedDict):
    """Reported group count and AP count by group name."""

    count: NotRequired[int]
    groups: dict[GroupName, Group]


@register(OS.CISCO_AIREOS, "show flexconnect group summary")
class ShowFlexconnectGroupSummaryParser(
    BaseParser[
        ShowFlexconnectGroupSummaryResult, "ShowFlexconnectGroupSummaryResultWithNulls"
    ]
):
    """Parse 'show flexconnect group summary'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.WIRELESS})

    @classmethod
    def parse(cls, output: str) -> ShowFlexconnectGroupSummaryResult:
        """Read group names through the final AP count."""
        rows = lines(output, keep_padding=True)
        title = rows.pop(0)
        count = match(r"FlexConnect Group Summary:\s*Count:\s*(\S+)", title)
        groups: dict[str, Group] = {}
        result = {"groups": groups}
        assign(result, ("count", int), count[1], title)
        for row in table(
            rows, "Group Name # Aps", empty=result.get("count") == 0, wrap_names=True
        ):
            # A padded blank AP count still identifies the group. Require the
            # full column width to distinguish this from an incomplete row.
            if len(row) >= len(rows[1]) and not row[len(rows[1].split()[0]) :].strip():
                put(groups, row.strip(), Group(), row)
            else:
                entry = match(r"(.+?)\s+(\S+)", row)
                values = cells(row, (("number_of_aps", int),), (entry[2],))
                put(groups, entry[1], cast(Group, values), row)
        return cast(ShowFlexconnectGroupSummaryResult, result)
