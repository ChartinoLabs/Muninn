"""Parse 'show interface group summary' on Cisco AireOS."""

from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.cisco_aireos._aireos import cells, lines, match, put, table, yes_no
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.cisco_aireos.show_interface_group_summary import (
        ShowInterfaceGroupSummaryResultWithNulls,
    )


GroupName = Annotated[str, SchemaDoc("Interface group name.")]


class Group(TypedDict, total=False):
    """Reported totals and quarantine status."""

    total_interfaces: int
    total_wlans: int
    total_ap_groups: int
    quarantine: bool


class ShowInterfaceGroupSummaryResult(TypedDict):
    """Interface groups by name."""

    interface_groups: dict[GroupName, Group]


@register(OS.CISCO_AIREOS, "show interface group summary")
class ShowInterfaceGroupSummaryParser(
    BaseParser[
        ShowInterfaceGroupSummaryResult, "ShowInterfaceGroupSummaryResultWithNulls"
    ]
):
    """Parse 'show interface group summary'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.INTERFACES})

    @classmethod
    def parse(cls, output: str) -> ShowInterfaceGroupSummaryResult:
        """Read group membership counts and quarantine flags."""
        groups: dict[str, Group] = {}
        header = (
            "Interface Group Name Total Interfaces Total Wlans "
            "Total AP Groups Quarantine"
        )
        rows = lines(output)
        for row in table(rows, header, wrap_names=True):
            entry = match(
                r"(.+?)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)", row, divider=rows[1]
            )
            values = cells(
                row,
                (
                    ("total_interfaces", int),
                    ("total_wlans", int),
                    ("total_ap_groups", int),
                    ("quarantine", yes_no),
                ),
                entry.groups()[1:],
            )
            put(groups, entry[1], cast(Group, values), row)
        return {"interface_groups": groups}
