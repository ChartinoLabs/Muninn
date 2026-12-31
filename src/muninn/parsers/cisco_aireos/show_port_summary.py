"""Parse 'show port summary' on Cisco AireOS."""

from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.cisco_aireos._aireos import (
    Port,
    cells,
    heading,
    lines,
    match,
    put,
    table,
)
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.cisco_aireos.show_port_summary import (
        ShowPortSummaryResultWithNulls,
    )


class PortStatus(TypedDict, total=False):
    """Port modes, state, and power."""

    type: str
    stp_stat: str
    admin_mode: str
    physical_mode: str
    physical_status: str
    link_status: str
    link_trap: str
    poe: str


class ShowPortSummaryResult(TypedDict):
    """Status by controller port."""

    ports: dict[Port, PortStatus]


_COLUMNS = (
    "type",
    "stp_stat",
    "admin_mode",
    "physical_mode",
    "physical_status",
    "link_status",
    "link_trap",
    "poe",
)
_ROW = (
    r"(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+"
    r"(\S+(?: \S+)*)\s{2,}(\S+)\s+(\S+)\s+(\S+(?:\s+\([^)]+\))?)"
)


@register(OS.CISCO_AIREOS, "show port summary")
class ShowPortSummaryParser(
    BaseParser[ShowPortSummaryResult, "ShowPortSummaryResultWithNulls"]
):
    """Parse 'show port summary'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.INTERFACES})

    @classmethod
    def parse(cls, output: str) -> ShowPortSummaryResult:
        """Read both physical columns and both link columns."""
        rows = lines(output)
        if heading(rows[0]) != "STP Admin Physical Physical Link Link":
            raise ValueError(rows[0])
        ports: dict[str, PortStatus] = {}
        for row in table(rows[1:], "Pr Type Stat Mode Mode Status Status Trap POE"):
            entry = match(_ROW, row, divider=rows[2])
            put(
                ports,
                entry[1],
                cast(PortStatus, cells(row, _COLUMNS, entry.groups()[1:])),
                row,
            )
        return {"ports": ports}
