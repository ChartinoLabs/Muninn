"""Parse IOS-XE MAC address table manager tables."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._columns import MISSING
from ._fields import CELL, add, cli_lines, counter_value, is_placeholder
from ._platform_software_tables import platform_row

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_matm_switch_table import (
        ShowPlatformSoftwareMatmSwitchTableResultWithNulls,
    )


TableType = Annotated[str, SchemaDoc("MATM table type.")]
TableId = Annotated[str, SchemaDoc("Table ID within a MATM table type.")]


class MatmTable(TypedDict, total=False):
    """MAC count, aging, and object manager pointer."""

    num_mac: int
    aging: int
    om_ptr: str


class ShowPlatformSoftwareMatmSwitchTableResult(TypedDict):
    """Table IDs can recur under different table types."""

    tables: dict[TableType, dict[TableId, MatmTable]]


_HEADER = "Tbl_Type Tbl_ID Num_MAC Aging AOM_ID/OM_PTR"
_ROW = re.compile(
    rf"(\S+)\s+(\d+)\s+({CELL})\s+({CELL})\s+(?:OM:\s*({CELL})?|{MISSING})"
)


def _table(match: re.Match[str]) -> MatmTable:
    table = MatmTable()
    if (count := counter_value(match[3], match[0])) is not None:
        table["num_mac"] = count
    if (aging := counter_value(match[4], match[0])) is not None:
        table["aging"] = aging
    if match[5] and not is_placeholder(match[5]):
        table["om_ptr"] = match[5]
    return table


@register(
    OS.CISCO_IOSXE,
    r"show platform software matm switch (?P<switch>\S+) (?P<slot>\S+) table",
    doc_template="show platform software matm switch <switch> <slot> table",
)
class ShowPlatformSoftwareMatmSwitchTableParser(
    BaseParser[
        ShowPlatformSoftwareMatmSwitchTableResult,
        "ShowPlatformSoftwareMatmSwitchTableResultWithNulls",
    ]
):
    """Parse MAC address table manager tables."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.MAC}
    )

    @classmethod
    def parse(cls, output: str) -> ShowPlatformSoftwareMatmSwitchTableResult:
        """Group the tables by type before indexing them by ID."""
        lines = cli_lines(output, aligned=True)
        if len(lines) < 2 or lines[0].split() != _HEADER.split():
            raise ValueError("Expected MATM table")
        tables: dict[str, dict[str, MatmTable]] = {}
        rows = iter(lines[1:])
        for line in rows:
            match = platform_row(line, rows, _ROW, (10, 17, 26, 33))
            if is_placeholder(match[1]):
                raise ValueError(f"Invalid MATM row: {line}")
            add(tables.setdefault(match[1], {}), match[2], _table(match), line)
        return {"tables": tables}
