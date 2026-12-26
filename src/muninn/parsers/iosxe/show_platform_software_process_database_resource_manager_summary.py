"""Parse IOS-XE resource manager database summaries."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import SEPARATOR_DASH_RE
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._fields import CELL, add, cli_lines, counter_value, is_placeholder
from ._platform_software_tables import platform_row

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_process_database_resource_manager_summary import (  # noqa: E501
        ShowPlatformSoftwareProcessDatabaseResourceManagerSummaryResultWithNulls,
    )


TableOid = Annotated[str, SchemaDoc("Table OID ID. Printed names may be truncated.")]


class DatabaseTable(TypedDict):
    """The two lines of one table entry."""

    name: NotRequired[str]
    table_type: NotRequired[str]
    oid_src: NotRequired[str]
    records: NotRequired[int]
    cur: NotRequired[str]
    mode: NotRequired[str]


class ShowPlatformSoftwareProcessDatabaseResourceManagerSummaryResult(TypedDict):
    """Database name and tables indexed by OID."""

    database: NotRequired[str]
    tables: dict[TableOid, DatabaseTable]


_HEADER = "Table Name or ID Table OID ID Records Cur"
_SUBHEADER = "Table Type Table OID SRC Mode"
_TABLE = re.compile(rf"table\s+({CELL})\s+(0x[\da-fA-F]+)\s+({CELL})\s+({CELL})")
_TYPE = re.compile(rf"({CELL})\s+({CELL})\s+({CELL})")


def _entry(row: re.Match[str], detail: re.Match[str]) -> DatabaseTable:
    entry = DatabaseTable()
    if not is_placeholder(row[1]):
        entry["name"] = row[1]
    if not is_placeholder(detail[1]):
        entry["table_type"] = detail[1]
    if not is_placeholder(detail[2]):
        if not re.fullmatch(r"0x[\da-fA-F]+", detail[2]):
            raise ValueError(f"Invalid table OID source: {detail[0]}")
        entry["oid_src"] = detail[2]
    if (records := counter_value(row[3], row[0])) is not None:
        entry["records"] = records
    if not is_placeholder(row[4]):
        entry["cur"] = row[4]
    if not is_placeholder(detail[3]):
        entry["mode"] = detail[3]
    return entry


@register(
    OS.CISCO_IOSXE,
    r"show platform software "
    r"process database resource-manager switch (?P<switch>\S+) r0 summary",
    doc_template="show platform software "
    "process database resource-manager switch <switch> r0 summary",
)
class ShowPlatformSoftwareProcessDatabaseResourceManagerSummaryParser(
    BaseParser[
        ShowPlatformSoftwareProcessDatabaseResourceManagerSummaryResult,
        "ShowPlatformSoftwareProcessDatabaseResourceManagerSummaryResultWithNulls",
    ]
):
    """Parse resource manager database summaries."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.SYSTEM}
    )

    @classmethod
    def parse(
        cls, output: str
    ) -> ShowPlatformSoftwareProcessDatabaseResourceManagerSummaryResult:
        """Pair each table row with its type and OID source."""
        lines = cli_lines(output, aligned=True)
        if (
            len(lines) < 5
            or lines[1].split() != _HEADER.split()
            or lines[2].split() != _SUBHEADER.split()
            or not SEPARATOR_DASH_RE.fullmatch(lines[3])
        ):
            raise ValueError(f"Expected resource manager database table: {lines[:4]}")
        database = re.fullmatch(rf"Database:\s+({CELL})", lines[0])
        if not database:
            raise ValueError(f"Invalid database name: {lines[0]}")
        tables: dict[str, DatabaseTable] = {}
        rows = iter(lines[4:])
        for first in rows:
            row = platform_row(first, rows, _TABLE, (31, 66, 79), r"table \S+")
            second = next(rows, None)
            if second is None:
                raise ValueError(f"Unpaired database row: {first}")
            detail = platform_row(second, rows, _TYPE, (31, 79), r"  \S+")
            add(tables, row[2], _entry(row, detail), first)
        if is_placeholder(database[1]):
            return {"tables": tables}
        return {"database": database[1], "tables": tables}
