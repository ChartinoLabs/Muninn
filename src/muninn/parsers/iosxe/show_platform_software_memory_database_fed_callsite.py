"""Parse IOS-XE FED database callsite memory statistics."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._fed_punt import column_row, report
from ._fields import add
from ._security import NUMBER
from .show_platform_software_memory_alloc_callsite import Callsite

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_memory_database_fed_callsite import (
        ShowPlatformSoftwareMemoryDatabaseFedCallsiteResultWithNulls,
    )

Database = Annotated[str, SchemaDoc("Database name.")]


class CallCounts(TypedDict, total=False):
    """Callsite memory counters."""

    calls: int
    bytes: int


class ShowPlatformSoftwareMemoryDatabaseFedCallsiteResult(TypedDict):
    """Callsites by database and explicitly listed databases without a table."""

    databases: dict[Database, dict[Callsite, CallCounts]]
    databases_without_table: NotRequired[list[str]]


@register(
    OS.CISCO_IOSXE,
    r"show platform software memory database fed switch (?P<switch>[^\s|]+) callsite",
    doc_template=(
        "show platform software memory database fed switch <switch> callsite"
    ),
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software memory database fed (?P<mode>active|standby) callsite",
    doc_template="show platform software memory database fed <mode> callsite",
)
class ShowPlatformSoftwareMemoryDatabaseFedCallsiteParser(
    BaseParser[
        ShowPlatformSoftwareMemoryDatabaseFedCallsiteResult,
        "ShowPlatformSoftwareMemoryDatabaseFedCallsiteResultWithNulls",
    ]
):
    """Parse FED database callsite memory statistics."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.SYSTEM}
    )

    @classmethod
    def parse(cls, output: str) -> ShowPlatformSoftwareMemoryDatabaseFedCallsiteResult:
        """Read FED database callsite memory statistics."""
        lines = report(output)
        result = ShowPlatformSoftwareMemoryDatabaseFedCallsiteResult(databases={})
        while lines.rows:
            db = lines.expect(r"Database name:\s+(\S+)")
            if not lines.take(r"Callsite\s+Calls\s+Bytes"):
                result.setdefault("databases_without_table", []).append(db[1])
                continue
            calls: dict[str, CallCounts] = {}
            while lines.rows and not lines.next_line.startswith("Database name:"):
                row = column_row(
                    lines, rf"([A-Fa-f0-9]+)\s+{NUMBER}\s+{NUMBER}", (20, 34)
                )
                entry = CallCounts()
                if row[2]:
                    entry["calls"] = int(row[2])
                if row[3]:
                    entry["bytes"] = int(row[3])
                add(calls, row[1], entry, row[0])
            add(result["databases"], db[1], calls, db[0])
        if not result["databases"]:
            raise ValueError("Missing database callsites")
        return result
